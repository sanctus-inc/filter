// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! The broker's protocol: one request per connection, a JSON line with the client's
//! standard input, output and error passed alongside it (SCM_RIGHTS), and one JSON line
//! back with the exit code or the reason the request was refused.

use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    /// "systemd-run" or "systemctl"
    pub tool: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Reply {
    pub code: Option<i32>,
    pub refused: Option<String>,
}

const FDS: usize = 3;

pub fn send(stream: &UnixStream, req: &Request, fds: [RawFd; FDS]) -> io::Result<()> {
    let mut body = serde_json::to_vec(req)?;
    body.push(b'\n');
    let space = unsafe { libc::CMSG_SPACE((FDS * size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: body.as_ptr() as *mut _,
        iov_len: body.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut _;
    msg.msg_controllen = space as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN((FDS * size_of::<RawFd>()) as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(c) as *mut RawFd, FDS);
    }
    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    (&*stream).write_all(&body[n as usize..])
}

/// The request and the three descriptors; the descriptors arrive with the first bytes.
pub fn receive(stream: &UnixStream) -> io::Result<(Request, [OwnedFd; FDS])> {
    let mut first = vec![0u8; 65536];
    let space = unsafe { libc::CMSG_SPACE((FDS * size_of::<RawFd>()) as u32) } as usize;
    let mut control = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: first.as_mut_ptr() as *mut _,
        iov_len: first.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut _;
    msg.msg_controllen = space as _;
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no request"));
    }
    let mut got: Vec<OwnedFd> = Vec::new();
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let count =
                    ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                let data = libc::CMSG_DATA(c) as *const RawFd;
                for i in 0..count {
                    got.push(OwnedFd::from_raw_fd(*data.add(i)));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    let fds: [OwnedFd; FDS] = got
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "expected three descriptors"))?;
    first.truncate(n as usize);
    if !first.ends_with(b"\n") {
        let mut rest = Vec::new();
        BufReader::new(stream).read_until(b'\n', &mut rest)?;
        first.extend(rest);
    }
    let req = serde_json::from_slice(&first)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((req, fds))
}

pub fn reply(stream: &UnixStream, r: &Reply) -> io::Result<()> {
    let mut body = serde_json::to_vec(r)?;
    body.push(b'\n');
    (&*stream).write_all(&body)
}

pub fn read_reply(stream: &UnixStream) -> io::Result<Reply> {
    let mut line = Vec::new();
    BufReader::new(stream).read_until(b'\n', &mut line)?;
    serde_json::from_slice(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
