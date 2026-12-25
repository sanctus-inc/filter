// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! The kinds of socket a restricted process may create, enforced by a seccomp filter.
//!
//! Landlock's port rules apply to plain TCP and UDP sockets only. Other kinds reach the same
//! services without being checked: on Linux 7.3 an MPTCP socket (`IPPROTO_MPTCP`) and an SMC
//! socket (`AF_SMC`) both connect to a TCP port the policy refuses, falling back to TCP
//! (measured by `tests/launch.rs`). So whenever a policy restricts the network, `socket()` is
//! limited to the kinds whose traffic Landlock sees or which carry no ports: Unix and netlink
//! sockets, TCP (`SOCK_STREAM`, protocol 0 or `IPPROTO_TCP`), UDP (`SOCK_DGRAM`, protocol 0
//! or `IPPROTO_UDP`) and ping sockets (`IPPROTO_ICMP`, `IPPROTO_ICMPV6`). Everything else
//! fails with `EAFNOSUPPORT` or `EPROTONOSUPPORT`, the errors a kernel without that protocol
//! gives. A program that asks for MPTCP explicitly fails rather than falling back
//! (`curl --mptcp`, measured); one that asks for a plain TCP socket is unaffected.
//!
//! `io_uring_setup` fails with `ENOSYS`: io_uring creates sockets without the `socket()`
//! system call the filter checks. System calls of another architecture (32-bit compatibility
//! calls, x32) fail with `ENOSYS` for the same reason: their numbers are not checked here.

use std::io;

const LD_ABS_W: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const AND_K: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const RET_K: u16 = 0x06; // BPF_RET | BPF_K

const ALLOW: u32 = 0x7fff_0000;
const fn errno(e: i32) -> u32 {
    0x0005_0000 | (e as u32 & 0xffff)
}

// Offsets into struct seccomp_data; argument words are read at their low 32 bits, which
// come first on the little-endian architectures supported here.
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(i: u32) -> u32 {
    16 + 8 * i
}

#[cfg(target_arch = "x86_64")]
const NATIVE: Option<u32> = Some(0xc000_003e); // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const NATIVE: Option<u32> = Some(0xc000_00b7); // AUDIT_ARCH_AARCH64
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const NATIVE: Option<u32> = None;

/// x32 system calls share x86_64's architecture value and set this bit in the number.
#[cfg(target_arch = "x86_64")]
const X32_BIT: Option<u32> = Some(0x4000_0000);
#[cfg(not(target_arch = "x86_64"))]
const X32_BIT: Option<u32> = None;

const SOCK_TYPE_MASK: u32 = 0xf;
const IPPROTO_ICMPV6: u32 = 58;

/// Whether this architecture has a socket filter; where it does not, a policy that
/// restricts the network names it as not enforced.
pub fn supported() -> bool {
    NATIVE.is_some()
}

enum I {
    Ld(u32),
    And(u32),
    /// Jump to the label when the accumulator equals the value, else fall through.
    Jeq(u32, &'static str),
    Jge(u32, &'static str),
    Ret(u32),
    Label(&'static str),
}

fn assemble(prog: &[I]) -> Vec<libc::sock_filter> {
    let mut at = std::collections::HashMap::new();
    let mut n = 0;
    for i in prog {
        match i {
            I::Label(l) => {
                at.insert(*l, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::new();
    for i in prog {
        let here = out.len();
        let jump = |l: &str| -> u8 {
            let off = at[l] - here - 1;
            u8::try_from(off).expect("socket filter jump within 255 instructions")
        };
        let (code, jt, k) = match i {
            I::Label(_) => continue,
            I::Ld(k) => (LD_ABS_W, 0, *k),
            I::And(k) => (AND_K, 0, *k),
            I::Jeq(k, l) => (JEQ_K, jump(l), *k),
            I::Jge(k, l) => (JGE_K, jump(l), *k),
            I::Ret(k) => (RET_K, 0, *k),
        };
        out.push(libc::sock_filter { code, jt, jf: 0, k });
    }
    out
}

/// The filter program (module comment). `None` where the architecture has no filter.
pub fn program() -> Option<Vec<libc::sock_filter>> {
    let native = NATIVE?;
    let mut p = vec![
        I::Ld(ARCH),
        I::Jeq(native, "native"),
        I::Ret(errno(libc::ENOSYS)),
    ];
    p.push(I::Label("native"));
    p.push(I::Ld(NR));
    if let Some(bit) = X32_BIT {
        p.push(I::Jge(bit, "nosys"));
    }
    p.extend([
        I::Jeq(libc::SYS_io_uring_setup as u32, "nosys"),
        I::Jeq(libc::SYS_socket as u32, "socket"),
        I::Ret(ALLOW),
        I::Label("nosys"),
        I::Ret(errno(libc::ENOSYS)),
        I::Label("socket"),
        I::Ld(arg(0)),
        I::Jeq(libc::AF_UNIX as u32, "allow"),
        I::Jeq(libc::AF_NETLINK as u32, "allow"),
        I::Jeq(libc::AF_INET as u32, "inet"),
        I::Jeq(libc::AF_INET6 as u32, "inet"),
        I::Ret(errno(libc::EAFNOSUPPORT)),
        I::Label("inet"),
        I::Ld(arg(1)),
        I::And(SOCK_TYPE_MASK),
        I::Jeq(libc::SOCK_STREAM as u32, "stream"),
        I::Jeq(libc::SOCK_DGRAM as u32, "dgram"),
        I::Ret(errno(libc::EPROTONOSUPPORT)),
        I::Label("stream"),
        I::Ld(arg(2)),
        I::Jeq(0, "allow"),
        I::Jeq(libc::IPPROTO_TCP as u32, "allow"),
        I::Ret(errno(libc::EPROTONOSUPPORT)),
        I::Label("dgram"),
        I::Ld(arg(2)),
        I::Jeq(0, "allow"),
        I::Jeq(libc::IPPROTO_UDP as u32, "allow"),
        I::Jeq(libc::IPPROTO_ICMP as u32, "allow"),
        I::Jeq(IPPROTO_ICMPV6, "allow"),
        I::Ret(errno(libc::EPROTONOSUPPORT)),
        I::Label("allow"),
        I::Ret(ALLOW),
    ]);
    Some(assemble(&p))
}

/// Install the filter on this process and everything it starts. Needs `no_new_privs`.
pub fn restrict() -> io::Result<()> {
    let Some(mut prog) = program() else {
        return Ok(());
    };
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    let r = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const libc::sock_fprog,
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("socket filter: {e}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the program on one system call, as the kernel would.
    fn verdict(arch: u32, nr: u32, args: [u32; 3]) -> u32 {
        let prog = program().unwrap();
        let word = |off: u32| match off {
            NR => nr,
            ARCH => arch,
            o => args[((o - 16) / 8) as usize],
        };
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                LD_ABS_W => acc = word(i.k),
                AND_K => acc &= i.k,
                JEQ_K if acc == i.k => pc += i.jt as usize,
                JGE_K if acc >= i.k => pc += i.jt as usize,
                JEQ_K | JGE_K => pc += i.jf as usize,
                RET_K => return i.k,
                c => panic!("unexpected instruction {c:#x}"),
            }
        }
    }

    fn socket(domain: i32, ty: i32, proto: i32) -> u32 {
        verdict(
            NATIVE.unwrap(),
            libc::SYS_socket as u32,
            [domain as u32, ty as u32, proto as u32],
        )
    }

    #[test]
    fn the_socket_kinds_landlock_sees_are_allowed() {
        if !supported() {
            return;
        }
        for (d, t, p) in [
            (libc::AF_INET, libc::SOCK_STREAM, 0),
            (libc::AF_INET6, libc::SOCK_STREAM, libc::IPPROTO_TCP),
            (libc::AF_INET, libc::SOCK_DGRAM, 0),
            (libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
            (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
            (libc::AF_INET6, libc::SOCK_DGRAM, 58),
            (libc::AF_UNIX, libc::SOCK_STREAM, 0),
            (libc::AF_UNIX, libc::SOCK_DGRAM, 0),
            (libc::AF_NETLINK, libc::SOCK_RAW, 0),
        ] {
            assert_eq!(socket(d, t, p), ALLOW, "{d} {t} {p}");
        }
        let flags = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        assert_eq!(
            socket(libc::AF_INET, flags, 0),
            ALLOW,
            "type flags are ignored"
        );
    }

    #[test]
    fn socket_kinds_landlock_does_not_see_are_refused() {
        if !supported() {
            return;
        }
        let proto = errno(libc::EPROTONOSUPPORT);
        assert_eq!(
            socket(libc::AF_INET, libc::SOCK_STREAM, 262),
            proto,
            "MPTCP"
        );
        assert_eq!(socket(libc::AF_INET6, libc::SOCK_STREAM, 262), proto);
        assert_eq!(socket(libc::AF_INET, libc::SOCK_STREAM, 132), proto, "SCTP");
        assert_eq!(socket(libc::AF_INET, libc::SOCK_SEQPACKET, 0), proto);
        assert_eq!(
            socket(libc::AF_INET, libc::SOCK_DGRAM, 136),
            proto,
            "UDP-Lite"
        );
        assert_eq!(socket(libc::AF_INET, libc::SOCK_RAW, 1), proto);
        let family = errno(libc::EAFNOSUPPORT);
        for d in [43, libc::AF_VSOCK, libc::AF_PACKET, libc::AF_BLUETOOTH] {
            assert_eq!(socket(d, libc::SOCK_STREAM, 0), family, "family {d}");
        }
    }

    #[test]
    fn io_uring_and_other_architectures_are_refused_and_the_rest_allowed() {
        if !supported() {
            return;
        }
        let native = NATIVE.unwrap();
        let nosys = errno(libc::ENOSYS);
        assert_eq!(
            verdict(native, libc::SYS_io_uring_setup as u32, [0; 3]),
            nosys
        );
        assert_eq!(verdict(native, libc::SYS_openat as u32, [0; 3]), ALLOW);
        assert_eq!(verdict(native, libc::SYS_connect as u32, [0; 3]), ALLOW);
        assert_eq!(
            verdict(0x4000_0003, libc::SYS_socket as u32, [2, 1, 262]),
            nosys
        );
        if let Some(bit) = X32_BIT {
            assert_eq!(
                verdict(native, bit | libc::SYS_socket as u32, [2, 1, 262]),
                nosys
            );
            assert_eq!(verdict(native, bit, [0; 3]), nosys, "the first x32 number");
            assert_eq!(
                verdict(native, bit - 1, [0; 3]),
                ALLOW,
                "the last native one"
            );
        }
    }
}
