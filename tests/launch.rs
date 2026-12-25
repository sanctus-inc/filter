// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! Through the real binary: each denial seen refusing a command started under the policy,
//! and the same command seen succeeding without it (or on an allowed path), so a test that
//! passes is one that could have failed.

use std::net::{TcpListener, UdpSocket};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("filter-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether this kernel enforces every part of a policy.
fn full_kernel() -> bool {
    filter::abi() >= filter::ABI_FULL && filter::net_supported() == filter::NET_ALL
}

/// On a kernel that cannot enforce every part of a policy the policies run with
/// best_effort, so the path tests still run; the tests of what such a kernel cannot
/// restrict are skipped there.
fn policy(s: &Scratch, toml: &str) -> PathBuf {
    let old = !full_kernel();
    let text = if old {
        format!("best_effort = true\n{toml}")
    } else {
        toml.to_string()
    };
    s.file("policy.toml", &text)
}

fn filtered(policy: &Path, script: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_filter"))
        .args([
            "--policy",
            policy.to_str().unwrap(),
            "--",
            "bash",
            "-c",
            script,
        ])
        .output()
        .unwrap()
}

fn plain(script: &str) -> Output {
    Command::new("bash").args(["-c", script]).output().unwrap()
}

fn q(p: &Path) -> String {
    format!("'{}'", p.display())
}

#[test]
fn a_read_denied_file_is_refused_to_the_program_and_its_children() {
    let s = Scratch::new("read");
    let secret = s.file("secret", "hush");
    let other = s.file("other", "fine");
    let pol = policy(
        &s,
        &format!("deny_read = [{:?}]", secret.display().to_string()),
    );
    let cat = format!("cat {}", q(&secret));
    assert!(
        plain(&cat).status.success(),
        "control: readable without the policy"
    );
    let out = filtered(&pol, &format!("bash -c \"{cat}\""));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Permission denied"));
    let out = filtered(&pol, &format!("cat {}", q(&other)));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "fine",
        "a sibling stays readable"
    );
}

#[test]
fn a_write_denied_file_can_be_read_but_not_changed_replaced_or_removed() {
    let s = Scratch::new("write");
    let rc = s.file("rc", "original");
    let other = s.file("other", "x");
    let pol = policy(
        &s,
        &format!("deny_write = [{:?}]", rc.display().to_string()),
    );
    let read = filtered(&pol, &format!("cat {}", q(&rc)));
    assert_eq!(String::from_utf8_lossy(&read.stdout), "original");
    for attack in [
        format!("echo changed > {}", q(&rc)),
        format!("mv {} {}", q(&other), q(&rc)),
        format!("rm -f {}", q(&rc)),
    ] {
        let out = filtered(&pol, &attack);
        assert!(!out.status.success(), "{attack} should be refused");
    }
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), "original");
    assert!(
        plain(&format!("echo changed > {}", q(&other)))
            .status
            .success(),
        "control"
    );
}

#[test]
fn a_unix_socket_is_connectable_only_when_listed() {
    if filter::abi() < filter::ABI_FULL {
        eprintln!("skipped: this kernel cannot restrict Unix socket connections");
        return;
    }
    let s = Scratch::new("sock");
    let sock = s.0.join("svc.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    let connect = format!(
        "python3 -I -c 'import socket; c=socket.socket(socket.AF_UNIX); c.connect(\"{}\")'",
        sock.display()
    );
    assert!(
        plain(&connect).status.success(),
        "control: connectable without the policy"
    );
    let unlisted = policy(&s, "");
    assert!(
        !filtered(&unlisted, &connect).status.success(),
        "unlisted socket refused"
    );
    let listed = policy(&s, &format!("unix = [{:?}]", sock.display().to_string()));
    let out = filtered(&listed, &connect);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_policy_file_cannot_be_changed_from_inside() {
    let s = Scratch::new("self");
    let pol = policy(&s, "");
    let out = filtered(&pol, &format!("echo 'deny_read = []' > {}", q(&pol)));
    assert!(!out.status.success());
    let out = filtered(&pol, &format!("rm -f {}", q(&pol)));
    assert!(!out.status.success());
    assert!(pol.exists());
}

#[test]
fn a_bad_invocation_or_policy_refuses_to_run_the_program() {
    let s = Scratch::new("bad");
    let out = Command::new(env!("CARGO_BIN_EXE_filter"))
        .args(["true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(126));
    let pol = policy(&s, "deny_reed = []");
    let out = filtered(&pol, "true");
    assert_eq!(
        out.status.code(),
        Some(126),
        "an unknown key is refused, not ignored"
    );
}

#[test]
fn a_denied_path_named_through_a_symbolic_link_denies_the_real_file() {
    let s = Scratch::new("link");
    let real = s.file("real", "hush");
    let link = s.0.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let pol = policy(
        &s,
        &format!("deny_read = [{:?}]", link.display().to_string()),
    );
    assert!(
        !filtered(&pol, &format!("cat {}", q(&real)))
            .status
            .success()
    );
}

#[test]
fn a_policy_this_kernel_cannot_enforce_is_refused_without_best_effort() {
    let s = Scratch::new("abi");
    if full_kernel() {
        // Every part is enforceable here; the refusal itself is checked in unit tests.
        let out = filtered(&s.file("policy.toml", "best_effort = false"), "true");
        assert!(out.status.success());
        return;
    }
    let out = filtered(&s.file("policy.toml", ""), "true");
    assert_eq!(out.status.code(), Some(126));
}

#[test]
fn a_socket_folder_covers_a_socket_made_after_launch() {
    if filter::abi() < filter::ABI_FULL {
        eprintln!("skipped: this kernel cannot restrict Unix socket connections");
        return;
    }
    let s = Scratch::new("sockdir");
    let dir = s.0.join("svc");
    std::fs::create_dir(&dir).unwrap();
    let sock = dir.join("svc.sock");
    let connect = format!(
        "sleep 0.5; python3 -I -c 'import socket; c=socket.socket(socket.AF_UNIX); c.connect(\"{}\")'",
        sock.display()
    );
    for (listed, expect) in [(&dir, true), (&sock, false)] {
        let pol = policy(&s, &format!("unix = [{:?}]", listed.display().to_string()));
        let _ = std::fs::remove_file(&sock);
        let _old = UnixListener::bind(&sock).unwrap(); // the socket at launch
        let child = Command::new(env!("CARGO_BIN_EXE_filter"))
            .args([
                "--policy",
                pol.to_str().unwrap(),
                "--",
                "bash",
                "-c",
                &connect,
            ])
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::remove_file(&sock).unwrap(); // the service restarts: a new socket file
        let _new = UnixListener::bind(&sock).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.success(), expect, "listing {}", listed.display());
    }
}

fn ok(out: &Output) -> bool {
    out.status.success()
}

/// Whether a control, the same action without the policy, succeeded. Inside a restricted
/// session (this suite run by an agent under Filter) a control can fail for reasons outside
/// the code under test; the test then says it was skipped, and fails instead when
/// FILTER_REQUIRE_CONTROLS is set, so a run that must cover everything cannot pass by skipping.
fn control(passed: bool, what: &str) -> bool {
    if !passed {
        assert!(
            std::env::var_os("FILTER_REQUIRE_CONTROLS").is_none(),
            "control failed ({what}), and FILTER_REQUIRE_CONTROLS is set"
        );
        eprintln!("skipped: control failed ({what}); is this process itself restricted?");
    }
    passed
}

#[test]
fn a_tcp_port_is_connectable_only_when_listed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = Scratch::new("tcp");
    let connect = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    assert!(
        ok(&plain(&connect)),
        "control: connectable without the policy"
    );
    let unlisted = filtered(&policy(&s, ""), &connect);
    assert!(!ok(&unlisted), "no tcp_connect: refused");
    assert!(String::from_utf8_lossy(&unlisted.stderr).contains("Permission denied"));
    let next = policy(&s, &format!("tcp_connect = [{}]", port + 1));
    assert!(
        !ok(&filtered(&next, &connect)),
        "the neighbouring port does not cover it"
    );
    let range = policy(
        &s,
        &format!("tcp_connect = [\"{}-{}\"]", port - 1, port + 1),
    );
    assert!(ok(&filtered(&range, &connect)), "a range covering it");
    let listed = policy(&s, &format!("tcp_connect = [{port}]"));
    let out = filtered(&listed, &connect);
    assert!(ok(&out), "{}", String::from_utf8_lossy(&out.stderr));
    let all = policy(&s, "tcp_connect = [\"0-65535\"]");
    assert!(ok(&filtered(&all, &connect)), "every port: unrestricted");
}

#[test]
fn a_tcp_port_over_ipv6_is_refused_like_ipv4() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("skipped: no IPv6 loopback");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let s = Scratch::new("tcp6");
    let connect = format!("exec 3<>/dev/tcp/::1/{port}");
    assert!(ok(&plain(&connect)), "control");
    assert!(!ok(&filtered(&policy(&s, ""), &connect)));
    let listed = policy(&s, &format!("tcp_connect = [{port}]"));
    assert!(ok(&filtered(&listed, &connect)));
}

/// A Python script that creates a socket of one kind with raw system calls and connects it
/// to 127.0.0.1:PORT, printing what happened; exits 0 only when it connected.
fn raw_connect(family: i32, ty: i32, proto: i32, port: u16) -> String {
    format!(
        "python3 -I -c '
import ctypes, os, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.socket({family}, {ty}, {proto})
if fd < 0: sys.exit(\"socket: \" + os.strerror(ctypes.get_errno()))
a = struct.pack(\"=H\", 2) + struct.pack(\"!H4s8x\", {port}, socket.inet_aton(\"127.0.0.1\"))
if libc.connect(fd, a, len(a)) < 0: sys.exit(\"connect: \" + os.strerror(ctypes.get_errno()))
'"
    )
}

#[test]
fn sockets_that_reach_tcp_ports_around_landlock_are_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s = Scratch::new("kinds");
    let listed = policy(&s, &format!("tcp_connect = [{port}]"));
    assert!(
        ok(&filtered(&listed, &raw_connect(2, 1, 0, port))),
        "plain TCP, listed port"
    );
    // MPTCP (protocol 262) and SMC (family 43) fall back to TCP against a TCP listener, and
    // Landlock's port rules do not see them.
    for (name, family, proto) in [("MPTCP", 2, 262), ("SMC", 43, 0)] {
        let connect = raw_connect(family, 1, proto, port);
        if !control(
            ok(&plain(&connect)),
            &format!("{name} connects without the policy"),
        ) {
            continue;
        }
        for pol in [policy(&s, ""), listed.clone()] {
            let out = filtered(&pol, &connect);
            assert!(!ok(&out), "{name} is not a way around tcp_connect");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("socket: "),
                "{name} refused at socket(): {err}"
            );
        }
    }
    let open = policy(
        &s,
        "tcp_connect = [\"0-65535\"]\ntcp_bind = [\"0-65535\"]\nudp_bind = [\"0-65535\"]\nudp_send = [\"0-65535\"]",
    );
    let mptcp = raw_connect(2, 1, 262, port);
    if ok(&plain(&mptcp)) {
        assert!(
            ok(&filtered(&open, &mptcp)),
            "a policy that leaves the network open filters no sockets"
        );
    }
}

#[test]
fn io_uring_is_refused_when_the_network_is_restricted() {
    let setup = "python3 -I -c '
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(120)
sys.exit(0 if libc.syscall(425, 4, params) >= 0 else 1)
'";
    if !control(ok(&plain(setup)), "io_uring_setup without the policy") {
        return;
    }
    let s = Scratch::new("uring");
    assert!(!ok(&filtered(&policy(&s, ""), setup)));
}

#[test]
fn a_tcp_listener_needs_its_port_in_tcp_bind() {
    let s = Scratch::new("bind");
    let listen =
        "python3 -I -c 'import socket; l=socket.socket(); l.bind((\"127.0.0.1\", 0)); l.listen()'";
    assert!(ok(&plain(listen)), "control");
    assert!(
        !ok(&filtered(&policy(&s, ""), listen)),
        "no tcp_bind: refused"
    );
    assert!(
        !ok(&filtered(&policy(&s, "tcp_bind = [1]"), listen)),
        "port 1 does not cover port 0"
    );
    assert!(
        ok(&filtered(&policy(&s, "tcp_bind = [0]"), listen)),
        "0: a port the kernel picks"
    );
}

#[test]
fn a_udp_datagram_is_sent_only_to_a_listed_port() {
    if filter::net_supported() & filter::UDP_RIGHTS == 0 {
        eprintln!("skipped: this kernel cannot restrict UDP");
        return;
    }
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    let port = rx.local_addr().unwrap().port();
    let s = Scratch::new("udp");
    let send = format!("exec 3<>/dev/udp/127.0.0.1/{port} && printf hi >&3");
    let mut buf = [0u8; 8];
    let mut received = || rx.recv(&mut buf).is_ok();
    if !control(ok(&plain(&send)) && received(), "UDP sent and received") {
        return;
    }
    for (text, why) in [
        ("udp_bind = [0]".to_string(), "no udp_send"),
        (
            format!("udp_bind = [0]\nudp_send = [{}]", port + 1),
            "the neighbouring port",
        ),
        (
            format!("udp_send = [{port}]"),
            "sending binds a port the kernel picks: needs udp_bind 0",
        ),
    ] {
        assert!(!ok(&filtered(&policy(&s, &text), &send)), "{why}: refused");
        assert!(!received(), "{why}: nothing arrived");
    }
    let listed = policy(&s, &format!("udp_bind = [0]\nudp_send = [{port}]"));
    let out = filtered(&listed, &send);
    assert!(ok(&out), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(received(), "the datagram arrived");
}

#[test]
fn a_denied_file_made_after_launch_under_a_linked_folder_stays_denied() {
    let s = Scratch::new("later");
    std::fs::create_dir(s.0.join("real")).unwrap();
    std::os::unix::fs::symlink(s.0.join("real"), s.0.join("link")).unwrap();
    let named = s.0.join("link/secret"); // does not exist at launch
    let actual = s.0.join("real/secret");
    let pol = policy(
        &s,
        &format!("deny_read = [{:?}]", named.display().to_string()),
    );
    let ready = s.0.join("ready");
    // The session starts first and waits; the file appears while it runs.
    let script = format!(
        "while [ ! -e {} ]; do sleep 0.05; done; cat {} && exit 3; cat {} && exit 4; exit 0",
        q(&ready),
        q(&actual),
        q(&named)
    );
    let child = Command::new(env!("CARGO_BIN_EXE_filter"))
        .args([
            "--policy",
            pol.to_str().unwrap(),
            "--",
            "bash",
            "-c",
            &script,
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    std::fs::write(&actual, "hush").unwrap();
    std::fs::write(&ready, "").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "3: read through its real path, 4: through the link ({})",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(ok(&plain(&format!("cat {}", q(&actual)))), "control");
}
