//! Through the real binary: each denial seen refusing a command started under the policy,
//! and the same command seen succeeding without it (or on an allowed path), so a test that
//! passes is one that could have failed.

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

/// On a kernel older than ABI_FULL the policies run with best_effort, so the path tests
/// still run; the socket test is skipped there, since such a kernel cannot restrict it.
fn policy(s: &Scratch, toml: &str) -> PathBuf {
    let old = filter::abi() < filter::ABI_FULL;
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
    if filter::abi() >= filter::ABI_FULL {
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
