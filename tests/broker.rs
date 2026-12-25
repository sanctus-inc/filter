// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! The broker end to end, against the user's real systemd manager: a command started
//! through `systemd-run` from inside the policy runs inside the policy too, its output
//! reaches the caller, refused requests are refused, and the real systemd tools are out of
//! reach without the broker. Skipped when there is no user manager.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

struct Setup {
    dir: PathBuf,
    broker: Child,
    policy: PathBuf,
    shims: PathBuf,
    sock: PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = self.broker.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Whether the user's systemd manager answers. Without one (CI, or inside a Filter
/// policy, where its sockets are out of reach) each test says it was skipped, and fails
/// instead when FILTER_REQUIRE_SYSTEMD is set, so a CI run cannot pass by skipping.
fn user_manager() -> bool {
    let up = real_manager();
    if !up {
        assert!(
            std::env::var_os("FILTER_REQUIRE_SYSTEMD").is_none(),
            "no user systemd manager, and FILTER_REQUIRE_SYSTEMD is set"
        );
        eprintln!("skipped: no user systemd manager");
    }
    up
}

fn real_manager() -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["--user", "is-system-running"])
        .output()
        .is_ok_and(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "running" | "degraded"
            )
        })
}

/// Whether this kernel enforces every part of a policy.
fn full_kernel() -> bool {
    filter::abi() >= filter::ABI_FULL && filter::net_supported() == filter::NET_ALL
}

fn setup(name: &str) -> Setup {
    let dir = std::env::temp_dir().join(format!("filter-broker-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("shims")).unwrap();
    std::fs::write(dir.join("secret"), "hush").unwrap();
    std::fs::write(dir.join("other"), "fine").unwrap();
    let sock = dir.join("broker.sock");
    let policy = dir.join("policy.toml");
    let best_effort = if full_kernel() {
        ""
    } else {
        "best_effort = true\n"
    };
    std::fs::write(
        &policy,
        format!(
            "{best_effort}deny_read = [{:?}]\nunix = [{:?}]\n",
            dir.join("secret").display().to_string(),
            sock.display().to_string()
        ),
    )
    .unwrap();
    let client = env!("CARGO_BIN_EXE_filter-client");
    symlink(client, dir.join("shims/systemd-run")).unwrap();
    symlink(client, dir.join("shims/systemctl")).unwrap();
    symlink(client, dir.join("shims/podman")).unwrap();
    let broker = Command::new(env!("CARGO_BIN_EXE_filter-broker"))
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
        ])
        .args([
            "--filter",
            env!("CARGO_BIN_EXE_filter"),
            "--prefix",
            "filter-test-",
        ])
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !sock.exists() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let shims = dir.join("shims");
    Setup {
        dir,
        broker,
        policy,
        shims,
        sock,
    }
}

/// A bash under the policy, with the shims first on PATH.
fn inside(s: &Setup, script: &str) -> Output {
    let path = format!("{}:{}", s.shims.display(), std::env::var("PATH").unwrap());
    Command::new(env!("CARGO_BIN_EXE_filter"))
        .args([
            "--policy",
            s.policy.to_str().unwrap(),
            "--",
            "bash",
            "-c",
            script,
        ])
        .env("PATH", path)
        .env("FILTER_BROKER", &s.sock)
        .output()
        .unwrap()
}

fn q(p: &Path) -> String {
    format!("'{}'", p.display())
}

#[test]
fn a_command_started_through_systemd_stays_inside_the_policy() {
    if !user_manager() {
        return;
    }
    let s = setup("scope");
    let run = "systemd-run --user --scope -q";
    let ok = inside(&s, &format!("{run} cat {}", q(&s.dir.join("other"))));
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout),
        "fine",
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let denied = inside(&s, &format!("{run} cat {}", q(&s.dir.join("secret"))));
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Permission denied"));
    // Control: the same scope started outside the policy reads the secret.
    let plain = Command::new("systemd-run")
        .args([
            "--user",
            "--scope",
            "-q",
            "cat",
            s.dir.join("secret").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&plain.stdout), "hush");
}

#[test]
fn the_real_systemd_tools_are_out_of_reach_inside_the_policy() {
    if !user_manager() {
        return;
    }
    if filter::abi() < filter::ABI_FULL {
        eprintln!("skipped: this kernel cannot restrict Unix socket connections");
        return;
    }
    let s = setup("direct");
    let out = inside(&s, "/usr/bin/systemd-run --user --scope -q true");
    assert!(
        !out.status.success(),
        "the user manager's sockets are not listed"
    );
}

#[test]
fn refused_requests_are_refused_with_a_reason() {
    if !user_manager() {
        return;
    }
    let s = setup("refuse");
    for script in [
        "systemd-run --user -p ExecStartPre=/bin/true true",
        "systemd-run --user --setenv=LD_PRELOAD=/x.so true",
        "systemctl --user enable anything.service",
        "systemctl --user stop system-daemon.service",
    ] {
        let out = inside(&s, script);
        assert!(!out.status.success(), "{script}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("refused by the Filter broker"),
            "{script}"
        );
    }
}

#[test]
fn a_scope_whose_caller_is_killed_is_killed_too() {
    if !user_manager() {
        return;
    }
    let s = setup("hangup");
    let unit = format!("filter-test-hangup-{}", std::process::id());
    let path = format!("{}:{}", s.shims.display(), std::env::var("PATH").unwrap());
    let mut client = Command::new(s.shims.join("systemd-run"))
        .args([
            "--user",
            "--scope",
            "-q",
            &format!("--unit={unit}"),
            "sleep",
            "60",
        ])
        .env("PATH", path)
        .env("FILTER_BROKER", &s.sock)
        .spawn()
        .unwrap();
    let active = |u: &str| {
        Command::new("systemctl")
            .args(["--user", "is-active", &format!("{u}.scope")])
            .output()
            .unwrap()
    };
    let t = Instant::now();
    while !active(&unit).status.success() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(active(&unit).status.success(), "the scope started");
    client.kill().unwrap();
    let _ = client.wait();
    let t = Instant::now();
    while active(&unit).status.success() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !active(&unit).status.success(),
        "the scope was killed with its caller"
    );
}

#[test]
fn loader_variables_do_not_reach_a_scope() {
    if !user_manager() {
        return;
    }
    let s = setup("env");
    let out = inside(
        &s,
        "LOCALDOMAIN=x KEPT=y systemd-run --user --scope -q sh -c 'echo \"[$LOCALDOMAIN][$KEPT]\"'",
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "[][y]",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_unit_the_broker_started_can_be_stopped_through_it() {
    if !user_manager() {
        return;
    }
    let s = setup("own");
    let unit = format!("own-{}", std::process::id());
    let out = inside(
        &s,
        &format!(
            "systemd-run --user --scope -q --unit={unit} sleep 60 & sleep 1; \
         systemctl --user kill --signal=SIGKILL {unit}.scope; echo rc=$?; wait"
        ),
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("rc=0"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn naming_a_unit_that_exists_neither_starts_nor_claims_it() {
    if !user_manager() {
        return;
    }
    let s = setup("claim");
    // A unit the broker did not start (outside the prefix the test broker is given).
    let victim = format!("victim-{}", std::process::id());
    let started = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            "--collect",
            "-q",
            &format!("--unit={victim}"),
            "sleep",
            "60",
        ])
        .status()
        .unwrap();
    assert!(started.success(), "control: the victim unit starts");
    let out = inside(
        &s,
        &format!(
            "systemd-run --user -q --unit={victim} true; echo run=$?; \
             systemctl --user stop {victim}.service; echo stop=$?"
        ),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    let alive = Command::new("/usr/bin/systemctl")
        .args(["--user", "is-active", "-q", &format!("{victim}.service")])
        .status()
        .unwrap()
        .success();
    let _ = Command::new("/usr/bin/systemctl")
        .args(["--user", "stop", &format!("{victim}.service")])
        .status();
    assert!(err.contains("already exists"), "{err}");
    assert!(
        !text.contains("stop=0"),
        "the existing unit was stoppable: {text} {err}"
    );
    assert!(alive, "the existing unit was stopped");
}

#[test]
fn systemctl_runs_no_pager_the_caller_names() {
    if !user_manager() {
        return;
    }
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: no script(1) to give systemctl a terminal");
        return;
    }
    let s = setup("pager");
    let marker = s.dir.join("pager-ran");
    let pager = s.dir.join("pager.sh");
    std::fs::write(
        &pager,
        format!("#!/bin/sh\ntouch {}\ncat >/dev/null\n", q(&marker)),
    )
    .unwrap();
    std::fs::set_permissions(&pager, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    // script(1) gives the command a terminal, so systemctl would start a pager.
    let out = inside(
        &s,
        &format!(
            "SYSTEMD_PAGER={p} PAGER={p} script -qec 'systemctl --user status' /dev/null",
            p = q(&pager)
        ),
    );
    assert!(
        !marker.exists(),
        "the caller's pager ran outside the policy: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn resource_limits_reach_systemd_as_it_reads_them() {
    if !user_manager() {
        return;
    }
    let s = setup("limits");
    let out = inside(
        &s,
        "systemd-run --user --scope -q -p MemoryMax=1G -p MemorySwapMax=0 --property=RuntimeMaxSec=60 \
         sh -c 'cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max'",
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1073741824",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Through the shim and the real broker (no systemd needed): podman requests are checked
/// against the policy, and an accepted one reaches the real podman, which here fails on an
/// image that does not exist rather than being refused.
#[test]
fn podman_requests_are_checked_against_the_policy_and_forwarded() {
    let s = setup("podman");
    let secret = s.dir.join("secret");
    for (script, why) in [
        (
            format!(
                "podman run --rm --network=none -v {}:/k:ro img true",
                q(&secret)
            ),
            "denies reading",
        ),
        (
            "podman run --rm --network=host img true".to_string(),
            "only none",
        ),
        ("podman exec x true".to_string(), "only podman run"),
        // The policy file is write-denied for every launch, as the launcher denies it.
        (
            format!(
                "podman run --rm --network=none -v {}:/p img true",
                q(&s.policy)
            ),
            "denies writing",
        ),
    ] {
        let out = inside(&s, &script);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{script}");
        assert!(
            err.contains("refused by the Filter broker") && err.contains(why),
            "{script}: {err}"
        );
    }
    // The rest needs a podman that runs here: outside any Filter policy (newuidmap cannot
    // gain its capability under no_new_privs).
    let images = Command::new("/usr/bin/podman")
        .args(["images", "--no-trunc", "--format", "{{.ID}}"])
        .output();
    let Some(listing) = images.ok().filter(|o| o.status.success()) else {
        assert!(
            std::env::var_os("FILTER_REQUIRE_SYSTEMD").is_none(),
            "podman cannot run here, and FILTER_REQUIRE_SYSTEMD is set"
        );
        eprintln!("skipped the forwarding half: podman cannot run here");
        return;
    };
    let out = inside(
        &s,
        "podman run --rm --network=none filter-test-no-such-image true",
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not on this machine"),
        "a missing image: {err}"
    );
    for transport in [
        "oci-archive:/tmp/x.tar",
        "tarball:x",
        "containers-storage:x",
    ] {
        let out = inside(
            &s,
            &format!("podman run --rm --network=none {transport} true"),
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("refused by the Filter broker"),
            "{transport}: {err}"
        );
    }
    let listing = String::from_utf8_lossy(&listing.stdout);
    let Some(id) = listing
        .lines()
        .next()
        .map(|l| l.trim_start_matches("sha256:"))
    else {
        eprintln!("skipped forwarding a local image: none on this machine");
        return;
    };
    // A local image reaches the real podman by its ID; the command does not exist in it,
    // so podman fails, but not by refusal.
    let out = inside(
        &s,
        &format!(
            "podman run --rm --network=none -v {}:/k:ro {} /filter-test-no-such-command",
            q(&s.dir.join("other")),
            &id[..12]
        ),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(!err.contains("refused by the Filter broker"), "{err}");
}
