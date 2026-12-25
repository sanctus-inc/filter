// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! `filter-broker --socket PATH --policy FILE --filter PATH [--prefix NAME]...`: run outside
//! the policy, as the same user, and start what restricted processes ask of systemd, with
//! every command wrapped in Filter (src/broker.rs decides what is accepted), and the
//! offline `podman run` they cannot start themselves (src/podman.rs decides what is
//! accepted; podman runs outside Filter, confined by its own namespaces and the checked
//! mounts). Refuses any
//! peer that is not the same user.
//!
//! The units it starts are remembered in memory only, for `systemctl stop` and `kill`
//! later: a file would be writable by the restricted processes the record is meant to
//! constrain, unless every policy denied it. A restarted broker therefore controls only
//! units under a `--prefix`. A unit name that already exists is refused, so a caller cannot
//! have another unit recorded as its own by naming it; a service that fails to start is
//! forgotten.
//!
//! A scope runs while the client waits; if the client disconnects first (its caller's
//! timeout killed it), the broker kills the scope, as killing the real `systemd-run
//! --scope` would have killed the command.

use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio, exit};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use filter::broker::{check_ctl, check_run, client_env, loader_var, wrapped};
use filter::podman::{check_podman, parse_images, resolve_image};
use filter::wire::{Reply, receive, reply};
use filter::{Policy, normalize};

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const PODMAN: &str = "/usr/bin/podman";

struct Config {
    policy: String,
    filter: String,
    prefixes: Vec<String>,
    started: Mutex<BTreeSet<String>>,
    count: AtomicU64,
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("filter-broker: {msg}");
    exit(1)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut socket, mut policy, mut filter, mut prefixes) = (None, None, None, Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let v = it
            .next()
            .unwrap_or_else(|| fail(format!("{a} needs a value")));
        match a.as_str() {
            "--socket" => socket = Some(v),
            "--policy" => policy = Some(v),
            "--filter" => filter = Some(v),
            "--prefix" if v.is_empty() => {
                fail("--prefix may not be empty: it would match every unit")
            }
            "--prefix" => prefixes.push(v),
            _ => fail(format!("unknown option {a}")),
        }
    }
    let usage = "usage: filter-broker --socket PATH --policy FILE --filter PATH [--prefix NAME]...";
    let (socket, policy, filter) = match (socket, policy, filter) {
        (Some(s), Some(p), Some(f)) => (s, p, f),
        _ => fail(usage),
    };
    let cfg = Arc::new(Config {
        policy,
        filter,
        prefixes,
        started: Mutex::new(BTreeSet::new()),
        count: AtomicU64::new(0),
    });
    // The socket's folder is kept: a policy names the folder, which outlives the socket a
    // restarted broker makes (a rule on the socket file would not cover the new one).
    if let Some(dir) = std::path::Path::new(&socket).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap_or_else(|e| fail(format!("{socket}: {e}")));
    let me = unsafe { libc::getuid() };
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        if peer_uid(&conn) != Some(me) {
            continue;
        }
        let cfg = cfg.clone();
        std::thread::spawn(move || serve(conn, &cfg));
    }
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut len,
        )
    };
    (r == 0).then_some(cred.uid)
}

fn serve(conn: UnixStream, cfg: &Config) {
    let Ok((req, [stdin, stdout, stderr])) = receive(&conn) else {
        return;
    };
    let env: Option<Vec<(String, String)>> = client_env(&req.tool).then(|| {
        req.env
            .into_iter()
            .filter(|(k, _)| !loader_var(k))
            .collect()
    });
    let refused = |why: String| {
        let _ = reply(
            &conn,
            &Reply {
                code: None,
                refused: Some(why),
            },
        );
    };
    // What to stop when the caller disconnects first: a scope by name, a container by pid.
    // `service` is a service unit to forget if systemd-run fails to start it.
    let mut service = None;
    let (program, argv, unit, proxy_stop) = match req.tool.as_str() {
        "systemd-run" => {
            let fresh = format!(
                "filter-{}-{}",
                std::process::id(),
                cfg.count.fetch_add(1, Ordering::Relaxed)
            );
            match check_run(&req.argv, &fresh) {
                Ok(run) => {
                    let unit = run.unit.clone();
                    if let Err(why) = claim(cfg, &unit) {
                        return refused(why);
                    }
                    if !run.scope {
                        service = Some(unit.clone());
                    }
                    (
                        SYSTEMD_RUN,
                        wrapped(&run, &cfg.filter, &cfg.policy),
                        run.scope.then_some(unit),
                        false,
                    )
                }
                Err(why) => return refused(why),
            }
        }
        "systemctl" => {
            let started = cfg.started.lock().unwrap().clone();
            match check_ctl(&req.argv, &started, &cfg.prefixes) {
                Ok(argv) => (SYSTEMCTL, argv, None, false),
                Err(why) => return refused(why),
            }
        }
        "podman" => {
            let checked = deny_lists(cfg)
                .and_then(|(r, w)| check_podman(&req.argv, std::path::Path::new(&req.cwd), &r, &w));
            match checked.and_then(|c| {
                let mut argv = c.argv;
                argv[c.image] = resolve_image(&argv[c.image], &local_images()?)?;
                Ok(argv)
            }) {
                Ok(argv) => (PODMAN, argv, None, true),
                Err(why) => return refused(why),
            }
        }
        other => return refused(format!("unknown tool {other}")),
    };
    let mut cmd = Command::new(program);
    cmd.args(&argv).current_dir(&req.cwd);
    // Without the caller's environment a tool inherits the broker's (`client_env`).
    if let Some(env) = &env {
        cmd.env_clear().envs(env.iter().cloned());
        for k in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v); // the broker's, so the real tools find the user manager
            }
        }
    }
    cmd.stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return refused(format!("{program}: {e}")),
    };
    if unit.is_some() || proxy_stop {
        // Watch the connection: the client sends nothing more, so a read returns only when
        // it disconnects.
        let watch = conn.try_clone().ok();
        let pid = child.id();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1];
            if let Some(mut w) = watch {
                let _ = w.read(&mut buf);
            }
            if unsafe { libc::kill(pid as i32, 0) } == 0 {
                match &unit {
                    Some(unit) => {
                        let _ = Command::new(SYSTEMCTL)
                            .args(["--user", "kill", "--signal=SIGKILL", unit])
                            .status();
                    }
                    // podman run passes the signal to the container and removes it (--rm).
                    None => unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    },
                }
            }
        });
    }
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    if let Some(unit) = service.filter(|_| code != 0) {
        cfg.started.lock().unwrap().remove(&unit);
    }
    let _ = reply(
        &conn,
        &Reply {
            code: Some(code),
            refused: None,
        },
    );
}

/// The images in local storage, as (ID, name) pairs (`parse_images`).
fn local_images() -> Result<Vec<(String, String)>, String> {
    let out = Command::new(PODMAN)
        .args([
            "images",
            "--no-trunc",
            "--format",
            "{{.ID}} {{.Repository}}:{{.Tag}}",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("{PODMAN}: {e}"))?;
    if !out.status.success() {
        return Err("podman could not list the local images".into());
    }
    Ok(parse_images(&String::from_utf8_lossy(&out.stdout)))
}

/// The policy's deny lists as the launcher applies them, read afresh for each request so
/// an edited policy takes effect without a restart. The launcher and the policy file are
/// write-denied as filter's main.rs denies them.
fn deny_lists(cfg: &Config) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let text = std::fs::read_to_string(&cfg.policy).map_err(|e| format!("policy: {e}"))?;
    let policy: Policy = toml::from_str(&text).map_err(|e| format!("policy: {e}"))?;
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?);
    let norm = |v: &[String]| v.iter().map(|p| normalize(p, &home)).collect::<Vec<_>>();
    let mut deny_write = norm(&policy.deny_write);
    deny_write.extend([normalize(&cfg.filter, &home), normalize(&cfg.policy, &home)]);
    Ok((norm(&policy.deny_read), deny_write))
}

/// Record `unit` as the caller's, refusing a name systemd already knows: otherwise naming
/// an existing unit (the broker's own, or any service) would make it stoppable through the
/// broker even though `systemd-run` then fails.
fn claim(cfg: &Config, unit: &str) -> Result<(), String> {
    let mut started = cfg.started.lock().unwrap();
    let state = Command::new(SYSTEMCTL)
        .args([
            "--user",
            "show",
            "--property=LoadState",
            "--value",
            "--",
            unit,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("{SYSTEMCTL}: {e}"))?;
    // Anything but a clear "not-found", a manager that cannot answer included, is refused.
    let load = String::from_utf8_lossy(&state.stdout);
    if !state.status.success() || load.trim() != "not-found" {
        return Err(format!(
            "unit {unit} already exists (LoadState {})",
            load.trim()
        ));
    }
    started.insert(unit.to_string());
    Ok(())
}
