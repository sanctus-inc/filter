// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! `systemd-run`, `systemctl` and `podman` inside the policy: install this binary under those names in
//! a directory ahead of the real ones on the restricted session's `PATH`. It forwards the
//! arguments, working directory, environment and standard streams to the broker
//! (`FILTER_BROKER`, default `$XDG_RUNTIME_DIR/filter-broker/broker.sock`, the socket folder the README installs) and exits with the
//! command's code, or 1 with the broker's reason when refused.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::exit;

use filter::wire::{Request, read_reply, send};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let tool = Path::new(&args[0])
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    if !["systemd-run", "systemctl", "podman"].contains(&tool.as_str()) {
        eprintln!("filter-client: install me as systemd-run, systemctl or podman, not {tool}");
        exit(1);
    }
    let sock = std::env::var("FILTER_BROKER").unwrap_or_else(|_| {
        format!(
            "{}/filter-broker/broker.sock",
            std::env::var("XDG_RUNTIME_DIR").unwrap_or_default()
        )
    });
    let stream = UnixStream::connect(&sock).unwrap_or_else(|e| {
        eprintln!("{tool}: the Filter broker at {sock} is not reachable: {e}");
        exit(1)
    });
    let req = Request {
        tool: tool.clone(),
        argv: args[1..].to_vec(),
        cwd: std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or("/".into()),
        env: std::env::vars().collect(),
    };
    if let Err(e) = send(&stream, &req, [0, 1, 2]) {
        eprintln!("{tool}: sending to the Filter broker: {e}");
        exit(1);
    }
    match read_reply(&stream) {
        Ok(r) => {
            if let Some(why) = r.refused {
                eprintln!("{tool}: refused by the Filter broker: {why}");
                exit(1);
            }
            exit(r.code.unwrap_or(1))
        }
        Err(e) => {
            eprintln!("{tool}: no reply from the Filter broker: {e}");
            exit(1)
        }
    }
}
