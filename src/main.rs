// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! `filter --policy FILE -- PROGRAM [ARGS...]`: run PROGRAM inside the policy's Landlock
//! domain (see lib.rs). The launcher's own executable and the policy file are always
//! write-denied, so nothing running under the policy can change what the next launch
//! applies. Any failure refuses to run the program and exits 126.

use std::collections::BTreeSet;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, exit};

use filter::{Policy, list_fs, normalize, restrict, rules};

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("filter: refusing to run: {msg}");
    exit(126)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (policy_path, program) = match args.as_slice() {
        [_, flag, path, sep, prog @ ..]
            if flag == "--policy" && sep == "--" && !prog.is_empty() =>
        {
            (path.clone(), prog.to_vec())
        }
        _ => fail("usage: filter --policy FILE -- PROGRAM [ARGS...]"),
    };
    let text = std::fs::read_to_string(&policy_path)
        .unwrap_or_else(|e| fail(format!("policy {policy_path}: {e}")));
    let policy: Policy = toml::from_str(&text).unwrap_or_else(|e| fail(format!("policy: {e}")));
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| fail("HOME is not set")));

    let deny_read: BTreeSet<PathBuf> = policy
        .deny_read
        .iter()
        .map(|p| normalize(p, &home))
        .collect();
    let mut deny_write: BTreeSet<PathBuf> = policy
        .deny_write
        .iter()
        .map(|p| normalize(p, &home))
        .collect();
    let me = std::env::current_exe().unwrap_or_else(|e| fail(format!("own path: {e}")));
    deny_write.insert(normalize(
        me.to_str().unwrap_or_else(|| fail("own path is not UTF-8")),
        &home,
    ));
    deny_write.insert(normalize(&policy_path, &home));
    let unix: Vec<PathBuf> = policy.unix.iter().map(|p| normalize(p, &home)).collect();

    let granted = rules(&deny_read, &deny_write, &unix, &list_fs).unwrap_or_else(|e| fail(e));
    restrict(&granted, &policy).unwrap_or_else(|e| fail(e));
    let err = Command::new(&program[0]).args(&program[1..]).exec();
    fail(format!("{}: {err}", program[0]))
}
