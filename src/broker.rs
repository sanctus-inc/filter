// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! What the broker accepts (pure; the server is src/bin/filter-broker.rs).
//!
//! A process under the policy cannot reach systemd, so `systemd-run` and `systemctl` on its
//! `PATH` are a client that forwards them here. `systemd-run` is accepted with the options
//! callers use and properties that only limit resources, and its command is run inside
//! Filter with the broker's policy, so whatever the restricted process starts through
//! systemd stays restricted. `systemctl` read verbs pass; stop, kill and reset-failed only
//! for units the broker started or whose names begin with a configured prefix.
//!
//! The tools run outside the policy, so nothing the caller controls may make them run a
//! program: `systemctl` always gets `--no-pager` (a pager given the caller's terminal takes
//! commands, `less` runs `!cmd`), and only `systemd-run` receives the caller's environment
//! (`client_env`), which its command needs and which reaches that command inside Filter.
//! Unit names are limited to systemd's own characters, so a name cannot be a pattern that
//! `systemctl stop` would expand to other units.

use std::collections::BTreeSet;

/// Options that take their value as the next argument when not written with `=`.
const VALUE_OPTS: &[&str] = &[
    "-p",
    "--property",
    "-E",
    "--setenv",
    "-u",
    "--unit",
    "--description",
    "--working-directory",
    "--nice",
];
const FLAGS: &[&str] = &[
    "--user",
    "--scope",
    "-q",
    "--quiet",
    "--collect",
    "-G",
    "--no-block",
    "--wait",
    "--same-dir",
    "-d",
    "--expand-environment=no",
    "--expand-environment=yes",
];
/// Unit properties a caller may set: resource limits and timeouts. Anything that names a
/// program (ExecStartPre=, ExecStopPost=) or changes identity (User=) is refused.
const PROPERTIES: &[&str] = &[
    "MemoryMax",
    "MemoryHigh",
    "MemorySwapMax",
    "OOMPolicy",
    "RuntimeMaxSec",
    "TimeoutStopSec",
    "CPUWeight",
    "CPUQuota",
    "IOWeight",
    "TasksMax",
];
/// Variables the dynamic loader or the C library act on before `main`: set on the
/// launcher, they would run code before the policy is applied (glibc's own list for
/// set-user-ID programs, plus GLIBC_TUNABLES).
const LOADER_VARS: &[&str] = &[
    "GCONV_PATH",
    "GETCONF_DIR",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
];

pub fn loader_var(name: &str) -> bool {
    name.starts_with("LD_") || LOADER_VARS.contains(&name)
}

/// Whether a tool run for a caller gets the caller's environment. `systemd-run --scope`
/// runs its command with it, inside Filter; `systemctl` and `podman` run outside the
/// policy and act on variables that name programs (`SYSTEMD_PAGER`, `CONTAINERS_CONF`,
/// `PATH`), so they get the broker's own.
pub fn client_env(tool: &str) -> bool {
    tool == "systemd-run"
}

/// A unit name as systemd writes them: letters, digits and `:_.-@`, at most 255 bytes.
/// Excludes the glob characters `*?[]` and the escape `\`.
pub fn valid_unit(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_.-@".contains(&b))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Run {
    /// The options, `--unit` included (the broker names an unnamed unit).
    pub options: Vec<String>,
    pub unit: String,
    pub scope: bool,
    pub command: Vec<String>,
}

fn opt_value<'a>(
    arg: &'a str,
    rest: &mut impl Iterator<Item = &'a String>,
) -> Result<(String, String), String> {
    if let Some((k, v)) = arg.split_once('=') {
        return Ok((k.to_string(), v.to_string()));
    }
    let v = rest.next().ok_or(format!("{arg} needs a value"))?;
    Ok((arg.to_string(), v.clone()))
}

/// Check a `systemd-run` argument list; `fresh` names a unit the caller left unnamed.
pub fn check_run(argv: &[String], fresh: &str) -> Result<Run, String> {
    let mut options = Vec::new();
    let (mut user, mut scope, mut unit) = (false, false, None);
    let mut it = argv.iter();
    let mut command = Vec::new();
    while let Some(a) = it.next() {
        if a == "--" {
            command = it.cloned().collect();
            break;
        }
        if !a.starts_with('-') {
            command = std::iter::once(a.clone()).chain(it.cloned()).collect();
            break;
        }
        if FLAGS.contains(&a.as_str()) {
            user |= a == "--user";
            scope |= a == "--scope";
            options.push(a.clone());
            continue;
        }
        let name = a.split_once('=').map_or(a.as_str(), |(k, _)| k);
        if !VALUE_OPTS.contains(&name) {
            return Err(format!("option {a} is not accepted"));
        }
        let (k, v) = opt_value(a, &mut it)?;
        match k.as_str() {
            "-p" | "--property" => {
                let prop = v.split_once('=').map_or(v.as_str(), |(p, _)| p);
                if !PROPERTIES.contains(&prop) {
                    return Err(format!("property {prop} is not accepted"));
                }
            }
            "-E" | "--setenv" => {
                let var = v.split_once('=').map_or(v.as_str(), |(n, _)| n);
                if loader_var(var) {
                    return Err(format!("variable {var} is not accepted"));
                }
            }
            "-u" | "--unit" => {
                if !valid_unit(&v) {
                    return Err(format!("unit name {v:?} is not accepted"));
                }
                unit = Some(v.clone());
                continue; // re-added below with its suffix
            }
            _ => {}
        }
        // A short option takes its value as the next argument: systemd-run reads
        // "-p=MemoryMax=4G" as the assignment "=MemoryMax=4G" and refuses it.
        if k.starts_with("--") {
            options.push(format!("{k}={v}"));
        } else {
            options.extend([k, v]);
        }
    }
    if !user {
        return Err("only --user units are accepted".into());
    }
    if command.is_empty() {
        return Err("no command".into());
    }
    let suffix = if scope { ".scope" } else { ".service" };
    let mut unit = unit.unwrap_or_else(|| fresh.to_string());
    if !unit.ends_with(suffix) {
        unit.push_str(suffix);
    }
    options.push(format!("--unit={unit}"));
    Ok(Run {
        options,
        unit,
        scope,
        command,
    })
}

/// The real `systemd-run` arguments: the checked options, then the command inside Filter.
pub fn wrapped(run: &Run, filter: &str, policy: &str) -> Vec<String> {
    let mut v = run.options.clone();
    v.extend([
        "--".into(),
        filter.into(),
        "--policy".into(),
        policy.into(),
        "--".into(),
    ]);
    v.extend(run.command.iter().cloned());
    v
}

const READ_VERBS: &[&str] = &[
    "is-active",
    "is-failed",
    "status",
    "show",
    "list-units",
    "list-timers",
    "cat",
    "is-enabled",
];
const CONTROL_VERBS: &[&str] = &["stop", "kill", "reset-failed"];
const CTL_FLAGS: &[&str] = &[
    "--user",
    "--no-pager",
    "-q",
    "--quiet",
    "--value",
    "-a",
    "--all",
    "--plain",
    "--no-legend",
    "-l",
    "--full",
];
const CTL_VALUE_OPTS: &[&str] = &[
    "-s",
    "--signal",
    "-p",
    "--property",
    "--state",
    "-t",
    "--type",
    "-n",
    "--lines",
    "-o",
    "--output",
    "--kill-whom",
];

/// Check a `systemctl` argument list against the units the broker may control. Returns the
/// arguments for the real systemctl, `--no-pager` first.
pub fn check_ctl(
    argv: &[String],
    started: &BTreeSet<String>,
    prefixes: &[String],
) -> Result<Vec<String>, String> {
    let (mut user, mut words) = (false, Vec::new());
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if !a.starts_with('-') {
            words.push(a.clone());
        } else if CTL_FLAGS.contains(&a.as_str()) {
            user |= a == "--user";
        } else {
            let name = a.split_once('=').map_or(a.as_str(), |(k, _)| k);
            if !CTL_VALUE_OPTS.contains(&name) {
                return Err(format!("option {a} is not accepted"));
            }
            if !a.contains('=') {
                it.next().ok_or(format!("{a} needs a value"))?;
            }
        }
    }
    if !user {
        return Err("only --user is accepted".into());
    }
    let Some((verb, units)) = words.split_first() else {
        return Err("no verb".into());
    };
    let out = || {
        std::iter::once("--no-pager".to_string())
            .chain(argv.iter().cloned())
            .collect()
    };
    if READ_VERBS.contains(&verb.as_str()) {
        return Ok(out());
    }
    if !CONTROL_VERBS.contains(&verb.as_str()) {
        return Err(format!("{verb} is not accepted"));
    }
    if units.is_empty() {
        return Err(format!("{verb} needs the units named"));
    }
    for u in units {
        let named = |n: &str| started.contains(n) || started.contains(&format!("{n}.service"));
        // A pattern can only match names it starts with, so one after a prefix stays
        // within the prefix; anywhere else it could match any unit.
        if prefixes
            .iter()
            .any(|p| !p.is_empty() && u.starts_with(p.as_str()))
        {
            continue;
        }
        // A pattern is never in `started`: check_run records only valid unit names.
        if !named(u) {
            return Err(format!("{u} was not started through the broker"));
        }
    }
    Ok(out())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn mutate_scope_is_accepted_and_wrapped() {
        let argv = s(&[
            "--user",
            "--scope",
            "-q",
            "--collect",
            "--expand-environment=no",
            "--unit=mutate-1",
            "-p",
            "MemoryMax=4G",
            "-p",
            "MemorySwapMax=0",
            "--",
            "sh",
            "-c",
            "x",
        ]);
        let run = check_run(&argv, "fresh").unwrap();
        assert!(run.scope);
        assert_eq!(run.unit, "mutate-1.scope");
        let w = wrapped(&run, "/f", "/p.toml");
        let at = w.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &w[at..],
            &s(&["--", "/f", "--policy", "/p.toml", "--", "sh", "-c", "x"])
        );
        let p = w.iter().position(|a| a == "-p").unwrap();
        assert_eq!(w[p + 1], "MemoryMax=4G");
        assert!(!w.iter().any(|a| a.starts_with("-p=")));
    }

    #[test]
    fn a_job_service_is_accepted_and_named() {
        let argv = s(&[
            "--user",
            "--unit=job-7.service",
            "--collect",
            "--quiet",
            "--description=job x",
            "--setenv=PYTHONPATH=/src",
            "python",
            "-m",
            "m",
        ]);
        let run = check_run(&argv, "fresh").unwrap();
        assert_eq!(run.unit, "job-7.service");
        assert_eq!(run.command, s(&["python", "-m", "m"]));
    }

    #[test]
    fn an_unnamed_unit_gets_the_fresh_name() {
        let run = check_run(&s(&["--user", "--scope", "true"]), "filter-9").unwrap();
        assert_eq!(run.unit, "filter-9.scope");
    }

    #[test]
    fn a_property_that_runs_a_program_is_refused() {
        for p in ["ExecStartPre=/bin/sh", "ExecStopPost=/bin/sh", "User=root"] {
            assert!(
                check_run(&s(&["--user", "-p", p, "true"]), "f").is_err(),
                "{p}"
            );
        }
    }

    #[test]
    fn a_loader_variable_is_refused() {
        for v in ["LD_PRELOAD=/x.so", "GLIBC_TUNABLES=x", "LD_LIBRARY_PATH=/x"] {
            assert!(check_run(&s(&["--user", &format!("--setenv={v}"), "true"]), "f").is_err());
        }
        assert!(check_run(&s(&["--user", "--setenv=LDX=1", "true"]), "f").is_ok());
    }

    #[test]
    fn system_units_and_unknown_options_are_refused() {
        assert!(check_run(&s(&["--scope", "true"]), "f").is_err());
        assert!(check_run(&s(&["--user", "--pty", "true"]), "f").is_err());
        assert!(check_run(&s(&["--user", "--uid=0", "true"]), "f").is_err());
    }

    #[test]
    fn a_unit_name_that_is_a_pattern_or_odd_is_refused() {
        for bad in [
            "*",
            "*.service",
            "job-?",
            "a[b]",
            "x\\x2d",
            "-p",
            "",
            "a b",
            "a/b",
        ] {
            assert!(
                check_run(&s(&["--user", &format!("--unit={bad}"), "true"]), "f").is_err(),
                "{bad:?}"
            );
        }
        for good in ["mutate-1", "job-7.service", "a@b:c_d.e"] {
            assert!(check_run(&s(&["--user", "--unit", good, "true"]), "f").is_ok());
        }
    }

    #[test]
    fn systemctl_patterns_are_refused_except_after_a_prefix() {
        let started: BTreeSet<String> = ["mutate-1.scope".to_string()].into();
        let pre = vec!["job-".to_string()];
        for bad in ["*", "*.service", "mutate-*", "mutate-1.scop?"] {
            assert!(
                check_ctl(&s(&["--user", "stop", bad]), &started, &pre).is_err(),
                "{bad}"
            );
        }
        assert!(check_ctl(&s(&["--user", "stop", "job-*"]), &started, &pre).is_ok());
    }

    #[test]
    fn systemctl_never_starts_a_pager() {
        let started = BTreeSet::new();
        let argv = check_ctl(&s(&["--user", "status", "x.service"]), &started, &[]).unwrap();
        assert_eq!(argv[0], "--no-pager");
        assert_eq!(&argv[1..], &s(&["--user", "status", "x.service"]));
    }

    #[test]
    fn only_systemd_run_gets_the_callers_environment() {
        assert!(client_env("systemd-run"));
        assert!(!client_env("systemctl"));
        assert!(!client_env("podman"));
    }

    #[test]
    fn systemctl_reads_pass_and_control_needs_a_known_unit() {
        let started: BTreeSet<String> = ["mutate-1.scope".to_string()].into();
        let pre = vec!["job-".to_string()];
        assert!(
            check_ctl(
                &s(&["--user", "is-active", "anything.service"]),
                &started,
                &pre
            )
            .is_ok()
        );
        assert!(
            check_ctl(
                &s(&["--user", "kill", "--signal=SIGKILL", "mutate-1.scope"]),
                &started,
                &pre
            )
            .is_ok()
        );
        assert!(check_ctl(&s(&["--user", "stop", "job-3.service"]), &started, &pre).is_ok());
        assert!(
            check_ctl(
                &s(&["--user", "stop", "system-daemon.service"]),
                &started,
                &pre
            )
            .is_err()
        );
        for verb in [
            "enable",
            "daemon-reload",
            "edit",
            "set-property",
            "start",
            "restart",
        ] {
            assert!(
                check_ctl(&s(&["--user", verb, "mutate-1.scope"]), &started, &pre).is_err(),
                "{verb}"
            );
        }
        assert!(
            check_ctl(&s(&["is-active", "x"]), &started, &pre).is_err(),
            "system manager"
        );
    }
}
