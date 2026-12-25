// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

//! What the broker accepts for `podman` (pure; the server is src/bin/filter-broker.rs).
//!
//! Rootless podman cannot start under a Landlock policy: Landlock needs no_new_privs, which
//! stops `newuidmap` from using its file capability, and a Landlock domain may not change
//! its mounts. So a restricted process asks the broker, which runs the real podman outside
//! the policy. What keeps that safe is the shape accepted here: `podman run` only, with no
//! network, no added privileges, images already on the machine (`--pull=never` is
//! forced), and bind mounts that reach nothing the policy denies - a read-only mount may
//! not hold or lie under a `deny_read` path, a writable one not a `deny_read` or
//! `deny_write` path. The container therefore reads and writes less than its caller could,
//! and reaches no network at all. Every option not listed is refused.

use std::path::{Path, PathBuf};

const FLAGS: &[&str] = &[
    "--rm",
    "-i",
    "--interactive",
    "--read-only",
    "--init",
    "-q",
    "--quiet",
];
/// Options that take a value, written `--opt=value` or as the next argument.
const VALUE_OPTS: &[&str] = &[
    "-v",
    "--volume",
    "-w",
    "--workdir",
    "-e",
    "--env",
    "-m",
    "--memory",
    "--memory-swap",
    "--cpus",
    "--entrypoint",
    "-u",
    "--user",
    "--tmpfs",
    "--network",
    "--net",
    "--pull",
    "--log-driver",
];
/// Bind-mount options a volume may carry; `ro` makes it read-only.
const MOUNT_OPTS: &[&str] = &["ro", "rw", "z", "Z"];
/// Image references that read from the host's files instead of local storage.
const FILE_TRANSPORTS: &[&str] = &[
    "oci:",
    "oci-archive:",
    "docker-archive:",
    "dir:",
    "docker-daemon:",
];

fn within(a: &Path, b: &Path) -> bool {
    a.starts_with(b)
}

/// Refuse `src` when it is, holds, or lies under any path in `denied`.
fn clear_of(src: &Path, denied: &[PathBuf], what: &str) -> Result<(), String> {
    match denied.iter().find(|d| within(src, d) || within(d, src)) {
        Some(d) => Err(format!(
            "volume {} reaches {}, which the policy denies {what}",
            src.display(),
            d.display()
        )),
        None => Ok(()),
    }
}

fn check_volume(
    spec: &str,
    cwd: &Path,
    deny_read: &[PathBuf],
    deny_write: &[PathBuf],
) -> Result<String, String> {
    let mut parts = spec.splitn(3, ':');
    let (src, dst) = match (parts.next(), parts.next()) {
        (Some(s), Some(d)) if !s.is_empty() && d.starts_with('/') => (s, d),
        _ => return Err(format!("volume {spec} is not SOURCE:/DEST[:OPTIONS]")),
    };
    let opts: Vec<&str> = parts.next().map_or(vec![], |o| o.split(',').collect());
    if let Some(o) = opts.iter().find(|o| !MOUNT_OPTS.contains(o)) {
        return Err(format!("volume option {o} is not accepted"));
    }
    if !(src.starts_with('/') || src.starts_with('.')) {
        return Err(format!(
            "named volume {src} is not accepted, only host paths"
        ));
    }
    // Resolved as podman will see it, symbolic links included, so a link cannot point a
    // harmless-looking name into a denied folder.
    let real =
        std::fs::canonicalize(cwd.join(src)).map_err(|e| format!("volume source {src}: {e}"))?;
    clear_of(&real, deny_read, "reading")?;
    if !opts.contains(&"ro") {
        clear_of(&real, deny_write, "writing")?;
    }
    let mut out = format!("{}:{dst}", real.display());
    if !opts.is_empty() {
        out.push(':');
        out.push_str(&opts.join(","));
    }
    Ok(out)
}

/// Check a `podman` argument list run from `cwd`; the deny lists are normalized paths.
/// Returns the arguments for the real podman.
pub fn check_podman(
    argv: &[String],
    cwd: &Path,
    deny_read: &[PathBuf],
    deny_write: &[PathBuf],
) -> Result<Vec<String>, String> {
    let mut it = argv.iter();
    if it.next().map(String::as_str) != Some("run") {
        return Err("only podman run is accepted".into());
    }
    let mut out = vec!["run".to_string(), "--pull=never".to_string()];
    let (mut rm, mut offline) = (false, false);
    let mut image = None;
    while let Some(a) = it.next() {
        if !a.starts_with('-') {
            image = Some(a.clone());
            break;
        }
        if FLAGS.contains(&a.as_str()) {
            rm |= a == "--rm";
            out.push(a.clone());
            continue;
        }
        let name = a.split_once('=').map_or(a.as_str(), |(k, _)| k);
        if !VALUE_OPTS.contains(&name) {
            return Err(format!("option {a} is not accepted"));
        }
        let v = match a.split_once('=') {
            Some((_, v)) => v.to_string(),
            None => it.next().ok_or(format!("{a} needs a value"))?.clone(),
        };
        let v = match name {
            "-v" | "--volume" => check_volume(&v, cwd, deny_read, deny_write)?,
            "--network" | "--net" if v == "none" => {
                offline = true;
                v
            }
            "--network" | "--net" => return Err(format!("network {v} is not accepted, only none")),
            "--pull" if v == "never" => continue, // already forced
            "--pull" => return Err(format!("--pull={v} is not accepted: images must be local")),
            "--log-driver" if v == "none" => v,
            "--log-driver" => return Err(format!("log driver {v} is not accepted, only none")),
            _ => v,
        };
        // A short option takes its value as the next argument, as in broker.rs.
        if name.starts_with("--") {
            out.push(format!("{name}={v}"));
        } else {
            out.extend([name.to_string(), v]);
        }
    }
    if !rm {
        return Err("--rm is required".into());
    }
    if !offline {
        return Err("--network=none is required".into());
    }
    let image = image.ok_or("no image")?;
    if let Some(t) = FILE_TRANSPORTS.iter().find(|t| image.starts_with(*t)) {
        return Err(format!("image transport {t} is not accepted"));
    }
    out.push(image);
    out.extend(it.cloned());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs {
        root: PathBuf,
    }
    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// root/{data,data/sub,secret,secret/inner,ro-only}, plus root/link -> root/secret.
    fn dirs(name: &str) -> Dirs {
        let root =
            std::env::temp_dir().join(format!("filter-podman-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["data/sub", "secret/inner", "ro-only"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("secret"), root.join("link")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        Dirs { root }
    }

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn check(d: &Dirs, s: &str) -> Result<Vec<String>, String> {
        let s = s.replace("ROOT", &d.root.display().to_string());
        check_podman(
            &args(&s),
            &d.root,
            &[d.root.join("secret")],
            &[d.root.join("ro-only")],
        )
    }

    #[test]
    fn an_offline_run_with_a_read_only_mount_is_accepted_and_kept_local() {
        let d = dirs("ok");
        let out = check(
            &d,
            "run --rm --network=none --log-driver=none --volume ROOT/data:/k:ro,Z -w / img:1 /k/ace -g x",
        )
        .unwrap();
        let root = d.root.display();
        assert_eq!(
            out,
            args(&format!(
                "run --pull=never --rm --network=none --log-driver=none \
                 --volume={root}/data:/k:ro,Z -w / img:1 /k/ace -g x"
            ))
        );
    }

    #[test]
    fn a_value_may_follow_its_option_as_the_next_argument() {
        let d = dirs("next");
        let out = check(&d, "run --rm --network none -v ROOT/data:/k img").unwrap();
        assert!(out.contains(&"--network=none".to_string()));
        assert!(out.contains(&format!("{}/data:/k", d.root.display())));
    }

    #[test]
    fn a_relative_source_resolves_against_the_working_directory() {
        let d = dirs("rel");
        let out = check(&d, "run --rm --network=none -v ./data/sub:/k:ro img").unwrap();
        assert!(out.contains(&format!("{}/data/sub:/k:ro", d.root.display())));
    }

    #[test]
    fn writable_mounts_outside_the_deny_lists_are_accepted() {
        let d = dirs("rw");
        assert!(check(&d, "run --rm --network=none -v ROOT/data:/out:Z img").is_ok());
        assert!(check(&d, "run --rm --network=none -v ROOT/ro-only:/k:ro img").is_ok());
    }

    #[test]
    fn mounts_reaching_denied_paths_are_refused() {
        let d = dirs("deny");
        for (spec, why) in [
            ("ROOT/secret:/k:ro", "the denied folder itself"),
            ("ROOT/secret/inner:/k:ro", "a folder inside a denied folder"),
            ("ROOT:/k:ro", "a parent of a denied folder"),
            ("ROOT/link:/k:ro", "a link into a denied folder"),
            ("ROOT/ro-only:/k", "a write-denied folder, writable"),
            ("ROOT:/k", "a parent of a write-denied folder, writable"),
        ] {
            let r = check(&d, &format!("run --rm --network=none -v {spec} img"));
            assert!(r.is_err(), "accepted {why}");
        }
    }

    #[test]
    fn a_denied_path_inside_a_mounted_folder_is_found_when_nested_deeper() {
        let d = dirs("nested");
        let r = check_podman(
            &args(&format!(
                "run --rm --network=none -v {}:/k:ro img",
                d.root.join("data").display()
            )),
            &d.root,
            &[d.root.join("data/sub")],
            &[],
        );
        assert!(r.is_err());
    }

    #[test]
    fn a_network_other_than_none_is_refused_and_none_is_required() {
        let d = dirs("net");
        assert!(check(&d, "run --rm img").is_err());
        assert!(check(&d, "run --rm --network=host img").is_err());
        assert!(check(&d, "run --rm --net=slirp4netns img").is_err());
        assert!(check(&d, "run --rm --net=none img").is_ok());
        // A later --network would win in podman, so none must not be overridable.
        assert!(check(&d, "run --rm --network=none --network=host img").is_err());
    }

    #[test]
    fn rm_is_required() {
        let d = dirs("rm");
        assert!(check(&d, "run --network=none img").is_err());
    }

    #[test]
    fn images_are_local_only() {
        let d = dirs("pull");
        assert!(check(&d, "run --rm --network=none --pull=always img").is_err());
        let out = check(&d, "run --rm --network=none --pull=never img").unwrap();
        assert_eq!(out.iter().filter(|a| a.starts_with("--pull")).count(), 1);
        assert!(check(&d, "run --rm --network=none oci-archive:/tmp/x.tar").is_err());
        assert!(check(&d, "run --rm --network=none dir:/tmp/x").is_err());
    }

    #[test]
    fn options_that_widen_the_container_are_refused() {
        let d = dirs("widen");
        for opt in [
            "--privileged",
            "--cap-add=ALL",
            "--device=/dev/kfd",
            "--security-opt=label=disable",
            "--userns=host",
            "--pid=host",
            "--ipc=host",
            "-p=8080:80",
            "--env-file=/etc/shadow",
            "--env-host",
            "--mount=type=bind,src=/,dst=/h",
            "--volumes-from=other",
            "--rootfs",
            "--hooks-dir=/tmp",
            "--annotation=x=y",
            "--log-driver=journald",
        ] {
            let r = check(&d, &format!("run --rm --network=none {opt} img"));
            assert!(r.is_err(), "accepted {opt}");
        }
    }

    #[test]
    fn only_run_is_accepted_and_volume_options_are_checked() {
        let d = dirs("verbs");
        for s in [
            "exec x ls",
            "build .",
            "system service",
            "pull img",
            "volume create v",
        ] {
            assert!(check(&d, s).is_err(), "accepted podman {s}");
        }
        assert!(check(&d, "run --rm --network=none -v ROOT/data:/k:U img").is_err());
        assert!(check(&d, "run --rm --network=none -v vol:/k img").is_err());
        // A bare name is a podman named volume even when a folder of that name exists here.
        assert!(check(&d, "run --rm --network=none -v data:/k img").is_err());
        assert!(check(&d, "create --rm --network=none img").is_err());
        assert!(check(&d, "run --rm --network=none -v ROOT/data:rel img").is_err());
    }
}
