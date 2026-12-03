//! Filter: start a program inside a Landlock domain built from a deny list.
//!
//! Landlock rules only grant access, so a policy written as exceptions ("everything except
//! these paths") has to be turned into grants. `rules` does that: it walks from `/` toward
//! each protected path and grants every sibling on the way at full rights, the protected
//! path itself nothing (`deny_read`) or read and execute only (`deny_write`), and each
//! directory on the way only the right to list its entries. Rights granted on a directory
//! apply to everything beneath it, so a directory above a protected path can never be
//! granted more than listing: creating or renaming files in it would let a process replace
//! the protected file. A file created later beside a protected path is refused until the
//! next launch (fail closed).
//!
//! Unix socket files may be connected only where the policy lists them (`unix`).

pub mod broker;
pub mod wire;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

pub const ABI_REQUIRED: i32 = 10; // RESOLVE_UNIX (bit 16) and the UDP rights

pub const EXECUTE: u64 = 1 << 0;
pub const WRITE_FILE: u64 = 1 << 1;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
pub const TRUNCATE: u64 = 1 << 14;
pub const IOCTL_DEV: u64 = 1 << 15;
pub const RESOLVE_UNIX: u64 = 1 << 16;
/// Every filesystem right of ABI 10.
pub const FS_ALL: u64 = (1 << 17) - 1;
/// Everything but connecting to a Unix socket file, which only `unix` grants.
pub const FULL: u64 = FS_ALL & !RESOLVE_UNIX;
pub const READ_ONLY: u64 = EXECUTE | READ_FILE | READ_DIR;
/// The rights the kernel accepts on a rule for a file rather than a directory.
pub const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV | RESOLVE_UNIX;
const SCOPE_ABSTRACT_UNIX: u64 = 1;
const SCOPE_SIGNAL: u64 = 2;

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Paths the program may not read, write, list or connect to.
    #[serde(default)]
    pub deny_read: Vec<String>,
    /// Paths the program may read and execute but not change, replace or remove.
    #[serde(default)]
    pub deny_write: Vec<String>,
    /// Unix socket files the program may connect to; every other one is refused.
    #[serde(default)]
    pub unix: Vec<String>,
    /// Refuse abstract Unix sockets and signals to processes outside the domain.
    #[serde(default = "yes")]
    pub scope_abstract_unix: bool,
    #[serde(default = "yes")]
    pub scope_signals: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Kind {
    Dir,
    File,
}

/// Lists a directory's entries with their kind (`list_fs` on the real filesystem).
pub type Lister<'a> = dyn Fn(&Path) -> io::Result<Vec<(PathBuf, Kind)>> + 'a;

#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: u64,
}

/// `~` expanded and the path made lexically absolute; an existing path is resolved
/// through symbolic links, so a link cannot stand in for the protected file.
pub fn normalize(raw: &str, home: &Path) -> PathBuf {
    let p = match raw.strip_prefix("~") {
        Some(rest) => home.join(rest.trim_start_matches('/')),
        None => PathBuf::from(raw),
    };
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            _ => {}
        }
    }
    std::fs::canonicalize(&out).unwrap_or(out)
}

fn strictly_under(child: &Path, parent: &Path) -> bool {
    child != parent && child.starts_with(parent)
}

/// The grants for a deny list (module comment). `list` gives a directory's entries with
/// their kind, symbolic links left out: access through a link is checked on its target,
/// which is covered by its own path.
pub fn rules(
    deny_read: &BTreeSet<PathBuf>,
    deny_write: &BTreeSet<PathBuf>,
    unix: &[PathBuf],
    list: &Lister<'_>,
) -> io::Result<Vec<Rule>> {
    let protected: Vec<&PathBuf> = deny_read.iter().chain(deny_write).collect();
    let mut out = Vec::new();
    cover(
        Path::new("/"),
        Kind::Dir,
        FULL,
        deny_read,
        deny_write,
        &protected,
        list,
        &mut out,
    )?;
    for s in unix {
        if deny_read.iter().any(|d| s.starts_with(d)) {
            continue; // a listed socket inside a denied path stays denied
        }
        out.push(Rule {
            path: s.clone(),
            access: RESOLVE_UNIX,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn cover(
    path: &Path,
    kind: Kind,
    rights: u64,
    deny_read: &BTreeSet<PathBuf>,
    deny_write: &BTreeSet<PathBuf>,
    protected: &[&PathBuf],
    list: &Lister<'_>,
    out: &mut Vec<Rule>,
) -> io::Result<()> {
    if deny_read.contains(path) {
        return Ok(());
    }
    let rights = if deny_write.contains(path) {
        rights & READ_ONLY
    } else {
        rights
    };
    let fit = |r: u64| {
        if kind == Kind::File {
            r & FILE_RIGHTS
        } else {
            r
        }
    };
    if !protected.iter().any(|p| strictly_under(p, path)) {
        out.push(Rule {
            path: path.to_path_buf(),
            access: fit(rights),
        });
        return Ok(());
    }
    // Above a protected path: listing only (module comment).
    out.push(Rule {
        path: path.to_path_buf(),
        access: rights & READ_DIR,
    });
    for (entry, k) in list(path)? {
        cover(
            &entry, k, rights, deny_read, deny_write, protected, list, out,
        )?;
    }
    Ok(())
}

/// A directory's entries from the filesystem, links and unreadable entries left out.
pub fn list_fs(dir: &Path) -> io::Result<Vec<(PathBuf, Kind)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let Ok(t) = e.file_type() else { continue };
        if t.is_symlink() {
            continue;
        }
        v.push((e.path(), if t.is_dir() { Kind::Dir } else { Kind::File }));
    }
    v.sort();
    Ok(v)
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

fn check(r: libc::c_long, what: &str) -> io::Result<libc::c_long> {
    if r < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(r)
}

pub fn abi() -> i32 {
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) as i32 }
}

/// Restrict this process, and everything it starts, to `rules`.
pub fn restrict(rules: &[Rule], policy: &Policy) -> io::Result<()> {
    let found = abi();
    if found < ABI_REQUIRED {
        return Err(io::Error::other(format!(
            "Landlock ABI {found} is below the required {ABI_REQUIRED}"
        )));
    }
    let scoped = if policy.scope_abstract_unix {
        SCOPE_ABSTRACT_UNIX
    } else {
        0
    } | if policy.scope_signals {
        SCOPE_SIGNAL
    } else {
        0
    };
    let attr = RulesetAttr {
        handled_access_fs: FS_ALL,
        handled_access_net: 0,
        scoped,
    };
    let fd = check(
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        },
        "create ruleset",
    )? as i32;
    for r in rules {
        let c = CString::new(r.path.as_os_str().as_bytes())?;
        let pfd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if pfd < 0 {
            continue; // gone since it was listed: nothing to grant
        }
        let beneath = PathBeneath {
            allowed_access: r.access,
            parent_fd: pfd,
        };
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd,
                1u32,
                &beneath as *const PathBeneath,
                0u32,
            )
        };
        unsafe { libc::close(pfd) };
        check(added, &format!("rule for {}", r.path.display()))?;
    }
    check(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } as libc::c_long,
        "no_new_privs",
    )?;
    check(
        unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) },
        "restrict",
    )?;
    unsafe { libc::close(fd) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A fake tree: path -> entries.
    fn tree(entries: &[(&str, &[(&str, Kind)])]) -> BTreeMap<PathBuf, Vec<(PathBuf, Kind)>> {
        entries
            .iter()
            .map(|(d, es)| {
                (
                    PathBuf::from(d),
                    es.iter()
                        .map(|(e, k)| (PathBuf::from(d).join(e), *k))
                        .collect(),
                )
            })
            .collect()
    }

    fn set(xs: &[&str]) -> BTreeSet<PathBuf> {
        xs.iter().map(PathBuf::from).collect()
    }

    fn access(rules: &[Rule], p: &str) -> Option<u64> {
        rules
            .iter()
            .find(|r| r.path == Path::new(p))
            .map(|r| r.access)
    }

    fn sample() -> BTreeMap<PathBuf, Vec<(PathBuf, Kind)>> {
        tree(&[
            ("/", &[("home", Kind::Dir), ("usr", Kind::Dir)]),
            ("/home", &[("me", Kind::Dir)]),
            (
                "/home/me",
                &[
                    (".ssh", Kind::Dir),
                    (".bashrc", Kind::File),
                    ("work", Kind::Dir),
                ],
            ),
        ])
    }

    fn run(dr: &[&str], dw: &[&str]) -> Vec<Rule> {
        let t = sample();
        let list = |p: &Path| Ok(t.get(p).cloned().unwrap_or_default());
        rules(&set(dr), &set(dw), &[], &list).unwrap()
    }

    #[test]
    fn a_denied_path_gets_no_rule_and_its_siblings_get_full_rights() {
        let r = run(&["/home/me/.ssh"], &[]);
        assert_eq!(access(&r, "/home/me/.ssh"), None);
        assert_eq!(access(&r, "/home/me/work"), Some(FULL));
        assert_eq!(access(&r, "/usr"), Some(FULL));
        assert_eq!(access(&r, "/home/me/.bashrc"), Some(FULL & FILE_RIGHTS));
    }

    #[test]
    fn a_directory_above_a_protected_path_may_only_be_listed() {
        let r = run(&["/home/me/.ssh"], &[]);
        for p in ["/", "/home", "/home/me"] {
            assert_eq!(access(&r, p), Some(READ_DIR), "{p}");
        }
    }

    #[test]
    fn a_write_denied_file_is_readable_and_executable_only() {
        let r = run(&[], &["/home/me/.bashrc"]);
        assert_eq!(access(&r, "/home/me/.bashrc"), Some(EXECUTE | READ_FILE));
        assert_eq!(access(&r, "/home/me/work"), Some(FULL));
    }

    #[test]
    fn without_protected_paths_the_root_is_granted_whole() {
        let r = run(&[], &[]);
        assert_eq!(
            r,
            vec![Rule {
                path: "/".into(),
                access: FULL
            }]
        );
    }

    #[test]
    fn a_listed_socket_inside_a_denied_path_stays_denied() {
        let t = sample();
        let list = |p: &Path| Ok(t.get(p).cloned().unwrap_or_default());
        let socks = [
            PathBuf::from("/home/me/.ssh/agent.sock"),
            PathBuf::from("/run/ok.sock"),
        ];
        let r = rules(&set(&["/home/me/.ssh"]), &BTreeSet::new(), &socks, &list).unwrap();
        assert_eq!(access(&r, "/home/me/.ssh/agent.sock"), None);
        assert_eq!(access(&r, "/run/ok.sock"), Some(RESOLVE_UNIX));
    }

    #[test]
    fn normalize_expands_home_and_removes_dot_dot() {
        let home = Path::new("/nonexistent-home");
        assert_eq!(
            normalize("~/.ssh", home),
            PathBuf::from("/nonexistent-home/.ssh")
        );
        assert_eq!(normalize("/a/b/../c", home), PathBuf::from("/a/c"));
    }
}
