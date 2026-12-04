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
pub mod podman;
pub mod wire;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// The Landlock ABI that enforces every part of a policy: RESOLVE_UNIX (bit 16), which
/// restricts connecting to Unix socket files, arrived in ABI 10 (measured on the kernels
/// this was built on). On older kernels see `unenforced` and `best_effort`.
pub const ABI_FULL: i32 = 10;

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
    /// On a kernel too old to enforce part of the policy, apply the rest and say what is
    /// not enforced, instead of refusing to run.
    #[serde(default)]
    pub best_effort: bool,
}

/// The filesystem rights a kernel of Landlock ABI `abi` can restrict.
pub fn fs_rights(abi: i32) -> u64 {
    let top = match abi {
        i32::MIN..=0 => return 0,
        1 => 13,     // EXECUTE .. MAKE_SYM
        2 => 14,     // + REFER
        3 | 4 => 15, // + TRUNCATE
        5..=9 => 16, // + IOCTL_DEV
        _ => 17,     // + RESOLVE_UNIX
    };
    (1 << top) - 1
}

/// What `policy` asks for that a kernel of ABI `abi` cannot enforce.
pub fn unenforced(abi: i32, policy: &Policy) -> Vec<String> {
    let mut v = Vec::new();
    if abi < 1 {
        v.push("Landlock is not available".to_string());
        return v;
    }
    if abi < 3 && !(policy.deny_read.is_empty() && policy.deny_write.is_empty()) {
        v.push(format!(
            "truncating protected files (needs ABI 3, kernel has {abi})"
        ));
    }
    if abi < 6 && (policy.scope_abstract_unix || policy.scope_signals) {
        v.push(format!(
            "abstract sockets and signals outside the domain (needs ABI 6, kernel has {abi})"
        ));
    }
    if abi < ABI_FULL {
        v.push(format!(
            "connecting to Unix socket files (needs ABI {ABI_FULL}, kernel has {abi})"
        ));
    }
    v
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

/// Whether to run on a kernel of ABI `abi`: the parts not enforced (to report), or why not.
pub fn admit(abi: i32, policy: &Policy) -> Result<Vec<String>, String> {
    let missing = unenforced(abi, policy);
    if abi < 1 || (!missing.is_empty() && !policy.best_effort) {
        let hint = if abi < 1 {
            ""
        } else {
            " (set best_effort = true to run without them)"
        };
        return Err(format!(
            "this kernel cannot enforce: {}{hint}",
            missing.join("; ")
        ));
    }
    Ok(missing)
}

/// A rule's rights limited to those the ruleset handles: the kernel refuses a rule that
/// grants a right its ruleset does not handle.
pub fn rule_access(access: u64, abi: i32) -> u64 {
    access & fs_rights(abi)
}

/// Restrict this process, and everything it starts, to `rules`.
pub fn restrict(rules: &[Rule], policy: &Policy) -> io::Result<()> {
    let found = abi();
    for m in admit(found, policy).map_err(io::Error::other)? {
        eprintln!("filter: not enforced on this kernel: {m}");
    }
    let handled = fs_rights(found);
    let scoped = if found < 6 {
        0
    } else if policy.scope_abstract_unix {
        SCOPE_ABSTRACT_UNIX
    } else {
        0
    } | if policy.scope_signals {
        SCOPE_SIGNAL
    } else {
        0
    };
    let attr = RulesetAttr {
        handled_access_fs: handled,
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
            allowed_access: rule_access(r.access, found),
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

    #[test]
    fn each_abi_restricts_the_rights_it_knows() {
        assert_eq!(fs_rights(0), 0);
        assert_eq!(fs_rights(1), (1 << 13) - 1);
        assert_eq!(fs_rights(2) & (1 << 13), 1 << 13);
        assert_eq!(fs_rights(3) & TRUNCATE, TRUNCATE);
        assert_eq!(fs_rights(4) & IOCTL_DEV, 0);
        assert_eq!(fs_rights(5) & IOCTL_DEV, IOCTL_DEV);
        assert_eq!(fs_rights(9) & RESOLVE_UNIX, 0);
        assert_eq!(fs_rights(10), FS_ALL);
        assert_eq!(fs_rights(11), FS_ALL);
    }

    #[test]
    fn an_older_kernel_names_what_it_cannot_enforce() {
        let p = Policy {
            scope_signals: true,
            deny_read: vec!["/x".into()],
            ..Default::default()
        };
        assert!(unenforced(ABI_FULL, &p).is_empty());
        let nine = unenforced(9, &p);
        assert_eq!(nine.len(), 1);
        assert!(nine[0].contains("Unix socket"));
        assert_eq!(unenforced(5, &p).len(), 2);
        assert_eq!(unenforced(2, &p).len(), 3);
        let none = Policy::default();
        assert_eq!(
            unenforced(5, &none).len(),
            1,
            "no scopes asked, no protected files"
        );
    }

    #[test]
    fn a_kernel_short_of_the_policy_is_refused_unless_best_effort() {
        let strict = Policy {
            scope_signals: true,
            ..Default::default()
        };
        assert!(admit(ABI_FULL, &strict).unwrap().is_empty());
        assert!(admit(9, &strict).unwrap_err().contains("Unix socket"));
        let lenient = Policy {
            best_effort: true,
            ..strict
        };
        assert_eq!(admit(9, &lenient).unwrap().len(), 1);
        assert!(
            admit(0, &lenient).is_err(),
            "no Landlock at all is refused even so"
        );
    }

    #[test]
    fn a_rule_grants_only_what_the_kernel_handles() {
        assert_eq!(rule_access(FULL, 1), (1 << 13) - 1);
        assert_eq!(rule_access(READ_ONLY | RESOLVE_UNIX, 9), READ_ONLY);
        assert_eq!(rule_access(FULL, ABI_FULL), FULL);
    }
}
