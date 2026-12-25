// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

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
//!
//! TCP and UDP ports may be bound, connected to or sent to only where the policy lists them
//! (`tcp_connect`, `tcp_bind`, `udp_bind`, `udp_send`). Landlock matches a port whatever
//! the address, so a listed port is open on loopback and on remote hosts alike: a local
//! service on a listed port is reachable. A list covering every port leaves that right
//! unrestricted. Landlock checks plain TCP and UDP sockets only, so a policy that restricts
//! any of these also limits which sockets may be created (`sockets`).

pub mod broker;
pub mod podman;
pub mod sockets;
pub mod wire;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};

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
pub const BIND_TCP: u64 = 1 << 0;
pub const CONNECT_TCP: u64 = 1 << 1;
pub const BIND_UDP: u64 = 1 << 2;
pub const SEND_UDP: u64 = 1 << 3;
pub const TCP_RIGHTS: u64 = BIND_TCP | CONNECT_TCP;
pub const UDP_RIGHTS: u64 = BIND_UDP | SEND_UDP;
pub const NET_ALL: u64 = TCP_RIGHTS | UDP_RIGHTS;
const RULE_PATH_BENEATH: u32 = 1;
const RULE_NET_PORT: u32 = 2;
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
    /// TCP ports the program may connect to, at any address; every other is refused.
    #[serde(default)]
    pub tcp_connect: Vec<Ports>,
    /// TCP ports the program may listen on; 0 is "a port the kernel picks".
    #[serde(default)]
    pub tcp_bind: Vec<Ports>,
    /// UDP ports the program may bind; 0 is "a port the kernel picks", which a UDP socket
    /// also needs when it sends without binding first.
    #[serde(default)]
    pub udp_bind: Vec<Ports>,
    /// UDP ports the program may send datagrams to, at any address.
    #[serde(default)]
    pub udp_send: Vec<Ports>,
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

/// A port or an inclusive range of ports: `443` or `"32768-60999"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub lo: u16,
    pub hi: u16,
}

impl std::str::FromStr for Ports {
    type Err = String;
    fn from_str(s: &str) -> Result<Ports, String> {
        let bad = || format!("{s:?} is not a port or a range LOW-HIGH of ports 0-65535");
        let port = |t: &str| t.trim().parse::<u16>().map_err(|_| bad());
        let (lo, hi) = match s.split_once('-') {
            Some((a, b)) => (port(a)?, port(b)?),
            None => (port(s)?, port(s)?),
        };
        if lo > hi {
            return Err(bad());
        }
        Ok(Ports { lo, hi })
    }
}

impl<'de> Deserialize<'de> for Ports {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Ports, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Ports;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a port 0-65535 or a string \"LOW-HIGH\"")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Ports, E> {
                let p = u16::try_from(v).map_err(|_| E::custom(format!("{v} is not a port")))?;
                Ok(Ports { lo: p, hi: p })
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Ports, E> {
                self.visit_i64(i64::try_from(v).unwrap_or(-1))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Ports, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

/// The network part of a policy as Landlock sees it: the rights restricted, and per port
/// the rights granted.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Net {
    pub handled: u64,
    pub ports: std::collections::BTreeMap<u16, u64>,
}

/// Each list restricts its right unless it covers every port, which grants what leaving
/// the right unrestricted grants, without 65,536 rules.
pub fn net(policy: &Policy) -> Net {
    let mut n = Net::default();
    for (list, right) in [
        (&policy.tcp_connect, CONNECT_TCP),
        (&policy.tcp_bind, BIND_TCP),
        (&policy.udp_bind, BIND_UDP),
        (&policy.udp_send, SEND_UDP),
    ] {
        let mut open = BTreeSet::new();
        for r in list {
            open.extend(r.lo..=r.hi);
        }
        if open.len() == 1 << 16 {
            continue;
        }
        n.handled |= right;
        for p in open {
            *n.ports.entry(p).or_default() |= right;
        }
    }
    n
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

/// What the running kernel and build can enforce.
#[derive(Debug, Clone, Copy)]
pub struct Kernel {
    /// The Landlock ABI (`abi`).
    pub abi: i32,
    /// The network rights Landlock restricts (`net_supported`).
    pub net: u64,
    /// Whether this architecture has the socket filter (`sockets`).
    pub socket_filter: bool,
}

impl Kernel {
    pub fn this() -> Kernel {
        Kernel {
            abi: abi(),
            net: net_supported(),
            socket_filter: sockets::supported(),
        }
    }
}

/// What `policy` asks for that kernel `k` cannot enforce.
pub fn unenforced(k: &Kernel, policy: &Policy) -> Vec<String> {
    let abi = k.abi;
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
    let asked = net(policy).handled;
    if asked != 0 && !k.socket_filter {
        v.push("MPTCP, SMC and other sockets that bypass port rules (no socket filter for this architecture)".to_string());
    }
    let missing = asked & !k.net;
    if missing & TCP_RIGHTS != 0 {
        v.push(format!("TCP ports (needs ABI 4, kernel has {abi})"));
    }
    if missing & UDP_RIGHTS != 0 {
        v.push("UDP ports (this kernel does not restrict them)".to_string());
    }
    v
}

/// The network rights this kernel can restrict, found by asking it: the ABI number that
/// brought UDP differs between the kernel headers and the kernels measured.
pub fn net_supported() -> u64 {
    for bits in [NET_ALL, TCP_RIGHTS] {
        let attr = RulesetAttr {
            handled_access_fs: 0,
            handled_access_net: bits,
            scoped: 0,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if fd >= 0 {
            unsafe { libc::close(fd as i32) };
            return bits;
        }
    }
    0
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
    // One component at a time, so every existing ancestor is resolved through its links
    // even when the path itself does not exist yet: `~/Desktop/Secret` under a linked
    // `~/Desktop` must name the folder the link points to, or the walk in `rules` never
    // reaches it and a secret created there later is readable. `..` then steps up from
    // where the links led, as the kernel does.
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => {
                out.push(n);
                if let Ok(real) = std::fs::canonicalize(&out) {
                    out = real;
                }
            }
            _ => {}
        }
    }
    out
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

#[repr(C)]
struct NetPort {
    allowed_access: u64,
    port: u64,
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

/// Whether to run on kernel `k`: the parts not enforced (to report), or why not.
pub fn admit(k: &Kernel, policy: &Policy) -> Result<Vec<String>, String> {
    let abi = k.abi;
    let missing = unenforced(k, policy);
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
    let kernel = Kernel::this();
    let (found, net_ok) = (kernel.abi, kernel.net);
    for m in admit(&kernel, policy).map_err(io::Error::other)? {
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
    let wanted = net(policy);
    let handled_net = wanted.handled & net_ok;
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: handled_net,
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
        let allowed_access = rule_access(r.access, found);
        if allowed_access == 0 {
            continue;
        }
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
            allowed_access,
            parent_fd: pfd,
        };
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd,
                RULE_PATH_BENEATH,
                &beneath as *const PathBeneath,
                0u32,
            )
        };
        unsafe { libc::close(pfd) };
        check(added, &format!("rule for {}", r.path.display()))?;
    }
    for (&port, &rights) in &wanted.ports {
        let rights = rights & handled_net;
        if rights == 0 {
            continue;
        }
        let rule = NetPort {
            allowed_access: rights,
            port: port.into(),
        };
        check(
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    fd,
                    RULE_NET_PORT,
                    &rule as *const NetPort,
                    0u32,
                )
            },
            &format!("rule for port {port}"),
        )?;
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
    if wanted.handled != 0 {
        sockets::restrict()?;
    }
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
    fn a_path_that_does_not_exist_yet_is_resolved_through_its_linked_ancestors() {
        let d = std::env::temp_dir().join(format!("filter-norm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("real/inner")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let real = std::fs::canonicalize(d.join("real")).unwrap();
        let home = Path::new("/nonexistent-home");
        let raw = |p: &str| d.join(p).display().to_string();
        assert_eq!(normalize(&raw("link/secret"), home), real.join("secret"));
        assert_eq!(
            normalize(&raw("link/new/deeper"), home),
            real.join("new/deeper")
        );
        assert_eq!(
            normalize(&raw("link/inner"), home),
            real.join("inner"),
            "existing"
        );
        // `..` after a link steps up from the link's target, as the kernel resolves it.
        assert_eq!(
            normalize(&raw("link/inner/../secret"), home),
            real.join("secret")
        );
        let _ = std::fs::remove_dir_all(&d);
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
        assert!(unenforced(&k(ABI_FULL, NET_ALL), &p).is_empty());
        let nine = unenforced(&k(9, NET_ALL), &p);
        assert_eq!(nine.len(), 1);
        assert!(nine[0].contains("Unix socket"));
        assert_eq!(unenforced(&k(5, NET_ALL), &p).len(), 2);
        assert_eq!(unenforced(&k(2, NET_ALL), &p).len(), 3);
        let none = Policy::default();
        assert_eq!(
            unenforced(&k(5, NET_ALL), &none).len(),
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
        assert!(admit(&k(ABI_FULL, NET_ALL), &strict).unwrap().is_empty());
        assert!(
            admit(&k(9, NET_ALL), &strict)
                .unwrap_err()
                .contains("Unix socket")
        );
        let lenient = Policy {
            best_effort: true,
            ..strict
        };
        assert_eq!(admit(&k(9, NET_ALL), &lenient).unwrap().len(), 1);
        assert!(
            admit(&k(0, 0), &lenient).is_err(),
            "no Landlock at all is refused even so"
        );
    }

    #[test]
    fn a_rule_grants_only_what_the_kernel_handles() {
        assert_eq!(rule_access(FULL, 1), (1 << 13) - 1);
        assert_eq!(rule_access(READ_ONLY | RESOLVE_UNIX, 9), READ_ONLY);
        assert_eq!(rule_access(FULL, ABI_FULL), FULL);
    }

    fn k(abi: i32, net: u64) -> Kernel {
        Kernel {
            abi,
            net,
            socket_filter: true,
        }
    }

    #[test]
    fn an_architecture_without_the_socket_filter_is_named_when_the_network_is_restricted() {
        let bare = Kernel {
            socket_filter: false,
            ..k(ABI_FULL, NET_ALL)
        };
        let missing = unenforced(&bare, &Policy::default());
        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("MPTCP"));
        let open = pol(r#"
            tcp_connect = ["0-65535"]
            tcp_bind = ["0-65535"]
            udp_bind = ["0-65535"]
            udp_send = ["0-65535"]
        "#)
        .unwrap();
        assert!(
            unenforced(&bare, &open).is_empty(),
            "no network restricted, no filter needed"
        );
    }

    fn pol(text: &str) -> Result<Policy, toml::de::Error> {
        toml::from_str(text)
    }

    #[test]
    fn a_policy_without_network_lists_restricts_every_network_right() {
        let n = net(&Policy::default());
        assert_eq!(n.handled, NET_ALL);
        assert!(n.ports.is_empty(), "and opens no port");
    }

    #[test]
    fn listed_ports_and_ranges_are_granted_only_their_own_right() {
        let p = pol(r#"
            tcp_connect = [443, "8000-8002"]
            udp_send = [53]
            udp_bind = [0]
        "#)
        .unwrap();
        let n = net(&p);
        assert_eq!(n.handled, NET_ALL);
        assert_eq!(n.ports.get(&443), Some(&CONNECT_TCP));
        for port in [8000, 8002] {
            assert_eq!(n.ports.get(&port), Some(&CONNECT_TCP), "{port}");
        }
        assert_eq!(n.ports.get(&7999), None, "the port below a range");
        assert_eq!(n.ports.get(&8003), None, "the port above a range");
        assert_eq!(n.ports.get(&53), Some(&SEND_UDP));
        assert_eq!(n.ports.get(&0), Some(&BIND_UDP));
    }

    #[test]
    fn a_list_covering_every_port_leaves_its_right_unrestricted() {
        let all = net(&pol(r#"tcp_connect = ["0-65535"]"#).unwrap());
        assert_eq!(all.handled, NET_ALL & !CONNECT_TCP);
        assert!(all.ports.is_empty());
        let split = net(&pol(r#"tcp_connect = ["0-100", "101-65535"]"#).unwrap());
        assert_eq!(split.handled, NET_ALL & !CONNECT_TCP, "covered in pieces");
        let one_short = net(&pol(r#"tcp_connect = ["1-65535"]"#).unwrap());
        assert_eq!(
            one_short.handled, NET_ALL,
            "port 0 left out: still restricted"
        );
    }

    #[test]
    fn a_port_out_of_range_or_a_reversed_range_is_refused() {
        assert!(pol("tcp_connect = [65535]").is_ok());
        assert!(pol("tcp_connect = [65536]").is_err());
        assert!(pol("tcp_connect = [-1]").is_err());
        assert!(pol(r#"tcp_connect = ["0-65535"]"#).is_ok());
        assert!(pol(r#"tcp_connect = ["0-65536"]"#).is_err());
        assert!(pol(r#"tcp_connect = ["9-8"]"#).is_err());
        assert!(pol(r#"tcp_connect = ["8-8"]"#).is_ok());
        assert!(pol(r#"tcp_connect = ["http"]"#).is_err());
    }

    #[test]
    fn a_kernel_that_cannot_restrict_a_network_right_names_it() {
        let p = Policy::default();
        assert!(unenforced(&k(ABI_FULL, NET_ALL), &p).is_empty());
        let tcp_only = unenforced(&k(ABI_FULL, TCP_RIGHTS), &p);
        assert_eq!(tcp_only.len(), 1);
        assert!(tcp_only[0].contains("UDP"));
        let none = unenforced(&k(3, 0), &p);
        assert!(none.iter().any(|m| m.contains("TCP")));
        assert!(none.iter().any(|m| m.contains("UDP")));
        let open = pol(r#"
            tcp_connect = ["0-65535"]
            tcp_bind = ["0-65535"]
            udp_bind = ["0-65535"]
            udp_send = ["0-65535"]
        "#)
        .unwrap();
        assert!(
            unenforced(&k(ABI_FULL, 0), &open).is_empty(),
            "nothing asked of the network, nothing missing"
        );
    }
}
