# Filter

[![CI](https://github.com/sanctus-inc/filter/actions/workflows/ci.yml/badge.svg)](https://github.com/sanctus-inc/filter/actions/workflows/ci.yml)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

Filter starts a program, typically a coding agent, inside a Landlock domain built from a
deny list, so every command the agent runs is restricted by the Linux kernel while the
operator's own shells, under the same Linux user, are not. The restriction covers every
process the program starts, at any depth, and cannot be removed from inside. It needs no
root, no container and no second user account.

    filter --policy policy.toml -- PROGRAM [ARGS...]

## Why

A coding agent's shell commands usually run as the operator, so they can read the
operator's SSH keys, cloud credentials and browser cookies, and change the files that run
in the operator's own sessions. Permission prompts and command allow-lists inspect the
text of a command, which a script the agent writes can bypass. Landlock is enforced by
the kernel on the process tree instead, whatever runs in it.

## Install

    cargo build --release
    install -D -t ~/.local/lib/filter target/release/filter target/release/filter-broker target/release/filter-client

Requires Linux with Landlock. Every part of a policy is enforced from Landlock ABI 10 on a
kernel that also restricts UDP ports, such as Linux 7.3; older kernels enforce less (see
"Kernel support").

## Policy

See [examples/policy.toml](examples/policy.toml). In short:

```toml
deny_read  = ["~/.ssh", "~/.aws"]           # no read, write, list or connect
deny_write = ["~/.bashrc", "~/.profile"]    # read and execute only
unix       = ["/run/user/1000/filter-broker"]  # folders holding the only Unix sockets that may be connected
tcp_connect = [443, 22, 53]                 # the only TCP ports that may be connected to, at any address
tcp_bind   = [0]                            # the only TCP ports that may be listened on (0: kernel picks)
udp_bind   = [0]                            # the only UDP ports that may be bound (0: kernel picks)
udp_send   = [53]                           # the only UDP ports datagrams may be sent to
scope_abstract_unix = true                  # refuse abstract sockets outside the domain
scope_signals = true                        # refuse signals to processes outside it
best_effort = false                         # refuse to run where the kernel cannot enforce all of it
```

Unknown keys are refused. The launcher's own executable and the policy file are always
write-denied, so nothing inside can change what the next launch applies. Any failure
refuses to run the program and exits 126.

## Using it with Claude Code

Write a wrapper that the editor extension starts Claude through, and name it in the
extension's `claudeCode.claudeProcessWrapper` setting. The extension runs it with Claude's
path and arguments:

```bash
#!/usr/bin/env bash
export PATH="$HOME/.local/lib/filter/shims:$PATH"   # the broker's client, see below
export CLAUDE_CONFIG_DIR="$HOME/.claude"            # see "How a deny list becomes rules"
exec "$HOME/.local/lib/filter/filter" --policy "$HOME/.config/filter/policy.toml" -- "$@"
```

From a terminal, run the same wrapper with `claude` as its argument. Protect the
wrapper, the policy and the editor's settings file with `deny_write`, or the agent could
change how its next session is started. A check that a session really is restricted: put
a file in `deny_read` and have the agent try to read it.

## How a deny list becomes Landlock rules

Landlock rules only grant, and a right granted on a directory applies to everything
beneath it. Filter walks from `/` toward each protected path, grants each sibling on the
way at full rights, grants the protected path nothing (`deny_read`) or read and execute
(`deny_write`), and grants each directory on the way only the right to list it.
Consequences:

- A directory that contains a protected path can be listed but not written: no file can
  be created, renamed or removed directly in it, since that would let a process replace
  the protected file. Protecting `~/.bashrc` therefore makes the home directory itself
  read-only, while its subdirectories stay writable. Claude Code saves `~/.claude.json`
  through a new file in the home directory, so set `CLAUDE_CONFIG_DIR` to move it.
- Do not protect anything inside a directory whose files come and go, such as
  `$XDG_RUNTIME_DIR`: the directory becomes unwritable for the session. Sockets there
  need no entry, since only the `unix` list can open a socket.
- The names inside a denied directory can be listed; the files cannot be read.
- List socket folders in `unix`, not socket files: a service makes a new socket file each
  time it starts, and a rule on the old file does not cover it. Create the folder before
  launching Filter and do not remove it when the service stops (systemd's
  `RuntimeDirectory=` removes it unless `RuntimeDirectoryPreserve=yes`).
- Rules attach to the files that exist at launch. A file created next to a protected path
  after launch, or one replaced by a new file (a reinstall), is refused until the next
  launch. A running session therefore loses access to tools that are reinstalled under it.

## Network rules

Each of `tcp_connect`, `tcp_bind`, `udp_bind` and `udp_send` lists the ports that right is
granted on, as numbers or as `"LOW-HIGH"` ranges. A policy without them allows no network
access at all: like Unix sockets, everything that reaches outside the session is refused
unless the policy names it. A list that covers every port (`["0-65535"]`) leaves that right
unrestricted.

- Landlock matches the port, not the address. A port opened for remote hosts is also open
  on loopback, so a service on this machine listening on a listed port is reachable from
  the session. List the ports the session needs, and check `ss -ltnu` for local services on
  them.
- Port 0 in `tcp_bind` or `udp_bind` means "a port the kernel picks". A UDP socket that
  sends without binding first is bound this way by the kernel, so sending needs `udp_bind =
  [0]` as well as the destination in `udp_send`. DNS needs `udp_send = [53]`, `udp_bind =
  [0]` and, for large answers, `tcp_connect = [53]`.
- A program that starts a server on a port the kernel picks and then connects to it (many
  test suites) needs `tcp_bind = [0]` and the ephemeral range in `tcp_connect`
  (`/proc/sys/net/ipv4/ip_local_port_range`, often `"32768-60999"`). That range then
  reaches every local service listening in it.
- Listening is restricted, being connected to is not: a process outside the session can
  connect to a port the session listens on.

Landlock's port rules see only plain TCP and UDP sockets. An MPTCP socket
(`IPPROTO_MPTCP`) or an SMC socket (`AF_SMC`) connects to a refused TCP port by falling
back to TCP; `tests/launch.rs` shows both doing so on Linux 7.3. So whenever a policy
restricts any network right, Filter also installs a seccomp filter that lets the session
create only Unix, netlink, TCP, UDP and ping sockets. Other kinds fail with
`EPROTONOSUPPORT` or `EAFNOSUPPORT`, as on a kernel without them; a program that asks for
MPTCP explicitly (`curl --mptcp`) fails rather than falling back. `io_uring_setup` fails
with `ENOSYS`, since io_uring can create sockets without the `socket()` call the filter
checks, and so do system calls of another architecture (32-bit compatibility calls, x32),
whose numbers the filter does not check. The filter is built for x86_64 and aarch64; on
other architectures a policy that restricts the network is refused unless `best_effort`
is set.

## Work done on request: the broker

A restricted process can still ask an unrestricted one to run something: the user's
systemd manager (`systemd-run --user`), D-Bus activation, a container daemon. Leave those
sockets out of `unix`. For systemd, which test runners and job queues need, run
`filter-broker` outside the policy (as a user service) and install `filter-client` as
`systemd-run` and `systemctl` in a directory ahead of the real ones on the restricted
`PATH`:

    filter-broker --socket $XDG_RUNTIME_DIR/filter-broker/broker.sock \
        --policy policy.toml --filter /path/to/filter [--prefix NAME]...
    ln -s ~/.local/lib/filter/filter-client ~/.local/lib/filter/shims/systemd-run
    ln -s ~/.local/lib/filter/filter-client ~/.local/lib/filter/shims/systemctl

The client forwards its arguments, working directory, environment and standard streams.
The broker accepts `systemd-run --user` with the options common callers use and unit
properties that only limit resources (`MemoryMax`, `RuntimeMaxSec` and the like), drops
variables the dynamic loader acts on (`LD_*`, `GLIBC_TUNABLES`, ...), and runs the command
as `filter --policy POLICY -- COMMAND`, so anything started through systemd stays
restricted. `systemctl --user` read verbs pass; `stop`, `kill` and `reset-failed` only for
units the broker started or whose names begin with a `--prefix`. A scope whose caller
disconnects before it ends is killed. Peers of another user are ignored. List the
broker's socket in the policy's `unix`. It calls `/usr/bin/systemd-run` and
`/usr/bin/systemctl`.

The real tools run outside the policy, so the broker keeps the caller from making them run
a program of its choosing:

- Only `systemd-run` gets the caller's environment, which its command needs and which
  reaches that command inside Filter. `systemctl` and `podman` get the broker's own:
  variables such as `SYSTEMD_PAGER`, `CONTAINERS_CONF` or `PATH` name programs those
  tools would start.
- `systemctl` always runs with `--no-pager`. Given the caller's terminal, a pager takes
  commands (`less` runs `!command`).
- Unit names are limited to systemd's characters, so a name cannot be a pattern that
  `systemctl stop` expands to other units. A pattern is accepted only after a `--prefix`,
  where it cannot match outside it.
- A `--unit` that names a unit systemd already knows is refused, so a caller cannot get
  another unit recorded as its own. The record of started units is kept in memory, not in
  a file a restricted process could write; a restarted broker controls only units under a
  `--prefix`.

Rootless containers cannot start inside the policy at all: Landlock needs `no_new_privs`,
which stops `newuidmap` from using its file capability, and a Landlock domain may not
change its mounts. Link `filter-client` as `podman` in the same shims directory and the
broker runs `podman run` for the restricted process, outside the policy, in one shape
only: `--rm` and `--network=none` required, `--pull=never` added, and bind mounts checked
against the policy. A read-only mount may not be, hold, or lie under a `deny_read` path; a
writable one, also not a `deny_write` path, the policy file or the launcher. SELinux
relabelling (`:z`, `:Z`) is refused, since it changes the labels of the mounted files.
An `--env` needs its value (`NAME=VALUE`): without one, podman copies the variable, or
every variable a pattern matches, from its own environment, which is the broker's.
Every other option and every other podman command is refused, so a container reads and
writes less than its caller could and has no network.

The image is passed to podman only as an ID. The broker lists the local images and matches
the caller's reference against their names as text (a full name, its last components, or
an ID prefix of at least 12 digits). A reference that names a transport (`oci-archive:`,
`dir:`, `tarball:`, `containers-storage:` and the like) matches no local name and is
refused before podman parses it: podman copies from a transport even under
`--pull=never`.

    ln -s ~/.local/lib/filter/filter-client ~/.local/lib/filter/shims/podman

## Kernel support

| Landlock ABI | Enforced |
|---|---|
| 1 | reading, writing, listing, executing, creating and removing |
| 2 | moving and linking files between directories |
| 3 | truncating files |
| 5 | device ioctls |
| 6 | abstract Unix sockets and signals outside the domain |
| 4 | TCP ports (`tcp_connect`, `tcp_bind`) |
| 10 | connecting to Unix socket files (the `unix` list) |
| see below | UDP ports (`udp_bind`, `udp_send`) |

On a kernel that cannot enforce part of a policy, Filter refuses to run and names what is
missing, unless the policy sets `best_effort = true`, in which case it applies the rest and
prints what is not enforced. Without ABI 10 every Unix socket can be connected to,
including the systemd manager's, so the broker is no longer the only way to systemd.

The kernel headers place UDP rights and Unix socket files at ABI numbers that differ from
the kernels Filter was measured on, so Filter asks the running kernel whether it accepts
the UDP rights instead of going by the number. Linux 7.3 (ABI 11) restricts both.

## What it does not cover

- Which address a TCP or UDP port is reached at: rules are by port (see "Network rules").
- Data carried out through a port the policy opens, for example over HTTPS to any host.
- Code the agent writes that a person later runs outside the policy (a Git hook, a build
  script, a deploy).

## Known issues

- **Opening the ephemeral port range opens every local service in it.** A test suite that
  starts servers on port 0 needs the range in `tcp_connect`, and Landlock cannot tell those
  servers from the operator's own services that happen to listen on a port in the same
  range (editors, other agents, desktop tools). Filter does not separate them: that takes
  an address-aware rule, which Landlock does not have, or a network namespace with a
  user-mode network stack, which is outside what Filter is. Where a workload needs it,
  start `filter` inside a namespace made by such a tool (`pasta`, `unshare`), or keep
  services that act on request off loopback ports in the range the policy opens.
- **A service outside the policy can do what the policy refuses.** If a session can reach
  a process that runs as the operator outside Filter, the process acts with the operator's
  rights. Examples: a sync daemon's API that can share any folder, a local file server that
  follows symbolic links the session can create in the folder it serves, an editor's or
  another agent's local bridge whose access token is in a file the session can read. Leave
  such a service's port out of the lists, run the service under Filter as well, or deny the
  file that holds its token.
- **Some token files cannot be denied.** Denying a path makes every directory above it
  list-only (see "How a deny list becomes Landlock rules"). A token kept in a directory
  whose files the session itself must create or replace, such as the agent's own
  configuration directory, cannot be denied without breaking the agent. Where the token
  guards a loopback service, leaving that service's port out of the policy is what
  protects it.
- **A program that asks for MPTCP explicitly fails.** The socket filter refuses MPTCP
  sockets with `EPROTONOSUPPORT`; some programs (`curl --mptcp`) report an error instead of
  falling back to TCP.
- **A podman mount source is checked before podman resolves it.** The broker resolves a
  bind-mount source and checks it against the policy, then podman, outside the policy,
  resolves the same path again when it mounts it. A restricted process that can write a
  directory on that path can swap a component for a symbolic link in between, and podman
  then mounts what the link points to, which may be a denied path. Handing podman an open
  directory instead of a path does not work: podman refuses `/proc/PID/fd/N` of the
  process holding it (`statfs ...: permission denied` from `podman create`, measured with podman 6.2),
  most likely because rootless podman runs in its own user namespace, and the kernel lets a
  process there read another process's descriptors only with `CAP_SYS_PTRACE` in that
  process's namespace. Mount only paths whose directories the restricted process cannot
  write, or leave `podman` out of the shims.
- **The broker's end-to-end tests do not run inside a restricted session**, which cannot
  reach the user's systemd manager or start podman; run them outside the policy with
  `FILTER_REQUIRE_SYSTEMD=1 cargo test`, so a missing manager fails instead of skipping.
  Some launch tests compare against the same action without the policy and skip when
  that control fails, as it does inside a restricted session; `FILTER_REQUIRE_CONTROLS=1`
  makes them fail instead.

## Tests

`cargo test`. `tests/launch.rs` runs commands through the built binary and checks each
refusal against the same command succeeding without the policy. `tests/broker.rs` does the
same through the broker and the user's real systemd manager; without a manager (hosted CI,
or inside a Filter policy) each of those tests reports itself skipped, and fails instead
when `FILTER_REQUIRE_SYSTEMD` is set.

## Licence

MIT + No Capture License (MITNC-1.1), see [LICENSE](LICENSE). Free for commercial and
non-commercial use by anyone other than Excluded Parties; source-available (not OSI Open
Source).
