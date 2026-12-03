# Filter

Filter starts a program, typically a coding agent, inside a Landlock domain built from a
deny list, so every command the agent runs is restricted by the kernel while the
operator's own shells, under the same Linux user, are not. The restriction covers every
process the program starts, at any depth, and cannot be removed from inside.

    filter --policy policy.toml -- PROGRAM [ARGS...]

## Policy

```toml
deny_read  = ["~/.ssh", "/run/user/1000/gnupg"]  # no read, write, list or connect
deny_write = ["~/.bashrc", "~/.profile"]          # read and execute only
unix       = ["/run/user/1000/bus"]               # the only Unix sockets that may be connected
scope_abstract_unix = true                        # refuse abstract sockets outside the domain
scope_signals = true                              # refuse signals to processes outside it
```

Unknown keys are refused. The launcher's own executable and the policy file are always
write-denied. Any failure, including a kernel whose Landlock ABI is below 10, refuses to
run the program and exits 126.

## How a deny list becomes Landlock rules

Landlock rules only grant, and a right granted on a directory applies to everything
beneath it. Filter walks from `/` toward each protected path, grants each sibling on the
way at full rights, grants the protected path nothing (`deny_read`) or read and execute
(`deny_write`), and grants each directory on the way only the right to list it. Three
consequences:

- A directory that contains a protected path can be listed but not written: no file can
  be created, renamed or removed directly in it, since that would let a process replace
  the protected file. Protecting `~/.bashrc` therefore makes the home directory itself
  read-only, while its subdirectories stay writable.
- The names inside a denied directory can be listed; the files cannot be read.
- A path created after launch next to a protected path is refused until the next launch.

## Work done on request: the broker

A restricted process can still ask an unrestricted one to run something: the user's
systemd manager (`systemd-run --user`), D-Bus activation, a container daemon. Leave those
sockets out of `unix`. For systemd, which test runners and job queues need, run
`filter-broker` outside the policy and install `filter-client` as `systemd-run` and
`systemctl` in a directory ahead of the real ones on the restricted `PATH`:

    filter-broker --socket $XDG_RUNTIME_DIR/filter-broker.sock \
        --policy policy.toml --filter /path/to/filter [--prefix NAME]...

The client forwards its arguments, working directory, environment and standard streams.
The broker accepts `systemd-run --user` with the options common callers use and unit
properties that only limit resources (`MemoryMax`, `RuntimeMaxSec` and the like), drops
variables the dynamic loader acts on (`LD_*`, `GLIBC_TUNABLES`, ...), and runs the command
as `filter --policy POLICY -- COMMAND`, so anything started through systemd stays
restricted. `systemctl --user` read verbs pass; `stop`, `kill` and `reset-failed` only for
units the broker started or whose names begin with a `--prefix`. A scope whose caller
disconnects before it ends is killed. Peers of another user are ignored. List the
broker's socket in the policy's `unix`.

## What it does not cover

Code the agent writes that a person later runs outside the policy.

## Tests

`cargo test`. `tests/launch.rs` runs commands through the built binary and checks each
refusal against the same command succeeding without the policy; `tests/broker.rs` does the
same through the broker and the user's real systemd manager (skipped without one).
