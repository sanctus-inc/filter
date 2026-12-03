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

## What it does not cover

Work a restricted process asks an unrestricted one to do: `systemd-run --user`, D-Bus
activation, a job server listening on a socket. Leave such sockets out of `unix`, or
put a broker in front of them that performs only the permitted operation. Code the
agent writes that a person later runs outside the policy is also outside its reach.

## Tests

`cargo test`. The tests in `tests/launch.rs` run commands through the built binary and
check each refusal against the same command succeeding without the policy.
