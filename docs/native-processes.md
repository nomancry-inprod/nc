# Direct child processes

Use these builtins in a native NC program with `uses [Proc]`. The executable
and each argument are separate values. The runtime calls CreateProcessW on
Windows and posix_spawnp on Linux. It never expands variables, pipes, wildcards
or redirections. An empty argument is preserved. Pass a native executable, not
a command line or a batch file.

```nc
mod child

pub fn main() -> i64 uses [Proc] {
    let status = proc_exec("git", ["status", "--short"], ".")
    if status != 0 { return 1 }
    let child = proc_spawn("./bin/server", ["serve", "--port", "7432"])
    if child <= 0 { return 1 }
    // Check the service's readiness and use it here.
    if !proc_stop(child) { return 1 }
    return 0
}
```

- `proc_exec(program, args, cwd)` waits and returns the program exit status
  (`128 + signal` for signal termination on Linux). A negative result indicates
  launch or wait failure. The child inherits standard streams. Pass an empty
  working directory to inherit the caller's directory.
- `proc_spawn(program, args)` returns a positive token on launch and -1 on
  failure. Startup success alone does not guarantee application readiness.
  The service runs in the caller's directory.
- `proc_stop(token)` consumes the token once. It accepts only children registered
  in this NC program. It collects children that already exited, returns false
  on unknown tokens, and waits before returning success. Linux sends TERM,
  then KILL after a bounded grace period. Windows stops the owned process
  through its retained process handle. This controls the direct child only.
- Stop each child on success and on failure. Normal program exit also tries
  to collect remaining children. Forced termination can bypass exit handlers.
- `fs_rmdir(path)` under `FS.Write` removes an empty directory or succeeds if
  it is already absent. It never deletes its contents.

The `allow_cmds` policy matches the executable name exactly. A nonempty working
directory and `fs_rmdir` are checked against `allow_paths`. Use trusted
executable locations and validate arguments for the target program. A child
runs with the caller's OS privileges. Existing `proc_run` and `proc_status`
keep their command-string semantics.
