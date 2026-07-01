# LucAs · Linux Unified Compatibility Abstraction Subsystem

L1 milestone: load and run a static Linux ELF that calls
`write(1, "hello world\n", ...) + exit_group(0)`.

For L1, sotOs-LucAs is a static library linked into root. The ELF
loader and per-client syscall companion run inline in the root task.
The orchestrator/multi-client split (own process, cap delegation)
arrives in L3+.

See `LucAs-killer-feature-design`
for the full architecture.

## ABI Notes

- `/proc/self/fd/<n>` `readlink` is self-scoped and rendered from the lucAs
  truth-core fd table. Invalid or closed numeric fd entries return `-ENOENT`,
  matching Linux missing-entry behavior and the existing procfs backend path;
  valid socket/pipe/special fd entries render only synthetic per-session target
  strings. Reference captured in this workspace: Python `os.readlink` on host
  Linux for `/proc/self/fd/999` raises errno 2 (`ENOENT`). An Alpine container
  probe was attempted, but `alpine:3.20` was not available locally and network
  image pull was not performed.
