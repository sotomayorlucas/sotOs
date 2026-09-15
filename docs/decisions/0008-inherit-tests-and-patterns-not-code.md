# 0008 · Inherit test suites and design patterns, not source code

**Status:** accepted
**Date:** 2026-09

## Context

gVisor, Genode and DRAKVUF each solved problems sotOs is solving now: a Linux
ABI layer, a user-space VFS, and syscall telemetry that does not drown its own
consumer. The recurring question is how much of them to take.

## Decision

Inherit **oracles and architecture**, never runtimes. Specifically:

**Do not inherit**

- **gVisor's Sentry (Go).** Porting the Go runtime onto seL4 drags in a GC,
  goroutine M:N scheduling and a large memory footprint. That contradicts the
  properties sotOs exists to have: bounded latency, determinism, and no hidden
  allocation.
- **The Genode C++ framework.** Genode is an ecosystem, not a library: its own
  allocator hierarchy, its own capability model, and a layer over seL4 IPC.
  Embedding it inside a bespoke supervisor dissolves the design it was meant to
  support. (This is [0002](0002-libsel4-raw-no-framework.md) restated for a
  second framework, and the answer is the same.)
- **Mach 3.0 / L4Linux lineage.** Decades-old SMP assumptions, 1990s POSIX
  conventions, and IPC schemes modern microkernel research already discarded.

**Do inherit**

1. **gVisor's syscall test suite, as a compatibility oracle.** The first 80% of
   a Linux ABI is easy; the cost is the edge cases — undocumented `fcntl`
   behaviour, exact `clone` flag semantics, `mmap` flags like
   `MAP_FIXED_NOREPLACE`, and exact `errno` values. The suite is portable C++
   against the Linux API: compile it as ordinary ELF binaries and run it on
   sotOs to surface semantic divergence directly.
2. **gVisor's Platform/Sentry split, as a pattern.** Platform traps CPU
   transitions and maps memory; Sentry takes `(syscall_num, args)` and updates
   state without knowing how the trap happened. Keeping that boundary lets the
   Linux semantics be tested in user space on a Linux host before they ever run
   on seL4.
3. **Genode's modular VFS, as an interface design.** One dispatcher, each mount
   point a swappable plugin. Worth copying so the VFS does not grow into the
   supervisor as a monolith.
4. **DRAKVUF's event filtering, for the semantic gap.** Drop repetitive polling
   syscalls (`poll`, `epoll_wait`, `clock_gettime`) in the fast dispatcher and
   promote only state-mutating events — socket creation, port binds, memory
   injection, credential changes — to whatever consumes the graph.

## Rationale

Inheriting source costs runtime clashes and architectural impedance. Inheriting
a test suite costs a build, and buys an adversarial oracle written by people who
already paid for the edge cases. The differential-fidelity discipline this
project already applies against a real Alpine box is the same idea: measure
against something external rather than assert.

## Consequences

- The ABI gets a second oracle alongside the Alpine reference battery, and one
  that is far denser in edge cases.
- Items 2 to 4 describe boundaries sotOs already has in weaker form: `lucas`
  against `orch` is a Platform/Sentry split that is not yet testable off-seL4;
  sotFS has multiple backends but no plugin contract; sotTrace already faces the
  saturation problem — a single short demo run emits tens of thousands of serial
  bytes and a full one megabytes, which is exactly the firehose DRAKVUF filters.
  Treat these as directions to converge on, not as work already done.
- None of this is scheduled here. This note records the criterion so the next
  person does not relitigate it, and so "let's just vendor X" has an answer.
