# LUCAS · Linux Unified Compatibility Abstraction Subsystem

L1 milestone: load and run a static Linux ELF that calls
`write(1, "hello world\n", ...) + exit_group(0)`.

This binary (sotOs-lucas) acts as both ELF loader and per-client
syscall companion for L1. The orchestrator/multi-client split arrives
in L2+.

See `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`
for the full architecture.
