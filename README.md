# sotOs

> Capability-based OS in pure C, built directly on top of the seL4 microkernel — no framework intermediary. The research contribution is the Secure Transactional Objects (STO) abstraction.

**Status:** early scaffold · pre-bootstrap

## Quick start

```bash
git clone <repo-url> sotOs
cd sotOs
just bootstrap          # Installs deps, clones seL4 stack
just configure          # CMake configure
just build              # Compiles kernel + userland + boot image
just run                # Boots in QEMU
```

## Why sotOs in C, on libsel4 raw

Auditability line by line. Every line of userland is C plain. The only "framework" is libsel4 itself — the seL4 syscall bindings — plus a curated set of utility libraries from the seL4 community (`libsel4utils`, `libsel4allocman`, etc.) that we use as dependencies but treat as auditable code in `external/seL4_libs/`. No Genode (C++). No Microkit (codegen). No CAmkES (codegen).

## Architecture

See `docs/architecture/00-overview.md`.

## Layout

| Path | Purpose |
|---|---|
| `external/` | seL4 kernel, seL4_libs, util_libs, musllibc, seL4_tools. Populated by `bootstrap.sh`. Not versioned. |
| `src/root/` | Root task: boots first, sets up environment, spawns children. |
| `src/sto/` | STO server: receives IPC, runs OCC, manages registry. |
| `src/test/` | Test clients. |
| `include/sto/` | Shared protocol headers between server and clients. |
| `formal/` | TLA+ specs and Isabelle proofs. |
| `docs/` | Architecture, threat model, ADRs. |
| `patches/` | Patches to seL4/seL4_libs (last resort). |
| `scripts/` | Build/run helpers. |

## Contributing

Internal R&D · BASE4 Security. Contact: Lucas Sotomayor.

## License

MIT for our own code. We inherit BSD-2/GPLv2 from seL4 and the seL4_libs licenses where applicable.
