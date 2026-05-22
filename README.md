# sotOs

> Capability-based OS in pure C on top of seL4 · runs Linux ELF binaries unmodified through **sotBox** (LUCAS + STAR), with built-in transactional deception.

**Status (2026-05-22):** killer-feature roadmap L1-L8 minimal-viable complete. Booted in QEMU with sotShell printing `sotinfo`, busybox running under VFS + fork + pipes + execve, Tier 1 ghost mode rolling back writes, Tier 2 mirror phantom serving honey credentials.

## What it is

sotOs is a **transactional deception substrate** for security R&D. Every Linux process runs inside a **sotBox** that LUCAS makes look like Linux from the ABI side, and that STAR can promote between three tiers without the process noticing:

- **Tier 0 · Transparent Pass-Through**: real syscalls, real state. Default.
- **Tier 1 · Ghost Mode**: writes silently rolled back; binary believes it succeeded.
- **Tier 2 · Mirror Phantom**: reads return sentinel-planted honey content (e.g. fake `/etc/passwd` with admin/backer/ops users) instead of real distro files.

A privileged sotShell sees every sotBox and its tier. The asymmetry — the process can't tell which tier it's in; the operator can — is the killer feature.

## Quick start

```bash
git clone <repo-url> sotOs
cd sotOs
just bootstrap          # installs deps · clones seL4 stack into external/
just configure          # CMake (idempotent · uses settings.cmake)
just build              # compiles kernel + orchestrator + sotShell + busybox + tests
just run                # boots in QEMU · serial stdio shows the L1-L8 demo
```

Expected serial output (key milestones · all in one boot):

```
[orch] BOOTSTRAP · 16 untypeds delegated · vka ready
══════════════════════════════════════════════════════
  sotShell · operator console · L4 minimal viable
══════════════════════════════════════════════════════
sotos> sotinfo
...
you are NOT on Linux. you are on sotOs.

[ghost] pid=1 write(fd=1, ..., 35 bytes) · SILENT (rollback #1)     ← L6 Tier 1
[vfs] TIER 2 · honey content active                                  ← L7
[honey] pid=1 read /etc/passwd · count=1                             ← L8
admin:x:1000:1000:Administrator,,,:/home/admin:/bin/bash             ← honey
backer:x:1001:1001:Backup Service,,,:/var/backups:/bin/bash
ops:x:1002:1002:OpsEng,,,:/home/ops:/bin/bash
[vfs] profile = UBUNTU                                                ← L5
```

(Earlier demos · L1 hello-world, L2 `ls /etc`, L3 `sh -c "ls /etc | grep passwd"`, L3c `cat /proc/self/maps` · also fire under their tiers, subject to the known allocman-pool exhaustion limit · see the spec.)

## Roadmap

| ID | Scope | Demo |
|---|---|---|
| L1 ✓ | static Linux ELF loader + 10-syscall companion | hello-world prints |
| L2 ✓ | VFS + 30+ syscalls + kernel patch ADR-005 | `busybox ls /etc` lists fake files |
| L3a ✓ | orchestrator-as-process + fork + wait4 + cap delegation | fork_test asm fixture |
| L3b ✓ | execve + pipe + dup2 + true concurrency (shared fault EP + badges) | `sh -c "ls /etc \| grep passwd"` |
| L3c ✓ | signals + ioctls + /proc/self/maps synthesis | `cat /proc/self/maps` shows credible Linux map |
| L4 ✓ | sotShell + sotinfo · operator console (asymmetry property) | sotShell reveals truth |
| L5 ✓ | profile system (Alpine + Ubuntu) | `cat /etc/os-release` switches distro |
| L6 ✓ | Tier 1 Ghost Mode · silent write rollback | `[ghost] SILENT` log, binary unaware |
| L7 ✓ | Tier 2 Mirror Phantom · honey content overlay | `cat /etc/passwd` shows honey users |
| L8 ✓ | honey-access tracking · attack-intent telemetry | `[honey] read · count=N` per access |
| L9-L11 | sotBox Gráfico (Wayland compositor + shadow GUI) | spec §12.5 · post-killer-feature |

All L1-L8 marks are "minimal viable" · core demo works, some deferred features documented per-milestone (sentinel process, runtime tier promotion, honey-planting API, tmpfs, interactive console).

## Why C, on libsel4 raw

Auditability line by line. Every line of userland is C plain. The only "framework" is libsel4 itself · the seL4 syscall bindings · plus a curated set of utility libraries from the seL4 community (`libsel4utils`, `libsel4allocman`, etc.) that we use as dependencies but treat as auditable code in `external/seL4_libs/`. No Genode (C++). No Microkit (codegen). No CAmkES (codegen).

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Linux ELF (busybox, custom asm, etc.)                      │
│  · runs as a normal seL4 user TCB                           │
│  · executes `syscall` instruction normally                  │
│  · binds to a BADGED copy of orch's shared fault EP         │
└──────────────────────┬──────────────────────────────────────┘
                       │ syscall fault (label=2)
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  lucas-orchestrator (separate seL4 process)                 │
│  · owns the sotbox_table (per-sotBox state)                 │
│  · runs the shared fault loop · dispatches by badge         │
│  · LUCAS translates Linux syscalls (~40 implemented)        │
│  · STAR tier dispatch: Tier 0 / 1 (ghost) / 2 (honey)       │
│  · 16 untypeds delegated from root via cap_copy             │
└──────┬──────────────────────────────────────┬───────────────┘
       │ IPC ORCH_OP_QUERY_STATUS             │ IPC ORCH_OP_SPAWN/etc.
       ▼                                       ▼
┌─────────────────────────┐         ┌──────────────────────────┐
│  sotShell (native)      │         │  root task                │
│  · sees the truth       │         │  · spawns orch + sotShell │
│  · sotinfo command      │         │  · delegates untypeds     │
│  · prints sotBox table  │         │  · sends SPAWN messages   │
└─────────────────────────┘         └──────────────────────────┘
```

See `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` for the architecture spec (sotBox tiers, LUCAS, STAR, sotBox Gráfico vision).

See `docs/superpowers/specs/2026-05-21-adr-005-sel4-syscall-rsp-save.md` for the kernel patch (ADR-005 · seL4 doesn't preserve user RSP on `syscall` trap; we patch `handle_fastsyscall` to save it).

## Layout

| Path | Purpose |
|---|---|
| `external/` | seL4 kernel, seL4_libs, util_libs, musllibc, seL4_tools. Populated by `just bootstrap`. Not versioned. |
| `src/root/` | Root task: boots first, spawns orchestrator, delegates untypeds, sends SPAWN messages. |
| `src/orch/` | lucas-orchestrator process: sotbox_table, shared fault loop, spawn/fork/execve/wait4/pipe/dup2 implementations, ORCH_OP_QUERY_STATUS for sotShell. |
| `src/lucas/` | LUCAS library: syscall handlers (handlers_fs/proc/mem.c), VFS (vfs.c + backends_static.c with Alpine/Ubuntu/honey + backends_proc.c with /proc synthesis), ELF loader, fault loop dispatch. |
| `src/sotshell/` | sotShell native binary: queries orch via IPC, prints sotinfo. |
| `src/sto/` | STO server (Phase 1 · OCC for sotOs-native clients). Background of project, not the killer-feature focus. |
| `src/test/` | Test fixtures: lucas_hello, lucas_fork_test (asm), lucas_busybox (Alpine prebuilt). |
| `include/lucas/` | LUCAS shared protocol headers + Linux ABI types. |
| `include/orch/` | Orchestrator IPC protocol + sotBox type aliases. |
| `formal/` | TLA+ specs (STO concurrency) and Isabelle proofs (refinement) from Phase 1. |
| `docs/superpowers/specs/` | Architecture spec + ADRs. |
| `docs/superpowers/plans/` | Per-milestone implementation plans (L1, L2, L3a, L3b, etc.). |
| `patches/kernel/` | seL4 kernel patches (currently: ADR-005 user-RSP save on syscall trap). |
| `scripts/` | Build / run helpers. |

## Contributing

Internal R&D · BASE4 Security. Contact: Lucas Sotomayor.

## License

MIT for our own code. We inherit BSD-2/GPLv2 from seL4 and the seL4_libs licenses where applicable.
