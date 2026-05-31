# sotOs

> Capability-based OS in pure C on top of seL4 · runs Linux ELF binaries unmodified through **sotBox** (LUCAS + STAR), with built-in transactional deception.

**Status (2026-05-22 baseline):** killer-feature roadmap L1-L10 minimal-viable complete. 41/41 smoke checks pass. Deception engine end-to-end: Forman-Ricci curvature monitor → sentinel tier promotion → Tier 1 ghost + Tier 2 phantom. sotShell operator console with 18+ commands. sotNet-δ transactional sendto. PTY VFS at /dev/p. OpenBSD lineage vendored.

**Latest (2026-05-31 · `v0.60.0`):** native Wayland compositor (L12), real-internet egress (virtio-net over QEMU NAT), a dynamic-linker path running real OpenSSL `libcrypto.so.3`, and **sottrace** — a native observability/tracing plane — now extended to observe an **inbound honeypot session end-to-end** (accept → recv → close + forensic payload capture). See "Recent additions" below.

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

## Recent additions (2026-05-31 · through v0.60.0)

| Version | Feature | Summary |
|---|---|---|
| **v0.60.0** | **sottrace v1 · inbound-honeypot observability** | An inbound adversary connection is observed end-to-end: `INBOUND_ACCEPT` → `CONN_CLOSE` (correlated by a per-connection `conn_id`) + full **forensic payload capture** (8-session LRU at the TCP ingest), dumpable via `sottrace payload <id>`. Plus `MIRROR_DROP` events (a Tier-2 adversary's silently-dropped persistence write becomes visible to the defender). Liveness via an `NBRecv`+poll fault loop; a parking honey-service sotbox + `just run-honeypot` (QEMU `hostfwd`). |
| **v0.59.0** | **sottrace v0 · observability plane** | Native trace plane (NOT a strace clone): per-sandbox lock-free SPSC rings written by a non-blocking `trace_emit` (never the WAL-blocking security bus), capturing syscall enter/exit (args+ret), trust-tier transitions, and deception events. Surfaced via the `sottrace` sotShell command + an opt-in live serial drain (`sottrace on`/`off`, default off → boots stay byte-identical). Bundled the N1 egress-read fix. |
| **v0.58.0** | **N3 dynamic linker** | Static→dynamic→multi-lib→real-OpenSSL: a PIE + `ld-musl` interpreter, file-backed lazy `mmap`, and a real Alpine `libcrypto.so.3` (4.5 MB) running in a sotBox (gate `[hello-ssl] libcrypto OK`). |
| **v0.53–0.55** | **sotNet real egress + TLS** | Reaches the real internet (virtio-net legacy vring fix over QEMU NAT · DHCP + TCP handshake + HTTP `301` on the wire), then a real TLS 1.2 handshake + bidirectional app-data over the byte-pipe, and a fake-C2 persona over TLS. |
| **v0.56–0.57** | **Native Wayland compositor (L12)** | Native Wayland substrate: AF_UNIX `wl_display.sync` round-trip + `wl_registry` globals/bind, in-OS (no Linux). |

## Recent additions (2026-05-22)

| Feature | Summary |
|---|---|
| **sotFS-θ rule pack** | Forman-Ricci curvature detects ransomware + lateral movement; fires `[sotfs-θ] RANSOMWARE candidate` on fixture |
| **Sentinel as sibling** | A3-Phase-B-v2: sentinel spawned as peer of orch, drives tier promotion via IPC round-trip |
| **sotNet-γ Ghost sendto** | Tier 1 sendto silently dropped (Ghost Connection); Tier 2 phantom redirect stub scaffolded |
| **sotNet-δ Phase 1** | Each sendto wrapped in STO transaction; rollback on ghost tier |
| **sotShell 18+ commands** | L4-Phase-D: full operator console with ls/cat/mkdir/rm/tail/grep/plant/ghost/phantom/promote/kill/sotnet/clear/quit + interactive mode |
| **L10 PTY full** | VFS backend mounted at /dev/p; busybox vi can open a pty |
| **OpenBSD lineage** | strlcpy/strlcat, arc4random ChaCha20 PRNG, mmap guard pages + ASLR jitter, pledge templates with sentinel audit |
| **41/41 smoke baseline** | Up from 33/33; covers L1-L10 + sotFS + sotNet + sotShell + sentinel workstreams |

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
| L9 ✓ | sotFS-θ Forman-Ricci curvature rules · ransomware + lateral-movement detection | `[sotfs-θ] RANSOMWARE candidate` fires on fixture |
| L10 ✓ | PTY VFS backend at /dev/p · busybox vi can access | `[vfs] /dev/p mounted` |
| L11-L13 | sotBox Gráfico (Wayland compositor + shadow GUI) | spec §12.5 · post-killer-feature |

All L1-L10 marks are "minimal viable" · core demo works, some deferred features documented per-milestone. 41/41 smoke regression checks pass.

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
│  · sotNet-δ: each sendto wrapped in STO transaction         │
│  · 16 untypeds delegated from root via cap_copy             │
└──────┬───────────────┬──────────────────────┬───────────────┘
       │ QUERY_STATUS  │ PROMOTE              │ SPAWN/etc.
       ▼               ▼                       ▼
┌──────────────┐ ┌────────────────────┐ ┌──────────────────────┐
│  sotShell    │ │  sentinel          │ │  root task            │
│  · 18+ cmds  │ │  · Forman-Ricci    │ │  · spawns all 4 sibs  │
│  · sotinfo   │ │    curvature rules │ │  · delegates untypeds │
│  · ls/cat/   │ │  · tier promotion  │ │  · sends SPAWN msgs   │
│    plant/    │ │    via IPC         │ └──────────────────────┘
│    ghost/    │ │  · audit trail     │
│    phantom   │ └────────────────────┘
│  · interactive        sto
│    mode      │ · transactional OCC
└──────────────┘   server (sotNet-δ)
```

See `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` for the architecture spec (sotBox tiers, LUCAS, STAR, sotBox Gráfico vision).

See `docs/superpowers/specs/2026-05-21-adr-005-sel4-syscall-rsp-save.md` for the kernel patch (ADR-005 · seL4 doesn't preserve user RSP on `syscall` trap; we patch `handle_fastsyscall` to save it).

## sotShell operator console

After boot, sotShell auto-runs a scripted demo, then polls serial for 100 ms. If you type any key (when QEMU runs with `-serial stdio`), you drop into interactive mode:

```
sotos> help
commands: sotinfo, list, sotnet, ls, cat, mkdir, rm, tail, grep,
          plant, ghost, phantom, clear, promote, kill, interactive, quit,
          sentinel-log, sottrace [on|off|payload <id>]

sotos> ls /tmp
  welcome           23 bytes  file
  honey-aws-creds  137 bytes  file
  ...

sotos> ghost 2
[orch] PROMOTE pid=2 tier 0 → 1 (Ghost Mode · writes silenced)
[sentinel-ext] operator promoted pid=2 to tier=1

sotos> sotnet
[sotnet] sotBox 1 · tier=0 · tx_pending=0
[sotnet] sotBox 2 · tier=1 · ghost sendto active

sotos> promote 2 2
[orch] PROMOTE pid=2 tier 1 → 2 (Mirror Phantom · honey active)
[sentinel-ext] operator promoted pid=2 to tier=2
```

The `plant` command writes a honey file into a sotBox VFS; `phantom` shows the current phantom-redirect stub status. All operator actions are logged to the sentinel audit trail.

The **sottrace** observability plane (v0.59+) surfaces the trace rings to the operator:

```
sotos> sottrace                      # snapshot recent events (syscalls + tier + deception)
  [sottrace] seq=509 pid=1 ENTER sys=2 arg0=0x401026
  [sottrace] seq=510 pid=1 EXIT  sys=2 ret=6
  [sottrace] ok · 24 events · 23 syscalls · 1 tier

sotos> sottrace on                   # opt-in live serial stream (default off)

# inbound honeypot (just run-honeypot · QEMU hostfwd tcp::18080-:80):
[sottrace] conn=1 ACCEPT from 10.0.2.2:56176 -> :80    # an adversary connected
[sottrace] conn=1 CLOSE rx=58 tx=0                      # session closed · 58 bytes in
sotos> sottrace payload 1            # dump that session's captured bytes
  [sottrace] payload conn=1 · found · 58 bytes (0 dropped)
```

The trace plane lives in orch's vspace, below the LUCAS ABI boundary, so a sandboxed process can't `ptrace`/enumerate it — though it adds no detectability beyond what LUCAS interception already implies (timing side-channels exist).

## Layout

| Path | Purpose |
|---|---|
| `external/` | seL4 kernel, seL4_libs, util_libs, musllibc, seL4_tools. Populated by `just bootstrap`. Not versioned. |
| `src/root/` | Root task: boots first, spawns orchestrator, delegates untypeds, sends SPAWN messages. |
| `src/orch/` | lucas-orchestrator process: sotbox_table, shared fault loop, spawn/fork/execve/wait4/pipe/dup2 implementations, ORCH_OP_QUERY_STATUS for sotShell. |
| `src/lucas/` | LUCAS library: syscall handlers (handlers_fs/proc/mem.c), VFS (vfs.c + backends_static.c with Alpine/Ubuntu/honey + backends_proc.c with /proc synthesis), ELF loader, fault loop dispatch. |
| `src/sotshell/` | sotShell native binary: 18+ operator commands, interactive mode, queries orch + sentinel via IPC. |
| `src/sentinel/` | Sentinel sibling process: Forman-Ricci curvature rules, anomaly detection, tier promotion via IPC, pledge audit trail. |
| `src/sotnet/` | sotNet stack: UDP routing through sotnet, Ghost sendto (Tier 1 silent drop), Phantom redirect stub (Tier 2), STO-backed transactional sendto (δ Phase 1). |
| `src/sto/` | STO server (OCC transactional object server · used by sotNet-δ for sendto wrapping). |
| `src/test/` | Test fixtures: lucas_hello, lucas_fork_test (asm), lucas_busybox (Alpine prebuilt). |
| `include/lucas/` | LUCAS shared protocol headers + Linux ABI types. |
| `include/orch/` | Orchestrator IPC protocol + sotBox type aliases. |
| `formal/` | TLA+ specs (STO concurrency) and Isabelle proofs (refinement) from Phase 1. |
| `docs/superpowers/specs/` | Architecture spec + ADRs. |
| `docs/superpowers/plans/` | Per-milestone implementation plans (L1, L2, L3a, L3b, etc.). |
| `patches/kernel/` | seL4 kernel patches (currently: ADR-005 user-RSP save on syscall trap). |
| `scripts/` | Build / run helpers. |

## Contributing

Lucas Sotomayor.

## License

MIT for our own code. We inherit BSD-2/GPLv2 from seL4 and the seL4_libs licenses where applicable.
