# sotOs

> A capability-based operating system written in pure C on the **seL4** microkernel
> that runs **unmodified Linux ELF binaries** inside isolated **sotBox** sandboxes —
> with **transactional deception** built into the substrate. A process can be moved,
> without noticing, from "real machine" to "controlled maze"; the operator sees the
> truth, the intruder does not. That asymmetry is the whole point.

**Status:** latest tag **`v1.4.0-labyrinth-validation`**; `main` HEAD adds the
**`v1.5` 24h-real-KVM endurance** harness (OPENED — built + smoke-validated; the
literal 24h run is the operator's next step). A parallel **`v2.x`
compatibility-host** line (real software over a real VFS + a real Wayland
compositor) also ships on `main`. Built with `just` + CMake + Ninja — **not** cargo;
plain C, `libsel4` the only framework dependency.

---

## Table of contents

1. [What it is](#what-it-is)
2. [The deception model](#the-deception-model)
3. [Architecture](#architecture)
4. [What runs on it](#what-runs-on-it)
5. [Network identity — the indistinguishable wire face](#network-identity)
6. [The four Pillars](#the-four-pillars)
7. [The milestone lines (v1.x · v2.x)](#the-milestone-lines)
8. [Build & run](#build--run)
9. [Validation & gates](#validation--gates)
10. [Repository layout](#repository-layout)
11. [Honest limitations](#honest-limitations)
12. [Terminology](#terminology)
13. [Documentation index](#documentation-index)
14. [Author & license](#author--license)

---

## What it is

sotOs is a **deception substrate for security R&D** — a host that looks and behaves
exactly like a real, valuable production machine (an Ubuntu/nginx box with
credentials, files, services and a normal network face), but is in fact a
controlled maze. An attacker who breaks in believes they are on a real target; we
watch everything they do, contain everything they try, and they never reach
anything real.

Every Linux process runs inside a **sotBox**: a sandbox that **LUCAS** (the
per-sandbox Linux-ABI supervisor) makes look like Linux from the ABI side, and that
**STAR** (the deception engine) can promote between three tiers *without the process
noticing*:

| Tier | Name | What the process experiences |
|---|---|---|
| **Tier 0** | pass-through | real syscalls, real state. The default. |
| **Tier 1** | write-silenced (*"Ghost"*) | writes are silently rolled back; the binary believes they succeeded. |
| **Tier 2** | content-swapped (*"Phantom"*) | reads return decoy/**canary** content (e.g. a fabricated `/etc/passwd`, planted AWS keys) instead of real state. |

A privileged operator console (**sotShell**) sees every sotBox and its tier. **The
process cannot tell which tier it is in; the operator can.** That asymmetry is the
killer feature — promotion is a pointer swap between *categorical functors*
(`F_0`/`F_1`/`F_2`), so it is instantaneous and invisible.

It is built on **seL4**, a microkernel with machine-checked correctness proofs,
which is what lets the "you can't actually break out" claim rest on isolation by
construction rather than on hope. sotOs runs as the root task above it.

---

## The deception model

The same three-tier model applies across **four planes**, so the maze is coherent
no matter how the intruder probes:

- **Filesystem** (`sotfs`) — Tier 1 silences writes; Tier 2 serves canary files. A
  Forman-Ricci **graph-curvature** detector watches the access graph and flags
  ransomware / lateral-movement patterns.
- **Syscall / ABI** (`LUCAS`) — ~40 Linux syscalls implemented; the cardinal rule is
  **zero `ENOSYS` for anything an attacker would touch** (an unimplemented syscall is
  the single most common honeypot tell). Dangerous calls (`mount`, `ptrace`,
  `init_module`, …) are *captured as intel* and return a believable hardened-host
  error, never a crash.
- **Network** (`sotnet` + `net-synth`) — outbound: Tier 1 silences `sendto`, Tier 2
  diverts to a synthetic responder. Inbound: a full honeypot face on `:22`/`:80`/`:443`
  (real SSH transport, real TLS 1.2/1.3 termination, response profiles).
- **Graphics** (`wayland-compositor`) — a native, in-OS Wayland compositor; an `F12`
  toggle flips the on-screen session between the honey view (what the attacker sees)
  and the operator's truth view.

Everything an intruder does is recorded by **sottrace**, a native observability
plane that is *invisible by construction* (the observer lives outside the sotBox's
address space, so `ptrace(TRACEME)` returns 0 and `/proc/self/status` shows
`TracerPid: 0`).

---

## Architecture

```
        ┌───────────────────────────────────────────────────────────────┐
        │                     seL4 microkernel (x86_64)                   │
        │   + sotOs patches:  ADR-005 (syscall RSP save)                  │
        │                     ADR-006 (per-TCB Linux-ABI syscall route)   │
        └───────────────────────────────────────────────────────────────┘
                                      ▲  capabilities / IPC
        ┌─────────────────────────────┴─────────────────────────────────┐
        │  root task  →  orch (orchestrator, root server)                 │
        │     • sotbox_table (up to 8 live sandboxes)                     │
        │     • per-sotBox ARENA allocator (one untyped → O(1) revoke)    │
        │     • the shared fault loop (Linux syscalls arrive as faults)   │
        └─────────────────────────────┬─────────────────────────────────┘
                                      │
   ┌───────────────┬──────────────────┼───────────────┬──────────────────┐
   ▼               ▼                  ▼               ▼                  ▼
 LUCAS           STAR              sotShell        daemons            sotBox(es)
 Linux-ABI     deception        operator console   anomaly · procd    unmodified
 supervisor    functors          (truth view)      sotfs · sotnet     Linux ELF
 (~40 sys-     F_0/F_1/F_2                          net-synth          (busybox,
  calls,        (tier =                             sottrace           python, doom,
  per-box)      pointer swap)                       sotcron · sotinit  gtk, …)
                                                    wayland-compositor
```

**Core pieces** (all under `src/`):

| Component | Role |
|---|---|
| `patches/kernel/` | the only kernel changes: ADR-005 (save RSP on syscall), ADR-006 (per-TCB `linuxABI` flag routes Linux syscalls to LUCAS as faults). Everything else is unmodified seL4. |
| `orch/` | the root server. Owns the sotbox table, the per-sotBox **arena** (a whole untyped delegated per sandbox → wholesale `seL4_CNode_Revoke` reclaim, O(1), zero-leak), and the fault loop that dispatches every guest syscall. |
| `lucas/` | the per-sandbox **Linux-ABI supervisor** — syscall dispatch (`dispatch.c` → `handlers_{fs,proc,mem,net,abi}.c`), the VFS with 7 backends (`backends_*.c`: static persona, `/proc`, sotfs, pty, musl sysroot, binstore, doom-wad), threading/futex, the dynamic loader (real `ld-musl`, lazy file-backed `mmap`), pledge/unveil. |
| `lucas/functor.c` | **STAR** — the categorical deception functors `F_0`/`F_1`/`F_2`/`F_0e`; a tier transition is a pointer swap. |
| `anomaly/` | the suspicion monitor (formerly "sentinel") — Forman-Ricci curvature rules; replies authoritative tier promotions back to LUCAS. |
| `sotfs/` | the virtual filesystem: WAL-backed, virtio-blk on a 128 MiB image, Tier-2 canary isolation, `graph_curvature.c` ransomware/lateral detector. |
| `sotnet/` + `net-synth/` | the network stack (ARP/DHCP/UDP/TCP/DNS) and the inbound honeypot responder (HTTP / real SSH / real TLS, response profiles, BearSSL primitives). |
| `sottrace/` | the observability plane — per-sotBox lock-free SPSC rings, non-blocking `trace_emit`, inbound-session forensic capture, anti-ptrace invisibility. |
| `wayland-compositor/` | a native in-OS Wayland compositor (`wl_shm` framebuffer, `wl_seat` input, `xdg_shell`) — real Wayland clients render against it with no Linux underneath. |
| `procd/`, `sotcron/`, `sotinit/` | process/lifecycle daemon, cron/timer scheduler, systemd-style unit launcher. |
| `sotshell/` | the operator console (18+ commands: `sotinfo`, `ls`/`cat`, `install`, `silence`, `promote`, `kill`, `sottrace …`, the demo driver). |
| `sto/` | Serializable Transactional Objects (OCC) — the transactional core behind Tier-1 rollback. |

---

## What runs on it

Real, **unmodified** Linux software — loaded as ELF, dynamically linked against real
Alpine `ld-musl`, with libraries lazily `mmap`'d on first touch:

- **busybox** — a full interactive `sh -i` honey shell over SSH (`cat /etc/passwd`,
  `id`, `ls -la`, pipes, `grep` … all resolve; writes are Tier-2 contained).
- **CPython 3.12** — an attacker's `python3 -c …` runs, contained in a fresh Tier-2
  heavy arena, and is reaped.
- **DOOM** — `doomgeneric` runs the engine and renders frames, both to `/dev/fb0` and
  (v2) over the real Wayland compositor via `wl_shm`.
- **SDL2 2.30** — the full real SDL2 software-render path over `wl_shm`.
- **GTK3** — an unmodified Alpine GTK3 app renders a Cairo window over the real
  Wayland compositor (no EGL), clearing 9 distinct ABI/loader walls along the way.
- **OpenSSL** — real `libcrypto.so.3` (4.5 MB) lazily mapped and executed.
- **TCC** — an in-OS C compiler that compiles + JIT-runs freestanding and
  musl-hosted programs.

---

## Network identity

The first thing a scanner fingerprints is the wire. sotOs is **byte-for-byte
indistinguishable from a real `nginx:alpine`** there — the deception holds against
automated tooling, not just humans:

- **TLS 1.2 + TLS 1.3**, hand-rolled on BearSSL primitives (no library swap): suites
  `0x1301`/`0x1302`/`0x1303`, groups X25519 / P-256 / P-384, HelloRetryRequest,
  record fragmentation, RFC 7627 EMS. The **JA3S / JA4S fingerprint is byte-exact vs
  real nginx**, verified live and against RFC/NIST test vectors.
- **Real SSH-2.0 transport** — a real `ssh -v` completes curve25519-sha256 KEX +
  AES-128-CTR/HMAC-SHA-256 + userauth, then a real busybox shell over the RFC 4254
  connection protocol. (Validated against a from-scratch *verifying* client and real
  `github.com:22` / `gitlab.com:22`, after a subtle "SSH signs `SHA256(H)`, not `H`"
  bug that a non-verifying client had hidden.)
- **TCP/IP stack fingerprint** — measured per-path IP-ID / DF coherence, window/MSS
  options matching a real Linux, nmap-probe quirks.

---

## The four Pillars

The v1.0 north-star decomposes into four properties, each gated, not asserted:

1. **Semantic deception** — the FS, syscall, network and graphics planes are all
   coherent with a real production host (zero `ENOSYS` tells; nginx-exact TLS;
   credible recon). *(cert pointers throughout `docs/`)*
2. **Zero-leak, anti-DoS runtime** — the per-sotBox arena reclaims everything via
   `seL4_CNode_Revoke`; fork-bombs are quarantined. **Measured drift: 0.000
   frames/spawn** (the historical ~7.3 residual was closed in `v0.86.0-zero-leak`).
3. **`sottrace` observability** — full syscall/FS/network forensics, **invisible by
   construction** (anti-ptrace cert). *(`docs/sottrace-invisibility-cert.md`)*
4. **Validation run** — concurrent multi-malware containment + sustained soak.
   *(`docs/pillar4-validation-cert.md`)*

---

## The milestone lines

sotOs has shipped along two complementary lines, both on `main`:

**`v1.x` — the deception-host line** (prove it *deceives / contains / endures*):

- `v1.0.0-deception-host` — the four pillars composed; TLS 1.2 JA3S + TLS 1.3 ε1; the
  freeze that caught & fixed a fork/text-lifetime bug.
- `v1.1`–`v1.3` — TLS 1.3 "pozo ε" completed: P-256/P-384 (ε2), AES-256-GCM +
  ChaCha20-Poly1305 full suite set (ε3), **JA3S/JA4S byte-exact** (ε4).
- **`v1.4.0-labyrinth-validation`** — the adversarial campaign: 5 gates
  (deception-recon, **escape-deny**, tls-matrix, interactive-workload, lifetime-soak)
  prove **DECEIVES / CONTAINS / ENDURES**. *(`docs/labyrinth-validation-cert.md`)*
- **`v1.5` 24h-real-KVM endurance (OPENED)** — `just v15-endurance`: a host-supervised
  relaunch loop that sustains continuous spawn/reap churn for a wall-clock day on real
  KVM and archives an auditable evidence bundle (build hash, serial logs, memory/cslot
  timeseries, fault scan, restart rate, final state). Harness **smoke-validated** (25
  boots, 0 faults, zero-leak); the literal 24h run is the operator's next step.
  *(`docs/v1.5-endurance-cert.md`)*

**`v2.x` — the compatibility-host line** (run real software with no special-casing —
compatibility is deception's multiplier):

- `v2.0.0-terminology-foundation` — the metaphor→neutral rename (see
  [Terminology](#terminology)).
- **`v2.4.0-compat-host`** — real-VFS sysroot → real `libwayland` → SDL2 software
  render over `wl_shm` → Doom over Wayland → **GTK3 renders over the real Wayland
  compositor**. Reusable LUCAS/kernel fixes benefiting all guests (futex-wake,
  statfs-ABI, `MAP_SHARED`-RO, heavy arena, dynamic-loader caps).
  *(`docs/v2-compat-host-cert.md`)*

> Earlier history (the L1–L10 "killer-feature" roadmap, the sotFS/sotNet/sottrace
> bring-up) is in `CHANGELOG.md` and `docs/HORIZON.md`.

---

## Build & run

**Prerequisites:** a Linux host with **`/dev/kvm`** (KVM is required — there is no
software fallback), `just`, CMake, Ninja, GCC, QEMU (`qemu-system-x86`), Python 3,
and the usual build tools. `bootstrap.sh` installs Fedora deps; see `ONBOARDING.md`
for other distros.

```bash
git clone <repo-url> sotOs && cd sotOs
just bootstrap     # clone the seL4 stack into external/ + vendor & patch BearSSL  (~5 GB, once)
just configure     # CMake (idempotent · uses settings.cmake)
just build         # kernel + orch + LUCAS + daemons + sotShell + busybox + the 128 MiB sotfs.img
just run           # boot in QEMU (serial stdio) → the deception demo → the sotos> prompt
```

First build is ~5–10 min; incremental builds are seconds. Build outputs land in
`build/images/{kernel-x86_64-pc99, sotOs-root-image-x86_64-pc99, sotfs.img}`.

**Key recipes** (`just <name>`; see the `justfile` for all ~40):

| Recipe | What it does |
|---|---|
| `run` / `run-headless` / `run-interactive` | boot the demo (interactive / piped / with virtio-keyboard) |
| `run-honeypot` | boot the inbound honeypot (forwards `:22`/`:80`/`:443`) |
| `v15-endurance` | the v1.5 24h-real-KVM endurance run (`DURATION=86400` default) |
| `labyrinth-validate` | the v1.4 5-gate adversarial campaign |
| `run-soak` / `run-validate` / `run-churn` | Pillar-4 soak / 3-malware validation / spawn churn |
| `test-tls13-unit`, `test-ssh-kex-unit`, … | host-only deterministic unit suites (no QEMU) |
| `trace-on` / `trace-off` | toggle kernel + FS diagnostic traces (rebuilds) |

**Gotchas:**
- A stale `sotfs.img` can shadow a fresh build (rwbinstore persist-coupling) — if a
  boot looks wrong, `rm build/images/sotfs.img && just build`.
- The deep-boot gates need KVM and real timing; they are **soft/WARN** in a resource-
  starved dev sandbox and **hard** on the operator's KVM box (see below).

---

## Validation & gates

Validation is a battery of scripted probes, each checked against an **independent
ground truth** (a real nginx for the fingerprint, RFC/NIST vectors for crypto, the
seL4 capability model for containment) — nothing is asserted by hand.

**Gate scripts** (`tools/*-gate.sh`): `tls13-gate`, `ja3s-ems-gate`, `abi-gate`
(zero-ENOSYS), `escape-deny-gate` (the breakout battery — `..`/symlink/`/proc/fd`/
sensitive-write/persistence all contained with *plausible* errors), `ssh-{kex,auth,
shell,busybox,shell-fidelity}-gate`, `doom-gate`, `doomwl-gate`, `gtk-gate`,
`python-canary-gate`, `f12-gate`, `real-vfs-gate`.

**Runners** (`scripts/*.sh`): `labyrinth-validate.sh` (v1.4 5-gate campaign),
`pillar4-validate.sh` (3-malware + soak), `soak.sh` (leak-drift), and
`v1.5-endurance-run.sh` (the 24h relaunch loop + evidence bundle).

**The judging convention** (see `docs/v1.0-known-limitations.md`): deep-boot gates are timing-flaky
in the dev sandbox, so a run is judged by **regression-delta vs the parent** plus a
**composite fault scan == 0** across all serial logs (the scan deliberately excludes
the two normal-constant fault classes — `VMFault` page faults and the `UnknownSyscall`
Linux-ABI dispatch path). A single fatal fault would kill the run, so the liveness
markers (`survived` / `DONE` / `PASS`) are themselves part of the proof.

---

## Repository layout

```
src/            the OS: orch, lucas, anomaly, sotfs, sotnet, net-synth, sottrace,
                procd, sotcron, sotinit, wayland-compositor, sotshell, sto, root,
                + test/ (fixtures & host unit suites)
include/        public headers (orch/, lucas/, sotnet/, sottrace/, sotfs/, sto/, …)
patches/        kernel/ (ADR-005/006), bearssl/, sdl2/ — applied at bootstrap
tools/          *-gate.sh validation gates + JA3S/SSH/pcap analysis helpers
scripts/        build helpers (sotfs.img packers) + the validation runners
docs/           certificates, specs (docs/superpowers/), ADRs (docs/decisions/),
                the compatibility matrix, known-limitations, terminology
external/        the seL4 stack + vendored deps (gitignored; cloned by bootstrap)
formal/         TLA+ model of the STO transactional core
justfile        the build/run/test/validate entry points
```

---

## Honest limitations

This project trades on its own honesty, so the scope is stated plainly:

- **v1.5 endurance is OPENED, not yet run to 24h.** The harness + evidence pipeline
  are built and smoke-validated on real KVM; the literal 24h run is executed by the
  operator and fills the verdict. The v1.5 docs are a *methodology + harness* cert,
  not a "we ran 24h" claim.
- **v1.4 labyrinth is a scaled proxy** — a thorough single-session battery that
  measures and extrapolates, not (yet) a continuous-day run.
- **The endurance run is a relaunch loop**, not one 24h-uptime process (which would
  need an unbounded in-guest loop). It directly measures the restart rate and proves
  cold-reboot resilience; the longest single-boot uptime is reported so the claim is
  not over-read.
- **CI is build-only.** GitHub-hosted runners have no `/dev/kvm`; running the gate
  battery needs a self-hosted KVM runner.
- **Build provenance ≠ reproducible build.** The evidence build manifest pins the
  exact bytes that ran (sha256); it does not claim bit-for-bit reproducibility (the
  kernel/GCC embed a build-id).
- The dev-sandbox flakiness of deep gates, and a short list of deferred hardening
  items (CPU-spin DoS, 10k-scale pools, full ptrace semantics), are tracked in
  `docs/v1.0-known-limitations.md`.

---

## Terminology

Internal identifiers, log tags and CLI verbs use **neutral technical names** (a pure
rename, no behavior change). The full old→new mapping and the terms deliberately
**kept** (e.g. attacker-visible `/honey-*` paths, the `sotos-phantom` TLS cert CN,
real math/protocol names) live in **`docs/terminology.md`**. The headline mappings:

`phantom → synth` · `honey → canary` · `sentinel → anomaly` · `ghost → silenced`
(Tier 1) · `shadow → isolated` (Tier 2) · `ricci → graph_curvature` ·
`persona → response_profile` · `plant → install` · `freeze → quarantine`.

Historical docs and `CHANGELOG.md` keep the old names by design — they record what
shipped under those names.

---

## Documentation index

- **`docs/terminology.md`** — neutral-naming compatibility reference (read first).
- **`docs/v1.0-compatibility-matrix.md`** — what protocols/workloads/ABI are supported.
- **`docs/v1.0-known-limitations.md`** — the honest scope.
- **Certificates** — `docs/labyrinth-validation-cert.md` (v1.4 DECEIVES/CONTAINS/
  ENDURES), `docs/v1.5-endurance-cert.md` (24h endurance), `docs/v2-compat-host-cert.md`
  (real software), `docs/pillar4-validation-cert.md`, `docs/sottrace-invisibility-cert.md`,
  `docs/v1.0-release-cert.md`. Each maps every claim to its gate + code line.
- **Executive summaries** (leadership-facing 1-pagers) —
  `docs/labyrinth-validation-exec-summary.md`, `docs/v1.5-endurance-exec-summary.md`.
- **Specs & ADRs** — `docs/superpowers/specs/` (design specs), `docs/decisions/` (ADRs).
- **`ONBOARDING.md`** — environment setup + 5-minute quickstart.
- **`CHANGELOG.md`** — full version history.

---

## Author & license

Author: **Lucas Sotomayor**.

**MIT** for sotOs's own code; inherits **BSD-2-Clause / GPLv2** from seL4 and the
`seL4_libs` where applicable. Built on the [seL4 microkernel](https://sel4.systems/);
vendors BearSSL, musl, SDL2, doomgeneric and the seL4 library stack under their
respective licenses (fetched into `external/` at bootstrap). See [`LICENSE`](LICENSE).
