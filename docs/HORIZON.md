# HORIZON · Post-C5 Long-Horizon Plan

> **Status**: Planning document. Written at session close after the C1–C5 cluster.  
> **Scope**: Multi-session work items that require dedicated focus beyond the current
> sprint cadence. Each item is too large to dispatch as a single sub-task.  
> **Owner**: Operator / Lucas · updated between major sessions.

---

## Quick Reference — Effort Matrix

| Item | Dispatches (est.) | Dedicated sessions | Strategic axis |
|------|------------------|--------------------|----------------|
| L11 · Python on LUCAS | α/β/γ **DONE** (runs the demo) · δ+ε ~2–4 | 1 | Demo / ABI |
| L12 · Wayland compositor | 10+ | 4–6 | Demo / Graphics |
| L13 · wl_shm → STO buffer | 5–8 | 2–3 | Demo / Graphics |
| L14 · Shadow Compositor (Tier 2) | 8–12 | 3–5 | Deception / Graphics |
| L15 · sotBoot TPM measured boot | 10–15 | 4–6 | Identity / Security |
| L16 · Wine on LUCAS | 20+ | 8–12 | Demo / ABI |
| sotFS-δ · Isabelle DPO proof | 5–10 | 4–8 wks | Research |
| sotFS-κ · Isabelle functor soundness | 5–10 | 4–8 wks | Research |
| sotNet-γ Phase 3 · Phantom server | 3–5 | 1–2 | Demo / Deception |
| sotNet-δ Phase 2 · Rollback | 2–3 | 1 | Core / Network |
| L9 Concurrency story | ~5 | 1–2 | Core |
| sotShell extensibility | ~3 | 1 | UX |
| sotFS persistence v2 (WAL replay) | Done · v0.26.0-persistence-substrate |
| Init + Cron scheduler (Stage 7 β) | Done · v0.27.0-init-cron |
| Stage 7 γ · F_persistence + demo | Done · v0.28.0-f-persistence |
| sotnano · full-screen sotShell editor | Done · v0.29.0-sotnano |
| LUCAS POSIX surface (Spec A) | Done · v0.30.0-posix-surface |
| Sentinel heuristic (Spec B) | Done · v0.31.0-sentinel-heuristic |
| TCC -run in-sotOs (SP1) | Done · v0.32.0-tcc-run |
| TCC emit + sotfs load/run (SP2) | Done · v0.33.0-tcc-emit |
| SP2-migración (python+busybox → binstore) | Done · v0.33.1-tcc-migración (sto/shell deferred · orch_spawn_native CPIO-bound) |
| musl-linked tcc emit · hosted C in-OS | Done · v0.34.0-tcc-libc (/usr musl sysroot · printf hello runs) |
| Native-spawn ELF-from-bytes + migrate sto/shell (A1) | Done · v0.35.0-native-spawn (orch_spawn_native loads from bytes · sto/shell CPIO→binstore · binstore 5 entries) |
| Writable on-disk binstore + updatable TCC (A2) | Done · v0.36.0-rwbinstore (rwbinstore [80,92M) · `bininstall` · tcc runs from writable copy · persists simreboot) |
| procd reaper (Spec C) | ✅ DONE · procd-authoritative GC shipped (plan 2026-05-29-procd-authoritative-gc.md). Root cross-maps procd's 1 MiB SHM (RW→procd / RO→orch) via `sel4utils_map_page` on the child PD caps at fixed high vaddrs — the `vspace_share_mem` AND the `vspace_t`-abstraction paths both fault the leaky root vspace; `sel4utils_map_page` raw cap ops avoid the bookkeeping. orch drains procd's real event ring (retires the NTF-only synthesizer) and writes procd's authoritative `proc_t` state to the WAL in-process — procd's blocking `g_wal_attached` path stays retired (no procd→orch `seL4_Call`). WAL durability is CONTINUOUS: boot snapshot + per-drained-event mirror (`orch_procd_wal_mirror_slot` · captures runtime tier-changes/exits) + poweroff snapshot (verified: 28 procd_mut records incl. ZOMBIE + TIER_CHANGED 0→1→2). The records are a forward AUDIT TRAIL — replay scans but does not restore (re-applying a prior boot's procs into a fresh table would be wrong). Gates PROCD·xvm + WAL·procd-mut green; zero smoke regressions; clean poweroff. READER ARC SHIPPED (v0.49.0-procd-readers): the safe hot-path readers now consult procd's `proc_t` via a NEW bounded slot-direct accessor (`lucas_proct_load`/`lucas_proct_find_fake_pid` · bounded 64 · over `g_procd_shm_ro` · no 3× slowdown) — getppid (→procd ppid, gate PROCD·fproc·getppid_via_procd flips green) + phantom detection in wait4/kill/fork (bounded `procd_tier_load_bounded`). `g_procd_shm_base` stays 0 so getsid/getpgid keep randomized display_pid — anti-fingerprinting preserved by construction (mechanically verified). STILL OUT: (1) multi-gen ppid (caller_slot wiring); (2) getsid/getpgid read procd (breaks deception); (3) wait4/reap quick-path re-route (§5 "do NOT" · orch's v0.37.0 zombie ring stays the cache). |
| Demo log hygiene (C1) | Done · v0.38.0-loghygiene (STO fallback wording · canary creds · [trust] transition line · deception-policy banner · ricci human reading · mmap log coalescing) |
| Demo mode (C2 · 15-pt feedback) | Done · v0.39.0-demomode + v0.39.1 (phase banners · benign baseline · incident summary + `incident` cmd · post-attack integrity check · bounded claims). #3 guest-stdout tag redone correctly in v0.41.0-guest-channel (per-sotbox line buffering · serial_putc-only); #10 reproducible display_pid in v0.42.0-pidrand (separate stateless PRNG · ASLR untouched). **All 15/15 feedback items done.** |
| Performance benchmarks | **Done** · v0.40.0-benchmarks (IPC) + v0.44.0-bench-sto (per-bench STO session badges) + v0.45.0-sto-gc (registry GC · OCC-safe slot/commit_log/wrapped-pool reclaim) + v0.46.0-bench-iso (per-bench done-EP rendezvous → each runs alone). All 4 harnesses boot-driven + isolated + gated with clean numbers: IPC roundtrip median 6760 (p99 7072) · sto_ops commit 8284 · throughput 10000/10000 @ 37137 cyc/tx · sweep_cost flat ~600. docs/eval flow real. |
| Clean poweroff | Done · v0.43.0-poweroff (`poweroff`/`shutdown` cmd + unattended auto-poweroff · WAL checkpoint+flush then ACPI S5 port 0x604 · QEMU exits code 0 · no new cap / no QEMU flag) |

> **sotnano v2 deferrals** (out of scope for v0.29.0-sotnano): horizontal
> scroll (long lines truncate with a `>` marker), search-and-replace (only
> forward search is wired), files larger than the 8 KB gap buffer (rejected
> with a status warning), and goto-line. Tracked for a future sotnano v2.

---

## L11 · Python on LUCAS

> **STATUS (2026-05-30) · α/β/γ DONE — Python already runs.** A static
> CPython 3.12 (`python3.12-static` · 24 MB) loads from the binstore and runs
> the demo driver `agent_deception.py` (a ~15 KB multi-stage script doing real
> syscalls / file I/O) as a sotbox — it IS the deception demo's engine
> (`[spawn] load 'python3.12-static' · source=binstore` · `argv[0]=python3` ·
> `sotbox_init rc=0`). So "get Python running" is NOT future work. What REMAINS
> is L11-δ generality, re-scoped below: (1) Python's `threading` module on the
> futex-based GIL (the C-level clone/futex/cond machinery exists — the pthread
> `[cond-test] PASS` fixture passes — but `import threading` end-to-end is
> unverified); (2) a broader syscall surface for ARBITRARY Python programs
> (today's surface is tuned to what the demo script touches). Re-scoped effort:
> ~2–4 dispatches, not 5–7-from-scratch.

### Goal
`python3 -c 'import sys; print(sys.version); print(2+2)'` runs successfully
inside a sotbox without modification to the host.

### Why now / why later
Python unlocks a massive class of real-world workloads and is the first test
of a fully-threaded, signal-aware guest ABI. It is the natural predecessor to
any GUI workload (Wayland clients are often Python-based for prototyping).
It WAS deferred because the required syscall surface is roughly 30 new handlers
on top of the L1–L10 baseline — that surface has since landed enough to run the
demo (see STATUS above); only L11-δ/ε generality remains.

### Prerequisites
- clone+threading syscalls: `CLONE_VM`, `CLONE_FILES`, `CLONE_FS`,
  `CLONE_SIGHAND` — the full set for `pthread_create`
- `futex(FUTEX_WAIT/WAKE)` — Python's GIL is futex-based
- `getrandom` — mostly done via obsd-β, needs audit of flags
- `epoll_create1`, `epoll_ctl`, `epoll_wait` + `poll` — used by asyncio and
  the import machinery
- `sigaltstack` — Python installs alternate signal stacks
- `statfs` / `fstatfs` — Python import probes filesystem type
- `getdents64` with modern flags — directory iteration in importlib

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L11-α | ✅ **DONE** · Syscall stubs wired into the LUCAS dispatch table. | The demo's `agent_deception.py` runs without EFAULT panics |
| L11-β | ✅ **DONE** · Static musl-linked CPython 3.12 (`python3.12-static`, in the binstore). | Loads + runs from `source=binstore` (v0.33.1-tcc-migración) |
| L11-γ | ✅ **DONE** (exceeded) · Runs a real ~15 KB multi-stage script, not just hello-world. | `agent_deception.py` drives the full graded-attack demo, exit clean |
| L11-δ | ⏳ **OPEN** · Multi-threaded Python — `import threading; t.start(); t.join()` on the futex GIL. The C clone/futex/cond machinery exists (`[cond-test] PASS`); the Python `threading` module on top is unverified. | Thread joins cleanly, no GIL-futex deadlock |
| L11-ε | ⏳ **OPEN** · Broader syscall surface for ARBITRARY Python programs (today's surface is demo-script-tuned). | A non-demo Python program (e.g. `python3 -c 'import sys,os; ...'`) runs |

### Risk
- **Static Python is non-trivial to source.** CPython's build system assumes
  glibc; a musl-static build requires patching `configure` and disabling
  several extension modules. Upstream `python-static` Docker images exist
  but need verification of the ABI they expose.
- **GIL futex semantics.** LUCAS's futex stub must handle the private-futex
  (`FUTEX_PRIVATE_FLAG`) variant; Python 3.12+ uses `FUTEX_WAIT_BITSET`.
- **Import machinery is path-heavy.** `sys.path` probing hits dozens of
  `stat`/`open`/`getdents64` calls before a single module loads.

### Estimated effort
**α/β/γ shipped** (v0.33.1-tcc-migración · Python runs the demo). Remaining
L11-δ (threading) + L11-ε (arbitrary-program surface): **~2–4 dispatches · 1
session**, not 5–7-from-scratch.

---

## L12 · Wayland Compositor Process (Native sotOs)

### Goal
`wl_display_connect("/run/user/1000/wayland-0")` succeeds from inside a sotbox,
returning a valid `wl_display *`. The connection is routed to a sotOs-native
Wayland compositor process spawned by root via Path D.

### Why now / why later
Wayland is the long-term graphical story for sotOs. The first step
(compositor scaffold + UNIX socket emulation) is architecturally parallel to
the sotNet work and reuses the Path D pattern. It is deferred because it
requires AF_UNIX socket emulation in LUCAS (non-trivial), which is blocked on
having a working socket abstraction layer (sotNet-α through γ baseline).

### Prerequisites
- L11 (Python) **or** a static Wayland test client (e.g., `weston-info`
  compiled statically with musl)
- AF_UNIX socket emulation in LUCAS — LUCAS currently routes AF_INET via
  sotnet; AF_UNIX needs a parallel path routing
  `/run/user/1000/wayland-0` to a seL4 endpoint for the compositor process
- Shared memory / `memfd_create` in LUCAS (needed for L13 buffer sharing)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L12-α | sotOs-wayland-compositor scaffold. Root spawns a new sibling process (Path D pattern) at boot. Process opens a listening seL4 EP and registers a socket path in the VFS. | `ps` equivalent shows `sotos-wl-compositor` in process table |
| L12-β | UNIX socket emulation in LUCAS. `connect(AF_UNIX, "/run/user/1000/wayland-0")` is intercepted; LUCAS routes to the compositor's EP via a new `sotnet`-style socket channel. | LUCAS socket syscall handler dispatches AF_UNIX without ENOSYS |
| L12-γ | `wl_display` protocol handshake. The compositor implements the `wl_display.sync` round-trip; a static test client connects and receives the sync callback. | Test client exits 0 after sync |
| L12-δ | `wl_shm` buffer translation (see L13 for full detail). Compositor advertises `wl_shm` global; client allocates a shm pool. | Client receives `wl_shm` global event |
| L12-ε | `weston-info` or equivalent lists compositor capabilities. A static build of `weston-info` connects, iterates globals, and prints output. | Printed list includes at least `wl_compositor`, `wl_shm` |

### Risk
- **Wayland protocol surface is large.** Even a minimal compositor requires
  implementing ~10 core protocols (`wl_display`, `wl_registry`, `wl_compositor`,
  `wl_surface`, `wl_shm`, `wl_seat`, `xdg_wm_base`, ...). We likely write a
  minimal from-scratch compositor rather than porting wlroots.
- **AF_UNIX + SCM_RIGHTS.** Wayland uses `SCM_RIGHTS` to transfer file
  descriptors for shm buffers. LUCAS must handle `sendmsg`/`recvmsg` with
  ancillary data, which is more complex than regular send/recv.
- **VFS path registration.** The compositor socket path must appear in the
  sotOs VFS at `/run/user/1000/wayland-0`; currently VFS only has `/dev/p`
  and `/tmp` mounts.

### Estimated effort
**10+ dispatches · 4–6 weeks dedicated**

---

## L13 · wl_shm → STO Buffer Translation

### Goal
A Wayland client `mmap`'s a shared frame buffer (via `memfd_create` +
`wl_shm_pool`). The compositor reads the same buffer as an `STO_GraphicsBuffer`
capability, enabling transactional access control.

### Why now / why later
This is the bridge between the Wayland protocol and the STO object model. It
is what makes the graphical deception story (L14) possible: the sentinel can
atomically swap which `STO_GraphicsBuffer` the compositor reads, giving the
Tier 2 client a planted screen. It is deferred because it requires L12 to
exist first and requires extending the STO server with a new buffer type.

### Prerequisites
- L12-α + L12-β (compositor exists, UNIX socket routing works)
- `memfd_create` stub in LUCAS
- STO server extended with `STO_GraphicsBuffer` type (currently STO has
  `STO_Int` and scaffolding for `STO_File`)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L13-α | LUCAS intercepts `memfd_create`, `mmap` on shm fd, and `SCM_RIGHTS` ancillary fd transfer in `sendmsg`. | LUCAS logs these calls without ENOSYS; fd tracking table gains "shm_fd" entries |
| L13-β | Convert client's `mmap` region into `STO_GraphicsBuffer` cap allocation. LUCAS calls into STO server to register the physical pages as a cap. | STO server has `sto_alloc_graphics_buffer()` RPC; returns cap handle |
| L13-γ | Compositor receives the cap via wl protocol + reads buffer. On `wl_buffer.commit`, compositor resolves the `STO_GraphicsBuffer` cap and reads pixel data. | Compositor logs "frame received: WxH px" |
| L13-δ | `weston-simple-shm` draws one frame. Static build of `weston-simple-shm` connects, allocates shm pool, commits one frame. | Frame pixels visible in compositor's cap read |

### Risk
- **STO server extension.** Adding `STO_GraphicsBuffer` means defining a new
  cap type with a size field, a permissions model (client write / compositor
  read), and a transactional snapshot mechanism. This is a non-trivial STO
  server change.
- **Page ownership.** `memfd_create` pages live in the LUCAS address space;
  the compositor process is a separate seL4 thread with its own CSpace. The
  cap transfer mechanism must work across CSpaces.

### Estimated effort
**5–8 dispatches · 2–3 dedicated sessions**

---

## L14 · Shadow Wayland Compositor (STAR Tier 2 Graphical)

### Goal
A Tier 2 sotbox's Wayland connection is atomically capability-swapped to a
Shadow Compositor that serves operator-planted screen content. The sotbox
process believes it is drawing to a real display; it is actually rendering
into a deception framebuffer.

### Why now / why later
This completes the graphical deception trifecta: filesystem (sotFS-ι functor),
network (sotNet-γ phantom server), and graphics (shadow compositor). It is the
highest-impact demo item after the network deception work. It requires L12 +
L13 to be complete.

### Prerequisites
- L12 + L13 (Wayland infrastructure + STO buffer translation)
- L7-Phase-B: real shadow STO server operational (or its equivalent for
  Wayland cap swap)
- Sentinel can perform atomic cap swap on a Wayland compositor handle (new
  sentinel operation type)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L14-α | `sotos-wayland-shadow` process scaffold. Root spawns alongside the real compositor (both registered in VFS). Shadow compositor is initially unreachable. | Two compositor processes visible in process table |
| L14-β | Sentinel-driven atomic cap swap. Sentinel replaces the LUCAS socket routing entry for `wayland-0`: Tier 2 client's next `connect()` routes to shadow compositor instead of real compositor. | Tier 2 client's `wl_display_connect` returns a handle bound to the shadow compositor |
| L14-γ | Honey screenshot. Operator plants a fake desktop scene (static pixel buffer) in the shadow compositor. Tier 2 client's `wl_surface.commit` echoes back the planted buffer. | A screenshot tool run inside the Tier 2 sotbox captures the planted scene |
| L14-δ | Synthetic mouse/keyboard event injection. Shadow compositor injects synthetic `wl_seat` events (fake keystrokes, pointer movement) to influence Tier 2 client behavior. | Key injection demo: Tier 2 text editor receives planted keystrokes |

### Risk
- **Atomic cap swap mid-protocol.** If the Tier 2 client already has an open
  Wayland connection when the sentinel triggers, the swap must drain in-flight
  protocol messages without violating the `wl_display` object sequence number
  invariant. This may require a brief protocol flush / sync before swap.
- **Protocol state machine.** The shadow compositor must reproduce whatever
  protocol state the real compositor had at the moment of swap (global
  registry, surface state, etc.). A fresh shadow compositor starts with no
  state; the client may detect this as a protocol error.

### Estimated effort
**8–12 dispatches · 3–5 dedicated sessions**

---

## L15 · sotBoot — TPM Measured Boot

### Goal
Each ELF loaded by the root process extends a TPM PCR with the SHA-256 of
that ELF's content. `sotShell`'s `attestation` command queries the TPM driver
and prints the attested kernel hash chain.

### Why now / why later
TPM measured boot is the foundation of the trust chain story: "The system that
deception claims to be is provably the system that booted." It gates the
capability-sealed sotBox design (cap release only if TPM quote matches expected
PCR values). This is a hardware-level undertaking and is deferred because
it requires writing a TPM driver process from scratch.

### Prerequisites
- A TPM driver process (new root-spawned sibling via Path D). Options:
  - Port a minimal subset of libtpm2/tpm2-tss for user-space QEMU emulated TPM
  - Write a minimal TIS (TPM Interface Specification) protocol driver
- QEMU `-tpmdev` passthrough or emulated TPM (`-tpmdev emulator,id=tpm0 -device tpm-tis,tpmdev=tpm0`)
- PCI device enumeration in the root process (or direct MMIO if using
  TPM TIS port-based I/O at 0xFED40000)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L15-α | TPM driver process. Root spawns `sotos-tpmd` at boot; process issues `TPM2_CC_Startup(SU_CLEAR)` and `TPM2_CC_GetCapability` successfully. | `sotos-tpmd` logs "TPM ready, manufacturer=..." at boot |
| L15-β | PCR extension on ELF load. Root's ELF loader calls `sotos-tpmd` RPC `tpm_extend_pcr(pcr=11, sha256_of_elf)` for each loaded image (orch, sto, sotshell, ...). | PCR 11 has a non-zero value after boot; hash chain logged |
| L15-γ | `sotShell attestation` command. New sotShell command queries `sotos-tpmd` for a PCR 11 quote, formats it, and prints it to the operator. | `sotos> attestation` prints SHA-256 chain |
| L15-δ | TPM-sealed sotBox capabilities. Cap allocation for a Tier 2 sotbox is gated on a TPM quote: `sotos-tpmd` only releases the cap if PCR 11 matches an operator-approved value. | Modifying any loaded ELF causes Tier 2 sotbox cap allocation to fail with "attestation mismatch" |

### Risk
- **TPM is a hardware device.** TIS protocol requires precise timing and
  command/response buffer management. QEMU's software TPM is well-tested but
  the driver code to speak TIS from a seL4 user-space process must be written
  or ported from scratch.
- **PCR extend is one-way.** Mistakes in the PCR extension order require a
  full reboot to reset; the development cycle is slow.
- **seL4 device access.** The root process needs physical memory access to the
  TPM MMIO region. seL4's `seL4_IA32_IOPortIn`/`IOPortOut` or a frame cap to
  the MMIO region must be provisioned at boot.

### Estimated effort
**10–15 dispatches · 4–6 dedicated sessions**

---

## L16 · Wine on LUCAS

> **Spike recalibration (2026-06-06):** the Wine spike measured the real startup
> syscall surface + first wall on metal. See
> `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md`. Net: the "~50
> stubs" estimate recalibrates to **5** (3 trivial, 1 moderate, 1 avoidable);
> the gating cost is STRUCTURAL (real-file VFS for the `.so` tree — THE first
> wall — then MAP_FIXED address-space model + fault→signal delivery), not
> syscall count; go/no-go = **GO-after-prereq** (the real-file VFS backend).
> L16-α reorders: serve alpine's dynamic wine-9.0 tree, don't build static Wine.

### Goal
A static Windows PE32+ binary (e.g., `hello.exe`) runs inside Wine inside a
sotbox. Long-term: a real attacker-emulation fixture (a Windows malware sample)
executes under full sotOs observation.

### Why now / why later
Wine is the ultimate stress test of the Linux ABI surface LUCAS exposes. If
Wine runs, essentially anything runs. It also enables the "attacker brought
their own Windows tools" demo scenario. It is deferred because it requires a
nearly complete Linux ABI surface — roughly 50+ additional syscall handlers
beyond what L11 needs.

### Prerequisites
- L9 (true concurrency / multi-threaded orch) — Wine is heavily threaded
- L10 (PTY) — Wine's console subsystem needs a terminal
- L11 (Python) — Wine build tooling and test harness often use Python
- Full signal handling (`sigaction`, `rt_sigprocmask`, `sigreturn`)
- `mprotect` with execute permission (Wine's JIT emits code at runtime)
- `clone` with full flags including `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID`
- `ptrace` — Wine uses ptrace for its Windows exception model (optional;
  a static Wine build without ptrace may be feasible)
- ~50 additional syscall stubs beyond L11

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| L16-α | Static Wine build. Wine source compiled with `--without-x` `--without-opengl` against musl libc; produces a single static ELF or minimal ELF set. | `wine --version` prints version string from the static build |
| L16-β | LUCAS syscall expansion. ~50 additional handlers identified from `strace wine hello.exe` in reference; stubs wired. | No ENOSYS panics on `wine hello.exe` in LUCAS |
| L16-γ | First Win32 hello-world. `wine hello.exe` (a minimal PE32+ binary that calls `WriteConsoleA` + `ExitProcess`) runs to completion. | Output "Hello from Win32" in sotbox terminal |
| L16-δ | Attacker-emu fixture. A real Windows malware sample (e.g., a known-benign ransomware PoC from a research corpus) runs inside a Tier 2 sotbox; sotFS deception functor F_2 is active; sotNet-γ phantom server is active. | Malware completes its C2 beacon loop against the phantom server; no real file encryption occurs; all events logged |

### Risk
- **Wine has decades of Linux assumptions.** Wine's loader, signal-exception
  bridge, and ntdll PE loader assume a full glibc/Linux kernel ABI including
  edge cases that are poorly documented. A musl-static build may expose dozens
  of subtle issues.
- **JIT code generation.** Wine's x86 emulator (on x86_64 it mostly runs
  natively but still uses JIT trampolines) requires `mprotect(PROT_EXEC)` on
  writable pages. LUCAS must allow W^X transitions.
- **Scale of effort.** L16 is the largest single item in this document. It
  may warrant its own sub-session planning document.

### Estimated effort
**20+ dispatches · 8–12 dedicated sessions**

---

## sotFS-δ · Isabelle/HOL DPO Parallel-Independence Proof

### Goal
Mechanized proof in Isabelle/HOL that DPO parallel-independence is equivalent
to STO commit safety, for the five core sotFS rewrite rules.

### Why now / why later
The sotFS formal model asserts that concurrent sotFS rewrites commute (DPO
parallel-independence) and that this is equivalent to the STO OCC commit
protocol accepting both transactions. Making this precise and machine-checked
is the research contribution that distinguishes sotOs from "just another
capability OS." It is deferred because Isabelle proofs are research-grade work
measured in weeks, not dispatches, and require a sustained focused effort.

### Prerequisites
- Existing `formal/` tree in the repo (sotFS type graph and rewrite rule
  sketches already present)
- Isabelle/HOL toolchain installed + AFP (Archive of Formal Proofs) entries
  for `Graph_Transformation` / `DPO_Rewriting`
- A clear paper-level specification of the five rewrite rules as DPO spans
  (this may require writing the spec first before encoding in Isabelle)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| δ-α | Formalize sotFS type graph in Isabelle. Define node/edge type vocabularies, typing morphisms, and the five rewrite rule left-hand sides as Isabelle locales. | Isabelle theory file compiles without sorry |
| δ-β | Formalize the five rewrite rules as DPO spans. Each rule is a pair of morphisms `l ← K → r`; encode in Isabelle using AFP `DPO_Rewriting`. | All five spans well-typed in Isabelle |
| δ-γ | Prove parallel-independence theorem. For any two distinct rules applied to non-overlapping match sets, prove the standard DPO independence condition. | `theorem parallel_independence_sotFS: ...` proved without sorry |
| δ-δ | Refinement to STO OCC commit semantics. Define STO commit as a predicate; prove that DPO independence implies no OCC conflict and vice versa. | `theorem dpo_iff_sto_commit: ...` proved |

### Risk
- **Research-grade difficulty.** Encoding graph transformation in Isabelle
  requires familiarity with the AFP `Graph_Transformation` entry which is
  itself non-trivial. The proof may require novel lemmas not in AFP.
- **Spec drift.** If the STO OCC semantics change (e.g., due to L13 adding
  `STO_GraphicsBuffer`), the Isabelle encoding must be updated.

### Estimated effort
**5–10 dispatches · 4–8 weeks dedicated**

---

## sotFS-κ · Isabelle Soundness Theorem for Deception Functor

### Goal
Mechanized proof that no Linux-ABI observer can distinguish `F_sotbox` (the
deception functor mapping) from `F_0` (the identity, i.e., a real system).
Formally: the deception functor is a natural isomorphism in the category of
observable behaviors.

### Why now / why later
sotFS-κ is the capstone formal result. It makes the "asymmetric deception"
claim mathematically precise and machine-checked. It requires sotFS-δ as a
foundation (the DPO category must already be formalized).

### Prerequisites
- sotFS-δ landed (full DPO category formalized in Isabelle)
- A formal model of "Linux-ABI observer" (a morphism in the observation
  category that reads filesystem/network/process state)
- A precise definition of `lucas_functor_t` as an Isabelle locale mapping the
  real-system morphisms to sotbox morphisms

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| κ-α | Formalize `lucas_functor_t` as Isabelle locale. Define the functor's object map (real caps → sotbox caps) and morphism map (system calls → intercepted system calls). | Locale compiled, functor axioms stated |
| κ-β | Prove `F_0` (identity) trivially satisfies soundness. The identity functor makes the observation diagram commute trivially. | `theorem identity_functor_sound: ...` proved |
| κ-γ | Prove `F_1` (ghost functor) preserves observability. Ghost mode intercepts but does not modify; prove the observation category diagram commutes for all ghost rewrites. | `theorem ghost_functor_preserves_obs: ...` proved |
| κ-δ | Prove `F_2` (shadow functor) soundness via natural isomorphism. The shadow functor replaces real objects with planted ones; prove this is a natural isomorphism in the observation category (the substitution is undetectable by ABI-level observation). | `theorem shadow_functor_natural_iso: ...` proved |

### Risk
- Same as sotFS-δ (research grade, multi-month).
- **Definitional gap.** "Linux-ABI observer" needs a precise formal definition.
  What counts as observable? Process exit codes? File content? Network bytes?
  The boundary must be drawn precisely or the theorem is vacuous.

### Estimated effort
**5–10 dispatches · 4–8 weeks dedicated**

---

## sotNet-γ Phase 3 · Phantom Internet Server

### Goal
A fully scripted-persona phantom server responds to Tier 2 sotbox C2 attempts
with fake HTTP/TLS traffic. The Tier 2 process believes it has reached its
real C2 infrastructure; it is talking to a sotOs-controlled phantom.

### Why now / why later
This is the highest-leverage near-term demo item. It closes the network
deception story started in sotNet-γ Phase 1+2 and delivers the "C2 beacon
goes nowhere" scenario that is the core STAR Tier 2 demo. It builds directly
on existing Phase 2 scaffold with no new architectural dependencies.

### Prerequisites
- sotNet-γ Phase 2 scaffold (complete — routing + SNI interception working)
- Path D pattern for spawning `sotos-net-phantom` as a root sibling
- Optional: TLS library (a minimal BearSSL static build or hand-rolled
  TLS 1.2 server-hello stub)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| γ-3-α | `sotos-net-phantom` process scaffold. Root spawns the process via Path D; it listens on a seL4 EP for forwarded connection requests from the sotNet routing layer. | Process appears in process table; accepts forwarded connections |
| γ-3-β | HTTP banner + GET handler. Phantom responds to `GET / HTTP/1.1` with a configurable HTML response (persona-dependent). | `curl`-equivalent inside Tier 2 sotbox receives HTTP 200 |
| γ-3-γ | TLS handshake with self-signed cert. Phantom completes TLS 1.2 server-hello + certificate send; client side proceeds past handshake. | TLS session established (cipher suite negotiated, no cert error for Tier 2 client) |
| γ-3-δ | Scripted personae per (dst_ip, dst_port). Phantom consults a persona table: fake C2 ack, fake software update response, fake DNS over HTTPS, etc. | Two distinct dst_ip entries return different persona responses |
| γ-3-ε | ✅ **DONE** (v0.50.0-sotnet-phantom-plant) · `sotos> phantom-plant <a.b.c.d> <port> <persona>` (persona ∈ c2-ack/updater/dns/bank/supply) inserts into a runtime persona table in the net-phantom responder, consulted BEFORE the static defaults. Relay sotShell→orch→phantom via NBSend (non-MCS reply-cap-safe). Deterministic boot proof `[phantom-srv] plant · dst=203.0.113.7:8080 kind=1 rc=0` (gate PHANTOM·plant). | Operator plants a persona for a fresh dst at runtime · served on the next redirect (existing fire-and-forget path) |

> **sotNet-γ Phase 3 STATUS (2026-05-30):** α/β + the close-the-loop response (3-D) + **ε** are DONE. **γ-3-γ (real TLS) remains** — see the dedicated arc (BearSSL · byte-pipe sotbox↔phantom · C TLS-client fixture). The core C2-phantom deception already runs end-to-end; ε added live operator persona planting.

### Estimated effort
**3–5 dispatches · 1–2 dedicated sessions**

---

## sotNet-δ Phase 2 · Rollback Semantics

### Goal
When the sentinel promotes a sotbox mid-flight (tier upgrade or tier abort),
any in-flight TCP bytes from that sotbox are rolled back: the wire saw nothing.
TCP sequence numbers are rewound; the remote host receives no data from the
aborted transaction.

### Why now / why later
This closes the "transactional network" claim. Phase 1 wrapped `send`/`recv`
in STO begin/commit/abort; Phase 2 makes the abort actually retract bytes
already buffered for transmission. It is a short, focused item that directly
follows Phase 1.

### Prerequisites
- sotNet-δ Phase 1 complete (STO begin/commit/abort wrappers in place)
- Per-transaction TX buffer (Phase 2 adds this; currently bytes go out
  immediately on commit)
- Sentinel pre-commit hook IPC (sentinel must be consulted before COMMIT;
  if sentinel says "abort," the bytes are dropped)

### Sub-milestones

| Phase | Description | Exit criterion |
|-------|-------------|----------------|
| δ-2-α | Per-transaction TX buffer. `send()` writes to a per-sotbox TX staging buffer instead of forwarding immediately. COMMIT flushes the buffer. | Bytes are not forwarded until COMMIT; ABORT discards the buffer |
| δ-2-β | Sentinel pre-commit hook IPC. Before flushing the TX buffer, orch sends a `SENTINEL_PRECOMMIT_NET` message; sentinel can respond `ALLOW` or `VETO`. | Sentinel VETO causes TX buffer discard; no bytes sent to remote |
| δ-2-γ | TCP sequence number rewind on abort. When the TX buffer is discarded, the connection's TCP sequence number is rewound to the pre-transaction value (requires injecting a RST or managing a TCP proxy layer). | Packet capture shows no data bytes from the aborted transaction |
| δ-2-δ | Demo: ransomware-encrypt-then-exfil fixture aborted mid-flight. A synthetic fixture that encrypts a file and then attempts to exfil the key is aborted by sentinel after encryption; no key bytes appear on the wire. | Packet capture is clean; encrypted file is restored by sotFS rollback |

### Estimated effort
**2–3 dispatches · 1 dedicated session**

---

## Other Items

### L9 · Concurrency Story (Partially done · M2+M3+M4-B landed v0.25.0)

**Status update (2026-05-26):** Process server (procd · Path D sibling)
now owns the authoritative process composition · proc_t/thread_t in
SHM seqlock, tier+functor binding via OP_SET_TIER, pthread/glibc-parity
CLONE_* flags + futex variants + robust_list + process groups.  Audit
events flow through the unified sentinel-log (PR 15).  Perf baselines
captured in `docs/bench/procd-baseline.md`.

**Still deferred to future specs:**
- M5 · SMP / multi-core multikernel · `KernelMaxNumNodes > 1`
- MCS kernel migration · time as capability · tier ↔ budget mapping
- COW fork · page-fault EP + write-protect
- Real signal delivery · sigaction handlers + signalfd
- F_proc full LUCAS implementation (currently the phantom-fork policy
  gate is wired at the procd layer; the full functor-routing rewrite
  belongs to its own spec)

**Estimated effort for the residual items**: ~5 dispatches · 1–2 sessions

---

### sotShell Extensibility · Plugin System

**Goal**: Operators can load new sotShell commands from a config file without
recompiling. Commands are small C shared objects (or even shell-script-like
configs) dropped into `/sotShell-plugins/`.

**Why later**: Current sotShell has ~12 hardcoded commands; the list is growing.
A plugin architecture prevents the main binary from becoming unwieldy.

**Estimated effort**: ~3 dispatches · 1 session

---

### sotFS Persistence v2 · WAL Replay Actually Applies Records

**Status**: Done · v0.26.0-persistence-substrate (Stage 7 spec α).

The 9-PR `persistence-substrate` plan landed the WAL v2 record framing
(CRC64 + 24 B outer header + 4 new payload kinds), per-subsystem replay
handlers for procd / sentinel / sotnet, the simreboot cascade, CHECKPOINT
throttling, audit events through the unified sentinel-log, and perf
baselines in `docs/bench/wal-v2-baseline.md`.  Five new audit kinds
(`WAL_FULL_DROP`, `WAL_TORN_RECORD`, `WAL_REPLAY_DONE`, `SIMREBOOT_BEGIN`,
`SIMREBOOT_END`) flow through `sentinel-log` for operator triage.

See `docs/bench/wal-v2-baseline.md` for measured baselines and known α
scope reductions.

### Stage 7 follow-ups (post-α)

- **β · Init + Cron Scheduler** · Done · v0.27.0-init-cron.
  The 11-PR `init-cron-scheduler` plan landed `sotinit` (unit-file
  parser + topo-sorted activation + restart policy + listen EP for
  `systemctl list/status/start/stop`), `sotcron` (calibrated TSC
  polling loop + OnCalendar / OnUnitActiveSec parsers + per-tick
  fire dispatch into sotinit + `cron list/now` operator queries),
  the lucas shell hook (execve-time rc-file injection), 10 new audit
  event kinds (`SOTINIT_SERVICE_START` / `_EXIT` / `_FAILED` /
  `_CYCLE_DETECTED` / `_UNIT_INVALID`, `SOTCRON_FIRE` / `_FAILED`,
  `SHELLHOOK_FIRED` / `_SKIPPED` / `_FAILED`) that flow through
  `sentinel-log` for operator triage, and the bench baselines in
  `docs/bench/sotinit-boot-overhead-baseline.md` /
  `docs/bench/sotcron-tick-overhead-baseline.md`.
- **γ · Fake-Persistence Functor + Stage 7 Demo** · Done · v0.28.0-f-persistence.
  The 11-PR `f-persistence` plan landed the `F_persistence` functor for
  `/etc/cron.d/*`, `~/.bashrc`, etc (path_matcher heuristic library +
  sotfs_inode_t functor_persistence flag + lucas write/openat detection),
  cross-process audit IPC routing, three new audit kinds
  (`PERSISTENCE_INSTALL` / `_NEVER_ACTIVATE` / `_NEVER_FIRE` · 0xc0–0xc2)
  flowing through `sentinel-log`, sotinit + sotcron path-pattern stub
  registration (γ pragmatic workaround for orch shell_ep captivity ·
  see deferred items), the Stage 7 operator demo in
  `agent_deception.py`, and the bench baseline in
  `docs/bench/f-persistence-overhead-baseline.md`.  See γ deferred
  items below for the documented scope reductions.

### LUCAS POSIX surface (Spec A) · Done · v0.30.0-posix-surface

The 7-PR `lucas-posix-surface` plan closed the POSIX gaps the L11 Python
milestone exposed.  Landed: `unlink(87)` + `unlinkat(263)`
(AT_FDCWD + AT_REMOVEDIR · WAL-logged by parent_id+name so deletions
survive simreboot · `torn=0` replay), `readv(19)` + `writev(20)`
scatter-gather over the existing per-fd read/write (bounded iovcnt +
partial-return), a conservative `safe_noop[]` allowlist for hint-only
syscalls (madvise / fadvise64 / sched_yield / mlock / munlock / fsync /
fdatasync · everything else still ENOSYS · no noop-by-default), and the
console/FS boundary (`sentinel_on_write` early-returns for fd 1/2 so
stdout writes stop being miscounted as filesystem mutations and a
print-only program no longer crosses the Tier-1 threshold).  A
raw-syscall C-static fixture (`sotOs-syscall-test`) exercises the whole
arc end-to-end (`[syscall-test] ALL PASS` · smoke gate
`SYSCALL·all-pass`) and the closure adds the `POSIX·unlink-replay-clean`
gate proving the deleted file stays deleted across the simreboot replay.

**Queued siblings** (this arc deliberately kept the baseline quiet for
them to build on):

- **Spec B · Sentinel heuristic** — the richer promotion model
  (weighting FS vs net vs exec vs cred writes rather than a flat
  `write_count` threshold) + a suspicion policy for unlink.  Spec A did
  NOT change the promotion threshold or give unlink any suspicion
  policy; B owns that.  **~5 dispatches · 1–2 sessions.**
- **Spec C · procd reaper** — zombie-table reaping in procd (the full
  wait4/SIGCHLD lifecycle GC).  Spec A did not touch the zombie table.
  **~3 dispatches · 1 session.**

### Spec A deferred syscalls

Out of scope for the POSIX-surface arc, queued for a follow-up surface PR:

- `pread64` / `pwrite64` (positional IO · offset-aware read/write)
- `rename` / `renameat` (atomic path move · two-edge sotfs rewrite)
- dirfd-relative `unlinkat` (today AT_FDCWD only · real dir-fd handles
  return EBADF · needs VFS dir-handle → node resolution)

### Sentinel heuristic (Spec B) · Done · v0.31.0-sentinel-heuristic

The 8-PR `sentinel-heuristic` plan replaced the flat `write_count`
promotion threshold (duplicated in `src/lucas/sentinel.c` + the external
`src/sentinel/main.c`) with a **unified weighted suspicion score** owned
authoritatively by the external sentinel.  Each event folds
`weight(kind)` into a per-pid score (`T1=20` → Tier 1, `T2=40` → Tier 2):
write=1, unlink=2 (burst-escalating), exec=8, cred-access=15, and the
async kinds (net-exfil / curvature / dns / tcp / msyscall) sized at 40
(instant Tier-2).  **Reply-driven promotion**: the sync-origin kinds
(write/unlink/cred/exec) ride a lucas Call and the sentinel returns the
authoritative tier in `MR(0)`; lucas applies it locally via
`lucas_set_tier` — so `SENTINEL_EXT_FORWARD_LIMIT` and the in-orch
`write_count` rule were retired (no sentinel→orch callback on the sync
path = no deadlock).  Async-origin rules keep their `seL4_Call(orch_ep)`
callback and additionally fold into the score (idempotent via the
monotonic `applied_tier`) through the `sentinel_fold_async` helper.

New signals: **cred-access** (a tier-independent path classifier
`sotos_path_is_cred_sensitive` at `open`/`openat` — `/etc/shadow`,
`/etc/gshadow`, `/etc/sudoers`, `/honey-*`, ssh keys, `*.pem`/`*.key` ·
`/etc/passwd` deliberately excluded after a boot-time false-positive
promotion of a benign process), and **unlink burst escalation** (the
i-th consecutive unlink in an event-count window of K=8 adds `2*i`,
capped at 12 · mass-delete ramps toward T2, spaced cleanup stays flat).
The operator demo (`agent_deception.py`) was re-authored to a graded
multi-signal arc (cred recon under T1 → encrypt writes cross T1/ghost →
second cred read + unlink burst + exfil cross T2/phantom).  A raw-syscall
C-static fixture (`sotOs-sentinel-test`) runs at boot and drives a sotbox
through Tier 0→1→2 deterministically — the always-on regression proof
(`[sentinel-test] ALL PASS` · gates `SENTINEL·test·all-pass` /
`SENTINEL·test·tier1` / `SENTINEL·test·tier2`, all green in the
unattended smoke unlike the operator-driven demo gates).  The vestigial
in-orch bootstrap sentinel probe (a no-op since Spec A's fd-1/2 console
boundary) was removed.

**Last queued sibling**: **Spec C · procd reaper** — zombie-table reaping
in procd (the full wait4/SIGCHLD lifecycle GC).  **~3 dispatches · 1 session.**

### Spec B deferred items

- **Trusted-process exemption** (NEW · surfaced by Spec B) — **SATISFIED by
  SP1 (`v0.32.0-tcc-run`)**: the `trusted` flag on `lucas_state_t` (set at
  spawn) tier-pins a sotbox via the `lucas_set_tier` guard and makes the
  MSYSCALL detector audit-only for it, so a legitimate high-activity
  workload (the in-OS C compiler) runs without being ghosted while the
  monitor still observes it.
- Async SHM-ring transport (the sentinel pushing promotions autonomously,
  fully decoupled from lucas Calls) · still deferred from α · reply-driven
  achieved an authoritative external score without it.
- Score persistence across simreboot — the score is runtime suspicion;
  it resets per boot and per fresh tenant (not WAL-backed).
- Wall-clock suspicion windows — no reliable RTC; the unlink-burst window
  is measured in event counts, not seconds.
- procd writer gate (carried from α · still relevant).

### TCC -run in-sotOs (SP1) · Done · v0.32.0-tcc-run

First sub-project of the **in-OS C dev environment** initiative.  A
prebuilt static TinyCC (vendored under `src/test/tcc-bin/`, provenance in
`VENDOR.md`) is embedded in the boot CPIO; the sotShell `tcc <path>`
command trusted-spawns it to **compile and execute a C source in memory**
(`tcc -run`).  Landed across 7 PRs:

- **Trusted-process model** — a `trusted` flag on `lucas_state_t` (set at
  spawn from `orch_spawn_msg_t`, reusing the old `pad1` slot · no message
  growth).  A single guard in `lucas_set_tier` refuses to promote a
  trusted sotbox: the sentinel still scores + logs it (observability) but
  it stays pinned at Tier 0.
- **Writable-executable memory for trusted** — the OBSD-ε W^X policy
  (reject `PROT_WRITE|PROT_EXEC`, downgrade execute→read-only) is relaxed
  *only for `st->trusted`* at all mmap/mprotect rights-decision sites, so
  TinyCC's JIT codegen page is both writable and executable.  Untrusted
  W^X is byte-for-byte unchanged.  The `sotOs-execmap-test` fixture proves
  a trusted sotbox executes writable-mapped memory (`EXECMAP·exec-ok`).
- **MSYSCALL audit-only for trusted** — code produced by `tcc -run`
  executes from a non-`.text` page, so every syscall it issues trips the
  MSYSCALL (rip-outside-text) detector, whose blocking forward would hang
  the box.  For a trusted sotbox the detector now logs audit-only and
  continues (no forward/promote); untrusted behavior unchanged.
- **The milestone** — a freestanding raw-syscall source planted at
  `/st-hello.c` (seen by the sotbox VFS as `/tmp/st-hello.c`) is compiled
  + JIT-executed at boot via `tcc -B/tmp -nostdlib -run /tmp/st-hello.c`,
  printing `[st-hello] tcc-run OK` (gate `TCC·run-output`; the trusted
  MSYSCALL audit gate `TCC·trusted-msyscall` proves the exemption).
  `tcc -run` always links a `_runmain` startup stub, so `runmain.o` (same
  pinned TinyCC commit) is committed + planted at `/runmain.o` and found
  via `-B/tmp`.  No new syscalls were needed (CPython had exercised the
  surface).  The sotfs graph budget was bumped (inodes 32→40, blocks
  48→64) to fit the new planted files alongside the demo + WAL-replay churn.

**Slipped from SP1**: the **musl-linked stretch** (a `printf`/libc program
via `tcc -run`) is deferred to a follow-up arc — it
needs musl headers + `libc.a` + crt reachable by TCC and a non-`-nostdlib`
invocation, which is significant new plumbing beyond the freestanding
milestone.  (This was originally reserved as `v0.33.0-tcc-libc`; that
version is now taken by the emit arc, so the musl stretch renumbers to
`v0.34.0-tcc-libc` — see the footer.)

**Queued siblings** (the rest of the in-OS dev environment):

- **SP2** — emit a standalone ELF to sotfs + a generalized "load + run an
  arbitrary ELF from sotfs" path (at which point TinyCC migrates from the
  CPIO into sotfs and becomes a regular, updatable binary).
- **SP3** — the integrated dev loop (sotnano edit ↔ tcc ↔ run) + source/
  binary persistence and ergonomics.

### TCC emit + sotfs load/run (SP2) · Done · v0.33.0-tcc-emit

Second sub-project of the **in-OS C dev environment** initiative.  SP1 ran
the compiler in-memory (`tcc -run`); SP2 makes a compiled binary a
first-class, persistable sotfs artifact and turns TinyCC itself into a
regular updatable sotfs binary rather than a CPIO-embedded fixture.  Landed
across 7 feature PRs:

- **Image grown 32 → 64 MiB + repartitioned** — `include/sotfs/layout.h`
  now describes a four-region image: `[0..4 KiB)` stdlib header,
  `[4 KiB..28 MiB)` python312.zip + free space, `[28 MiB..60 MiB)` the new
  read-only **binary blob region (binstore)**, and `[60 MiB..64 MiB)` the
  sotFS WAL (moved 28 → 60 MiB).  The CMake `sotfs-img` target `truncate`s
  to 64M (zero-extending an existing 32 MiB image · `[0..32 MiB)`
  preserved).  Gate `SP2·wal-offset` asserts the WAL re-inits at the
  62914560-byte offset.
- **binstore region + backend + packer** — `src/lucas/backends_binstore.c`
  reads the region via `virtio_blk_read_sector`, mirroring the
  python-stdlib backend (ADR-010): a `struct sotfs_binstore_header`
  (magic/version/count + up to 16 name/offset/size entries) at the region
  base, binaries laid out 4 KiB-aligned after it.  Large binaries never
  enter the in-RAM deception graph.  `scripts/build-binstore.sh` bakes
  `tcc.bin` at build time; `binstore_selftest()` round-trips it at boot
  (gate `SP2·binstore-selftest` · `elf-magic OK · size=423896`).
- **Unified `spawn_load_elf` resolver** — orch's `ORCH_OP_SPAWN` handler
  now routes through one resolver: `"/path"` → sotfs writable DPO graph
  (TCC-emitted ELFs), bare `"name"` → binstore first, else CPIO fallback.
  Each resolution logs `[spawn] load '<name>' · source=<binstore|sotfs-graph|cpio>`
  (gate `SP2·resolve-cpio` proves the CPIO fallback still fires for the
  in-CPIO boot fixtures).
- **TCC migrated out of the CPIO into binstore** — `${TCC_BIN}` removed
  from `ORCH_CHILD_BINS` / the orch CPIO; TinyCC is now sourced
  exclusively from the binstore region (gate `TCC·from-binstore` ·
  `[spawn] load 'tcc.bin' · source=binstore`).  The SP1 TCC gates
  (`TCC·run-output`, `TCC·trusted-msyscall`) stay green, proving the
  binstore-loaded compiler behaves identically to the CPIO copy.
- **Writable graph 64 → 256 blocks** — `include/sotfs/graph.h` bumped
  (inodes 40→48, edges 64→96, blocks 64→256 · 128 KiB writable) for the
  emit-source + emitted ELFs alongside the boot-plant + WAL-replay churn
  (gate `SP2·graph-cap` · `inodes=48 edges=96 blocks=256`).
- **`tcc -o` emit mode** — `cmd_tcc` parses `tcc -o <out> <src>` →
  `argv=[tcc,-nostdlib,-static,-o,<out>,<src>]` (legacy `-run` path
  unchanged).  `-static` forces a non-PIE static EXEC (no `PT_INTERP`) the L1
  ELF loader accepts — TCC otherwise defaults to a dynamic exe the loader
  rejects.  A
  freestanding `_start` source (no crt0/libc) is planted at
  `/st-hello-emit.c`; the boot demo emits it to `/tmp/sp2-hello.elf` in the
  writable graph (gate `TCC·emit-elf`).
- **`run` command (untrusted)** — `cmd_run /tmp/<elf>` load+executes a
  standalone ELF from the sotfs graph as a **new untrusted** sotbox
  (`run_msg.trusted = 0` · NOT pinned · the sentinel observes it as an
  ordinary subject; `trusted` is reserved for the `tcc -run` JIT path).
  The boot demo `run /tmp/sp2-hello.elf` closes the emit→run loop, printing
  `[sp2-hello] elf-run OK` (gate `RUN·sotfs-elf-output`).

**Queued siblings**:

- **SP2-migración** — migrate the remaining CPIO binaries (busybox /
  CPython / shell / sto) into binstore and shrink the CPIO accordingly.
  The 32 MiB binstore region is deliberately pre-provisioned with headroom
  for CPython.
- **`v0.34.0-tcc-libc`** — musl-linked `tcc -o` emit, so emitted programs
  can use `printf`/libc instead of only freestanding raw syscalls.  The
  genuinely valuable next step for the in-OS dev environment.
- **SP3 — dropped (2026-05-29).**  The original SP3 sketch was an
  editor-integrated edit↔compile↔run loop; it is **not being built**.  In
  the natural Unix flow the editor and compile/run stay separate, so baking
  compile-run into the editor would be an anti-pattern — and the flow
  already works post-SP2: `sotnano /tmp/x.c` → `tcc -o /tmp/x.elf
  /tmp/x.c` → `run /tmp/x.elf` (= nano + cc + ./a.out).  Any leftover
  ergonomics (`run` argv beyond argv[0], listing emitted binaries) are
  YAGNI — done opportunistically, not as an arc.

### Native-spawn ELF-from-bytes + migrate sto/shell (A1) · Done · v0.35.0-native-spawn

First of the two-arc loader initiative (A1 here; A2 below).  Closes the
deferred SP2-migración tail (`sotOs-sto` + `sotOs-shell` · documented as
"stay in the CPIO" under v0.33.1-tcc-migración) by making
`orch_spawn_native` **actually use** its `elf_bytes` argument instead of
ignoring it and auto-loading the ELF from the CPIO by name.  Landed across
3 feature PRs + closure on `native-spawn/arc`:

- **Byte-aware `orch_spawn_native`** — when `elf_bytes != NULL`, build a
  no-ELF `sel4utils` process config (`config.is_elf = false`) so
  `sel4utils_configure_process_custom` only sets up CNode/fault-EP/vspace/
  IPC-buffer, then load the segments manually with the **same**
  `elf_newFile` + `sel4utils_elf_load` the CPIO path uses
  (libsel4utils `process.c:548-551`) and set `child.entry_point` before
  `sel4utils_spawn_process_v`.  When `elf_bytes == NULL` the legacy
  CPIO-by-name path is unchanged (backward-compatible).  No `sel4utils`
  library modification — built from the existing public API.  Gate
  `NATIVE·sto-from-bytes` (`[spawn-native] 'sotOs-sto' from bytes · NNN
  bytes · entry=0x...`).
- **`sotOs-sto` migrated CPIO → binstore** — its spawn (`src/orch/main.c`)
  now routes through `spawn_load_elf` (binstore→CPIO) and feeds the bytes
  to the byte-aware loader; baked into binstore, removed from
  `ORCH_CHILD_BINS` + the orch `MakeCPIO DEPENDS`.  sto is load-bearing
  (it serves sotfs IPC) and still comes up + serves real IPC from the
  binstore bytes.  Gate `MIGRAR·sto-binstore` (`[spawn] load 'sotOs-sto' ·
  source=binstore`).
- **`sotOs-shell` migrated CPIO → binstore** — same migration at the
  `ORCH_OP_SPAWN_NATIVE` handler; the sotShell comes up from binstore
  bytes (`[spawn-native] 'sotOs-shell' from bytes ...`).  Gate
  `MIGRAR·shell-binstore` (`[spawn] load 'sotOs-shell' · source=binstore`).

binstore now holds **5 entries** (tcc + python + busybox + sto + shell);
`orch.elf` shrank by ~306 KB (sto 116 KB + shell 190 KB out of the CPIO).
The byte loader is the enabler for A2 (spawning binaries from a writable
store).

### Writable on-disk binstore + updatable TCC (A2) · Done · v0.36.0-rwbinstore

Second of the two-arc loader initiative (A1 above).  Adds a **writable
on-disk binary store** that reuses A1's ELF-from-bytes loader to spawn
binaries from a *mutable, persistent* region (vs. A1's read-only binstore),
making TCC and other in-OS binaries truly updatable.  Six PRs (image grow →
read → write → resolve → bininstall → closure) on `rwbinstore/arc`:

- **`rwbinstore` region `[80,92 MiB)`** — image grown 80 → 96 MiB; WAL
  relocated to `[92,96)`; CMake bakes an empty `'RWBN'` header (count = 0)
  on a fresh image (`include/sotfs/layout.h`, `src/CMakeLists.txt`).
- **rwbinstore backend** (`src/lucas/backends_rwbinstore.c`) — `'RWBN'`
  header + 16-entry mutable table; `rwbinstore_read`/`_lookup` (sector
  reads, mirrors binstore) + `rwbinstore_write` (bump-allocate 4 KiB-aligned
  · `vblk_write_block` RMW · rewrite the header/table so the index survives
  reboot).  Lazy-init treats an absent magic as an empty store, so a fresh
  image falls through cleanly to the read-only binstore.  Boot self-test
  round-trips `'RWBT'`.
- **`spawn_load_elf` resolves rwbinstore first** (`src/orch/main.c`) — for
  bare names the order is `rwbinstore → binstore → sotfs-graph → CPIO`, so
  an installed copy shadows the baked one with no change to `cmd_tcc`.
- **`bininstall <src> [dest]`** (`src/sotshell/main.c` · `ORCH_OP_RWBIN_INSTALL`)
  — orch reads the source bytes (binstore name or `/`-prefixed sotfs path)
  and writes them into rwbinstore.  Demo `bininstall tcc.bin tcc.bin` makes
  the next `tcc` run from the writable copy (gate `RWBIN·write-spawn` ·
  `source=rwbinstore`).
- **Persists across simreboot** — the cascade re-reads the rwbinstore index
  from disk (`rwbinstore_reinit`), the writable-store analogue of Phase 5
  WAL replay; the post-cascade `[rwbinstore] ready · N entries` proves the
  installed binaries survived (gate `RWBIN·persist-simreboot`).

Persistence is the disk itself (writeback virtio-blk) — no separate WAL for
binaries.  Non-goals: no external upload channel (populated from binaries
already in the image), no deception functors on the binary region, no
`sel4utils` change (spawn reuses A1's loader).

### α deferred items

- procd writer gate (deadlock workaround · needs async SHM-ring transport)
- simreboot Phases 2-4 real teardown/respawn (currently banner-only)
- Replay narrowing via `sotfs_wal_find_last_checkpoint`
- Sentinel history cap > 256 (currently drops 1000+ records per boot)
- True kernel restart (QEMU shutdown + restore)

### β deferred items (Stage 7 init-cron · v0.27.0-init-cron close)

- procd writer gate (carried from α · still needs async SHM-ring
  transport · sotinit's restart policy and sotcron's fire dispatch
  both currently run through orch's drain instead of a direct
  RO mapping of procd's event ring)
- real RTC (TSC-only relative time today · sotcron's calibrated
  rate falls outside the validated 0.5–6.0 GHz range under KVM
  and falls back to a 2.4 GHz constant · absolute next_fire_tsc
  values drift relative to host wall-clock)
- `Persistent=true` catch-up after downtime (sotcron has no
  persisted `last_fire_tsc` · simreboot loses the fire schedule
  and timers re-arm from the post-respawn TSC)
- classic 5-field cron syntax (today: `OnCalendar=` +
  `OnUnitActiveSec=` only · the systemd dialect, no `*/5 * * * *`)
- per-user `HOME` resolution (sotcron runs as root only · no
  `~user/...` expansion in `ExecStart=` or wrapper scripts)
- **NEW** · execve fallback bug · `stack_region_top` is not
  reset between the failed exec and the fallback path which
  blocks the shellhook wrapper from running in the
  `argc-already-rewritten` re-entry case · discovered in PR 10
  review · workaround: shellhook is no-op'd in the fallback so
  the smoke gate stays green · proper fix is to reset the stack
  region top before the fallback execve in lucas's execve.c

### γ deferred items (Stage 7 close · v0.28.0-f-persistence)

- Cross-process audit ring scaling (today 1024 slots · spam may drop oldest)
- F_persistence in stat() · st_mode/st_size reflect content not the lie
  (consistency holds since content IS what was written)
- Multiple persistence functor instances · YAGNI for γ · binary 0/1
- procd writer gate (carried from α · still relevant)
- real RTC (TSC-relative time today)
- Per-user HOME resolution (root only)
- Classic 5-field cron syntax
- **NEW** · sotShell `quit` command · unblocks orch's main listen EP
  during the shell window so sotinit/sotcron can do live sotfs IPC
  instead of path-pattern stub registration (γ workaround)
- **NEW** · listdir IPC for sotinit/sotcron · today hardcoded paths
  (backdoor.service / backdoor.timer) · δ should expose
  sotfs_listdir via orch op so malware paths are discovered
  dynamically rather than enumerated

---

### Performance Benchmarks

**Goal**: Reproducible benchmark suite measuring IPC round-trip latency
(orch↔sto, orch↔sentinel), process fork+exec throughput (sotboxes/sec),
sotFS rewrite rate (rewrites/sec under concurrent load).

**Why later**: Needed before any performance-sensitive optimization work.
Also needed for the STAR demo to quote real numbers.

**Estimated effort**: ~3 dispatches · 1 session

---

## Cross-Cutting Themes

### Path D Pattern (ADR-007) is the Universal Template

Every item in this document that adds a new helper process should use Path D:
root spawns the process from a known ELF path at boot, grants it a bounded
CSpace, registers it in the name table, and tears it down cleanly on fault.

Applies to: L12 (Wayland compositor), L14 (shadow compositor), L15 (TPM
driver), L16 (Wine helpers), sotNet-γ phantom server, and any future
driver/service process.

**Do not introduce a new process-spawning pattern without first checking
whether Path D covers it.**

### Deception Functor Across Three Substrates

The deception functor (sotFS-ι, formalized in sotFS-κ) is a single
mathematical object instantiated on three substrates:

| Substrate | Functor instance | Status |
|-----------|-----------------|--------|
| Filesystem | `F_sotFS` (ghost/shadow inode rewrites) | Implemented (C5) |
| Network | `F_sotNet` (phantom server, rollback) | Phase 2 complete; Phase 3 in HORIZON |
| Graphics | `F_Wayland` (shadow compositor, planted frames) | Future (L14) |

When implementing L14, reuse the sentinel cap-swap mechanism designed for
`F_sotFS`. When writing the Isabelle proof (sotFS-κ), define the functor
abstractly enough that all three instantiations are covered by the same
soundness theorem.

### Audit Trail Generalization

The current audit trail emits events for:
- `operator-promote` (sentinel tier transition)
- `pledge-violation` (sotbox syscall outside pledge set)
- `sto-abort` (OCC conflict)
- `sentinel-ext` (external sentinel event)

Every new subsystem (L15 TPM quote failures, L14 cap swap events, sotNet-δ
rollback events) should emit events through this same trail. Define event
types in `include/orch/audit.h` before implementing the subsystem.

---

## Recommended Next Strategic Horizon

### If maximizing demo value

1. **sotNet-γ Phase 3 phantom server** (3–5 dispatches): delivers the killer
   C2 deception demo. The Tier 2 sotbox's beacon goes to a fake C2 that
   responds with scripted acks. Directly buildable on current Phase 2 scaffold.
2. **sotNet-δ Phase 2 rollback** (2–3 dispatches): proves the transactional
   network claim with a packet-capture demo.
3. **L11-δ/ε Python generality** (~2–4 dispatches): Python ALREADY runs the
   demo (α/β/γ done); what's left is `threading` on the GIL futex + a broader
   syscall surface for arbitrary Python programs — widens the fixture set.

Total: ~10–15 dispatches · ~3–4 dedicated sessions to reach this plateau.

### If maximizing research/verification value

1. **sotFS-δ Isabelle DPO proof** (5–10 dispatches): formalizes the
   parallel-independence claim.
2. **sotFS-κ functor soundness** (5–10 dispatches): proves the deception functor
   is mathematically undetectable at the ABI level.

Total: ~10–20 dispatches · 8–16 weeks of Isabelle-focused work.

### If maximizing identity/security

1. **L15 sotBoot TPM** (10–15 dispatches): establishes a trusted chain of
   custody. "The system attests to what it is."
2. **L14 Shadow Compositor** (8–12 dispatches): graphical deception trifecta —
   filesystem + network + graphics all deceptive simultaneously.

Total: ~18–27 dispatches · 6–10 dedicated sessions.

### Recommended realistic order

Given the C5 session-end state and typical dispatch throughput:

```
sotNet-γ Phase 3  (3–5)   → phantom server demo
sotNet-δ Phase 2  (2–3)   → rollback demo
L11-δ/ε Python    (2–4)   → threading + arbitrary-program surface (α/β/γ DONE)
sotFS-δ scaffold  (3–5)   → begin Isabelle work in background
                  ───────
Total             10–17 dispatches · ~4–6 dedicated sessions
                  to reach the next meaningful plateau
```

This order front-loads demo-value work (network deception closure) while
Python unlocks the entire upper half of the roadmap (L12–L16) by providing
both a test client and the ABI surface audit that L12+ requires.

---

## Appendix — Syscall Gap Summary for L11 and L16

For reference when scoping syscall stub work.

### L11 (Python) — estimated new stubs needed (~30)

`clone` (CLONE_VM+CLONE_FILES+CLONE_FS+CLONE_SIGHAND), `futex` (WAIT/WAKE/REQUEUE/PRIVATE variants), `epoll_create1`, `epoll_ctl`, `epoll_wait`, `poll`, `ppoll`, `sigaltstack`, `statfs`, `fstatfs`, `getdents64` (modern flags), `memfd_create`, `ftruncate`, `sendfile`, `splice`, `fallocate`, `ioctl` (TIOCGWINSZ), `sched_getaffinity`, `sched_setaffinity`, `getcpu`, `set_robust_list`, `get_robust_list`, `tgkill`, `rt_tgsigqueueinfo`, `copy_file_range`, `pread64`, `pwrite64`, `readv`, `writev`

### L16 (Wine) — additional stubs beyond L11 (~50+)

`ptrace` (optional; TRACEME, PEEKDATA, POKEDATA, CONT, GETREGS), `process_vm_readv`, `process_vm_writev`, `userfaultfd`, `madvise` (MADV_DONTFORK, MADV_MERGEABLE), `mincore`, `msync`, `mlockall`, `munlockall`, `prctl` (full set: SET_NAME, SET_MM, SET_DUMPABLE, ...), `kcmp`, `pidfd_open`, `pidfd_send_signal`, `clone3`, `openat2`, `io_uring_setup`, `io_uring_enter`, `io_uring_register` (Wine 8+ uses io_uring in ntdll), `epoll_pwait2`, `futex_waitv`, `landlock_*`, `seccomp` (Wine tests for it), `personality` (ADDR_NO_RANDOMIZE for wine32), additional `ioctl` variants for `/dev/input/*`, `inotify_*` for file-change watchers

---

*End of HORIZON.md — updated 2026-05-29 at session close after the TCC emit + sotfs load/run arc (SP2 · v0.33.0-tcc-emit · image grown to 64 MiB, binstore region + backend, unified spawn_load_elf resolver, TCC migrated CPIO→binstore, writable graph 64→256 blocks, `tcc -o` emit + untrusted `run`).  SP2-migración shipped (v0.33.1-tcc-migración · python+busybox CPIO→binstore · orch.elf −24.4 MiB; sto/shell stay in CPIO since orch_spawn_native is sel4utils CPIO-by-name · ELF-bytes native-spawn loader queued).  v0.34.0-tcc-libc shipped (hosted C in-OS · 80 MiB image · /usr musl sysroot via a directory-tree VFS backend · a SEPARATE standard x86_64 musl since the OS x86_64_sel4 musl routes syscalls through a sel4 __sysinfo shim that a LUCAS guest lacks · printf hello compiles+links+runs).  v0.35.0-native-spawn shipped (A1 · `orch_spawn_native` now loads the ELF from its `elf_bytes` argument via a no-ELF `sel4utils` config + `sel4utils_elf_load` instead of auto-loading from the CPIO by name · sto + shell migrated CPIO→binstore · binstore now 5 entries · orch.elf −~306 KB · closes the deferred SP2-migración tail).  Queued: A2 (writable on-disk binary store + updatable TCC · reuses this ELF-from-bytes loader), and Spec C (procd reaper).  SP3 (editor-integrated dev loop) was dropped 2026-05-29 — anti-Unix; the edit→compile→run flow already works post-SP2 (sotnano + tcc -o + run = nano + cc + ./a.out).*
