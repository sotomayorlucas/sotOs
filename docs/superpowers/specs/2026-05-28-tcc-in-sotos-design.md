# TCC `-run` in-sotOs · compile & execute C from source inside a sotbox (SP1)

> **Status**: Approved design (brainstorming complete).
> **Tag candidate**: `v0.32.0-tcc-run`
> **Arc**: First sub-project of the "in-OS C dev environment" initiative.
> **Sibling sub-projects (not this one)**: SP2 · emit + load + run a standalone ELF from sotfs · SP3 · dev-loop UX (sotnano↔tcc↔run) + persistence.

## 1 · Goals · Scope · Non-goals

### 1.1 Why

Today, test fixtures and runtime binaries for sotOs are cross-compiled on the host and embedded in the boot CPIO (e.g. `sotOs-syscall-test`, `sotOs-sentinel-test`, CPython). To exercise a new C program inside sotOs you must rebuild the whole QEMU image. The long-term goal is an **in-OS C development environment** (edit → compile → run, entirely inside sotOs). That initiative decomposes into:

- **SP1 (this spec)**: TCC compiles and *executes a C program in memory* (`tcc -run`) inside a sotbox, driven from the sotShell. This is the foundational milestone — it proves a real Linux toolchain runs on the LUCAS ABI surface and delivers "write `hello.c`, run it, see output" without rebuilding the image.
- **SP2**: TCC emits a standalone ELF to sotfs, and a generalized "load + run an arbitrary ELF from sotfs" path executes it as a new sotbox. (At that point TCC itself migrates from the CPIO into sotfs and becomes "just another binary".)
- **SP3**: the integrated dev loop (sotnano edit ↔ tcc ↔ run) plus source/binary persistence and ergonomics.

SP1 is self-contained and independently testable.

### 1.2 Scope (SP1)

1. **Vendor TCC**: bring TinyCC into `external/tcc/`, cross-build it on the host into a **static x86_64 Linux ELF**, and embed that binary in the boot CPIO (the same delivery path CPython and the test fixtures use).
2. **Trusted-process model**: a per-sotbox `trusted` flag (set at spawn) that pins the sotbox to Tier 0 — the sentinel still scores and logs its activity (observability), but **never promotes** a trusted sotbox. Enforced by a single guard in `lucas_set_tier`.
3. **`tcc` sotShell command**: trusted-spawns the embedded TCC binary with `argv = ["tcc", "-run", <sotfs-path-to-.c>]`. The `.c` source is read from sotfs through the normal LUCAS VFS.
4. **`PROT_EXEC` mmap/mprotect**: LUCAS must support executable mappings so TCC's in-memory codegen can be made executable and jumped into. This is the core technical enabler for `-run`.
5. **Milestone target — freestanding**: `tcc -run` a freestanding `.c` that issues a raw `write(1, ...)` syscall (no libc, no headers, no `libtcc1`). Smallest viable proof of the compile→JIT→execute path.
6. **Stretch target — musl-linked**: `tcc -run` a `printf` program linking musl (requires musl headers + `libc.a` reachable by TCC). May slip to a follow-up if the surface gap is large.
7. **Always-on test gate**: a boot-time `tcc -run` of an embedded freestanding hello whose output appears on serial, plus assertion that the JIT-issued syscall's MSYSCALL detection is logged but **not** promoted (proving the trusted exemption end-to-end).

### 1.3 Non-goals (deferred to sibling sub-projects)

- **Emitting an ELF to disk + loading/running an arbitrary ELF from sotfs** → SP2. SP1 uses `-run` only (in-memory; no output file, no second sotbox spawned for the compiled program).
- **Relocating TCC into sotfs** (mutable/updatable binary) → SP2 (depends on the generalized ELF-load path).
- **Integrated editor↔compile↔run loop + persistence** → SP3.
- **Multi-process toolchains (GCC driver spawning `as`/`ld`)** → out of scope entirely for this initiative; TCC is self-contained (compile+assemble+link+run in one process), which is exactly why it is the chosen compiler.
- **A general "trusted sotbox" UX / capability model** beyond the single spawn-time flag SP1 needs → SP1 ships the minimal mechanism; richer trust policy is future work.

---

## 2 · Architecture

```
operator writes hello.c with sotnano → sotfs
        │
sotos> tcc -run /hello.c
        │  (sotShell cmd_tcc)
        ▼
orch spawn op · embedded-CPIO binary "tcc" · argv=["tcc","-run","/hello.c"] · trusted=1
        │
        ▼
TCC sotbox (LUCAS-translated Linux ELF, st->trusted=1)
   ├─ open("/hello.c") · read           ──► LUCAS VFS (sotfs)
   ├─ mmap(...PROT_EXEC) / mprotect(+X)  ──► LUCAS mem handlers (NEW: exec mappings)
   ├─ <codegen into the exec region>
   └─ jump into generated code
          └─ generated code: write(1,"...")   ──► RIP outside TCC's .text
                 │
                 ▼  sentinel MSYSCALL detector fires (looks like shellcode)
                 │  → sentinel scores + logs (observability)
                 │  → promotion attempt funnels through lucas_set_tier
                 └─ lucas_set_tier: st->trusted → log "suppressed", DO NOT promote
```

### 2.1 TCC delivery (`external/tcc/` + CPIO)

TinyCC is vendored under `external/tcc/` and cross-built on the host (`gcc -static` or TCC's own build configured for a static x86_64 target) into a freestanding-capable static ELF. The binary is embedded into the boot CPIO via the same `MakeCPIO`/child-binary mechanism the test fixtures use (`src/orch/CMakeLists.txt` child list). No runtime libc dependency for the TCC binary itself (static). The committed/prebuilt-binary pattern mirrors `syscall_test.bin` / `sentinel_test.bin`.

### 2.2 Trusted-process model (tier-pin + observability)

`lucas_state_t` gains `bool trusted` (`include/lucas/state.h`), set at spawn time from a new bit in `orch_spawn_msg_t` (alongside `initial_tier`). Semantics: **the sentinel observes a trusted sotbox exactly as usual (events forwarded, score accumulated, `[sentinel-ext] score=` logged, MSYSCALL detection logged) but the sotbox is never promoted above Tier 0.** This keeps the deception OS's "the monitor always watches" property while letting a legitimate high-activity dev tool run unmolested.

Enforcement is a **single guard** in `lucas_set_tier` (`src/lucas/functor.c`):

```c
void lucas_set_tier(struct lucas_state *st, int tier) {
    if (!st) return;
    if (st->trusted && tier > 0) {
        printf("[functor] pid=%d trusted · tier-pin · would promote → %d · suppressed\n",
               st->fake_pid, tier);
        return;   /* never promote a trusted sotbox */
    }
    /* ... existing functor flip + procd dual-write ... */
}
```

Every promotion path funnels through `lucas_set_tier`: the reply-driven sync path (`sentinel_apply_reply_tier`), the async `seL4_Call(orch_ep)` callbacks (MSYSCALL / curvature / dns / tcp / net-exfil), the pledge-violation promote (`dispatch.c`), and the net-connect promote (`handlers_net.c`). A single early-return therefore covers them all (DRY). The sentinel and the emitters are left untouched — they keep forwarding/scoring/logging, so observability is intact; only the *application* of a promotion is suppressed for trusted sotboxes.

### 2.3 `tcc` sotShell command (`src/sotshell/main.c`)

A new `cmd_tcc` mirrors the existing fixture-launch path (how sotShell boot-spawns `syscall-test`/`sentinel-test`), extended to (a) pass an `argv` vector through to the spawned sotbox and (b) set the `trusted` bit in the spawn message. `tcc <path>` resolves to `argv = ["tcc", "-run", <path>]`. The source path is passed verbatim to TCC, which opens it through LUCAS's VFS like any sotbox file read. Argument-passing to a spawned sotbox is a small extension of the existing spawn op (today's fixtures take no args).

### 2.4 `PROT_EXEC` mmap/mprotect (the core enabler · `src/lucas/handlers_mem.c`)

`tcc -run` (libtcc's `tcc_run`) allocates a memory region, writes generated machine code into it, makes it executable, and calls the entry point. On seL4, a frame mapping carries explicit rights; an executable mapping needs the X right granted at map time. LUCAS's `mmap`/`mprotect` handlers must:

- honor `PROT_EXEC` on `mmap` (map the frames with executable rights), and/or
- honor an `mprotect` that *adds* `PROT_EXEC` to an existing RW region (re-map with X).

CPython does not JIT, so executable client mappings are very likely **not exercised today** — wiring this is the central technical work of SP1. Exact mechanism (map-X-from-the-start vs remap-on-mprotect, W^X considerations) is an implementation decision; the requirement is: TCC's generated code can be executed.

### 2.5 The MSYSCALL interaction (why the exemption is load-bearing)

The Spec B MSYSCALL rule promotes to Tier 2 when a syscall's site (`rip`) lies outside the sotbox's ELF `.text` range — a shellcode signature. `tcc -run`'s generated code executes from an mmap'd region, so **every syscall the compiled program issues has a RIP outside TCC's `.text`** and trips MSYSCALL. This is expected and correct from the detector's view; the trusted tier-pin is what makes `-run` viable: MSYSCALL still fires and is logged (audit), but `lucas_set_tier` suppresses the promotion. The freestanding hello's `write(1)` is itself a JIT-issued syscall, so the minimal milestone already exercises this path end-to-end.

---

## 3 · Components and ownership

| Unit | File(s) | Responsibility | Depends on |
|---|---|---|---|
| TCC vendor + build | `external/tcc/`, build glue | prebuilt static x86_64 TCC ELF in the CPIO | host toolchain |
| `trusted` flag | `include/lucas/state.h`, `orch_spawn_msg_t` (`include/orch/proto.h`) | per-sotbox trust bit, set at spawn | — |
| promotion guard | `src/lucas/functor.c` (`lucas_set_tier`) | suppress promotion for trusted; log | `trusted` flag |
| spawn-arg + trusted plumbing | `src/orch/*` spawn path | carry argv + trusted into the spawned sotbox | spawn msg |
| `tcc` command | `src/sotshell/main.c` | trusted-spawn TCC with argv | spawn path |
| executable mappings | `src/lucas/handlers_mem.c` (mmap/mprotect) | PROT_EXEC support for JIT memory | — |
| freestanding hello + gate | hello `.c` planted into sotfs at boot + `scripts/smoke-procd.sh` | boot-time `tcc -run` proof | all of the above |

---

## 4 · Testing

- **Always-on end-to-end gate** (not operator-driven): a freestanding hello source (e.g. `/st-hello.c`) is **planted into sotfs at boot** (so TCC reads it through the normal VFS, exactly as an operator-authored source would be read), and the system runs `tcc -run /st-hello.c` at boot. Two smoke gates:
  - `TCC·run-output` — the hello's serial output line appears (proves compile → JIT → execute worked).
  - `TCC·trusted-suppressed` — `[functor] pid=N trusted · ... suppressed` appears for the JIT-issued syscall's MSYSCALL promotion attempt (proves the trusted exemption works while the monitor still observes).
- **Stretch gate** (if the musl target lands in SP1): `tcc -run` a `printf` hello, assert its output.
- **Baseline**: L1-L8 + smoke-procd PASS baseline holds; the Spec B `SENTINEL·test·*` gates and Spec A gates stay green; simreboot 10/10 holds. A trusted sotbox must not perturb the scoring of *other* (untrusted) sotboxes.

---

## 5 · Phasing (→ implementation plan)

~7 PRs, stacked, super-PR squashed to main on close (per the project release workflow):

1. **Vendor + build TCC** — `external/tcc/`, cross-build static x86_64, embed in the boot CPIO; confirm the binary lands in the image. (No runtime use yet.)
2. **Trusted-process model** — `trusted` flag on `lucas_state_t` + `orch_spawn_msg_t`; the `lucas_set_tier` guard; the sentinel-side observability log. Unit of behavior: a sotbox spawned trusted is never promoted (verifiable by spawning an existing fixture trusted and confirming no tier change despite scoring).
3. **`tcc` sotShell command + spawn-arg plumbing** — extend the spawn op to carry argv + trusted; `cmd_tcc` trusted-spawns TCC. (TCC will fault on the first exec-mapping until PR 4.)
4. **`PROT_EXEC` mmap/mprotect in LUCAS** — executable client mappings (the JIT enabler). Core technical PR.
5. **Freestanding milestone + gates** — embed a freestanding raw-syscall hello; `tcc -run` it at boot; add `TCC·run-output` + `TCC·trusted-suppressed` gates.
6. **musl-linked stretch** — plant musl headers + `libc.a` reachable by TCC; `tcc -run` a `printf` hello. (Split to a follow-up arc if the surface gap is large.)
7. **Closure** — HORIZON update, tag `v0.32.0-tcc-run`, note SP2 (ELF emit + sotfs load) and SP3 (dev-loop UX) queued.

---

## 6 · Architectural risks

1. **`PROT_EXEC` / executable mappings (PR 4)** — the central risk. If LUCAS's frame-mapping path can't grant X rights to client mappings (or seL4 VSpace constraints make remap-with-X awkward), the whole `-run` model is blocked. Mitigation: prove a minimal executable-mapping path early (PR 4) with a tiny hand-written test before relying on TCC; this is the gating technical question for SP1.
2. **TCC syscall-surface gaps (PR 5)** — TCC will issue syscalls CPython didn't (specific `mmap`/`mprotect` flag combos, maybe `memfd`/`ftruncate` patterns). Like the Python milestone, gaps surface as ENOSYS at runtime and are closed iteratively; the freestanding target minimizes the surface (no libc, no headers).
3. **Trusted-flag completeness (PR 2)** — every promotion path must route through `lucas_set_tier`; if any path mutates `st->tier`/`st->functor` directly (bypassing the helper), it would escape the guard. The plan must grep for direct `->tier =` / `->functor =` writes and confirm `lucas_set_tier` is the sole mutator (or guard those sites too).
4. **Trusted sotbox must not corrupt others' scoring** — the sentinel keys per-pid; a trusted pid's forwarded events must only affect its own `score[pid]`, never another sotbox's. (The per-pid arrays already isolate this; confirm no shared accumulator.)
5. **W^X / security posture** — granting client `PROT_EXEC` is a real capability; for SP1 it is gated behind the trusted-spawn path (only the operator's `tcc` command spawns a sotbox that JITs). Untrusted sotboxes should not silently gain executable-heap ability beyond what the ABI already required. The plan should confirm `PROT_EXEC` support doesn't weaken the posture for untrusted sotboxes (or scope exec-mappings to trusted sotboxes if simpler).
6. **Baseline** — L1-L8 + Spec A + Spec B `SENTINEL·test·*` gates + simreboot 10/10 hold at every PR.

---

## 7 · Self-review · spec coverage

| Requirement (§1.2) | Section |
|---|---|
| (1) vendor + embed TCC | §2.1, §5 PR1 |
| (2) trusted-process model | §2.2, §5 PR2 |
| (3) `tcc` command | §2.3, §5 PR3 |
| (4) PROT_EXEC mmap/mprotect | §2.4, §5 PR4 |
| (5) freestanding milestone | §1.2(5), §5 PR5 |
| (6) musl stretch | §1.2(6), §5 PR6 |
| (7) always-on gate | §4, §5 PR5 |
| MSYSCALL interaction | §2.5 |
| risks | §6 |
