# OBSD-ε · MSYSCALL + XONLY + RANDOM-FD + OMALLOC · Master ADR

**Status:** ADR · pure docs · master memo for the OBSD-ε batch (Unit A ·
MSYSCALL; Unit B · XONLY/W⊕X; Unit C · RANDOM-FD; Unit D · OMALLOC;
Unit E · this memo).

**Date:** 2026-05-25

**Phase tag:** `obsd-ε` (continues `obsd-α..δ` per CHANGELOG conventions).

---

## 1. TL;DR

The OBSD-ε batch lands **four OpenBSD-inspired mitigations** adapted for the
STAR deception layer in v0.19.0.  This continues the OBSD-* series · **δ**
brought `pledge`-style syscall masking with a dispatcher gate
(`docs/obsd-delta-pledge-templates.md`); **unveil** narrowed VFS path
visibility; **γ** added anonymous-mmap base-address jitter; now **ε** brings:

1. **MSYSCALL** · per-process syscall-RIP origin verification.  Any
   `syscall` instruction issued from outside the Python ELF text range
   `[0x00400000, 0x01300000]` raises `SENTINEL_EV_MSYSCALL` and the sotbox
   is promoted to **Tier-2 PHANTOM in one hit**, with no threshold.
2. **XONLY / W⊕X** · `lucas_sys_mmap` now rejects `PROT_WRITE | PROT_EXEC`
   in the same call with `-EINVAL`, and downgrades pure-`PROT_EXEC` to
   `seL4_CanRead` (the closest approximation seL4-x86_64 exposes without
   Memory Protection Keys).
3. **RANDOM-FD** · `lucas_fd_alloc` picks a free slot at random via
   `sotos_arc4random_uniform()` (ChaCha20-backed), retrying up to 16
   times before falling back to linear scan when the table is mostly full.
4. **OMALLOC** · every fd-close / thread-exit / futex-wake /
   signal-unregister / exit-group path now `memset`s the released slot to
   zero **at the end of the path**, importing the spirit of OpenBSD's
   "junk on free" without taking on `malloc`.

The twist with respect to upstream: **OpenBSD kills the offender**;
**sotOs promotes to Tier-2 PHANTOM**.  Same detector, very different
action.  Section 7 expands on this asymmetry.

---

## 2. Why OpenBSD philosophy

OpenBSD's design heuristic is that the code base will always have bugs ·
the only durable defense is to **break the primitives the exploit needs to
stabilise**, so that even when a memory-corruption bug is reachable the
attacker has nowhere to land.  Theo de Raadt put the motto plainly at
AsiaBSDCon 2017 in the pledge keynote: *"el código tiene bugs · rompe los
vectores que el exploit necesita para estabilizarse."*

Every mitigation in this batch removes a specific exploit primitive:

| Mitigation | Primitive denied                                        |
|------------|---------------------------------------------------------|
| MSYSCALL   | "issue a syscall from injected shellcode or ROP gadget" |
| XONLY      | "read the .text segment to discover ROP gadgets"        |
| W⊕X        | "write code to memory and then execute it"              |
| RANDOM-FD  | "predict the next fd · or fingerprint the sandbox"      |
| OMALLOC    | "abuse a stale heap slot via use-after-free"            |

sotOs adapts each detector into a **STAR deception trigger**.  Where
OpenBSD raises `SIGABRT`, sotOs synthesises a plausible-looking return
and routes subsequent I/O through the curated phantom data path
(Phase 3-A/B/C/D, live since v0.14.0; see
`docs/star-tier1-demo.md` and `docs/star-tier2-hardening.md`).  The
attacker's exploit appears to have succeeded — the system it now talks
to is a lie.

---

## 3. Unit A · MSYSCALL · syscall RIP-origin verification

### 3.1 What OpenBSD does

`msyscall(2)` (paired with the `pinsyscalls` mechanism) lets a process
**register the text range of its `libc.so`** with the kernel at exec
time.  Subsequently the kernel inspects the `RIP` from which each
syscall was issued: if it does not lie inside the registered range, the
process is killed with `SIGABRT`.  The result is that an attacker who
manages to inject shellcode on the heap, the stack, an anonymous mmap,
or a writable JIT region **cannot issue a syscall directly** · they must
first pivot into libc, which means colliding with ASLR, W⊕X, and
ROP-stack discipline simultaneously.

### 3.2 sotOs adaptation

LUCAS observes every syscall through its own dispatcher (it *is* the
Linux ABI for the sotbox), so the RIP-check is free of kernel
modifications: we already have the trap frame.  The MSYSCALL arm
inspects `frame->rip` and compares against the **statically-known
Python ELF text range** `[0x00400000, 0x01300000]`.

- A syscall RIP **inside** the range is normal traffic and continues
  through the dispatch path.
- A syscall RIP **outside** the range is — in the absence of a JIT or
  loadable Python C-extension — necessarily either shellcode or a
  ROP-driven gadget chain.  We emit
  `SENTINEL_EV_MSYSCALL` and the sentinel auto-promotes the sotbox to
  Tier-2 **in a single hit, with no threshold**.  Shellcode is
  binary-malicious; there is no benign case for "executed an instruction
  the linker never placed".

### 3.3 Implementation site

The check lands as a new arm in `src/lucas/fault_loop.c` at the head of
the LUCAS dispatch loop, immediately after the trap frame is decoded
and before the pledge-mask check.  See Unit A's PR for the exact
`file:line` once landed.

### 3.4 The deception twist

The malware **never sees `SIGABRT`**.  The fault loop synthesises a
normal return (typical: the original syscall's nominal success value)
and the next outbound I/O routes through the phantom layer.  The
attacker's exploit reports success and the C2 channel is now talking
to a STAR persona.  The operator sees a single sentinel line:

```
[sentinel] EV_MSYSCALL pid=<pid> rip=<rip> · promoted to Tier-2
```

### 3.5 Trade-off · range generosity

CPython is not a single monolithic ELF.  Its `__init_libc` path, the
ld-linker (`ld-linux-x86-64.so.2`), and shared-object glue may issue a
small number of syscalls from text segments that are **mapped at boot
but not part of the main Python ELF**.  To avoid false positives we
chose `[0x00400000, 0x01300000]` · a **generous** range covering the
entire low-address ELF block where the static-built Python lives
(start ≈ default `-Ttext-segment` base; end ≈ `_etext + slack` rounded
up).  Empirically (post-L9 boot trace, `docs/post-l9-python-boot.md`)
no syscall RIP falls outside this range during the verified boot path.

A future iteration can tighten the range per-sotbox by reading the
actual `Elf64_Ehdr` at exec time and storing the precise
`[e_phoff..e_phoff+text_size)` bounds on the LUCAS state.  Trade-off
deferred.

---

## 4. Unit B · XONLY / W⊕X · mmap rights hardening

### 4.1 What OpenBSD does

OpenBSD enforces **strict W⊕X** at the page-table level since 4.0 ·
no page may be writable and executable in the same mapping.  Recent
ports (mainly `amd64`, `arm64`, `mips64`) add a stronger property:
pure execute-only pages (XO).  The user-space binary maps its `.text`
with neither `PROT_READ` nor `PROT_WRITE` · only `PROT_EXEC` · so the
CPU may fetch and execute the bytes but a ROP scout cannot **read**
them to discover the gadget addresses it needs.

### 4.2 sotOs adaptation

`lucas_sys_mmap`:

- Rejects any caller-supplied `prot` that includes both `PROT_WRITE`
  and `PROT_EXEC` with `-EINVAL`.  This is a behavioural enforcement of
  W⊕X · the seL4 frame caps that back the resulting mapping cannot
  encode "writable and executable" simultaneously anyway, so the
  rejection happens at the LUCAS-ABI level for clear error semantics.
- Downgrades pure-`PROT_EXEC` mappings to `seL4_CanRead` cap rights.
  This is the closest approximation seL4 on x86-64 exposes today,
  because the architecture-level `seL4_X86_64_Page_Map` does not have
  a pure "execute, not read" flag · the page would have to be
  unreadable to the MMU, which only User-MPK or per-core PKRU could
  achieve.  Logged as a known approximation; reads from `.text` are
  still allowed but writes are denied.

### 4.3 Why pure XO is deferred

Pure execute-only on x86-64 requires **Intel Memory Protection Keys**
(MPK · the `WRPKRU` instruction) to be wired through to seL4's
`seL4_X86_PageTable_Map` path so the kernel can stash a per-page
PKRU index.  The current seL4 mainline does not surface MPK to
userspace; bringing it in is a seL4-kernel patch, not a sotOs-userspace
patch, and is therefore deferred to **OBSD-ζ** (section 10).

### 4.4 Why it matters

ROP exploitation typically starts with a **gadget scout**: a loop
inside the injected payload that reads `.text` byte-by-byte looking
for usable two-or-three-instruction sequences ending in `ret`.
Stripping read permission breaks the scout · the attacker is reduced
to either using gadget addresses from a public database (which ASLR
randomises out from under them) or to a known offset relative to a
disclosed pointer (which the OBSD-γ mmap jitter already breaks).

---

## 5. Unit C · RANDOM-FD · file-descriptor randomisation

### 5.1 What OpenBSD does

OpenBSD does **not** issue process IDs sequentially.  At `fork(2)` the
kernel calls `arc4random_uniform(PID_MAX)` and retries until it finds
a free slot.  The same applies to file descriptors via the per-process
`fdalloc()` path · the userland never sees `3, 4, 5, 6, ...`; it sees
`3, 17, 4, 109, ...`.  The intent is double:

- **Anti-prediction** · a race exploit that depends on guessing the
  victim's next fd (classic TOCTOU on `/proc/<pid>/fd/<fd>`) cannot
  pre-compute it.
- **Anti-fingerprinting** · sandboxes commonly hand out fds in
  perfectly sequential order from a fresh table; advanced malware uses
  "is `fd == lastfd + 1`?" as a heuristic to detect a sandbox / emulator
  and refuse to detonate.  Random fds destroy that signal.

### 5.2 sotOs adaptation

`lucas_fd_alloc` (per-state, since the LUCAS fd table is per-sotbox)
now picks the slot by calling `sotos_arc4random_uniform(N)` where `N`
is the size of the fd table.  The behaviour is:

1. Attempt up to **16 random picks**.  If the picked slot is free,
   take it.  This is the OpenBSD-flavour fast path · O(1) expected
   when the table is sparsely populated.
2. If 16 picks all collide with already-allocated slots (i.e. the
   table is mostly full), **fall back to a linear scan** from slot 0.
   The linear fallback guarantees O(N) worst-case and avoids unbounded
   retry loops on near-full tables.

The randomness source is `sotos_arc4random_uniform()`, which sits on
top of `sotos_arc4random_*()` (ChaCha20-keyed CSPRNG seeded at
LUCAS init time from the boot-entropy buffer · see
`include/sotos/random.h`).  The same source already feeds OBSD-γ
mmap jitter, so no new entropy primitive lands in this batch.

### 5.3 Why fd-only · why no PID randomisation

The sentinel and several auditing structures **index by `pid`**.
Specifically:

- `write_counts[pid]` (`src/sentinel/main.c`) for the v0.13.0 write-rate
  promotion trigger.
- `promoted[pid]` for the "already promoted" idempotency check.
- `pid_bytes_out[pid]` for the cumulative-bytes-out NET_PRECOMMIT
  threshold.
- `phantom_redirects[pid]` exposed in `sotinfo`.

These are dense arrays keyed on `fake_pid ∈ [1..MAX_SOTBOXES]`, sized
for fast O(1) lookup.  Randomising the pid breaks every one of those
arrays · or forces a translation map (sparse → dense) in the
sentinel.  A clean PID-randomisation iteration belongs in **OBSD-ζ**
together with that translation layer.  Deferred.

### 5.4 Anti-fingerprinting payoff

Modern malware (e.g. several Triada variants and most commercial
penetration-testing payloads) checks the first few fds it receives
from `open` / `socket` / `pipe`.  If they are sequential and start
near 3, the payload concludes it is in a sandbox / emulator and
either sleeps forever or self-deletes.  After OBSD-ε the fds returned
by LUCAS are `14, 109, 42, ...` from the first call · the sandbox
heuristic fails and the malware proceeds, taking it deeper into the
deception path.

---

## 6. Unit D · OMALLOC · zero-on-release for LUCAS internal metadata

### 6.1 What OpenBSD does

`omalloc(3)` is the OpenBSD default `malloc` implementation.  Its
defining property is **zero-fill (`junks`) on free**: when the user
calls `free(p)`, the allocator overwrites the entire chunk with a
known byte pattern before returning it to the freelist.  A subsequent
use-after-free reads zeros (or the junk pattern) instead of stale
heap content, which collapses the entire class of "leak via stale
allocation" exploits.

### 6.2 sotOs adaptation

LUCAS itself does **not call `malloc`** · the runtime is built around
bounded, statically-sized arrays (`fds[]`, `threads[]`, `futexes[]`,
`signals[]`, ...).  The omalloc invariant therefore does not apply
verbatim; however the **principle** of "leave nothing usable in a
released slot" maps directly onto slot release.

This batch lands a small but pervasive change: **every slot-release
code path now memsets the slot to zero at the very end of the path**.
The five paths touched:

| Path                | Site                                          | Slot zeroed         |
|---------------------|-----------------------------------------------|---------------------|
| fd close            | `lucas_sys_close` (`src/lucas/handlers_fd.c`) | `st->fds[fd]`       |
| thread exit         | `lucas_sys_exit` (`src/lucas/handlers_thr.c`) | `st->threads[tid]`  |
| futex wake          | futex queue free (`src/lucas/futex.c`)        | `st->futexes[idx]`  |
| signal unregister   | sigaction-clear (`src/lucas/signal.c`)        | `st->sig[signo]`    |
| exit-group teardown | `lucas_sys_exit_group` (`src/lucas/exit.c`)   | full state walk     |

The zero is performed **at the very end of the path**, after all
release bookkeeping has completed.  This ordering matters: if the
zero happened first, an in-flight `lucas_recv_wake_waiter` or
sentinel `read` could observe an inconsistent slot in the window
between zero and unlock.  By zeroing last, the slot transitions
atomically from "valid" to "all-zero free", with no third state.

### 6.3 Defense in depth · why bounded arrays still benefit

A bounded array does not eliminate use-after-free; it merely **bounds**
the address an UAF can refer to.  Consider a future bug in handler
`X` that, due to a control-flow mistake, dereferences `st->fds[fd]`
after `lucas_sys_close(fd)` has returned.  Without OMALLOC the slot
still carries the **previous** `fd_kind`, file pointer, ref-count,
`mode`, `flags`, sotnet socket handle, ... · enough plausible-looking
fields that downstream sanity checks may still pass and the bug
escalates into a real exploitable condition.  With OMALLOC all those
fields are zero, the cleanly-defined `fd_kind == 0` matches "free
slot", and the downstream path returns `-EBADF` instantly.

OpenBSD-flavour belt-and-braces: bounded array gives us **isolation**;
zero-on-release gives us **plausibility-failure**.

---

## 7. The asymmetric philosophy

OpenBSD and sotOs share the same *detection* logic across this batch.
They differ entirely in the *action* taken on a positive detection.

| Detector hits         | OpenBSD                | sotOs                                       |
|-----------------------|------------------------|---------------------------------------------|
| MSYSCALL violation    | `SIGABRT`              | `SENTINEL_EV_MSYSCALL` → Tier-2 PHANTOM     |
| W⊕X violation         | `EACCES` + `SIGSEGV`   | `-EINVAL` (silent reject; no shadow yet)    |
| FD-prediction abuse   | (no direct abort)      | hidden under deception · race fails benignly|
| UAF on freed chunk    | `SIGSEGV` from zeros   | `-EBADF` + curated lie continues            |

The unifying observation is that OpenBSD optimises for **defensive
paranoia**: as soon as the kernel sees a primitive being abused, it
removes the offending process from the equation.  sotOs optimises for
**deception paranoia**: the offending process must stay alive — but in
a curated lie — so the sentinel can study the attacker, the operator
can run the live runbook, and the upstream C2 server is left talking
to a persona rather than to ground truth.

The malware **never learns it was caught**.  From its point of view
the syscall returned the expected value, the W⊕X reject was a benign
`EINVAL` it can retry past, the next fd it got was just a normal
allocation, and the slot it freed is being reclaimed by someone else.
That ignorance is the entire product.

---

## 8. Cumulative promotion triggers through v0.19.0

Each successive STAR/OBSD batch has added one or more **auto-promote
triggers** that take a sotbox from its current functor to Tier-2
PHANTOM without operator intervention.  The full ladder as of
v0.19.0:

| Trigger                                  | Tag                  |
|------------------------------------------|----------------------|
| `write_count > 5`                        | v0.13.0              |
| `pledge_violations >= 3`                 | v0.15.0              |
| `TCP_OPEN` to non-local destination      | v0.16.0              |
| `DNS_HIT` on honey domain                | v0.17.0              |
| `NET_PRECOMMIT > 16 KiB` non-local       | v0.17.0              |
| `CURVATURE RANSOMWARE / LATERAL`         | v0.18.0              |
| **`MSYSCALL` · syscall outside `.text`** | **v0.19.0 (NEW)**    |

Each row corresponds to a single sentinel rule that calls
`ORCH_OP_PROMOTE_TIER` with `tier=2`.  None of them ever rolls back,
which preserves the monotonic-narrowing property documented in the
pledge memo (`docs/obsd-delta-pledge-templates.md` §3.5).

The MSYSCALL trigger is the **first single-hit promotion** in the
ladder.  All previous triggers use either a counter threshold
(write_count, pledge_violations, bytes_out) or a categorical-attack
signature (RANSOMWARE/LATERAL/DNS_HIT honey match).  MSYSCALL skips
the threshold entirely because **a single syscall RIP outside `.text`
is binary-malicious**: there is no benign code path that issues a
syscall from injected shellcode or a ROP chain.  One hit, instant
Tier-2.

---

## 9. What is still deferred

A handful of OpenBSD primitives remain on the backlog.  Each one is
load-bearing for a future iteration but is **not** load-bearing for
v0.19.0:

- **PID randomisation** · requires the dense-to-sparse sentinel-state
  translation layer noted in §5.3.  Estimated work: a per-pid lookup
  table inside sentinel-ext plus an audit of every `pid`-indexed array
  in `src/sentinel/`.  Belongs in **OBSD-ζ**.
- **Pure execute-only via MPK** · seL4 kernel patch to surface PKRU
  per page, plus a userland flag in `lucas_sys_mmap` to opt a region
  into XO instead of just `seL4_CanRead`.  Belongs in **OBSD-ζ**.
- **OpenBSD `kbind(2)` · randomised binding region for trampolines** ·
  needed to fully harden lazy PLT binding under W⊕X.  CPython today
  is statically linked, so the trampoline surface is small; deferred
  to whatever future iteration brings dynamic loading back.
- **Stack canaries inside LUCAS itself** · the dispatcher has its own
  stack distinct from the sotbox stack; canary instrumentation on the
  dispatcher would catch any LUCAS-side stack-smash bug before it
  could reach a syscall handler.  Tracked separately.
- **`unveil()` enforcement extended to mutation syscalls** · today
  gated only at `open` / `openat` / `stat` / `newfstatat`.  Extending
  to `unlink` / `rename` / `chmod` / `link` / `symlink` is mostly
  copy-paste in `src/lucas/handlers_fs.c` and is queued for the next
  VFS-touching batch.

---

## 10. The OBSD-* series naming history

The "OBSD-*" prefix is reserved for sotOs sub-milestones that adapt
an OpenBSD-originating idea.  Greek-letter suffixes track release
order under the `obsd-α..ω` series defined in `CHANGELOG.md` (the
phase legend introduces the convention).  Cumulative list so far:

- **OBSD-α** · early kernel-side scaffolding (legacy; documented
  in initial commits of the OBSD series).
- **OBSD-β** · ASLR-style base-address randomisation for sotbox
  binaries.
- **OBSD-γ** · anonymous-mmap base-address jitter (random `hint`
  vaddr).
- **OBSD-δ** · pledge syscall mask + dispatcher gate + template
  CLI (`docs/obsd-delta-pledge-templates.md`, PR #91).
- **OBSD-ε (this batch · v0.19.0)** · MSYSCALL + XONLY + RANDOM-FD
  + OMALLOC.
- **Future OBSD-ζ** · PID randomisation, pure XO via MPK, `kbind`
  trampoline jitter.
- **Future OBSD-η** · `unveil()` extension to mutation syscalls,
  stack canaries inside LUCAS, dispatcher-side TOCTOU hardening.

The naming is intentionally cumulative · a given release tag lists
all OBSD-* milestones that landed in or before it (see
`CHANGELOG.md` v0.19.0 entry once cut).

---

## 11. References

### 11.1 OpenBSD upstream

- `msyscall(2)` manpage · kernel-side library-text registration and
  the SIGABRT action.
- `pinsyscalls(2)` · the related per-syscall pinning mechanism.
- Theo de Raadt, *"pledge(2): a new mitigation mechanism"*,
  AsiaBSDCon 2017 · the canonical philosophy talk for the "break
  exploit primitives" approach.
- `omalloc(3)` · the secure-by-default OpenBSD allocator.
- `arc4random(3)` · Daniel Bernstein's seeded ChaCha20 CSPRNG,
  the source for `arc4random_uniform`.
- OpenBSD `mmap(2)` · the `MAP_STACK` / W⊕X enforcement notes.

### 11.2 sotOs prior memos (the STAR/OBSD chain)

- `docs/obsd-delta-pledge-templates.md` · OBSD-δ template proposals
  and the `pledge_violations` counter that v0.15.0 made into a
  promotion trigger.
- `docs/star-tier1-demo.md` · the Tier-1 ghost-mode reference
  walkthrough.
- `docs/star-tier2-hardening.md` · cap-revoke audit + behavioural
  gate decisions for Tier-1.
- `docs/star-tier2-auto-promote.md` · pledge-violation auto-promote
  chain (v0.15.0).
- `docs/star-tier2-net-autopromote.md` · TCP_OPEN / DNS_HIT auto-promote
  chains (v0.16.0 / v0.17.0).
- `docs/star-net-deception-complete.md` · DNS interceptor +
  NET_PRECOMMIT phantom-redirect (v0.17.0).
- `docs/star-curvature-autopromote.md` · Forman-Ricci RANSOMWARE /
  LATERAL auto-promote (v0.18.0).
- `docs/lucas-stub-audit.md` · post-L9 stub inventory; informs §3.5
  on which boot-time syscalls might fall outside the Python ELF
  range.
- `docs/post-l9-python-boot.md` · empirical Python boot RIP trace;
  basis for the chosen `[0x00400000, 0x01300000]` MSYSCALL range.

### 11.3 PR cross-references (this batch)

- **Unit A · MSYSCALL** · `feat(lucas): MSYSCALL · RIP-origin check` · PR #TBD.
- **Unit B · XONLY/W⊕X** · `feat(lucas): MMAP-WX-REJECT` · PR #TBD.
- **Unit C · RANDOM-FD** · `feat(lucas): FD-RANDOMIZE` · PR #TBD.
- **Unit D · OMALLOC** · `feat(lucas): OMALLOC · zero-on-release` · PR #TBD.
- **Unit E · this memo** · `docs(obsd): OBSD-EPSILON-MEMO`.

PR numbers will be back-filled once the four sibling units land.

---

## 12. Author's note

The OBSD-ε batch is the cleanest illustration so far of why the STAR
deception layer is **complementary** to OpenBSD-style hardening rather
than competitive with it.  OpenBSD asks: "how do we make the next bug
unexploitable?"  sotOs asks: "given the bug will be tried, how do we
make the attacker tell us about themselves while the lie unfolds?"

The same detector serves both questions.  The asymmetry is in the
response.  v0.19.0 is the release where the **detector half** of the
OpenBSD playbook is meaningfully complete; subsequent releases will
keep growing the **response half** through deeper persona work,
operator-runbook tooling, and the eventual OBSD-ζ tightening.

— End OBSD-ε master ADR —
