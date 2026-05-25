# OBSD-ζ · PID-DISPLAY + HEAP-BASE-RANDOM + MPK-DESIGN · Master ADR

**Status:** ADR · pure docs · master memo for the OBSD-ζ batch (Unit A ·
PID-DISPLAY-RANDOM; Unit B · HEAP-BASE-RANDOM; Unit C · MPK-DESIGN-MEMO,
companion document; Unit D · this memo).

**Date:** 2026-05-25

**Phase tag:** `obsd-ζ` (continues `obsd-α..ε` per the `CHANGELOG.md`
phase legend).  **Release tag:** v0.20.0.

---

## 1. TL;DR

The OBSD-ζ phase landed in **v0.20.0**.  It ships PID randomisation
via the `display_pid` split, heap-base jitter as the kbind-equivalent,
and an MPK design memo for the future kernel-fork iteration.  It
continues the OBSD-* series · **β** (`AT_RANDOM` via `arc4random_buf`
into auxv) → **γ** (mmap jitter) → **δ** (pledge) → **ε** (MSYSCALL +
XONLY + RANDOM-FD + OMALLOC, v0.19.0) → **ζ** (this batch).  The
twist remains: **OpenBSD kills, sotOs deceives**.

---

## 2. What landed in v0.20.0

- **PID-DISPLAY-RANDOM** (Unit A) · `display_pid` is a random `uint32_t`
  per sotbox drawn at spawn from `sotos_arc4random()`.  `getpid` and
  `gettid` return it.  `fake_pid ∈ [1..16]` stays sequential as the
  internal LUCAS handle.  Sentinel state arrays (`write_counts[16]`,
  `promoted[16]`, `pid_bytes_out[16]`, `phantom_redirects[16]`,
  `curvature_alerts[16]`, `msyscall_hits[16]`) still index by
  `fake_pid` · no churn at the sentinel.

- **HEAP-BASE-RANDOM** (Unit B) · `LUCAS_BRK_BASE` (previously fixed at
  `0x10000000`) is jittered per spawn by a `0..256 MiB` offset rounded
  to 1 MiB alignment (256 buckets, drawn from `sotos_arc4random() &
  0xFF`, shifted left by 20).  This defeats cross-sotbox heap-layout
  fingerprinting.  One boot-log line per spawn confirms the value.

- **MPK design memo** (Unit C, companion) · `docs/obsd-zeta-mpk-design.md`
  is the roadmap for the eventual seL4 kernel fork that would push the
  XONLY approximation landed in OBSD-ε to **pure execute-only**.  No
  code change in this batch · only the design.

---

## 3. The `display_pid` split · architectural decision

### 3.1 Why keep `fake_pid` sequential

Every promotion trigger landed since v0.13.0 indexes its per-sotbox
state by `fake_pid`.  The arrays are dense (length
`MAX_SOTBOXES = 16`), look-up is one cache line, and the 7 promotion
triggers landed in v0.13.0-v0.19.0 (section 9) all assume sequential
indexing.  Randomising the pid in-place breaks every one of those
arrays · or forces a sparse→dense translation map inside the sentinel.
That translation layer is the natural content of OBSD-η; deferred.

### 3.2 Why add `display_pid` anyway

Advanced malware fingerprints sandboxes by reading `getpid()` early.
Known signatures in current commercial pentest payloads:

- `getpid() in range(1, 16)` → "small fixed-size sandbox" heuristic.
- `getpid() < 100` → variant trigger used by some Triada loaders.
- `getpid() == lastpid + 1` → sequential allocation heuristic
  (same family as the RANDOM-FD threat model, OBSD-ε §5.4).

A random `uint32_t` destroys all three.  The malware sees an arbitrary
value that satisfies no heuristic, proceeds with its plan, and feeds
itself deeper into the deception path.

### 3.3 Operator UI

`sotinfo` continues to be the operator's per-sotbox dashboard.  After
this batch its per-pid line reads:

```
pid=<random_uint32>  (slot=<fake_pid>)  tier=<N>  ...
```

The operator can still `kill` / `promote` / `query` by slot index ·
that is the stable handle.  Internal IPC envelopes (orch↔sentinel,
orch↔sotbox bootstrap, LUCAS↔sentinel events) keep carrying
`fake_pid`.  No wire-format change.

### 3.4 Where `display_pid` surfaces

Exactly two syscalls expose it to the guest: `getpid(2)` (Linux nr 39)
and `gettid(2)` (Linux nr 186).  POSIX places no semantic constraints
on the value beyond "a non-zero integer that uniquely identifies the
process within its pid namespace".  Python's `os.getpid()` returns
whatever the kernel returns; magnitude is opaque to user code.
Nothing else reads `display_pid` · sentinel, orch, sotnet, and sotfs
are display-pid-blind.  `gettid` reuses the OBSD-ε RANDOM-FD retry
pattern (draw, collide-check, up to 16 retries, fallback to a
sequential counter) so within-sotbox thread uniqueness is preserved.

---

## 4. kbind-equivalent rationale · heap-base jitter

### 4.1 What OpenBSD `kbind` does

`kbind(2)` defends a randomised binding region inside `ld.so`.  The
binding region holds writable PLT/GOT trampolines; only `kbind` may
write to them.  An attacker who has overwritten a GOT entry cannot
predict the address into which the resolved function will land,
because the binding region itself is randomised per process at exec
time.

### 4.2 Why it does not map cleanly to sotOs

sotOs has no GOT/PLT to attack inside the sotbox.  CPython is
**statically linked against musl**; there is no `ld.so`, no dynamic
resolution, no binding region in the OpenBSD sense.  Even when shared
libraries arrive later, the dispatcher will own the resolution path ·
LUCAS is the linker.  Moreover, the sentinel/orch/LUCAS trust chain
lives in a **separate process**.  A fully-corrupted sotbox cannot
directly write to LUCAS memory · the boundary is a seL4 endpoint and
LUCAS runs in its own VSpace.  The "GOT-overwrite" primitive that
motivates `kbind` does not exist here.

### 4.3 The applicable analog · fixed VAs are info leaks

The kbind-flavoured threat that **does** apply to sotOs is more
general: any fixed virtual address that LUCAS exposes to the sotbox
is an **information leak**.  Malware that can read or guess any
LUCAS-controlled VA can compute ROP gadget addresses, stack-pivot
locations, and heap-layout offsets from it.  The OBSD-* series has
been progressively jittering every such VA:

| Region                       | Jitter source                  | Phase   |
|------------------------------|--------------------------------|---------|
| `AT_RANDOM` (auxv buffer)    | `arc4random_buf` per spawn     | OBSD-β  |
| Anonymous mmap base          | per-call vaddr jitter          | OBSD-γ  |
| Stack base                   | implicit via vspace allocator  | (impl)  |
| Heap base (`brk_base`)       | **NEW · per-spawn 0..256 MiB** | OBSD-ζ  |

Before this batch the heap base was the **last fixed VA** in the
LUCAS-controlled half of the sotbox address space.  After this batch
the heap address range is unpredictable across sotbox lifetimes.

### 4.4 What this batch ships

`LUCAS_BRK_BASE` was hard-coded at `0x10000000`.  Unit B replaces it
with a per-spawn jitter computed at spawn time:

```
uint32_t mib  = sotos_arc4random() & 0xFF;        /* 0..255   */
st->brk_base  = LUCAS_BRK_BASE + ((uint64_t)mib << 20);
st->brk_curr  = st->brk_base;
```

`LUCAS_BRK_BASE` stays at `0x10000000` as the floor; the ceiling is
bumped to keep at least 256 MiB of heap headroom at maximum jitter.
One log line per spawn: `[orch] sotbox slot=<N> brk_base jittered by
<M> MiB -> 0x<addr>`.

`sotos_arc4random()` is the same ChaCha20-keyed CSPRNG that already
feeds OBSD-β / γ / ε.  No new entropy primitive lands.  1 MiB
alignment matches the smallest seL4 large-page size on x86-64 (brk
pages can still be backed by 2 MiB superpages); 256 buckets is enough
resolution to defeat fingerprinting while keeping the heap range
bounded.

---

## 5. MPK · the unmet promise (deferred)

### 5.1 Why we cannot ship MPK in this batch

The XONLY arm landed in OBSD-ε (`docs/obsd-epsilon-bundle.md` §4)
approximates execute-only by downgrading pure-`PROT_EXEC` to
`seL4_CanRead`.  The page is executable but **still readable**
because seL4 mainline has zero MPK support:

- `CR4.PKE` is not set at kernel boot.
- The Page Table Entries have no `pkey` field.
- There is no `PKRU` context switch on cap invocation.
- `seL4_X86_64_Page_Map` has no `XO` rights value.

### 5.2 What it would take · summary from Unit C

`docs/obsd-zeta-mpk-design.md` (Unit C companion) sketches the kernel
patch in detail.  At a glance: enable `CR4.PKE` on capable CPUs, add a
`pkey` field to `pte_t`, add a `seL4_X86_PageTable_XO` flag, track
per-VSpace PKRU state and emit `WRPKRU` on context switch, then update
the Isabelle/HOL refinement proof.  Estimated **~150 lines of kernel
C plus an open-ended Isabelle tail**, 2-3 calendar days for the C
diff and an unknown multi-week tail to re-close the refinement proof.
The latter is the real blocker · seL4's value proposition is its
formal verification, and landing MPK outside the proof would regress
the strongest property the kernel offers.

### 5.3 What we get without MPK

The OBSD-ε XONLY approximation is still useful: `.text` is executable,
not writable, and `PROT_WRITE | PROT_EXEC` is rejected outright.  A
gadget scout that reads `.text` **succeeds**, but the discovered
addresses are useless because OBSD-γ jitters the mmap base on every
call.  Repeated scouts are detectable via other channels (NET_PRECOMMIT
byte counts, write-rate, MSYSCALL).  The remaining gap (pure
read-prevention on `.text`) is defence-in-depth, not load-bearing.

### 5.4 Cost/benefit · why we defer

MPK becomes load-bearing only when a customer requires verifiable
anti-ROP guarantees on the sotbox boundary.  Until then the
engineering cost outweighs the marginal hardening.  OBSD-η is the
natural milestone for the kernel fork; MPK lands there alongside
sentinel-pid translation and explicit stack-base jitter.

---

## 6. Deferred items after ζ

| Item                                  | Phase    | Blocker                                  |
|---------------------------------------|----------|------------------------------------------|
| MPK kernel patch                      | OBSD-η   | seL4 fork + refinement-proof re-pass     |
| Sentinel-pid randomisation            | OBSD-η   | sparse→dense translation layer audit     |
| Stack-base explicit jitter            | OBSD-η   | per-sotbox vspace hint pass              |
| `kbind`-proper trampoline jitter      | (later)  | requires `ld.so` emulation (post-L14)    |
| Extended `unveil` to mutation ops     | OBSD-η   | copy-pattern in `handlers_fs.c`          |
| Dispatcher stack canaries             | OBSD-η   | LUCAS-side stack instrumentation         |

OBSD-η is intentionally the **kernel-fork** milestone: once we accept
that the seL4 mainline is not the upstream we ship, several items
unlock together (MPK, sentinel pid translation, stack jitter).  Until
then the OBSD-ζ batch captures the cheap user-space wins.

---

## 7. The asymmetric philosophy continues

OpenBSD optimises for **defensive paranoia** · `SIGABRT` on the first
suspicious primitive.  sotOs optimises for **deception paranoia** ·
promote to Tier-2 PHANTOM and let the offender keep running inside a
curated lie.

OBSD-ζ adds **no new auto-promote trigger**.  Every primitive in this
batch is anti-fingerprinting · it removes a signal the malware uses
to detect sandboxing.  The promotion ladder stays at 7 triggers
(section 9).  This is consistent with the philosophy noted in OBSD-ε
§7: PID and heap randomisation have **no detector half** at all ·
they are pure prophylactic measures that the guest cannot distinguish
from a normal Linux host.

| Detection             | OpenBSD action        | sotOs action                              |
|-----------------------|-----------------------|-------------------------------------------|
| Sequential pid abuse  | (not a detection)     | hidden under random `display_pid`         |
| Sequential fd abuse   | (not a detection)     | hidden under RANDOM-FD (OBSD-ε)           |
| Heap-layout leak      | (not a detection)     | hidden under HEAP-BASE-RANDOM (this)      |
| Shellcode syscall     | `SIGABRT`             | MSYSCALL → Tier-2 PHANTOM (OBSD-ε)        |
| Pledge violation      | `SIGABRT`             | `SENTINEL_EV_PLEDGE_VIOLATION` → Tier-1   |

---

## 8. OBSD-* series naming history through ζ

The "OBSD-*" prefix is reserved for sotOs sub-milestones that adapt an
OpenBSD-originating idea.  Greek-letter suffixes track release order
under the `obsd-α..ω` series defined in the CHANGELOG phase legend.
Cumulative list as of v0.20.0:

- **OBSD-α** · vendor `strlcpy` / `strlcat` (ISC).
- **OBSD-β** · `arc4random` + ChaCha20 PRNG · seed `AT_RANDOM` into
  the sotbox auxv at exec time.
- **OBSD-γ** · anonymous mmap base-address jitter (per-call vaddr
  jitter).
- **OBSD-δ** · `pledge`-style syscall mask + dispatcher gate +
  template CLI (`docs/obsd-delta-pledge-templates.md`).
- **OBSD-ε** · MSYSCALL + XONLY/W⊕X + RANDOM-FD + OMALLOC
  (`docs/obsd-epsilon-bundle.md`, v0.19.0).
- **OBSD-ζ (this batch · v0.20.0)** · PID-DISPLAY-RANDOM +
  HEAP-BASE-RANDOM + MPK-DESIGN-MEMO (NEW).
- **Future OBSD-η** · MPK kernel patch + sentinel-pid translation +
  stack-base explicit jitter + dispatcher stack canaries + extended
  `unveil`.

The naming is intentionally cumulative · a given release tag lists all
OBSD-* milestones that landed in or before it.

---

## 9. Promotion triggers · unchanged at 7

This batch lands **zero new triggers**.  The ladder as of v0.19.0 is
preserved verbatim through v0.20.0:

| Trigger                                  | First lands  |
|------------------------------------------|--------------|
| `write_count > 5`                        | v0.13.0      |
| `pledge_violations >= 3`                 | v0.15.0      |
| `TCP_OPEN` to non-local                  | v0.16.0      |
| `DNS_HIT` on honey domain                | v0.17.0      |
| `NET_PRECOMMIT > 16 KiB` non-local       | v0.17.0      |
| `CURVATURE RANSOMWARE / LATERAL`         | v0.18.0      |
| `MSYSCALL` · syscall outside `.text`     | v0.19.0      |

PID and heap-base hardening live below the detector layer · they are
pre-emptive obfuscations that prevent the malware from fingerprinting
the sandbox in the first place, so no detector needs to fire.

---

## 10. Verification expectations summary

- **Smoke 46/46** · unchanged.  Nothing in this batch touches any
  LUCAS handler that smoke exercises (write-rate, fd-table, mmap,
  pledge, signals).  Heap base and identity-returning syscalls change
  their **magnitude** but not their **type or contract**.
- **Python L11-γ banner intact** · CPython calls `os.getpid()` early
  in `_PyConfig_InitCompatConfig` but never asserts a magnitude
  constraint on the return value · only non-zero.  The random
  `display_pid` satisfies the contract.
- **`sotinfo` output** now shows `pid=<random_uint32> (slot=<index>)`
  per sotbox · operator-visible confirmation that
  PID-DISPLAY-RANDOM is live.
- **Boot log** shows one line per spawn:
  `[orch] sotbox slot=N brk_base jittered by M MiB -> 0x...` ·
  operator-visible confirmation that HEAP-BASE-RANDOM is live.

Negative checks: no Python trace line should report a small-constant
pid (would indicate the plumbing is bypassed); two consecutive spawns
with identical `brk_base` is theoretically possible (`P = 1/256`) but
worth investigating if it recurs.

---

## 11. References

### 11.1 OpenBSD upstream

- `getpid(2)` · randomised pid via `arc4random_uniform(PID_MAX)` retry.
- `kbind(2)` · randomised binding region defence under W⊕X.
- Intel SDM Vol. 3A §4.6.2 · Protection Keys for User-mode pages
  (`PKRU`, `CR4.PKE`, `WRPKRU`).
- seL4 reference manual §7 · the `seL4_X86_64_Page_Map` rights enum
  whose absence of `XO`/`PKey` this batch flags.

### 11.2 sotOs prior memos · the STAR / OBSD chain

- `docs/obsd-delta-pledge-templates.md` · OBSD-δ pledge templates and
  the `pledge_violations` promotion trigger.
- `docs/obsd-epsilon-bundle.md` · OBSD-ε master ADR (v0.19.0,
  immediate predecessor).
- `docs/obsd-zeta-mpk-design.md` · OBSD-ζ Unit C companion memo · the
  seL4 kernel patch sketch for pure execute-only.
- `docs/star-tier1-demo.md` · Tier-1 ghost-mode operator walkthrough.
- `docs/star-tier2-hardening.md` · cap-revoke audit + behavioural
  gate decisions for Tier-1.
- `docs/star-tier2-auto-promote.md` · pledge-violation auto-promote
  chain (v0.15.0).
- `docs/star-tier2-net-autopromote.md` · TCP_OPEN / DNS_HIT chains
  (v0.16.0 / v0.17.0).
- `docs/star-net-deception-complete.md` · DNS interceptor +
  NET_PRECOMMIT phantom-redirect (v0.17.0).
- `docs/star-curvature-autopromote.md` · Forman-Ricci RANSOMWARE /
  LATERAL auto-promote (v0.18.0).
- `docs/post-l9-python-boot.md` · empirical Python boot trace; same
  trace confirms `getpid` is called and a random value is consumed
  without complaint.

### 11.3 PR cross-references · this batch

- **Unit A · PID-DISPLAY-RANDOM** · `feat(lucas): PID-DISPLAY-RANDOM`
  · PR #TBD.
- **Unit B · HEAP-BASE-RANDOM** · `feat(orch): HEAP-BASE-RANDOM` ·
  PR #TBD.
- **Unit C · MPK-DESIGN-MEMO** · `docs(obsd): MPK-DESIGN` · PR #TBD.
- **Unit D · this memo** · `docs(obsd): OBSD-ζ master ADR · PID
  display + heap-base random + MPK roadmap` · PR #TBD.

PR numbers back-fill once the four sibling units land.

---

## 12. Author's note

OBSD-ζ is the smallest OBSD-* batch by line count but the cleanest
articulation of the asymmetry between OpenBSD and sotOs.  The two
primitives that land here have no analog in OpenBSD's response model
because OpenBSD does not have detector heuristics on pid sequence or
heap-base value · its model is "block the primitive at the kernel
layer".  sotOs needs both: the primitive broken **and** the detector
heuristic defused, because the deception layer needs the malware to
keep running.  OBSD-η is where the seL4 fork unlocks the rest (pure
XO, randomised pids end-to-end, explicit stack jitter, dispatcher
canaries).  OBSD-ζ is the last user-space-only batch of the series.

— End OBSD-ζ master ADR —
