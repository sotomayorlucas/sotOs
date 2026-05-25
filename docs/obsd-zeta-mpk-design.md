# OBSD-ζ · MPK-DESIGN-MEMO · seL4 kernel patch design for pure execute-only

**Status:** ADR · pure design · no code in this unit.  Documents the
Intel **Memory Protection Keys (MPK / PKU)** gap in seL4-x86_64 and the
~150-line kernel patch that would close it.

**Date:** 2026-05-25

**Phase tag:** `obsd-ζ` · sibling unit of the OBSD-ζ batch (master ADR
in `docs/obsd-zeta-bundle.md`).

---

## 1. TL;DR

The seL4 microkernel that sotOs runs on (the verified mainline tree at
`external/kernel/`) has **zero Intel MPK support today** · no
`CR4.PKE`, no pkey field in the PTE bitfield, no PKRU save/restore, and
no userland invocation to attach a key to a frame cap.  As a result the
OBSD-ε XONLY mitigation can only approximate execute-only with the
`seL4_CanRead` rights downgrade · `.text` bytes are still readable for
gadget scouting (`docs/obsd-epsilon-bundle.md` §4).

A ~150-line patch to seL4 would close the gap: probe MPK via CPUID, set
`CR4.PKE` at boot, widen the PTE bitfield to expose the 4-bit pkey at
bits 59-62, add a `X86PageSetProtectionKey` cap invocation, and
save/restore the per-thread PKRU register on context switch.  This is
the **right** way to land XONLY · the same primitive OpenBSD landed in
2018 on amd64.

Deferred to a future iteration (OBSD-η or later).  The cost is not
engineering effort (~2-3 days code + 1 day testing) but verification:
any C-side change to seL4 invalidates the formal proof, so sotOs
becomes a "best-effort verified" fork.  For v0.19.0 the XONLY
approximation is sufficient; this memo records the design so the patch
can be picked up cleanly when a future trigger makes pure execute-only
load-bearing.

---

## 2. Background · what is Intel MPK?

**Memory Protection Keys** (Intel MPK / PKU) attach a **4-bit
protection key** to each PTE.  The key is a tag, not a permission ·
permission is computed at access time by combining the key with a
per-thread register called PKRU.

### 2.1 The four moving parts

1. **CR4.PKE** (bit 22).  Master enable.  Without it the keys in the
   PTE are ignored and WRPKRU/RDPKRU fault.  CPUID 7.0.ECX bit 3
   reports support.
2. **PTE bits 62-59** (4 bits).  Each leaf PTE carries a key index
   `k ∈ {0..15}`.  Bit 63 stays XD/NX; bits 58-52 stay reserved;
   51-12 stay PFN; low 12 bits unchanged.
3. **PKRU** (per-CPU, per-logical-thread register).  32 bits, two
   flags per key: `AD_k` (access-disable · no read and no write) and
   `WD_k` (write-disable).  `RDPKRU` reads it, `WRPKRU` writes it.
   Both unprivileged once CR4.PKE is on.
4. **Access semantics.**  On a user-mode data access to a page tagged
   key `k`, the CPU faults if `AD_k = 1`, or if the access is a write
   and `WD_k = 1`.  MPK gates **data** accesses only · instruction
   fetch is still gated by XD alone.

### 2.2 Why this is the right primitive for XONLY

OpenBSD's pmap on amd64 (since 6.4) uses **key 1 with AD=1 applied to
`.text` pages**.  Instruction fetch still works (it ignores MPK); any
data read or write of `.text` faults.  This kills the "memcpy `.text`
into a heap buffer and scan for ROP gadgets" phase.

The asymmetry (fetch allowed, read denied) is what "execute-only"
means in the OpenBSD sense.  Without MPK the closest seL4 can do is
`R + X` · the rights model doesn't expose "no-read-but-executable" at
all.  Hence the OBSD-ε approximation downgrades `PROT_EXEC` to
`seL4_CanRead` and accepts that `.text` remains readable.

### 2.3 Hardware availability

* Intel: Skylake (2015) and later.  CPUID 7.0.ECX bit 3 set ⇒ MPK
  supported; bit 4 ⇒ OS opt-in via CR4.PKE has succeeded.
* AMD: Zen 3 (2020) and later.  Same CPUID bits.
* Probing is a single `cpuid` call in early boot with a no-op
  fallback on older parts.

---

## 3. What's missing in seL4 mainline

Grounded in Phase-1 reading of `external/kernel/` (the verified seL4
mainline at the commit sotOs pins).  Each item below cites a concrete
file + line.

### 3.1 `CR4.PKE` is not enabled

* `external/kernel/include/arch/x86/arch/machine/cpu_registers.h`
  defines `CR4_SMEP` and `CR4_SMAP` but does **not** define
  `CR4_PKE`.  No `BIT(22)` symbol in CR4 mask arithmetic anywhere.
* `external/kernel/src/arch/x86/kernel/boot.c:385-392` walks the CR4
  feature bits but writes only the SMEP/SMAP/etc set · `CR4_PKE` is
  not in the mask.
* Net effect: even on Skylake-and-later CPUs MPK is **off at boot**
  and `WRPKRU` from userland faults with `#UD`.

### 3.2 The PTE bitfield doesn't carry a pkey

* `external/kernel/include/arch/x86/arch/64/mode/object/structures.bf:557-572`
  defines `block pte` for 4 KiB leaf entries.  Bit 63 is `xd`, bits
  62-52 are **11 bits of padding**, 51-12 are PFN.  Intel puts the
  pkey at **bits 62-59 (4 bits)** · inside this padding region.
* seL4 always writes those 11 bits as zero, so every page implicitly
  carries `pkey = 0`.  Combined with PKRU's reset default, today's
  behaviour is "MPK off" plus "everything would be key 0 if MPK were
  on" · neither is what we want for XONLY.

### 3.3 `frame_cap` rights are too coarse for pkey

* `external/kernel/include/arch/x86/arch/64/mode/object/structures.bf:19-31`
  defines the frame cap with `capFVMRights` (3 bits encoding R/W/X
  combinations as `seL4_AccessRights`).  No pkey field.  The rights
  model elsewhere (`libsel4`, `seL4_AccessRights`) only knows R/W/X.
* Adding pkey requires a new dimension in the rights model, exposed
  through a new cap invocation (§4 step 3).

### 3.4 No PKRU context-switch save/restore

* The x86_64 TCB layout (`tcb_t` in `structures.h`) reserves space
  for GPRs, FPU state (lazy `xsave`/`xrstor`), and IPC buffer pointer.
  No `pkru` field.
* Even if userland did set PKRU (which it can't, per §3.1), seL4
  would not preserve it across context switches · the next thread
  inherits whatever the previous one last wrote.  Covert channel +
  correctness bug across sotbox boundaries.

### 3.5 `WRPKRU` is not intercepted, but that's moot

* `external/kernel/src/arch/x86/64/` has no opcode-level interception
  of WRPKRU / RDPKRU.  They are unprivileged instructions; the CPU
  does not generate a VM-exit or any seL4-visible event for them.
* Today they fault with `#UD` because CR4.PKE is off (§3.1).  Once
  the patch enables CR4.PKE, userland can execute WRPKRU directly.
  This is intended · the whole point of MPK is fast permission flips
  without a syscall · but it means policy must live in **which pkey
  is attached to which frame cap** (the cap is the authority), not in
  any runtime check on WRPKRU.

---

## 4. Proposed kernel patch · ~150 lines

Five steps, each reviewable independently.  Totals are **C-side**
only · the Haskell spec and Isabelle proofs are not updated (§6.1).

### 4.1 Step 1 · enable `CR4.PKE` at boot

`cpu_registers.h`:

```c
#define CR4_PKE     BIT(22)   /* Protection-Keys for Userspace */
```

`boot.c`, after the existing SMEP/SMAP block (~line 385):

```c
if (boot_cpu_has_pku()) {
    write_cr4(read_cr4() | CR4_PKE);
}
```

`boot_cpu_has_pku()` runs `cpuid(7, 0)` and checks ECX bit 3 · cached
so the AP boot path doesn't re-issue.  ~20 LoC including the cpuid
probe and a feature flag in `boot_state_t`.

### 4.2 Step 2 · expose `pkey` in the PTE bitfield

`structures.bf:557-572`, replacing the 11-bit padding above the PFN:

```bf
block pte {
    field       xd                  1   -- bit 63
    field       pkey                4   -- bits 62-59 (NEW)
    padding                         7   -- bits 58-52
    padding                         1   -- bit 51
    field_high  page_base_address   39  -- bits 50-12
    -- low 12 bits unchanged: PRESENT/RW/US/PWT/PCD/A/D/PAT/G + 1 pad
}
```

The `.bf` is canonical · `bitfield_gen.py` emits the C accessors.
Existing PTE-construction call sites need a `pkey` argument; trivial
default is `pkey = 0` (unrestricted).  ~30 LoC counting call-site
updates.

### 4.3 Step 3 · new cap invocation `X86PageSetProtectionKey`

`objecttype.bf`: add `X86PageSetProtectionKey` to the x86 frame cap
invocation enum (single argument, `key_idx ∈ {0..15}`).

`vspace.c`: on invocation, validate `key_idx`, walk to the mapped
PTE, set `pte.pkey = key_idx`, reinstall and invalidate the TLB
entry (same path as the existing remap invocations).  ~40 LoC
including bounds check, dispatch row, TLB shootdown.

Userland surface (libsel4, generated from `.bf`):

```c
seL4_Error
seL4_X86_Frame_SetProtectionKey(seL4_CPtr frame, seL4_Word key_idx);
```

### 4.4 Step 4 · per-thread PKRU save/restore

`structures.h` · `tcb_t` arch block:

```c
struct tcb_arch_x86_64 {
    /* existing fields ... */
    word_t pkru;        /* saved PKRU on switch-out */
};
```

Context switch path (`switchToThread` on x86_64, in `kernel/thread.c`
and the arch-specific `arch/x86/kernel/thread.c`):

* Before saving the outgoing thread: `outgoing->tcbArch.pkru = rdpkru();`
* After loading the incoming thread: `wrpkru(incoming->tcbArch.pkru);`

Mirrors the existing FPU save/restore pattern exactly.  3 µops total
on Skylake · ~20 cycles per switch, negligible against the ~thousands
of cycles a full seL4 switch already costs.  ~40 LoC including helpers
and AP-boot initialisation of PKRU to `0x00000000` (all keys
unrestricted).

### 4.5 Step 5 · userland API

In addition to the libsel4 wrapper from §4.3, sotOs's LUCAS gains:

```c
/* sotos/include/lucas/mpk.h (new) */
int lucas_frame_set_pkey(seL4_CPtr frame, uint8_t key_idx);
void lucas_pkru_init_for_sotbox(void);        /* AD on key 1, others clear */
void lucas_pkru_unlock_for_read(void);        /* clears AD_1 transiently */
void lucas_pkru_lock(void);                   /* restores AD_1 */
```

This part is sotOs-side and does not touch the kernel · about 25 LoC
plus a small amount of wiring in the sotbox-spawn path.

### 4.6 Patch total

| Step | Subsystem      | LoC (C-side)  |
|------|----------------|---------------|
| 1    | boot / CPUID   | ~20           |
| 2    | PTE bitfield   | ~30           |
| 3    | cap invocation | ~40           |
| 4    | context switch | ~40           |
| 5    | LUCAS userland | ~25           |
|      | **Total**      | **~155 LoC**  |

Engineering estimate: **2-3 days code** + **1 day boot/regression
testing** on Skylake hardware + an indefinite amount of re-verification
(probably never · see §6.1).

---

## 5. LUCAS userland integration (post-patch)

### 5.1 At sotbox spawn

The LUCAS_F_2 functor (or whatever spawn primitive replaces it):

1. For each `.text` page of the loaded ELF: invoke
   `seL4_X86_Frame_SetProtectionKey(frame, 1)`.
2. For each data/heap/stack frame: leave `pkey = 0` (the default).
3. Before jumping to entry: `wrpkru(PKRU_AD1)` (AD bit set for key 1,
   others clear).  `.text` becomes non-readable but still executable.

### 5.2 At LUCAS handler entry from a sotbox

LUCAS handlers sometimes need to read sotbox memory · the DNS
interceptor parsing UDP:53 payload, the network precommit handler
inspecting buffers.  Pattern:

```c
lucas_pkru_unlock_for_read();
/* ... parse sotbox-supplied buffer ... */
lucas_pkru_lock();
```

`unlock_for_read` clears `AD_1`; `lock` restores AD.  Narrow scope, a
few hundred cycles.  We never set `WD_1` because `.text` is already
read-only at the PTE level via `seL4_CanRead`.

### 5.3 Sotbox cannot escape

A sotbox that calls `WRPKRU` to clear `AD_1` itself doesn't gain
anything · it still doesn't have a writable mapping to `.text`, and
the kernel didn't grant it a cap with a different pkey.  The frame
cap is the authority; PKRU is merely a per-thread mask over the cap.
That is why policy lives at the cap layer (§4.3) · userland can flip
PKRU all it likes, the kernel-issued pkey on the frame is immutable.

---

## 6. Trade-offs

### 6.1 seL4 verification breaks

This is the load-bearing reason the patch is deferred.  The seL4 proof
chain is C → Haskell spec → Isabelle/HOL refinement → abstract spec.
A patch that adds a new architectural feature (CR4 bit, PTE bit, cap
invocation, register save) must update every layer to remain verified.
Updating the Haskell and the proofs is PhD-thesis time, not
engineering-week time.

Operationally, sotOs would land the C-side patch, ship a
"best-effort-verified seL4 fork", and lose the marketing/technical
claim of running on a fully-verified microkernel.  For the STAR threat
model the unverified fork is an acceptable trade-off · the attack
surface MPK closes is broader than the surface "unverified kernel"
opens · but it is a trade-off worth making explicit.

### 6.2 Performance

PKRU save/restore is two unprivileged instructions plus a memory
load/store · ~20 cycles total on Skylake.  An seL4 thread switch
already costs ~1000 cycles on the fast path; the 2% overhead is
invisible.  WRPKRU in the userland hot path
(`lucas_pkru_unlock_for_read` / `_lock`) is ~6 cycles each side, also
negligible against DNS-parse and netbuffer-scan costs.

### 6.3 Hardware floor

Pre-Skylake Intel and pre-Zen-3 AMD do not have MPK.  The boot probe
in §4.1 gates the feature behind CPUID 7.0.ECX bit 3; older parts fall
back to today's `seL4_CanRead` XONLY approximation transparently.
sotOs's deployment target is modern Intel and AMD silicon · 2015
(Skylake) / 2020 (Zen 3) cut-offs cover the expected fleet.

---

## 7. Anti-ROP value · concrete attack scenario

Comparing the gadget-scouting phase of a typical ROP exploit with and
without MPK · holding ASLR (OBSD-β `AT_RANDOM`), heap jitter (OBSD-ζ
B), and the rest of the OBSD-α..ε stack constant.

### 7.1 Without MPK (v0.19.0 today)

1. Bug yields an info leak that discloses the Python ELF base.
2. Attacker `memcpy()`s kilobytes from `.text` into a heap buffer.
   Permitted today because `.text` is mapped `R + X` (the XONLY
   approximation downgrades `PROT_EXEC` to `seL4_CanRead`, still
   readable).
3. Attacker scans for ROP gadgets (`pop rdi; ret`, `mov [rdi], rax;
   ret`, etc.).  Microseconds.
4. Attacker builds a ROP chain at the known offsets relative to the
   leaked base.  Hijacks control flow.

The XONLY approximation has not prevented the scout phase · it only
prevents writes to `.text`.

### 7.2 With MPK

1. Same info leak yields Python ELF base.
2. Attacker tries `memcpy()` of the first byte of `.text`.  CPU faults
   on the first byte because key 1 has AD=1 and `.text` is tagged key
   1.  Sentinel sees `SENTINEL_EV_MPK_FAULT` on the .text region.
3. Attacker cannot scout.  Falls back to pre-computed gadget offsets
   (e.g., "Python 3.11.4 lays out `pop rdi; ret` at offset `0x9a3c1`
   from base").
4. AT_RANDOM ASLR (OBSD-β, 28 bits of entropy) plus heap jitter
   (OBSD-ζ B) make pre-computed offsets stale at probability
   ~1 − 2⁻²⁸ per spawn.

Cannot scout (MPK) **and** cannot guess (ASLR + jitter) is what kills
exploit reliability.  Either alone is bypassable.

### 7.3 Bottom line

MPK eliminates an entire exploit reconnaissance phase.  Not a
STAR-trigger by itself (the read just doesn't happen, so there's no
promotion event); the STAR angle is observational · every prevented
read becomes a Sentinel event correlatable with others for Tier-2.

---

## 8. Alternatives considered

We considered four alternatives before settling on MPK as the right
primitive.  Each is rejected for a documented reason.

### 8.1 NX-bit games

The XD/NX bit gates instruction fetch, not data read.  A page can be
`NX` and still be `R`.  Rejected.

### 8.2 Large pages or AVX-512 tricks

Large-page mapping changes the granularity of permission but not the
type · the page is still R/W/X in seL4's rights model.  AVX-512
doesn't touch the protection model.  Orthogonal to read protection.
Rejected.

### 8.3 SMAP (Supervisor Mode Access Prevention)

SMAP gates kernel-side reads of user memory.  It does not gate
user-of-user reads.  Already enabled in seL4 boot.  Wrong layer.
Rejected.

### 8.4 Page guard via `mprotect(PROT_NONE)`

`PROT_NONE` blocks both reads **and** executes · the program could
not run.  We want execute-allowed, read-denied.  Rejected.

### 8.5 Why MPK wins

MPK is the only x86 mechanism that decouples instruction fetch from
data read at sub-page granularity.  Every other mechanism either
gates both, gates neither, or operates at the wrong layer.  Same
reason OpenBSD and Linux independently ended up at MPK.

---

## 9. What sotOs ships today (v0.19.0)

* **XONLY approximation** via `seL4_CanRead` (read-only, executable,
  not writable) · landed in OBSD-ε (`docs/obsd-epsilon-bundle.md` §4).
* `lucas_sys_mmap` rejects `PROT_WRITE | PROT_EXEC` with `-EINVAL`
  (W⊕X enforcement, OBSD-ε §5).
* Mitigation: gadget scouting still works (multiple reads of `.text`
  succeed), but every such read is **visible** to LUCAS · several
  reads of `.text` on the same sotbox is a future Sentinel rule
  candidate (the rule does not yet exist; tracked as a follow-up).
* **Documented** at `docs/obsd-epsilon-bundle.md` and revisited as
  context here.

The v0.19.0 ship is **honest** about the gap.  This memo extends that
honesty into the design of the cleanup.

---

## 10. Future-work timeline

| Phase     | Release    | Scope                                      |
|-----------|------------|--------------------------------------------|
| OBSD-ζ    | v0.20.0    | This memo + non-MPK improvements (PID display, heap jitter, sibling units).  Ships **today's batch**. |
| OBSD-η    | v0.20.x or v0.21.0 | Implement §4 steps 1-5.  Ship the C-side patch.  Take the verification hit. |
| later     | TBD        | Possibly re-verify Haskell + Isabelle if a customer requires it.  Treat as research-grade effort, not engineering. |

**Trigger condition for OBSD-η**: when MPK becomes load-bearing for a
goal.  Candidate triggers are: (a) a customer/partner requires
anti-ROP guarantees in contract; (b) empirical Sentinel telemetry
shows repeated gadget-scouting on the XONLY approximation, and we
want the harder primitive; (c) seL4 mainline lands MPK upstream (very
unlikely but watched).

Until the trigger fires, OBSD-ζ A + B + C + D ship without MPK and
this memo sits as the design ledger.

---

## 11. References

* **Intel SDM Volume 3-A**, §4.6.2 · "Protection Keys".  PTE bit
  layout (62-59), PKRU semantics, WRPKRU/RDPKRU opcodes.
* **Intel SDM Volume 1**, §2.5 · CR4 layout (bit 22 is PKE).
* **Intel SDM Volume 2** · `CPUID` opcode.  Leaf 7.0 ECX bit 3 = PKU;
  bit 4 = OS-CR4.PKE acknowledged.
* **OpenBSD** · `src/sys/arch/amd64/amd64/pmap.c` · `pkru` initialiser
  and `pmap_protect_pku` helper.  Reference for §5.1.
* **Linux** · `arch/x86/mm/pkeys.c` · PKRU save/restore reference.
* **Sibling OBSD-ζ units** (PR numbers back-filled once they land):
  Unit A · PID-DISPLAY · TBD; Unit B · HEAP-JITTER · TBD;
  Unit C · SOTBOX-PROC-SELF · TBD; Unit D · this memo · TBD.
* **Cross-links**:
  * `docs/obsd-epsilon-bundle.md` · OBSD-ε master, XONLY (§4) and
    W⊕X (§5).  The text-readable gap this memo proposes to close.
  * `docs/obsd-zeta-bundle.md` · OBSD-ζ master ADR, companion.
  * `docs/obsd-delta-pledge-templates.md` · OBSD-δ pledge masking.
  * `docs/decisions/0001-use-sel4-as-kernel-base.md` · original
    decision to run on the verified seL4 mainline.

---

## 12. Author's note

What I want to emphasise about this memo is the **boring** part of the
design.  MPK is not exotic · a decade in Intel silicon, landed by
OpenBSD and Linux years ago, and §4 has no surprising bits.  The only
reason sotOs doesn't ship it today is the verification cost on the
seL4 side, paid in person-years on the proof rather than lines of C.

Writing this memo now (rather than after we land the patch) keeps the
design legible.  When OBSD-η picks this up, the work is "follow §4
steps 1-5"; the architectural reasoning is done.  Same discipline as
`docs/obsd-epsilon-bundle.md` ahead of the four ε units · design
first, code second.

— End OBSD-ζ MPK design memo —
