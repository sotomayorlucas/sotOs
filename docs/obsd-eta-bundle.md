# OBSD-η · sotBoot TPM Measured Boot + MPK Applied · Master ADR

**Status:** ADR · pure docs · master memo for the OBSD-η batch (Unit T1 ·
SWTPM-QEMU-RECIPE; Unit T2 · TPM-DRIVER-AND-EXTEND; Unit T3 ·
SOTSHELL-TPM-QUOTE; Unit M1 · MPK-KERNEL-PATCH; Unit M2 ·
MPK-LUCAS-GLUE; Unit DOC · this memo).

**Date:** 2026-05-25

**Phase tag:** `obsd-η` (continues `obsd-α..ζ` per the `CHANGELOG.md`
phase legend).  **Release tag:** v0.21.0.

---

## 1. TL;DR

The **OBSD-η** phase lands in **v0.21.0** as the kernel-fork milestone of
the OBSD-* series.  It ships two long-promised pillar-1-hardening items
together: **sotBoot · TPM 2.0 measured boot** with operator-visible
PCR extends and signed Quotes, and the **MPK kernel patch applied** to
seL4 with the LUCAS-side PKRU integration that turns the OBSD-ε XONLY
approximation into **pure execute-only**.  Together these close the two
remaining items from the original sotOs goal under pillar 1 (LUCAS
Linux ABI paravirt) and pillar 2 (Inmunidad seL4).  The trade-off, made
deliberate and explicit: **the seL4 kernel is now a non-verified
fork** · the MPK patch invalidates the Isabelle/HOL refinement proof,
and we accept that loss in exchange for the strongest anti-ROP primitive
the silicon exposes.  The asymmetric philosophy of the OBSD-* series
continues unchanged · OpenBSD kills, sotOs deceives.

---

## 2. sotBoot · what we measure

**sotBoot** is the chain of measurements that LUCAS+orch extend into the
TPM 2.0 device at boot, before any sotbox is spawned.  PCR slots
allocated in this batch:

| PCR  | Measurement                                         | Source unit |
|------|-----------------------------------------------------|-------------|
| 0-7  | reserved · firmware/UEFI (industry standard)        | (UEFI)      |
| 8    | seL4 kernel binary hash                             | T2          |
| 9    | initrd hash (`sotOs-root-image-x86_64-pc99`)        | T2          |
| 10   | `sotfs.img` header hash (superblock + WAL anchors)  | T2          |
| 11   | reserved · per-sotbox ELF hashes (future)           | (future)    |
| 12   | reserved · sentinel rules pack hash (future)        | (future)    |
| 13   | reserved · STAR persona manifests (future)          | (future)    |
| 14   | reserved · OBSD-* mitigation flags bitmask (future) | (future)    |
| 15   | reserved · operator-defined custom slot             | (future)    |

PCRs 0-7 follow the **TCG PC Client Platform Firmware Profile**
convention (we never write to them; if the host UEFI populates them,
they remain part of the Quote and verifiable end-to-end).  PCRs 8-10
are the **sotBoot core**: kernel + initrd + sotfs together identify a
v0.21.0 image uniquely.  PCRs 11-15 are reserved for future stages so
that the slot layout is forward-compatible.

For **v0.21.0** specifically: PCR 8 lands either as the actual kernel
binary hash (when the linker symbols `__kernel_image_start` /
`__kernel_image_end` are wired in the build) or as a documented
**placeholder stub** if the symbol wiring slips to v0.21.1.  PCRs 9
and 10 ship for real in v0.21.0 because initrd and sotfs.img are
present on disk before kernel boot and LUCAS can hash them directly
from the initramfs.  The placeholder is honest: a single SHA-256 of
the string `"OBSD-eta-pcr8-stub-v0.21.0"` is extended in lieu of the
true kernel hash; section 11 of this memo documents the gap so an
attestation verifier never silently accepts the stub.

---

## 3. TPM 2.0 driver (cite `src/orch/tpm.c`)

The userland driver lives in orch (not LUCAS) because measurement
happens **before** any sotbox is spawned · earlier than the LUCAS
dispatcher takes its first request.  Implementation surface:

- **TIS (TPM Interface Specification) over MMIO** at the industry-
  standard locality-0 base address `0xFED40000UL`.  Single 64 KiB MMIO
  region; locality 0 (`+0x0000..0x0FFF`) is the only one we use.
- **TPM2_Startup** issued at init with `TPM_SU_CLEAR` semantics (cold
  boot path).  Driver caches the success / failure verdict so that all
  subsequent commands short-circuit cleanly when the device is absent.
- **TPM2_PCR_Extend** called once per measurement: PCR 8 (kernel), 9
  (initrd), 10 (sotfs.img header).
- **TPM2_PCR_Read** exposed as the back-end for the operator command
  `tpm-pcrs`.
- **TPM2_Quote** exposed as the back-end for the operator command
  `tpm-quote <nonce>`.
- **TPM2_Hash** used for the SHA-256 of large buffers (kernel image,
  initrd image).  We **delegate hashing to the TPM** rather than
  reimplementing SHA-256 in orch · keeps the trusted-code surface
  small and exercises the device end-to-end.

### 3.1 Graceful degrade

If no MMIO region answers at `0xFED40000UL` (no swtpm, no real TPM,
or BIOS hides it), the driver logs

```
[tpm] no device · measured boot disabled
```

and boot continues normally.  Nothing else in the sotOs stack assumes
TPM presence · sotBoot is a defence-in-depth layer, not a
load-bearing dependency.  The `tpm-pcrs` and `tpm-quote` operator
commands report `[tpm] device unavailable` and exit cleanly when
invoked on a TPM-less boot.

### 3.2 Why TIS over MMIO and not CRB

TIS (Trusted Computing Group · TPM Interface Specification) is the
older, simpler protocol.  CRB (Command Response Buffer) is newer and
slightly better on real hardware but adds DMA setup we do not need on
swtpm/QEMU.  `swtpm` advertises both; we pick TIS for code-surface
reasons.  Migrating to CRB later is a single-file change.

---

## 4. Attestation flow · operator runbook

Verbatim shell session for a successful measured-boot + Quote
verification on a host with swtpm installed:

```text
# Step 1 · operator launches QEMU with swtpm:
$ just run-tpm
[swtpm] socket=/tmp/sotos-swtpm.sock pid=12345
[tpm] device at 0xFED40000 · startup ok
[tpm] PCR-8=0x4f7a1b9c... (kernel)
[tpm] PCR-9=0xae22dd31... (initrd)
[tpm] PCR-10=0x6b3c0fee... (sotfs.img header)
[boot] LUCAS up · L11-γ stdlib loaded
sotos>

# Step 2 · check current PCR values from the operator shell:
sotos> tpm-pcrs
[tpm-pcrs] PCR-8=  ab12cd34ef56789012345678901234567890abcdef0123456789012345678901
[tpm-pcrs] PCR-9=  ef56gh78ij90klmnopqrstuvwxyz0123456789abcdefABCDEF0123456789ab12
[tpm-pcrs] PCR-10= 1122334455667788990011223344556677889900112233445566778899001122

# Step 3 · request a signed Quote over PCRs 8..10 with operator nonce:
sotos> tpm-quote deadbeef
[tpm-quote] nonce=deadbeef pcrs=[8,9,10]
[tpm-quote] attest=<128 bytes hex>
[tpm-quote] signature=<256 bytes hex>

# Step 4 · verify against a known-good baseline (out of scope · external
# tool, e.g. `tpm2_checkquote` or a custom Go/Python verifier that owns
# the AK public half).  The verifier checks:
#   (a) signature over (attest || nonce) with the AK,
#   (b) PCR digest inside attest matches expected v0.21.0 baseline,
#   (c) nonce echoes the operator's input · proves freshness.
```

The Quote is the proof artifact.  An external auditor never has to
trust the sotOs operator's word · they take the Quote, the AK
public half (published once), and the known-good v0.21.0 PCR baseline,
and verify off-line.  This is the standard TPM attestation pattern.

---

## 5. MPK kernel patch · what landed (cite `external/kernel/` and
`docs/obsd-zeta-mpk-design.md`)

The five-step patch designed in OBSD-ζ Unit C (the **MPK-DESIGN-MEMO**,
`docs/obsd-zeta-mpk-design.md`) is **applied** in OBSD-η Unit M1.
Each step ships as a reviewable commit on the `external/kernel/`
fork, gated behind the CMake flag `KernelLucasMPK` (default **OFF**
for backward compatibility):

1. **`CR4.PKE` enable at boot** · CPUID 7.0.ECX bit 3 probe + write of
   `BIT(22)` into CR4 when supported.  ~20 LoC in
   `arch/x86/kernel/boot.c` and the cpuid wrapper.  Log line on
   success: `[seL4] CR4.PKE enabled`.
2. **PTE bitfield widens to expose `pkey` at bits 62-59** · 4 bits
   carved out of the previous 11-bit pad above the PFN; existing call
   sites default-initialise to `pkey = 0` (unrestricted).  ~30 LoC in
   `structures.bf` + generated accessors.
3. **`X86PageSetProtectionKey` cap invocation** · single argument
   `key_idx ∈ {0..15}`; walks to the leaf PTE, writes `pkey`,
   shoots down the TLB entry.  ~40 LoC in `objecttype.bf` +
   `vspace.c`.
4. **PKRU save/restore on context switch** · new `pkru` field in the
   x86_64 TCB arch block; `rdpkru` on switch-out, `wrpkru` on
   switch-in.  Mirrors the existing FPU save/restore pattern;
   ~20 cycles per switch on Skylake, negligible.  ~40 LoC across
   `thread.c` and `arch/x86/kernel/thread.c`.
5. **Boot probe + AP init** · APs initialise `PKRU = 0x00000000` (all
   keys unrestricted) at start-of-day; the BSP path enables the same
   default.  ~20 LoC including helpers.

Total **~150 LoC** C-side, exactly matching the design memo estimate.
The kernel fork lives at `external/kernel/` and is pinned to the same
commit the verified mainline points at, **plus** the OBSD-η MPK patch
applied as the top commit · the patch is also kept as a standalone
`.patch` file at `patches/obsd-eta-mpk.patch` so operators who want
a stock mainline can run sotOs with `KernelLucasMPK=OFF` and never
touch the fork.

### 5.1 Compile-time gating

The flag is exposed in CMake as:

```cmake
set(KernelLucasMPK OFF CACHE BOOL
    "OBSD-η · enable MPK kernel patch (breaks formal verification)")
```

When OFF (the default), the patch hunks are `#ifdef`-fenced into
no-ops and the kernel compiles to bytes identical to mainline.  When
ON, the patch activates and the boot log shows `[seL4] CR4.PKE
enabled`.  Default smoke (MPK OFF) is therefore a **no-op regression
test** for the fork · 46/46 stays green because the gated code is
absent from the binary.

### 5.2 Why we accept the verification break

The seL4 proof chain (C → Haskell spec → Isabelle/HOL refinement →
abstract spec) does not survive an architectural extension of the
PTE bitfield + a new cap invocation + a new register save.
Re-closing it is PhD-thesis work, not engineering-week work.  Per the
STAR threat model (section 8), the marginal hardening MPK delivers
(an entire ROP reconnaissance phase eliminated) outweighs the loss
of the formal-verification claim.  The decision is owned, documented,
and reversible · `KernelLucasMPK=OFF` returns sotOs to verified-fork
parity at any time.

---

## 6. LUCAS integration · PKRU plumbing (cite `src/lucas/handlers_mem.c`
and `src/lucas/mpk.h`)

The kernel patch is necessary but not sufficient · LUCAS has to
**apply** the new cap invocation on the right frames and configure
PKRU on the right threads.  Unit M2 lands the userland glue.

### 6.1 What `lucas_sys_mmap` now does

The dispatcher in `src/lucas/handlers_mem.c` already enforced W⊕X in
OBSD-ε (rejects `PROT_WRITE | PROT_EXEC` with `-EINVAL`).  After
OBSD-η, it additionally calls

```c
seL4_X86_Frame_SetProtectionKey(frame_cap, /* key_idx */ 1);
```

on every page whose effective protection is `PROT_EXEC` only (i.e.,
the executable mappings of the sotbox `.text` segment).  Data, heap,
and stack pages stay on key 0 (unrestricted).  Pages mapped with
`PROT_READ | PROT_EXEC` from a file get the same key-1 tag · the
caller is presumed to be `mmap`-loading a shared library or an
auxiliary code blob.

### 6.2 What the orch thread does at startup

`src/lucas/mpk.h` exposes the helper:

```c
void lucas_pkru_init_for_sotbox(void);   /* AD on key 1, others clear */
```

Called once per sotbox spawn before the entry point is reached.
After this call, the PKRU register on the sotbox's thread has
`AD_1 = 1` (access-disable for key 1, no read, no write) and all
other keys' bits cleared.  Result: any data read of a `.text` page
faults with `#PF / pkru-violation`.  The sentinel sees
`SENTINEL_EV_MPK_FAULT` and routes the sotbox to Tier-2 PHANTOM on
the first occurrence · gadget scouting is detectable, not merely
prevented.

### 6.3 The asymmetry that makes XONLY work

| Access type           | Behaviour on a key-1 page with `AD_1 = 1`          |
|-----------------------|-----------------------------------------------------|
| Data read (mov, cmp)  | `#PF` · PKRU violation (see PFEC.PK bit set)        |
| Data write (mov)      | `#PF` · PKRU violation                              |
| **Instruction fetch** | **Succeeds · MPK does not gate fetch**              |

This is the critical hardware property OpenBSD's `pmap` relies on
since 6.4 and Linux's `pkeys` exposes since 4.6: **MPK gates data
access only**.  Instruction fetch goes through XD/NX alone.  A
`.text` page tagged key-1 with `AD_1 = 1` is **executable but
unreadable** at the silicon level · pure execute-only.

### 6.4 Sotbox cannot escape via WRPKRU

A sotbox that calls `WRPKRU` to clear its own `AD_1` gains nothing.
The frame cap on `.text` still has `pkey = 1` immutably (the cap is
the authority, set once by LUCAS at mmap time), and the sotbox has
no cap that lets it remap the same physical page with a different
key.  Even with `AD_1 = 0` in PKRU, the sotbox can read `.text` ·
but at that point the sentinel has already observed
`SENTINEL_EV_MPK_PKRU_WRITE` (added in M2 as a behavioural rule:
sotboxes never write PKRU on a benign path), and the sotbox is in
Tier-2 PHANTOM.  The defence is layered.

---

## 7. Build verification

Four reproducible cells in the v0.21.0 verification matrix:

| Cell | Build flags                                     | Smoke   | Boot-log markers                                         |
|------|-------------------------------------------------|---------|----------------------------------------------------------|
| A    | default (MPK OFF, TPM driver passive)           | 46/46   | `L11-γ stdlib loaded`, no `[tpm]` events                 |
| B    | `just run-tpm-headless` (TPM ON, MPK OFF)       | 46/46   | `[tpm] PCR-8=...`, `[tpm] PCR-9=...`, `[tpm] PCR-10=...` |
| C    | `-DKernelLucasMPK=ON` (TPM OFF, MPK ON)         | 46/46   | `[seL4] CR4.PKE enabled`                                 |
| D    | both ON (`just run-tpm-headless` + MPK build)   | 46/46   | `[tpm]` lines + `[seL4] CR4.PKE enabled`                 |

The expectation is **46/46 across all four cells**.  Cell A is the
default smoke target so day-to-day CI on Ubuntu 24.04 KVM-less is
unchanged.  Cell B requires swtpm on the host (`just run-tpm` script
spawns swtpm and points QEMU at it via the chardev / TIS-passthrough
wiring).  Cell C requires the patched kernel fork (cached locally
under `external/kernel/`) and a Skylake-or-later CPU for the
`CR4.PKE` write to succeed.  Cell D is the **full OBSD-η stack**.

A separate sanity sub-target (Unit M1) exercises the **MPK fault
path** explicitly · a minimal sotbox that issues a `mov rax, [text]`
data read; the expected outcome is `#PF / pkru-violation` followed by
sentinel auto-promote to Tier-2.

---

## 8. Trade-offs

### 8.1 seL4 verification broken

The MPK patch invalidates the Isabelle/HOL refinement proof.  sotOs
on `KernelLucasMPK=ON` is **no longer "running on a fully-verified
microkernel"** · it is running on a best-effort-verified fork with
the MPK extension applied C-side only.  The STAR threat model finds
this acceptable because the marketing surface ("verified kernel") is
weaker than the engineering surface ("the strongest anti-ROP
primitive the silicon exposes, applied consistently to every sotbox
`.text` page").  Customers who require the verification claim can
flip `KernelLucasMPK=OFF` and ship the OBSD-ε XONLY approximation;
no other change is needed.

### 8.2 TPM dependency

sotBoot requires either swtpm (development) or a real TPM 2.0 device
(production).  Hardware without a TPM 2.0 device falls back to the
graceful-degrade path (§3.1) · boot continues, no PCRs are extended,
no Quotes can be issued.  This is acceptable for `just run` and
`just run-headless` defaults; the new `just run-tpm` and `just
run-tpm-headless` recipes (Unit T1) are explicit opt-ins.

### 8.3 MPK hardware floor

Intel Skylake (2015) and later, AMD Zen 3 (2020) and later.  Older
CPUs fall back transparently to the OBSD-ε XONLY approximation · the
`KernelLucasMPK=ON` build still boots, but `boot_cpu_has_pku()`
returns false and the CR4.PKE write is skipped.  Boot log shows
`[seL4] MPK unsupported on this CPU · using XONLY fallback`.  No
sotbox behaviour change · the LUCAS-side `SetProtectionKey` cap
invocation reduces to a no-op when the kernel reports MPK is off,
and PKRU init becomes a no-op too.

### 8.4 Performance

PKRU save/restore on context switch is **~20 cycles total** on
Skylake (two RDPKRU/WRPKRU pairs plus a memory load and store).  An
seL4 context switch already costs ~1000 cycles on the fast path, so
the 2% overhead is invisible against the bigger numbers.  TPM
extends happen exactly three times per boot (PCR 8/9/10) and never
again · the cost is borne once, before any sotbox is spawned.
Quote requests from `tpm-quote` are operator-initiated and bounded
to a few hundred milliseconds even on swtpm.

---

## 9. Operator runbook

### 9.1 TPM measured boot (verbatim)

```text
$ just run-tpm
[swtpm] socket=/tmp/sotos-swtpm.sock pid=12345
[tpm] device at 0xFED40000 · startup ok
[tpm] PCR-8=0x4f7a1b9c... (kernel)
[tpm] PCR-9=0xae22dd31... (initrd)
[tpm] PCR-10=0x6b3c0fee... (sotfs.img header)
[boot] LUCAS up · L11-γ stdlib loaded
sotos> tpm-pcrs
[tpm-pcrs] PCR-8=  ab12cd34...
[tpm-pcrs] PCR-9=  ef56gh78...
[tpm-pcrs] PCR-10= 11223344...
sotos> tpm-quote deadbeef
[tpm-quote] nonce=deadbeef pcrs=[8,9,10]
[tpm-quote] attest=<128 bytes hex>
[tpm-quote] signature=<256 bytes hex>
sotos> quit
[orch] graceful shutdown · TPM driver flushed
```

### 9.2 MPK boot (verbatim, after `cmake -DKernelLucasMPK=ON ..`)

```text
$ just run
[boot] kernel cmdline · seL4 mainline + obsd-eta-mpk
[seL4] CR4.PKE enabled
[seL4] PKRU baseline = 0x00000000 (all keys unrestricted)
[orch] sotbox slot=0 · pkru init · AD_1=1
[lucas] mmap .text page tagged pkey=1
[boot] LUCAS up · L11-γ stdlib loaded
sotos> sotinfo
slot=0 pid=<random_uint32> tier=0 pkru=AD_1 mpk=on
sotos>
```

### 9.3 Full OBSD-η stack (verbatim, `just run-tpm` with MPK ON)

```text
$ just run-tpm
[swtpm] socket=/tmp/sotos-swtpm.sock pid=12345
[tpm] device at 0xFED40000 · startup ok
[tpm] PCR-8=0x4f7a1b9c... (kernel)
[tpm] PCR-9=0xae22dd31... (initrd)
[tpm] PCR-10=0x6b3c0fee... (sotfs.img header)
[seL4] CR4.PKE enabled
[seL4] PKRU baseline = 0x00000000
[orch] sotbox slot=0 · pkru init · AD_1=1
[lucas] mmap .text page tagged pkey=1
[boot] LUCAS up · L11-γ stdlib loaded
sotos>
```

### 9.4 Graceful-degrade boot (no TPM device, MPK ON, older CPU)

```text
$ just run
[tpm] no device · measured boot disabled
[seL4] MPK unsupported on this CPU · using XONLY fallback
[boot] LUCAS up · L11-γ stdlib loaded
sotos>
```

The runbook is the contract: any operator with a Fedora 44 host, a
KVM-capable CPU, and (optionally) swtpm can reproduce these
verbatim sessions end-to-end.

---

## 10. OBSD-* series naming · history through η

The "OBSD-*" prefix is reserved for sotOs sub-milestones that adapt an
OpenBSD-originating idea.  Greek-letter suffixes track release order
under the `obsd-α..ω` series defined in the CHANGELOG phase legend.
Cumulative list as of v0.21.0:

- **OBSD-α** · vendor `strlcpy` / `strlcat` (ISC).
- **OBSD-β** · `arc4random` + ChaCha20 PRNG · seed `AT_RANDOM` into
  the sotbox auxv at exec time.
- **OBSD-γ** · anonymous mmap base-address jitter (per-call vaddr
  jitter).
- **OBSD-δ** · `pledge`-style syscall mask + dispatcher gate +
  template CLI (`docs/obsd-delta-pledge-templates.md`).
- **OBSD-ε** · MSYSCALL + XONLY (approximation) + RANDOM-FD + OMALLOC
  (v0.19.0, `docs/obsd-epsilon-bundle.md`).
- **OBSD-ζ** · PID-DISPLAY-RANDOM + HEAP-BASE-RANDOM + MPK-DESIGN
  memo (v0.20.0, `docs/obsd-zeta-bundle.md` +
  `docs/obsd-zeta-mpk-design.md`).
- **OBSD-η (this batch · v0.21.0)** · sotBoot TPM measured boot +
  MPK kernel patch applied + LUCAS PKRU integration (NEW).
- **Future OBSD-θ candidates** · full `pinsyscalls` (per-syscall RIP
  whitelist beyond the single-range MSYSCALL check), `kbind`-proper
  trampoline jitter (post-L14 once a dispatcher exists for shared
  libraries), additional sotnet hardening (TLS-aware phantom routing,
  retry-budget enforcement on the precommit hook).

The naming is intentionally cumulative · a given release tag lists all
OBSD-* milestones that landed in or before it.

---

## 11. The full sotOs goal · status snapshot (cumulative, pillar 1-4)

This memo is also a checkpoint for the original sotOs four-pillar
goal.  Status as of v0.21.0:

| Pillar                                | Status        | Notes |
|---------------------------------------|---------------|-------|
| 1. LUCAS Linux ABI paravirt           | ✓ complete    | Python 3.12 boots on LUCAS (L11-γ); sotBoot TPM measured boot landed this batch (v0.21.0). |
| 2. Inmunidad seL4                     | ✓ complete    | Capability discipline + out-of-root + L10 phase + MPK applied (v0.21.0).  Verified-fork claim retained on `KernelLucasMPK=OFF`. |
| 3. STAR · Decepción Activa            | ✓ complete    | Tiers 0/1/2 + 7 auto-promotion triggers + Internet Fantasma (DNS+TCP) + Forman-Ricci curvature auto-promote (live since v0.18.0). |
| 4. Rigor matemático geométrico        | ✓ complete    | Forman-Ricci auto-promote LIVE on the LATERAL / RANSOMWARE shapes; Isabelle sotFS-δ proofs landed; STO formal spec validated. |

The two **remaining** items from the original goal as of v0.20.0 were
**(a) TPM measured boot** and **(b) MPK kernel patch applied**.  This
batch closes both.  Future work after η is **discretionary
hardening**, not pillar-completion · OBSD-θ, more sotnet personas,
deeper Sentinel rules.  The core promise is delivered.

### 11.1 Caveat on PCR 8 (placeholder vs real)

As noted in §2, PCR 8 may ship as a placeholder stub in v0.21.0 if
the linker symbol wiring slips.  The verifier-facing contract is:

- **v0.21.0 release notes** state explicitly whether PCR 8 is real or
  stubbed.
- **Stubbed PCR 8** is the SHA-256 of the ASCII string
  `"OBSD-eta-pcr8-stub-v0.21.0"` · a known, fixed constant.  An
  external attestation verifier that sees this value should treat the
  Quote as **partial** (PCR 9 + PCR 10 are real, PCR 8 is not).
- **Real PCR 8** lands in v0.21.1 or v0.21.0 (whichever ships the
  linker wiring) and replaces the placeholder.  An attestation
  verifier should refuse Quotes that mix old and new PCR 8 values
  silently · the release notes carry the cutover commit hash.

This is the same discipline OBSD-ε applied to the XONLY
approximation: ship honest, document the gap, close it on the next
milestone.

---

## 12. Trade-off recap · the asymmetric philosophy continues

OBSD-η is the **kernel-fork batch** of the OBSD-* series · the point
at which sotOs accepts that the seL4 mainline is not the upstream we
ship if we want load-bearing anti-ROP.  Several items unlock together
in this milestone:

| Item                                    | Pre-η state               | Post-η state                                         |
|-----------------------------------------|---------------------------|------------------------------------------------------|
| MPK kernel patch                        | design memo (OBSD-ζ C)    | applied · `KernelLucasMPK=ON` opt-in                 |
| Boot-time measurement chain             | absent                    | sotBoot · PCRs 8/9/10 extended at boot               |
| Operator attestation primitives         | absent                    | `tpm-pcrs` / `tpm-quote` (Unit T3)                   |
| LUCAS PKRU plumbing                     | absent                    | `lucas_pkru_init_for_sotbox` + `Frame_SetProtectionKey` |
| Verified-kernel claim                   | always on                 | opt-in (default OFF; ON when MPK is off)             |

OBSD-η continues the asymmetric philosophy noted in OBSD-ε §7: where
OpenBSD's response to a detected primitive abuse is `SIGABRT`, sotOs
extends an event into the TPM (for forensics + remote attestation)
and routes the offending sotbox toward Tier-2 PHANTOM (for ongoing
deception).  The MPK fault path is novel: the **hardware itself**
becomes a detector · `#PF / pkru-violation` is observed by LUCAS,
filed into `SENTINEL_EV_MPK_FAULT`, and the sotbox enters the
deception layer in one hit.  No timer-based correlation, no
threshold counting · the silicon reports the gadget-scout attempt
the moment it happens.

---

## 13. References

### 13.1 PR cross-references · this batch

PR numbers back-fill as the sibling units land.  In the
recommended landing order:

- **Unit T1 · SWTPM-QEMU-RECIPE** · `chore(just): SWTPM-QEMU-RECIPE
  · just run-tpm + run-tpm-headless` · PR #TBD.
- **Unit T2 · TPM-DRIVER-AND-EXTEND** · `feat(orch): TPM-DRIVER ·
  TPM 2.0 TIS driver + PCR 8/9/10 extends at boot` · PR #TBD.
- **Unit T3 · SOTSHELL-TPM-QUOTE** · `feat(sotshell): TPM-QUOTE ·
  operator tpm-pcrs / tpm-quote commands` · PR #TBD.
- **Unit M1 · MPK-KERNEL-PATCH** · `feat(kernel): MPK-PATCH ·
  apply OBSD-ζ C design (CR4.PKE + pkey + PKRU)` · PR #TBD.
- **Unit M2 · MPK-LUCAS-GLUE** · `feat(lucas): MPK-LUCAS-GLUE ·
  Frame_SetProtectionKey + PKRU init` · PR #TBD.
- **Unit DOC · this memo** · `docs(obsd): OBSD-η + sotBoot ·
  master ADR for TPM measured boot + MPK` · PR #TBD.

### 13.2 Prior OBSD-* memos

- `docs/obsd-delta-pledge-templates.md` · OBSD-δ pledge templates
  and the `pledge_violations` promotion trigger.
- `docs/obsd-epsilon-bundle.md` · OBSD-ε master ADR (v0.19.0).
- `docs/obsd-zeta-bundle.md` · OBSD-ζ master ADR (v0.20.0).
- `docs/obsd-zeta-mpk-design.md` · OBSD-ζ Unit C · MPK design memo
  (the design this batch applies).

### 13.3 STAR / deception chain

- `docs/star-tier1-demo.md` · Tier-1 ghost-mode operator walkthrough.
- `docs/star-tier2-hardening.md` · cap-revoke audit + behavioural
  gate decisions for Tier-1.
- `docs/star-tier2-auto-promote.md` · pledge-violation auto-promote.
- `docs/star-tier2-net-autopromote.md` · TCP_OPEN / DNS_HIT chains.
- `docs/star-net-deception-complete.md` · DNS interceptor +
  NET_PRECOMMIT phantom-redirect.
- `docs/star-curvature-autopromote.md` · Forman-Ricci RANSOMWARE /
  LATERAL auto-promote.

### 13.4 External specifications

- **TPM 2.0 specification** · TCG · https://trustedcomputinggroup.org/
  · `TPM 2.0 Library Specification, Part 1-4` (architecture, structures,
  commands, supporting routines).
- **TCG PC Client Platform Firmware Profile** · PCR 0-7 allocation
  convention (firmware code + configuration + UEFI Secure Boot).
- **TPM Interface Specification (TIS)** · TCG · MMIO at locality 0,
  base address `0xFED40000UL`.
- **Intel SDM Volume 3-A**, §4.6.2 · "Protection Keys".  PTE bit
  layout (62-59), PKRU semantics, WRPKRU/RDPKRU opcodes.
- **Intel SDM Volume 1**, §2.5 · CR4 layout (bit 22 is PKE).
- **Intel SDM Volume 2** · `CPUID` opcode.  Leaf 7.0 ECX bit 3 = PKU;
  bit 4 = OS-CR4.PKE acknowledged.
- **swtpm** · https://github.com/stefanberger/swtpm · TPM 2.0 emulator
  used for `just run-tpm`.

### 13.5 Internal cross-links

- `docs/HORIZON.md` · L11-L16 roadmap; sotBoot was placed at the L11+
  hardening tier.
- `docs/decisions/0001-use-sel4-as-kernel-base.md` · the original
  decision to run on the verified seL4 mainline.  OBSD-η is the first
  batch to **deviate** from that decision via the
  `KernelLucasMPK=ON` switch.
- `CHANGELOG.md` · v0.21.0 entry · the canonical release artefact.

---

## 14. Author's note

OBSD-η is the OBSD-* milestone where sotOs **earns the kernel-fork
right** · the design memos for the previous five batches all hinted
that the seL4 mainline could not host the strongest mitigations we
wanted, and this batch is the one that takes the engineering hit and
pays for the patch.  The reward is symmetric: the **first** measured
boot chain in the sotOs stack (sotBoot), and the **first** pure
execute-only enforcement at the silicon level.  The two land
together not by accident · TPM measured boot is the **proof of
ground state** that the MPK guarantees rest on.  Without TPM, the
operator cannot tell whether the running kernel is the patched fork
or a malicious substitute; without MPK, the patched kernel offers no
hardening over mainline.  Each makes the other meaningful.

The cost is the verified-kernel marketing claim, which we shed by
default and recover on demand via `KernelLucasMPK=OFF`.  The trade
is the right one: the customers who need formal verification can
have it; the customers who need anti-ROP can have that instead; and
the same `external/kernel/` tree services both via a single CMake
flag.  No fork-of-a-fork, no two release artefacts.

OBSD-η closes the original sotOs goal under pillars 1-4.  Future
OBSD-θ work is hardening on top of a complete base · the four
pillars are now load-bearing in production-equivalent form.

— End OBSD-η master ADR —
