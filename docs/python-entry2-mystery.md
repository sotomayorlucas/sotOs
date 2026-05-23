# Python `entry+2` cascade · investigation log (2026-05-23)

## Status

**Open.**  The fault-cap reset (`fix(lucas): reset non-syscall fault budget
per sotBox spawn`, commit `114316a`) unblocks the first half of the Python
startup path · the binary now executes musl `_start` through `__set_thread_area`
and the `arch_prctl SET_FS` syscall lands cleanly (return 0, FS_BASE installed
via `seL4_TCB_SetTLSBase`).

What we don't understand yet is the SECOND failure that immediately follows.

## Observable

Trace right after `arch_prctl SET_FS · base=0x1b5bf08`:

```
[lucas] arch_prctl SET_FS · base=0x1b5bf08
[lucas:dbg] arch_prctl: rip_pre=0x12167c5 rip_post=0x12167c7 rsp=0x10010cf8 rax=0x0
[lucas:dbg2] post-write/pre-reply rb.rip=0x12167c7 rb.rsp=0x10010cf8 rb.rax=0x0 rb.rcx=0x12167c7 (rerr=0)
[lucas:dbg3] [rsp=0x10010cf8] = 0x120eff4 0x10010f8c 0x10010f84 0x0 (rrc=0) n_pending=0
[lucas:dbg4] bytes@rip=0x12167c7: c3 0f 1f 84 00 00 00 00 (crc=0)
[lucas] FAULT UserException (slot=0) · faultIP=0x12167c9 addr=0x10010cf8 ifetch=66118 fsr=0x6
[lucas]   regs: rip=0x12167c9 rsp=0x10010cf8 rbp=0x0 rax=0xfffffffffffffff7
```

What we wrote into the TCB (verified by `seL4_TCB_ReadRegisters` immediately
after the `seL4_TCB_WriteRegisters` call):

| Reg | Written |
|---|---|
| FaultIP (.rip) | `0x12167c7` |
| RSP | `0x10010cf8` |
| RAX | `0x0` |
| RCX | `0x12167c7` |

What seL4 reports at the very next fault on the same sotBox:

| Reg | Observed |
|---|---|
| RIP | `0x12167c9`  · **+2 above what we wrote** |
| RSP | `0x10010cf8` · **unchanged** |
| RAX | `0xfffffffffffffff7` (-9) · **NOT what we wrote (0)** |
| RCX | `0x12167c9` |

## Why this is impossible under my model

`0x12167c7` is `c3` = `ret` (1 byte).  If the CPU resumes at 0x12167c7 with
RSP=0x10010cf8, then either:

* `ret` runs → RSP becomes `0x10010d00`, RIP becomes `*[0x10010cf8]` = `0x120eff4`.
  A subsequent fault would report `RIP=0x120eff4` and `RSP=0x10010d00`.
* `ret` doesn't run (e.g. because of NX or some other fetch fault) → fault
  reports `RIP=0x12167c7` and `RSP=0x10010cf8`.

Neither matches the observation.  The observation says: RIP advanced by exactly
2 bytes, RSP did not budge, RAX changed to `-9`, and the fault vector is `#UD`
on the `1f` byte two bytes into the multi-byte NOP padding.

## What we verified

1. **Our write actually lands.**  Read-back via `seL4_TCB_ReadRegisters`
   immediately after `seL4_TCB_WriteRegisters` returns the values we wrote.
2. **The stack at user RSP contains a valid return address** (`0x120eff4`,
   the musl `__init_tls` caller of `__set_thread_area`), not `0x12167c9`.
3. **The bytes at user RIP are `c3 0f 1f 84 00 00 00 00`** in the client's
   vspace (read via `lucas_copy_from_client`).
4. **No pending signals** (`st->n_pending == 0`), so the LUCAS signal-delivery
   helper that rewrites `regs.rip` is not running.
5. **busybox progresses fine** through the exact same path: `arch_prctl`,
   `ret`, next syscall (`uname`).  Same opcodes (`c3`), same calling
   convention.  Whatever breaks Python's `ret` does NOT break busybox's.
6. **The +2 advance is from OUR `regs.rip += 2`**, not the kernel: removing
   our advance causes the client to loop forever on the `syscall` instruction
   (verified empirically).  WITH our +2, busybox advances normally; WITH our
   +2, Python lands at our-written-value +2.
7. **`Mode_postModifyRegisters` resets `Error=0`** on every `WriteRegisters`
   from LUCAS (the target sotBox TCB is not `ksCurThread`), forcing the
   `iretq` resume path which restores RIP from `irqstack[1] = NextIP =
   FaultIP` (via `setNextPC` inside `decodeWriteRegisters`).
8. **Forcing `regs.rip = 0x12167c0`** (the `mov $0x9e, %eax` 5 bytes before
   `syscall`) produces a fault at `0x12167c2` · still +2 above our written
   value.  So the +2 advance happens regardless of whether RIP points at a
   `ret`, a `mov`, or any other valid instruction.

## Hypotheses still standing

* **RFLAGS.TF (Trap Flag) gets set somewhere we don't expect.**  The
  fault-time RFLAGS shows `0x10306` (TF + IF + RF + bit 1 + bit 2).  TF=1
  means single-step.  But `sanitiseRegister` clears TF on every WriteRegisters
  pass, so we should write back TF=0.  And IRET does not re-introduce TF.
  Where does it come from?  Either musl is setting it deliberately
  (unusual), or the kernel preserves TF through some path I'm missing, or
  `WriteRegisters` writes back the raw user FLAGS unchanged (we should sanity-
  check this).

* **An IST/IRET frame on `x64KSIRQStack` is left over from a previous fault**,
  and our restart accidentally returns through the stale frame instead of a
  freshly-constructed one.  Worth a hard look at the `restore_user_context`
  iretq path · the `leaq x64KSIRQStack + 8, %rsp ; iretq` does not gate on
  whether the C code that *populated* `irqstack[1..5]` actually ran for the
  thread being restored (in particular if it ran for a sibling thread and
  this thread later schedules without going through `restore_user_context`'s
  C preamble · though that should be impossible by construction).

* **The CPU faults during instruction-fetch prefetch beyond `ret`.**  Some
  Intel CPUs prefetch up to a cache-line ahead of RIP.  If the fetch crosses
  a page boundary into an unmapped page, the CPU can raise #PF with the
  faulting RIP being the speculative one.  But `0x12167c0..0x12167cf` is all
  within one 4 KiB page (page base `0x12167000`), and the bytes are readable
  (we read them).  Speculative fetch shouldn't cross into unmapped territory.

## Things to try next

* **Bisect**: build the same Python ELF, but compile-time pad `__set_thread_area`
  with extra NOPs so that the post-syscall RIP isn't immediately followed by a
  multi-byte NOP starting with `0f 1f`.  If padding to e.g. `c3 90 90 90 90 ...`
  works, the bug is specifically the `0f 1f` prefix being mis-decoded at +2
  offset.

* **TF observation**: change LUCAS to *explicitly* clear bit 8 (TF) of
  `regs.rflags` before WriteRegisters.  Already tried clearing RF (bit 16);
  didn't help.  Clearing TF is the next logical step.

* **In-kernel breadcrumb**: drop a `printf("[kernel] irqstack[1]=0x%lx",
  irqstack[1])` right before the iretq asm in `restore_user_context` for
  this specific TCB.  Definitive proof of what the kernel is actually
  resuming with.

* **QEMU `-d in_asm,cpu`**: dump CPU state + executed instructions across the
  syscall boundary.  Heavy but conclusive.

## Why we paused

The cap fix alone is a meaningful unblock · without it Python died on the
very first UserException at `_start` entry+2.  With it, Python now reaches
the post-syscall `ret` of `__set_thread_area` (a substantial advance through
musl init), exposing a deeper second-order bug that requires kernel-level
instrumentation to crack.

The smoke baseline (46/46) is unaffected by either issue · neither bug is
exercised by L1-L8 signatures.
