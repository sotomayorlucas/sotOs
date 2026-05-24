# L5-snapshot-mr · UnknownSyscall args-from-MR snapshot · attempted

## TL;DR

K6 (PR #63) pinpointed `seL4_TCB_ReadRegisters` clobbering MR[4..17].  L5
attempted the proposed fix: snapshot the MR slots BEFORE `ReadRegisters`,
then dispatch with the snapshot for args (rdi/rsi/rdx/r10/r8/r9) instead
of with `regs.*` from the TCB readback.

**Result · REGRESSION.**  46/46 → 45/46 (L5·profile UBUNTU MISSING).
The fix successfully repairs futex(202) dispatch · pthread_test's
FUTEX_WAKE now lands as a real WAKE instead of an UNKNOWN op=0xdeadbeef ·
but the corrected dispatch makes Python's musl-pthread init pour 272k
FUTEX_WAKE printf lines onto the serial console, exhausting the 90 s
smoke budget before the UBUNTU profile demo runs.

The L5 source change is RIGHT.  It exposes two downstream issues that
must be solved first (or in the same change) for 46/46 to hold:

  1. Python's pthread init is fundamentally chatty when futex is
     dispatched correctly · the unlock-vacant FUTEX_WAKE loop has no
     waiter, returns 0, and Python re-enters it thousands of times.
  2. After Python exits the futex loop, a second class of stale
     re-delivery shows up with `MR[15]=FaultIP != 0` and `MR[0]=RAX`
     populated with the receiver's leftover `-EBADF (=-9)` from the
     previous in-orch syscall · the L3-fix zero-FaultIP guard does NOT
     catch this variant, so dispatch sees `sysno=0xFFFFFFF7` and
     loops in `lucas_dispatch → ENOSYS → write rax=-38 → re-fault → ...`

## Smoke evidence (5 runs, 46/46 mandate)

| Variant                                  | Smoke   | Futex log lines | Notes                                                       |
|------------------------------------------|---------|----------------:|-------------------------------------------------------------|
| Baseline (L3-fix only · main)            | **46/46** |             337 | Python crashes via VMFault cap → 139 exit · UBUNTU spawns   |
| L5 broad (snapshot all args)             | 45/46   |         272 091 | Python pthread init FUTEX_WAKE spam · UBUNTU never reached  |
| L5 narrow (snapshot only for sysno=202)  | 45/46   |         ~270 000 | Same outcome · narrowing on caller didn't help              |
| L5 broad + futex-WAKE log throttling     | 45/46   |               1 | Quiet, but new sysno=-9 cascade fills the log               |
| L5 broad + throttle + sysno>=1024 guard  | 45/46   |               1 | Kernel re-delivers same stale fault in tight loop instead   |

(All variants reverted before commit · main is unchanged.)

## Root mechanism · 0x402030 spin

`pthread_test`, `arch_prctl_test`, and Python all build on musl static.
musl-pthread's mutex unlock path does:

    pthread_mutex_unlock:
        ...
        movq    $1, (%rdi)        ; mutex = 1 (unlocked)
        movl    $1, %edx          ; n_waiters = 1
        movl    $202, %eax        ; SYS_futex
        movl    $0x81, %esi       ; FUTEX_WAKE | PRIVATE
        syscall

Before L5 the snapshot misclassified the `op` (rsi) field · LUCAS read
the stale `regs.rsi`, dispatched as UNKNOWN, returned -ENOSYS, and the
caller treated futex as unavailable.  Python likely fell back to the
non-futex slow path which crashes loudly via a SIGSEGV cap (exit=139).
That's the "baseline" path · ugly but allows subsequent spawns.

With L5 (correct args) the dispatch lands on `FUTEX_WAKE`, returns 0
(no waiter), and Python is freed to continue its pthread init.  Init
does this for every newly-initialised lock, on every imported stdlib
module · `enum`, `os`, `io`, `_thread`, ...  The printf inside the
WAKE handler is slow on serial · 272k lines × ~150 µs/line ≈ 40 s,
which exhausts the 90 s smoke window before Python finishes init and
the L5 UBUNTU demo runs.

## Variants tried (all reverted)

### V1 · Broad snapshot (the canonical K6-recommended fix)

```c
seL4_Word mr_rax = seL4_GetMR(seL4_UnknownSyscall_RAX);
seL4_Word mr_rdi = seL4_GetMR(seL4_UnknownSyscall_RDI);
seL4_Word mr_rsi = seL4_GetMR(seL4_UnknownSyscall_RSI);
/* ... mr_rdx, mr_r10, mr_r8, mr_r9, mr_faultip ... */
/* L3-fix guard, ReadRegisters, dispatch with mr_* */
```

Outcome: futex correctly dispatched · pthread init flood drowns the
smoke budget.

### V2 · Narrow (use MR only for sysno=202)

Same prelude, then `if (sysno == 202) { a0..a5 = mr_*; }`.  Outcome
identical to V1 because the spam IS futex.

### V3 · V1 + futex(WAKE) log throttling (cache first 4 zero-wake
addrs, log only `n > 0` after that)

Touch in `src/lucas/handlers_python.c`:

```c
case FUTEX_WAKE: {
    int n = lucas_futex_wake(st, addr, (int)val);
    if (n > 0) printf("[futex] WAKE ... woken=%d\n", n);
    else /* first-4-per-pid first-observation cache */ ...
    return n;
}
```

Outcome: log goes from 332k → 60k lines, Python progresses further,
hits a NEW stuck path: `[lucas] ENOSYS sysno=4294967287 (-9 as u32)`
in tight loop.  `lucas_last_enosys_sysno=-9` traces directly to the
L2-spurious-rax cascade · the kernel re-delivers a fault with
`MR[0]=-9` because the receiver TCB's R10 holds the LUCAS-orch
syscall-return value from the previous in-flight call.

### V4 · V3 + bogus-sysno guard

```c
if (sysno >= 1024U) {
    printf("[l:l5b] skipping bogus sysno=0x%x\n", sysno);
    seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    return 0;
}
```

Outcome: the bogus-sysno cascade no longer floods the log, but the
kernel re-delivers the same stale fault forever (287 skips in 120 s
QEMU) · the user thread never advances because LUCAS doesn't change
state, the kernel keeps queuing the same fault.  Net effect: same
UBUNTU-MISSING regression, just quieter.

## Recommendation for the next unit

L5 needs three changes shipped together for smoke to hold:

  1. **Adopt the K6 args-from-MR snapshot** (`src/lucas/fault_loop.c`).
     This is the core fix · necessary for any post-futex Python work.
  2. **Throttle FUTEX_WAKE log noise** when `n==0` (e.g. log on first
     observation per (pid, addr), then silence).  Without this the
     correct dispatch trashes the serial budget.  Place the cache in
     `src/lucas/threading.c` (`lucas_futex_wake`) rather than the
     handler · the wake function already knows whether it changed
     state, and the change is localised to one TU.
  3. **Add a bogus-sysno guard for non-zero-FaultIP re-deliveries**.
     Detect when MR[0]=RAX is `> 1024` (or `< 0` as a signed int) AND
     `MR[15]=FaultIP` matches a recent LUCAS-written rip · in that
     case the fault is a stale re-delivery and we should `Reply` and
     also `TCB_Suspend` the client (or otherwise advance state) so
     the kernel stops re-queuing the same fault.  The L3-fix only
     handles `MR[15]==0` re-deliveries.

A naive `Suspend` on every bogus-sysno would kill Python · need to
correlate with the previous successful WriteRegisters' RIP to detect
the actual re-delivery pattern.  The K6 doc lists the receiver-side
register map; verifying it for a known sample (post-arch_prctl) is a
prerequisite for the suspend heuristic.

## What stays in main

Nothing from this experiment lands.  The current commit captures the
investigation, the variants, and the evidence so the next unit can
ship the three-part fix without re-tripping over the same 90 s budget.

## Files touched in this PR

- `docs/l5-snapshot-mr-investigation.md` · this memo

`src/lucas/fault_loop.c` and `src/lucas/handlers_python.c` were
modified during the experiment, then reverted before commit.  Diff
against main is doc-only.

## Smoke status

`bash scripts/smoke-l1-l8.sh` · **46/46** PASS · no source changes
landed.
