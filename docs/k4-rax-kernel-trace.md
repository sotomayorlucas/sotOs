# K4-rax · Kernel RAX probe at WriteRegisters and iretq

## Goal

K3-debug (PR #54) showed the kernel adds no +2 to NextIP, so RIP is correct.
PY-next (PR #55) showed Python crashes at musl `a_crash()` because
`test %eax,%eax; js abort` triggers · i.e. RAX is negative at the test
moment.  But LUCAS writes RAX=0 for arch_prctl success.

**Question**: does the kernel mutate RAX between LUCAS WriteRegisters and
the user iretq, or is RAX preserved?

## Method

Added two compile-time-gated probes behind the existing
`CONFIG_LUCAS_KERNEL_TRACE` flag:

1. `external/kernel/src/object/tcb.c` · in `invokeTCB_WriteRegisters`
   right after `setNextPC(dest, pc)` (≈ line 2050):
   ```c
   #ifdef CONFIG_LUCAS_KERNEL_TRACE
       /* K4-rax: log RAX right after WriteRegisters lands. */
       if (pc >= 0x01000000UL && pc <= 0x01300000UL) {
           printf("[k:wrax] tcb=%p new_NextIP=0x%lx RAX=0x%lx\n",
                  dest, pc, getRegister(dest, RAX));
       }
   #endif
   ```

2. `external/kernel/src/arch/x86/64/c_traps.c` · in
   `restore_user_context` iretq path right after the `irqstack[5] = SS`
   assignment (≈ line 415):
   ```c
   #ifdef CONFIG_LUCAS_KERNEL_TRACE
       /* K4-rax: log RAX about to be restored to user via iretq. */
       if (irqstack[1] >= 0x01000000UL && irqstack[1] <= 0x01300000UL) {
           printf("[k:irax] tcb=%p user_NextIP=0x%lx RAX=0x%lx\n",
                  cur_thread, irqstack[1], getRegister(cur_thread, RAX));
       }
   #endif
   ```

`KernelLucasTrace=ON`, `just build`, boot QEMU 120 s, capture
`/tmp/K4rax.log` (≈ 64 k lines).

## Log excerpt · Python arch_prctl SET_FS

Filter only the relevant fault for Python's TLS base (`0x1b5bf08`,
NextIP `0x120eff4`):

```
[lucas] arch_prctl SET_FS · base=0x1b5bf08
[k:wreg] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 (= FaultIP we just wrote)
[k:wrax] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 RAX=0x0
[k:wreg] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 (= FaultIP we just wrote)
[k:wrax] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 RAX=0xfffffffffffffff7
[lucas] ENOSYS sysno=4294967287 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
[k:wreg] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 (= FaultIP we just wrote)
[k:wrax] tcb=0xffffff80787e0c00 new_NextIP=0x120eff4 RAX=0xffffffffffffffda
[k:iretq] tcb=0xffffff80787e0c00 rip=0x120eff4 flags=0x246 rsp=0x10010d00 err=0x0
[k:irax] tcb=0xffffff80787e0c00 user_NextIP=0x120eff4 RAX=0xffffffffffffffda
```

## Interpretation

Three back-to-back `WriteRegisters` invocations on the same TCB at the
same NextIP, before the one and only `iretq` to user:

| step | source                                   | RAX written              | meaning                                              |
|------|------------------------------------------|--------------------------|------------------------------------------------------|
|  1   | LUCAS arch_prctl SET_FS handler         | `0x0`                    | success, exactly as PY-next predicted                |
|  2   | LUCAS fault loop · second pass           | `0xfffffffffffffff7` =-9 | "EBADF / unknown-handler sentinel" overwrites RAX=0  |
|  3   | LUCAS fault loop · third pass            | `0xffffffffffffffda` =-38| `-ENOSYS`, treating -9 as a syscall number          |
|  4   | iretq                                    | `0xffffffffffffffda`     | exactly what step-3 wrote · **kernel preserved it**  |

Critically, the `[k:wrax]` immediately preceding the `[k:iretq]` and the
`[k:irax]` paired with that iretq carry the **identical** value
(`0xffffffffffffffda`).  The kernel does not touch RAX between
WriteRegisters and the iretq frame build.

Note also `[lucas] ENOSYS sysno=4294967287` (= `0xfffffff7`) on the line
between step 2 and step 3 · this is LUCAS reading RAX=-9 (the sentinel
the second WriteRegisters wrote) **as if it were the next syscall
number**, then dispatching that "syscall", then returning -38 ENOSYS.
That third WriteRegisters carries the final -38.

## Definitive answer

**RAX is PRESERVED between WriteRegisters and iretq.  The kernel does
not mutate it.**

The negative RAX that crashes musl `a_crash()` is written by LUCAS
userspace itself, via **a chain of three WriteRegisters on the same
fault**:

1.  Correct success-write `RAX=0` for arch_prctl SET_FS, then
2.  A second WriteRegisters that overwrites RAX with the sentinel `-9`
    (some "no handler" / "EBADF" path in the LUCAS dispatcher), then
3.  A third WriteRegisters that reads RAX=-9, treats it as a new syscall
    number, finds no handler, writes back the canonical `-38` ENOSYS.

The bug is **inside the LUCAS fault loop**, not in the kernel
restore-user-context path.  Whatever code path takes one successful
SET_FS and then immediately re-enters the dispatch loop with `RAX` (the
just-written return value) as if it were a new `sysno` is the culprit.

## Smoke restoration

`KernelLucasTrace` reset to `OFF` in `settings.cmake`.  Probe code stays
in tree, gated by `CONFIG_LUCAS_KERNEL_TRACE`, so a default build is
byte-identical to before.

## Files touched

- `external/kernel/src/object/tcb.c` · added `[k:wrax]` after `setNextPC`
- `external/kernel/src/arch/x86/64/c_traps.c` · added `[k:irax]` after `irqstack[5]=SS`
- `settings.cmake` · flag flipped ON to capture trace, then back OFF (final state)
- `docs/k4-rax-kernel-trace.md` · this memo
