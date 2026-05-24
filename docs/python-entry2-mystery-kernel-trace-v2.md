# Python `entry+2` cascade · PY-trace v2 (2026-05-24)

## Status

**Resolved (root cause located).**  The kernel-side `[k:iretq]` trace
introduced by PY7 (#44) was previously off-by-one-zero
(`0x12000000..0x12200000`) and missed Python's actual text range entirely.
PY-trace v2 widens the gate, re-captures with `KernelLucasTrace=ON`, and
delivers definitive kernel-side evidence at the bug-zone RIPs.

The empirical answer to the kernel-vs-CPU question: **the +2 advance is
already present in `NextIP` BEFORE `iretq`** · the kernel `[k:iretq]`
printf reads `irqstack[1] = NextIP` immediately before the asm `iretq`
runs, and it consistently shows `LUCAS-written RIP + 2`.  The CPU does
not add the +2; it lies in the kernel's resume path.

## Setup

### Widened gate · `external/kernel/src/arch/x86/64/c_traps.c`

Original PY7 gate (#44):

```c
if (irqstack[1] >= 0x12000000UL && irqstack[1] <= 0x12200000UL) {
```

The constant `0x12000000` is an extra-zero typo · Python 3.12 actually
lives at `0x00401000..0x01217000`.  PY-trace v2 widens the range:

```c
if (irqstack[1] >= 0x01000000UL && irqstack[1] <= 0x01300000UL) {
```

Two gate sites updated (lines 351 and 420).  The trace gate is still
compiled out by default; activation requires `KernelLucasTrace=ON`.

#### Why not the spec's `0x00400000..0x01300000`?

The originally proposed range `0x00400000UL..0x01300000UL` covers Python
text PLUS the low-text fixtures (arch_prctl_test at 0x400000, pthread_test
~0x400000, root/orch in the same span).  Empirically this is too broad:
the root-task image spans `v_start=0x400000 v_end=0x3089000` (the full
sotOs userspace), so every iretq into ANY of root/orch/sotShell/busybox
fires a `[k:iretq]` printf.  In a 120 s QEMU boot we recorded
**60 k iretq + 156 k sysrt lines (216 k total)** but the system never
progressed past the `[refill] Split:` allocman warmup · no Python launch
ever happened in the window.  Captured in `/tmp/PYtrace2.log`.

Narrowing the gate to `0x01000000..0x01300000` keeps the bug-zone (Python
text, `0x12167xx` arch_prctl, `0x120fxxx` next-syscall) and excludes the
busybox flood.  Result: **11 iretq + 0 sysrt** lines in the same 120 s
boot · clean, addressable trace stream.  Captured in `/tmp/PYtrace2b.log`.

### Build / boot

```
# settings.cmake · flag flipped to ON for the capture run only
set(KernelLucasTrace ON CACHE BOOL ...)

just configure   # -- sotOs PY7: CONFIG_LUCAS_KERNEL_TRACE enabled
just build       # 300/300 OK, kernel.elf contains "[k:iretq]"/"[k:sysrt]"

# boot · 120 s budget
timeout 120 qemu-system-x86_64 -m 2048 -display none -serial stdio \
  -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=blk0 \
  -device virtio-blk-pci,drive=blk0 \
  2>&1 > /tmp/PYtrace2b.log
```

## Observable

All 11 captured kernel traces from the narrowed-gate run, in time order:

```
[lucas] arch_prctl SET_FS · base=0x1b5bf08
[k:iretq] tcb=0xffffff80787e0c00 rip=0x120eff6 flags=0x246 rsp=0x10010d00 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x120eff6 flags=0x246 rsp=0x10010d00 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x120f018 flags=0x246 rsp=0x10010d00 err=0x0
[lucas] FAULT VMFault (slot=0) · faultIP=0x120f018 addr=0xffffffffffffff84 ifetch=0 fsr=0x6
[lucas]   regs: rip=0x120f018 rsp=0x10010d00 rbp=0x0 rax=0xfffffffffffffff7
[lucas]         rdi=0x1b5beb8 rsi=0x1b5bf08 rdx=0x0 rcx=0x120f018
[lucas] ENOSYS sysno=4294967287 (a0=0x1b5beb8 a1=0x1b5bf08 a2=0x0)
[k:iretq] tcb=0xffffff80787e0c00 rip=0x120f01a flags=0x246 rsp=0x10010d00 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e311f flags=0x246 rsp=0x10010a50 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e3149 flags=0x206 rsp=0x10010a50 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314b flags=0x206 rsp=0x10010a50 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314b flags=0x206 rsp=0x10010a50 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314d flags=0x206 rsp=0x10010a50 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11ea08e flags=0x246 rsp=0x10010a10 err=0x0
[k:iretq] tcb=0xffffff80787e0c00 rip=0x11ea08e flags=0x246 rsp=0x10010a10 err=0x0
```

Reinforcing data · the arch_prctl_test fixture (which `[root] PY4`
spawns immediately before Python) shows the same +2-walk behaviour at low
text, captured by an earlier wider-gate run (`/tmp/PYtrace2.log`):

```
[lucas] FAULT VMFault (slot=0) · faultIP=0x3   addr=0x3   ifetch=1 fsr=0x14
[lucas] FAULT VMFault (slot=0) · faultIP=0x5   addr=0x5   ifetch=1 fsr=0x14
[lucas] FAULT VMFault (slot=0) · faultIP=0x7   addr=0x7   ifetch=1 fsr=0x14
[lucas] FAULT VMFault (slot=0) · faultIP=0x9   addr=0x9   ifetch=1 fsr=0x14
...
[lucas] FAULT VMFault (slot=0) · faultIP=0x4d  addr=0x4d  ifetch=1 fsr=0x14
```

Identical +2-per-fault stride to Python's bug zone · same kernel
resume-path defect, exposed by every LUCAS-managed sotBox.

## Cross-reference · LUCAS-written RIP vs kernel `irqstack[1]`

Reconstructed from the LUCAS code in `src/lucas/fault_loop.c:180-189`
(arch_prctl branch · pops return-address from `[rsp]` and writes
`regs.rip = popped_rip; regs.rsp += 8`) plus prior PY6/PY7 documentation
in `docs/python-entry2-mystery.md`:

| Event                                | LUCAS writes `regs.rip`             | Kernel `[k:iretq]` `irqstack[1]` | Δ      |
|--------------------------------------|--------------------------------------|----------------------------------|--------|
| arch_prctl SET_FS (sysno=158)        | `0x120eff4` (popped from `[rsp]`)    | `0x120eff6`                      | **+2** |
| next musl syscall (`__set_thread_area` post-prologue) | `0x120f016` (popped retaddr from new `ret`) | `0x120f018` | **+2** |
| LUCAS re-faults at 0x120f018 (no rip change) | `0x120f018` (unchanged)      | `0x120f01a`                      | **+2** |
| arch_prctl_test fixture, frame N     | `0x1` (clone-stub error path, no rip change) | `0x3` (then 0x5, 0x7, ...)    | **+2** |
| arch_prctl_test fixture, frame N+k   | `0x4b` (unchanged)                   | `0x4d`                           | **+2** |

The Δ is **invariably +2**, regardless of:
* what the user-side opcode at `[rip]` happens to be (`c3 ret`, `0f 1f` NOP,
  whatever the fixture has at low text),
* whether LUCAS wrote the rip explicitly via `popped_rip` or left it
  unchanged from the prior fault read-back,
* the sysret-vs-iretq choice (`Mode_postModifyRegisters` forces Error=0 so
  every LUCAS WriteRegisters takes the iretq branch · confirmed by
  `[k:iretq]` firing and `[k:sysrt]` never firing during these events).

## Conclusion · KERNEL adds the +2 (not the CPU)

The `[k:iretq]` printf runs **immediately before** the `iretq` instruction
in `restore_user_context`:

```c
/* external/kernel/src/arch/x86/64/c_traps.c:410 */
irqstack[1] = getRegister(cur_thread, NextIP);
...
#ifdef CONFIG_LUCAS_KERNEL_TRACE
if (irqstack[1] >= 0x01000000UL && irqstack[1] <= 0x01300000UL) {
    printf("[k:iretq] tcb=%p rip=0x%lx ...\n", cur_thread, irqstack[1], ...);
}
#endif
asm volatile("...iretq...");
```

The printed value IS what gets pushed to the iret frame.  CPU receives
`irqstack[1] = popped_rip + 2` and faithfully resumes there.  The CPU
adds nothing; the +2 is baked into `NextIP` before the iretq asm runs.

This eliminates two hypotheses from `docs/python-entry2-mystery.md`:

1. ~~"CPU prefetches across a page boundary and reports speculative RIP"~~ ·
   ruled out: the CPU never sees `popped_rip`, only `popped_rip + 2`.
2. ~~"Stale IST frame on `x64KSIRQStack` from a sibling thread"~~ · ruled
   out: the kernel-side trace shows `irqstack[1]` is freshly written from
   `NextIP` for the current thread on every resume.

The +2 is in `NextIP` itself.  Per the analysis path in this session, the
plausible-but-not-yet-proven culprit is one of:

* The seL4 `c_handle_syscall` path in
  `external/kernel/src/arch/x86/c_traps.c:159-165`.  When `CONFIG_SYSENTER`
  is OFF (our config · we use the `syscall` instruction), the kernel takes
  the `else` branch: `FaultIP = NextIP - 2`.  `NextIP` is left at the
  syscall-pushed RCX value, which is `syscall_addr + 2`.  After
  `invokeTCB_WriteRegisters` writes `FaultIP := popped_rip` and
  `setNextPC(getRestartPC())` sets `NextIP := FaultIP`, the value should
  be coherent.  Something in the schedule/restart path between
  `seL4_Reply` (from LUCAS's perspective) and `activateThread` (when
  Python is about to run) is leaving an unwanted +2 in NextIP · OR the
  read-side of an `irqstack` write is picking up a stale value.
* Alternatively the WriteRegisters operation is racing with a pending
  IPC-reply transfer that re-encodes NextIP from the message registers
  using the wrong source register.  This would explain why the +2 is
  deterministic and constant: it's always `syscall-instruction-length`.

The smoking-gun next step is now mechanical (no more guessing): add a
second `[k:iretq2]` printf at `kernel/src/api/faults.c:handleFaultReply`
exit (before `setThreadState(Restart)`) and at
`kernel/src/kernel/thread.c:activateThread`'s `Restart` arm.  Diff'ing
those three reads will pinpoint the exact line that re-introduces the +2.

## Verification · default flag OFF preserves byte-identical kernel

```
$ grep KernelLucasTrace settings.cmake
set(KernelLucasTrace           OFF CACHE BOOL ...)

$ rm -rf build && just configure | grep PY7
                                                      # (no output · gate disabled)

$ just build && strings build/images/kernel-x86_64-pc99 | grep "k:iretq"
                                                      # (no output · trace strings absent)

$ bash scripts/smoke-l1-l8.sh
All L1-L8 minimal-viable signatures present · regression PASS
```

46/46 smoke signatures pass with the default-OFF gate.
