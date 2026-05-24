# L1-rax-readback · LUCAS post-WriteRegisters RAX read-back

## Question

Does `seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs)` in
`src/lucas/fault_loop.c::lucas_handle_one_fault` actually land RAX (and
RIP) in the client TCB, or does it fail silently in a way that explains
downstream RAX/RIP mysteries (PY6, K2, +2 magic)?

Companion to K4-rax (kernel-side check).  L1 is the LUCAS-side check:
immediately after `WriteRegisters`, call `ReadRegisters` and compare
`rax_wrote` vs `rax_rb`, `rip_wrote` vs `rip_rb`.

## Method

Added an `#ifdef LUCAS_TRACE_RAX_READBACK` block in
`src/lucas/fault_loop.c` right after the WriteRegisters in the
UnknownSyscall branch.  Gated on `rip in [0x00400000, 0x01300000]` to
cover busybox + Python text without spamming.

For the experiment the macro was hardcoded to `1`; restored to opt-in
(`-DLUCAS_TRACE_RAX_READBACK=1`) before the final commit so default
builds remain byte-identical.

Boot: 120 s in QEMU with the standard sotOs disk + net config.  Log at
`/tmp/L1rb.log`, 64,326 lines total.

## Data

* **Total `[l:rax-rb]` lines**: 298
* **Lines where `rax_wrote != rax_rb`**: **0**
* **Lines where `rip_wrote != rip_rb`**: **0**
* **`rerr != 0` (ReadRegisters failed)**: **0**
* **`WriteRegisters failed` printk**: 0 hits in entire log

Sample, by syscall:

| sysno | meaning      | rip_wrote → rip_rb | rax_wrote → rax_rb |
|-------|--------------|--------------------|--------------------|
| 158   | arch_prctl   | `0x4d61e2` → same  | `0x0` → `0x0`      |
| 158   | arch_prctl   | `0x120eff4` → same | `0x0` → `0x0`      |
| 56    | clone        | `0x400185` → same  | `0x1` → `0x1` (tid=1) |
| 218   | set_tid_addr | `0x4d6209` → same  | `0x1` → `0x1`      |
| 9     | mmap         | `0x4c2fff` → same  | `0x40007000` → same |
| -38   | ENOSYS ret   | `0x400193` → same  | `0xffffffffffffffda` → same |

Top sysno frequencies during the trace: ENOSYS-return (69), `rt_sigprocmask`
(37), `read` (21), `mmap` (18), `write` (15), `close` (13), `stat` (9),
`arch_prctl` (9), `set_tid_address` (8), `exit_group` (8).

## Conclusion

**RAX_LANDED_OK.**  Every one of 298 WriteRegisters calls during the
boot was followed by an immediate ReadRegisters that returned the exact
same RAX and RIP.  The kernel call succeeds (`rerr=0`) and the register
file in the TCB matches what LUCAS wrote, **byte-for-byte**.

Therefore:

1.  `seL4_TCB_WriteRegisters` from LUCAS is *not* the source of the
    +2-RIP / "stale RAX" symptoms observed in PY6/K2.  Whatever changes
    RAX/RIP between LUCAS's write and the user-mode instruction
    executing happens *after* this point — i.e. somewhere in the
    kernel's iretq/sysret path (consistent with K2's findings:
    docs/k1-kernel-plus2-source.md, docs/python-entry2-mystery.md).
2.  The compensating subtraction in `fault_loop.c` (`regs.rip -= 2` for
    the high-text range) is correct in spirit — LUCAS *does* land
    exactly what we tell it to.  The +2 happens downstream.
3.  No silent failure mode in WriteRegisters needs to be hunted here.
    Future investigations should focus on the kernel resume path.

## Restoration

The diagnostic block is `#ifdef`'d behind `LUCAS_TRACE_RAX_READBACK` and
the default `#define` was removed.  Default builds are byte-identical
to pre-experiment state.  To re-run: add `-DLUCAS_TRACE_RAX_READBACK=1`
to the LUCAS-orch compile flags (or temporarily restore the `#define 1`
at the top of `src/lucas/fault_loop.c`).

Smoke (L1-L8) passes 46/46 in the final (opt-in) state.
