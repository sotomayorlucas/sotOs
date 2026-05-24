# K5-redelivery · Kernel fault-redelivery probe

## Goal

PR #57 (K4-rax) observed that LUCAS issues THREE WriteRegisters per single
user fault.  K3-debug + K4-rax + L3-fix worked around it by reading sysno
from the IPC MR (`seL4_GetMR(seL4_UnknownSyscall_RAX)`) instead of TCB.RAX
(which is stale on re-delivery).  But WHY is the kernel re-delivering at
all?

K5 traces every kernel-side fault path so we can see whether the
"re-delivery" is:

- (a) the kernel actually re-sending the SAME fault IPC multiple times,
- (b) the user re-faulting on a fresh instruction after each Reply,
- (c) LUCAS itself issuing extra WriteRegisters without a fault, or
- (d) some state-machine ping-pong (Restart → Running → Restart) we
      didn't expect.

## Probes (gated `CONFIG_LUCAS_KERNEL_TRACE`)

1. `external/kernel/src/api/syscall.c` ·
   `handleUnknownSyscall` immediately before `handleFault`:
   ```
   [k:fault-enter] tcb=<p> sysno=<w> mr_rax=<TCB.RAX> mr_faultip=<TCB.FaultIP>
   ```
   Fires once per actual UnknownSyscall fault IPC sent to LUCAS.

2. `external/kernel/src/kernel/thread.c` · `doReplyTransfer` right
   after the fault-reply branch sets the receiver state:
   ```
   [k:reply-done] tcb=<p> fault=<n> next_state=<Restart|Inactive>
                  rax=<TCB.RAX> fip=<FaultIP>
   ```
   `fault` is the pre-reply fault type
   (0=Null, 1=Cap, 2=UnknownSyscall, 3=UserException, 5/6=VMFault/Timeout).

3. `external/kernel/src/kernel/thread.c` · inside `setThreadState`
   for every transition where the new state differs from the old AND
   `FaultIP` is in the Python text range (`0x01000000`..`0x01300000`):
   ```
   [k:state] tcb=<p> <old>-><new> fip=<FaultIP>
   ```

4. `external/kernel/src/kernel/thread.c` · explicit `restart()` entries:
   ```
   [k:restart] tcb=<p> reason=isStopped fip=<FaultIP> rax=<RAX>
   ```
   (Co-located with the MCS Restart branch.  If LUCAS never calls
   `TCB_Resume`, this should fire 0 times.)

5. Already-existing probes from K3/K4 are still wired:
   `[k:wreg]`, `[k:wrax]`, `[k:iretq]`, `[k:irax]`, `[k:intr]`.

The previous PY7 [k:iretq]/[k:sysrt] gate (`>= 0x01000000 && <= 0x01300000`)
is reused everywhere so all probes show only the LUCAS Python window.

## Capture

```
just build       # KernelLucasTrace=ON
qemu 120 s with KVM, log → /tmp/K5.log (64 843 lines)
```

Boot reaches the L11-β-2 Python spawn at line 41912.  The Python TCB
faults into LUCAS's Python text range for the first time at line 60072.

Trace counts in the Python window:

| probe              | count |
|--------------------|-------|
| `[k:fault-enter]`  | 1     |
| `[k:reply-done]`   | 63    |
| `[k:state]`        | 191   |
| `[k:restart]`      | 0     |
| `[k:wreg]/[k:wrax]`| ~63   |
| `arch_prctl SET_FS`| 14 (only 1 inside Python text) |

`[k:restart]==0` is already a finding: the kernel never calls explicit
`restart()` for this TCB in the Python window — every `Restart` state
transition comes via `setThreadState` from `doReplyTransfer` (the
fault-reply path).

## Full sequence around the Python arch_prctl

(Trimmed to 1 arch_prctl + the 2 GP-fault iterations that follow.)

```
60072 [orch] orch_fault_loop entering · shared_ep=136 · alive=1
60073 [lucas] FAULT UserException (slot=0) · faultIP=0x4023fe addr=0x10010ec0 ifetch=66050 fsr=0xd
                  ^ stray UserException at 0x4023fe (low/busybox range, not in our gated trace)
60077 [k:fault-enter] tcb=0xffffff80787e8c00 sysno=0 mr_rax=0x9e mr_faultip=0x12167c5
        ^ THE ONE AND ONLY UnknownSyscall fault entry in this window.
          mr_rax=0x9e = 158 = arch_prctl.  sysno=0 because the kernel's
          `w` parameter is `sys_num = (irq<<24)|(syscall&0xffffff)` and
          on the x86_64 fastpath `syscall` is 0.

60078 [k:state] tcb=…c00 1->5 fip=0x12167c5
        ^ Running → BlockedOnReply: kernel queues the fault IPC, parks user

60079 [lucas] arch_prctl SET_FS · base=0x1b5bf08      ← LUCAS handler runs

60080 [k:wreg] new_NextIP=0x120eff4                   ← WriteRegisters #1
60081 [k:wrax] new_NextIP=0x120eff4 RAX=0x0           ← LUCAS writes RAX=0
                                                        (arch_prctl success)
60082 [k:state] 5->2 fip=0x120eff4                    ← BlockedOnReply → Restart
                                                        triggered by seL4_Reply
60083 [k:reply-done] fault=2 next_state=Restart rax=0x0 fip=0x120eff4
        ^ Kernel processed the Reply.  Fault type was UnknownSyscall (=2).
          next_state=Restart so the user will re-execute from 0x120eff4.

60084 [k:wreg] new_NextIP=0x120eff4                   ← WriteRegisters #2 (!)
60085 [k:wrax] new_NextIP=0x120eff4 RAX=0xfffffffffffffff7  ← RAX = -9 = -EBADF (!!)
        ^ ANOTHER WriteRegisters AFTER the Reply already landed.  This is
          the "extra writes" PR #57 saw.  Note RAX overwritten to -9.

60086 [k:state] 2->1 fip=0x120eff4                    ← Restart → Running

60087 [k:iretq] rip=0x120eff4 flags=0x246 rsp=0x10010d00 err=0x0
60088 [k:irax]  user_NextIP=0x120eff4 RAX=0xfffffffffffffff7
        ^ User resumes at 0x120eff4 with RAX=-9, NOT RAX=0.

60089 [k:intr] tcb=…c00 irq=13 ek_NextIP=0x120f04a
        ^ IRQ 13 = #GP.  User ran from 0x120eff4 a few instructions, then
          hit a GP-faulting instruction at 0x120f04a.

60090 [k:state] 1->5 fip=0x120f04a                    ← Running → BlockedOnReply
                                                        (new fault IPC queued)
60091 [lucas] FAULT UserException · faultIP=0x120f04a fsr=0xd   ← fault TYPE = 3
60092 [lucas]   regs: rip=0x120f04a rax=0xfffffffffffffff7

60094 [k:state] 5->2 fip=0x120f04a                    ← Reply lands
60095 [k:reply-done] fault=3 next_state=Restart rax=0xfffffffffffffff7 fip=0x120f04a
        ^ Note fault=3 (UserException), NOT 2 (UnknownSyscall).  This is
          a DIFFERENT fault.  LUCAS's UserException branch replies without
          changes (no WriteRegisters), so RIP is still 0x120f04a on resume.

60097 [k:wreg] new_NextIP=0x120f04a                   ← WriteRegisters #3
60098 [k:wrax] RAX=0xffffffffffffffda                 ← RAX = -38 = -ENOSYS (!!)
        ^ Another spurious WriteRegisters, this time turning RAX into -ENOSYS.

60099 [k:state] 2->1 fip=0x120f04a
60100 [k:iretq] rip=0x120f04a  rsp=0x10010d00
60101 [k:irax]  RAX=0xffffffffffffffda
60102 [k:intr]  irq=13 ek_NextIP=0x120f04a            ← #GP again at same IP

… 50+ iterations of the same UserException/IRQ-13 loop at fip=0x120f04a …

60449 …                                                 ← non-syscall fault cap
        finally trips, LUCAS suspends the client, exit_code=139.
```

## Diagnosis

### What the kernel does NOT do
- `[k:restart]==0` → kernel never explicit-restarts the TCB.
- `[k:fault-enter]==1` → kernel does **not** re-deliver the same
  UnknownSyscall fault multiple times.  There is exactly ONE
  UnknownSyscall fault IPC per `syscall` instruction.
- Every state transition we observe is well-formed:
  `Running → BlockedOnReply → Restart → Running`, ad infinitum.
  No surprising side-trips.  The kernel is behaving exactly as designed.

### What we are actually seeing
Two distinct phenomena are interleaved and were previously conflated:

1. **Extra WriteRegisters BETWEEN `seL4_Reply` and the next user
   instruction.**
   Lines 60080–60085: LUCAS writes the regs once with `rax=0`,
   `seL4_Reply` is processed (`[k:reply-done]` at 60083), then LUCAS
   writes them AGAIN with `rax=-9`.  The kernel didn't ask for this; the
   second write happens because some LUCAS code path runs after the
   fault-loop's main WriteRegisters and before control returns to the
   `seL4_Recv` at the top of `orch_fault_loop`.  The signals delivery
   helper and the iomux helper (`src/lucas/signals.c`, `src/lucas/iomux.c`,
   `src/lucas/handlers_net.c`) all have their own
   `seL4_TCB_WriteRegisters` calls; any of those can fire while the
   client TCB is in `Restart` state and clobber the just-written reply
   regs.  THIS is the "stale RAX" K4-rax described.

2. **User #GP at 0x120f04a (the address LUCAS chose for `rip`).**
   After the arch_prctl reply, LUCAS computed the post-syscall rip and
   pre-subtracted 2 (the "K2 kernel +2 magic compensation" in
   `src/lucas/fault_loop.c:260`).  The user lands at 0x120eff4, runs a
   handful of instructions, and #GP-faults at 0x120f04a.  That GP is
   NOT a syscall · LUCAS replies-without-changes → user re-runs the
   exact same GP-faulting instruction → IRQ 13 again → infinite loop
   until the non-syscall fault cap suspends the client.

### Re-delivery: not a kernel bug
The kernel re-delivery model is the textbook seL4 fault model:

- `setThreadState(_, Restart)` simply marks the TCB runnable from the
  faulting instruction.  When dispatched, the iretq path puts the user
  back at FaultIP/NextIP.
- If the same instruction faults again, the kernel ships a NEW fault
  IPC (with a fresh badge) into the EP.  That is what we see at
  0x120f04a: every iteration is a brand-new `fault=3 UserException`,
  not a re-delivery of the original `fault=2 UnknownSyscall`.

So the "redelivery mystery" turns out to be **two layered LUCAS bugs**:

- (B1) LUCAS lays down stale RAX via a SECOND WriteRegisters after the
       fault-loop main WR has already replied.  Likely culprit: the
       signals / iomux / handlers_net WR paths that don't check whether
       the client TCB is still in BlockedOnReply.
- (B2) LUCAS computes a `rip` that, when the user executes from it,
       reaches a #GP instruction at 0x120f04a.  The K2 -2 pre-subtract
       and the c3-pop heuristic land in the wrong byte boundary for
       this specific Python frame.  The "infinite #GP" is then misread
       as "kernel re-delivering the same fault".

### Is the ADR-005 RSP-save patch involved?
Not directly.  `setRegister(curThread, RSP, x64KS_user_rsp_save)` runs
exactly ONCE per `handleUnknownSyscall` entry (line 257 of
`api/syscall.c`).  It sets the TCB RSP to the user-mode RSP that the
syscall instruction clobbered.  It does NOT touch RAX, NextIP, or
fault state.  Across the 60+ iterations above the RSP probe is silent.
ADR-005 is a red herring for K5.

## Proposed fix (forward direction)

Two non-overlapping fixes, addressable independently.  Each can be its
own follow-up worker.

### Fix-1 · LUCAS WriteRegisters guard (PR-able as L5-guard)
In every secondary WriteRegisters path that is NOT the main
fault-loop WR, gate the write on the client TCB still being in
`BlockedOnReply` state.  Concretely:

- `src/lucas/signals.c`   · `lucas_signals_try_deliver`
- `src/lucas/iomux.c`     · post-select rewrite
- `src/lucas/handlers_net.c` · async net wake
- `src/lucas/handlers_proc.c` · rt_sigreturn (returns LUCAS_EXEC_REPLY_RAW
  already, but verify the WR fires before the Reply)

The seL4 API doesn't expose TCB state directly to userspace, so the
guard would have to be a sotOs-side bookkeeping flag set by the
fault-loop ("WR allowed: yes/no" toggled around `seL4_Reply`).
Alternatively, batch ALL register changes into the main WR before
Reply.

### Fix-2 · Python `rip` placement at 0x120f04a (PR-able as L6-rip)
The exact instruction at 0x120f04a is unknown from this trace but
clearly #GP-faulting.  Options:

- Disassemble `python3.12-static` around 0x120f04a (we know the ELF is
  embedded in the boot image; `objdump -d` against the on-disk binary
  should reveal it).  Likely a `wrgsbase` / `wrfsbase` / `rdtscp` /
  `iretq` / `lidt` / `lgdt` / privileged or unsupported insn that user
  mode can't execute on this CPU/seL4 build.
- If it's an FS-base read that requires `arch_prctl(ARCH_GET_FS)`,
  LUCAS's `arch_prctl GET_FS` may be returning a value Python then
  uses in a way that the CPU doesn't permit.
- A safer interim: when LUCAS sees the same FaultIP/UserException for
  N consecutive iterations, escalate from "reply without changes" to
  "skip instruction by +N bytes" or "deliver SIGILL".

### Kernel-side: no fix needed
The kernel is doing exactly what the seL4 fault model specifies.  No
patch to `external/kernel/` is justified by this trace.

## Reproduction

```
# 1. Toggle the gate ON
cd build && cmake -DKernelLucasTrace=ON . && ninja

# 2. Boot with KVM for 120 s
timeout 120 qemu-system-x86_64 \
  -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
  >/tmp/K5.log 2>&1

# 3. Cross-reference (Python window = lines 60072..60500)
grep -nE '\[k:|\[lucas\] FAULT|arch_prctl' /tmp/K5.log | sed -n '/60072/,/60500/p'

# 4. Toggle OFF and verify smoke still passes
cd build && cmake -DKernelLucasTrace=OFF . && ninja && bash scripts/smoke-l1-l8.sh
```

## State after this work

- 4 new gated probes left in `external/kernel/src/api/syscall.c` and
  `external/kernel/src/kernel/thread.c`.  All inert when
  `CONFIG_LUCAS_KERNEL_TRACE` is undefined (default).
- `settings.cmake` left at `KernelLucasTrace=OFF` (default).
- Smoke 46/46 verified with flag OFF.
