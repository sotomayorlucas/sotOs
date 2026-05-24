# PY-sample · Periodic TCB sampling profiler

**Date:** 2026-05-24
**Branch:** `worktree-agent-a64242d78e288a344` (off `main` @ `4bf145e`)
**Scope:** Diagnostic boot · widened kernel trace gate · pure observation.
**Forbidden by spec:** modification of `scripts/smoke-l1-l8.sh`, settings.cmake
budgets, `src/lucas/`.  None violated.
**Smoke baseline:** 45/46 (L5·profile pre-existing regression from
commit `b4a02b9`, unrelated; matches PY-scout memo).

---

## Why this memo

Per the unit spec: post-M2-bug-5 the report was "Python now spawns cleanly,
arch_prctl SET_FS dispatches, then Python goes SILENT for 120s · zero
syscalls, zero faults, no output."  Spec asked: is Python truly idle (HLT),
or is it spinning on something we don't yet see?  The recommended
implementation was to widen the `[k:iretq]` / `[k:sysrt]` gate in
`external/kernel/src/arch/x86/64/c_traps.c` so the trace captures Python's
full text (`0x00401000..0x01217000`) instead of just its high range
(`0x01000000..0x01300000`).

---

## What was tried

### Attempt 1 · Wider gate `0x00400000..0x01300000`

Edited the iretq + sysrt gates in `c_traps.c` to the spec range, set
`KernelLucasTrace=ON`, rebuilt, ran a 120 s QEMU boot.  Log captured at
`/tmp/PYsample-wide.log` (= `/tmp/PYsample.clean.log` snapshot).

Volume: **265 531 total lines**, of which:
- `[k:iretq]`: **59 822** events
- `[k:sysrt]`: **144 337** events
- `[k:irax]`: **59 822** events

Distribution: **100 %** of events fired from a single TCB
`0xffffff807fe1e400` (the root/orch TCB during early bootstrap).  Top
RIPs all in `0x4xxxxx` = root/orch text (root v_start=0x400000,
v_end=0x3088000 per ELF-load log).  Most-frequent RIP was
`0x40ac3c` (58 032 events) which sits one byte after the `syscall`
instruction at `0x40ac3a` inside `x64_sys_send_recv` (orch's seL4 IPC
syscall wrapper).

Outcome: boot stalled during root warmup.  Python text address range
(`0x01xxxxxx`) **never appeared** in the trace — the kernel never made it
past root's `[refill]/[split]` allocman warmup before the 120 s budget
expired.  This reproduces the empirical result already documented in
`docs/python-entry2-mystery-kernel-trace-v2.md`: the wider gate is too
broad to be useful because root/orch syscall traffic floods the serial
console before Python is even spawned.

### Attempt 2 · Narrow gate `0x01000000..0x01300000` (PY-trace v2 baseline)

Reverted the kernel edits, kept `KernelLucasTrace=ON`, rebuilt, ran a
fresh 120 s QEMU boot.  Log captured at
`/tmp/PYsample-narrow.clean.log`.

Volume: **305 721 total lines** (root warmup completes and Python is
spawned).  Within Python's text range:
- `[k:iretq]` at `0x120f014`: **4 288**
- `[k:iretq]` at `0x120eff4`:     **1**
- `[k:sysrt]` at `0x120f014`: **9 179**
- `[k:intr] ek_NextIP=0x120f014` (timer/IPI tail): **4 286**
- Other Python RIPs in the gate range: **0**

In addition, the unrelated K3/K4/K5/K6 traces (compiled in next to the
[k:iretq] gate) emitted **9 183 `[k:fault-enter]` events**.  The
fault-enter sysno transitions are the smoking gun:

```
[k:fault-enter] sysno=0 mr_rax=0x9e mr_faultip=0x12167c5     ; arch_prctl(SET_FS)
[k:fault-enter] sysno=0 mr_rax=0xda mr_faultip=0x120f014     ; first set_tid_address (218)
[k:fault-enter] sysno=0 mr_rax=0x1  mr_faultip=0x120f014     ; success · returned fake_pid=1
[k:fault-enter] sysno=0 mr_rax=0xfffffffffffffff7 mr_faultip=0x120f014   ; from here on, FOREVER
[k:fault-enter] sysno=0 mr_rax=0xfffffffffffffff7 mr_faultip=0x120f014
...                                                                    (× 9 180 occurrences)
```

`mr_rax=0xfffffffffffffff7` = signed −9 = `EBADF` (or the kernel's
generic ENOSYS-1 sentinel observed in earlier memos).

Python is NOT silent.  Python is in a **tight infinite loop**, calling
`syscall` at `0x120f014` (musl `__init_tp`'s `set_tid_address`, sysno
218) at a rate of ~76 syscall round-trips per second over the entire
120 s window after spawn.

---

## Top-5 most-frequent RIPs (post-spawn Python text events)

| RIP         | iretq | sysrt | What's there (per `objdump -d external/python/python3.12-static`)                |
|-------------|------:|------:|----------------------------------------------------------------------------------|
| `0x120f014` | 4288  | 9179  | `0f 05  syscall` inside musl `__init_tp` (just after `mov $0xda, %eax`)            |
| `0x120eff4` |    1  |    0  | One byte inside the `cmp` that selects the `can_do_threads` path (entry +0 of the syscall block) |
| other       |    0  |    0  | (none)                                                                            |

**Conclusion of this section · Python is NOT idle / HLT'd.  Python is
busy looping on a single syscall instruction that never advances RIP.**

---

## Cause of the cascade · evidence pointer

The post-syscall RAX is being smeared from the successful `1`
(`set_tid_address` returning fake_pid via `lucas_sys_set_tid_address` in
`src/lucas/handlers_proc.c:299`) to `0xfffffffffffffff7` between fault
delivery N and fault delivery N+1.  This is the same RAX-laundering
pathology last touched by commit `2705fcc` ("L3-fix · break stale RAX-
laundering loop in UnknownSyscall handler"), but for a different syscall
site.

Independent of where the −9 originates, the **state-machine cycle**
emitted on every iteration is identical:

```
[k:state] tcb=… 1->5 fip=0x120f014   ; Inactive → BlockedOnReply
[k:state] tcb=… 5->2 fip=0x120f014   ; BlockedOnReply → Restart
[k:reply-done] tcb=… fault=2 next_state=Restart rax=0xfffffffffffffff7 fip=0x120f014
[k:state] tcb=… 2->1 fip=0x120f014   ; Restart → Inactive
```

The kernel's `next_state=Restart` reinjects the same `syscall` at the
same RIP forever, with the same fixed RAX.  No userland code path
inspects `errno=EBADF` and breaks the loop because musl's
`__set_thread_area` returns into `__init_tp` only after a non-negative
return.

---

## Diagnostic outcome

| Question                                                  | Answer (evidence)                                   |
|-----------------------------------------------------------|-----------------------------------------------------|
| Is Python silent (HLT, no work)?                          | **NO** · 4288 iretq + 9179 sysrt at one RIP        |
| Where is Python's main thread stuck?                       | `0x120f014` (musl `__init_tp` set_tid_address)     |
| What syscall is misbehaving?                              | sysno 218 `set_tid_address`                         |
| Does our handler return the right value first time?       | YES · `mr_rax=0x1` returned on call #1              |
| Where does the corruption to `−9` happen?                 | Between fault N (success) and fault N+1 (re-entry); same TCB · same RIP · same MR layout · only the saved-RAX changes |
| Did the wider gate prove useful?                          | NO · 100 % of trace was root/orch warmup; boot never reached Python |

---

## Restoration state

- `external/kernel/src/arch/x86/64/c_traps.c`: **unchanged** vs. main
  (no `git diff`).  Wider gate reverted after Attempt 1.
- `settings.cmake`: `KernelLucasTrace` left at **OFF** (matches main).
- Build cache: rebuilt with OFF and verified `KernelLucasTrace:BOOL=OFF`
  in `build/CMakeCache.txt`.
- Smoke regression (OFF, post-restore): **45/46** — same as the
  pre-existing baseline reported in `docs/py-scout-missing-syscalls.md`.
  The single failure is `L5·profile · [vfs] profile = UBUNTU`, a
  pre-existing regression noted in commit `b4a02b9` and orthogonal to
  this memo (no smoke checks were touched).

---

## Recommendation for next unit

The fix is **not** in the kernel — the trace conclusively shows the
kernel delivers the correct first reply (`rax=1`) and then mechanically
replays whatever value LUCAS hands it on subsequent fault N+1 entries.
The corruption is **inside LUCAS dispatch** for `set_tid_address` on
the second call, or in the orch fault-loop's reply-frame restoration
between consecutive syscalls from the same TCB.

Suggested next unit (independent of this memo, since `src/lucas/` was
out-of-scope here):

1. Add a one-shot trace at `src/lucas/dispatch.c` around the
   `LX_SYS_set_tid_address` case to log `(invocation_count, returned_rax)`
   per Python TCB.  If invocation count > 1 and returned_rax becomes
   `−9` instead of `fake_pid`, the bug is in dispatch / handlers_proc.
2. If LUCAS dispatch returns the right value but the orch fault-loop
   then smears it, the bug is in `src/orch/fault_loop.c` reply-frame
   construction (the unit spec forbade touching this file in the
   current pass, but it is on the table for next iteration).

Either way the root cause is **not** the kernel.  PY-sample answered
the binary "is Python alive?" question affirmatively: Python is alive
and CPU-burning, just stuck.

---

## Artifacts

| File                                      | Description                                  |
|-------------------------------------------|----------------------------------------------|
| `/tmp/PYsample.log`                        | wider-gate raw QEMU stdout (Attempt 1)        |
| `/tmp/PYsample.clean.log` (= `-wide.log`)  | wider-gate CRLF-stripped                      |
| `/tmp/PYsample-narrow.log`                 | narrow-gate raw QEMU stdout (Attempt 2)       |
| `/tmp/PYsample-narrow.clean.log`           | narrow-gate CRLF-stripped (the useful one)    |
| `/tmp/smoke-baseline.log`                  | smoke run with OFF, pre-change baseline       |
| `/tmp/smoke-final.log`                     | smoke run with OFF, post-restore final state  |

These artifacts live in `/tmp/` per the unit's "memo is the deliverable"
convention; they will not persist beyond the worktree's lifetime, but
the line counts and RIP samples above are sufficient to reproduce.
