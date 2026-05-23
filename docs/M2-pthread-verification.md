# MS-M2 · pthread end-to-end verification

**Date**: 2026-05-23
**Branch**: `docs/m2-pthread-verification` (off `experiment/py6-universal-manual-ret`)
**Build**: `just build` clean (`ninja: no work to do`).
**Smoke**: `bash scripts/smoke-l1-l8.sh` → 46/46 PASS.
**Classification**: **BROKEN** (clone returns, but the parent never reaches a
  successful syscall after clone · the child path is never observed).

---

## 1 · What the fixture does

`src/test/lucas_pthread/pthread_test.S` is a ~1 KiB static x86_64 Linux ELF
with no libc, no PT_INTERP and no relocations.  It exercises three syscalls:

1. `clone(CLONE_VM|CLONE_THREAD|CLONE_SETTLS, child_stack_top, ...)` — sysno 56.
2. `futex(&shared_var, FUTEX_WAIT/WAKE, ...)` — sysno 202.
3. `exit_group(status)` / `exit(0)` — sysno 231 / 60.

Flow:
- Parent writes `shared_var = 1`, issues clone.
- On `rax > 0` the parent enters `FUTEX_WAIT` blocking while
  `*shared_var == 1`.
- The child (`rax == 0`, runs on `child_stack_top`) writes
  `shared_var = 42`, issues `FUTEX_WAKE 1`, then `sys_exit(0)` (thread-only).
- The parent, once woken, reads `shared_var` into `edi` and calls
  `exit_group(edi)`.

On Linux the fixture exits with status `42` (`./pthread_test.bin; echo $?`).
On sotOs the expected serial markers are at minimum:
- `[clone] thread create tid=N shared_vspace=cap_… newsp=… tls=…`
- `[futex] WAIT pid=… addr=0x… …`
- `[futex] WAKE pid=… addr=0x… woken=1`
- `[lucas] lucas_sys_exit_group(42) · client terminating`

---

## 2 · What we observed in the boot log

QEMU boot (`/tmp/M2v.log`, 64 000 lines) captures spawn at line 41318 and
the full fault sequence at lines 41455-41476.  Excerpt:

```
41455  [orch] orch_fault_loop entering · shared_ep=136 · alive=1
41456  [clone] pid=1 flags=0x90100 VM THREAD SETTLS · POSIX-thread-create · real-TCB shared-vspace path (U2)
41458  [clone] thread create tid=1 shared_vspace=cap_6315 newsp=0x403040 tls=0x0
41459  [root] MS-M2 · pthread_test.bin spawn rc=0
41461  [lucas] FAULT VMFault (slot=0) · faultIP=0x400187 addr=0x34 ifetch=0 fsr=0x6
41462  [lucas]   regs: rip=0x400187 rsp=0x10010f00 rbp=0x0 rax=0xfffffffffffffff7
41463  [lucas]         rdi=0x90100 rsi=0x403040 rdx=0x0 rcx=0x400187
41464  [lucas] ENOSYS sysno=4294967287 (a0=0x90100 a1=0x403040 a2=0x0)
41465  [lucas] FAULT VMFault (slot=0) · faultIP=0x400191 addr=0xffffffffffffffda ifetch=0 fsr=0x6
41471  [lucas] FAULT VMFault (slot=0) · faultIP=0x4001ba addr=0x1e50 ifetch=0 fsr=0x4
41475  [lucas] lucas_sys_exit_group(4202544) · client terminating
41476  [orch] sotBox pid=1 (slot=0) exited code=4202544 · reaping
```

Decoding:
- `rax = 0xfffffffffffffff7` = **-9** = signed-32 `-EBADF`.  This is the
  "parent rax=-9 wiring bug" mentioned in the prior session summary.  The
  parent's clone path resumes with rax already corrupted, not with the
  fake_tid (`tid=1`) that `lucas_thread_clone` returned.
- `faultIP = 0x400187` is **mid-instruction**: the post-syscall RIP should
  be `0x400185` (`test %rax,%rax`, opcode `48 85 c0`, 3 bytes), but the
  CPU resumes at `0x400187` (byte 3 of the same instruction).  This is
  the classic `syscall;ret` +2 overshoot, but it is fired here even though
  the byte at `0x400185` is `0x48` (REX), **not** `0xc3`.
- Subsequent faults walk down through 0x400191, 0x4001ba, with rax/rdi
  carrying garbage (the address of `shared_var` 0x402030 is misinterpreted
  as the exit code · sotBox exits with `4202544 = 0x402030`).
- No `[futex]` lines appear.  No child-side `[clone]`-derived activity
  appears.  No `tid=1` ever runs a syscall.

Disassembly of the binary confirms the layout:
```
  400183: 0f 05                syscall              ; clone (sys 56)
  400185: 48 85 c0             test %rax,%rax       ; ← expected post-RIP
  400188: 78 3d                js   0x4001c7        ; parent_fail
  40018a: 74 4d                je   0x4001d9        ; child_entry
  40018c: 48 c7 c0 ca 00 00 00 mov  $0xca,%rax      ; futex (sys 202)
```

The observed `0x400187` = `0x400185 + 2`, not `+0` and not `+3` (the
correct next-instruction boundary).  Likewise `0x400191 = 0x40018f + 2`
and `0x4001ba = 0x4001b8 + 2`.  Every fault sits exactly +2 past a real
instruction boundary, matching the kernel-side "syscall;ret returns to
RIP+2 with corrupted RAX" symptom that PY2 / PY6 (`src/lucas/fault_loop.c:152-194`)
already work around for the `c3` case.

Important: the bytes immediately following the clone `syscall` here are
`48 85` (REX + test opcode), **not** `c3` (ret).  PY6's heuristic falls
through to the `regs.rip += 2` branch and writes the parent's RIP to
`0x400185` — but the kernel's resume path then **advances another +2** to
`0x400187`, landing mid-`test`.  This means the underlying +2 overshoot
bug is **not** restricted to the `syscall;ret` pattern that PY6 detects;
it also fires for `syscall ; test ; jXX` (the standard
clone-return idiom).

---

## 3 · Classification: **BROKEN**

| Marker                                    | Observed | Expected |
|-------------------------------------------|----------|----------|
| `[orch] SPAWN 'pthread_test.bin' ... rc=0`| YES (L41318/41459) | YES |
| `[clone] thread create tid=N …`           | YES (L41458, tid=1) | YES |
| Parent resumes at correct RIP / RAX       | **NO** (RIP=0x400187 mid-instr, RAX=-9) | RIP=0x400185 RAX=1 |
| `[futex] WAIT …`                          | **NO**   | YES |
| Child writes shared_var=42                | **NO** (no evidence) | YES |
| `[futex] WAKE …`                          | **NO**   | YES |
| `lucas_sys_exit_group(42)`                | **NO** (got `4202544 = &shared_var`) | YES |

Of the seven E2E milestones only the first two fire.  `lucas_thread_clone`
**successfully allocates and resumes the child TCB**, but the test never
demonstrates any cross-thread observable effect because the parent's
control flow disintegrates immediately after the syscall returns.

---

## 4 · Anomalies and suggested follow-up bug units

### A · Parent RAX is -9, not the fake_tid

`src/lucas/threading.c:215` returns `(int64_t)tid` (=1).  `fault_loop`
writes that to `regs.rax` at `src/lucas/fault_loop.c:151`.  Yet the next
fault snapshot shows `rax=0xfffffffffffffff7`.  Two hypotheses:

1. The kernel-side syscall return path (PY6 +2 bug) **also corrupts rax**
   when it overshoots — i.e. it's not just RIP that desync's.  PY2's
   patch in fault_loop.c presupposes rax is corrupted as part of the same
   pathology.  This is consistent: -9 looks like a stale value picked up
   from a transient kernel state, not a deliberate handler return.
2. The new TCB and parent TCB share the **same IPC buffer**
   (`src/lucas/threading.c:148` reuses `0x7ffff1000000UL` ·
   `st->client_ipc_buffer_frame`).  If the new TCB issues a syscall
   before the parent's reply is delivered, the IPC buffer contents are
   trashed and the parent's WriteRegisters→Reply may race.  threading.c's
   own comment (lines 134-138) acknowledges this is only safe for
   "compute-bound work that doesn't IPC", but the M2 fixture's child
   path issues a futex syscall **immediately** after resuming.

**Suggested follow-up unit M2-bug-1**: allocate a fresh IPC buffer frame
for the new TCB instead of reusing the parent's.  Mirror what
`lucas_client_setup` does for the primary TCB: vka_alloc_frame +
seL4_X86_Page_Map at a distinct virtual address (e.g. fixed
`0x7ffff1001000UL`).

### B · The +2-bug fires past `clone;test`, not just `syscall;ret`

PY6 (`src/lucas/fault_loop.c:172-194`) only repairs the `syscall;ret`
pattern (post-byte `0xc3`).  The pthread fixture shows the same +2 RIP
overshoot triggering on `syscall ; test ; js ; je ; …` — the canonical
Linux clone-wrapper exit prologue.  This breaks the parent regardless
of whether the M2 IPC-buffer aliasing (anomaly A) is fixed.

**Suggested follow-up unit M2-bug-2**: extend the PY6 heuristic.
Possible directions:
- Always do a manual stack-pop and trust nothing past the syscall.  No
  good · clone returns to fall-through code, not a pushed RIP.
- Have the kernel itself emit a trace at iretq/sysretq when it lands in
  user code (the `KernelLucasTrace` flag added by `settings.cmake:38-39`
  is exactly for this) and confirm whether the kernel writes the
  WriteRegisters-supplied RIP correctly or whether sysret advances by
  two.  Spec: instrument iretq path in seL4 kernel, gate on
  `0x400000..0x500000` range for pthread_test, capture RIP at the
  exact transition.
- Suspend the parent TCB before WriteRegisters and Resume it after Reply
  to avoid any race where the kernel sees an in-flight scheduling
  decision based on a stale RIP.

### C · The exit_group code is the shared_var pointer, not 42

`lucas_sys_exit_group(4202544)` · 4202544 = 0x402030 = `&shared_var`.
The instruction at `0x4001ba` is `mov (%rax),%edi` — load 32-bit value
at `[rax]` into `edi`.  At that point the disassembly expects
`rax = &shared_var = 0x402030` and `edi = *shared_var`.  But the syscall
handler observes `rdi=0x402030`, i.e. the dereference never happened.
Downstream of the +2 corruption, register state is so smeared that
control walks past the load directly into the `mov $0xe7, %rax ;
syscall` pair, with `rdi` still holding the address.

This is consequence of A/B, not a separate bug.  Will resolve when A/B
are fixed.

---

## 5 · References

- Implementation under test: `src/lucas/threading.c:115-216`
  (`lucas_thread_clone`).
- Caller: `src/lucas/handlers_proc.c:353-394` (`lucas_sys_clone`).
- Dispatcher: `src/lucas/dispatch.c:159-196` (pledge gate · clone is
  PLEDGE_PROC, the test sotBox has PLEDGE_ALL by default).
- Fault loop and the PY6 manual-ret workaround:
  `src/lucas/fault_loop.c:104-224`.
- Spawn site: `src/root/main.c:575-591`.
- Fixture source: `src/test/lucas_pthread/pthread_test.S` (153 lines).
- Boot log captured: `/tmp/M2v.log` (64 000 lines, lines 41318-41476
  cover the M2 spawn+exit window).
- Smoke: `bash scripts/smoke-l1-l8.sh` → `Summary: 46 passed, 0 failed`.

---

## 6 · Verdict

MS-M2 `lucas_thread_clone` **does** allocate a fresh TCB sharing the
parent vspace and registers a fake_tid.  The handler's bookkeeping is
correct (cap recorded in `state.thread_list[]`, `next_tid` advanced).
**However**, the end-to-end pthread fixture cannot complete because the
parent thread's syscall-return path is corrupted by the same +2/rax-9
pathology that motivated PY2/PY6 · the `c3`-only heuristic is too
narrow to cover the clone-return idiom.  Until the +2-bug is generalized
(unit M2-bug-2) and the IPC-buffer aliasing is removed (unit M2-bug-1),
M2 must be considered **functionally non-working** despite the success
of the TCB-allocation step.

Recommended next step: prioritise M2-bug-1 (separate IPC buffer) before
M2-bug-2 (kernel-side instrumentation of the +2 overshoot) · the IPC
race is the simpler and more likely root cause, and fixing it may
eliminate the apparent +2 pathology entirely (the symptom may be a
mis-attributed race rather than a genuine `syscall;ret` overshoot in
this case).
