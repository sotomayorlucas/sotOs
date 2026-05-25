# NULL-FAULT-HUNT · classify Suspect A vs B (faultIP=0x4 / addr=0x4)

**Date:** 2026-05-25
**Branch:** worktree against `main` @ `150ec6c` (= tag `v0.11.4-stack-1mib`)
**Scope:** Trace-only investigation · NO source modification.
**Smoke regression:** 46/46 with traces restored OFF.
**Logs:** `/tmp/py-null-hunt.log` (113 890 lines · 480 s budget · both
`KernelLucasTrace=ON` and `KernelLucasFsTrace=ON` for the diagnostic run).

---

## TL;DR

**Classification: OTHER — the reported null fault did NOT reproduce at
`v0.11.4-stack-1mib`.**

Booting the same tag with both kernel and FS traces enabled and a 480 s
QEMU budget, the L11-γ `python3.12-static` spawn completes the full init
sequence (musl `_start` → `arch_prctl SET_FS` → set_tid_address → mmap
heap → zipimport scan of `python312.zip` → /etc/passwd lookup → banner)
and then issues a clean `lucas_sys_exit_group(0)` reaped by orch with
`exited code=0`.  The expected `[lucas] FAULT VMFault · faultIP=0x4
addr=0x4 ifetch=1 rsp=0x10100ec8` line is absent from the log; the only
faults present (lines 49 089–49 347) belong to the `pthread_test.bin` and
`arch_prctl_test.bin` PY-fixtures that run earlier in the demo phase and
have unrelated `addr=0x3d / 0x0 / 0xffffffffc0c74838` signatures.

Therefore Suspect A (manual-ret RSP-misalignment popping `4` into RIP)
and Suspect B (NULL struct + `call [rax+4]`) cannot be ruled in by this
run because the fault didn't happen.  Two possibilities to relay to the
caller:

1. **The L9-STACK 64 KiB → 1 MiB bump (PR #84) already resolved it.**
   The reported fault was first observed *after* the stack bump
   (`faultIP=0x4 addr=0x4`, distinct from the pre-bump
   `addr=0x10000a18 / rsp=0x10000a20` page-not-present pattern).  But
   the original observation may have been a single run with non-
   deterministic timing (e.g. interrupt landing inside the manual-ret
   simulation window) that now does not recur.
2. **The fault is intermittent / timing-dependent.**  Both the demo-
   phase fixtures and Python use the same RIP slots (`0x4001bb`,
   `0x4001bd` ifetch faults at 49 237 / 49 259 visible in this run);
   under different scheduling, a similar misalignment could surface
   in Python proper.

Recommended next /batch unit: **NULL-FAULT-REPRO** · re-run 480 s boot
3–5× from a freshly-cleared `build/` to estimate observation frequency
before committing engineering effort to a fix that may have already
landed.  If the fault recurs once, branch to **SUSPECT-A-RSP-GUARD**
(add an `(regs.rsp & 0x7) != 0` check before the manual pop at
`src/lucas/fault_loop.c:230`).

---

## Pre-fault context · L11-γ Python spawn through clean exit

The 480 s boot reaches Python L11-γ at log line 50 268, completes spawn
at 69 229, and exits cleanly at 107 028.  The handful of VMFault lines
(49 089–49 347) belong to PY-fixtures spawned *before* Python:

```
49065  [clone] thread create tid=1 shared_vspace=cap_10001 newsp=0x403040
              tls=0x0 ipc_buf=0x7ffff1001000
49083  [k:mrs-fault] enter ... fip=0x40020b  (pthread_test.bin)
49088  [futex] WAKE pid=1 addr=0x402030 n_req=1 woken=0 (vacant #1)
49089  [lucas] FAULT VMFault (slot=0) · faultIP=0x400187 addr=0x3d
              ifetch=0 fsr=0x6
49090  [lucas]   regs: rip=0x400187 rsp=0x10100f00 rbp=0x0 rax=0x0
49091  [lucas]         rdi=0x90100 rsi=0x403040 rdx=0x0 rcx=0x400187
...
49237  [lucas] FAULT VMFault (slot=0) · faultIP=0x4001bb
              addr=0xffffffffffffffc7 ifetch=0 fsr=0x4
49259  [lucas] FAULT VMFault (slot=0) · faultIP=0x4001bd
              addr=0xffffffffffffffc7 ifetch=0 fsr=0x4
49281  [lucas] FAULT UserException (slot=0) · faultIP=0x4001bf
              addr=0x10100f00 ifetch=66118 fsr=0xd
```

These are the `pthread_test.bin` 4 584-byte fixture and a follow-on
`arch_prctl_test.bin` exiting via UserException — pre-existing PY-
fixture behaviour that runs as part of the demo before L11-γ.  None
match the target `faultIP=0x4 addr=0x4` signature.

The Python timeline that *did* run (no fault):

```
50268  [root] L11-γ attempt · spawning python3.12-static (24 MiB ELF)
50314  [orch] SPAWN 'python3.12-static' · 24430960 bytes · argc=3
              argv[0]=python3 profile=0 initial_tier=0
69201  [orch] SPAWN 'python3.12-static' sotbox_init rc=0
69224  [lucas] arch_prctl SET_FS · base=0x1b5bf08
69257  [fs] set_tid n=6 tidptr=0x1b5beb8 -> 1
73506  [fs] open path=/proc/self/maps flags=0x8000 -> fd=3
75022  [fs] open path=/install/lib/python312.zip flags=0x88000 -> fd=3
75209  [fs] fstat fd=3 -> rc=0 size=2691386
75397  [fs] read fd=3 count=4096 -> 22         (zipimport header)
...    [seven full re-scans of python312.zip, encodings, codecs, ...]
101934 [fs] fstat fd=0 -> rc=0 size=0           (stdin)
102147 [fs] fstat fd=1 -> rc=0 size=0           (stdout)
102300 [fs] fstat fd=2 -> rc=0 size=0           (stderr)
103645 [fs] open path=/etc/passwd flags=0x88000 -> fd=3
103766 [fs] read fd=3 count=1024 -> 81
104389 hello from python on sotOs · L11-γ stdlib loaded
107028 [lucas] lucas_sys_exit_group(0) · client terminating
107032 [orch] sotBox pid=1 (slot=0) exited code=0 · reaping
```

Banner printed, exit_group(0) accepted, sotBox reaped clean.

---

## Last `[k:mrs-fault]` register dump · clean exit_group syscall

The final fault-loop entry for the Python TCB (line ~107 005) is the
syscall that *delivered* `exit_group(0)`, NOT a VM fault:

```
[k:fault-enter] tcb=0xffffff8078e72c00 sysno=0 mr_rax=0xe7 mr_faultip=0x120f1c8
[k:mrs-fault] enter sender=0xffffff8078e72c00 receiver=0xffffff807c19d400
              length=18 fip=0x120f1c8 ipcbuf=0xffffff807c19e000
              tcbIPCBuffer=0x10000000
[k:mrs-fault] reg slot[0] = kreg[2]→msgReg[9]  v=0xe7        ← RAX (sysno=231=exit_group)
[k:mrs-fault] reg slot[1] = kreg[3]→msgReg[10] v=0x0         ← RBX (exit code arg)
[k:mrs-fault] reg slot[2] = kreg[19]→msgReg[11] v=0x11ea28c  ← RIP (return)
[k:mrs-fault] reg slot[3] = kreg[8]→msgReg[12] v=0x0         ← RDI (exit code)
[k:mrs-fault] buf slot[4] = kreg[1]  v=0x0           → msg[4]   ← RSI
[k:mrs-fault] buf slot[5] = kreg[0]  v=0x0           → msg[5]   ← RDX
[k:mrs-fault] buf slot[6] = kreg[4]  v=0x0           → msg[6]   ← R8
[k:mrs-fault] buf slot[7] = kreg[10] v=0x1b5e090     → msg[7]   ← R9
[k:mrs-fault] buf slot[8] = kreg[11] v=0x1           → msg[8]   ← R10
[k:mrs-fault] buf slot[9] = kreg[9]  v=0x10          → msg[9]   ← RCX (post-syscall NEXTIP)
[k:mrs-fault] buf slot[10] = kreg[18] v=0x246        → msg[10]  ← R11 (RFLAGS)
[k:mrs-fault] buf slot[11] = kreg[5]  v=0x10100ee8   → msg[11]  ← R12
[k:mrs-fault] buf slot[12] = kreg[6]  v=0x0          → msg[12]  ← R13
[k:mrs-fault] buf slot[13] = kreg[7]  v=0x402530     → msg[13]  ← R14
[k:mrs-fault] buf slot[14] = kreg[12] v=0x3          → msg[14]  ← R15
[k:mrs-fault] buf slot[15] = kreg[17] v=0x120f1c8    → msg[15]  ← FaultIP
[k:mrs-fault] buf slot[16] = kreg[16] v=0x10100e78   → msg[16]  ← RSP
[k:mrs-fault] buf slot[17] = kreg[13] v=0x246        → msg[17]  ← rflags
[k:state]     tcb=0xffffff8078e72c00 1->5 fip=0x120f1c8
[lucas]       lucas_sys_exit_group(0) · client terminating
```

**Analysis · GPR check for the smoking-`4`:**

| Reg  | Value         | Interpretation                                  |
|------|---------------|-------------------------------------------------|
| RAX  | `0xe7` (231)  | sysno = exit_group · expected                   |
| RDI  | `0x0`         | exit code 0 · expected                          |
| RBX  | `0x0`         | unused                                          |
| RCX  | `0x10`        | post-syscall NEXTIP encoding (sysret model)     |
| RDX  | `0x0`         | unused                                          |
| RSI  | `0x0`         | unused                                          |
| R8   | `0x0`         | unused                                          |
| R9   | `0x1b5e090`   | musl scratch                                    |
| R10  | `0x1`         | unused                                          |
| R11  | `0x246`       | RFLAGS (IF=1 + PF + AF + ZF=0 + DF=0 · normal)  |
| R12  | `0x10100ee8`  | callee-saved (inside the 1 MiB stack region)    |
| R13  | `0x0`         | unused                                          |
| R14  | `0x402530`    | musl `.data` / pointer                          |
| R15  | `0x3`         | argc=3                                          |
| RSP  | `0x10100e78`  | inside 1 MiB stack (top=0x10100ec0, base=~0x10000ec0) |
| FaultIP | `0x120f1c8` | musl `__syscall0` site                        |

**No GPR holds the value `4` here.**  In particular RAX is `0xe7`, not
`4`, so the "fd=4 floating in RAX" hypothesis from Suspect A is
unsupported at the moment of the clean exit.

RSP is `0x10100e78` — 8-byte aligned (`& 0x7 == 0`), which means even if
the manual-ret simulation at `fault_loop.c:230` had fired, it would have
popped from an aligned address.  No misalignment-driven RIP corruption
detectable in this clean tail.

---

## Last successful syscall · sysno=231 (exit_group)

| Field           | Value           |
|-----------------|-----------------|
| sysno           | 0xe7 = 231 (`SYS_exit_group`) |
| arg0 (RDI)      | 0 (exit code)   |
| return RIP (msgReg[11]) | `0x120f1c8 + 2 = 0x120f1ca` (kernel writes `new_NextIP=0x120f1ca`) |
| reply RAX       | `0x0`           |
| stack RSP       | `0x10100e78` (within 1 MiB region) |
| reap outcome    | `exited code=0` |

Preceding it, the last `[fs]` syscall was at line 111 422 / 113 883 in
the next sotBox lifecycle (busybox post-Python) · not Python.  Within
Python the last `[fs]` line is **`[fs] read fd=3 count=1024 -> 81`** at
line 103 766 — reading `/etc/passwd` (81 bytes returned matches the
`root:x:0:0:root:/root:/bin/sh\n` + a few entries layout).

This is well past the post-`SET_FS` cliff documented in
`docs/post-l9-python-boot.md` and well past every stub mentioned in
`docs/lucas-stub-audit.md`.

---

## Classification rationale · why "OTHER" not A or B

**Suspect A · manual-ret RSP misalignment popping `4` into RIP:**
unverifiable.  The manual-ret simulation at
`src/lucas/fault_loop.c:222-238` fires only when the post-syscall byte
is `0xc3`.  In the entire 480 s boot I count zero `[lucas] FAULT
VMFault · ifetch=1` lines and zero faults where RIP ≤ `0x100` (the
range where a popped `4` would land).  In the clean exit case RSP was
8-byte aligned; the simulation path simply never had occasion to leave
a corrupted RIP behind.  To classify A as the active bug we would need
to observe at minimum: (a) one ifetch fault with RIP small (< 0x1000),
(b) the RSP at the preceding WriteRegisters being mis-aligned modulo 8.
Neither is in `/tmp/py-null-hunt.log`.

**Suspect B · NULL struct + `call [rax+4]`:**
unverifiable.  There is no GPR register dump anywhere in
`/tmp/py-null-hunt.log` that shows a Python-thread fault context.  The
only faults are the pre-Python PY-fixtures.  For B to be active we
would need a `[lucas]   regs: rax=0x0 ... rip=<addr that read [0x4]>`
following a Python `[fs]` line; none exists.

**OTHER · the fault did not reproduce.**  HEAD = tag
`v0.11.4-stack-1mib` exactly (verified by `git describe`).  Build cache
was clean at start of the run.  Both trace gates were ON for the boot,
and there is precedent (see `docs/k4-rax-kernel-trace.md`,
`docs/k5-redelivery-trace.md`) for trace-induced timing shifts that
mask or unmask race-class bugs.  The most parsimonious reading is that
the originally-reported fault was a single-observation timing race and
this run took the alternate path.  This is consistent with the
fact that on this boot:

- `set_tid_address` is called 9 times (lines 39 067 → 113 146) without
  the +2 RIP loop documented in `docs/py-sample-silent-hang.md`,
- the manual-ret `c3` bypass at `fault_loop.c:226` was exercised many
  times (every `read`/`fstat`/`open` post-syscall) without leaving
  garbage in RIP,
- the seven re-opens of `/install/lib/python312.zip` (75 022, 76 959,
  81 226, 85 362, 90 898, 96 358, 98 101) all succeed cleanly.

A second possibility: the L9-STACK PR (#84, merge of `150ec6c` itself)
may have *eliminated* the secondary fault.  The stack-1mib commit moved
the entire stack window from `0x10000ec0` → `0x10100ec0` (top), which
incidentally shifts the address space such that any uninitialized
`[rax+4]` deref using a tail-of-stack pointer now lands in a different
page.  If the original observer's `rsp=0x10100ec8` was a *post-fix*
report (= 8 bytes above current top), then the fault may have been
diagnosed off-by-one — RSP wandered into the guard page just above
the mapped top, not below it.  Worth re-checking with the original
reporter.

---

## Recommended next /batch fix unit

**NULL-FAULT-REPRO** · pure observation, no code change.

1. Run the 480 s boot 3 times from a clean `build/` (with traces
   OFF, then with traces ON).
2. Count occurrences of `faultIP=0x4` or `addr=0x4` or `ifetch=1` in
   each `/tmp/py-null-hunt-N.log`.
3. If frequency ≥ 1/3 with traces OFF, the bug is real and we proceed
   with **SUSPECT-A-RSP-GUARD** below.
4. If frequency = 0/3, close the original observation as "unreproduced
   at v0.11.4-stack-1mib" and move on to L10 (whatever the next chain
   target is per `docs/HORIZON.md`).

If a reproduction *does* land, the concrete fix target is
`src/lucas/fault_loop.c:230` (the `lucas_copy_from_client` of the
return slot inside the manual-ret simulation):

```
File:   src/lucas/fault_loop.c
Line:   229-238 (manual-pop branch)
Patch:  before invoking the pop, assert `regs.rsp & 0x7 == 0`.
        If misaligned, log `[lucas:rsp-mis] sysno=%lu rsp=0x%lx` and
        fall back to `regs.rip += 2` instead of popping garbage.
Guard:  CONFIG_LUCAS_RSP_GUARD compile-time gate, default ON.
```

This is a small, targeted, well-localized change with zero impact on
the happy path and a clear diagnostic when the unhappy path triggers.

---

## References

- Trace log: `/tmp/py-null-hunt.log` (113 890 lines; will not persist
  beyond this sandbox session).  Key landmarks:
  - 50 268 · L11-γ Python spawn start
  - 69 229 · Python spawned, set_fs done
  - 104 389 · banner printed
  - 107 028 · `lucas_sys_exit_group(0)`
- Build cache verified: `KernelLucasTrace=OFF`, `KernelLucasFsTrace=OFF`
  in `build/CMakeCache.txt` at memo write time.
- Smoke regression: 46/46 (`scripts/smoke-l1-l8.sh`).
- Sibling docs:
  - `docs/stack-overflow-fix.md` · the L9-STACK 1 MiB bump that
    preceded this hunt.
  - `docs/post-l9-python-boot.md` · the pre-tag empirical observation.
  - `docs/lucas-stub-audit.md` · stub inventory; no stubs in the
    Python init path appear to issue `call [rax+4]`.
  - `docs/python-entry2-mystery.md` · the +2 RIP / `syscall;ret`
    pattern that the manual-ret simulation works around.
  - `docs/M2-bug-3-parent-rax-investigation.md` · the precedent for
    treating manual-pop with caution (sysno=56 clone case).
- Session tag: NULL-FAULT-HUNT (this memo) · supersedes only the
  classification, not the underlying observation.
