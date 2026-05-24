# MS-M2 · pthread state with K2 (PR #52) merged

**Date**: 2026-05-24
**Branch**: `worktree-agent-a3c9af072cfd99caa` (off `main` @ `16b97fc`,
  i.e. K2 merged via PR #52).
**Build**: `just build` clean (300/300 targets).
**Smoke**: `bash scripts/smoke-l1-l8.sh` → **46/46 PASS**.
**Classification**: **BROKEN — unchanged from the M2-verify baseline**
  (`docs/M2-pthread-verification.md`).  K2's `rip >= 0x01000000` gate
  spares pthread_test by design; the M2 pathology is therefore
  identical with or without K2.

---

## 1 · K2 in one line

`src/lucas/fault_loop.c:214-228` — after the regular `regs.rip += 2`
advance, *if* the syscall did **not** take the `0xc3` manual-pop branch
**and** `regs.rip >= 0x01000000`, subtract 2.  This compensates for the
seL4 iretq path's +2 magic that PY-trace v2 observed for Python's text
range, while leaving low-text-range binaries (busybox at `0x004xxxxx`
and the PY4 fixture at `0x004xxxxx`) untouched.

pthread_test's `.text` lives at `0x400158..0x400xxx`, well below the
`0x01000000` threshold, so K2's pre-subtract **does not fire** for any
of pthread_test's syscall returns.

---

## 2 · Boot-trace excerpt (pthread_test window)

`/tmp/M2K2.log`, lines 41299-41458 (out of 63 977 total):

```
41299  [orch] SPAWN 'pthread_test.bin' · 4584 bytes · argc=1 argv[0]=pthread_test profile=0 initial_tier=0
41434  [orch] SPAWN 'pthread_test.bin' sotbox_init rc=0
41437  [root] MS-M2 · pthread_test.bin spawn rc=0
41439  [clone] pid=1 flags=0x90100 VM THREAD SETTLS · POSIX-thread-create · real-TCB shared-vspace path (U2)
41442  [clone] thread create tid=1 shared_vspace=cap_6315 newsp=0x403040 tls=0x0 ipc_buf=0x7ffff1001000
41443  [lucas] FAULT VMFault (slot=0) · faultIP=0x400187 addr=0x34 ifetch=0 fsr=0x6
41444  [lucas]   regs: rip=0x400187 rsp=0x10010f00 rbp=0x0 rax=0xfffffffffffffff7
41445  [lucas]         rdi=0x90100 rsi=0x403040 rdx=0x0 rcx=0x400187
41446  [lucas] ENOSYS sysno=4294967287 (a0=0x90100 a1=0x403040 a2=0x0)
41447  [lucas] FAULT VMFault (slot=0) · faultIP=0x400191 addr=0xffffffffffffffda ifetch=0 fsr=0x6
41448  [lucas]   regs: rip=0x400191 rsp=0x10010f00 rbp=0x0 rax=0xffffffffffffffda
41449  [lucas]         rdi=0x90100 rsi=0x403040 rdx=0x0 rcx=0x400189
41450  [lucas] ENOSYS sysno=4294967258 (a0=0x90100 a1=0x403040 a2=0x0)
41451  [lucas] ENOSYS sysno=4294967258 (a0=0x402030 a1=0x0 a2=0x1)
41452  [lucas] ENOSYS sysno=4294967258 (a0=0x402030 a1=0x0 a2=0x1)
41453  [lucas] FAULT VMFault (slot=0) · faultIP=0x4001ba addr=0x1e50 ifetch=0 fsr=0x4
41454  [lucas]   regs: rip=0x4001ba rsp=0x10010f00 rbp=0x0 rax=0x1e50
41455  [lucas]         rdi=0x402030 rsi=0x0 rdx=0x1 rcx=0x4001b5
41456  [lucas] ENOSYS sysno=7760 (a0=0x402030 a1=0x0 a2=0x1)
41457  [lucas] lucas_sys_exit_group(4202544) · client terminating
41458  [orch] sotBox pid=1 (slot=0) exited code=4202544 · reaping
```

Decoding (identical to baseline):

- `clone` syscall is reached and `lucas_thread_clone` succeeds —
  `[clone] thread create tid=1 shared_vspace=cap_6315 newsp=0x403040
  tls=0x0 ipc_buf=0x7ffff1001000` (note: ipc_buf now appears, i.e.
  M2-bug-1 has landed — the new TCB owns a distinct IPC buffer at
  `0x7ffff1001000`).
- **Post-clone fault on the parent**: `faultIP=0x400187`, mid-instruction
  (`0x400185` is `test %rax,%rax`, three bytes long).
- **Parent's rax at the post-clone fault**: `0xfffffffffffffff7` = **-9**
  (`-EBADF`).  The `lucas_thread_clone` return value (`fake_tid=1`)
  written to `regs.rax` is not what the user observes.
- **Parent's RIP at the post-clone fault**: `0x400187` = `0x400185 + 2`
  — the same +2 RIP overshoot that the M2-verify baseline documented.
- **Child thread (tid=1)**: never observed.  No `[futex] WAIT` or
  `[futex] WAKE` lines appear anywhere in the log.  The child TCB is
  created but no syscall is ever seen from it.
- **pthread sotbox exit**: `exit_group(4202544)` = `0x402030` =
  `&shared_var`, exactly as the baseline.  The sotbox exits cleanly
  via `lucas_sys_exit_group` (no cap-bound, no fault-storm cutoff).

---

## 3 · Does K2's gate apply here?

**No.**  `regs.rip` immediately after the clone's `syscall;…` falls in
the `0x400185..0x4001ba` range, which is well below the K2 threshold of
`0x01000000`.  The pre-subtract in `fault_loop.c:226` is bypassed for
every single syscall this fixture executes.

This is observable in the trace itself: if K2 had fired, the rip at the
fault snapshot would be `0x400185 - 2 + 2 = 0x400185` (kernel adds back
the +2 it adds for low rip too) — but only **iff** the kernel +2 magic
applied uniformly across rip ranges.  Since K2 was carefully scoped to
high-rip binaries based on PY-trace v2 evidence, and pthread_test is
unaffected, we observe `rip = 0x400187` exactly as in the M2-verify
baseline.  K2 is **a no-op for pthread_test** by design.

---

## 4 · Comparison with the M2-verify baseline

`docs/M2-pthread-verification.md` captured the same boot under PR #51
era (before K2).  The seven E2E milestones it tracks and their state
under PR #52 (K2 active):

| Marker                                    | M2-verify baseline | M2-after-K2  |
|-------------------------------------------|--------------------|--------------|
| `[orch] SPAWN 'pthread_test.bin' rc=0`    | YES                | YES (L41434) |
| `[clone] thread create tid=N …`           | YES (tid=1)        | YES (tid=1)  |
| Parent resumes at correct RIP / RAX       | **NO** (rip=0x400187, rax=-9) | **NO** (rip=0x400187, rax=-9) |
| `[futex] WAIT …`                          | **NO**             | **NO**       |
| Child writes shared_var=42                | **NO**             | **NO**       |
| `[futex] WAKE …`                          | **NO**             | **NO**       |
| `lucas_sys_exit_group(42)`                | **NO** (got 4202544) | **NO** (got 4202544) |

**Identical, byte-for-byte**.  The post-clone fault snapshot
(`faultIP=0x400187 rax=0xfffffffffffffff7 rdi=0x90100 rsi=0x403040`)
matches the baseline at lines 41461-41464 character-for-character.

One *non-K2* delta: the `[clone] thread create` line in the current
boot now includes `ipc_buf=0x7ffff1001000`, which is the M2-bug-1 fix
landed between PR #50 and PR #52.  This does **not** affect the
parent-side pathology — even with a distinct IPC buffer for the new
TCB, the parent's syscall-return path is still corrupted in exactly
the same way.  M2-bug-1's hypothesis (the IPC race was the root cause)
is therefore **falsified**: the rax=-9 + rip=+2 symptom persists with
disjoint IPC buffers, so this is not an IPC-aliasing race.

---

## 5 · Smoke

```
$ bash scripts/smoke-l1-l8.sh
…
Summary: 46 passed, 0 failed
All L1-L8 minimal-viable signatures present · regression PASS
```

No regression introduced by anything between PR #50 and PR #52.

---

## 6 · Recommendation

**Do NOT widen K2's gate to cover `0x400xxx`.**  Two reasons:

1. **PY-trace v2 evidence does not extend to low rip.**  The +2 magic
   was instrumented and confirmed for Python's `0x012xxxxx` range only.
   No equivalent kernel-trace evidence has been produced for the
   `0x400xxx` range.  Lowering the gate to `0x00400000` without
   matching evidence risks corrupting busybox and PY4 syscall returns
   (which currently work and produce `AP-PASS` / `Linux 6.1.0`
   markers).
2. **The pthread bug is not a clean +2 overshoot of `syscall;ret`.**
   The post-clone byte at `0x400185` is `0x48` (REX prefix), not `0xc3`
   (ret).  PY6's `c3`-only manual-pop path therefore does not engage,
   and the generic `+2` advance lands at `0x400187` (byte 3 of `test
   %rax,%rax`).  Even if K2's pre-subtract fired here, it would land
   the user at `0x400185` — the *correct* next-instruction boundary —
   but the parent's `rax` is **already** `-9` at that point, not `1`
   (the fake_tid).  K2 only repairs RIP; it does not touch RAX.  So
   widening K2 would fix the RIP overshoot but the parent would still
   take the `js 0x4001c7` (parent_fail) branch on `rax = -9 < 0` and
   skip the `FUTEX_WAIT` path entirely.  Net effect on E2E: still no
   `[futex]` line; still no child observable effect; pthread still
   non-working.

**The right next bug-unit is M2-bug-4: parent RAX corruption on the
clone-return path.**  Hypothesis: `lucas_thread_clone` returns
`(int64_t)tid = 1`, the dispatch path writes it to
`reg_state->rax = ret`, but by the time the parent TCB resumes the
register has been clobbered — possibly by:

- a stale value left in the kernel's per-TCB register save area when
  the new TCB is configured / resumed (shared vspace, but TCBs have
  separate frame regs; check `lucas_thread_clone` for any
  WriteRegisters on the parent TCB after the syscall reply); or
- the `Reply` path overwriting `rax` with the message-info register-0
  slot instead of the user-set value; PR #49's PY-trace v2 already
  hinted that high-rip syscalls observe a related corruption, just in
  a different field.

Spec for M2-bug-4: add a single trace line in
`src/lucas/threading.c:lucas_thread_clone` right before the function
returns ("`[clone] return fake_tid=%d to parent`"), and another at the
top of the next iteration of the fault loop showing `regs.rax` as
delivered by `seL4_TCB_ReadRegisters`.  If the former prints `1` and
the latter prints `0xfffffffffffffff7`, the corruption happens between
the dispatcher's `Reply` and the next fault's `ReadRegisters` — i.e.
on the kernel side, the same surface as PY-trace v2.  If both print
`-9`, the corruption is in our own dispatcher return path.

Until that root cause is found, **K2 should remain unchanged**.
Widening its gate is a treatment for a symptom (RIP overshoot) that is
*not even the binding constraint* for pthread; the binding constraint
is the rax=-9 corruption, which K2 does not address.

---

## 7 · References

- Implementation under test: `src/lucas/threading.c`
  (`lucas_thread_clone`), now allocating a fresh IPC buffer at
  `0x7ffff1001000` for the new TCB (M2-bug-1 fix).
- K2 gate code: `src/lucas/fault_loop.c:214-228`.
- K2 commit: `c675cd4 fix(lucas): K2 · pre-subtract 2 for Python
  high-RIP syscalls to absorb kernel +2 magic`.
- Baseline memo: `docs/M2-pthread-verification.md`.
- M2-bug-3 (parent rax investigation, related): `docs/M2-bug-3-parent-rax-investigation.md`.
- PY-trace v2 (motivation for K2): `docs/python-entry2-mystery-kernel-trace-v2.md`.
- Boot log: `/tmp/M2K2.log` (63 977 lines, pthread window L41299-41458).
- Smoke log: `/tmp/sotos-smoke-*.log` (46/46 PASS, current session).

---

## 8 · Verdict

PR #52's K2 is **correctly scoped** for its stated goal (Python
high-rip syscall returns) and is **inert** for the pthread fixture by
design.  The M2 pathology is unchanged.  Widening the K2 gate to cover
`0x400xxx` would not unblock pthread — even with the RIP overshoot
"fixed", the parent's `rax = -9` corruption is the dominant symptom and
would steer control to `parent_fail` regardless of where RIP lands.

The clone-path bug is **independent** of the +2 magic K2 compensates
for: K2 is a RIP-only patch, pthread's binding failure is RAX
corruption.  Future work tracking should be filed as **M2-bug-4** with
the diagnostic spec in §6.
