# M2-bug-3 · parent rax=-9 after clone — investigation

**Date**: 2026-05-24
**Branch**: `worktree-agent-a1132d2412002fd5c`
**Build**: `just build` clean.
**Smoke**: `bash scripts/smoke-l1-l8.sh` → 46/46 PASS.
**Classification**: **PARTIAL FIX** · removes a misguided userspace
workaround that made things strictly worse, but the underlying kernel-
side `+2`-overshoot remains and the pthread_test fixture still cannot
complete end-to-end.  The bug is now isolated to a single kernel-level
issue that the existing PY7 build-time trace (`settings.cmake:40`) was
already wired up to investigate.

---

## 1 · What was already in place

| Unit       | What it did                                          | Status before this unit |
|------------|------------------------------------------------------|-------------------------|
| M2-bug-1   | Dedicated IPC buffer per cloned TCB                  | merged (PR #47)         |
| PY8        | sysno=56 manual-pop bypass (mirror of PY6 c3 path)   | merged (PR #46)         |
| M2-verify  | doc: pthread fixture parent resumes with rax=-9      | merged (PR #43)         |

PY8 (`src/lucas/fault_loop.c:190..202` before this PR) ran an
unconditional `popped_rip = *(uint64_t*)regs.rsp; regs.rsp += 8` on
sysno=56 returns, mirroring PY6's `c3`-byte heuristic.  The implicit
assumption was that the user-mode caller had pushed a return address
before the `syscall` instruction.

---

## 2 · Diagnostic instrumentation

Three `[m2-dbg]` prints added (now reverted in this PR):

```c
// threading.c · lucas_thread_clone return point
printf("[m2-dbg] thread_clone returning tid=%ld\n", (long)tid);

// handlers_proc.c · lucas_sys_clone return point
printf("[m2-dbg] sys_clone returning %ld\n", (long)result);

// fault_loop.c · gated on sysno==56, pre+post WriteRegisters
printf("[m2-dbg] sysno=56 pre-WriteRegisters: rip=0x%lx rax=0x%lx rsp=0x%lx rcx=0x%lx\n", …);
// + a TCB_ReadRegisters read-back to confirm the write landed:
printf("[m2-dbg] sysno=56 post-WriteRegisters: rip=0x%lx rax=0x%lx rsp=0x%lx rcx=0x%lx\n", …);
```

QEMU boot log captured as `/tmp/M2b3.log` (PY8 active, original code) and
`/tmp/M2b3-fix.log` (PY8 bypass removed for sysno=56).

---

## 3 · Finding 1 — PY8 manual-pop was *actively breaking* the fixture

With PY8 active (`/tmp/M2b3.log:41441..41447`):

```
[clone] thread create tid=1 shared_vspace=cap_6315 newsp=0x403040 tls=0x0 ipc_buf=0x7ffff1001000
[m2-dbg] thread_clone returning tid=1
[m2-dbg] sys_clone returning 1
[m2-dbg] sysno=56 pre-WriteRegisters:  rip=0x1 rax=0x1 rsp=0x10010f08 rcx=0x1
[m2-dbg] sysno=56 post-WriteRegisters: rip=0x1 rax=0x1 rsp=0x10010f08 rcx=0x1
[lucas] FAULT VMFault (slot=0) · faultIP=0x3 addr=0x3 ifetch=1 fsr=0x14
[lucas] FAULT VMFault (slot=0) · faultIP=0x5 addr=0x5 ifetch=1 fsr=0x14
… (walks rip=0x3, 0x5, 0x7, …, 0x81 — non-syscall fault cap exhausted)
[lucas] non-syscall fault cap reached (slot=0) · suspending client
[orch] sotBox pid=1 (slot=0) exited code=139
```

Pre-WriteRegisters already has `rip = 0x1`!  Trace path:

1. `lucas_dispatch_call` returns `1` (the new fake tid) — confirmed by
   the two diagnostics above.
2. `regs.rax = (uint64_t)ret;`  → rax = 1 (correct).
3. PY8 branch runs: `lucas_copy_from_client(rsp=0x10010f00, &popped, 8)`
   succeeds and reads `1` from the parent's stack.  This is the **argc**
   left on the stack by the loader for the `_start` entry point.
4. `regs.rip = popped_rip` → rip = 1.  `regs.rsp += 8` → 0x10010f08.

The pthread_test fixture (`src/test/lucas_pthread/pthread_test.S:43-71`)
issues the clone `syscall` directly from `_start`, with no `call`
ever pushed onto the stack.  So `[rsp]` holds the loader's argc word,
not a return address.  PY8's manual-pop turned a recoverable +2 RIP
overshoot into an unrecoverable jump to address 0x1.

This is the actual reason "PY8 merged but the bug persists" — PY8 made
the symptom strictly worse, hiding the real (more benign) kernel
behaviour underneath.

### Fix shipped in this PR

`src/lucas/fault_loop.c` · `else if (sysno == 56)` branch now falls
through to the standard `regs.rip += 2;` advance, with an explanatory
comment.  The PY6 `c3`-gated branch above remains intact, so libc-
wrapped clone (`syscall;ret` pattern with post-byte 0xc3) still gets
the manual-pop path when it would actually be safe.

---

## 4 · Finding 2 — the underlying kernel `+2`-overshoot persists

With the PY8 sysno=56 bypass removed (`/tmp/M2b3-fix.log:41469..41472`):

```
[m2-dbg] sysno=56 pre-WriteRegisters:  rip=0x400185 rax=0x1 rsp=0x10010f00 rcx=0x400185
[m2-dbg] sysno=56 post-WriteRegisters: rip=0x400185 rax=0x1 rsp=0x10010f00 rcx=0x400185
[lucas] FAULT VMFault (slot=0) · faultIP=0x400187 addr=0x34 ifetch=0 fsr=0x6
[lucas]   regs: rip=0x400187 rsp=0x10010f00 rbp=0x0 rax=0xfffffffffffffff7
[lucas]         rdi=0x90100 rsi=0x403040 rdx=0x0 rcx=0x400187
```

The read-back **immediately after** WriteRegisters reports the
expected `rip=0x400185`, `rax=1`, `rcx=0x400185` (mirror of rip per
fault_loop.c:222).  These are the canonical post-clone register values
the parent must see.

The very next fault snapshot shows the parent resumed at
`rip=0x400187` with `rax=-9` and `rcx=0x400187`.  Compared to the
correctly-written state:
- RIP advanced by exactly **+2** (0x400185 → 0x400187), landing
  mid-`test rax,rax` (3-byte opcode `48 85 c0` at 0x400185).
- RAX clobbered to -9 (0xfffffffffffffff7).
- RCX mirrors the bad RIP, suggesting sysret-style resume.

This matches the kernel-side iretq/sysretq pathology that PY2/PY6
worked around for the `syscall;ret` case via byte-0xc3 detection and
manual stack pop.  For the clone-return idiom (`syscall ; test ; jXX`)
there is no useful userspace workaround: the parent fall-through code
is not a function epilogue, so there is no return address to "pop into
RIP".  The only reliable repair lives inside the kernel: re-converging
iretq/sysretq onto the seL4_TCB_WriteRegisters-supplied RIP/RAX
without the trailing +2 advance.

PY7 (`settings.cmake:40 KernelLucasTrace`) is the existing build-time
hook for instrumenting this exact path from inside the kernel; it
currently filters on the Python text segment range
(`0x12000000..0x12200000`) and would need its range extended to cover
the pthread_test segment (`0x400000..0x500000`) to capture the
transition.  That work belongs to the kernel-trace unit (off-limits
to this batch per the worker contract).

---

## 5 · Cross-references

| Source                                                  | Lines              | Role |
|---------------------------------------------------------|--------------------|------|
| `src/lucas/threading.c`                                 | 132-271            | `lucas_thread_clone` (real-TCB allocation, IPC buffer mapping, WriteRegisters of child) |
| `src/lucas/handlers_proc.c`                             | 353-401            | `lucas_sys_clone` dispatcher → `lucas_thread_clone` |
| `src/lucas/fault_loop.c`                                | 150-208            | rax write, PY6 `c3` manual-ret, sysno=56 fall-through (this PR) |
| `src/lucas/fault_loop.c`                                | 222-230            | rcx/r11 mirror + WriteRegisters back |
| `src/test/lucas_pthread/pthread_test.S`                 | 43-71              | fixture's raw `syscall` at top-level (no preceding `call`) |
| `docs/M2-pthread-verification.md` §2 + §4·B             | 39-99, 149-170     | prior characterization of the +2 overshoot |
| `settings.cmake`                                        | 38-41              | `KernelLucasTrace` build-time toggle (range-gated kernel print) |

---

## 6 · Suggested follow-up

- **M2-bug-4 / PY7-extend**: widen `KernelLucasTrace`'s text-segment
  filter to also cover `0x400000..0x500000` (pthread_test's range) so
  the iretq/sysretq trace fires for the M2 fixture, confirming whether
  the kernel resumes via sysretq taking RIP from a stale RCX or via
  iretq with a corrupted IRET frame.  Without that trace the next
  layer of investigation cannot proceed without poking at the kernel.
- **Alternative**: have `lucas_thread_clone` (and any future
  WriteRegisters-then-Reply path) issue `seL4_TCB_Suspend(parent_tcb)`
  before the kernel-side WriteRegisters and `seL4_TCB_Resume` after
  Reply, in case the +2 is a race with an in-flight scheduling
  decision.  Cheap to try; if it works it gives us a usermode-only
  workaround.  Not attempted in this unit to keep the change minimal
  (one heuristic removal in fault_loop.c).

---

## 7 · Verdict

- PY8 (sysno=56 manual-pop) was **wrong for the pthread_test fixture**
  and is removed.  Other clone callers — libc-wrapped Python/busybox
  threads — go through the PY6 `c3` branch, which is unchanged.
- After the removal the parent's post-clone registers are correctly
  written via `seL4_TCB_WriteRegisters` (confirmed by read-back), so
  the userspace path through `lucas_thread_clone` is **now known good**.
- The pthread_test fixture **still does not complete** end-to-end:
  the kernel applies a `+2` to RIP and clobbers RAX between Reply and
  the user-mode resume of the parent thread.  Fixing that requires
  the off-limits kernel-trace + kernel-patch work.

Smoke remains 46/46.  No baseline regression.
