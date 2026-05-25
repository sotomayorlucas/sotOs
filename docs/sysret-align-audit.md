# SYSRET-ALIGN-AUDIT · Suspect A static analysis

**Date:** 2026-05-25
**Branch / tag:** `main` @ post-`v0.11.4-stack-1mib`
**Scope:** Pure static review of the LUCAS syscall-return path in
`src/lucas/fault_loop.c` and the kernel restore-user-context routines.
No code modification.
**Symptom under analysis:**
`VMFault faultIP=0x4 addr=0x4 ifetch=1 rsp=0x10100ec8` triggered after
Python 3.12 boots past `v0.11.4-stack-1mib` (the 1 MiB stack patch).
**Hypothesis tested:** Suspect A · LUCAS's manual-`ret` simulation pops
8 bytes off the client stack into RIP under a stack-misaligned condition
and lands on garbage (e.g. a 4-byte slot whose low half is `0x00000004`).

---

## 1 · TL;DR

Three concrete hazards in the LUCAS return path are plausible producers
of the `faultIP=0x4` symptom; one is the prime suspect, two are
secondary, and one frequently raised concern is **disproved** by
inspection.  Ranked by likelihood that they explain `faultIP=0x4 ifetch=1`:

1. **PRIME · Blind 8-byte pop from `regs.rsp` whenever `*(rip+2)==0xc3`
   (`fault_loop.c:226-238`).** The "manual-ret bypass" reads exactly 8
   bytes from the *user-mode* `regs.rsp` and writes that qword to
   `regs.rip`.  No sanity check on:
     - whether `regs.rsp` is qword-aligned (`rsp & 7 == 0`),
     - whether the popped value looks like a valid RIP (>= 64 KiB / in
       the user text range),
     - which `sysno` is in flight (heuristic fires on every Linux
       syscall whose next byte happens to be `c3`, not just
       `arch_prctl` 158).
   The observed `rsp=0x10100ec8` is qword-aligned, but the question is
   whether `[rsp]` actually contains a return address at *that* syscall
   site.  Any client code that issues `syscall` directly (e.g. musl
   inline asm without a preceding `call`) will have `[rsp] == argc` or
   another small integer, so a value of `0x4` at `[rsp]` is plausible
   when the program is mid-startup with a small integer on the stack.
   `0x4` < 64 KiB → trivially un-executable user mapping → exactly the
   observed `faultIP=0x4 addr=0x4 ifetch=1`.

2. **SECONDARY · Stale `regs.rsp` survives across `set_tid_address`-like
   syscalls (signals.c:419, fault_loop.c:230 share the field but never
   re-read between syscall and pop).** LUCAS reads regs once at fault
   entry (`fault_loop.c:159`) and writes them all back at
   `fault_loop.c:300`.  Between those points the only RSP mutators are
   `signals.c:384` (signal delivery, gated on `n_pending>0`) and the
   PY6 pop itself at line 233.  If a signal is delivered after a syscall
   reply was prepared but before WriteRegisters, the pop has already
   advanced `regs.rsp += 8` against the *pre-signal* stack, but the
   signal frame is built against `regs->rsp` *after* the pop — so the
   signal frame lives 8 bytes above where the user expects it.  Less
   likely a `faultIP=0x4` producer than (1), but a real desynchronisation
   risk worth recording.

3. **SECONDARY · The `c3`-peek heuristic uses
   `lucas_copy_from_client(rip_post, &post_byte, 1)`** (`fault_loop.c:224`).
   If `rip_post` straddles a page boundary that is currently unmapped
   (e.g. the `syscall` instruction was the last 2 bytes of a page),
   `read_rc != 0` and the pop is skipped — *good*.  But if the page is
   present and contains arbitrary code, `0xc3` will appear with
   probability ~1/256.  A `read(2)` system call whose return point in
   libc happens to have `c3` 2 bytes downstream (extremely common for
   libc wrappers that end with `ret`) triggers the pop on every read,
   not just `arch_prctl`.  This was the explicit design choice of "PY6
   generalize PY2" (see lines 201-221 of fault_loop.c), but it widens
   the blast radius dramatically.

4. **DISPROVED · `regs.rip += 2` cannot itself land on `0x4`.** The
   advance happens unconditionally at lines 254 (sysno==56) or 258
   (default).  For `rip+2 == 0x4` the syscall would have to be at
   `rip == 0x2`, which is impossible (you cannot execute at `0x2`
   without first faulting there, and the smoke fault path would log
   it).  Same logic for `rip += 2` after the pop fallback at line 237.
   Rule this out.

5. **DISPROVED (per session memory but verified here) · "sysret zeros
   RSP via `xor %rsp, %rsp`".** Verified in
   `external/kernel/include/arch/x86/arch/64/mode/fastpath/fastpath.h:249`
   and `external/kernel/src/arch/x86/64/c_traps.c:390`.  This `xor`
   runs *between* restoring the user's RSP into RCX (line 242 / 383)
   and the `sysretq` instruction.  The user's RSP is loaded from RCX
   by hardware on `sysretq`.  Kernel-side `xor %rsp,%rsp` only zeroes
   the *kernel* stack pointer to avoid leaking a kernel-virtual
   address to userspace; it has no effect on the user's RSP.  So this
   is **not** a source of misalignment.

**Recommendation:** Add three guards to `fault_loop.c:226-238` and one
to `fault_loop.c:224`; see §7.

---

## 2 · Manual-ret simulation review

### 2.1 Verbatim quote (`src/lucas/fault_loop.c:195-258`)

```c
        if (ret == LUCAS_EXEC_REPLY_RAW) {
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            return -3;
        }

        regs.rax = (uint64_t)ret;
        /* PY6 · generalize PY2 manual-ret simulation.
         * Some CPU/seL4 combos botch the post-syscall `ret`: instead of
         * popping RSP into RIP, the thread resumes with RIP just +2 above
         * the syscall (rax also corrupted).  PY2 worked around this for
         * sysno 158 (arch_prctl).  Investigation in
         * docs/python-entry2-mystery.md shows the same +2 magic pattern
         * appears downstream in Python at 0x120f018 · so the bug is not
         * arch_prctl-specific, it's tied to the `syscall;ret` byte
         * sequence itself.
         *
         * Heuristic: peek the instruction byte at rip_post (= regs.rip+2
         * in the standard model · that's where the `ret` would live).  If
         * it's `c3`, do the manual pop here and skip the user-mode `ret`.
         * If it's anything else (mov/lea/jmp/...), fall back to the
         * standard +2 advance · the next instruction is benign and runs
         * normally.
         *
         * This generalization keeps busybox happy (its libc wrappers also
         * use `syscall;ret`, but they apparently weren't hitting the +2
         * bug for unrelated reasons · TBD; if smoke regresses, this
         * heuristic is too coarse and we narrow further). */
        uint8_t post_byte = 0;
        uintptr_t rip_post = regs.rip + 2;
        int read_rc = lucas_copy_from_client(st, rip_post, &post_byte, 1);

        if (read_rc == 0 && post_byte == 0xc3) {
            /* syscall;ret pattern · pop the return addr from user stack
             * and jump there directly, bypassing the broken user `ret`. */
            uint64_t popped_rip = 0;
            if (lucas_copy_from_client(st, (uintptr_t)regs.rsp,
                                        &popped_rip, sizeof(popped_rip)) == 0) {
                regs.rip  = popped_rip;
                regs.rsp += 8;
            } else {
                /* Couldn't read the return slot · fall back to +2 so the
                 * fault loop stays healthy. */
                regs.rip += 2;
            }
        } else if (sysno == 56 /* SYS_clone */) {
            /* M2-bug-3: PY8 originally applied the manual-pop bypass here,
             * mirroring PY6's `c3` workaround.  Investigation in
             * docs/M2-bug-3-parent-rax-investigation.md showed that PY8 is
             * unsafe for fall-through clone callers: the pthread_test
             * fixture issues `syscall` at top-level without a preceding
             * `call`, so `[rsp]` holds `argc` (= 1), not a return address.
             * The bypass therefore set rip to 0x1 and the parent walked
             * into unmapped memory.
             *
             * Use the standard +2 advance · the next instruction
             * (`test %rax,%rax`) runs in user mode like any other
             * post-syscall fall-through.  For libc-wrapped clone where the
             * post-syscall byte IS 0xc3, the generic `c3` branch above
             * already handles the case.  Sysno=56 needs no special bypass. */
            regs.rip += 2;
        } else {
            /* Standard syscall advance · post-syscall instruction will
             * execute in user mode. */
            regs.rip += 2;
        }
```

### 2.2 Per-return-path table

| Path | Trigger | RSP advanced? | RIP set how? | Pop size |
|------|---------|---------------|--------------|----------|
| **A · c3-pop** | `rip+2` byte is `0xc3` AND `copy_from_client(rip+2,1)` succeeds AND `copy_from_client(rsp,8)` succeeds | yes, `+= 8` | from `*(uint64_t *)rsp` | 8 bytes |
| **B · c3-fallback** | `rip+2` byte is `0xc3` but the stack read fails | no | `+= 2` | n/a |
| **C · clone(56) fallthrough** | sysno==56 AND `rip+2` not `0xc3` | no | `+= 2` | n/a |
| **D · default advance** | everything else | no | `+= 2` | n/a |

### 2.3 Historical sysno coverage

Per the PY6 comment block (lines 201-221) and `docs/M2-bug-3-parent-rax-investigation.md`:

- **PY2 (original)** narrowed the manual-ret to `sysno == 158` (arch_prctl) only.
- **PY6 (current)** *removed* the sysno gate · the heuristic now fires on **any** syscall whose `rip+2` byte is `0xc3`.
- **PY8** added a `sysno==56` bypass that proved unsafe and was reverted (lines 239-254 retain the post-mortem comment).

So path **A** is reachable for any libc wrapper that ends `... syscall; ret ;`, which is virtually every musl/glibc syscall-2-arg trampoline.

### 2.4 Hazard candidate evaluation

**H1 · 8-byte pop on a 4-byte-aligned slot:** `sizeof(popped_rip) == 8`,
so the helper reads 8 contiguous bytes from `regs.rsp`.  On x86_64 the
ABI requires the call-site RSP to be `(rsp % 16) == 8` *before* the
call (`call` then pushes the 8-byte return address, leaving the callee
with `rsp % 16 == 0`).  In the syscall world this is irrelevant — the
`syscall` instruction does **not** push to the user stack.  However, if
the user code reached the syscall via a path that left RSP only 4-byte
aligned (extremely unusual on x86_64 but possible in hand-rolled asm),
then `*(uint64_t *)rsp` straddles two 4-byte slots and would compose a
qword from one slot's high 4 bytes + the next slot's low 4 bytes.
**No alignment check in the code path**, so this hazard is live in
principle, but unlikely to be the proximate cause of `addr=0x4`
because the observed RSP `0x10100ec8` is `0` mod 8.

**H2 · false-positive `0xc3` peek on a non-arch_prctl syscall:** Live
and untracked.  The PY6 comment explicitly acknowledges this risk
("if smoke regresses, this heuristic is too coarse and we narrow
further").  Any musl/glibc syscall wrapper that ends with `syscall; ret`
will match.  Worse, *non-wrapper* code can match too — for example a
JIT'd Python bytecode pad where the byte at the same offset happens to
be `0xc3` (`ret`) or part of a multi-byte instruction encoded with
`c3` in its second byte.

**H3 · `regs.rsp += 8` advancing past meaningful data:** Identical in
shape to H2's PY8 failure mode (the M2-bug-3 investigation).  If
`[rsp]` is *not* a return address (e.g. the user issued `syscall` at
top level, or after a `push` without an intervening `call`), then both
RIP and RSP are corrupted: RIP jumps to garbage, RSP loses 8 bytes of
real data.  This is the prime suspect: `[rsp]` contained the value
`0x0000000000000004` (perhaps `argc=4` from `main(argc,argv)`, or a
small integer pushed for stack alignment), the pop loaded
`regs.rip = 0x4`, and the kernel restored the user thread to RIP=0x4
on the next sysretq → VMFault ifetch=1 at addr=0x4.

---

## 3 · sysret vs iretq path

### 3.1 Two restore paths in the kernel

| Path | File | Symbol | When |
|------|------|--------|------|
| Fast | `external/kernel/include/arch/x86/arch/64/mode/fastpath/fastpath.h:124-264` | `fastpath_restore` | Inlined into the fastpath reply; same thread continues running, returns via `SYSEXITQ` (sysenter build) or `sysretq` (syscall build). |
| Slow | `external/kernel/src/arch/x86/64/c_traps.c:213-502` | `restore_user_context` | Called from the slow IPC path, fault handlers, scheduler context switches, and any return where the fastpath conditions did not hold. |

`restore_user_context` itself branches between **sysretq** (line 393,
when `Error == -1`, i.e. coming back from a syscall) and **iretq** (line
489, when `Error != -1`, i.e. coming back from an interrupt or fault).

### 3.2 The `xor %rsp, %rsp` finding

Per session memory: "sysret path zeros RSP via `xor %rsp, %rsp`".
Verified at:

- `fastpath.h:249` — `"xor %%rsp, %%rsp\n"` between the user RSP being
  loaded into RCX (via `popq %%rcx` at line 242) and the `sysretq`
  instruction at line 252.
- `c_traps.c:390` — identical pattern.

**What this does:** clears the *kernel* stack pointer so that no stale
kernel-virtual address is observable in `%rsp` when sysretq returns to
user mode.  The user's actual RSP is restored by hardware from RCX
(SYSEXITQ form) or by the kernel pre-loading it (the `popq %%rcx` at
line 242 loaded the user RSP into RCX as the sysretq operand convention
inside seL4).

**Impact on alignment:** none.  The user RSP value used post-sysretq
is whatever the TCB had in `registers[RSP]` at the moment of restore,
which in our case is the value LUCAS wrote via `seL4_TCB_WriteRegisters`
(`fault_loop.c:300`).

### 3.3 The `popq %%rcx` finding

`fastpath.h:242` and `c_traps.c:383` both do `popq %%rcx` to load the
user's RSP into RCX before sysretq.  Sysret on x86_64 loads RIP from
RCX, **not** RSP — so this load is naming-misleading but functionally
correct: the assembler pops a value off the *kernel* TCB-tail stack
that was pre-loaded with the user's RSP via the `movq` at line
171/222/361 (kernel computes its register save area's address and
pops the user-context fields out of it).  RSP for the user is restored
by hardware from a separate slot in the same TCB array.

### 3.4 iretq path

`c_traps.c:435-489` builds an interrupt-return frame in
`x64KSIRQStack[1..5]` (NextIP, CS, FLAGS, RSP, SS) populated at lines
410-414 *before* the asm block.  The user's RSP comes from
`getRegister(cur_thread, RSP)` (line 413) — i.e. directly from the TCB,
which is exactly what LUCAS wrote.  **Confirmed:** iretq path restores
RSP from the TCB.

### 3.5 Which path does `seL4_Reply` use?

The fastpath conditions in `fastpath_restore` (fastpath.h:117-122) gate
on `msgInfo` shape only; LUCAS's `seL4_MessageInfo_new(0,0,0,0)` reply
(`fault_loop.c:317`) satisfies them.  HOWEVER, two factors push us off
the fastpath onto `restore_user_context`:

1. The caller is the orchestrator thread, **not** the client.  The
   reply target is a different TCB.  When you `seL4_TCB_WriteRegisters`
   on a non-current TCB, `Mode_postModifyRegisters` runs (see
   `external/kernel/src/arch/x86/64/kernel/thread.c:65-73`):

   ```c
   void Mode_postModifyRegisters(tcb_t *tptr) {
       /* Setting Error to 0 will force a return by the interrupt path,
        * which does a full restore. Unless we're the current thread,
        * in which case we still have to go back out via a sysret */
       if (tptr != NODE_STATE(ksCurThread)) {
           setRegister(tptr, Error, 0);
       }
   }
   ```

   This **forces** the client's next return to go through
   `restore_user_context` and take the **iretq** branch (Error == 0,
   not -1, fails the syscall-return predicate at c_traps.c:267).

2. Therefore: LUCAS-replied threads come back via **iretq**, not
   sysretq, and the iretq path explicitly restores RSP from the TCB
   (c_traps.c:413).

**Consequence for Suspect A:** the broken RIP that LUCAS writes via
WriteRegisters (path A of §2.2) is exactly what the client executes on
the next iretq.  No additional kernel-side translation could "fix" a
bogus popped RIP.

---

## 4 · WriteRegisters → seL4_Reply interaction

### 4.1 The sequence (fault_loop.c:300-317)

```c
err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                               18, &regs);
/* ... optional trace ... */
seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
```

`count = 18` writes `rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi,
rbp, r8, r9, r10, r11, r12, r13, r14, r15` (per
`external/kernel/libsel4/sel4_arch_include/x86_64/sel4/sel4_arch/types.h:16-20`).
`fs_base` and `gs_base` are deliberately skipped (comment lines 282-286).

### 4.2 Does the kernel use LUCAS's regs.rsp?

**Yes.**  Two pieces of evidence:

1. `Mode_postModifyRegisters` clears `Error = 0` (thread.c:71), forcing
   the next return via the iretq path (c_traps.c:404-489).
2. The iretq asm pulls RSP from `cur_thread->tcbArch.tcbContext.registers[RSP]`
   (set by the WriteRegisters call) and pushes it into the
   iret frame at `irqstack[4]` (c_traps.c:413).

So whatever `regs.rsp` LUCAS writes is what the user sees on resume —
no kernel-side rewrite.  This validates the model: if LUCAS pops the
wrong qword and writes `regs.rip = 0x4`, the user thread will execute
at 0x4 → faultIP=0x4 ifetch=1 (exactly the symptom).

### 4.3 RIP/RSP desynchronisation audit

Search for paths that modify exactly one of `{regs.rip, regs.rsp}` in
`fault_loop.c`:

| Location | Modifies RIP | Modifies RSP | Symmetric? |
|----------|--------------|--------------|------------|
| `fault_loop.c:232-233` (c3 pop success) | yes (popped) | yes (`+= 8`) | yes |
| `fault_loop.c:237` (c3 pop failure) | yes (`+= 2`) | no | **no** — RIP advances 2 bytes past syscall, RSP stays at the same address that was *supposed* to be popped.  The next syscall will see the same `[rsp]` again. Considered acceptable because the next instruction is the user's `ret` and the user-mode `ret` will pop properly. |
| `fault_loop.c:254` (clone-56 fallthrough) | yes (`+= 2`) | no | yes (intentional · M2-bug-3) |
| `fault_loop.c:258` (default) | yes (`+= 2`) | no | yes |
| `signals.c:383-384` (deliver) | yes (handler entry) | yes (handler RSP) | yes |
| `signals.c:443-444` (rt_sigreturn restore) | yes (saved RIP) | yes (saved RSP) | yes |
| `threading.c:274-277` (clone child) | yes | yes (newsp) | yes |

Only fault_loop.c:237 is structurally asymmetric, but it is safe by
construction: a `+2 RIP` advance with no `+8 RSP` advance is the
default sysret semantics anyway (syscall doesn't push to user stack),
so the user's `ret` then pops as normal.

---

## 5 · Handler audit · who touches RSP

`grep -n "regs\.rsp\|regs->rsp" src/lucas/`:

| File:line | Function | Action | Pairing |
|-----------|----------|--------|---------|
| `fault_loop.c:230` | `lucas_handle_one_fault` | reads `[regs.rsp]` for c3-pop | sets RIP & advances RSP together |
| `fault_loop.c:233` | `lucas_handle_one_fault` | `regs.rsp += 8` after successful pop | paired with RIP overwrite |
| `fault_loop.c:339` | non-syscall fault diag | read-only (printf) | n/a |
| `threading.c:277` | `lucas_clone_thread` | sets new child's RSP to `newsp` | paired with `p_regs.rip = rip+2` (line 274) |
| `signals.c:302` | `lucas_signals_try_deliver` | reads `regs->rsp` for base_sp | n/a (read-only here) |
| `signals.c:342` | `lucas_signals_try_deliver` | snapshots `regs->rsp` into frame | paired |
| `signals.c:384` | `lucas_signals_try_deliver` | sets handler RSP | paired with RIP (line 383) |
| `signals.c:397` | logging | read-only | n/a |
| `signals.c:419` | `lucas_signals_rt_sigreturn` | reads `regs->rsp` for frame scan | read-only here |
| `signals.c:438` | logging | read-only | n/a |
| `signals.c:444` | `lucas_signals_rt_sigreturn` | restores RSP from frame | paired with RIP (line 443) |
| `signals.c:467` | logging | read-only | n/a |

**Net result:** every write of `regs.rsp` in LUCAS is paired with a
corresponding RIP write.  No latent asymmetry beyond what is documented.

---

## 6 · `rip += 2` quirk

The `+ 2` advances at `fault_loop.c:237, 254, 258` correspond to the
2-byte encoding of the x86_64 `syscall` instruction (`0F 05`).  When
the kernel delivers an UnknownSyscall fault, MR[FaultIP] is the address
of the `syscall` opcode itself; the user expects to resume at
FaultIP+2 (the next instruction).

**Could `rip+2 == 0x4`?**  Only if `rip == 0x2`, which is impossible
on a normally-mapped user binary: the user could not have executed
`syscall` at address `0x2` without first faulting on the fetch of
those bytes.  Even a hand-crafted attempt would require mapping a page
at virtual address 0 with `syscall` at offset 2, which is forbidden in
the LUCAS spawn path (lowest user mapping is the ELF text segment).

So **the `+2` advance cannot itself produce `faultIP=0x4`**.  Only the
qword pop at line 232 can.

---

## 7 · Hardening recommendations

Listed concretely with file:line and rationale.  None implemented in
this audit (docs-only scope).

1. **`fault_loop.c:230` · gate the pop on RSP qword alignment.**
   ```c
   if ((regs.rsp & 0x7) != 0) {
       printf("[lucas] PY6 pop skip · rsp=0x%lx misaligned sysno=%u rip=0x%lx\n",
              (unsigned long)regs.rsp, sysno, (unsigned long)regs.rip);
       regs.rip += 2;
   } else if (lucas_copy_from_client(st, (uintptr_t)regs.rsp,
                                      &popped_rip, sizeof(popped_rip)) == 0) {
       ...
   }
   ```
   Catches H1 deterministically.

2. **`fault_loop.c:232` · validate popped RIP plausibility.**
   ```c
   if (popped_rip < 0x10000 ||
       popped_rip >= 0x00007fffffffffffULL) {
       printf("[lucas] PY6 pop reject · popped_rip=0x%lx implausible sysno=%u rsp=0x%lx\n",
              (unsigned long)popped_rip, sysno, (unsigned long)regs.rsp);
       regs.rip += 2;
   } else {
       regs.rip  = popped_rip;
       regs.rsp += 8;
   }
   ```
   Catches the prime hazard (H3): any popped value under 64 KiB or
   above the canonical user-mode ceiling is reported and skipped.

3. **`fault_loop.c:226` · re-narrow the heuristic to a sysno allow-list.**
   ```c
   static int is_pop_eligible_sysno(unsigned int sysno) {
       /* Empirically observed to need the bypass: arch_prctl (158)
        * and the set_tid_address smear path (218). Add as needed. */
       return sysno == 158 || sysno == 218;
   }
   if (read_rc == 0 && post_byte == 0xc3 && is_pop_eligible_sysno(sysno)) { ... }
   ```
   Reduces H2's blast radius from "every syscall ending in
   `syscall; ret`" to "syscalls historically known to need the bypass."
   PY6's stated tolerance for narrowing is in the comment block: "if
   smoke regresses, this heuristic is too coarse and we narrow further."

4. **`fault_loop.c:224` · also peek the *previous* byte to confirm
   the syscall opcode.**
   ```c
   uint8_t pre_byte = 0;
   lucas_copy_from_client(st, regs.rip, &pre_byte, 1);
   uint8_t pre_byte2 = 0;
   lucas_copy_from_client(st, regs.rip + 1, &pre_byte2, 1);
   /* Require RIP to point at `0F 05` so we're certain this is the
    * `syscall;ret` pattern, not a stale fault re-delivery whose
    * MR[FaultIP] is no longer the original syscall site. */
   if (pre_byte == 0x0F && pre_byte2 == 0x05 && post_byte == 0xc3) { ... }
   ```
   Eliminates the corner case where `regs.rip` does not actually point
   at a `syscall` instruction (e.g. after signal delivery or a stale
   re-delivery class not caught by the FaultIP==0 and sysno>1024
   guards in lines 138-155).

5. **`fault_loop.c:237` · log the c3-pop fallback.**  Currently the
   fall-through `regs.rip += 2` branch is silent; if H1/H3 ever triggers
   in production the logs will show no evidence of why the bypass was
   skipped.  Add a one-line printf gated on a `CONFIG_LUCAS_TRACE_RET`
   flag so the bypass decisions are observable without flooding the
   default-config boot.

6. **Optional / defence-in-depth · `fault_loop.c:300` · post-write
   readback assert on `regs.rip`.**  The existing
   `LUCAS_TRACE_RAX_READBACK` gate at lines 304-315 reads back rax/rip
   after WriteRegisters.  Extend that gate (or add a sibling
   `LUCAS_ASSERT_RIP_PLAUSIBLE`) to assert `rb.rip > 0x10000` and
   suspend the client with a clean log line if not.  Cheaper than
   reproducing the `faultIP=0x4` bug.

---

## 8 · Verdict

**Suspect A is plausible and has at least one specific, code-visible
mechanism** (the unconditional 8-byte pop in `fault_loop.c:230-233`).
The pop has no RSP-alignment guard, no popped-RIP sanity check, and no
sysno gate.  An x86_64 client whose `[rsp]` happens to hold a small
positive integer (such as `argc`, a loop counter, or a small struct
size) at the moment the heuristic fires will land at that integer as
its next RIP — yielding precisely the observed
`faultIP=0x<small> addr=0x<small> ifetch=1` symptom shape.

The sibling unit covering "NULL struct + offset call" (Suspect B) and
this unit are complementary; both should be checked against the same
boot log before either is treated as root-caused.

Recommended next step: implement hardening #1 + #2 from §7 (RSP
alignment guard + popped-RIP sanity) under a feature flag (e.g.
`CONFIG_LUCAS_PY6_SANE`), rerun the post-`v0.11.4-stack-1mib` Python
boot, and observe whether the `faultIP=0x4` symptom is replaced by a
`[lucas] PY6 pop reject` log line.  If it is, Suspect A is confirmed
and the next investigation is *why* the heuristic fired on a syscall
where `[rsp]` was not a return address.
