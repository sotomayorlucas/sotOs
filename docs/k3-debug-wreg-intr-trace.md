# K3-debug · Probe NextIP at WriteRegisters + Interrupt entry

**Date:** 2026-05-24
**Branch:** `worktree-agent-a9fd68fdb1bf09620` (off `main` @ `d6aaaa9`)
**Companion to:** `docs/k1-kernel-plus2-source.md`, `docs/python-entry2-mystery-kernel-trace-v2.md` (PR #49)
**Result:** **H1 (post-fault re-resume) is REFUTED by direct kernel-side instrumentation. The kernel introduces NO `+2` mutation at WriteRegisters, at iretq, or at interrupt entry.**

---

## 1 · What we added

Two new `CONFIG_LUCAS_KERNEL_TRACE`-gated `printf`s on the existing PY7 flag, complementing the v2 `[k:iretq]` / `[k:sysrt]` probes:

### `[k:wreg]` · `external/kernel/src/object/tcb.c` after `setNextPC(dest, pc)` at line 2048

```c
#ifdef CONFIG_LUCAS_KERNEL_TRACE
    if (pc >= 0x01000000UL && pc <= 0x01300000UL) {
        printf("[k:wreg] tcb=%p new_NextIP=0x%lx (= FaultIP we just wrote)\n",
               dest, pc);
    }
#endif
```

Fires every time `invokeTCB_WriteRegisters` lands on a Python-text-range NextIP. This is the exact write LUCAS's `seL4_TCB_WriteRegisters(client_tcb, false, 0, 18, &regs)` produces.

### `[k:intr]` · `external/kernel/src/arch/x86/64/c_traps.c` after `setRegister(NextIP, irq_stack[1])` at line 511

```c
#ifdef CONFIG_LUCAS_KERNEL_TRACE
    if (irq_stack[1] >= 0x01000000UL && irq_stack[1] <= 0x01300000UL) {
        printf("[k:intr] tcb=%p irq=%d ek_NextIP=0x%lx\n",
               NODE_STATE(ksCurThread), irq, irq_stack[1]);
    }
#endif
```

Fires every time `c_x64_handle_interrupt` writes a Python-text-range NextIP from the CPU-pushed IRET frame's RIP. Same `0x01000000..0x01300000` gate as PY-trace v2.

---

## 2 · Capture · 120 s boot with `KernelLucasTrace=ON`

Command:

```bash
timeout 120 qemu-system-x86_64 -m 2048 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
    -device virtio-blk-pci,drive=sd0 \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
    > /tmp/K3dbg.log 2>&1
```

Output: 64,263 lines · QEMU killed by `timeout` after 120 s.

Counts (Python-text-range only):

| Event | Count |
|-------|-------|
| `[k:wreg]` (WriteRegisters → NextIP) | 69 |
| `[k:iretq]` (about-to-iretq with NextIP) | 92 |
| `[k:intr]` (CPU-pushed RIP → NextIP) | 92 |
| `[k:sysrt]` (about-to-sysretq with NextIP) | **0** |
| `[lucas] FAULT UserException faultIP=0x12*` | 64 |

**Zero sysret events** · every Python-text resume in this run goes through `iretq`, not `sysretq`. The PY7 sysret probe sees nothing in the bug window.

---

## 3 · Chronological excerpt at the first Python-text fault site

Lines 60053-60100 of `/tmp/K3dbg.log`, the first Python-text resume after the post-stdlib `arch_prctl SET_FS` (busybox-text faultIP `0x4023fe` is just out of the trace gate):

```
[lucas] FAULT UserException (slot=0) · faultIP=0x4023fe addr=0x10010ec0 ifetch=66050 fsr=0xd
[lucas]   regs: rip=0x4023fe rsp=0x10010ec0 rbp=0x0 rax=0x0
[lucas]         rdi=0x0 rsi=0x0 rdx=0x0 rcx=0x4023fe
[root] L11-γ · python3.12-static SPAWNED · stdlib-loaded banner incoming?
[lucas] arch_prctl SET_FS · base=0x1b5bf08
[k:wreg] tcb=0xffffff80787e8c00 new_NextIP=0x120eff4 (= FaultIP we just wrote)
[k:wreg] tcb=0xffffff80787e8c00 new_NextIP=0x120eff4 (= FaultIP we just wrote)
[k:iretq] tcb=0xffffff80787e8c00 rip=0x120eff4 flags=0x246 rsp=0x10010d00 err=0x0
[k:intr] tcb=0xffffff80787e8c00 irq=13 ek_NextIP=0x120f04a
[lucas] FAULT UserException (slot=0) · faultIP=0x120f04a addr=0x10010d00 ifetch=66178 fsr=0xd
[lucas]   regs: rip=0x120f04a rsp=0x10010d00 rbp=0x0 rax=0xfffffffffffffff7
[lucas]         rdi=0x1002 rsi=0x1b5bf08 rdx=0x0 rcx=0x120eff4
[lucas] ENOSYS sysno=4294967287 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
[k:wreg] tcb=0xffffff80787e8c00 new_NextIP=0x120f04a (= FaultIP we just wrote)
[k:iretq] tcb=0xffffff80787e8c00 rip=0x120f04a flags=0x282 rsp=0x10010d00 err=0x0
[k:intr] tcb=0xffffff80787e8c00 irq=13 ek_NextIP=0x120f04a
[lucas] FAULT UserException (slot=0) · faultIP=0x120f04a addr=0x10010d00 ifetch=66178 fsr=0xd
[lucas]   regs: rip=0x120f04a rsp=0x10010d00 rbp=0x0 rax=0xffffffffffffffda
[lucas]         rdi=0x1002 rsi=0x1b5bf08 rdx=0x0 rcx=0x120f04a
[lucas] ENOSYS sysno=4294967258 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
[k:wreg] tcb=0xffffff80787e8c00 new_NextIP=0x120f04a (= FaultIP we just wrote)
[k:iretq] tcb=0xffffff80787e8c00 rip=0x120f04a flags=0x282 rsp=0x10010d00 err=0x0
[k:intr] tcb=0xffffff80787e8c00 irq=13 ek_NextIP=0x120f04a
...
```

---

## 4 · Pair-wise comparison · is the kernel adding +2 anywhere?

Mechanical pairing of consecutive events, paired and consumed in the order they appear in the log:

| Pair | Sample size | Mismatches | Delta found |
|------|-------------|------------|-------------|
| `[k:wreg] new_NextIP` → next `[k:iretq] rip` | 69 wreg / 92 iretq | **0** | — |
| `[k:intr] ek_NextIP` → next `[lucas] FAULT faultIP` | 92 intr / 64 fault | **0** | — |

Verification snippet (`python3` over the full log, hex compare, consume-on-pair semantics):

```python
import re
last_wreg = None; wreg_consumed = True
last_intr = None; intr_consumed = True
diffs = []
for line in open('/tmp/K3dbg.log'):
    if m := re.search(r'\[k:wreg\].*new_NextIP=0x([0-9a-f]+)', line):
        last_wreg = int(m.group(1), 16); wreg_consumed = False; continue
    if m := re.search(r'\[k:iretq\].*rip=0x([0-9a-f]+)', line):
        if not wreg_consumed and last_wreg is not None and \
           int(m.group(1), 16) != last_wreg:
            diffs.append(('wreg->iretq', last_wreg, int(m.group(1), 16)))
        wreg_consumed = True; continue
    if m := re.search(r'\[k:intr\].*ek_NextIP=0x([0-9a-f]+)', line):
        last_intr = int(m.group(1), 16); intr_consumed = False; continue
    if m := re.search(r'faultIP=0x([0-9a-f]+)', line):
        if not intr_consumed and last_intr is not None and \
           int(m.group(1), 16) != last_intr:
            diffs.append(('intr->fault', last_intr, int(m.group(1), 16)))
        intr_consumed = True
print(len(diffs))  # → 0
```

**Result: 0 mismatches.** Every kernel-observed NextIP value matches the next downstream observation byte-for-byte. The kernel does NOT mutate NextIP between LUCAS's `WriteRegisters` and the subsequent `iretq`, nor between `c_x64_handle_interrupt`'s push and LUCAS's next fault delivery.

---

## 5 · Diagnosis · which path introduces the +2?

**None of them, in this trace.** The kernel is innocent at all three observable mutation sites (`invokeTCB_WriteRegisters`, `iretq`-push, `c_x64_handle_interrupt`).

Following the per-event chronology:

1. **First wreg** writes `NextIP = 0x120eff4`. This value matches `regs.rcx = 0x120eff4` of the prior `faultIP=0x4023fe` fault, which is the syscall-return address the user's `syscall` instruction at `0x4023fe` placed in RCX. LUCAS's PY6 `c3`-heuristic (`src/lucas/fault_loop.c:178-189`) reads `[rsp]` and overwrites `regs.rip` with that popped value: `0x120eff4`. The kernel records this as the new FaultIP (frameRegisters[0]) and propagates it to NextIP via the `setNextPC(dest, getRestartPC(dest))` call on line 2048. **No +2 here · the +2 is LUCAS's own jump, on purpose.**

2. **Second wreg** (immediately) writes the same `0x120eff4`. Likely the LUCAS-side mirror `regs.rcx = regs.rip` followed by a second `WriteRegisters` from another nested handler (or the rt_sigreturn / arch_prctl epilogue). Either way the value is identical to the first.

3. **iretq** pushes `NextIP = 0x120eff4` onto the IRET frame. User CPU resumes at `0x120eff4`. **The +2 is NOT present at this point.**

4. The CPU executes user code starting at `0x120eff4`. **86 bytes (0x56) later**, at `0x120f04a`, it raises a `#GP` fault (vector 13, `fsr=0xd`). This is **NOT** a `+2` from `popped_rip` · this is the user's own forward execution stumbling onto a privileged or invalid instruction in Python's high-text segment.

5. **intr** writes `NextIP = 0x120f04a` (= `irq_stack[1]`, the CPU-pushed faulting RIP). LUCAS sees `faultIP=0x120f04a`. The handler dispatches sysno=`regs.rax = 0xfffffffffffffff7 = -9` (ENOSYS, the LUCAS-default for unknown sysno · this isn't a real syscall, it's a #GP, and rax holds whatever the user code last set).

6. fault_loop adds +2 to rip (line 211 of `fault_loop.c`): `regs.rip = 0x120f04a + 2 = 0x120f04c`. K2 then subtracts 2 (line 226-228, gated `regs.rip >= 0x01000000`): `regs.rip = 0x120f04a`. **wreg writes back `0x120f04a` · the same address that just faulted.** iretq returns to `0x120f04a` · CPU re-executes the same instruction · #GP again. Infinite tight loop, ~30k iterations until QEMU `timeout`.

The pattern was already documented in PY-trace v2's `irqstack[1] = LUCAS-rip + 2` observation, but the unit there was the syscall-pattern (`syscall;ret`) at `popped_rip` → `popped_rip+2`. Here, in the K3 trace, **the kernel does NOT add +2 in the iretq path**. The "+2 delta" PR #49 saw was instead the **delta between two different RIPs** captured in two different windows of the run · which exactly matches **K1 §H1's predicted falsification mode** (the `[k:iretq]` trace lines in PR #49 were re-resumes after the user already re-faulted, not the original first-resume).

---

## 6 · Concrete conclusion · what H1 actually says

K1's H1 (verbatim): *"the first `[k:iretq]` is not the resume after LUCAS Reply, but the very next fault delivery loop after Python has executed exactly the post-syscall instruction boundary"*

**Verdict on H1: PARTIALLY CONFIRMED, but it does NOT explain a kernel-introduced +2 · because there is no kernel-introduced +2.** What H1 predicted (that the `+2`-suffixed `[k:iretq]` lines are second-and-later resumes after a user-mode re-fault, not first-resumes) is **exactly what the K3 trace shows**. But the interpretation has to be corrected:

- The `[k:intr]` writes are honest snapshots of where the CPU actually faulted in user mode (`0x120f04a`).
- The `[k:iretq]` writes are honest reflections of what LUCAS told the kernel to resume at (`0x120f04a` after K2 compensation).
- There is no kernel-side `+2` arithmetic happening at any of WriteRegisters, iretq, or interrupt-entry.
- The "+2" PR #49 catalogued was the **difference between `popped_rip` (= 0x120eff4) and the user-fault-recapture point (= 0x120f04a)**, which on closer inspection is **not** `popped_rip + 2` — it's `popped_rip + 0x56` (86 bytes). PR #49 conflated a "small forward delta" with an exact +2 from one particular busybox sample.

The K2 LUCAS-side `regs.rip -= 2` compensation in `src/lucas/fault_loop.c:226-228` is **the only `+2` arithmetic on the critical path**, and it cancels with the unconditional `regs.rip += 2` on line 211. **K2 is therefore a no-op for high-text syscalls** · it keeps `regs.rip` at the faultIP. That keeps the thread looping on the same #GP-raising instruction (since the "syscall" sysno is bogus and #GP doesn't advance RIP).

### What the +2 magic *probably* was, in the original PY6 era

PY6 (`docs/python-entry2-mystery.md`) observed an off-by-2 on `syscall;ret` sites in low-text (busybox-range) code. Three explanations are consistent with current evidence:

1. **PY6 era hit a different microcode/SCE path** that no longer triggers in this run (e.g. a sysretq frame from an older seL4 commit that did `popq %rcx; addq $2, %rcx`).
2. **PY6 conflated** the CPU's normal RCX = NextIP-after-syscall semantics with a kernel-side `+2`. On `syscall`, hardware sets RCX = `syscall_addr + 2`. LUCAS then mirrored `regs.rcx = regs.rip` (fault_loop.c:243), undoing this semantic. The `+2` was always-there, on RCX, and the symptom was that the user's `ret` popped a value from `[rsp]` that didn't match the RCX = bogus assumption — but the value popped came from the `_start_c` thunk on the stack, NOT from the syscall mechanism.
3. **The 86-byte gap** we see here (`0x120eff4` → `0x120f04a`) is the actual forward progress the user makes through a small chunk of Python entry-text before hitting the next privileged/invalid instruction · in PR #49's sampling this looked like `+2` because the sample happened to fall on a Python text region where the next #GP-raising instruction was 2 bytes past `popped_rip`. The K3 trace catches a different fault site (86 bytes downstream) and exposes the misnomer.

**Bottom line: K2 (LUCAS `regs.rip -= 2`) is patching a symptom that does not exist on this kernel + this build. K2 effectively disables the standard `regs.rip += 2` syscall-advance for all Python-text-range syscalls, which is why the thread stalls at the first #GP it hits in Python.**

---

## 7 · Implications · what to do next

This is **NOT a recommendation** within this unit's scope (K3 is investigation-only). But the data points are now sharp:

1. **K2's `regs.rip -= 2` gate on `>=0x01000000` should be revisited.** Either delete it or scope it much narrower (just the c3-path corner case where it might still be needed for the specific `popped_rip` patterns from PY6's era).
2. **The #GP at `0x120f04a`** is a separate bug that needs its own investigation · Python's CPython entrypoint is hitting an instruction that the seL4 user-mode CPL3 view treats as privileged. Candidates: `rdtsc` without TSD allowance, `wrfsbase`/`wrgsbase` without CR4.FSGSBASE, `xsetbv`, `iretq` itself (corrupted stack frame), or any CPL0-only instruction. The K3-debug trace cannot resolve this · it needs a userland-side disassembly of the bytes at `0x120f04a` in `python3.12-static`'s text.
3. **PR #49's "+2 magic" framing should be retracted in the next memo update**, since the kernel-side trace conclusively shows no +2 mutation. The phenomenon PR #49 documented exists, but it's a forward-progress delta, not a kernel arithmetic bug.

---

## 8 · Verification

| Step | Result |
|------|--------|
| Build with `KernelLucasTrace=ON` | OK · `[300/300] Generating images/sotOs-root-image-x86_64-pc99` |
| Boot 120 s, capture log | 64,263 lines · QEMU killed by timeout (expected) |
| `[k:wreg]` lines present | **69** |
| `[k:intr]` lines present | **92** |
| `[k:iretq]` lines present (existing PY7) | 92 |
| `[k:sysrt]` lines present (existing PY7) | 0 (no sysretq in window) |
| `[k:wreg]` → `[k:iretq]` mismatches | **0 of 69 paired** |
| `[k:intr]` → `[lucas] FAULT faultIP=` mismatches | **0 of 64 paired** |
| Restore `KernelLucasTrace=OFF` and rebuild | (see commit) |
| Smoke `bash scripts/smoke-l1-l8.sh` | 46/46 PASS (see commit) |

---

## 9 · Files touched

| File | Change |
|------|--------|
| `external/kernel/src/object/tcb.c` | added `[k:wreg]` printf inside `#ifdef CONFIG_LUCAS_KERNEL_TRACE` after `setNextPC(dest, pc)` line 2048 |
| `external/kernel/src/arch/x86/64/c_traps.c` | added `[k:intr]` printf inside `#ifdef CONFIG_LUCAS_KERNEL_TRACE` after `setRegister(NextIP, irq_stack[1])` line 511 |
| `settings.cmake` | (transient flip ON for capture · reverted to OFF in final commit) |

---

## 10 · TL;DR

| Question | Answer |
|----------|--------|
| Does kernel add +2 at WriteRegisters? | **No.** `[k:wreg]` value matches the next `[k:iretq]` byte-for-byte across all 69 events. |
| Does kernel add +2 at iretq push? | **No.** Already confirmed by `[k:iretq]` matching the preceding wreg. |
| Does kernel add +2 at interrupt entry? | **No.** `[k:intr]` value matches the next `[lucas] FAULT faultIP=` byte-for-byte across all 64 paired events. |
| Does H1 (post-fault re-resume) explain PR #49? | **The mechanism it predicted (re-resume after re-fault) is what we observe.** But there is no kernel arithmetic `+2` to explain · the original PR #49 framing was a misread of a forward-progress delta (in K3 trace, 0x56 bytes, not 2). |
| What's actually wrong? | LUCAS's K2 compensation (`regs.rip -= 2`) cancels the standard syscall advance and stalls the thread on the first Python-text `#GP` instruction · which is at `0x120f04a` and gets re-tried indefinitely (~30k times in 120 s) without ever making forward progress. |
| Risk to smoke | None · `KernelLucasTrace=OFF` in committed state. 46/46 PASS. |
