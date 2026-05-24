# K2 · revert experiment · empirical check

**Date:** 2026-05-24
**Branch:** `worktree-agent-aba1cc683af7634be` (off `main` @ `d6aaaa9`)
**Build:** `just build` clean. Smoke `bash scripts/smoke-l1-l8.sh` → 46/46 PASS.
**Classification:** **WORSE THAN K2** — reverting K2 reproduces the catastrophic
pre-PR-#52 fault storm.  K2 stays in main as the empirically-better state.

Context:
- **PR #52 (K2)** added `regs.rip -= 2` for high-RIP syscalls so the kernel's
  observed +2 magic lands on the intended post-syscall byte.  Boot showed
  Python advancing 86 bytes (0x120f018 → 0x120f04a) before getting stuck.
- **PR #54 (K3-debug)** static analysis concluded the kernel adds **no** +2
  in `do_reply_transfer`.  Suggested K2's apparent progress might be a
  wonky-decode artifact rather than real progress, and that K2's mechanism
  is misunderstood.

This memo answers: if we revert K2, where does Python actually fail?  Three
possibilities up front:

1. **WORSE THAN K2** · crashes at `0x12167c9` or earlier (pre-K2 baseline)
2. **SAME AS K2** · crashes again at `0x120f04a`
3. **DIFFERENT** · a third location · interesting data point

---

## 1 · Method

Remove the K2 block in `src/lucas/fault_loop.c` (the `regs.rip -= 2`
guarded by `!took_c3_path && regs.rip >= 0x01000000UL`) plus the
`took_c3_path` flag it depended on.  Effectively pre-#52 syscall path.

```diff
-        int took_c3_path = 0;
         …
-                took_c3_path = 1;
         …
-        if (!took_c3_path && regs.rip >= 0x01000000UL) {
-            regs.rip -= 2;
-        }
```

Build: clean.  Smoke L1-L8: **46/46 PASS** (smoke fixtures stay in
low text range so K2 is irrelevant for them — confirms the gate is
correctly excluding them).

Boot: 120 s QEMU run, log `/tmp/K2rv.log` (169 844 lines).

---

## 2 · Result · WORSE THAN K2

### 2.1 Python's first high-RIP fault is identical to pre-K2

```
60082 [lucas] arch_prctl SET_FS · base=0x1b5bf08
60083 [lucas] FAULT VMFault (slot=0) · faultIP=0x120f018 addr=0xffffffffffffff84 ifetch=0 fsr=0x6
60084 [lucas]   regs: rip=0x120f018 rsp=0x10010d00 rbp=0x0 rax=0xfffffffffffffff7
60085 [lucas]         rdi=0x1b5beb8 rsi=0x1b5bf08 rdx=0x0 rcx=0x120f018
60086 [lucas] ENOSYS sysno=4294967287 (a0=0x1b5beb8 a1=0x1b5bf08 a2=0x0)
60087 [lucas] ENOSYS sysno=28692480 (a0=0x0 a1=0x10011000 a2=0x1)
60088 [lucas] ENOSYS sysno=28692480 (a0=0x2ebb a1=0x10011000 a2=0xebb)
60089 [lucas] FAULT VMFault (slot=0) · faultIP=0x11e3149 addr=0x41 ifetch=0 fsr=0x4
60090 [lucas]   regs: rip=0x11e3149 rsp=0x10010a50 rbp=0x2 rax=0xffffffffffffffda
60091 [lucas]         rdi=0x2ebb rsi=0x10011000 rdx=0xebb rcx=0x11e3149
```

This is **exactly** the pre-K2 baseline that PR #52 was written to fix:
faultIP `0x120f018` and `0x11e3149`, the two anchors named in the K2
commit body.  Address `0x12167c9` (mentioned in the task brief as the
v0.10.1 reference) is **not present at all** (`grep -c 12167c9
/tmp/K2rv.log` → 0); that earlier label apparently referred to a
slightly different older boot configuration.  `0x120f04a` (the K2-active
stuck point) likewise does not appear — Python never gets that far.

### 2.2 Immediately afterwards the RIP corrupts and fault-storms

Same fixture continues with a UserException cascade at `0x11e314b` →
`0x11e314f` (each +2 from the previous, `rax = 0xffffffffffffffda` =
-38 / ENOSYS), then the rip degenerates into a stepping pattern:

```
166554 [lucas] sys_mmap: vspace_new_pages_at_vaddr failed (err=10)
166573 [lucas] FAULT VMFault (slot=0) · faultIP=0xffffffffffffffda …
166579 [lucas] FAULT VMFault (slot=0) · faultIP=0xffffffffffffffdc …
166585 [lucas] FAULT VMFault (slot=0) · faultIP=0xffffffffffffffde …
…    (wraps through 0xfffffffffffffffe to 0x0)
166573 [lucas] FAULT VMFault (slot=0) · faultIP=0x2 … rsp=0x10020160 rbp=0x32
167370 [lucas] FAULT VMFault (slot=0) · faultIP=0x12 … rsp=0x1001913d
…    (continues stepping by +2 up through 0x74 at log end)
```

So the rip clipped to the syscall return value (`0xffffffffffffffda =
-38`, ENOSYS) and started stepping +2 per fault from the wrap-around.
The fault loop keeps replying with `regs.rip += 2` (the standard
advance), and the user thread never escapes the storm.  Boot exhausts
the 120 s budget here without making any forward progress beyond the
initial Python anchor.

### 2.3 Fault-IP enumeration

```
$ awk '/SPAWN .python3.12-static. sotbox_init rc=0/{p=1} p' /tmp/K2rv.log \
    | grep -oE 'faultIP=0x[0-9a-f]+' | sort -u
faultIP=0x0
faultIP=0x10
faultIP=0x11e3149
faultIP=0x11e314b
faultIP=0x11e314d
…
faultIP=0x120f018
faultIP=0x12  …  0x74
faultIP=0xffffffffffffffda  …  0xfffffffffffffffe
```

323 fault lines total post-spawn, all converging on the corrupted-RIP
storm pattern.

---

## 3 · Interpretation

### 3.1 K2 IS doing something real

K2 was hypothesised in PR #54 to be a wonky-decode coincidence — that
the kernel does not actually add +2 and K2's apparent progress was an
artifact.  **The revert disproves the strong form of that hypothesis.**
Without K2 Python crashes hard at `0x120f018` (exactly the address
the K2 commit body identified) and never reaches `0x120f04a`.  K2's
86-byte advance, whether real progress through Python's prologue or
not, was reproducibly *better* than the pre-K2 state.

### 3.2 BUT — K3-debug's static-analysis concern is also valid

K3-debug correctly observed that `do_reply_transfer` does not add +2
to the dest-TCB FaultIP register.  So the `+2` we are absorbing is
**not** from the obvious code path that K1/K2 hypothesised.  The two
facts are not contradictory:

- The kernel-side +2 has a source we have not yet identified
  (likely involves the iretq path on Python's specific
  text-range / TLB / IDT state — c.f. K1 ranking)
- K2's compensation, while motivated by an incomplete model, still
  cancels the observed effect at the boundary

So K2 is a *symptomatic* fix.  Removing it does not invalidate the
symptom; it merely re-exposes us to it.

### 3.3 Why this isn't progress to `0x120f04a` even though K2 enables that

The +86-byte advance K2 produces is real in the sense of "rip lands on
a different byte and the code that follows does *something*".  Whether
that "something" is the intended post-syscall continuation or
miscellaneous garbage that happens to keep executing for 86 bytes is
*still* an open question — and the right next step to disambiguate
is the K3-debug instrumentation track (print regs.rip in
`do_reply_transfer`, narrow down where +2 enters), not another revert
experiment.

---

## 4 · Verdict

| Hypothesis | Status |
| --- | --- |
| K2 makes Python boot strictly better | **CONFIRMED** by revert experiment |
| K2's mechanism is well-understood   | **NOT confirmed** — K3-debug still applies |
| The kernel +2 is in `do_reply_transfer` | **rejected** by K3-debug static analysis |

**Action:**

- **Keep K2 in main.**  The revert is observably worse · do not merge it.
- This memo (`docs/k2-revert-experiment.md`) is the only code-tree
  change from this PR.  `src/lucas/fault_loop.c` is unchanged.
- Continue K3-debug-style instrumentation (per K1 ranking) to find the
  real source of the +2 magic.  Once located, replace K2 with a
  targeted fix at the source.

---

## 5 · Reproducibility

To reproduce this experiment locally:

```bash
# 1. Apply the patch (the inverse of PR #52 c675cd4):
git revert --no-commit c675cd4

# 2. Build + smoke
just build
bash scripts/smoke-l1-l8.sh   # expect 46/46

# 3. Boot capture
timeout 120 qemu-system-x86_64 \
  -m 2048 -display none -serial stdio -enable-kvm -cpu host \
  -kernel build/images/kernel-x86_64-pc99 \
  -initrd build/images/sotOs-root-image-x86_64-pc99 \
  -drive file=build/images/sotfs.img,format=raw,if=none,id=sd0 \
  -device virtio-blk-pci,drive=sd0 \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56 \
  > /tmp/K2rv.log 2>&1 || true

# 4. Inspect the python spawn region
grep -n "SPAWN .python3.12-static." /tmp/K2rv.log
awk '/SPAWN .python3.12-static. sotbox_init rc=0/{p=1} p' /tmp/K2rv.log \
    | grep -oE 'faultIP=0x[0-9a-f]+' | sort -u

# 5. Remember to restore K2 before pushing
git checkout -- src/lucas/fault_loop.c
```
