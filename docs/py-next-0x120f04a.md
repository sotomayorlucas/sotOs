# PY-next · investigate `0x120f04a` stall (post-K2)

**Status**: research memo (no code change).
**Build**: current `main` @ d6aaaa9 (K2 landed in #52).
**Smoke**: `bash scripts/smoke-l1-l8.sh` → **46/46** (regression-clean).

## TL;DR · classification

**Hypothesis (a) confirmed**: `0x120f04a` is **musl's `a_crash()` (one-byte
`hlt`, opcode `0xf4`)**, reached because the K2 fix's `c3`-path branch does
**not** pre-subtract 2 before WriteRegisters.  The kernel's +2 magic still
fires on this iretq, so user resumes at `popped_rip + 2` (= mid-`test
%eax,%eax`).  The skipped `test` leaves stale RFLAGS, the very next
`js 0x120f04a` (signed-jump on stale SF) takes the error branch, and the
user lands on the `hlt` that musl uses to abort failed `__init_tp`.

This is **not** a new syscall ENOSYS gap, not a memory-mapping issue, and
not a different +2 site · it is the **same K2 +2-magic bug** as the
pre-K2 `0x120f018` stall, surfacing in the **c3 manual-pop branch** that
PR #52 explicitly excluded from the compensation.

## 1 · Boot log excerpt

```
60018 [orch] SPAWN 'python3.12-static' sotbox_init rc=0
60019 [lucas] arch_prctl SET_FS · base=0x1b5bf08
60020 [lucas] FAULT UserException (slot=0) · faultIP=0x120f04a addr=0x10010d00 ifetch=66178 fsr=0xd
60021 [lucas]   regs: rip=0x120f04a rsp=0x10010d00 rbp=0x0 rax=0xfffffffffffffff7
60022 [lucas]         rdi=0x1002 rsi=0x1b5bf08 rdx=0x0 rcx=0x120eff4
60023 [lucas] ENOSYS sysno=4294967287 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
60024 [lucas] FAULT UserException (slot=0) · faultIP=0x120f04a addr=0x10010d00 ifetch=66178 fsr=0xd
60025 [lucas]   regs: rip=0x120f04a rsp=0x10010d00 rbp=0x0 rax=0xffffffffffffffda
60026 [lucas]         rdi=0x1002 rsi=0x1b5bf08 rdx=0x0 rcx=0x120f04a
60027 [lucas] ENOSYS sysno=4294967258 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
...
60271 [lucas] non-syscall fault cap reached (slot=0) · suspending client
60272 [orch] sotBox pid=1 (slot=0) exited code=139 · reaping
```

Key observations:
* `addr=0x10010d00` is the user RSP (UserException MR(1) = SP); `fsr=0xd`
  is the exception **vector** (MR(3) = Number = `#GP`).  The print uses
  the VMFault MR layout, but the values decode correctly for
  UserException.
* `rax=0xfffffffffffffff7` on the **first** fault is **-9 (EBADF)**.  No
  LUCAS handler returns -9; this value is a stale RAX preserved from
  user state prior to the `hlt`.
* `rcx=0x120eff4` on the first fault is exactly the post-`call
  0x12167b8` return address (the `call` to `__set_thread_area`) — i.e.
  `regs.rcx` was set to `popped_rip` by `fault_loop.c:243` after the
  arch_prctl c3-path manual pop.
* From the **second** fault onward, `rcx=0x120f04a` and
  `rax=0xffffffffffffffda` (= -38 = -ENOSYS) lock in.  K2's regular path
  sees the stale `rax` as `sysno`, dispatches to `sys_enosys`, writes
  -38 back to `rax`, and the loop self-perpetuates.
* The hit cap is `VM_FAULT_CAP_INITIAL = 64` (`fault_loop.c:75`).  Each
  spawn produces ~63 faults before the cap fires and the orch reaps the
  sotBox with `code=139` (SIGSEGV).

The boot does **five** identical respawns (`exited code=139` at
log lines 41858, 60272, 61508, 62741, 63969) before the 120 s budget
expires.

## 2 · Disassembly cross-reference

`objdump -d external/python/python3.12-static --start-address=0x120eff0
--stop-address=0x120f060`:

```
 120efef:	e8 c4 77 00 00   	call   0x12167b8   <__set_thread_area>
 120eff4:	85 c0            	test   %eax,%eax
 120eff6:	78 52            	js     0x120f04a
 120eff8:	75 07            	jne    0x120f001
 120effa:	c6 05 1f b5 94 00 01  movb   $0x1, ...      # libc.can_do_threads = 1
 120f001:	c7 43 38 02 00 00 00  movl   $0x2, 0x38(%rbx)
 120f008:	48 8d 3d a9 ce 94 00  lea    0x1b5beb8(%rip), %rdi
 120f00f:	b8 da 00 00 00   	mov    $0xda, %eax       # SYS_set_tid_address = 218
 120f014:	0f 05            	syscall
 120f016:	89 43 30         	mov    %eax, 0x30(%rbx)  # td->tid = ret
 120f019:	48 8d 05 38 b5 94 00  lea    0x1b5a558(%rip), %rax
 ...
 120f040:	48 89 5b 10      	mov    %rbx, 0x10(%rbx)  # robust_list.head = td
 120f044:	48 89 5b 18      	mov    %rbx, 0x18(%rbx)
 120f048:	eb 01            	jmp    0x120f04b           # skips the hlt
 120f04a:	f4               	hlt                       # a_crash() · ABORT
 120f04b:	48 83 c4 08      	add    $0x8, %rsp
 120f04f:	5b               	pop    %rbx
 120f050:	41 5c            	pop    %r12
 120f052:	41 5e            	pop    %r14
 120f054:	41 5f            	pop    %r15
 120f056:	c3               	ret
```

And the called function `__set_thread_area` (`musllibc/src/thread/x86_64/__set_thread_area.s`):

```
 12167b8:	48 89 fe         	mov    %rdi, %rsi          # arg shift
 12167bb:	bf 02 10 00 00   	mov    $0x1002, %edi       # ARCH_SET_FS
 12167c0:	b8 9e 00 00 00   	mov    $0x9e, %eax         # SYS_arch_prctl = 158
 12167c5:	0f 05            	syscall
 12167c7:	c3               	ret                       # ← post-byte = 0xc3 → c3-path
```

The function structure matches musl `__init_tp` exactly:

```c
/* external/musllibc/src/env/__init_tls.c · function __init_tp() */
int r = __set_thread_area(TP_ADJ(p));    // call at 0x120efef
if (r < 0) return -1;                    // 0x120eff4: test / 0x120eff6: js
if (!r) libc.can_do_threads = 1;         // 0x120eff8: jne / 0x120effa: movb
td->tid = __syscall(SYS_set_tid_address, &td->tid);  // 0x120f00f-0x120f016
td->locale = &libc.global_locale;        // 0x120f019..
td->robust_list.head = &td->robust_list.head;  // 0x120f040-0x120f044
return 0;                                // 0x120f048: jmp 0x120f04b → epilogue
```

The `hlt` at `0x120f04a` is **musl's `a_crash()`** (`atomic_arch.h:106-109`),
unreachable via the normal fall-through (`eb 01` jumps over it) but
reachable via two paths:

1. `js 0x120f04a` at `0x120eff6` when `__set_thread_area` returns < 0.
2. `__init_tp(...) < 0` ⇒ caller `static_init_tls` ⇒ `a_crash()` (same
   `hlt` macro, but linked at a different RIP — not our case).

In our trace `__set_thread_area` returns 0 (the `arch_prctl SET_FS` log
line confirms the handler runs successfully), so path #1 is the **only
way** to reach `0x120f04a` — and it requires a *false-positive*
sign-flag at the moment `js` executes.

## 3 · Why the false-positive `js`

### 3.1 · K2 c3-path leaves RIP off by 2

`src/lucas/fault_loop.c:178-191` (the PY6 c3 manual-pop):

```c
if (read_rc == 0 && post_byte == 0xc3) {
    uint64_t popped_rip = 0;
    if (lucas_copy_from_client(st, (uintptr_t)regs.rsp,
                                &popped_rip, sizeof(popped_rip)) == 0) {
        regs.rip  = popped_rip;          // (1)
        regs.rsp += 8;
        took_c3_path = 1;
    }
    ...
}
```

For `arch_prctl SET_FS` at syscall `0x12167c5`, post-byte at
`0x12167c7` is `0xc3` (ret), so the c3 path engages:

* `popped_rip` is the return address pushed by `call 0x12167b8` at
  `0x120efef`, namely **`0x120eff4`** (= start of `test %eax,%eax`).
* `regs.rip = 0x120eff4`, `regs.rsp += 8`, `took_c3_path = 1`.

Then K2's compensation gate (`fault_loop.c:226-228`):

```c
if (!took_c3_path && regs.rip >= 0x01000000UL) {
    regs.rip -= 2;
}
```

is **skipped** (because `took_c3_path == 1`).  WriteRegisters sees
`rip = 0x120eff4`, which the kernel's `[k:iretq]` path **rewrites to
`rip + 2 = 0x120eff6`** before issuing the iretq (this is the
PY-trace-v2-confirmed kernel bug; see
`docs/python-entry2-mystery-kernel-trace-v2.md:79-94`).

### 3.2 · User resumes mid-instruction-boundary and skips `test`

`0x120eff4` = `85 c0` (`test %eax,%eax`, 2 bytes).
`0x120eff6` = `78 52` (`js 0x120f04a`, 2 bytes).

Kernel +2 lands the user **at the start of `js`** (boundary-aligned, not
mid-instruction).  The `test` is **skipped entirely**, so the SF/ZF
flags at the moment `js` executes are whatever was in the RFLAGS the
kernel restored on iretq.

K2 sets `regs.r11 = regs.rflags` (line 244) and the kernel restores R11
into RFLAGS, so the resumed user gets the **fault-time RFLAGS**, i.e.
the user-mode flags as snapshotted when the `syscall` at `0x12167c5`
trapped.  That snapshot is from caller-side arithmetic in
`static_init_tls`:

```
 120ef91:	48 05 38 ff ff ff   add $0xff..ff38, %rax    # negative immediate, may set SF
 120ef97:	48 f7 db            neg %rbx                  # sets flags from result
 120ef9a:	48 21 c3            and %rax, %rbx            # AND sets SF from result MSB
```

If the final `and` produces a value with the MSB set (high-bit of
`rbx`), **SF = 1** and `js 0x120f04a` is taken — straight into musl's
`a_crash()` hlt.

### 3.3 · Why the loop self-perpetuates

Once the user lands on `hlt`, the cycle is:

1. `hlt` → kernel #GP → fault delivery (label varies between
   `UserException` and `UnknownSyscall` across iterations).
2. On the `UnknownSyscall` iteration, LUCAS dispatch sees `rax` as
   `sysno`.  First time: stale `rax = -9` → ENOSYS → write
   `rax = -38`.  Subsequent times: `rax = -38` → ENOSYS again → idempotent.
3. K2 sub-2 fires (no c3-path, rip ≥ 0x01000000), `rip += 2 - 2 = rip`,
   WriteRegisters with `rip = 0x120f04a` unchanged.
4. Kernel resumes at `0x120f04a` — `hlt` again.

The fault cap eventually trips at iteration 64 and orch reaps the
sotBox.

## 4 · Cross-reference with K2's gate

`rip >= 0x01000000` is **true** for `0x120f04a` (it's deep in Python
text), so K2's compensation gate selects this RIP correctly.  But the
gate's `!took_c3_path` exclusion is exactly what fails us here: the c3
branch sets `rip` from the popped return address and **assumes** the
kernel will resume at that address, which the +2 magic invalidates.

The PR #52 commit message explicitly flagged this trade-off:

> · !took_c3_path · the c3 manual-pop branch sets rip directly, so it
>   already lands where intended; **subtracting 2 there would corrupt
>   it.**

That assumption is **wrong** in the presence of the kernel +2 magic on
high-RIP Python text — the same magic K2 was created to absorb on the
non-c3 path.  Both paths need the same -2 compensation.

## 5 · Hypothesis classification

| | Hypothesis | Verdict | Evidence |
|---|---|---|---|
| **(a)** | Same +2 magic on a different syscall in `__init_tls` · K2 doesn't catch this case | **CONFIRMED** | The c3-path branch (PY6 manual-pop) is explicitly excluded from K2's -2 compensation (`fault_loop.c:226 !took_c3_path`).  arch_prctl SET_FS goes through the c3 path; popped_rip is written as-is; kernel +2 magic lands user at popped_rip+2, skipping the `test %eax,%eax` and causing the stale-RFLAGS `js → hlt` cascade. |
| **(b)** | musl post-arch_prctl flow hits a missing LUCAS syscall returning -ENOSYS | **RULED OUT** | `arch_prctl SET_FS` log line appears; no other syscall is reached between arch_prctl and the first `0x120f04a` fault.  The ENOSYS prints in the loop are **caused by** the loop (dispatch sees stale rax=-38 as sysno), not the cause of it. |
| **(c)** | Memory mapping issue: musl tries to write to TLS region not yet mapped | **RULED OUT** | UserException vector is `0xd` (#GP), not page-fault.  All faults are at `rip=0x120f04a` (the `hlt` opcode), not at a data access.  `addr=0x10010d00` decodes as the user RSP, not a faulting data address. |
| **(d)** | Something else | **N/A** | (a) explains every observation. |

## 6 · Concrete next-step proposal

### 6.1 · Minimal fix · drop the `!took_c3_path` exclusion

`src/lucas/fault_loop.c:226-228`

```c
// before:
if (!took_c3_path && regs.rip >= 0x01000000UL) {
    regs.rip -= 2;
}

// after:
if (regs.rip >= 0x01000000UL) {
    regs.rip -= 2;
}
```

**Effect on the c3 path**:
* LUCAS writes `rip = popped_rip - 2 = 0x120eff2`.
* Kernel +2 magic: user resumes at `0x120eff4` = start of `test
  %eax,%eax` exactly as the source code intended.
* `test` sets ZF=1, SF=0 from `rax = 0` (arch_prctl success).
* `js 0x120f04a` NOT taken.
* `jne 0x120f001` NOT taken.
* Fall through to `movb $0x1, libc.can_do_threads`, then the next
  syscall (`SYS_set_tid_address`), which K2's non-c3 path already
  handles correctly (PR #52).

**Effect on the non-c3 path**: unchanged · the gate still fires
exactly as it does today.

**Risk · smoke L1-L8**: low.  The non-c3 path is unchanged.  The c3
path is only reached when `post_byte == 0xc3` and `rip >= 0x01000000`,
i.e. high-text-range syscalls in Python whose post-syscall byte is
`ret`.  Busybox and PY4 fixtures run at `0x00400000..0x00500000` and
do not satisfy `rip >= 0x01000000`, so they're unaffected.  PY-trace
v2 already showed busybox uses sysret, not iretq, on the +2 path.

### 6.2 · File to inspect / change

* **Change site**: `src/lucas/fault_loop.c:226` (single line, drop
  `!took_c3_path &&`).
* **Test command**:
  ```
  just build && \
  timeout 120 qemu-system-x86_64 -m 2048 -display none -serial stdio \
    -enable-kvm -cpu host \
    -kernel build/images/kernel-x86_64-pc99 \
    -initrd build/images/sotOs-root-image-x86_64-pc99 \
    -drive file=build/images/sotfs.img,format=raw,if=none,id=blk0 \
    -device virtio-blk-pci,drive=blk0 \
    2>&1 | tee /tmp/PYnext-fix.log > /dev/null
  grep '0x120f04a\|0x120f0[1-5]\|stdlib loaded' /tmp/PYnext-fix.log | head
  bash scripts/smoke-l1-l8.sh   # must remain 46/46
  ```
* **Pass criteria**:
  * `0x120f04a` fault count drops to **0**.
  * Python progresses past `0x120f048 jmp 0x120f04b` into `__init_tp`
    epilogue at `0x120f04b..0x120f056` (the `ret`).
  * Next stall (if any) appears at a different RIP downstream · expected
    next gate is whatever syscall musl issues after `__init_tp` returns
    (likely the `brk` or `mmap` for libc heap, or a `clock_*` call).
  * Smoke L1-L8 stays 46/46.

### 6.3 · Defensive alternative · also fix RCX/R11 ordering

The current K2 sequence (lines 240-244) does:
1. `regs.rax = ret`
2. `regs.rip += 2` (or set from popped_rip)
3. K2 `-=2` gate
4. `regs.rcx = regs.rip`
5. `regs.r11 = regs.rflags`

`regs.r11` is set from the **fault-time RFLAGS**.  Whether or not the
c3-path fix lands, the c3 path could **additionally** normalise RFLAGS
to clear SF/OF/ZF before WriteRegisters — that would make the
`test/js` sequence safe even if some other kernel quirk re-introduces
the +2.  This is a belt-and-braces measure; (6.1) alone should suffice.

## 7 · References

* `docs/python-entry2-mystery-kernel-trace-v2.md` — kernel-side trace
  confirming +2 in `irqstack[1]`.
* `docs/python-current-state.md` — pre-K2 stall at `0x120f018`
  (different RIP, same root cause).
* `docs/k1-kernel-plus2-source.md` — static analysis pinpointing
  `external/kernel/src/arch/x86/64/c_traps.c` as the +2 source.
* `external/musllibc/src/env/__init_tls.c` lines 11-22 — `__init_tp`
  source code matching the `0x120efef..0x120f04a` disassembly.
* `external/musllibc/arch/x86_64/atomic_arch.h:106-109` — `a_crash()`
  = `hlt`.
* `src/lucas/fault_loop.c:178-228` — current K2 + c3-path code.
* Git refs: K2 = PR #52 (commit `c675cd4`); this memo follows that
  merge.

---

**Owner**: PY-next worker.
**Deliverable**: this memo (no code change).
**Hand-off**: read 6.1; the change is one line and the boot test is
self-contained.
