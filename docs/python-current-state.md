# Python current-state boot memo (PY-status)

**Date:** 2026-05-24
**Branch:** `main` @ `ed8ccd9` (Merge PR #47)
**Build:** `just build` clean.  46/46 smoke tests pass (`bash scripts/smoke-l1-l8.sh`).
**Boot log:** `/tmp/PYstat.log` (64 246 lines, 120 s QEMU run).

---

## Setup · what's active in main

Commits stacked on top of `v0.10.1-syscall-ret-generalize` baseline:

| Commit  | Subject                                                                   |
|---------|---------------------------------------------------------------------------|
| `f707e54` | **PY6** experiment · universal manual-ret bypass for `syscall;ret` pattern |
| `1ba873b` | **PY8** · `clone` (sysno 56) c3-gated manual-ret bypass                    |
| `377dc8e` | **M2-bug-1 fix** · dedicated IPC buffer per cloned TCB                      |
| `a4fea1e`, `ed8ccd9` | merge-noise (worktree merges, no Python-relevant code)          |

The earlier "entry+2 mystery" (PY-investigations, `docs/python-entry2-mystery.md`)
remains **OPEN**: PY6/PY8 only paper over the symptom for syscall sites whose
post-byte matches `0xc3` (ret).  The faults below confirm the bug still fires
on Python text.

---

## Spawn outcome · one-sentence summary

Python is spawned (`L11-γ · python3.12-static SPAWNED`, `/tmp/PYstat.log:60278`),
crashes through the +2-RIP-cascade pattern, and is reaped four times with
`exit code=139` (SIGSEGV).  **No user-visible Python output** (no banner,
no `print`, no traceback) — execution never escapes musl `_start` → cpython
`Py_Main` initial allocator path before the sotBox is destroyed by the
non-syscall-fault cap.

---

## Fault sequence (after spawn at line 60278)

### Phase A · "entry+2"-style faults on real Python text

| # | log line | type           | faultIP        | RIP-pre (instr)               | rax              | sysno (a3)        |
|---|---------:|----------------|----------------|--------------------------------|-------------------|--------------------|
| 0 | 60275    | UserException  | `0x4023fe`     | mid-`xor %rbp,%rbp` after `call _start_c` at `0x4023f6` (= +2 past `nop` at `0x4023fb` ≈ +8 past `call`) | `0x0` | n/a (just before SPAWNED line) |
| 1 | 60279    | (kernel)       | —              | `arch_prctl SET_FS · base=0x1b5bf08` succeeds | — | — |
| 2 | 60280    | VMFault        | `0x120f018`    | mid-instruction = `syscall@0x120f014` + 4 (skips `mov %eax,0x30(%rbx)`) | `0xfffffffffffffff7` (-9) | ENOSYS sysno=`0xfffffff7` |
| 3 | 60286    | VMFault        | `0x11e3149`    | mid-instruction = `syscall@0x11e3145` + 4 (skips `cmp %rbx,%rax`)        | `0xffffffffffffffda` (-38) | ENOSYS sysno=`0xfffffffa` |
| 4 | 60290    | UserException  | `0x11e314b`    | mid-`cmp %rbx,%rax` at `0x11e3147` + 4 (one byte past #3)               | `0xffffffffffffffda` | sysno=`0xfffffffa` |

All three Phase-A RIPs land **+2 to +4 past a `syscall` instruction** in
Python text (`external/python/python3.12-static`).  This is the same
RIP-skew that PY6's universal manual-ret was supposed to absorb, but
the post-byte at each site is **not** `0xc3` (it is `cmp`/`mov`), so the
PY6 gate is **closed** and the syscall is delivered to userland with
RIP already advanced + RAX already poisoned by the kernel.

### Phase B · runaway "tiny RIP" cascade (62 events)

After the `mmap` stub allocates a guard page (`60314 [mmap] pid=1 obsd-γ
vaddr=0x0 len=4096`), control returns into a stub region around
`0x11ea08e` and immediately starts faulting at RIPs that wrap into the
**low canonical-violation range**:

```
60315 FAULT VMFault faultIP=0xffffffffffffffda  rax=0xfffffffffffffff7  rcx=0x11ea08e
60319 FAULT VMFault faultIP=0xffffffffffffffdc  rax=0xffffffffffffffda  rcx=0xffffffffffffffdc
60323 FAULT VMFault faultIP=0xffffffffffffffde  …  +2  …
…
60387 FAULT VMFault faultIP=0xfffffffffffffffe  …  +2  …
60391 FAULT VMFault faultIP=0x0                  …  +2 (wraps)  …
60395 FAULT VMFault faultIP=0x2                  …
…
60553 FAULT VMFault faultIP=0x50                 …  rcx=0x50
60554 non-syscall fault cap reached (slot=0) · suspending client
60555 sotBox pid=1 (slot=0) exited code=139 · reaping
```

Every event in this run is `+0x2` past the previous one.  `rcx` mirrors
`rip`, `rax` is stuck at `-38 (= -ENOSYS)`, all other registers (`rbp=0x32`,
`rsp=0x10020160`) are frozen.  This is the kernel's `sysretq`-equivalent
path repeatedly re-firing on a thread whose saved RIP was already a
return-from-ENOSYS sentinel (`-ENOSYS-as-RIP`), and the orch fault-loop
keeps "advancing past the syscall" without ever delivering the syscall to
userland code that could `cmp/jmp` to error-handling.

After the orch's `non_syscall_fault_cap` is reached (default ~120 events),
the sotBox is reaped.

### Phase C · respawn loop

Orch hands the slot to `busybox-static.bin` (line 60559).  Three more
sotBox spawns happen in the remaining ~3 s of trace, each reaped with
`exit code=139` (lines 61781, 63014, 64240) — these are
busybox-not-Python failures and out of scope for this memo, but confirm
the orch is healthy and not crashed.

**Total faults attributable to Python sotBox slot=0 after spawn: 70**
(1 UserException + 252-182 ≈ 69 VMFaults reachable before the reap; the
remaining 182 VMFaults belong to the busybox respawns).

---

## Disassembly cross-reference

### RIP `0x120f018` (Phase A · fault #2)

```text
0120f014:  syscall
0120f016:  mov    %eax, 0x30(%rbx)
0120f019:  lea    0x94b538(%rip), %rax   # 0x1b5a558
```

Fault hits **at `0x120f018`** which is the 3rd byte of the 3-byte
`mov %eax,0x30(%rbx)` instruction (`89 43 30`).  Post-syscall byte is
`0x89` (mov) — **not** `0xc3`, so PY6 manual-ret bypass does not engage.
This is the well-known **RIP+2-past-syscall** drift.

### RIP `0x11e3149` (Phase A · fault #3)

```text
011e3145:  syscall
011e3147:  cmp    %rbx, %rax       (3 bytes: 48 39 d8)
011e314a:  jne    0x11e318b
011e314c:  mov    0x9778ad(%rip), %rdi
```

Fault at `0x11e3149` is mid-`cmp` — RIP advanced **+4 bytes** past
`syscall`, halfway through `cmp %rbx,%rax`.  Post-byte is `0x39` (cmp).
Same root cause as #2 with a different stride (+4 vs +2).

### RIP `0x11ea08e` (Phase B trigger · `rcx` of fault #4, target of next iret)

```text
011ea08a:  syscall
011ea08c:  mov    %rax, %rdx
011ea08f:  not    %rdx
…
011ea0aa:  call   0x11e0570
011ea0bd:  ret
```

This is the **mmap glibc-ish wrapper** in cpython's allocator.  When the
kernel re-injects a syscall return here, `rip` is set to `0xffffffffffffffda`
(= `-38 = -ENOSYS`) instead of `0x11ea08c`, almost certainly because the
orch's syscall-return path **wrote `rax` (−ENOSYS) back into `rip`** via a
register-restore copy-paste bug, then the fault-handler kept incrementing
`rip += 2` for every subsequent VMFault.

---

## Classification

| Bucket                                                  | Count (post-spawn) |
|----------------------------------------------------------|---------------------|
| Phase A · "entry+2" RIP-past-syscall drift              | 3 (faults #2–4)     |
| Phase B · runaway `+2`-cascade in non-canonical range   | ~66                 |
| User-visible Python output                              | 0                   |
| `arch_prctl SET_FS` taken (PY6/PY8 manual-ret path)     | 1 (line 60279) — succeeds, but next fault still smears RIP |
| `clone` (sysno 56) c3-gated bypass exercised            | 0 (never reached)   |

**Conclusion · is this farther than v0.10.1?**

No, **it is the same baseline failure mode**: Python reaches musl `_start`,
calls `arch_prctl SET_FS` (which now lands cleanly via PY6/PY8), then the
**second** syscall (likely an early `brk`/`mmap` from the cpython allocator)
trips the +2 RIP drift and the sotBox dies in the runaway cascade with
no recovery.  PY6/PY8 + M2-bug-1 fix did **not** advance the program
counter past the post-`arch_prctl` Bug-2 described in
`docs/python-entry2-mystery.md`.

The novelty in this snapshot vs v0.10.1: the **non-syscall fault cap** is
now the reaper (line 60554) rather than an immediate kernel-side
exception — Python flails for ~70 fault iterations rather than dying
on first overshoot.  This is cosmetic, not progress.

---

## Recommended next step

**Fix the kernel `sysretq` path that overwrites `rip` with `rax` (or that
advances `rip` by the syscall-instruction-size *and* the next instruction
size).**  Until the post-syscall RIP is set to exactly `syscall_addr + 2`
with `rax` preserved as the return value, every Python syscall after the
first will land mid-instruction and the +2 cascade will re-trigger.

Concretely: instrument `src/lucas/fault_loop.c` (around the
`SetRegisters → Resume` block after `seL4_SysReplyRecv`) to log
`rip_pre / rip_post / rax_pre / rax_post` for the **second** syscall fault
of a fresh sotBox, and verify whether the kernel is honoring the RIP we
wrote in `WriteRegisters` or silently advancing it again (PY7 trace
toggle already exists for this).
