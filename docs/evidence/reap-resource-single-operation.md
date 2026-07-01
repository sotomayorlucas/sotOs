# Single-Operation Reclaim Evidence

Date: 2026-06-29

## Command

```sh
bash tools/ls-churn-oom-gate.sh
```

## Environment

- Host path: `/home/lkz/sotOs`
- KVM: present
- Operator QEMU guard: no running `qemu-system-x86_64` process
- Gate serial log: `/tmp/sotos-ls-churn-serial.log`
- serial_sha256=0e27e8f9a975243f7b40c6d3648aaaffc83737a00036405bcf1378b2e2c93956
- Serial line count: 3035

## Verdict

`LS-CHURN OOM: PASS`

Gate summary:

- PASS (a): no `cspace exhausted`
- PASS (b): every `ls` exited code 0
- PASS (c): `region MMAP` stayed bounded, first=151 last=151 delta=0 over 18 fork samples
- PASS (d): regular arena recycled frames, max `reused=13`, `[munmap]` reclaim events=263

## Single Operation Chain

Focused chain: create -> destroy -> revoke -> reuse.

The serial log records repeated `ls` child creation via fork/exec, followed by
the reclaim sequence for pid 2:

```text
[fork] parent pid=1 -> child pid=2 (slot=1) child_display_pid=5110
[fork]   region MMAP: 0x40000000..0x40097000 - 151 pages copied (coalesced)
[execve] pid=2 replacing image with '/bin/ls' (1131168 bytes)
[orch] sotBox pid=2 (slot=1) exited code=0 - reaping
[p2a] destroy resources slot=1 pid=2 fds=0 vfs=0 sock=0 pipe=0 lazy=0 replycaps=1 threads=1 arena=1
[arena] revoke ut=24 - reclaimed (+swept 462 cslots) - DIAG peak retyped=169 (=0MiB) reused=13
[p2a] destroy slot=1 pid=2 - arena revoked
```

The next fork reuses the same slot/pid path and the same bounded `region MMAP`
shape, so this is not only eventual cleanup after a long soak; one operation
creates a child, reaps it, revokes its arena, and demonstrates frame reuse.

## Baseline Counters

Parsed from `/tmp/sotos-ls-churn-serial.log`:

- `destroy resources`: 18
- `[arena] revoke`: 18
- `arena revoked`: 18
- `[munmap]`: 263
- `destroy residual-critical`: 0
- residual-critical=0
- max `reused=` from light-arena revoke: 13
- `region MMAP` first=151 last=151 delta=0

## Retained Artifact

This repository retains the focused parser output and serial hash in this file.
The raw serial log is not checked in because it is a transient `/tmp` boot log;
the hash above binds the retained report to the generated artifact from the run.

The artifact is checked by:

```sh
just test-reap-resource-artifact
```

## Claim Boundary

This evidence supports the focused single-operation reclaim claim for the light
arena path exercised by `tools/ls-churn-oom-gate.sh`. It does not replace the
longer soak/endurance evidence for multi-hour or multi-boot drift behavior.
