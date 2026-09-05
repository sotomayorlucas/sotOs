# Single-Operation Reclaim Evidence

Date: 2026-09-05

## Command

```sh
bash tools/ls-churn-oom-gate.sh
```

## Environment

- Host path: `/mnt/c/Users/Lucas/sotOs-private`
- Host: Fedora Linux 44 in WSL2, kernel `6.18.35.2-microsoft-standard-WSL2`
- KVM: present (nested virtualization); QEMU memory: 4096 MiB
- Source baseline: `3422f6fbdb15f15cb26f55f1c10e341eaee61a4f` plus the working-tree maintenance changes; this is not a clean-commit attestation
- Local build setup: the generated `build/build.ninja` musllibc staging rule was adjusted to dereference the source symlink and retain its `.git` directory. The original copy/remove commands failed for this checkout layout; this adjustment is not a tracked source change.
- Operator QEMU guard: no running `qemu-system-x86_64` process
- Gate serial log: `/tmp/sotos-ls-churn-serial.log`
- Local retained copy: `evidence/closure-reclaim-serial.log`
- serial_sha256=999c41216df7f7167e47edbc1207380e942fa9c9d8a5fc8d63fc9b7366eefba4
- Serial bytes: 496291; LF line count: 7430

## Verdict

`LS-CHURN OOM: PASS`

Gate summary:

- PASS (a): no `cspace exhausted`
- PASS (b): every `ls` exited code 0
- PASS (c): pages actually copied stayed bounded, first=4 last=4 delta=0 over 50 fork samples
- PASS (d): regular arena recycled frames, max `reused=13`, `[munmap]` reclaim events=711
- PASS (e): 50 distinct child identities, 50 blocked-wait deliveries, zero additional immediate reaps
- PASS (f): virtual MMAP window first=32 last=32 max=32 pages over all 50 samples

The completion marker is assembled by the guest only after all 50 iterations.
The former command included the marker literally in its input echo, allowing
the gate to stop early; the old report recorded only 18 iterations. Missing
completion, insufficient MMAP samples and any nonzero exit now fail the gate.

## Single Operation Chain

Focused chain: create -> destroy -> revoke -> reuse.

The serial log records repeated `ls` child creation via fork/exec, followed by
the reclaim sequence for pid 2:

```text
[fork] parent pid=1 → child pid=2 (slot=1) child_display_pid=19395
[fork]   region MMAP: 0x40000000..0x40020000 · 4 pages copied, 28 saltadas (ventana 32 pag) (coalesced)
[execve] pid=2 replacing image with '/bin/ls' (1131168 bytes)
[orch] sotBox pid=2 (slot=1) exited code=0 · reaping
[p2a] destroy resources slot=1 pid=2 fds=0 vfs=0 sock=0 pipe=0 lazy=0 replycaps=1 threads=1 arena=1
[arena] revoke pid=2 ut=28 · reclaimed (+swept 462 cslots) · DIAG peak retyped=169 (=0MiB) reused=13 pedidos4k=182 empujados=18
[p2a] destroy slot=1 pid=2 · arena revoked
```

These are ordered excerpts, not adjacent lines. The next fork reuses the same
slot and operator pid, with a new process identity and guest display pid. Its
copied-page count remains 4. The virtual address window is separately checked
and stays at 32 pages throughout the loop after tail trimming. Thus this is not only eventual cleanup after a soak; one operation
creates a child, reaps it, revokes its arena, and demonstrates frame reuse.

## Baseline Counters

Parsed from `/tmp/sotos-ls-churn-serial.log`:

- `destroy resources`: 50
- `[arena] revoke pid=`: 50
- `arena revoked`: 50
- `[munmap]`: 711
- `destroy residual-critical`: 0
- residual-critical=0
- max `reused=` from light-arena revoke: 13
- `region MMAP` copied pages first=4 last=4 delta=0
- `region MMAP` virtual window first=32 last=32 max=32 pages
- Canary operator sequence: 103 reads, consecutive `count=1..103`
- Canary process counters: 51 processes; each starts at `process_count=1`
- Child pledge censuses: 50, each `observed=0x1363`

## Retained Artifact

This repository retains the focused parser output and serial hash in this file.
The raw serial log is not checked in. A local copy was saved outside `/tmp`
at the path above (ignored by Git); the hash binds this report to those exact
raw bytes. The artifact check below remains a document lint and cannot verify
the serial without that local copy.

The artifact is checked by:

```sh
just test-reap-resource-artifact
```

## Claim Boundary

This evidence supports the focused single-operation reclaim claim for the light
arena path exercised by `tools/ls-churn-oom-gate.sh`. It does not replace the
longer soak/endurance evidence for multi-hour or multi-boot drift behavior.
The wait4 count covers this fork/ls workload. It does not by itself rule out
unrelated bootstrap zombies in the first command of an SSH session. The later
ownership fix and a fresh SSH probe are documented in
`docs/evidence/maintenance-closure-2026-09-05.md`; the earlier reproduction in
`docs/known-gaps.md` §9ab is historical. This churn run does not verify the
operator/attacker display arrangement; that is a separate combo rehearsal.
