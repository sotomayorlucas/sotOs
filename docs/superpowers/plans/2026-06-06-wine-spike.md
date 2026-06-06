# Wine-on-sotOs Spike Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a reality-checked gap report that recalibrates HORIZON's L16 (Wine on LUCAS) syscall/effort estimate, finds the first concrete wall empirically on metal, and gives a Wine go/no-go for the v2 ladder.

**Architecture:** Three investigation-heavy phases. Phase 1 straces real Wine startup in a host Alpine+podman container (pure data collection, no repo changes). Phase 2 diffs that real syscall set against the implemented map in `src/lucas/dispatch.c` to build a gap table (pure analysis, no build changes). Phase 3 makes a *bounded* real load attempt on sotOs — Approach B (pack only the `wine` loader ELF + `ld-musl`) first, escalating to Approach A (full `.so` tree via lazy file-backed mmap) only if B clears early — to confirm the first wall (first missing `.so`, first ENOSYS, or first `faultIP`). The single deliverable is the gap report; we do NOT implement any missing syscall.

**Tech Stack:** podman 5.8.2 (alpine:3.20), `strace -f`, sotOs build (`just build`), QEMU headless (`just run-headless` / `run-churn`), the existing N3 dynamic-linker load path (real `ld-musl-x86_64.so.1` 1.2.5, lazy file-backed mmap), the binstore packer `scripts/build-binstore.sh`, and the `spawn_load_elf` orch path.

---

## Conventions & Guardrails (read before any task)

These come from the spec's Constraints/Risks and verified repo facts. Every task assumes them.

- **Source of truth:** `docs/superpowers/specs/2026-06-06-wine-spike-design.md`. The deliverable is `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md`. We are finding the first wall, NOT making Wine run.
- **Never clobber a running operator QEMU.** It holds the `build/images/sotfs.img` write-lock. Before ANY `just build` or QEMU run: `pgrep -af qemu-system-x86_64`. If a QEMU is running, STOP and ask the operator to exit it — do **not** `pkill`. (`just run`/`run-tpm` contain a `pkill -9 qemu-system-x86_64`; never use those targets here. Use `just run-headless` / `run-churn`, which the repo notes do NOT pkill.)
- **Judge sotOs boots by regression-delta vs the parent commit, not exit-0.** Deep boot gates do not fire in this sandbox. The Phase-3 signal is the *new* serial line(s) the Wine attempt produces (a new ENOSYS sysno, a new `faultIP`, a missing-`.so` open failure), compared against a baseline boot of the same tree WITHOUT the Wine spawn.
- **Grep the serial with `LC_ALL=C grep -a`** (UTF-8 + truncated multibyte → silently-empty greps).
- **Prebuilt `*.bin` fixtures need `git add -f`** — but this spike commits NO `.bin` fixtures to the repo (the Wine binaries are large + license-encumbered; they are staged locally and packed, never committed). Only the report + small text artifacts under `docs/` get committed. Verify with `git status` before any commit.
- **All Phase-1 artifacts live under `/tmp/wine-spike/` (host) and are copied into `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/` only as small text summaries.** Do not commit multi-MB `.so` files or raw multi-hundred-MB straces.
- **The sotOs ENOSYS diagnostic already exists:** `src/lucas/dispatch.c:222` prints `[lucas] ENOSYS sysno=%u (a0=... a1=... a2=...)` and `[lucas] noop sysno=%u (hint·safe)`. Phase 3 leans on this — we do not add logging.
- **Verified repo facts** (re-verify if stale):
  - Implemented syscall map + ENOSYS default: `src/lucas/dispatch.c` (`lucas_dispatch()` at ~line 342, `safe_noop[]` allowlist at ~line 318, `sys_enosys` at ~line 216). Handlers in `src/lucas/handlers_*.c` (`handlers_mem.c` = mmap/mprotect lazy path, `handlers_abi.c`, `handlers_python.c`, `handlers_shm.c`, `handlers_fs.c`).
  - Lazy file-backed mmap path: `src/lucas/handlers_mem.c`.
  - Binstore packer: `scripts/build-binstore.sh <sotfs.img> <bin>...`. Invoked from `src/CMakeLists.txt` `add_custom_target(sotfs-img ...)` with an explicit list of fixtures including `${LUCAS_LD_MUSL}`, `${LUCAS_HELLO_DYN}`, `${LUCAS_HELLO_SSL}`, etc.
  - Dynamic-linker precedent: `src/test/sotOs-hello-dyn/` (`ld-musl-x86_64.so.1`, `hello_dyn.bin`, `Makefile.fixture`) and `src/test/sotOs-hello-ssl/` (real `libcrypto.so.3` lazy-mmap'd, `hello_ssl.bin`, `fetch-openssl.sh`).
  - Spawn path: `src/orch/main.c` `spawn_load_elf(name, &elf, &sz, &src)` resolves a binstore name to bytes; existing call sites spawn `python3.12-static`, `doom.bin`, `busybox`, etc.
  - HORIZON L16: `docs/HORIZON.md` line 300 (`## L16 · Wine on LUCAS`), sub-milestones α/β/γ/δ at lines 329–332, "~50+ additional stubs" at line 1048 (`### L16 (Wine) — additional stubs beyond L11`).

---

## File Structure

This spike creates exactly these tracked files (everything else is local-only scratch):

- `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md` — **THE deliverable.** Recalibrated L16 estimate, the gap table, the first wall, recommended v2 ladder ordering, Wine go/no-go.
- `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase1-host-characterization.md` — Phase-1 summary: pinned wine+musl versions, syscall histogram, `.so` chain, MAP_FIXED/thread/signal notes, startup critical path.
- `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase2-gap-table.md` — Phase-2 gap table (machine-diffed + annotated).
- `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase3-load-attempt.md` — Phase-3 log: what was packed, the spawn trigger used, the baseline-vs-Wine serial delta, the first wall reached.
- `scripts/wine-spike/phase1-characterize.sh` — reproducible Phase-1 container+strace driver.
- `scripts/wine-spike/phase2-diff.py` — extracts the implemented syscall set from `dispatch.c` and diffs it against the Phase-1 set.

Local-only scratch (NOT committed; under `/tmp/wine-spike/` and `build/`):
- raw straces, extracted `.so` files, the staged `wine` ELF, any local binstore image, boot logs.

---

## Phase 1 — Characterize Wine startup (host Alpine + podman)

**No repo build changes.** Pure data collection. Output is a committed text summary; raw data stays in `/tmp/wine-spike/`.

### Task 1: Scaffold the spike workspace + scripts dir

**Files:**
- Create: `scripts/wine-spike/` (dir)
- Create: `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/` (dir)

- [ ] **Step 1: Create the directories and a local scratch dir**

```bash
mkdir -p scripts/wine-spike
mkdir -p docs/superpowers/specs/2026-06-06-wine-spike-artifacts
mkdir -p /tmp/wine-spike
```

- [ ] **Step 2: Confirm podman works and can reach the network**

Run:
```bash
podman --version
podman pull alpine:3.20
```
Expected: `podman version 5.8.2` (or newer) and a successful pull ending in a digest line. If the pull fails on network, STOP and record "Phase 1 blocked: no network" in the gap report — Phase 2 can still proceed against `dispatch.c` and HORIZON.

- [ ] **Step 3: Commit the empty scaffold marker**

```bash
printf '%s\n' "Wine-spike artifacts. See ../2026-06-06-wine-spike-gap-report.md for the deliverable." \
  > docs/superpowers/specs/2026-06-06-wine-spike-artifacts/README.md
git add scripts/wine-spike docs/superpowers/specs/2026-06-06-wine-spike-artifacts/README.md
git commit -m "docs(v2): scaffold wine-spike workspace"
```

### Task 2: Write the Phase-1 characterization driver

**Files:**
- Create: `scripts/wine-spike/phase1-characterize.sh`

- [ ] **Step 1: Write the driver script**

This builds an Alpine container with wine + strace, pins versions, runs the cheapest real Wine probes under `strace -f`, and dumps raw artifacts to a bind-mounted `/out`. We use Wine's own startup probes (`wine --version`, `wineboot --init`, `wine cmd /c ver`) rather than cross-compiling a PE — those already exercise the full loader/mmap/threads/signal startup path, which is what the spike measures.

```bash
#!/usr/bin/env bash
# Phase 1 — characterize Wine startup syscall surface on host Alpine.
# Usage: scripts/wine-spike/phase1-characterize.sh
# Output: /tmp/wine-spike/ (raw straces, version pins, .so list, histogram)
set -euo pipefail

OUT=/tmp/wine-spike
mkdir -p "$OUT"

# A throwaway image: alpine 3.20 + wine + strace. wine is in the community repo.
cat > "$OUT/Dockerfile" <<'EOF'
FROM alpine:3.20
RUN apk add --no-cache wine strace
# Wine on musl needs a home for the prefix; keep it tiny and offline.
ENV WINEPREFIX=/root/.wine
ENV WINEDLLOVERRIDES="mscoree,mshtml="
ENV WINEDEBUG=-all
EOF

podman build -t wine-spike:3.20 -f "$OUT/Dockerfile" "$OUT"

# Pin EXACT versions into the report.
podman run --rm wine-spike:3.20 sh -c \
  'apk info -v wine; echo "---"; apk info -v musl; echo "---"; wine --version 2>/dev/null || true' \
  | tee "$OUT/versions.txt"

# Run the three startup probes under strace -f. Each gets its own raw file.
# -f follow threads; -y decode fds; -e trace=all; timestamps relative.
run_probe () {
  local name="$1"; shift
  echo "=== strace probe: $name ($*) ==="
  podman run --rm -v "$OUT:/out" wine-spike:3.20 sh -c \
    "strace -f -y -tt -e trace=all -o /out/strace-$name.raw $* 2>/out/strace-$name.stderr || true; \
     echo exit=\$? >> /out/strace-$name.stderr"
}

run_probe version  wine --version
run_probe wineboot wineboot --init
run_probe cmdver   wine cmd /c ver

echo "Raw straces in $OUT/strace-*.raw"
```

- [ ] **Step 2: Make it executable and run it**

Run:
```bash
chmod +x scripts/wine-spike/phase1-characterize.sh
scripts/wine-spike/phase1-characterize.sh
```
Expected: `/tmp/wine-spike/versions.txt` with concrete `wine-X.Y` and `musl-1.Z` lines, and three `strace-*.raw` files each tens-of-thousands of lines. `wineboot --init` will be the largest (it bootstraps the prefix — the heaviest startup path). It is fine if a probe exits non-zero (we want the syscall trace up to wherever it gets; record the exit in `.stderr`).

- [ ] **Step 3: Verify the straces are non-empty and follow threads**

Run:
```bash
wc -l /tmp/wine-spike/strace-*.raw
LC_ALL=C grep -ac 'clone' /tmp/wine-spike/strace-wineboot.raw
LC_ALL=C grep -m3 -a 'SIGSEGV\|sigaction\|MAP_FIXED' /tmp/wine-spike/strace-wineboot.raw
```
Expected: each `.raw` has thousands of lines; `clone` count > 0 (Wine is multi-threaded); at least one `MAP_FIXED` and one `rt_sigaction` / SIGSEGV reference appear (Wine installs its Windows-exception SIGSEGV handler and MAP_FIXEDs the low Win32 address space — the suspected first walls).

- [ ] **Step 4: Commit the driver**

```bash
git add scripts/wine-spike/phase1-characterize.sh
git commit -m "docs(v2): wine-spike phase 1 characterization driver"
```

### Task 3: Extract the syscall histogram, .so chain, and startup critical path

**Files:**
- Create: `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase1-host-characterization.md`

- [ ] **Step 1: Produce the deduplicated syscall set + histogram**

Run (the `wineboot` trace is the canonical heaviest path; also union all three so a syscall used only by `cmd /c ver` is not missed):
```bash
cd /tmp/wine-spike
# strace lines look like "PID  HH:MM:SS.us syscall(args) = ret". Extract the syscall name.
for f in strace-version strace-wineboot strace-cmdver; do
  LC_ALL=C grep -aoE '\] ?[0-9:.]* [a-z_0-9]+\(' "$f.raw" 2>/dev/null \
    || LC_ALL=C grep -aoE ' [a-z_0-9]+\(' "$f.raw"
done | sed -E 's/.* ([a-z_0-9]+)\($/\1/' | sort | uniq -c | sort -rn > syscall-histogram.txt
# Robust fallback parser (handles "<... resumed>" and signal lines):
LC_ALL=C grep -ahoE '^[0-9]+ +[0-9:.]+ +[a-z_][a-z_0-9]*\(' strace-*.raw \
  | sed -E 's/^[0-9]+ +[0-9:.]+ +([a-z_][a-z_0-9]*)\($/\1/' \
  | sort | uniq -c | sort -rn > syscall-histogram.txt
cut -c9- syscall-histogram.txt | sort -u > syscall-set.txt
wc -l syscall-set.txt
```
Expected: `syscall-set.txt` is the unique syscall name list (the spec's "real syscall set"); `syscall-histogram.txt` is the frequency table. The set should be on the order of 60–120 distinct syscalls. Eyeball `syscall-histogram.txt` to confirm names look real (e.g. `mmap`, `mprotect`, `futex`, `clone`, `rt_sigaction`, `openat`, `read`, `write`).

- [ ] **Step 2: Extract the `.so` dependency chain (load order)**

Run:
```bash
cd /tmp/wine-spike
LC_ALL=C grep -ahoE 'openat\([^)]*"[^"]*\.so[^"]*"' strace-*.raw \
  | sed -E 's/.*"([^"]*\.so[^"]*)".*/\1/' | awk '!seen[$0]++' > so-chain.txt
wc -l so-chain.txt
head -40 so-chain.txt
```
Expected: an ordered, deduplicated list of `.so` paths Wine opens at startup (e.g. `ld-musl-x86_64.so.1`, `libwine.so.1`, `ntdll.so`, plus the WoW64/PE builtin set). This is the input to the Phase-3-A escalation decision (how many libs a full pack would need).

- [ ] **Step 3: Characterize MAP_FIXED, threads, and signals**

Run:
```bash
cd /tmp/wine-spike
echo "== MAP_FIXED mmaps (low Win32 address space reservations) ==" > startup-notes.txt
LC_ALL=C grep -a 'mmap(.*MAP_FIXED' strace-wineboot.raw | head -30 >> startup-notes.txt
echo "== clone / thread creation count ==" >> startup-notes.txt
LC_ALL=C grep -ac 'clone\|clone3' strace-wineboot.raw >> startup-notes.txt
echo "== signal setup (rt_sigaction targets) ==" >> startup-notes.txt
LC_ALL=C grep -aoE 'rt_sigaction\(SIG[A-Z]+' strace-wineboot.raw | sort | uniq -c >> startup-notes.txt
echo "== /proc reads ==" >> startup-notes.txt
LC_ALL=C grep -aoE 'openat\([^)]*"/proc/[^"]*"' strace-wineboot.raw | sort -u >> startup-notes.txt
echo "== first failing syscalls (= -1 ...) ==" >> startup-notes.txt
LC_ALL=C grep -a '= -1 ' strace-wineboot.raw | head -40 >> startup-notes.txt
cat startup-notes.txt
```
Expected: concrete MAP_FIXED addresses (low addresses like `0x10000`/`0x110000` confirm the Win32-address-space reservation risk); a clone count (Wine spawns several threads); the SIGSEGV/SIGUSR1/SIGUSR2 handler installs (Wine's exception/green-thread model); the `/proc` files Wine reads (`/proc/self/maps` is the structural one); and the first natural failures (these hint at what even a real kernel returns ENOSYS/ENOENT for, which we must NOT count as sotOs gaps).

- [ ] **Step 4: Write the Phase-1 summary doc**

Create `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase1-host-characterization.md` with these sections, filled from the artifacts above (paste the actual numbers — no placeholders):

```markdown
# Phase 1 — Wine Startup Characterization (host Alpine + podman)

## Pinned versions
- alpine: 3.20
- wine: <exact from /tmp/wine-spike/versions.txt>
- musl: <exact from /tmp/wine-spike/versions.txt>

## Probes run
- `wine --version`, `wineboot --init`, `wine cmd /c ver` under `strace -f -y -tt`.

## Real syscall set (<N> distinct)
<paste syscall-set.txt; or the top of syscall-histogram.txt>

## Syscall histogram (top 30 by frequency)
<paste head -30 syscall-histogram.txt>

## .so dependency chain (load order, <M> libs)
<paste so-chain.txt>

## MAP_FIXED / threads / signals / /proc
<paste startup-notes.txt highlights>

## Startup critical path (narrative)
<2-4 sentences: loader → ntdll → MAP_FIXED low-addr reservation → thread/futex bring-up → SIGSEGV handler install → first real work>

## First conceptual wall observed (if any)
<e.g. "Wine MAP_FIXEDs 0x10000; sotOs MMAP_BASE layout (handlers_mem.c) does not honor arbitrary low MAP_FIXED" — note this is a Phase-3 confirmation candidate>
```

- [ ] **Step 5: Commit the Phase-1 summary**

```bash
git add docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase1-host-characterization.md
git commit -m "docs(v2): wine-spike phase 1 host characterization results"
```

---

## Phase 2 — Diff against sotOs (`dispatch.c`) → gap table

**No repo build changes.** Pure analysis. Builds the gap table the report consumes.

### Task 4: Extract the implemented syscall set from dispatch.c

**Files:**
- Read: `src/lucas/dispatch.c`
- Create: `scripts/wine-spike/phase2-diff.py`

- [ ] **Step 1: Read dispatch.c to learn the exact case-label form**

Read `src/lucas/dispatch.c` and note: the `lucas_dispatch()` switch maps `sysno` → handler; the `safe_noop[]` array (~line 318) is the no-op-but-not-ENOSYS set; the `default:` returns `is_safe_noop(sysno) ? sys_noop : sys_enosys` (~line 552). Record whether cases use `__NR_*`, `SYS_*`, or raw numbers (the histogram check above showed `case SYS_`/`[__NR` style references — confirm which dominates so the parser targets the right token).

- [ ] **Step 2: Write the diff tool**

```python
#!/usr/bin/env python3
"""Phase 2 — diff Wine's real startup syscall set against sotOs dispatch.c.

Emits a gap table: {syscall, sotOs status (impl | no-op | ENOSYS/missing)}.
Status is derived from src/lucas/dispatch.c:
  - a `case <name>:` (or `case __NR_<name>:`) with a handler  -> impl
  - membership in the safe_noop[] array                       -> no-op
  - otherwise                                                  -> ENOSYS (gap)

Usage:
  scripts/wine-spike/phase2-diff.py \
    src/lucas/dispatch.c /tmp/wine-spike/syscall-set.txt
"""
import re
import sys


def parse_dispatch(path):
    text = open(path, encoding="utf-8", errors="replace").read()

    # Implemented: any `case [__NR_|SYS_]<name>:` in lucas_dispatch().
    impl = set()
    for m in re.finditer(r"case\s+(?:__NR_|SYS_)?([A-Za-z_][A-Za-z0-9_]*)\s*:", text):
        impl.add(m.group(1))

    # no-op allowlist: the safe_noop[] initializer body.
    noop = set()
    arr = re.search(r"safe_noop\[\]\s*=\s*\{(.*?)\}", text, re.S)
    if arr:
        for m in re.finditer(r"(?:__NR_|SYS_)?([A-Za-z_][A-Za-z0-9_]*)", arr.group(1)):
            noop.add(m.group(1))
    return impl, noop


def main():
    disp, wine_set = sys.argv[1], sys.argv[2]
    impl, noop = parse_dispatch(disp)
    needed = [l.strip() for l in open(wine_set) if l.strip()]

    print(f"{'syscall':<24} {'sotOs status':<14}")
    print("-" * 40)
    gaps = []
    for s in sorted(needed):
        if s in impl:
            status = "impl"
        elif s in noop:
            status = "no-op"
        else:
            status = "ENOSYS/missing"
            gaps.append(s)
        print(f"{s:<24} {status:<14}")
    print("-" * 40)
    print(f"needed={len(needed)} impl={len(needed)-len(gaps)} gaps={len(gaps)}")
    print("GAPS:", " ".join(gaps))


if __name__ == "__main__":
    main()
```

- [ ] **Step 3: Run the diff**

Run:
```bash
chmod +x scripts/wine-spike/phase2-diff.py
scripts/wine-spike/phase2-diff.py src/lucas/dispatch.c /tmp/wine-spike/syscall-set.txt \
  | tee /tmp/wine-spike/gap-table.raw
```
Expected: a per-syscall status table ending in a `needed=.. impl=.. gaps=..` summary and a `GAPS:` line. Sanity-check that obviously-implemented syscalls (`mmap`, `mprotect`, `clone`, `rt_sigaction`, `openat`, `read`, `write`, `futex`) show `impl`. If they show as gaps, the case-label parser missed the token form — fix the regex in Step 2 (e.g. the codebase may use a custom `LX_SYS_*` prefix) and re-run.

- [ ] **Step 4: Commit the diff tool**

```bash
git add scripts/wine-spike/phase2-diff.py
git commit -m "docs(v2): wine-spike phase 2 dispatch.c diff tool"
```

### Task 5: Annotate the gap table and cross-check HORIZON L16

**Files:**
- Read: `docs/HORIZON.md` (L16 section, lines 300–342 and the appendix at 1040–1048)
- Create: `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase2-gap-table.md`

- [ ] **Step 1: Read HORIZON's L16 estimate and stub list**

Read `docs/HORIZON.md` lines 300–342 (sub-milestones + the "~50 syscalls / 8–12 weeks" / "20+" estimate) and the appendix at lines 1040–1048 (`### L16 (Wine) — additional stubs beyond L11 (~50+)`). Extract HORIZON's predicted extra-syscall list into a scratch note.

- [ ] **Step 2: Write the annotated gap-table doc**

Create `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase2-gap-table.md`. Take the machine table from `/tmp/wine-spike/gap-table.raw`, then add a `needed-at-startup?` column (yes if the syscall appears in the `wineboot`/`version` traces before Wine reaches steady state — use the histogram + first-failures notes) and a `difficulty` column (trivial no-op / moderate / structural). Mark structural items explicitly (the spec calls out MAP_FIXED low-address mmap and the Wine SIGSEGV exception handler as structural mismatches, not mere missing syscalls).

```markdown
# Phase 2 — sotOs Gap Table (Wine startup vs dispatch.c)

## Summary
- Wine needed: <N> distinct syscalls.
- sotOs status: impl=<x>, no-op=<y>, ENOSYS/missing=<z>.
- HORIZON L16 predicted ~50 extra stubs / 8–12 weeks (lines 300–342, 1040–1048).

## Gap table
| syscall | needed-at-startup? | sotOs status | difficulty | notes |
|---------|--------------------|--------------|------------|-------|
| <s>     | yes/no             | impl/no-op/ENOSYS | trivial/moderate/structural | <e.g. MAP_FIXED low-addr; Win32 exception SIGSEGV> |
<one row per Wine syscall, gaps first>

## Structural mismatches (not just missing syscalls)
- MAP_FIXED low Win32 address reservation vs sotOs MMAP_BASE/D3 layout (handlers_mem.c).
- Wine's SIGSEGV exception handler vs sotOs fault-loop ownership of faults.
- <any other from Phase-1 startup-notes>

## HORIZON L16 cross-check
- Predicted-but-already-impl: <list>
- Predicted-and-confirmed-gap: <list>
- Not-predicted-but-gap (NEW): <list>  <-- recalibration drivers
- Verdict on the "~50 / 8–12 weeks" estimate: <too low / about right / too high>, because <reason>.
```

- [ ] **Step 3: Commit the annotated gap table**

```bash
git add docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase2-gap-table.md
git commit -m "docs(v2): wine-spike phase 2 annotated gap table + HORIZON L16 cross-check"
```

---

## Phase 3 — Bounded load attempt on sotOs

**This phase touches the build** (binstore packing + one spawn call). It is bounded: we want the FIRST wall, not a working Wine. Approach B (minimal: `wine` loader ELF + `ld-musl`) first; escalate to A (full `.so` tree) only if B clears the loader and reaches real syscall work early.

> Honest expectation (from the spec): Phase 1 likely already surfaced the first *conceptual* wall (MAP_FIXED / SIGSEGV model / futex-threads). Phase 3 confirms it on metal, OR finds an earlier missing-`.so` / ENOSYS wall.

### Task 6: Capture a clean sotOs baseline boot (regression reference)

**Files:**
- Read: `justfile` (the `run-headless` / `run-churn` targets)

- [ ] **Step 1: Ensure no operator QEMU is running**

Run:
```bash
pgrep -af qemu-system-x86_64 || echo "no qemu running — safe to build/run"
```
Expected: `no qemu running`. If a QEMU is listed, STOP and ask the operator to exit it. Do NOT `pkill`. Do NOT use `just run` / `run-tpm` (they `pkill -9 qemu`).

- [ ] **Step 2: Build the current tree (no Wine yet) and boot headless to a known log**

Run:
```bash
just build
just run-headless 180 /tmp/wine-spike/baseline-boot.log
```
Expected: a build that completes and a headless QEMU boot that writes `/tmp/wine-spike/baseline-boot.log`. Do not judge by exit code — judge by the log existing and reaching the normal boot banner.

- [ ] **Step 3: Snapshot the baseline fault/ENOSYS signature**

Run:
```bash
LC_ALL=C grep -aE 'ENOSYS sysno|noop sysno|faultIP|CapFault|VMFault|UnknownSyscall|exited code' \
  /tmp/wine-spike/baseline-boot.log | sort | uniq -c | tee /tmp/wine-spike/baseline-faults.txt
```
Expected: a stable set of *normal* boot lines (some constant VMFault/UnknownSyscall are expected per the sandbox baseline). This is the reference; Phase 3's new lines are the signal. No commit (scratch only).

### Task 7: Stage the Wine binaries (Approach B — minimal pack)

**Files:**
- Create (local-only, NOT committed): `src/test/sotOs-wine/` staging dir + `Makefile.fixture`-style fetch notes.

- [ ] **Step 1: Extract the wine loader ELF + ld-musl from the container**

Approach B packs the smallest set that gets us to the loader: the `wine` launcher ELF and the musl interpreter it needs. From the Phase-1 `so-chain.txt`, identify the loader ELF path (the `wine` / `wine64` / `wine-preloader` binary) and `ld-musl-x86_64.so.1`.

Run:
```bash
mkdir -p src/test/sotOs-wine
CID=$(podman create wine-spike:3.20)
# Resolve the real wine binary path inside the image:
podman run --rm wine-spike:3.20 sh -c 'command -v wine; readlink -f "$(command -v wine)"; ls -l /usr/lib/ld-musl-x86_64.so.1'
# Copy the resolved binary + interpreter out (adjust the src path from the line above):
podman cp "$CID:$(podman run --rm wine-spike:3.20 sh -c 'readlink -f "$(command -v wine)"')" src/test/sotOs-wine/wine.bin
podman cp "$CID:/usr/lib/ld-musl-x86_64.so.1" src/test/sotOs-wine/ld-musl-x86_64.so.1
podman rm "$CID"
file src/test/sotOs-wine/wine.bin src/test/sotOs-wine/ld-musl-x86_64.so.1
```
Expected: `wine.bin` is an ELF (note whether it is itself dynamically linked via `ld-musl` — confirm `file` says "dynamically linked, interpreter /lib/ld-musl-x86_64.so.1"). If `wine` is a shell-script wrapper rather than an ELF, follow it to the real ELF (`wine64`/`wine-preloader`) and copy that instead. Record the actual file used.

- [ ] **Step 2: Record the staging provenance (no large binaries committed)**

Create `src/test/sotOs-wine/README.md` documenting exactly which container, which paths, and which `file` output produced `wine.bin` and `ld-musl-x86_64.so.1`, so the pack is reproducible. Add a `.gitignore` so the `.bin`/`.so` are never accidentally committed:

```bash
printf '%s\n' 'wine.bin' '*.so.1' '*.so' > src/test/sotOs-wine/.gitignore
```

- [ ] **Step 3: Commit ONLY the provenance text (not the binaries)**

```bash
git add src/test/sotOs-wine/README.md src/test/sotOs-wine/.gitignore
git status   # confirm NO .bin / .so staged
git commit -m "docs(v2): wine-spike phase 3 staging provenance (binaries gitignored)"
```

### Task 8: Pack the Wine loader into the binstore + add a spawn trigger

**Files:**
- Modify: `src/CMakeLists.txt` (add `wine.bin` + its `ld-musl` to the `build-binstore.sh` arg list in `add_custom_target(sotfs-img ...)`)
- Modify: `src/orch/main.c` (one bounded `spawn_load_elf("wine.bin", ...)` attempt, gated behind a spike-only path)

- [ ] **Step 1: Add the Wine fixtures to the binstore pack list**

Read `src/CMakeLists.txt` around the `add_custom_target(sotfs-img ...)` `build-binstore.sh` invocation (the line that lists `${LUCAS_LD_MUSL} ${LUCAS_HELLO_DYN} ... ${CHOCODOOM_BIN}`). Add set() vars for the Wine fixtures near the existing `LUCAS_LD_MUSL`/`LUCAS_HELLO_SSL` definitions, and append `${LUCAS_WINE_BIN}` to the packer args. (The existing `${LUCAS_LD_MUSL}` already provides `ld-musl-x86_64.so.1`; reuse it — do not double-pack a second musl unless `file` in Task 7 showed the wine binary needs a differently-named interpreter.)

```cmake
# v2 wine-spike · minimal Approach-B pack (loader ELF; ld-musl already packed above).
set(LUCAS_WINE_BIN "${CMAKE_SOURCE_DIR}/src/test/sotOs-wine/wine.bin")
```
Then add `"${LUCAS_WINE_BIN}"` to the end of the `bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" ... "${CHOCODOOM_BIN}"` argument list.

- [ ] **Step 2: Add a bounded spike spawn in orch**

Read `src/orch/main.c` near an existing `spawn_load_elf("python3.12-static", &elf, &sz, &src)` call site to mirror its exact pattern (the resolve → spawn-into → fault-loop shape). Add a spike-only spawn that runs ONCE during the idle/demo path, mirroring that call but for `"wine.bin"`, and log a clear marker so the serial delta is unambiguous:

```c
/* v2 wine-spike (BOUNDED, spike-only): one attempt to load the wine loader ELF.
 * Goal is the FIRST wall (missing .so / ENOSYS sysno / faultIP), not running Wine.
 * Mirrors the python3.12-static spawn path. Remove before merge. */
{
    const void *elf; size_t sz; int src;
    printf("[wine-spike] attempting spawn_load_elf(wine.bin)\n");
    if (spawn_load_elf("wine.bin", &elf, &sz, &src) != 0) {
        printf("[wine-spike] WALL: wine.bin not resolvable from binstore\n");
    } else {
        printf("[wine-spike] wine.bin resolved sz=%zu src=%d; spawning\n", sz, src);
        /* spawn-into using the SAME helper the python path uses; see that call
         * site for the exact sotbox_spawn_into(...) signature + arena slot. */
    }
}
```
Fill the spawn body by copying the exact `sotbox_spawn_into(...)` / arena-slot pattern from the python call site you read — do not invent a new spawn API. Keep it ONE attempt (no loop), so the boot reaches the first wall and continues.

- [ ] **Step 3: Build with the Wine fixture (force a fresh image)**

The repo notes that the binstore persists in the image; force a clean pack:
```bash
pgrep -af qemu-system-x86_64 || echo "no qemu — safe"
rm -f build/images/sotfs.img
just build
```
Expected: build completes; `build-binstore.sh` logs the new `wine.bin` entry. If the build fails because `wine.bin` is absent (gitignored, fresh checkout), re-run Task 7 Step 1 to re-stage it locally.

- [ ] **Step 4: Boot headless and capture the Wine-attempt log**

Run:
```bash
just run-headless 180 /tmp/wine-spike/wine-boot.log
```
Expected: `/tmp/wine-spike/wine-boot.log` exists and contains the `[wine-spike] attempting...` marker.

- [ ] **Step 5: Compute the regression delta — the first wall**

Run:
```bash
LC_ALL=C grep -aE 'wine-spike|ENOSYS sysno|noop sysno|faultIP|CapFault|VMFault|UnknownSyscall|\.so|exited code' \
  /tmp/wine-spike/wine-boot.log | sort | uniq -c | tee /tmp/wine-spike/wine-faults.txt
echo "=== NEW lines vs baseline (the wall) ==="
diff <(cut -c9- /tmp/wine-spike/baseline-faults.txt | sort) \
     <(cut -c9- /tmp/wine-spike/wine-faults.txt | sort) | LC_ALL=C grep -a '^>' || true
# The FIRST ENOSYS the wine attempt hit (chronological, not sorted):
LC_ALL=C grep -an 'wine-spike\|ENOSYS sysno\|faultIP\|\.so.*\(ENOENT\|not\|fail\)' \
  /tmp/wine-spike/wine-boot.log | head -20
```
Expected: a concrete first wall — one of: `[wine-spike] WALL: wine.bin not resolvable`; a `.so` open failure (Approach-B under-packed; that's the escalation signal); a `[lucas] ENOSYS sysno=<N>` not present in baseline; or a `faultIP=0x...` (structural — e.g. the MAP_FIXED / SIGSEGV mismatch the spec predicted). Record the chronological-first new line — that is THE wall.

- [ ] **Step 6: Escalation decision (Approach A) — only if B cleared the loader early**

If Step 5's wall is a *missing `.so`* reached only AFTER the loader did real work (i.e. Wine's musl loader ran and started resolving the `.so` chain), then Approach A is warranted: re-stage the full `.so` set from `/tmp/wine-spike/so-chain.txt` into `src/test/sotOs-wine/`, pack them all (lazy file-backed mmap, mirroring the `libcrypto.so.3` precedent in `src/CMakeLists.txt`), and repeat Steps 3–5. If the wall is an ENOSYS or a `faultIP` (a structural/syscall wall, not a missing lib), do NOT escalate — the spike has its answer. Record the decision and rationale.

- [ ] **Step 7: Write the Phase-3 log doc**

Create `docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase3-load-attempt.md`:

```markdown
# Phase 3 — Bounded sotOs Load Attempt

## What was packed
- Approach B: wine.bin (<file output>) + ld-musl-x86_64.so.1.
- Approach A escalation: <yes/no; if yes, list .so set packed>.

## Spawn trigger
- `spawn_load_elf("wine.bin")` added at <src/orch/main.c:NNN>, mirroring the python3.12-static path. (Spike-only; reverted before merge — see Task 11.)

## Baseline vs Wine serial delta
- Baseline faults: <paste baseline-faults.txt>
- Wine-attempt new lines: <paste the diff '>' lines>

## THE FIRST WALL (chronological-first new line)
- <exact serial line, e.g. `[lucas] ENOSYS sysno=NNN (a0=...)` or `faultIP=0x...`>
- Classification: <missing .so | ENOSYS syscall | structural fault (MAP_FIXED / SIGSEGV / threads)>.

## Escalation decision
- <Approach A run? rationale>
```

- [ ] **Step 8: Commit the Phase-3 doc + the (small) build wiring**

The CMakeLists + orch changes are the spike instrumentation. Commit them WITH the doc (they document how the wall was reached). Confirm NO `.bin`/`.so` is staged.
```bash
git add docs/superpowers/specs/2026-06-06-wine-spike-artifacts/phase3-load-attempt.md \
        src/CMakeLists.txt src/orch/main.c
git status   # confirm NO binaries staged
git commit -m "docs(v2): wine-spike phase 3 bounded load attempt + first-wall log"
```

---

## Phase 4 — The deliverable: the gap report

### Task 9: Write the recalibrated gap report

**Files:**
- Create: `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md`
- Read: the three artifact docs from Phases 1–3.

- [ ] **Step 1: Synthesize the report from the three phase artifacts**

Create `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md`. This is the spec's Output and the whole point of the spike. Pull concrete numbers/lines from the artifact docs — no placeholders.

```markdown
# Wine-on-sotOs Spike — Gap Report

## Date
2026-06-06

## TL;DR
- First wall: <one line — the exact wall + classification>.
- HORIZON L16 estimate (~50 syscalls / 8–12 weeks): <CONFIRMED / RECALIBRATED to X syscalls + structural items / Y weeks>.
- Wine go/no-go: <GO / NO-GO / GO-after-prereq-Z>, because <reason>.

## Method
- Phase 1: strace -f of `wine --version` / `wineboot --init` / `wine cmd /c ver` on alpine:3.20 (wine <ver>, musl <ver>). See artifacts/phase1-host-characterization.md.
- Phase 2: diff vs src/lucas/dispatch.c. See artifacts/phase2-gap-table.md.
- Phase 3: bounded load attempt (Approach B<, then A?>). See artifacts/phase3-load-attempt.md.

## The gap (recalibrated)
- Wine startup needs <N> distinct syscalls; sotOs already implements <x>, no-ops <y>, gaps <z>.
- Of the <z> gaps, <a> are trivial no-ops, <b> moderate, <c> STRUCTURAL.
- Structural items (the real cost, beyond syscall count):
  - MAP_FIXED low Win32 address space vs MMAP_BASE/D3 layout (handlers_mem.c).
  - Wine SIGSEGV exception handler vs sotOs fault-loop ownership.
  - <threads/futex/clone3 model, /proc/self/maps fidelity, ...>

## First wall (empirical, on metal)
- <exact line + where in startup it occurred>.

## Recalibrated L16 estimate
- Syscalls: <was ~50 → now X>.
- Effort: <was 8–12wk → now Y wk>, dominated by <structural item> not raw syscall count.
- Sub-milestone re-ordering (α/β/γ/δ): <changes vs HORIZON lines 329–332>.

## Recommended v2 ladder ordering
- <e.g. land MAP_FIXED-honoring mmap + a Win32-exception-compatible fault path BEFORE attempting Wine; or do dynamic-linker hardening first; or...>.

## Wine go/no-go
- <GO/NO-GO + the one prerequisite that gates it>.

## Limits / honesty
- Scaled host strace (3 probes, not a full Win32 program run).
- sotOs judged by regression-delta vs parent, not a green boot gate (sandbox).
- Approach <B/A>; <what was NOT packed>.
```

- [ ] **Step 2: Self-review the report against the spec's Success criteria**

Re-read the spec's Goal/Success section. Confirm the report delivers all three: (a) backed by a real strace (Phase 1 ✓), (b) a diff against dispatch.c (Phase 2 ✓), (c) at least one real sotOs load attempt reaching a documented first wall (Phase 3 ✓). Confirm it confirms/corrects the L16 estimate, names the first wall, and gives ladder ordering + go/no-go. Fix any gap inline.

- [ ] **Step 3: Commit the deliverable**

```bash
git add docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md
git commit -m "docs(v2): wine-spike gap report (L16 recalibration + go/no-go)"
```

### Task 10: Update HORIZON L16 with the recalibrated estimate

**Files:**
- Modify: `docs/HORIZON.md` (the L16 section / estimate row)

- [ ] **Step 1: Add a one-line forward-reference to the gap report in HORIZON L16**

Read `docs/HORIZON.md` line 300 (`## L16 · Wine on LUCAS`) and add, immediately under that heading, a note pointing at the spike's recalibration (do NOT rewrite the milestone table — leave the original estimate visible, annotate it):

```markdown
> **Spike recalibration (2026-06-06):** the Wine spike measured the real startup
> syscall surface + first wall on metal. See
> `docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md`. Net: <one-line
> headline — e.g. "estimate holds at ~X syscalls; the gating cost is structural
> (MAP_FIXED + Win32 SIGSEGV), not syscall count; go/no-go = <...>">.
```

- [ ] **Step 2: Commit the HORIZON annotation**

```bash
git add docs/HORIZON.md
git commit -m "docs(v2): annotate HORIZON L16 with wine-spike recalibration"
```

### Task 11: Revert the spike-only build instrumentation

**Files:**
- Modify: `src/orch/main.c` (remove the spike spawn block)
- Modify: `src/CMakeLists.txt` (remove the `LUCAS_WINE_BIN` pack entry)

The Phase-3 instrumentation was a measurement scaffold, not a feature. Leave it out of the final tree so the spike branch is purely investigative (the gap report records exactly what it did, and `phase3-load-attempt.md` cites the now-removed line numbers — that is fine, it is a historical record).

- [ ] **Step 1: Remove the spike spawn from orch and the pack entry from CMake**

Remove the `/* v2 wine-spike ... */` block added in Task 8 Step 2 from `src/orch/main.c`, and remove the `LUCAS_WINE_BIN` set() + its arg from `src/CMakeLists.txt` added in Task 8 Step 1.

- [ ] **Step 2: Verify the tree builds clean without the spike scaffold**

Run:
```bash
pgrep -af qemu-system-x86_64 || echo "no qemu — safe"
rm -f build/images/sotfs.img
just build
```
Expected: build completes with no reference to `wine.bin`.

- [ ] **Step 3: Confirm no spike binaries leaked into git**

Run:
```bash
git status
git ls-files src/test/sotOs-wine/
```
Expected: `git ls-files` shows only `README.md` and `.gitignore` (no `.bin`/`.so`). Working tree shows the staged binaries as ignored/untracked, not staged.

- [ ] **Step 4: Commit the revert**

```bash
git add src/orch/main.c src/CMakeLists.txt
git commit -m "docs(v2): revert wine-spike phase 3 instrumentation (measurement complete)"
```

---

## Final Self-Review Checklist (run before declaring done)

- [ ] **Spec coverage:** Goal (gap report exists ✓ Task 9), three phases (Tasks 2–8), Output path exact (`docs/superpowers/specs/2026-06-06-wine-spike-gap-report.md` ✓), Success criteria a/b/c all backed (Task 9 Step 2), Non-goals respected (no missing syscalls implemented; no GUI; Approach A only on early B-clear).
- [ ] **No operator-QEMU clobber:** every build/boot task starts with `pgrep -af qemu-system-x86_64`; no `just run`/`run-tpm`; no `pkill`.
- [ ] **Regression-delta judging:** Phase 3 compares baseline-faults vs wine-faults; does not rely on exit-0.
- [ ] **No binaries committed:** `git ls-files src/test/sotOs-wine/` shows only text; every commit step has a `git status` guard.
- [ ] **`LC_ALL=C grep -a`** used on every serial-log grep.
- [ ] **The report names:** the first wall, the recalibrated syscall count + effort, the v2 ladder ordering, and a Wine go/no-go.
```
