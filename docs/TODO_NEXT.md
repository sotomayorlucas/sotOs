# sotOs · TODO_NEXT

Last refresh: 2026-05-22 session-end (C4-D · auto refresh).

## State snapshot

- Smoke baseline: 41/41 PASS
- HEAD: 7ca8c2a
- Commits this session: 60+ atomic
- Workstream completion:
  - L1-L10 ✓ all minimal viable
  - sotFS α/β/γ/ε/ζ/η/θ/ι ✓ (10 sub-milestones)
  - sotFS δ/κ Isabelle PENDING (research)
  - sotNet α/β-1/2/3/4/γ-Phase-1/Phase-2-scaffold/δ-Phase-1/ε-Phase-1/ζ ✓
  - sotNet γ-Phase-3/δ-Phase-2 PENDING
  - sotShell L4 + Phase-B/C/D ✓
  - A3-Phase-B Path D + round-trip ✓
  - obsd α/β/γ/δ ✓
  - ADR-005 (kernel) + ADR-006 (libsel4allocman memset local) + ADR-007 (Path D) ✓

## Musl compatibility roadmap (MS-M1..M5)

See `docs/superpowers/specs/2026-05-23-adr-009-musl-compat-roadmap.md` for the
full milestone matrix.  Status snapshot (post v0.8 + L11-β-2):

- **MS-M1 · Static POSIX** · ✅ mostly done.  0 syscalls MISS; tar metadata
  syscalls (fchmod/fchown/utimensat/mknod) closing in current musl-compat batch.
- **MS-M2 · Threading** · ⚠️ implemented, awaiting end-to-end verification via
  pthread test fixture (current batch unit U2).
- **MS-M3 · Dynamic ELF** · 🔬 scaffold landing in current batch (PT_INTERP
  detection + auxv slots).  Full ld-musl runtime integration = multi-batch
  follow-up.
- **MS-M4 · arch_prctl FS_BASE** · ✅ done in L1 (handlers_proc.c:75-95
  already uses seL4_TCB_SetTLSBase).
- **MS-M5 · Dynamic shared VFS** · 🔬 partial scaffold landing in current
  batch (file-backed mmap + /lib mount with ld-musl placeholder).  Real
  musl .so files = multi-batch follow-up.

### Prerequisite · dynamic frame allocator
The current static allocman pool was bumped to 16 MiB for L11-β-2.  A truly
dynamic frame allocator (growable pool backed by free seL4 untypeds) is a
kernel-level refactor · deferred · scope a separate ADR when prioritised.

### Next musl-compat batch (post current)
1. Build musl as PIC shared libraries (extract ld-musl-x86_64.so.1 + libc.so)
2. Embed in CPIO or grow sotfs.img to host them (Option A from L11-β-2 plan)
3. Wire elf_loader.c to actually open + load the interpreter when PT_INTERP
   is present, then transfer RIP to ld-musl's entry point
4. Compile a dynamically-linked test binary, verify Alpine BusyBox runs

## Cluster framework (emerged 2026-05-22 session)

The session-end work organized into 5 clusters by file ownership:

- C1 · OPERATOR · sotShell extensions (touches src/sotshell + orch + proto + backends_sotfs)
- C2 · SENTINEL · demos end-to-end (touches sentinel + sotFS-θ + dispatch)
- C3 · NETWORK · sotnet horizons (touches sotnet + handlers_net)
- C4 · DOCS · zero code touch
- C5 · BUILD · scripts only

Intra-cluster items typically share files → sequential within.
Cross-cluster items have disjoint files → parallelizable.

## Next horizon · 3-parallel batches viable

### Batch alpha · 3 parallel
- C2-D · sentinel adds rule that learns from sotFS-θ events (consolidate)
- C3-D · sotnet-γ Phase 3 scaffolding for phantom server process
- C1-extras · sotShell `dns plant <domain> <ip>` command

### Batch beta · 3 parallel
- L11-bootstrap · Python static build + LUCAS syscall coverage check
- sotFS-δ · Isabelle proof scaffolding (formal/ tree)
- ADR-008 documenting sotShell extension pattern

## Big horizon items (multi-session each · need strategic input)

See docs/HORIZON.md for full breakdown (filed in parallel by Z agent).

## Stop conditions

Standard autonomous-execution policy:
- Smoke regression baseline (revert)
- 3 consecutive regressions on different items
- Priority queue exhausted of ≤2 dispatch items
- Subagent BLOCKED without fallback

## Maintainer-flagged follow-ups · 2026-05-23 triple

The 3-contributor + 3-maintainer pipeline (C1=OBSD-δ-1 pledge, C2=γ-Phase-3-D-2
pending_recv, C3=CI+ONBOARDING+ADR-008+CHANGELOG) cleared all three maintainer
audits as PASS-WITH-NITS (no NEEDS-REWORK). The merger commit applied the safe
immediate fixes (ONBOARDING L1-L10, sotnet clarifier, CHANGELOG SHA hygiene,
pledge `current == 0` trap removed). The following items were flagged but
deferred because they require design discussion or downstream work first.

### Required follow-ups (deferred)

- **M1 #1 · pledge WPATH gap** · `openat(O_WRONLY)` currently routes through
  RPATH in `pledge_category` because the flag is not inspected. Spec §7
  honey-target write-attempt scenario will not fire under the current mask.
  → resolve BEFORE OBSD-δ-2 smoke wiring. Needs a new `lucas_open_flags →
  pledge_category` helper that inspects `O_WRONLY`/`O_RDWR`/`O_CREAT`.
- **M1 #2 · PLEDGE_EXEC / PLEDGE_PROC split** · `#define PLEDGE_EXEC
  PLEDGE_PROC` is an alias, so fork-without-exec cannot be denied
  independently of execve. Needs a real bit allocation and dispatch-gate
  audit. → resolve BEFORE OBSD-δ-3 pre-flight.
- **M3 #4 · smoke.yml CI package guesses** · `binutils-dev` and
  `gcc-multilib` package names in `.github/workflows/smoke.yml` are
  unverified TODOs. → confirm after the first green CI run on a real
  ubuntu-22.04 runner; fold the resolved names into the workflow.

### Opportunistic cleanup pool (cosmetic nits, no urgency)

- **M1 nits** · `LX_EPERM` symbolic constant for the literal `1` in pledge
  refusal path; promote magic errno literals (`-14`, `-22`) to named
  defines; tighten extern declaration scope for `pledge_parse`.
- **M2 nits** · `fake_pid` type alignment (`int` vs `pid_t`) across
  pending_recv queue; check return of `pending_recv_enqueue`; remove the
  dead `PHANTOM_RESPONSE` handler from the shell IPC window; deduplicate
  the double-header in the γ demo banner.
- **M3 nits** · PR template still references a stale workstream count;
  `CODE_OF_CONDUCT.md` is referenced but standalone (link from
  CONTRIBUTING.md or the PR template).

These are explicitly low-priority; pick them up opportunistically when the
adjacent files are already open for substantive work.
