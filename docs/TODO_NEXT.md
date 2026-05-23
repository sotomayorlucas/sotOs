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
