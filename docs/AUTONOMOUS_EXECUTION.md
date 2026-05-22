# sotOs · autonomous execution policy

> When invoked with "seguí" / "continue" / "next" without further context, this is the protocol.

## Baseline contract (non-negotiable)

1. **Smoke must stay GREEN.**  `scripts/smoke-l1-l8.sh` must report N/N PASS where N is the current baseline (20 at the time of writing).  Any regression → IMMEDIATE REVERT (`git reset --hard <pre-attempt SHA>`).
2. **One subagent dispatch at a time.**  No parallel feature work.  Sequential lets us isolate regressions to one commit.
3. **Build between dispatches.**  `just build` must succeed before attempting smoke.
4. **Always run `bash scripts/smoke-l1-l8.sh` after each landed commit.**

## Priority queue (when asked "next")

Pick the FIRST item that matches all of:
- `Status: pending` (or `partial · revisit`)
- All listed prerequisites are `✓ minimal viable` or higher
- Estimated dispatches ≤ 2 (longer items only on explicit user request)

### Current queue (2026-05-22 late · post 4-direction sprint)

User-pinned order for the next sprint (from 2026-05-22 direction):
  1. **sotFS-ι · functor refactor** ✓ DONE (Phase 1 effcc8f · Phase 2 d866d5c)
  2. **sotFS-γ · persistence "most robust and real"** — Phase 1 done (98084bb · RAM WAL); Phase 2 = virtio-blk driver (HARD; 4-6 dispatches)
  3. **sotFS-β-Phase-B · real STO IPC** — obvio · pending (2-3 dispatches)
  4. **L10 · interactive terminal · PTY · nano** — yes · pending (huge scope, multi-session)

NEW (added 2026-05-22 late): sotNet workstream · 6 sub-items (α through ζ).  Runs in parallel with the user-pinned order; sotNet-α (LUCAS socket syscalls stubs) can land alongside any sotFS work since it doesn't touch the network driver yet.

| Priority | ID | Why now | Est. dispatches |
|----------|----|---------|------------------|
| 1 | **sotFS-γ Phase 2** | virtio-blk driver · "robust and real" per Lucas's vote · biggest remaining sotFS gap | 4-6 |
| 2 | **sotFS-β-Phase-B** | Real STO IPC · cap delegation root→orch · finishes the β work | 2-3 |
| 3 | **sotNet-α** | LUCAS socket-syscall stubs · contained · greenfield · unblocks β | 1-2 |
| 4 | **L10 · PTY · nano** | Interactive terminal · big · needs strategic input on tty layer choice | 5-7 |
| 5 | **sotNet-β** | sotOs-net-driver (virtio-net) + minimal IP stack · ICMP echo demo | 5-7 |
| 6 | **A3-Phase-B** | Separate sentinel process + event stream + ring buffer · concurrency story open | 4 |
| 7 | **sotFS-θ** | Sentinel curvature-rule pack · needs A3-Phase-B for event stream | 2 |
| 8 | **A1-Phase-B** | Allocman shared-memory pool · sensitive bootstrap refactor | 3 |
| 9 | **sotNet-γ** | STAR network tiers · depends on β | 3 |

Items below priority 9 are still spec-only or pending without clear scope.

### Long-horizon items (need strategic input · don't auto-execute)

| ID | Reason it's not auto |
|----|----------------------|
| L9 (true concurrency) | multi-CPU seL4 config change · breaks single-CPU assumptions in many places |
| L10 (PTY · nano/vim) | major termios state machine + tty layer · weeks of work |
| L11 (Python) | static-built CPython hard to source · needs ~30 more syscall handlers |
| L12-L14 (Wayland) | major (months) · architecture in spec §12.5 but no implementation plan |
| L15 (sotBoot · TPM) | seL4 has no TPM driver · would need to write one |
| L16 (Wine on LUCAS) | prerequisites are L9 + L10 + L11 |
| sotFS-δ + sotFS-κ | Isabelle/HOL proof work · research-grade |

## Dispatch template (subagent prompt skeleton)

For each item, the dispatch prompt MUST contain:

```
1. Working dir: /home/lkz/sotOs
2. Current HEAD SHA + smoke baseline (N/N PASS)
3. Spec reference (§X.Y of docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md)
4. HARD CONSTRAINTS:
   - Smoke must stay N/N or grow
   - Do not modify [list of files known to be sensitive: orch/main.c, fault_loop.c, fork.c]
   - If regression detected → REVERT and report
5. Task steps (concrete, with code blocks)
6. Risk register (known failure modes)
7. Self-review checklist
8. Report format
```

## Regression protocol

If after a dispatch the smoke check drops below the baseline:

1. Confirm regression: `git stash` + checkout parent commit + `just build` + smoke.
2. If parent passes → the dispatched commit caused it.  `git checkout HEAD -- .`, then `git reset --hard <parent SHA>`.
3. Re-dispatch the same item with TIGHTER constraints (more files added to "do not modify" list).
4. If 3 regressions in a row on the same item → move to next priority item, document the blockage.

## Stop conditions

Stop autonomous execution and ask the user when:
- 3 consecutive regressions on different items (signals deeper instability)
- Priority queue exhausted (only long-horizon items remain)
- Build fails before any code change (environment problem)
- A subagent reports `BLOCKED` and can't fall back to a smaller scope

## Re-priorization triggers

The priority queue is RE-evaluated when:
- A milestone gets added/removed from the spec
- A new cross-cutting workstream is introduced (e.g. sotFS additions like Ollivier-Ricci were added mid-session)
- The user explicitly says "do X next" → that item jumps to priority 1
- A smoke baseline change (e.g. allocman fix unlocks new demos)

## How to invoke this in a fresh session

Tell me: **"Seguí desde docs/AUTONOMOUS_EXECUTION.md"** and I'll:
1. Read this file + the current spec + TODO_NEXT.md
2. Read the priority queue
3. Pick the top non-blocked item
4. Dispatch a subagent with the template above
5. Verify smoke + commit
6. Move to next item until stop conditions trigger
7. Report a status snapshot

Keep this doc up to date · the priority queue is the source of truth.
