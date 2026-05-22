# sotOs · next TODO list

> Last refreshed 2026-05-22 after killer-feature L1-L8 complete + sotFS workstream + OpenBSD lineage added.  Order = priority/feasibility for autonomous execution.

## Current state

- **L1-L8** killer feature: all minimal-viable ✓ (14/14 smoke PASS)
- **Roadmap**: extended to L1-L16 + two cross-cutting workstreams (sotFS, OpenBSD lineage)
- **115+ commits** since 2026-05-21

## Pipeline (status as of 2026-05-22 morning)

### Just landed
- **A2** · L4-Phase-B sotShell command-dispatch loop + ORCH_OP_PROMOTE_TIER · `ff77310`
- **obsd-α** · strlcpy/strlcat vendored from OpenBSD ISC · 6 strncpy sites replaced · `3563208`

### Documented (no code yet)
- **A1** · allocman dynamic pool · investigation only · clean path = shared-memory pool seeded by root before orch boots (avoids BSS bloat) · `a3d63a1`
- **sotFS** workstream (α through κ): spec §12.6, §12.6.1 (Ollivier-Ricci), §12.6.2 (deception functor) · `b392056` + `a8448ee`
- **OpenBSD lineage** workstream: spec §12.7 (α/β/γ/δ) · `eaff373`

### Tier A · "fix what's tight" (autonomous-feasible)
| ID | Next move | Risk | Est. dispatches |
|----|-----------|------|------------------|
| **obsd-β** | vendor arc4random / ChaCha20; seed at BOOTSTRAP; route AT_RANDOM + future getrandom() through it | low | 1-2 |
| **obsd-γ** | guard pages + ASLR jitter in lucas_sys_mmap; sentinel hook on guard-page VMFault | medium | 2-3 |
| **obsd-δ** | pledge templates + dispatcher gate; violation → tier promotion via deception functor | medium | 2-3 |
| **A3** | sentinel process + ORCH event stream + runtime tier promotion (L6-Phase-B) | high · concurrency in orch | 4-5 |
| **A1-Phase-B** | actually fix allocman pool via root-seeded shared memory | high · cap delegation refactor | 3-4 |

### sotFS workstream (mostly research + greenfield)
| ID | Scope | Risk | Est. dispatches |
|----|-------|------|------------------|
| **sotFS-α** | in-memory graph + 5 core DPO rewrites + LUCAS VFS backend mounted at /tmp | medium · greenfield, no regression risk | 3-4 |
| **sotFS-β** | STO integration · 1 rewrite = 1 tx | medium | 2-3 |
| **sotFS-γ** | write-ahead commit log · persistence across reboot | high · needs storage backend choice | 3-5 |
| **sotFS-δ** | Isabelle/HOL · DPO parallel-independence ⟺ STO commit safety | research · mechanised proof | 5-10 |
| **sotFS-ε** | Mirror Phantom branching (Tier 2 forks the graph) | medium · ties into L7-Phase-B | 3-4 |
| **sotFS-ζ** | Honey-planting API as DPO rewrite | low after ε | 1-2 |
| **sotFS-η** | Incremental Ollivier-Ricci monitor | medium · needs efficient W₁ approximation | 3-4 |
| **sotFS-θ** | Rule-based sentinel detector on curvature stream | low after η + A3 | 2-3 |
| **sotFS-ι** | Deception functor runtime · F_0/F_1/F_2 as first-class | medium · refactor of existing tier code | 2-3 |
| **sotFS-κ** | Isabelle mechanisation of soundness theorem | research | 5-10 |

### Tier B · "new horizons" (need strategic direction)
- **L9** true concurrency · multi-threaded orch / multi-CPU seL4
- **L10** interactive terminal · PTY + termios + SIGWINCH (demo: nano/vim)
- **L11** Python on LUCAS (sockets + threads + futex + getrandom — partially unblocked by obsd-β)
- **L12-L14** sotBox Gráfico (Wayland trio)
- **L15** sotBoot · TPM measured boot
- **L16** Wine on LUCAS

## Autonomous execution decision (this session)

After obsd-α landed clean, continue with **obsd-β** (arc4random).  Rationale:
- Same workstream as most-recently-completed (OpenBSD lineage).
- Contained: 1 file vendor (chacha20.c) + 1 integration point (lucas_arc4random_buf + AT_RANDOM call site).
- Real defensive value: replaces 16 hardcoded magic bytes in AT_RANDOM with real CSPRNG output; partial unblock of L11 (Python's getrandom requirement).
- Low risk: pure userspace, no kernel interaction.

After obsd-β, next pick (in order of preference):
1. **sotFS-α** · foundational, greenfield · highest long-term value.
2. **obsd-γ** · guard pages + ASLR (low risk).
3. **A3** sentinel · ties together obsd-δ + sotFS-θ but biggest risk in this session.

Stop at any regression that breaks the L1-L8 14/14 smoke baseline.
