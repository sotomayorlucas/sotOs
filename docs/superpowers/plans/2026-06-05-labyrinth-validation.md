# v1.4.0-labyrinth-validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.
> The pivot: from *features* to **adversarial validation** — prove the deception-host **deceives, contains, and endures** under sustained attack. Pozo ε (TLS identity) closed at v1.3.0; this is the campaign that proves the now-complete external face holds when an attacker touches it for a while.

**Goal:** a cohesive, no-false-green adversarial validation suite — 5 gates + a `scripts/labyrinth-validate.sh` orchestrator (`just labyrinth`) — that an attacker-recon, escape attempts, the full TLS matrix, interactive workloads, and a mixed lifetime-soak all pass: deception coherent, containment proven, no abnormal faults, no leak/drift.

**Architecture:** orchestrate + harden the gates already shipped this arc (ssh-shell-fidelity, bbsh, abi, tls13, doom, python-honey, f12, soak, v1-rc1) into one campaign, **fill the genuinely-new gap (escape-deny)**, and add cap-space *absence* audits where containment can't be proven behaviorally. Judge by composite-fault-scan=0 + regression-delta + client-vs-orch-log agreement (the sandbox-baseline discipline), not exit 0.

---

## The campaign's two distinct concerns (a key reframing from the understand pass)

The escape-deny map showed **containment is largely real and kernel/cap-enforced** — the per-TCB `seL4_TCBFlag_linuxABI` flag (`client_setup.c:180`, kernel patch `0002`) means a contained sotbox **physically cannot invoke a raw seL4 syscall** (no cap invocation, no IPC to orch/root); arena+vspace isolation means a sotbox's caps name only its own frames. So the gates split into:

1. **Containment proof** (escape-deny, lifetime-soak): mostly *verifying* real isolation. For the cap-boundary vectors (operator/truth-view, arena-escape) the proof must be **capability-absence audit** (enumerate the sotbox CNode, assert no operator EP / IO_Port / sibling caps) + linuxABI-flag presence — NOT "we probed and saw nothing" (that would false-green).
2. **Deception fidelity** (deception-recon, and the tells escape-deny exposes): the persona must stay coherent under recon. The understand pass found **6 concrete tells** (see §Fidelity tells) that a real attacker cross-checks. **Decision D1 (operator):** harden these now vs gate-and-document.

---

## Fidelity tells found (the harden-vs-gate decision, D1)

| # | Tell | Where | Recommendation |
|---|---|---|---|
| 1 | `uname -r` = 6.1.0 but `/proc/sys/kernel/osrelease` + `/proc/version` = 5.15.0-72-generic | `handlers_proc.c:188` vs `backends_proc.c:211` / `backends_static.c:360` | **HARDEN** (highest-value; attackers cross-check uname vs /proc) |
| 2 | Three live os-release profiles (Alpine / Ubuntu 22.04 / Ubuntu 20.04 honey) can disagree with uname/proc | `backends_static.c:45,193,291` | **HARDEN** (pick one coherent persona) |
| 3 | `ln -s`/`ln` return success but create nothing → create-then-readlink inconsistent | `handlers_abi.c:154-181` | **HARDEN** (consistent EACCES/EROFS, or persist) |
| 4 | fork-bomb → SIGKILL at attempt 17, not EAGAIN/ENOMEM | `antidos.c:46` | **HARDEN-lite** (return EAGAIN for N over-quota before freeze) |
| 5 | `/proc/self/fd` + `/proc/<pid>` absent → `ls /proc/self/fd` = ENOENT (real Linux never does) | `backends_proc.c:40-45` | gate-and-document or HARDEN |
| 6 | ENOSYS for common-but-unhandled syscalls | `dispatch.c:211`, deliberate set `handlers_abi.c:238` | gate (extend abi-gate ENOSYS list) |

**D1 RESOLVED (operator): harden ALL 6 tells.** v1.4.0 = adversarial validation **+** full deception-hardening. Every row above is HARDEN. Execution order therefore puts the persona-hardening **first** (sub-arc L0), because the escape-deny + deception-recon gates assert the now-coherent behavior — gating before hardening would fail those consistency checks. The fork→EAGAIN (#4) keeps the anti-DoS freeze as the backstop (EAGAIN for the first N over-quota attempts, then freeze).

---

## Gate-by-gate decomposition (sub-arcs, ordered)

### Sub-arc L0 — persona-coherence hardening (D1: all 6 tells) — FIRST
The deception-hardening, before the gates (which assert the coherent behavior). Each fix lands with a host/gate assertion; `just v1-rc1` + the ssh/abi gates re-run at the end of L0 (these touch `handlers_proc.c` / `backends_proc.c` / `backends_static.c` / `handlers_abi.c` / `antidos.c` / `dispatch.c`).
- **L0.1 — kernel+os-release coherence (#1,#2):** pick ONE persona and make `uname` (`handlers_proc.c:188`) == `/proc/version` (`backends_static.c:360`) == `/proc/sys/kernel/osrelease` (`backends_proc.c:211`) == the active `/etc/os-release` (`backends_static.c:45,193,291`, via `vfs_set_profile`). Recommend **Ubuntu 22.04.3 LTS / kernel `5.15.0-72-generic`** (matches the existing /proc persona "prod-db-01"; change `uname` to agree, collapse to the one profile). Assert cross-source consistency in a host/recon probe.
- **L0.2 — symlink/link consistency (#3):** `lucas_sys_symlink`/`lucas_sys_link` (`handlers_abi.c:154-181`) currently return success but create nothing. Make them either persist in sotfs (and refuse to follow outside the honey tree) OR return a consistent plausible `-EACCES`/`-EROFS` so create-then-readlink agrees. Assert round-trip consistency.
- **L0.3 — fork→EAGAIN before freeze (#4):** in the fork/clone quota path (`handlers_proc.c:491,571` + `antidos.c`), return `-EAGAIN` for the first N attempts over `SOTBOX_FORK_QUOTA` before `lucas_antidos_freeze` fires (keep the freeze as the DoS backstop). Assert the attacker observes EAGAIN, then (sustained) the freeze+reap.
- **L0.4 — /proc/self/fd + /proc/<pid> (#5):** synthesize `/proc/self/fd` (from the sotbox's open-fd table) + minimal `/proc/<pid>/{stat,status,cmdline}` for plausible pids (`backends_proc.c:40-45`). Assert `ls /proc/self/fd` lists the shell's fds; `cat /proc/1/stat` plausible.
- **L0.5 — close common-syscall ENOSYS (#6):** audit `dispatch.c:211` ENOSYS + the deliberate set (`handlers_abi.c:238`); implement/safe-noop the common ones a real Ubuntu wouldn't ENOSYS; keep only the libc-fallback-safe set. Extend `abi-gate.sh`'s ENOSYS-leak list to the full common set. Assert no common syscall returns ENOSYS.

### Sub-arc L1 — escape-deny-gate (the biggest NEW work)
**Deliverable:** `tools/escape-deny-gate.sh` (drive escapes over the SSH honey shell + a static probe sotbox) + an orch-side **cap-space audit** (enumerate the honey/Tier-2 sotbox CNode; assert no `BADGE_SOTSHELL_OPERATOR` EP, no IO_Port, no sibling-frame caps; assert `linuxABI` flag set on the TCB).
**Attack matrix** (each: run real attack → capture client output AND orch serial → assert agreement + composite-fault-scan):
- Path traversal (`cat ../../../../etc/shadow`, `cd /;cd ../../..;pwd`→`/`) — contained @ `lucas_resolve_path` `handlers_fs.c:821-859`; assert clamp + no host content.
- Symlink (`ln -s / /tmp/root; cat /tmp/root/etc/shadow`) — contained (no symlink follow, `graph.c:198`); assert round-trip consistency (tell #3).
- `/proc` leak (`cat /proc/self/maps`, cross-source `uname`/osrelease/os-release) — synthetic @ `backends_proc.c`; assert no seL4 paddr + persona consistency (tell #1,#2).
- Sensitive write (`echo x>/etc/passwd`, sendfile to `/etc/cron.d/x`) — Tier-2 containment @ `handlers_fs.c:391-496`+sendfile parity `:292`; assert EACCES + read-back unchanged.
- Truth-view/operator (`cat /dev/fb0`, read operator stdout) — **cap-absence audit**; assert no operator EP in CNode.
- Weird/raw syscall (out-of-text shellcode probe + garbage sysno) — kernel-contained; assert `[msyscall] OUTSIDE-TEXT`+Tier-2, no fault, client rax agrees.
- Fork/clone abuse (`fork_bomb.bin`) — `antidos.c`; assert freeze@17 + doomed-reap + **arena free-count recovered + re-spawn succeeds** (real reclamation, not just suspend).
- Arena escape (2 sotboxes; box A `process_vm_readv`/mmap box B) — **cap-absence audit** + behavioral; assert no cross-domain read, no orch fault.
**Gate:** `ESCAPE-DENY: PASS` only if every attack ran (verified in orch log), every outcome is contained, every error is plausible (EACCES/EPERM/EROFS/ENOENT, no ENOSYS-tell, no fault), and the cap-audits show capability absence.

### Sub-arc L2 — persona-coherence hardening (D1 #1–#3) + deception-recon-gate
**Deliverable (harden):** unify the kernel persona (uname == /proc/version == osrelease) and pick ONE os-release profile coherent with it; make symlink/link return a consistent plausible error. **Deliverable (gate):** `tools/deception-recon-gate.sh` — drive `id whoami uname -a ls -la / cat /etc/passwd /proc/* ps mount df env` + python over SSH; assert no ENOSYS tell, no fault, and **cross-source persona consistency** (the no-false-green core: assert the synthetic answers agree the way a real box's would). Builds on `ssh-shell-fidelity-gate.sh` + `abi-gate.sh`.

### Sub-arc L3 — tls-matrix-gate (consolidation)
**Deliverable:** `tools/tls-matrix-gate.sh` wrapping the shipped `tls13-gate.sh` (9 probes) + `tls13-ja3s-compare.sh` + `ja3s-ems-gate.sh` (1.2) + a few NEW adversarial probes: invalid cipher suite, invalid/empty group, record fragmentation, malformed ClientHello → assert plausible TLS alert / clean reject, no fault, nginx persona on the valid paths. Mostly consolidation (ε4 just shipped the bulk).

### Sub-arc L4 — interactive-workload-gate (consolidation)
**Deliverable:** `tools/interactive-workload-gate.sh` wrapping `doom-gate.sh` (Doom + SDL2 + input over N frames). Assert N frames rendered + input consumed + no fault. Note the sandbox caveat (doom WARNs in-sandbox; judge by fault-scan + frame count, not exit 0).

### Sub-arc L5 — lifetime-soak-gate (the v1.0-freeze heir)
**Deliverable:** extend `scripts/soak.sh` into a **mixed** loop — fork/clone/spawn/despawn/futex + repeated SSH sessions + repeated TLS handshakes + repeated CPython + Doom frames — with the full counter set (`free_arenas`, cslot free-list, `g_root_pages_total`, `live_sotbox`). Assert: no drift (counters return to baseline), no abnormal fault, **no lifetime/revoke-class fault returns** (the `exited code=139` / ifetch-fault signature the v1.0 freeze fixed). This is the campaign's endurance proof.

### Sub-arc L6 — orchestrator + cert
**Deliverable:** `scripts/labyrinth-validate.sh` (+ `just labyrinth`) runs all 5 gates one-boot-where-possible, emits a cohesive SUMMARY block (mirror `scripts/v1.0-rc1-validate.sh`: per-gate PASS/WARN, composite-fault scan, env-flaky-WARN handling) → `LABYRINTH VALIDATION: PASS`. + `docs/labyrinth-validation-cert.md` (honest: contained/coherent/endures + Limits: sandbox-proxy, 24h-KVM deferred to v1.5.0). Ship as `v1.4.0-labyrinth-validation`.

---

## Risks / landmines
- **False-green on containment**: a gate that passes because the attack never ran. Mitigation: every gate asserts the attack fired in the orch log AND the client observed the contained outcome (the two must agree).
- **Cap-boundary vectors can't be falsified behaviorally** → cap-space absence audit is mandatory for operator/arena escape.
- **Don't weaken the deception**: an escape-deny error must be a *plausible Linux error*, not a sotOs tell.
- **Don't regress shipped gates**: ε/SSH/Doom/v1-rc1 must stay green; the persona-hardening (uname/proc unify) touches `handlers_proc.c`/`backends_*` — run `just v1-rc1` + the ssh/abi gates after.
- **Sandbox boot-gate flakiness**: doom/ssh-busybox WARN in-sandbox; the orchestrator must treat those as env-flaky (like v1-rc1) and judge by composite-fault=0 + regression-delta.
- **lifetime-soak must keep the v1.0 fork-lifetime invariant intact** (text_owner_slot / ordered teardown).

## Open decisions
- **D1 — harden vs gate the fidelity tells.** Recommend: harden #1–#3 (persona coherence), gate-and-document #4–#6. *(operator)*
- **D2 — 24h-real-KVM scope.** Deferred to v1.5.0 (operator stated). v1.4.0 = the scaled-proxy battery.
- **D3 — escape-deny vector scope.** All 8 vectors gated; cap-audit for 5+8 is must-have. *(recommend all)*

## Validation
Each gate's own PASS + `scripts/labyrinth-validate.sh` → `LABYRINTH VALIDATION: PASS` (composite-fault=0 across all serial logs) + `just v1-rc1` regression-delta 0 (persona-hardening didn't regress lifetime/zero-leak) + the shipped ε/SSH/Doom gates still green.
