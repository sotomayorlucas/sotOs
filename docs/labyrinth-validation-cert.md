# sotOs v1.4.0 — labyrinth adversarial-validation certificate

**Tag:** `v1.4.0-labyrinth-validation` · **Date:** 2026-06-06
**Verdict: PASS** (honest — read Limits) · **Runner:** `scripts/labyrinth-validate.sh`
(`just labyrinth`) · **Report:** `docs/labyrinth-validation-report.txt`
**Plan:** `docs/superpowers/plans/2026-06-05-labyrinth-validation.md`

> The pivot AFTER pozo ε: from *features* to **adversarial validation**. ε4
> (v1.3.0) closed the external TLS identity; this campaign proves that face does
> not fall over when an attacker pokes it for a while. It adds **no new
> capability** — it proves the accumulated deception host **deceives, contains,
> and endures** under sustained attack, gated by an automated suite, not asserted.

This is an honest cert in the project's Pillar-4 tradition: it states exactly what
was verified, where, and what was NOT.

## The one defensible sentence
> sotOs v1.4.0 presents a credible Ubuntu/nginx persona that stays
> **cross-source coherent under attacker recon**, **contains every escape attempt**
> (path traversal, symlink, `/proc`, sensitive write, truth-view, weird syscall,
> fork abuse) behind **plausible Linux errors with no sotOs tell and no fault**,
> serves the **full TLS 1.2+1.3 matrix with a byte-exact JA3S/JA4S==nginx
> fingerprint** while cleanly rejecting malformed input, **sustains real
> interactive workloads** (Doom/SDL2), and **endures a mixed fork/SSH/TLS/CPython/
> Doom soak with no resource drift and no return of the v1.0-freeze
> lifetime/revoke-class fault** — and every one of those claims is gated.

## The 5 gates (the campaign)
| # | Gate | What it proves | Script |
|---|---|---|---|
| L1 | **escape-deny** | containment: path-traversal/symlink/`/proc`/sensitive-write/truth-view/weird-syscall/fork-abuse all denied with EACCES/EPERM/EROFS/ENOENT/EAGAIN, no ENOSYS tell, no fault; cap-absence reasoning for the operator/arena boundary | `tools/escape-deny-gate.sh` |
| L2 | **deception-recon** | deception: the post-login recon sweep (`id whoami uname -a ls -la / cat /etc/passwd /proc/* ps mount df env` + python) yields a **cross-source-coherent** persona (uname == `/proc/version` == `/proc/sys/kernel/osrelease` == `/etc/os-release`, Ubuntu 22.04.3 LTS / 5.15.0-72-generic / prod-db-01), zero ENOSYS tell, canary intact, no fault | `tools/deception-recon-gate.sh` |
| L3 | **tls-matrix** | the full 1.2+1.3 suite/group matrix (ε1 X25519 · ε2 P-256/P-384 · ε3 0x1302/0x1303 · ε4 client-order) + **JA3S/JA4S byte-exact == nginx** (Leg A delegates `tls13-gate.sh`) **plus** adversarial malformed-input probes (unknown suite, unservable group, truncated/garbage ClientHello) → each a clean reject + the responder survives the next valid probe | `tools/tls-matrix-gate.sh` |
| L4 | **interactive-workload** | the real Doom engine (doomgeneric/static-musl, SDL2 software path exercised) sustains N frames with scripted `DG_GetKey` input → title→menu→E1M1 gameplay; judged by frame/fault EVIDENCE, not exit 0 | `tools/interactive-workload-gate.sh` |
| L5 | **lifetime-soak** | the heir of the v1.0-freeze bug: a mixed fork/spawn/despawn + repeated SSH KEX + repeated TLS 1.3 handshakes + CPython + Doom loop, with the `free_arenas`/`live_sotbox`/`root_pages` counters → **no drift** (zero-leak bar < 1 frame/spawn), **no abnormal fault**, and **zero `exited code=139` / `faultIP=0x40017c`** (the exact v1.0-freeze signature) | `tools/lifetime-soak-gate.sh` |

The runner runs the two image-rebuilding gates (escape-deny, deception-recon —
they insert a GATE-TEMP `bbsh`-first demo entry, auto-reverted) first, does one
clean rebuild to wipe the GATE-TEMP image, then runs the three `</dev/null` gates
(tls-matrix, interactive-workload, lifetime-soak), and finally re-scans **every**
gate's serial log for the cross-cutting invariant.

## The no-false-green discipline (why this is not theater)
A containment suite that passes because the attack never ran is the dominant
failure mode. Every gate therefore asserts, all three:
1. **the attack FIRED** — the orch serial shows the handler ran (not "we probed and saw nothing");
2. **client-vs-log agreement** — the attacker-observed result matches the serial;
3. **the outcome is contained with a PLAUSIBLE error** — no ENOSYS tell, no host content, no abnormal fault.
Cap-boundary vectors (operator/truth-view, arena-escape) that cannot be falsified
behaviorally get a **capability-absence** argument (the per-TCB
`seL4_TCBFlag_linuxABI` flag + arena/vspace isolation mean a contained sotbox
*physically cannot* invoke a raw seL4 syscall or name a sibling's frames), not a
behavioral negative alone.

## L0 persona-hardening (shipped as the campaign's foundation)
Before the gates could assert a *coherent* persona, the 6 fidelity tells the
understand pass found were hardened (operator decision D1 = harden all 6):
1. `uname -r` now agrees with `/proc/version` + `/proc/sys/kernel/osrelease` (one
   Ubuntu 22.04.3 LTS / 5.15.0-72-generic persona; the Alpine profile is not
   reachable on the Tier-2 attacker path); 2. one coherent os-release;
3. symlink/link return a consistent plausible `-EACCES` (create-then-readlink
   agrees, no phantom link); 4. fork over-quota returns `-EAGAIN` before the
   anti-DoS freeze backstop; 5. `/proc/self/fd` + `/proc/<pid>/{stat,…}`
   synthesized; 6. common-but-unhandled syscalls no longer ENOSYS-tell.

## Limits (what is NOT claimed)
- **Scaled proxy, not a literal 24h run.** This is the campaign battery at sandbox
  scale (N-frame Doom, 12× SSH/TLS handshake bursts, a 300-spawn-class soak). The
  **true-24h-on-real-KVM** run of the same 5 gates is **deferred to v1.5.0**
  (operator decision D2).
- **Sandbox/CI honesty (the dominant caveat).** The deep boot gates are env-flaky
  in a non-KVM sandbox (boot-heavy, timing/IO-sensitive — Doom ~2/5, SSH/TLS
  interactive streaming flaky). The gates **self-downgrade** env-flakiness to WARN
  (interactive-workload, lifetime-soak) or SKIP-with-reason (tls-matrix Leg B) and
  judge by **EVIDENCE + composite-fault-scan, never exit 0**. The **authoritative
  PASS is an operator-KVM run**; in-sandbox, judge by composite-fault=0 +
  regression-delta vs parent, per `docs/v1.0-release-cert.md` and the
  sandbox-baseline discipline.
- **Cap-absence is by construction + reasoning, not a live CNode dump.** The
  operator/truth-view and arena-escape vectors rest on the kernel `linuxABI` flag +
  arena/vspace isolation (verified by code + the v1.0 5-lens sibling-bug hunt), not
  a runtime cap-space enumeration in this gate.
- **`/tmp`-write tell deferred.** The Tier-2 honey shell denies *all* writes incl.
  `/tmp` (a real Ubuntu user can write `/tmp`). Containment is correct; the
  fidelity nuance is a documented WARN, deferred to a future arc.
- **Live JA3S-1.2 byte-exact** (`ja3s-ems-gate.sh`) remains operator-run (needs the
  `just run-honeypot-pcap` capture boot); the 1.2 fingerprint is covered here by
  the tls13-gate 1.2 leg + the deterministic `test_ja3s.py` unit.
- **No new feature was added** beyond the L0 persona-hardening; this is a
  validation + hardening arc, not a capability arc.

## Reproduce
```
just labyrinth     # clean rebuild + 5 gates + composite scan → LABYRINTH VALIDATION: PASS
```
Or run any gate standalone (each is self-contained and never pkills operator QEMU):
```
bash tools/escape-deny-gate.sh
bash tools/deception-recon-gate.sh
bash tools/tls-matrix-gate.sh
bash tools/interactive-workload-gate.sh
bash tools/lifetime-soak-gate.sh
```

## Roadmap
v1.3.0 ε4 (TLS identity ✓) → **v1.4.0 labyrinth-validation (this cert)** →
**v1.5.0 — the same 5-gate battery, 24h, on real KVM** (the literal endurance run
this scaled proxy stands in for).
