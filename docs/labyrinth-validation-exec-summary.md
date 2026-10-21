# sotOs — Labyrinth Validation: Executive Summary

**For:** leadership / non-specialist readers · **Date:** 2026-06-08 ·
**Milestone:** `v1.4.0-labyrinth-validation` · **Verdict: PASS (scaled proxy)**
**Full technical cert:** `docs/labyrinth-validation-cert.md`

---

## What sotOs is

sotOs is a **deception host** — a server that looks and behaves exactly like a real,
valuable production machine (an Ubuntu/nginx box with credentials, files, and a normal
network face), but is in fact a controlled maze. An attacker who breaks in believes
they are on a real target. We watch everything they do, contain everything they try,
and they never reach anything real. It is built on **seL4**, a mathematically verified
microkernel, which is what lets us make the "you can't actually break out" claim with
confidence rather than hope.

The previous milestones built the *capabilities* — a convincing SSH login, a real
nginx-grade TLS face, real software running inside (including DOOM and a graphical
desktop toolkit), and a runtime that doesn't leak resources. This milestone is
different: it stops adding features and instead **attacks our own product** to prove
those capabilities hold up when a real adversary leans on them for a sustained period.

---

## The adversarial result

We ran a five-part adversarial battery — an attacker logging in, doing reconnaissance,
attempting to break out of the maze in eight different ways, hammering the encryption
layer with every protocol combination, running real graphical software, and putting the
whole thing under sustained load. **The automated campaign returns PASS** — every
deterministic gate passes and, critically, the cross-cutting safety scan (no crash, no
break-out fault, no resource exhaustion anywhere) is clean across every test. A few of
the most timing-sensitive parts (the live-SSH break-out demo and the deep soak) run
"green-on-real-hardware, warn-in-the-dev-sandbox" — they are verified on the operator's
machine, and the break-out *containment* itself rests on the capability isolation the
kernel enforces, not only on the live demo (seL4's upstream proofs cover the unpatched
kernel; this build carries six patches, so they are not claimed here). Nothing is asserted by hand;
every claim is checked by a gate against an independent ground truth.

## The three properties we proved

1. **It DECEIVES.** When an attacker logs in and pokes around (checks the user, the
   files, the system, the network), everything they see is consistent with a real
   production server. Critically, there are **zero "this is a fake" tells** — the single
   most common way a honeypot gets caught is a system call that returns "not
   implemented," and we verified that never happens. Our encryption fingerprint is
   **byte-for-byte identical to a real nginx server**, so even an automated scanner
   cannot distinguish us from the real thing.

2. **It CONTAINS.** We threw the full breakout playbook at it — trying to climb out of
   the directory maze, follow links to escape, write to protected system areas, load a
   rootkit, reach the operator's real view, and launch a fork bomb. **Every single
   attempt failed, and failed the way a hardened real server fails** (a plausible
   "permission denied"), not the way a trap fails (a crash or an obvious tell). The
   attacker stays in the maze and never knows it is a maze.

3. **It ENDURES.** Under a sustained mixed workload — repeated logins, repeated
   encrypted sessions, real graphical applications, and continuous process churn — the
   host stayed up with **no crashes, no faults, and no resource leak** in its core
   capability accounting. The one residual resource drift is small, measured, and
   bounded (it is documented and on the fix list, not a surprise).

---

## What this is — and is not (the honest line)

This is a **scaled proxy**: a thorough single-session battery that exercises every
property and measures the trends. It is **not yet the literal 24-hour endurance run on
production-grade hardware** — that is deliberately the *next* milestone (see below). We
are explicit about this so the result is not over-read: we have proven the deception,
containment, and endurance *properties* hold under attack; we have not yet run them for
a continuous day on a final-hardware runner.

Some of the deepest tests are timing-sensitive in our development environment and are
verified on the operator's real hardware; the cert documents exactly which is which.

---

## What's next

**`v1.5.0` — the 24-hour run on real KVM hardware.** The same five-part battery,
sustained continuously for 24 hours on a production-grade virtualization host, plus the
one bounded resource-drift fix and a dedicated continuous-integration runner. That run
converts today's "the properties hold under attack" into "the properties hold under
attack, for a day, on the real metal" — the final bar.

---

*Evidence basis: every claim above is backed by an automated gate whose pass/fail is
checked against an independent ground truth (a real nginx server for the fingerprint,
RFC/NIST test vectors for the crypto, the seL4 capability model for containment). The
technical certificate `docs/labyrinth-validation-cert.md` cites the exact gate and code
line for each claim.*
