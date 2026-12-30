# sotOs · the one-page pitch

**sotOs is a deception host: a server that looks and behaves exactly like a real,
valuable production machine, but is in fact a controlled maze.** An attacker who breaks
in believes they are on a real Ubuntu/nginx box with real credentials, files, and a
normal network face. In reality, a privileged operator watches everything they do,
contains everything they try, and they never reach anything real.

What makes it different from every canary-file or honeypot tool: the deception is built
**into the operating system itself**, on top of **sotKernel** — its own capability
microkernel, under 10,000 lines. Every box holds only the capabilities it was given, and
nothing outside it can be named without one. The kernel's memory core is checked with formal
tools; the kernel as a whole is **not** formally verified.

## The hook — an asymmetry the attacker cannot see

Every program runs inside a **sotBox** (an isolated sandbox). sotOs can silently move a
sotBox between three **tiers** without the program ever noticing:

- **Tier 0 — pass-through:** real system calls, real files. The default.
- **Tier 1 — silenced:** what the program writes goes to a private view that only its own
  process tree can read back; the real files never change. When the view is full it gets
  `ENOSPC`, as on any full disk.
- **Tier 2 — isolated:** the program's reads return convincing decoy (**canary**)
  content — a fabricated `/etc/passwd`, planted cloud credentials — instead of real data.

Run `cat /etc/passwd` and a Tier-0 sotBox sees the real file; a Tier-2 sotBox sees
canary credentials designed to lure malware into revealing intent. **What a contained
program is told keeps adding up, and the operator always knows the tier.** A file it
writes, truncates, moves, deletes or `chmod`s reads back that way, to it and to its whole
process tree, before and after it falls; nobody outside sees the change. That is what is
measured (`just gate-coherence`, on a program that falls from Tier 0 to Tier 2 and on two
simultaneous SSH sessions), and it is the whole claim: not that a program can never tell.
Timing, `chown` and timestamps are among what still gives it away; the list is in
[ADR 0013](decisions/0013-everything-is-testimony.md), «Límites».

## Why existing deception falls short

Most deception engines (canary files, honeyfiles, classic Linux honeypots) run as
*user-space tools above the very kernel the attacker controls*. A determined adversary
can tell: one unimplemented system call returning "not implemented" is the single most
common honeypot tell, and one path-traversal or symlink escape reaches the real host.
sotOs answers both: deception lives in the substrate, and containment is enforced by the
microkernel's capabilities.  On this branch that kernel is sotKernel, sotOs's own: each
module carries its declared verification level (L0 tests/fuzz, L1 CBMC, L2 Frama-C, see
`sotkernel/docs/`), which is not a whole-kernel proof, and nothing here claims one.

## What we proved (`v1.4.0-labyrinth-validation`, PASS — scaled proxy)

We stopped adding features and **attacked our own product** with a five-part adversarial
battery — recon, eight break-out attempts, the full TLS protocol matrix, real graphical
software, and sustained load. Every deterministic gate passes and the cross-cutting
safety scan (no crash, no break-out fault, no resource exhaustion) is clean everywhere.

- **It DECEIVES.** Zero "this is fake" tells; the TLS fingerprint (JA3S/JA4S) is
  **byte-for-byte identical to a real `nginx:alpine`**, verified live and against
  RFC/NIST vectors — even an automated scanner cannot distinguish it. A real `ssh`
  client completes a real handshake and lands in a real busybox shell.
- **It CONTAINS.** The full breakout playbook — directory traversal, symlink escape,
  writes to protected areas, rootkit load, reaching the operator's real view, fork
  bombs — **every attempt failed the way a hardened real server fails** (a plausible
  "permission denied"), never with a crash or a tell. It also rests on structure: a box
  has no capability for what is outside it, so there is nothing for it to ask for.
- **It ENDURES.** Under sustained mixed workload the host stays up with no crashes, no
  faults, and **zero-leak** capability accounting (measured drift 0.000 frames/spawn).

Every claim maps to an automated gate checked against an independent ground truth (real
nginx for the fingerprint, RFC/NIST vectors for crypto, a packet capture for what leaves);
the technical cert `docs/labyrinth-validation-cert.md` cites the exact gate and code line.

## The honest line — and what's next

`v1.4` is a **scaled proxy**: a thorough single-session battery that measures and
extrapolates, not yet a literal 24-hour run on production hardware. **`v1.5` is exactly
that bar** — the same battery sustained for 24 hours on real KVM, producing an
auditable evidence bundle (build hash, serial logs, a flat memory timeseries, a
zero-fault safety scan). The harness is built and self-tested (25 reboots, zero faults,
zero leak); the literal 24-hour run is the operator's immediate next step. We state this
plainly so the result is not over-read. *(`docs/v1.5-endurance-cert.md`)*

In parallel, the **`v2.x` compatibility line** runs real, unmodified software inside a
sotBox — busybox, CPython 3.12, OpenSSL, DOOM, and GTK3 rendering over a native in-OS
Wayland compositor — because the more real software the maze can run convincingly, the
better the deception.

## Why it could matter

- Deception built **into the OS at the capability level** is indistinguishable from
  inside, where user-space tools are not.
- The substrate is **sotKernel**, a capability microkernel small enough to check module
  by module (TCB under 10k lines, each module at its declared level).  That is not a
  proof of the whole kernel, and the deception layer above it is checked by gates.
- A blue/red/threat-intel team can drop a suspicious binary onto sotOs, run it
  unmodified, and watch it be detected, deceived, and contained — all on the operator
  console, all observed by an instrumentation plane (`sottrace`) that is **invisible by
  construction** (`ptrace` returns "not traced"; there is no in-guest tracer to find).

## Read more

- `README.md` — technical orientation, architecture, build & run.
- `docs/labyrinth-validation-cert.md` / `-exec-summary.md` — the v1.4 adversarial result.
- `docs/v1.5-endurance-cert.md` — the 24-hour endurance methodology and evidence bundle.
- `docs/terminology.md` — the neutral runtime naming reference.

## Contact

BASE4 Security · R&D.
‹preferred contact email — confirm before submitting›
