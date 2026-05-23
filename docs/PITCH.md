# sotOs · the one-page pitch

A capability-based OS in pure C on top of seL4 (the formally verified microkernel) that **runs unmodified Linux binaries inside transactional deception containers**. The container is called a **sotBox**.

## The hook

Run `cat /etc/passwd` on most systems and the program sees the truth. On sotOs, a sotBox in Tier 2 (Mirror Phantom) sees credentials that look real but are sentinel-planted honey · designed to attract malware into exfiltrating, signaling intent. The same program in Tier 0 sees the actual file. The program can't tell which tier it's in. A privileged sotShell operator can.

The asymmetry is the killer feature.

## What's there today (2026-05-22)

Eight milestones (L1-L8) of the spec are minimal-viable complete:

- **L1-L3** · sotOs runs static Linux ELF binaries. busybox `sh -c "ls /etc | grep passwd"` works end-to-end (sh forks, ls + grep execve, pipe + dup2 connect them, sh wait4s · the `passwd` line prints, filtered).
- **L3c** · `cat /proc/self/maps` returns a credible Linux process map · synthesized from sotBox state, never leaking seL4 frame addresses.
- **L4** · sotShell native binary queries the orchestrator via IPC, prints `sotinfo` revealing every sotBox + tier + pid. Tagline: "you are NOT on Linux. you are on sotOs."
- **L5** · Per-spawn identity profile (Alpine 3.18 default, Ubuntu 22.04.3 LTS alternative). `cat /etc/os-release` reads as either, switchable.
- **L6** · Tier 1 Ghost Mode. Tier 1 sotBoxes call write(), get a success return, but no bytes reach the serial console. Binary believes it printed; operator sees `[ghost] ... SILENT (rollback #N)` log.
- **L7** · Tier 2 Mirror Phantom. Tier 2 sotBoxes read /etc/passwd and see honey users (admin, backer, ops) with sentinel-marker password hashes. Real /etc/passwd never exposed.
- **L8** · Honey-access telemetry. Every Tier 2 read of a honey file gets logged + counted per sotBox. The count is exposed via sotinfo · operator sees attack intent.

A single QEMU boot exercises L4+L5+L6+L7+L8 demos in sequence; the regression smoke script `scripts/smoke-l1-l8.sh` greps for 14 milestone signatures.

## What's new (2026-05-22)

- **Deception engine end-to-end**: Forman-Ricci curvature monitor
  fires `[sotfs-θ] RANSOMWARE candidate` on synthetic ransomware
  fixture · sentinel as sibling process drives tier promotion via
  IPC round-trip · Tier 1 silences write + sendto · Tier 2 swaps
  to honey content + phantom internet stub.

- **Operator console with 18+ commands**: sotShell ls / cat /
  mkdir / rm / tail / grep / plant / ghost / phantom / clear /
  promote / kill / sotinfo / list / sotnet / help / quit + interactive
  mode triggered by typing at QEMU serial console.

- **Three sibling processes** spawned by root:
  - sotOs-lucas-orch (LUCAS Linux ABI translator)
  - sotOs-sto (transactional object server)
  - sotOs-sentinel (anomaly detector + tier promoter)
  - sotOs-shell (operator console)
  All capability-isolated via seL4 IPC.

- **OpenBSD lineage vendored**: strlcpy/strlcat, arc4random
  ChaCha20 PRNG, mmap guard pages + ASLR jitter, pledge templates
  with sentinel audit trail.

- **41/41 smoke** regression checks across L1-L10 + sotFS workstream
  + sotNet workstream + sotShell + sentinel demos.

## Why it could matter

- Most deception engines run as Linux user-space tools (canaries, honey files) and a determined attacker can tell. sotOs builds deception **into the OS at the capability level**, indistinguishable from inside.
- The seL4 substrate is formally verified · the foundation of the deception is itself proven correct (8.7K LOC kernel, with refinement proofs to high-level spec).
- Cybersecurity teams can drop a suspicious binary onto sotOs, run it, and watch the sentinel detect, log, deceive · all without modifying the binary, all observable on the operator console.

## What's next

- **L9-L11 sotBox Gráfico**: native Wayland compositor + shadow GUI for graphical-malware analysis. Architecture sketched in spec §12.5.
- **sotNet-δ full**: STO-backed transactional sendto for Tier 1/2 network phantom (Phase 1 in-tree; Phases 2-3 ongoing).
- **Adoption story**: this is BASE4 Security R&D internal work. Designed for red/blue/threat-intel teams that need a transparent-deception runtime they can trust line-by-line.

## Read more

- Spec: `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`
- README: `README.md` (technical orientation, layout, quick-start)
- ADR-005: `docs/superpowers/specs/2026-05-21-adr-005-sel4-syscall-rsp-save.md` (kernel patch · seL4 doesn't preserve user RSP across the `syscall` trap; we fix it)

## Contact

Internal R&D · BASE4 Security. Maintainer: Lucas Sotomayor (`lasotomayor20@gmail.com`).
