# Architecture Decision Records

- [0001] Use seL4 as kernel base
- [0002] libsel4 raw, no userland framework
- [0003] STO as core abstraction
- [0004] Optimistic concurrency control over locking
- [0005] Use Isabelle/HOL, not Coq, for sotOs proofs
- [0006] cap_ext scope v1: STO objects only
- [0007] Manual Isabelle specs, no AutoCorres in v1
- [0008 · Inherit test suites and design patterns, not source code](0008-inherit-tests-and-patterns-not-code.md)
- [0008 · Repository structure and code style](0008-repository-structure-and-style.md) — accepted, in progress; [implementation plan](../plans/repository-cleanup.md)
- [0009 · Hybrid guests on sotHyper: own Linux and real Windows](0009-hybrid-guests.md) — accepted 2026-12-19
- [0010 · What sotKernel does with an NMI](0010-nmi-policy.md) — accepted 2026-12-25
- [0011 · What invariant 2 guarantees when the host changes pace](0011-invariant-2-and-the-hosts-pace.md) — accepted 2026-12-25: state the limit now; pin the core and its pace on bare metal after K-003; no scaling by APERF/MPERF
- [0012 · sotLinux: an own distribution, and its first deliverable for sotHyper](0012-sotlinux.md) — accepted 2026-12-25, with six qualifications; amended the same day: its first version carries two profiles, `guest-test` and `minimal`; the distribution lives in a repository of its own
- [0013 · Everything is testimony: what sotOs may answer after it has lied](0013-everything-is-testimony.md) — accepted 2026-12-29 except decision 3, which waits for an experiment; the four laws are invariants of sotOs (decision 1). In the tree: the session obeys law 1, a fallen process tree gets its own view of the files (decision 2, signed), procd records every tier change before it happens and holds the box otherwise (decision 4, signed), and sends it off the machine first, through a UART only it can write to (decision 5, signed), nothing one view does reaches another (law 2: files, permissions, symlinks, `/dev/shm`, inotify, local sockets, signals), the commitment index observes
