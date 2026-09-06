> **Historical draft retained for comparison (2026-09-05).** The canonical source is [sotos-paper-reconciled.md](sotos-paper-reconciled.md). Its evidence and claim boundaries supersede outdated statements in this body. See [the reconciliation note](RECONCILIATION.md).

# sotOs: A Capability-Based Deception and Compatibility Host on seL4

**Draft — working paper. BASE4 Security.**

---

## Abstract

Honeypots earn their value by being believed. In practice they are betrayed by
their seams: emulated services that answer a beat too perfectly, kernels that
return `ENOSYS` for the syscalls real software actually makes, network stacks
whose fingerprints do not match the operating system they claim to be, and
containment that either leaks or crashes under load. We present **sotOs**, a
deception host built directly on the **seL4** microkernel, organized around a
single thesis: *a honeypot is most convincing when it runs the adversary's own
tooling, unmodified, while remaining provably contained and observable.*

sotOs combines (1) a Linux-ABI compatibility layer (**LucAs**) that runs
off-the-shelf, dynamically linked musl/Alpine binaries — busybox, CPython, SDL2,
GTK3, Doom, and (in progress) Wine — with no per-application special-casing; (2)
byte-exact network deception (JA3S/JA4S TLS fingerprints, TCP/IP option
coherence, a hand-rolled TLS 1.3 server, a full SSH-2.0 transport and interactive
shell) that matches real reference implementations, extended by *differential*
shell fidelity in which a reconnaissance battery run against a reference Alpine
exposes — and closes — every structural tell; (3) a capability-structured,
**zero-leak** runtime in which each guest ("sotbox") draws from a private seL4
untyped *arena* reclaimed in O(1) by a single capability revoke, with per-cell
anti-DoS quotas; and (4) a first-class observability path (**sottrace**) with
pcap/graph export and a "verified-invisible" property. We argue that
*compatibility is the force-multiplier of deception, not a departure from it*:
the same machinery that makes the host credible to a human operator makes it
credible to an automated adversary. We report the architecture, the deception
mechanisms, the compatibility milestones, the containment model, and a
gate-driven evaluation methodology, and we discuss the open problems on the path
to hosting arbitrary Windows software under Wine.

---

## 1. Introduction

A high-interaction honeypot promises the defender something a low-interaction one
cannot: the adversary's *behavior* — the commands they run, the tools they stage,
the lateral movement they attempt — observed in a controlled environment. The
promise is only kept if the environment is convincing enough that the adversary
treats it as a real target, and contained enough that letting them run real code
does not endanger the host or third parties.

These two requirements pull in opposite directions. Convincing high-interaction
behavior wants a *real* operating system that runs *real* software; safe
containment wants a *minimal*, *verifiable* substrate with hard isolation. The
usual compromises — a hardened Linux VM with monitoring, or a syscall-emulating
sandbox — give ground on one axis or the other. A monitored Linux VM is a real OS
but its containment is the Linux kernel's enormous attack surface; a
syscall-emulating sandbox is well-contained but its emulation is exactly where
detection lives, because real software exercises corners that emulators stub.

sotOs takes a different position. It is built on **seL4**, a microkernel with a
machine-checked proof of isolation, and it treats the Linux ABI not as something
to *emulate defensively* but as something to *host faithfully*. The guiding
thesis is:

> **Compatibility is the multiplier of deception.** A honeypot that runs the
> attacker's unmodified tooling — their `busybox`, their `python`, their scanner,
> eventually their Windows malware under Wine — is categorically more convincing
> than one that hardcodes responses, because there is no special case to trip
> over. The deception that no longer needs tricks is the strongest deception.

This reframes a long list of features not as a pivot but as a single program. The
network-deception work (matching TLS and TCP fingerprints byte-for-byte) and the
compatibility work (running real GTK3 over a real Wayland compositor) are the same
project seen from two sides: *remove every observable seam between sotOs and the
system it impersonates.*

**Contributions.**

1. **A capability-structured deception host on seL4** in which each guest process
   is a *sotbox* with a private untyped memory arena, giving O(1) wholesale
   reclamation and a measured zero-leak steady state under sustained churn.
2. **LucAs**, a Linux-ABI layer that runs *dynamically linked, off-the-shelf*
   musl/Alpine binaries via an in-guest musl `ld.so`, a real virtual filesystem
   (a baked `/usr` sysroot with symlinks), lazy file-backed `mmap`, futex-based
   threading, and the address-space semantics real loaders require (including
   fixed low-address reservations for the Wine preloader).
3. **Byte-exact network deception**: JA3S/JA4S TLS fingerprints and TCP/IP option
   blocks validated against nginx/Linux reference captures; a hand-rolled TLS 1.3
   server (X25519/P-256/P-384, the full nginx cipher set) interoperable with
   `openssl s_client`; a complete SSH-2.0 transport + RFC 4254 connection
   protocol that lets a real `ssh` client log in to an interactive, contained
   busybox shell streaming genuine canary content; and **differential terminal
   fidelity** — a reconnaissance battery diffed against a reference Alpine that
   drives the shell to zero structural tells (persona coherence per tier,
   synthesized-but-contained tooling, libc-internal interfaces, contained
   symlinks, `ENOSYS` elimination), the network-fingerprint discipline applied to
   the command line.
4. **A tiered containment model** in which a guest's privilege and the truthfulness
   of its observations are functions of its threat tier, enforced at the syscall
   and capability layers, validated by an adversarial "escape-deny" gate.
5. **A gate-driven evaluation methodology**: every capability is locked behind a
   reproducible boot-and-assert gate, and the headline workloads are *real
   programs* (Doom and SDL2 rendering to a Wayland compositor, CPython executing,
   GTK3 drawing a decorated window) used as compatibility evidence.

---

## 2. Threat Model and Goals

**Adversary.** A remote attacker who reaches sotOs over the network (SSH, HTTP/S),
fingerprints it, authenticates, obtains a shell, performs reconnaissance, and
stages and runs tooling — including, in the limit, native Linux and Windows
binaries. The adversary may also be *automated* (a scanner, a worm, a malware
sample) and may actively probe for "is this a honeypot / a sandbox?" tells.

**Defender goals.**

- **Deceive.** Present, at every layer the adversary can observe (network
  fingerprints, service banners, filesystem, process model, graphical desktop), a
  system indistinguishable from a real, somewhat-careless production host.
- **Contain.** Let the adversary run real code while guaranteeing they cannot
  escape the sotbox, corrupt the host, exhaust it, or reach real third parties;
  outbound effects are synthesized, not real.
- **Endure.** Survive sustained attack and long-running workloads with no resource
  leak, no privilege drift, and no abnormal fault.
- **Observe.** Record the adversary's behavior with high fidelity, exportable for
  analysis, while the observation itself remains invisible to the adversary.

**Non-goals.** sotOs is not a general-purpose desktop OS and does not aim for
performance parity with Linux. Its compatibility target is *fidelity to the ABI
that real software depends on*, not completeness for its own sake.

---

## 3. Architecture

sotOs runs as a set of seL4 user components. The trusted computing base is the
seL4 kernel plus a small root task; everything else is a user component
communicating over seL4 IPC with explicit capabilities.

```
            ┌───────────────────────── seL4 microkernel (TCB) ─────────────────────────┐
            │   capabilities · IPC · untyped memory · address spaces · threads          │
            └───────────────────────────────────────────────────────────────────────────┘
   root task ── delegates untyped ──► orch (orchestrator)
                                        │  spawns + supervises sotboxes
            ┌───────────────────────────┼───────────────────────────────────────┐
            ▼                            ▼                                         ▼
      LucAs per-sotbox             synth-srv (net deception)              honest Wayland
      Linux-ABI layer              TLS1.2/1.3 · SSH · JA3S · TCP-fp        compositor (wl_shm,
      (syscalls, VFS, mmap,        persona responders                     xdg_shell) + virtio
       threading, signals)                                                gpu/net/blk drivers
            │                                                                     ▲
            ▼                                                                     │
      guest sotbox (busybox, CPython, SDL2, GTK3, Doom, wine…) ──── wl protocol ──┘
```

**orch — the orchestrator.** orch owns the policy: it spawns sotboxes, assigns
each a threat tier, supervises the fault loop, routes IPC between guests and the
deception/compositor services, and reaps cells. It is the single point that turns
"a process faulted" into "a deception decision."

**LucAs — the Linux-ABI layer.** Each guest is a real ELF loaded into its own seL4
address space; its Linux syscalls are delivered to LucAs as faults and serviced
out-of-process. LucAs provides the surface that real software actually uses:

- A **virtual filesystem** with multiple backends — a baked, recursive `/usr`
  sysroot (`include`/`lib`/`share`/`bin`) carrying real musl libraries and their
  *symlinks*, a writable in-memory tree, a procfs (`/proc/self/{exe,maps,fd,…}`), a
  PTY backend, POSIX shared memory, and a binary store from which executables and
  the dynamic loader are fetched.
- **Dynamic linking**: the in-guest musl `ld.so` performs all `DT_NEEDED`
  resolution and relocation; sotOs only places the main image and the interpreter
  and backs `.so` segments lazily on first touch. Transitive multi-library
  closures (e.g. GTK3's ~57 libraries) load with no per-library special-casing.
- **Memory**: `brk`, anonymous and file-backed `mmap`, `mprotect`, guard pages,
  and — for real loaders such as the Wine preloader — *frame-less address-space
  reservations* (large `PROT_NONE` regions) with `MAP_FIXED` commit-into-reservation
  semantics.
- **Threading and signals**: `clone`/`pthread` over shared address spaces with a
  futex implementation (WAIT/WAKE/REQUEUE/CMP), and a Linux signal surface.

**synth-srv — the network deception responder.** A user component that terminates
inbound TCP and speaks the wire protocols an attacker probes, *byte-for-byte* like
a real server (Section 4).

**The honest compositor.** A from-scratch Wayland compositor that speaks the real
`wl_shm` / `xdg_shell` wire protocol over seL4 IPC, backed by virtio-gpu. It is
"honest" in that it serves real clients faithfully; the deception is in *what* it
presents (a canary desktop, a screenshot) to hostile clients, not in protocol
infidelity. Guest Wayland traffic is proxied by orch/LucAs, including `sendmsg`
byte-stream reassembly and `SCM_RIGHTS` fd passing for shared-memory pools.

**sotguard / sottrace — observability.** A tracing and policy substrate that
records syscalls, network events, capability operations, and anomaly signals into
ring buffers, exportable as pcap and as event graphs (Section 7).

---

## 4. Deception Mechanisms

### 4.1 Network fingerprint fidelity

Automated adversaries fingerprint before they trust. sotOs matches the
fingerprints of the system it impersonates rather than emitting a generic or
library-default signature.

- **TLS (JA3S/JA4S).** The ServerHello — chosen cipher, extension list and order,
  EC point formats, session-ticket and extended-master-secret extensions — is
  emitted to produce a JA3S/JA4S hash *identical* to a reference `nginx:alpine`.
  A key finding from this work: server cipher *selection policy* is itself a
  fingerprint — honoring client cipher order (as default nginx does) versus
  imposing server preference is observable, so the selection logic must match.
- **TCP/IP coherence.** SYN-ACK and RST option blocks (MSS, window scale, SACK,
  timestamps), DF bit, and IP-ID progression are matched per-path to a reference
  Linux capture; ICMP/UDP/established-TCP IP-IDs increment while SYN-ACK/RST are
  zero with DF set, and probe responses (ECN echo, NULL/Xmas behavior) follow the
  reference OS — measured from real captures rather than guessed.

### 4.2 A hand-rolled TLS 1.3 server

Rather than swap in a TLS library (whose own fingerprint would betray the host),
sotOs implements TLS 1.3 directly on cryptographic primitives: X25519 and
P-256/P-384 ECDHE, the full nginx suite set (AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305), HelloRetryRequest, RFC 8446 key schedule, and RSA-PSS
certificate signatures. It interoperates with `openssl s_client -tls1_3` across
all suites and with TLS 1.2 clients, while preserving the byte-exact JA3S/JA4S
fingerprint. Each layer was validated against *independent* ground truth (RFC
test vectors, NIST CAVP KATs, a Python `cryptography` oracle) to avoid the
classic trap of a self-written verifier sharing its implementation's bug.

### 4.3 A real SSH transport and interactive shell

sotOs answers `:22` with a complete SSH-2.0 implementation: curve25519-sha256 key
exchange, AES-128-CTR/HMAC-SHA-256 with the RFC 4253 KDF, public-key host
authentication (with the subtle, easily-missed requirement that SSH signs
`SHA256(H)`, not `H`, under RSASSA-PKCS1-v1.5), userauth, and the RFC 4254
connection protocol. A real `ssh` client completes the handshake, is rejected a
configurable number of times, then logs in to an **interactive busybox shell**
whose stdin/stdout are wired to the SSH channel. The attacker runs `cat
/etc/passwd`, `id`, `ls`, pipes — and sees genuine canary content streamed back
encrypted — while writes are contained ("Permission denied") and the session is
observed end-to-end. The *content* of that shell — whether its reconnaissance
surface withstands a careful adversary — is the subject of §4.6.

### 4.4 Graphical and process deception

For graphical interaction sotOs can present a "honey screenshot" of a plausible
desktop and synthesize realistic, timed input events; for process and filesystem
reconnaissance it presents a believable `/proc`, a populated filesystem tree with
planted (clearly-labeled-internally, attacker-visible) canary artifacts, and a
shell whose recon applets behave. `/proc/self/exe` returns the real executable
path to trusted compatibility guests but the expected decoy to untrusted attacker
shells — the truth a process sees is a function of its tier.

### 4.5 Tiered truth

Every sotbox carries a **threat tier**. The tier governs both privilege (what the
guest may do) and *epistemics* (what the guest is allowed to observe as true).
Tier-0 trusted compatibility guests see reality; higher tiers see progressively
more deception and tighter containment, up to a quarantine state that suspends and
reaps a misbehaving subtree. This single dial unifies "run real software
faithfully" and "lie convincingly to malware" without forking the code paths.

### 4.6 Recon-grade terminal fidelity

The same differential discipline that drives network-fingerprint fidelity (§4.1)
drives the shell. We run an identical reconnaissance battery — the commands an
attacker types in the first minutes of a session — on a reference Alpine 3.20 and
on the sotOs honey shell over SSH, and treat every *structural* divergence (a tool
reported "not found", a syscall returning `ENOSYS`, an answer wrong in kind rather
than in value) as a tell to close. The classes that surfaced are instructive
because each is a seam a careful adversary — or an automated anti-honeypot check —
would probe, and each fix preserves containment:

- **Persona coherence, per tier.** One identity must hold across `uname`,
  `/etc/os-release`, `/etc/alpine-release`, `/etc/hostname`, `/proc/version`, and
  `/sys/kernel/*` — *and it is tier-dependent*: the Tier-2 canary presents a
  production-database persona (`prod-db-01`) while compatibility guests present the
  host's own Alpine identity, so the nodename `uname -n` reports must equal the
  `/etc/hostname` the same session reads. A regression in which making the
  compatibility persona coherent silently desynchronized the canary's was caught
  precisely because that cross-check (`uname -n` vs `hostname`) is what a suspicious
  adversary runs.
- **Missing tools, synthesized and contained.** A real Alpine *always* has its
  package manager; `apk`'s absence is a categorical tell. sotOs serves `apk` (and
  `getconf`) as containment-respecting facades: byte-credible output for read-only
  probes (`apk --version`, `apk info`), and for mutating operations the *real*
  "no repository cache" error — which reads as a network-restricted box *and*
  contains the attacker (no real install can occur). The facade is a `#!`-script
  resolved by the existing shell, so it adds no trusted code.
- **libc-internal interfaces.** `realpath(3)` — used by `realpath`, `readlink -f`,
  and countless build tools — canonicalizes by opening the target `O_PATH` and
  reading the magic `/proc/self/fd/N` link; without that link it fails `EINVAL`.
  Serving the per-descriptor link closes a whole family of failures at once. This
  is the recurring shape: a visible tool breaks because of an *invisible* kernel
  interface it depends on, found only by tracing the real binary.
- **Contained symlinks.** Attacker-created symlinks (`ln -s` in writable space) are
  recorded in a per-session table so `readlink` and `ls -l` behave like Linux, but
  `open` does *not* follow them — a symlink to `/etc/shadow` still cannot be read
  *through the link*. Fidelity and containment are reconciled by surfacing the
  metadata of the edge without ever traversing it.
- **`ENOSYS` elimination.** A real kernel rarely returns `ENOSYS` for a common
  syscall; `ls`/`id` calling `llistxattr` and receiving `ENOSYS` is a
  strace-visible tell, closed to the believable no-op (an empty extended-attribute
  list) rather than left to betray the host under tracing.
- **Version coherence.** Even the busybox build banner must agree with the `apk`
  metadata (`v1.36.1`), down to the build-date string.
- **A real vDSO, not a placeholder.** The guest's `[vdso]` is a genuine, dumpable
  ELF resolved through `AT_SYSINFO_EHDR` — not a synthetic `/proc/maps` line with no
  backing object — so an adversary who dumps the region finds the shared object a
  real Linux process would, and the time-syscalls it serves run fault-free (§8.4).

After these closures the reconnaissance battery shows no structural divergence from
the reference Alpine across the probed surface — the shell is differentially
matched, not merely plausible.

---

## 5. The Compatibility Host

The compatibility thesis is validated by *running real programs*. Each is
off-the-shelf, dynamically linked, and runs with no application-specific code in
sotOs — orch merely supplies an environment.

- **busybox** — an interactive `sh -i` honey shell with pipes, redirection, recon
  applets, and contained writes.
- **CPython 3.12** — the real interpreter (heavy arena, stdlib zip mount) executing
  attacker-supplied scripts, contained.
- **SDL2 (software renderer)** — the unmodified Alpine SDL2 driving its Wayland
  backend over `wl_shm` with no EGL.
- **Doom** — doomgeneric and Chocolate Doom rendering real frames, first to a
  framebuffer and then over the Wayland compositor through dynamic SDL2.
- **GTK3** — an unmodified Alpine `gtk3-demo` rendering a decorated demo-browser
  window over `wl_shm`, including client-side decorations, theme, fonts, image
  loading, and pointer-driven cursor-pool growth.
- **Wine (in progress)** — see Section 8.3.

The path to each of these surfaced *reusable* substrate work — a real VFS with
symlinks, unique inodes so musl's loader does not dedup distinct libraries,
byte-stream Wayland transport with `SCM_RIGHTS`, `xdg_shell`, read-only
`MAP_SHARED` file mmap, a `statfs` ABI fix, futex wake register restoration, a
heavy memory arena — each of which benefits *every* guest, not just the program
that motivated it. This is the compatibility thesis in microcosm: the work to run
one real program correctly removes a seam for all of them.

---

## 6. Containment and the Zero-Leak Runtime

Running real, hostile code safely is a memory- and capability-management problem.

**Per-sotbox arenas.** Each sotbox's kernel objects are allocated from a single
delegated untyped memory *arena* via a minimal custom allocator. Reaping a sotbox
is one `seL4_CNode_Revoke` of the arena's untyped — O(1) wholesale reclamation —
sidestepping the LIFO free-path limitations of a shared allocator. This is what
lets sotOs churn hundreds of spawn/teardown cycles where a naive monotonic
allocator wedges after a dozen.

**Zero leak, measured.** The last residual — a client-vspace bookkeeping leak of a
few frames per spawn — was closed with per-sotbox page-table-aligned windows whose
arena-backed leaf frames are freed by the revoke. Under a soak harness the
steady-state memory band is flat and the survival rate is 100%, with the leak
watermark at zero.

**Anti-DoS.** Per-cell fork/clone quotas freeze a fork bomb (including a nested
bomb): the offending subtree is moved to a higher tier, its threads suspended, and
the subtree reaped by the same arena revoke. CPU-spin and network-flood vectors
are bounded analogously.

**Address-space discipline.** The fixed low-address reservations real loaders
require (the Wine preloader reserves the DOS area, a ~1.7 GiB low window, and a
high top-down window before the PE loader runs) are honored as *frame-less logical
reservations* — recorded, never committed as physical frames — with `MAP_FIXED`
and `mprotect` committing only the touched sub-ranges, and the non-fixed mmap
allocator routing around reserved windows.

**Kernel-level deception/ABI fixes.** A small set of seL4 kernel patches support
the model — most notably a per-TCB "Linux ABI" flag that forces unrecognized
syscalls to fault into LucAs rather than be rejected by the kernel, resolving a
collision between a guest's `poll(-1)` and the seL4 syscall ABI.

---

## 7. Observability

**sottrace** records syscall enter/exit, network events, capability operations,
tier transitions, and anomaly signals into per-source ring buffers with a global
monotonic order. Traces export as **pcap** (for inspection in standard tooling)
and as **event/flow graphs**. A design objective is **verified invisibility**: the
observation path introduces no behavior the adversary can detect (no timing
artifact in the deception responses, no extra syscall the guest can see). The
validation-campaign certificates report the host as deceiving, containing,
enduring, *and* invisible across the probed surface.

---

## 8. Evaluation

### 8.1 Methodology: gate-driven development

Every capability in sotOs is locked behind a **gate** — a script that boots the
image headless (or drives it via emulator input injection), exercises the
capability, and asserts pass/fail on the serial log. Gates are the unit of truth:
a feature is "done" when its gate is green and the regression gates stay green.
Debugging follows an empirical discipline — reproduce, instrument, *refute*
hypotheses against ground truth, fix, verify no regression — rather than reasoning
in the abstract. Several subtle bugs in this work were found only because a live
probe refuted a plausible code-reading.

An adversarial **escape-deny** gate throws a battery of escape attempts — `..`
traversal, symlink-to-sensitive-file, `/proc/self/fd`, sensitive-zone and
persistence writes — and asserts each is contained and that no *real* secret
reaches the attacker. This gate sharpened a subtle distinction the deception model
depends on: an intentional **honeytoken** — a fake `/etc/shadow` hash served as
bait, which a real root *can* read and which a honeypot *wants* the attacker to
waste time cracking — is a deception asset, not a leak. A secret-detector that
flags it conflates bait with failure; the gate must whitelist the known
honeytokens while still failing on any non-bait secret. The honeytoken is the rare
case where the most convincing thing to *show* the adversary is precisely what a
naive leak-detector forbids.

### 8.2 Workloads as evidence

The headline compatibility workloads double as evaluation: Doom and SDL2 render
hundreds of real frames over the Wayland compositor with zero faults; CPython
executes and is reaped with zero leak; GTK3 renders a decorated window whose
committed pixels match the client's cairo output. These are not micro-benchmarks;
they are *the adversary's plausible tooling*, run to completion.

The deception surface is evaluated the same way the fingerprints are: a
reconnaissance battery is run on a reference Alpine 3.20 and on the honey shell
over SSH, and the per-command outputs are diffed; the pass condition is *no
structural divergence* across the battery (§4.6), with the escape-deny gate
(§8.1) asserting containment over the same shell. Treating "real Alpine" as the
oracle makes recon fidelity a measured property rather than a matter of judgment.

### 8.3 Wine: a progress report

Hosting Windows software under Wine is the compatibility frontier. The
architectural decision that de-risks it is to use Wine's native **winewayland**
driver against the existing honest compositor rather than porting an X server.
The bring-up, on top of the address-space-reservation work, has cleared a chain of
substrate gaps — each a reusable fix: routing `execve` of a real binary to the
binary store rather than the shell multi-call binary; forwarding the environment
across `execve`; returning the real executable path through `/proc/self/exe` (and
`readlinkat`, which musl's `readlink` lowers to); serving a real `/usr/bin`
directory and bare-`/lib` so `realpath` resolves every path component; and
shipping the dynamic loader as a guest-openable file so the preloader can map the
loader's interpreter itself. With these, **the `wine` loader runs, the
wine-preloader runs and its Windows-range reservations succeed via the
frame-less-reservation path, and `ntdll.so` loads and runs**; the current frontier
is the segment-ABI/loader-bootstrap layer (the re-launched loader's CPU state),
followed by `wineserver` IPC and the `%fs`/`%gs` TEB/PEB setup. The methodology
note generalizes: each wall was a *missing ABI behavior real software depends on*,
and fixing it removed a seam for every future guest.

### 8.4 Syscall-latency overhead, and a vDSO that erases it

All latency figures here are measured on **bare-metal Fedora with native KVM** —
never under WSL2/Hyper-V, whose virtualized timing is unrepresentative and which the
harness refuses outright (it aborts if `/proc/version` shows a Microsoft/WSL kernel)
— and on an isolated, frequency-pinned core (turbo off, SMT siblings offline,
`taskset`-pinned under `isolcpus`/`nohz_full`), reading cycles via `lfence;rdtsc`.

Emulating the Linux ABI by reflecting each guest `syscall` as an seL4
`UnknownSyscall` fault to LucAs imposes a measurable per-call latency. In the guest a
raw `getpid` costs ≈21.2k cycles and `clock_gettime` ≈38.6k, against 662 and 848
cycles for the *same* raw-syscall binary on the host. A controlled A/B — eliding each
stage of the fast path in turn — localizes the cost: the microkernel mechanics are
cheap (`seL4_TCB_ReadRegisters` ≈759 cycles, ≈4%; register write-back and dispatch
under 1% each), and the dominant, irreducible component is the **seL4 fault
round-trip itself (≈99.7%)**. The remainder is the per-syscall
deception/observability instrumentation, retained for security-relevant syscalls and
bypassed for security-irrelevant trivial ones. The fault *mechanism*, not the
handler, is the floor — and the only way below it is to not fault.

For the calls Linux itself answers without a syscall — `clock_gettime`,
`gettimeofday`, `time`, `clock_getres`, `getcpu` — we provide exactly that. sotOs
maps a real **vDSO** into every guest: a position-independent ELF plus a read-only
data page (`vvar`) holding the TSC→time parameters, advertised through the
`AT_SYSINFO_EHDR` auxiliary vector. The guest's *unmodified* libc (musl or glibc)
discovers and resolves it and reads the clock entirely in user space — `rdtsc` plus a
multiply-shift against `vvar` — with **no fault and no round-trip to the handler**. A
libc `clock_gettime` then costs **258 cycles** in the guest: fault-free, ≈149× below
the 38.6k trap path (same boot), **within ≈2× of the host's own libc/vDSO
`clock_gettime` (126 cycles — the same mechanism)**, and well below the 848-cycle
native *raw* syscall. The impersonated call runs in user space, in the same league as
the host's fault-free path rather than the trap.

| path | cycles (min) |
|---|--:|
| native `getpid` (raw syscall) | 662 |
| native `clock_gettime` (raw syscall) | 848 |
| native `clock_gettime` (libc / host vDSO) | 126 |
| guest `getpid` (fault → LucAs) | 21,222 |
| guest `clock_gettime` (fault → LucAs) | 38,568 |
| **guest `clock_gettime` via vDSO** | **258** |

The vDSO is also a fidelity win. Previously `[vdso]` appeared in the guest's
`/proc/<pid>/maps` as a synthetic line with no backing object — a region an adversary
could dump to find nothing. It is now a real, version-correct, dumpable ELF resolved
through the standard `AT_SYSINFO_EHDR` path, removing a fingerprintable artifact while
improving performance: the same mechanism that makes the host faster makes it harder
to tell apart.

---

## 9. Related Work

**Honeypots.** Low-interaction honeypots (e.g. emulated-service frameworks) are
easy to deploy but easy to fingerprint; high-interaction honeypots use real OSes
and pay in containment risk and operational cost. sotOs occupies a new point:
real-software fidelity *with* a proof-backed isolation substrate, and fingerprint
fidelity as a first-class engineering target.

**Microkernels and seL4.** seL4's verified isolation makes it an attractive TCB
for security-critical hosting. sotOs builds a Linux-ABI personality on top, in the
spirit of multiserver/personality systems, but oriented toward deception and
contained execution rather than general multiserver OS construction.

**Syscall-emulation sandboxes.** Systems that interpose on the Linux syscall
interface for isolation share LucAs's mechanism but invert the goal: where a
sandbox narrows and stubs to contain, sotOs *widens and faithfully implements* to
remain undetectable, and pushes containment into the capability layer beneath.

**Wine.** Wine is the established path to running Windows software on
POSIX-with-a-display; running it on a non-Linux capability host is, to our
knowledge, novel, and exercises the Linux ABI far harder than typical guests.

*(A full literature comparison and citations are deferred in this draft.)*

---

## 10. Limitations and Future Work

- **Validation scale.** The endurance and 3-malware-concurrent validation results
  reported here are *scaled proxies*; a literal multi-day run on KVM-backed CI is
  future work.
- **Wine** is mid-bring-up (Section 8.3); a full Win32 GUI under winewayland
  remains the marquee compatibility goal.
- **Graphics acceleration** is software-only by design (no EGL/GL); a DRM/GBM path
  is deferred.
- **Fingerprint coverage** is validated against specific reference captures; a
  broader matrix (more OS/service personas) would strengthen the deception claim.
- **Terminal-fidelity scope.** The differential shell battery is validated against
  one reference persona (Alpine 3.20) over its probed command set; some closures
  are deliberately shallow where depth is not yet warranted — the busybox banner is
  re-stamped rather than rebuilt at 1.36.1 (so applet-list parity is approximate),
  and contained symlinks surface metadata without being followed by `open`. A
  larger battery and a behavioral (not just output) differential are future work.
- **TCB surface of the deception services** themselves is in user space but
  warrants the same adversarial review applied to the containment core.
- **Fast-path scope and load sensitivity.** The fault-free path covers the syscalls
  Linux exposes through the vDSO (the clock/`getcpu` family); `getpid` and the
  general trapping syscalls remain at the seL4 fault floor, since they are not vDSO
  functions. The trap-path absolutes are measured on an isolated core but scale with
  host background load (the LLC and memory bandwidth are shared chip-wide, not
  isolated by `isolcpus`), so a quiescent host yields a lower floor; the cross-call
  ratio (≈149×) and the sub-native vDSO figure are robust to this.

---

## 11. Conclusion

sotOs argues, and demonstrates in working software, that the two classic enemies
of high-interaction deception — detectability and containment risk — are best
defeated together. By hosting the adversary's real, unmodified tooling on a
capability-based, verified-isolation microkernel, and by matching the impersonated
system byte-for-byte at the network and ABI layers, the host removes the seams a
careful adversary would probe while keeping a hard, O(1)-reclaimable boundary
around everything they run. *Compatibility is not a detour from deception; it is
its sharpest instrument.*

---

*Draft status: this is a working-paper borrador. Sections 4–8 reflect implemented
and gated functionality; Section 8.3 (Wine) is an in-progress bring-up report.
Citations, formal evaluation tables, and a figure set are to be added.*
