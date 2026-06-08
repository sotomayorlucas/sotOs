# Onboarding · sotOs

Welcome. This guide gets you from `git clone` to a green smoke run
in about thirty minutes, and then points you at the right files to
make your first real contribution.

If you have read the project `README.md` (now the unified project
document — what sotOs is, the architecture, the milestone lines, build
& validation) you can skim section 1.

---

## 1 · What is sotOs

**sotOs is a capability-based operating system that runs unmodified
Linux binaries inside transactional deception containers.** The
substrate is [seL4](https://sel4.systems/) (the formally verified
microkernel). The container is called a **sotBox**. Every sotBox
gets a Linux-shaped ABI through a userland translator called
**LUCAS**, and a three-tier deception state machine called **STAR**
decides whether the binary sees real state (Tier 0), silenced
writes (Tier 1 · Silenced Mode), or anomaly-installed canary content
(Tier 2 · isolated-write path).

The killer feature is the asymmetry · **the binary cannot tell
which tier it is in; the privileged sotShell operator can.** This
asymmetry holds at the capability layer, not at user-space, which
is what distinguishes sotOs from canary-files / honeypot tools that
a determined attacker can detect. The deception is built into the
OS, not bolted on top.

This is BASE4 Security R&D · designed for red / blue / threat-intel
teams that need a transparent-deception runtime they can audit line
by line.

### Current status

The L1-L10 "killer-feature" roadmap below is long done. The project
now ships along **two milestone lines on `main`** (full detail in
`README.md` → *The milestone lines*):

- **`v1.x` deception-host** — prove it *deceives / contains / endures*:
  TLS 1.2/1.3 byte-exact JA3S/JA4S vs nginx + real SSH transport
  (v1.0-v1.3), the **`v1.4` labyrinth** adversarial campaign, and the
  **`v1.5` 24h-real-KVM endurance** harness (OPENED · smoke-validated).
- **`v2.x` compatibility-host** — run real unmodified software with no
  special-casing: DOOM / SDL2 / **GTK3 over a real Wayland compositor**
  (`v2.4-compat-host`).

So the L1-L10 smoke (§5) is the *bring-up* gate; the deeper proof lives
in the gate battery + validation runners (also §5). Terminology was
neutralized along the way (`ghost→silenced`, `phantom→synth`,
`sentinel→anomaly`, … · see `docs/terminology.md`).

---

## 2 · 5-minute quickstart

These commands assume **Fedora 44** (the bootstrap script is
Fedora-specific · see section 4 for Ubuntu / other distros). They
also assume a host with **KVM enabled** (`/dev/kvm` accessible to
your user); QEMU runs with `-enable-kvm -cpu host` and will fail
without it.

```bash
git clone <repo-url> sotOs
cd sotOs
just bootstrap          # installs deps · clones 6 seL4 repos into external/ (~5 GB)
just configure          # CMake (idempotent · uses settings.cmake)
just build              # ninja-builds kernel + orch + sotShell + busybox + tests
just run                # boots in QEMU · serial stdio shows the L1-L10 demo
```

The first `just build` takes 5-10 minutes on a modern laptop.
Incremental builds are seconds.

### What to expect on the serial console

When `just run` boots cleanly you should see, in order:

| Signal | Source | Meaning |
|---|---|---|
| `[orch] BOOTSTRAP · 16 untypeds delegated · vka ready` | orch | root delegated untypeds to orch; the allocator is up |
| `[orch] PROMOTE pid=N tier 0 → 1 (Silenced Mode · writes silenced)` | orch | STAR promoted a sotBox to Tier 1 |
| `[silenced] pid=N write(fd=1, ..., M bytes) · SILENT (rollback #K)` | LUCAS | Tier-1 write silently dropped (L6) |
| `[vfs] TIER 2 · canary content active` | LUCAS VFS | Tier-2 VFS switched to canary backend (L7) |
| `[canary] pid=N read /etc/passwd · count=1` | LUCAS | Canary-read telemetry per sotBox (L8) |
| `admin:x:1000:...` + `backer:x:1001:...` + `ops:x:1002:...` | canary | Anomaly-installed users · proof the deception is live |
| `[vfs] profile = UBUNTU` | LUCAS VFS | L5 profile switch · Ubuntu identity active |
| `[sotfs-θ] RANSOMWARE candidate · pid=N` | sotFS | Forman-Ricci curvature monitor fired on fixture (L9) |
| `[vfs] /dev/p mounted · 4 entries` | LUCAS VFS | PTY VFS backend mounted (L10) |
| `[anomaly-ext] operator promoted pid=N to tier=T` | anomaly-ext | Audit trail from operator-driven tier toggles |
| `sotos>` | sotShell | Operator console prompt · type `help` for commands |

If `just run` reaches the `sotos>` prompt and a few of the
deception signals fire, the demo is working. Run `bash
scripts/smoke-l1-l8.sh` to get the machine-checked 46/46 count.

---

## 3 · Repository layout

The repository is a flat seL4-style layout: source-of-truth lives
under `src/` and is exposed to the seL4 cmake-tool via the
`projects/sotOs` symlink that `bootstrap.sh` creates.

### Top-level

| Path | What lives here |
|---|---|
| `src/` | All sotOs userland source · one subdirectory per process / library. See subsystem table below. |
| `include/` | Public protocol headers (`include/orch/proto.h`, `include/lucas/...`, etc.). Anyone IPC-ing with a server depends on these. |
| `external/` | seL4 kernel + seL4_libs + util_libs + musllibc + seL4_tools + sel4runtime. **Not versioned.** Populated by `just bootstrap`. ~5 GB after clone. |
| `formal/` | TLA+ specs (STO concurrency · `formal/tla/STO.tla`) and Isabelle proofs (refinement · `formal/isabelle/`). |
| `docs/` | All architecture / spec / ADR / plan documents. See `docs/PITCH.md`, `docs/HORIZON.md`, `docs/superpowers/specs/`. |
| `patches/` | Local patches to upstream code · `kernel/` (ADR-005 user-RSP-save + ADR-006 Linux-ABI syscall route), `bearssl/` (TLS server ext + EMS), `sdl2/` (dynapi-off + wl_shm framebuffer). Applied at bootstrap. |
| `scripts/` | Build / smoke helpers · `smoke-l1-l8.sh` is the regression gate. |
| `kernel`, `init-build.sh`, `tools/`, `projects/` | Symlinks into `external/`. Do not edit; do not delete. `bootstrap.sh` rebuilds them idempotently. |
| `build/` | Build output. Disposable. `just clean` wipes it. |

### Subsystems under `src/`

| Subsystem | Role | Key files |
|---|---|---|
| `src/root/` | Root task · boots first, sets up the initial untyped pool, spawns the four sibling processes (orch, anomaly, sotnet-sto, net-synth), delegates EPs between them. | `main.c` · the spawn-and-delegate orchestration |
| `src/orch/` | Lucas Orchestrator · the central LUCAS+STAR dispatcher. Owns the `sotbox_table`, runs the shared fault loop, dispatches by badge, handles fork/execve/wait4/pipe/dup2, owns the STAR tier promotion. | `main.c`, `fault_loop.c`, `sotbox_table.c`, `bootstrap.c`, `fork.c`, `execve.c`, `pipe.c`, `spawn.c`, `spawn_native.c`, `backends_sotnet.c` |
| `src/lucas/` | LUCAS library (linked into orch) · Linux ABI translator. Implements the syscall handlers, the VFS, the ELF loader, the /proc backend, the PTY backend, the anomaly rule engine, the obsd-vendored primitives, pledge() templates, sotFS-integrated VFS, sotnet-integrated socket handlers, Python ABI surface. | `dispatch.c`, `handlers_{fs,proc,mem,sched,net,python}.c`, `vfs.c`, `backends_{static,proc,pty,sotfs}.c`, `functor.c`, `anomaly.c`, `pledge.c`, `sto_local.c` |
| `src/sotshell/` | Operator-side native binary · 18+ commands (sotinfo, list, ls, cat, mkdir, rm, tail, grep, install, silenced, synth, promote, kill, sotnet, dns, interactive, …). Queries orch via IPC, drives tier promotion, prints audit trails. |
| `src/sotnet/` | sotNet stack · UDP routing through sotnet, silenced sendto (Tier 1 silent drop), synth redirect (Tier 2), STO-backed transactional sendto (δ Phase 1+2), DNS deception (ε Phase 1+2). (compiled into the orch process, not a standalone binary) |
| `src/net-synth/` | sotOs-net-synth · sibling process spawned by root. Receives redirected Tier-2 traffic, dispatches by response_profile, returns shaped HTTP/DNS responses. Single-threaded server (γ Phase 3-A through D). |
| `src/sotfs/` | sotFS · graph-rewriting filesystem on DPO foundations · α (graph + rewrites), β (STO transactions), γ (WAL + virtio-blk), ε (isolated-write path), ζ (canary installing), η (Ollivier-Ricci curvature), θ (Forman-Ricci rule pack), ι (deception functor). |
| `src/anomaly/` | sotOs-anomaly · sibling process spawned by root (Path D · ADR-007). Forman-Ricci curvature anomaly detection, tier-promotion driver, pledge audit trail, DNS canary-hit event consumer. |
| `src/sto/` | sotOs-sto · transactional object server (OCC). Used by sotFS-β to wrap DPO rewrites and by sotNet-δ to wrap each sendto. Real OCC implementation with bounded registry. |
| `src/sotos/` | OpenBSD-lineage vendored primitives · strlcpy / strlcat (obsd-α), arc4random + ChaCha20 PRNG (obsd-β), mmap guard pages + ASLR jitter (obsd-γ). |
| `src/test/` | Test fixtures · `lucas_hello` (static Linux hello-world ELF), `lucas_fork_test` (static asm fork+wait4), `lucas_busybox` (Alpine static busybox), etc. |
| `src/bench/` | Bench harness · IPC baseline, per-op latency, throughput, sweep_cost. Validates end-to-end in QEMU via `bench_baseline`. |

---

## 4 · Build prerequisites

### Hardware / OS

- **Linux** · sotOs targets x86_64-pc99 in QEMU. The build host
  should be Linux x86_64.
- **KVM** · `just run` invokes QEMU with `-enable-kvm -cpu host`.
  Without KVM the boot will fail to start (no software fallback in
  the current `justfile`). Confirm `/dev/kvm` exists and is owned
  by a group you belong to (`kvm` on Debian/Ubuntu, `kvm` on
  Fedora).
- **Disk** · `external/` clones to ~5 GB; `build/` adds another
  1-2 GB. Budget 10 GB free.
- **RAM** · 4 GB host RAM is enough; the build is mostly CPU/IO
  bound.

### Fedora 44

`./bootstrap.sh` handles everything. It is idempotent · re-running
is safe. The packages it installs are listed in the `DEPS` array
near the top of `bootstrap.sh`.

### Ubuntu / Debian

`bootstrap.sh` itself is Fedora-only (it greps `/etc/os-release`
for "fedora"). The closest reference for Ubuntu deps is
`.github/workflows/smoke.yml` · the `Install system dependencies`
step lists the Debian/Ubuntu package names that match the Fedora
DEPS array. Translate them as needed. The seL4-source-clone and
symlink-layout sections of `bootstrap.sh` are distro-independent and
can be re-used verbatim once apt has installed the equivalents.

### Other distros

Read `bootstrap.sh` sections 4-7 (clone seL4 repos + symlink
canonical layout). The package-install step (section 2) needs
distro-specific adaptation; the rest is portable shell.

### Python deps

The seL4 build system needs `future`, `sel4-deps`, `camkes-deps`
from PyPI. `bootstrap.sh` installs them via `pip3 --user
--break-system-packages`. If you prefer a venv, see
`.github/workflows/smoke.yml` for the venv-based pattern.

### `just`

Install via your package manager (`dnf install just`,
`apt install just`, `brew install just`) or from
<https://github.com/casey/just/releases>.

---

## 5 · Smoke test

The single-source-of-truth regression gate is:

```bash
bash scripts/smoke-l1-l8.sh
```

The script:

1. Verifies `build/images/kernel-x86_64-pc99` and
   `build/images/sotOs-root-image-x86_64-pc99` exist · run
   `just build` first if they don't.
2. Boots QEMU with a 40-second budget, captures serial output to
   a temp log.
3. Greps for **46 distinct signature lines** (today's count · grows
   with each milestone) spanning the L1-L10 minimal-viable
   workstreams plus sotFS, sotNet, sotShell, anomaly demos.
4. Prints `Summary: 46 passed, 0 failed` on success, or names the
   missing signatures on failure.

The signature count is intentional and monotonically growing:
every new milestone that ships to main adds at least one new
signature check (see the C5-A commit `e09f6db` and the L10
PTY-mount check `9409ec6` for examples). **45 → 46 → 47 → …** is
the rhythm. If you change behaviour that a
signature line greps, update the smoke first.

The CI workflow (`.github/workflows/smoke.yml`) does NOT run the
smoke script because GitHub-hosted runners do not expose KVM. CI is
**build-only** until we provision a self-hosted KVM-capable
runner. **Run the smoke locally before opening a PR.**

### Beyond the smoke · the gate battery + validation runners

The L1-L10 smoke is the *bring-up* gate. The deeper, claim-by-claim
proof (the v1.x/v2.x lines) lives in:

- **Gates** (`tools/*-gate.sh`) — each asserts one property against an
  independent ground truth: `tls13-gate` / `ja3s-ems-gate` (TLS +
  JA3S/JA4S byte-exact vs real nginx), `abi-gate` (zero-`ENOSYS`),
  `escape-deny-gate` (breakout battery contained), `ssh-*-gate` (real
  SSH transport + shell), `doom-gate` / `doomwl-gate` / `gtk-gate`
  (real graphical workloads over Wayland), `python-canary-gate`,
  `f12-gate`, `real-vfs-gate`.
- **Runners** (`scripts/*.sh` · `just <recipe>`) — `labyrinth-validate`
  (v1.4 5-gate campaign), `pillar4-validate.sh` (3-malware + soak),
  `soak.sh` (leak-drift), `v1.5-endurance-run.sh` / `just v15-endurance`
  (the 24h relaunch loop + evidence bundle).

Judging convention: deep-boot gates are timing-flaky in a resource-
starved dev sandbox, so judge by **regression-delta vs the parent +
composite-fault-scan == 0**, not a single exit code (see
`docs/v1.0-known-limitations.md` and the cert `Limits` sections). The
gates are **hard** on a real KVM box.

---

## 6 · First contribution path

### If you have less than an hour

- Read `docs/PITCH.md` (the 1-page external pitch).
- Read the corresponding subsystem README in `src/<subsystem>/`
  (where present, currently `src/lucas/README.md`).
- Pick a "small typed thing" from `docs/TODO_NEXT.md`. Each entry
  there is sized to fit a single dispatch.

### If you have a few hours

- Read `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`
  · the master architecture spec (long).
- Read `docs/superpowers/specs/2026-05-22-adr-007-path-d-sibling-spawn.md`
  · the most recent architectural decision · explains how sibling
  processes are spawned (vs orch self-spawn).
- Read `docs/superpowers/specs/2026-05-23-adr-008-nbsend-over-call.md`
  · the rationale for fire-and-forget cross-process notifications.

### If you have a session

- Read `docs/AUTONOMOUS_EXECUTION.md` · the policy for autonomous
  agent-driven contributions (relevant if you are dispatched as an
  agent).
- Read `docs/HORIZON.md` · the long-horizon plan (L11-L16, Isabelle
  research items, sotShell extensibility, perf benchmarks).
- Pick one HORIZON item, draft a plan in
  `docs/superpowers/plans/YYYY-MM-DD-<topic>.md`, execute.

### Where to find a plan that's ready to execute

`docs/superpowers/plans/` contains the per-milestone implementation
plans. Each is a self-contained "T1 / T2 / T3 / …" list with
expected commit boundaries. Most are post-mortem (the milestone has
already shipped) but the format is the template for new work.

---

## 7 · Style conventions

### Language

- **C11.** All sotOs userland is plain C, no C++. (Some seL4_libs
  pieces are C99 / C11 mixed; we follow upstream there.)
- **No frameworks.** libsel4 is the only "framework"; everything
  else is hand-rolled or vendored from a known-audited source
  (OpenBSD via `obsd-α/β/γ`, musllibc for the libc, etc.).
- **No dynamic allocation in `sotOs/`-tree code.** The orch's
  allocator is a bounded static pool; LUCAS handlers should
  allocate from per-sotBox arenas. `malloc`/`free` calls in our
  code are a smell · grep before adding one. (External seL4_libs
  uses them internally · that's fine.)
- **`<stddef.h>` over `<string.h>`** where possible to keep the
  dependency surface tight.

### Naming

- Subsystem prefix on file-scope symbols · `lucas_sys_open`,
  `orch_spawn`, `sotfs_dpo_rewrite`, `sotnet_sendto`.
- Greek-letter sub-milestones in commit subjects and plan files ·
  `sotFS-α`, `sotNet-γ Phase 3-D-1`, `obsd-β`. Matches the spec.
- ASCII identifiers in code · Greek letters only in
  commit subjects, comments, and docs.

### Commits

- **Conventional commits.** Subject = `<type>(<scope>): <subject>`,
  e.g. `feat(sotnet): γ Phase 3-A · sotOs-net-synth sibling spawn (Path D)`.
- Types in use today · `feat`, `fix`, `docs`, `test`, `refactor`,
  `chore`, `build`, `style`, `formal`, `milestone`, `bench`,
  `debug`, `checkpoint`, `scripts`. (See `git log --oneline` for
  the population.)
- **Atomic commits.** One logical change per commit. If your
  diffstat covers two unrelated subsystems, split the commit.
- **`·` (U+00B7)** as the in-subject separator · matches the rest
  of the repo. (Not strictly required; consistency is.)
- **No `Co-Authored-By` trailer.** Commits on this repo do not carry an
  AI co-author trailer (maintainer convention · see the recent history).

### Patches

- Local patches to upstream code live under `patches/` (with one
  subdirectory per upstream tree) OR are applied directly to a
  vendored clone in `external/` (which is gitignored at the
  sotOs-repo level but versioned inside the cloned subtree).
- Document each non-trivial patch with an ADR. Reference the ADR
  number in the patch file's header comment.

### Documentation

- **ADRs** live in `docs/superpowers/specs/YYYY-MM-DD-adr-NNN-*.md`.
  Numbering is sequential (the next ADR is **ADR-009**). Format:
  Date / Status / Context / Decision / Consequences / Alternatives /
  References. See ADR-007 and ADR-008 for templates.
- **Plans** live in `docs/superpowers/plans/`. One file per
  milestone, dated.
- **The spec** is `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md`
  · long, sectional, updated in place with section-level revisions.

---

## 8 · Where to ask

- **GitHub Issues** · open an issue for bugs / questions / feature
  proposals.
- **Pull Requests** · use the template at
  `.github/PULL_REQUEST_TEMPLATE.md`. The smoke gate is non-negotiable
  · zero failures before opening, zero failures after merge
  (today's count is 46/46).
- **CHANGELOG** · if your change is operator-visible (new sotShell
  command, new tier behaviour, new audit-trail line), update
  `CHANGELOG.md [Unreleased]` in the same commit.

---

## 9 · Code of conduct

Be precise. Be honest about what works and what doesn't. Cite
commits (`<7-char-sha>`) rather than vague references. If a test
fails, fix it or document why it can't be fixed today · never
claim a test is "pre-existing broken" without proof.

Disagreements about architecture should land as ADRs, not flame
wars. The bar for an ADR is low: "I considered approach A, picked
B, here's why" in 300 words is fine.

Be welcoming to first-time contributors. The repo is dense; the
spec is long; nobody reads it all on day one. Point people at the
right file rather than expecting them to find it.

---

Happy hacking. The first thing that prints
`you are NOT on Linux. you are on sotOs.` from a binary you wrote
is a good feeling.
