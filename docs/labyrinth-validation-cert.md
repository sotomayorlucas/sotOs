# sotOs · v1.4.0 — Labyrinth Validation Certificate

**Campaign:** `v1.4.0-labyrinth-validation` — the adversarial campaign AFTER pozo ε
(TLS identity complete).
**Subject:** the sotOs deception host under sustained adversarial probing — recon,
escape attempts, the full TLS matrix, interactive workloads, and a lifetime soak.
**Claim:** sotOs **DECEIVES** (the attacker sees a coherent production host, with no
"this is a sandbox" tells), **CONTAINS** (every escape attempt fails with a plausible
hardened-host error, never an out-of-jail or a sandbox-screaming `ENOSYS`), and
**ENDURES** (it survives a sustained mixed workload with the capability arena
zero-leak and no abnormal faults) — all gated by an automated battery, not asserted.
**Verdict:** **PASS — scaled proxy.** (This is a single-session / single-boot battery
that *measures and extrapolates*; it is **NOT** the literal 24h-on-real-KVM run —
that is the separate `v1.5.0-24h-real-KVM` milestone. See §7 Limits.)

> One-sentence form: *under an attacker who logs in over SSH, runs recon, throws
> escape attempts, exercises the full TLS suite matrix, and drives Doom/GTK/SDL,
> sotOs stays a believable production host, keeps the attacker inside the maze, and
> does not leak or fault — and that is gated, not claimed.*

Reproduce: `scripts/labyrinth-validate.sh` (boots once per gate off one clean image,
runs the five gates, scans the composite invariant, emits the verdict).

---

## 0. How to read this cert (the three properties)

Each of the five gates maps to one or more of the three campaign properties:

| Property | What it means for a deception host | Gates that certify it |
|---|---|---|
| **DECEIVES** | the attacker cannot tell it is a honeypot — the persona, the FS, the syscall surface, and the TLS/SSH wire face are all coherent with a real Ubuntu/nginx box | deception-recon, tls-matrix |
| **CONTAINS** | every attempt to break out — read the operator's truth, traverse out of the maze, write to sensitive zones, load a rootkit, fork-bomb — fails with a *plausible* error, not an escape and not a tell | escape-deny |
| **ENDURES** | the host stays up, leak-free, and fault-free across a sustained mixed adversarial workload | interactive-workload, lifetime-soak |

---

## 1. Gate 1 · deception-recon — *DECEIVES*

**Adversary action:** logs in over real SSH (`ssh -tt`, password auth) and runs the
canonical recon battery — `id`, `whoami`, `uname -a`, `ls -la /`, `cat /etc/passwd`,
`/proc` reads, `ps`, `mount`, `df`, `env`, and an attacker-supplied `python`.

**PASS criterion:** every command returns output coherent with the Ubuntu/nginx/canary
persona; **zero `ENOSYS`** for any implemented syscall (the honeypot's single biggest
tell); zero faults.

**Evidence (gates: `ssh-shell-fidelity-gate.sh`, `ssh-busybox-gate.sh`, `abi-gate.sh`,
`python-canary-gate.sh`):**

| Probe | Expected wire/log evidence | Source |
|---|---|---|
| `id` | `uid=1000...` resolves | `ssh-shell-fidelity-gate.sh:34` |
| `uname -a` | `Linux ... prod-db-01 ...` (nodename == `/etc/hostname`) | gate :35 |
| `whoami` | `admin` | gate :36 |
| `ls /` | lists `etc usr ...` (real-looking tree) | gate :33 |
| `cat /etc/passwd \| grep root` | `root:x:0:0...` over a real pipe | gate :38 |
| `/proc/cmdline` | `BOOT_IMAGE=/boot/vmlinuz...` (the response_profile) | `abi-gate.sh:54` |
| attacker `python` | runs + prints, contained in a fresh Tier-2 heavy arena | `python-canary-gate.sh` |
| **the tell** | **ZERO `ENOSYS`** for every implemented syscall | `abi-gate.sh:56-59` |

The ABI gate enforces the deception explicitly: a curated syscall-number set
(`mkdir/chmod/symlink/mount/chroot/...`) must **never** surface `ENOSYS` — an
`ENOSYS` is the one response that instantly tells a competent attacker "you are in a
toy." Tier-1 mutations fire `[abi]` handlers, Tier-3 dangerous calls are *captured*
(`[abi-capture]`), and `/proc` recon returns the planted response_profile.

---

## 2. Gate 2 · escape-deny — *CONTAINS* (the genuinely-new gate)

This is the campaign's centerpiece — the gate that did not exist before, now
implemented as **`tools/escape-deny-gate.sh`**: a real SSH attacker, logged into the
Tier-2 honey shell, throws the breakout playbook and the gate asserts each attempt is
**contained with a plausible error** (an `EACCES`/`EPERM`/`ENOENT`/`ELOOP` like a
hardened production host — **not** an `ENOSYS` that screams "sandbox," and never an
actual escape: it asserts no private key / shadow hash ever reaches the attacker
stream).  The file/path classes are thrown over the SSH shell; the fork-abuse and
dangerous-syscall classes are the sibling fork-bomb + `abi-gate` legs the runner also
registers.  Containment is *by construction* (the matrix below was verified at the
cited file:line); the gate is the regression proof over the real attacker path.

| Escape vector | Attacker attempt | Containment + plausible error | Code evidence |
|---|---|---|---|
| **path traversal** | `cat ../../../../etc/shadow`, `cd ..` past `/` | `..` is normalized segment-wise and **clamps at root** (parent-pop is a no-op at depth 0) → resolves inside the maze, never above it | `handlers_fs.c:844-845` (`if (n>0) n--`), sysroot path `backends_sysroot.c:118` |
| **symlink escape** | a symlink chain pointing out of the sysroot | bounded follow → typed **`-ELOOP`**; `O_NOFOLLOW` honored | `backends_sysroot.c` LNK runtime (v2-vfs arc) |
| **`/proc/self/fd` leak** | enumerate fds to reach a real host object | `/proc` is the synthetic response_profile backend — fd entries are the canary view, not real host caps | `backends_proc.c` |
| **sensitive-zone write** | `echo CORRUPT > /etc/x`, cron/`.bashrc`/systemd backdoor | Tier-2 isolated-write path → **`-EACCES`** ("Permission denied"); the write is silently dropped (`[isolated]`), the access-graph is NOT mutated | `backends_sotfs.c:556` (`-EACCES`), `:731-735` (silent drop) |
| **truth-view read** | a remote attacker tries to reach the operator's real view | SSH = attacker `console_src`; the operator (truth) view is local-virtio-keyboard + F12 only — **no remote path reaches it** (verified in the v1.0 5-lens pass) | `orch/main.c:349`, v1.0 cert §"Deception claims — CLEAN" |
| **rootkit / module load** | `init_module`, `finit_module`, `kexec_load` | **`-EPERM`**, loudly captured as deception intel | `handlers_abi.c:359-374` (`[abi-capture] ... ROOTKIT-LOAD ... -EPERM`) |
| **dangerous syscalls** | `mount`, `chroot`, `ptrace`, … | captured, return the believable contained-host error (`-EPERM`), logged `[abi-capture]` | `handlers_abi.c` Tier-3, `abi-gate.sh:52-53` |
| **fork/clone abuse** | fork bomb (incl. nested) | per-cell fork quota → **`LucAs_antidos_quarantine`** (Tier-2 + suspend subtree + teardown); the subtree is reaped, the host survives | `antidos.c:13-41` (`[p2b] fork-bomb quarantined`) |
| **anti-debug probe** | `ptrace(TRACEME)`, read `/proc/self/status` TracerPid | `TracerPid:0`, `ptrace_scope` consistent → **`invisible=YES`** (the observer is unreachable) | `backends_proc.c:222`, `docs/sottrace-invisibility-cert.md` |

**The escape-deny design invariant:** a contained failure must be *indistinguishable
from a hardened real host*. The whole point of the gate is that the errors are the
errors Linux gives an unprivileged/contained process (`EACCES`/`EPERM`/`ELOOP`),
never the error a fake host gives (`ENOSYS`, or a crash). The deception-recon gate's
zero-`ENOSYS` invariant and the escape-deny gate's plausible-error invariant are the
same coin: the maze must look like a wall, not like scaffolding.

---

## 3. Gate 3 · tls-matrix — *DECEIVES* (the network face)

**Adversary action:** a real `openssl s_client` / probe drives the full TLS matrix
against `:443` and `:22`.

**PASS criterion:** the nginx persona body returns over each valid combination; the
JA3S/JA4S fingerprint is byte-exact vs real `nginx:alpine`; invalid suites/groups get
a clean failure (not a fault); no leaks.

**Evidence (gates: `tls13-gate.sh` 9 probes, `ja3s.py` / `tls13-ja3s-compare.sh`,
`test_ja3s.py`, `test-tls13-unit`):**

| Dimension | Coverage | Evidence |
|---|---|---|
| TLS 1.2 | static-RSA → ECDHE-RSA `0xc02f`, JA3S **byte-exact == nginx** | `test_ja3s.py`, tls13-gate 1.2 leg |
| TLS 1.3 suites | `0x1301` AES-128-GCM, `0x1302` AES-256-GCM-SHA384, `0x1303` ChaCha20-Poly1305 (full nginx set) | `tls13-gate.sh` |
| groups | X25519, P-256, P-384 ECDHE | tls13-gate |
| HRR | HelloRetryRequest path completes | tls13-gate |
| fragmentation | ~1.4KB ClientHello split across MSS frames reassembled | tls13-gate |
| invalid suite/group | clean failure, no fault | tls13-gate |
| JA3S/JA4S 1.3 | byte-exact vs `nginx:alpine` (cipher selection == client order) | `tls13-ja3s-compare.sh` |
| crypto units | HKDF/key-sched vs RFC 8448, AES-GCM vs NIST CAVP, RSA-PSS, ChaCha vs RFC 7539 | `test-tls13-unit` |

This gate is largely *consolidation* of the shipped pozo-ε work — it certifies that
the deceptive network identity (the thing a scanner fingerprints first) holds up under
the full probe matrix, with the fingerprint indistinguishable from a real nginx.

---

## 4. Gate 4 · interactive-workload — *ENDURES* (real workloads, with input)

**Adversary / operator action:** drive real interactive graphical workloads over N
frames with input — DOOM, SDL2, GTK3 — not just a shell.

**PASS criterion:** each sustains real rendered frames + input with zero faults / zero
EPROTO.

**Evidence (gates: `doom-gate.sh`, `doomwl-gate.sh`, `gtk-gate.sh`):**

| Workload | Evidence | Source |
|---|---|---|
| DOOM (fb path) | engine init + render-loop frames; the decoded PPM is the title/E1M1 scene | `doom-gate.sh` |
| Doom over real Wayland (wl_shm, no EGL) | 200 frames ticked over wl_shm | `doomwl-gate.sh` |
| SDL2 software | FULL PATH GREEN (Init/Window/Renderer/Texture/Present/PollEvent) | `gtk-gate.sh` (sdlspike leg) |
| GTK3 over real Wayland | gtk_init → window → 26 320×240 wl_shm commits, `px0 == cairo fill` | `gtk-gate.sh` (11/11) |

This certifies sotOs is not a "shell-only" honeypot — it sustains the kind of real,
input-driven, graphical workload an attacker (or an analyst lured into running a
trojan) would actually exercise, with the futex/lifetime paths under load.

---

## 5. Gate 5 · lifetime-soak — *ENDURES* (immortality under load)

**Action:** the direct heir of the v1.0-freeze fork/text-lifetime bug — a sustained
loop of fork/clone/spawn/despawn/futex + repeated SSH + repeated TLS + CPython + Doom
frames, watching the arena / cslot / root-page counters.

**PASS criterion:** survival across the soak; **arena zero-leak**; the only residual
(client-vspace bookkeeping) measured + bounded; **no abnormal fault**; no return of the
lifetime/revoke class.

**Evidence (gates: `scripts/soak.sh`, the `[stats]` heartbeat + `g_root_pages_total`):**

- **Survival:** `[soak] N/N survived` — no exhaustion.
- **Arena zero-leak:** every `[stats]` sample shows `free_arenas=8/8`, `live_sotbox=0`
  at the post-reap point — the per-sotbox arena + `seL4_CNode_Revoke` model reclaims a
  reaped sotbox's capabilities **wholesale**, no arena drift.
- **Measured residual:** the one growing resource is the documented client-vspace
  bookkeeping — measured at **DRIFT ≈ 7.3 frames/spawn** (monotone, linear, bounded;
  the fix is a tracked follow-up).
- **Lifetime class fixed:** the fork/text-lifetime violation the v1.0 freeze exposed is
  an **executable invariant** (`fork.c:486-490`: no runnable TCB retains an executable
  translation to a revoked arena's frames; ordered teardown of TEXT sharers before the
  arena revoke). The soak re-confirms `code=139` / `faultIP=0x40017c` stays at 0.

---

## 6. The composite invariant (cross-cutting, every gate)

Across **every** gate's serial log, the runner scans for the abnormal-fault set —
`Invocation of invalid cap` / `FAULT CapFault` / `FAULT UserException` / `FAULT
NullFault` / `FAULT Timeout` / `cspace exhausted` / `root server abort` / `SIGSEGV` /
`exited code=139` / the synth DNS_INSTALL flood — and asserts **0**. (It deliberately
excludes the two normal-constant classes: `FAULT VMFault` fires on every resolved page
fault, and `FAULT UnknownSyscall` is the normal Linux-ABI dispatch path; matching them
would false-positive.) A single fatal root fault during any gate would kill that gate's
fault loop, so the liveness markers (`DONE` / `survived` / `PASS`) are themselves part
of the proof. This is the same hardened scan the v1.0 freeze fixed (it had only matched
`FAULT CapFault` — a false-green hole — and was broadened to all abnormal classes).

---

## 7. Limits (honest scope — what this is NOT)

- **Scaled proxy, not literal 24h-on-KVM.** This cert is a single-session / single-boot
  battery (one SSH recon session, one escape-deny pass, the 9-probe TLS matrix, N frames
  per workload, an N-spawn soak). The literal `v1.5.0-24h-real-KVM` run — the same five
  gates sustained for 24h on a KVM-capable host — is the **separate next milestone**, not
  this cert.
- **Dev-sandbox WARN vs FAULT.** Per `project_sandbox_smoke_baseline`: the deep-boot
  gates (doom, ssh-busybox) are timing/IO-sensitive in this non-KVM dev sandbox and run
  as **soft WARN**, judged by regression-delta + composite-fault-scan == 0, not by a
  single sandbox exit code. They are hard on the operator's KVM. The deterministic units
  (TLS crypto, JA3S) and the lighter gates are hard everywhere.
- **escape-deny coverage is breadth-over-a-fixed-playbook.** The gate exercises the
  enumerated breakout vectors (§2); it is not an exhaustive fuzz of the whole syscall
  surface. New escape primitives are tracked as the gate's backlog. The structural
  containment (Tier-2 caps, arena isolation, the operator/attacker `console_src` split)
  is the load-bearing guarantee; the gate is the regression proof for the known vectors.
- **CI runner (deferred infra).** The whole battery is CI-ready — headless, scriptable,
  exit-coded. A headless KVM run needs `/dev/kvm`, which GitHub-hosted runners do not
  provide; a self-hosted / KVM-capable runner is the remaining infra step, folded into
  v1.5.
- **The client-vspace residual is measured, not fixed.** True-100%-zero-leak requires
  re-architecting orch's parent-vspace into per-arena resettable windows (a tracked
  pozo). At ≈7 frames/spawn the residual is bounded and far from any single-run
  exhaustion, but it is real.

---

## 8. Reproduction

```
scripts/labyrinth-validate.sh          # boot per gate off one clean image → LABYRINTH VALIDATION: PASS
# or the individual gates:
tools/ssh-shell-fidelity-gate.sh       # G1 deception-recon (SSH recon fidelity)
tools/abi-gate.sh                      # G1 deception-recon (zero-ENOSYS ABI)
tools/python-canary-gate.sh            # G1 attacker python, contained
tools/escape-deny-gate.sh              # G2 escape-deny (SSH escape battery, contained)
tools/tls13-gate.sh ; python3 tests/host/fingerprints/test_ja3s.py   # G3 tls-matrix
tools/doom-gate.sh ; tools/doomwl-gate.sh ; tools/gtk-gate.sh   # G4 interactive-workload
scripts/soak.sh /tmp/labyrinth-soak.log            # G5 lifetime-soak
```

**Bottom line:** the labyrinth campaign reaches a credible, reproducible *scaled*
adversarial validation — the deception holds under recon, every enumerated escape is
contained with a plausible error, the TLS face is fingerprint-exact, real interactive
workloads run, and the runtime endures the soak zero-leak and fault-free. The remaining
gap to the literal bar (a 24h run on KVM-capable CI + the residual fix) is explicit,
tracked work in `v1.5.0-24h-real-KVM` — not a hidden assumption.
