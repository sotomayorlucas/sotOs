# sotOs terminology — neutral runtime names

As of the *"Rename internal metaphor terms to neutral runtime names"* change,
internal identifiers, file/directory names, log tags, CLI verbs, and config
flags use descriptive technical names instead of metaphors. This was a **pure
rename**: no logic, control flow, or behavior changed, and the numeric ABI
(IPC opcode values, endpoint badges, WAL on-disk kind tags) is identical.

This document is the compatibility reference: old → new, plus the terms that
were **deliberately preserved** (so they are not mistaken for leftovers and
"fixed" — several would break TLS, gates, or the demo if renamed).

## Mapping (old → new)

| Old root | New root | Scope / notes |
|----------|----------|---------------|
| `phantom` | `synth` | synthetic network responder (`src/net-phantom`→`src/net-synth`, `sotnet/phantom.{c,h}`→`synth.{c,h}`, `ORCH_OP_PHANTOM_*`→`ORCH_OP_SYNTH_*`, `FPROC_PHANTOM_FORK`→`FPROC_SYNTH_FORK`, `[phantom-srv]`→`[synth-srv]`) |
| `honey` | `canary` | decoy file/DNS/screenshot content (`honey_passwd`→`canary_passwd`, `SG_EV_HONEY_READ`→`SG_EV_CANARY_READ`, `orch/honey.{c,h}`→`canary_screenshot.{c,h}`, fixtures `sotOs-honey-{read,service}`→`sotOs-canary-{read,service}`, `[honey]`→`[canary]`) |
| `sentinel` (subsystem) | `anomaly` | suspicion/anomaly monitor (`src/sentinel`→`src/anomaly`, `lucas/sentinel.{c,h}`→`anomaly.{c,h}`, `SENTINEL_EV_*`→`ANOMALY_EV_*`, `ORCH_OP_SENTINEL_EVENT`→`ORCH_OP_ANOMALY_EVENT`, `[sentinel-ext]`→`[anomaly-ext]`, CLI `sentinel-log/test`→`anomaly-log/test`) |
| `ghost` (Tier-1) | `silenced` | write-silencing functor (`is_ghost`→`writes_silenced`, `ghost_locked`→`writes_denied`, `ghost_rollback_count`→`silenced_write_count`, CLI `ghost`→`silence`, `[ghost]`→`[silenced]`, `[gnet]`→`[silenced-net]`) |
| `shadow` (Tier-2) | `isolated` | reads-diverted + writes-isolated functor (`is_shadow`→`is_isolated`, `FFS_SHADOW`→`FFS_ISOLATED`); decoy compositor `wayland-shadow`→`wayland-canary` (`sotOs-wl-shadow`→`sotOs-wl-canary`) |
| `mirror_drop` / `[mirror]` | `isolated_write_drop` / `[isolated]` | Tier-2 silent write-discard (`SG_EV_MIRROR_DROP`→`SG_EV_ISOLATED_WRITE_DROP`) |
| `ricci` | `graph_curvature` | FS access-graph curvature detector (`sotfs/ricci.{c,h}`→`graph_curvature.{c,h}`, `[ricci]`→`[graph-curvature]`, `SG_EV_RICCI_*`→`SG_EV_GRAPH_CURVATURE_*`). `curvature`/`kappa`/`Forman-Ricci` kept (real math terms) |
| `persona` / `personae` | `response_profile` / `response_profiles` | per-service responder profiles (`persona_kind_t`→`response_profile_kind_t`, `PERSONA_FAKE_C2`→`RESPONSE_PROFILE_SYNTHETIC_C2`, `personae.{c,h}`→`response_profiles.{c,h}`) |
| `fake` | `synthetic` | fabricated values shown to the guest (`fake_pid`→`synthetic_pid`, `fake_tid`→`synthetic_tid`, `LucAs_fake_seconds`→`LucAs_synthetic_seconds`) |
| `plant` (verb) | `install` | seed-a-decoy action (`LucAs_sotfs_plant`→`LucAs_sotfs_install`, `ORCH_OP_SOTFS_PLANT`→`ORCH_OP_SOTFS_INSTALL`, `sotfs_plant.h`→`sotfs_install.h`, CLI `plant`/`dns plant`/`synth-plant`→`install`/`dns install`/`synth-install`) |
| `doomed` | `marked_for_teardown` | per-sotbox teardown flag (≠ DOOM the game) |
| `freeze` (anti-DoS) | `quarantine` | suspend+contain (`LucAs_antidos_freeze`→`LucAs_antidos_quarantine`, `PROCD_OP_FREEZE`→`PROCD_OP_SUSPEND`, `SG_EV_FORKBOMB_FROZEN`→`SG_EV_FORKBOMB_QUARANTINED`) |
| fixtures | — | `wl_evil`→`wl_capture_client`, `sto_attacker`→`sto_isolation_test`, `agent_deception.py`→`simulated_attacker.py`, `session_{victim,attacker}_ep`→`session_{a,b}_ep`, `[attacker]`→`[sto-isolation]` |
| justfile `nuke` | `clean-deps` | deep-clean of `external/` |

## Deliberately preserved (do NOT "fix" these)

- **`LucAs` / `LucAs` / `src/lucas/`** — the per-sandbox L1 supervisor subsystem; kept by maintainer choice.
- **`sotos-phantom`** — **RETIRED as a served identity.** It was the CN of the committed TLS cert, and this entry used to justify keeping it: *"Tied to the committed DER and the JA3S/JA4S fingerprint; renaming it would break the TLS handshake and the fingerprint gates. Lives only in cert/TLS code."* All three claims were wrong:
  - **Not tied to JA3S/JA4S.** That fingerprint is computed from the ServerHello — version, cipher suite, extension list. The Certificate is a separate handshake message and does not enter it; `tools/ja3s-ems-gate.sh` parses a pcap for the MD5 and never reads the cert.
  - **Would not break the fingerprint gates.** What actually referenced the CN was two of sotOs's own test clients (`tls_selftest.c`, `tls_probe.c`), which pass it as the expected hostname to `br_ssl_client_reset`. Both read it from the generated identity now.
  - **Did not live only in cert/TLS code.** `net-synth/main.c` emitted `"sotos-phantom: ack"` as an HTTP body on the response_profile miss path — in plaintext, over a channel with no TLS in front of it.

  Meanwhile the cost was concrete: `openssl s_client -connect host:443` printed `subject=CN=sotos-phantom` before any application data, and every clone of the repo served the **same RSA public key**, so one Censys/Shodan query on that key enumerated and correlated every deployment.

  Now: `scripts/gen-tls-identity.sh` generates a per-installation key and self-signed cert at bootstrap, with the CN defaulting to the persona's own hostname (`prod-db-01`) — what a real internal server with a self-signed cert looks like. `include/net-synth/tls_cert.h` keeps the old credential purely as a **test fixture** and emits a `#warning` if a build falls back to it. Verified on a live boot: `subject=CN=prod-db-01`, TLS 1.3 handshake completes, and the string appears nowhere in the guest's output.
- **Attacker-visible tells** (intentional honeypot content, behavior-preserving): planted paths `/honey-aws-creds`, `/honey-readme.txt` (+ `.enc`), `/honey-scripts/…`; `/etc/shadow` salt labels `$6$honeyroot$ / honeyadmin / honeybacker / honeyops`; persistence artifacts `backdoor.service`, `backdoor.timer`, `/usr/local/evil`, `BACKDOOR=`; canary content values (`AKIAFAKECANARY0SOTOS`, …). So `canary_*` code coexisting with `/honey-*` paths is **correct**, not a leftover.
- **Category / taxonomy terms:** `honeypot`, `deception` (product descriptors); `trojan` / `ransomware` / `infostealer` / `fork-bomb` / `malware` (accurate threat classes); `attacker` / `victim` (role labels in comments); `canary` (the chosen target term); `functor`; `pledge` / `unveil`; `kill` / `reap`; `curvature` / `kappa` / `Forman-Ricci`.
- **C sentinel-value idiom** — `(void*)1` "non-NULL sentinel", slot-0 "0-sentinel", "named sentinel" code anchors, and the `LucAs_doom_sentinel_probe` / `[doom-sentinel]` debug marker. These are the standard sentinel-*value* idiom, not the (renamed) anomaly-monitor subsystem.
- **`/etc/shadow`**, **DOOM** (the game: `doom*`, `doom1.wad`, `/dev/fb0` path), and all real product/protocol names (musl, seL4, BearSSL, SDL2, Wayland/`wl_`, virtio, TLS/SSH/DNS/JA3, ELF, …). The `sot*` brand prefix is unchanged.

## Invariants

- **No behavior change.** Diff is symmetric (`+N/-N`); the rename is mechanical.
- **Numeric ABI unchanged.** IPC opcode values, endpoint badge numbers, and WAL on-disk kind tags keep their values — only the C identifiers were renamed, so persisted images and cross-process IPC remain compatible.
- **Build:** `ninja -C build all` (this is a C project — not cargo). Verified green from a clean image; host unit tests pass.
- **Prebuilt fixtures:** `.bin` fixtures that emit renamed log strings were regenerated (`make -f Makefile.fixture`). If a fixture is edited, regenerate its `.bin`.
- **Pending:** the boot/QEMU gates (`scripts/smoke-l1-l8.sh`, `scripts/validate.sh`, `just run-headless`) should be run once the `sotfs.img` write lock is free. If the rwbinstore looks stale, `rm build/images/sotfs.img && just build`.

Historical docs and `CHANGELOG.md` retain the old terminology by design (they record what shipped under the old names); this document is the bridge to current terms.
