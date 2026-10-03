# sotOs Gate and Test Inventory

This inventory classifies the repository's validation entry points so future work
can pick the smallest relevant gate before escalating to boot-heavy regression.

## Host-Only Deterministic Tests

These do not boot QEMU and are the preferred first check for parser, pure C
helper, and local ABI-library changes.

| Area | Command | Covers |
| --- | --- | --- |
| sottrace | `just test-sottrace-unit` | trace ring and formatter behavior, **and the NDJSON contract** (see `docs/management-plane.md`; `tools/sottrace_schema.py`, schema in `docs/schemas/`): all 30 event types x 5 hostile contents (control bytes, `0xFF`, quotes, valid and cut UTF-8) fit in the real 1024-byte line buffer, are valid JSON **and strict UTF-8**, and satisfy the closed per-type schema; the loss notice is JSON, not text; the type table and `event.h` cannot drift apart.  Mutation-checked: UTF-8 validation off, 512-byte buffer, an undeclared field -- each is caught |
| operability artifacts | `just test-reap-resource-artifact`, `just test-escape-deny-artifact`, `just test-ssh-busybox-artifact`, `just test-python-canary-artifact`, `just test-canary-shadow-classification`, `just test-tcpfp-concordance-artifact`, `just test-t3-recon-artifact`, `just test-ipc-dependency-audit`, `just test-egress-default-policy` | retained reclaim evidence, retained escape-deny evidence, retained SSH busybox evidence, retained CPython evidence, canary shadow classification, retained T2 same-path TCP/IP concordance, retained T3 shell-recon divergence map, IPC audit structure, and hostile egress default policy |
| TCP fingerprint logic | `just test-sotnet-fp-unit` | pure TCP/IP fingerprint helpers |
| TLS 1.3 helpers | `just test-tls13-unit` | host TLS helper KATs |
| SSH wire helpers | `just test-ssh-kex-unit` | SSH mpint/string/framer helpers |
| LucAs VFS/session units | `just test-sysroot-lnk-unit`, `just test-union-unit`, `just test-sotfs-session-unit`, `just test-sotfs-session-route-unit`, `just test-symlink-table-unit` | path, union, session, and symlink behavior |
| LucAs clock/TTY | `just test-clock-unit`, `just test-tty-termios-unit`, `just test-tty-session-unit`, `just test-tty-fg-unit` | host-checkable ABI support |
| parsers | `python3 tests/host/fingerprints/test_ja3s.py`, `python3 tests/host/fingerprints/test_tcpfp.py`, `python3 tests/host/fingerprints/test_ipfp.py`, `python3 tools/eval/t2-tcp-fp/test_analyze.py` | pcap/log parser goldens; T2 nmap parsing is scaffold evidence, not live parity |

## Focused Boot Gates

These boot sotOs and assert a subsystem marker or behavior. Use the most specific
one for touched runtime code.

| Area | Command | Notes |
| --- | --- | --- |
| Linux ABI shell | `bash tools/abi-gate.sh` | zero-ENOSYS and shell ABI regression path |
| VM tells (Linux persona) | `bash tools/fidelity-vm-gate.sh` (needs KVM) | no QEMU/OVMF/52:54:00/zero-UUID anywhere the guest reads; the processor cpuinfo names is the identity's, not the host's; DMI, MAC, link-local, disk layout, boot log, cpuinfo, the PCI and virtio buses and the CPU profile agree; the host's real `dmidecode` parses the guest's own SMBIOS bytes; the identity lives in `src/lucas/hw_identity.h` |
| Hardware identity (Windows) | `bash tools/dave-hwident-gate.sh` (needs KVM) | a real mingw PE reads the registry (machine, BIOS, disk, and the network adapter: `DriverDesc`, `ComponentId`, `NetworkAddress` under `Control\Class\{4d36e972-…}` plus `NetworkCards`) and the SMBIOS table behind `GetSystemFirmwareTable('RSMB')`: the truth with no policy, an ordinary PC under the clean policy (rewritten in place, same length), the truth under honey.  The adapter's three names agree with each other — the NIC the description claims is the one the PCI id claims |
| Evasion samples (CPU) | `bash tools/dave-cpuevade-gate.sh` (needs KVM) | a real mingw PE sees BARE METAL by default (CPUID faulting + virtual TSC) and VM DETECTED with `cpuid_raw=1 vtsc_raw=1` |
| Structured export + environment probing | `bash tools/sottrace-json-gate.sh` (needs KVM) | the whole path in one boot: the operator logs in, turns the export on, touches honeytokens, and every line reaching the audit UART (COM2) is parsed by a real JSON parser -- `type_uid` consistent, no guest-written OCSF `time`, `unmapped.tsc` present.  Also: the guest asks the CPU whether it is virtualised (CPUID via `sandbox-tells`) and that arrives as an OCSF 2004 `sandbox-evasion` finding with the raw counts in `unmapped` -- the chain from the guest's instruction to the NDJSON. It was in the baseline but missing from this table |
| Causal chain (provenance) | `bash tools/causal-chain-gate.sh` (needs KVM, ~4 min) | every event carries its own id (`metadata.uid`) and the id of the LAST EVENT OF ITS OWN CONNECTION (`unmapped.parent_uid`).  Driven by a real SSH session with the export live, because the chain's coverage only shows with a session: no link crosses two connections, no parent is later than its child, every event of the connection but the first has a parent (measured 159/159), and FILE events are in the chain -- a chain of only network events would say nothing about what the attacker did |
| Management daemon (sothostd) | `bash tools/sothostd-gate.sh` (needs KVM, ~4 min) | the host daemon against the REAL VM: its own cargo tests (163, against a fake QEMU that speaks real QMP and a fake guest that speaks the real control protocol), then the real thing -- `snapshot-load` actually restores the guest (3 keys, snapshot, 5 more, restore, 1 more = 4, not 9: the command saying OK is not enough), the VM SURVIVES the daemon being killed and is re-adopted (same pid), DNS-rebinding/CSRF/Origin are refused, the console that reaches the browser has no OSC/DCS/APC, input is DISCARDED server-side when disabled, the audit log's hash chain verifies, and the golden image is untouched; plus the control channel (Phase 2): mgmtd answers over the new COM4 UART, it advertises read-only and the kernel-measured authority, and the link survives re-adoption, a snapshot restore and a guest reset (new boot_id noticed) |
| Management UI (browser) | `bash tools/sothostd-ui-gate.sh` (needs KVM and Chrome; SKIP without) | the page in a REAL browser (headless Chrome over DevTools; 46 checks, Phase 3 added the telemetry panel: live events, the process tree growing under a fork-bomb and an SSH fork staircase, the causal chain, the personality filter and the same event with the same id in the page and in the NDJSON file): click Start, type in the xterm.js terminal, save a snapshot, restore it through the page's own confirmation dialog (4, not 9), pause/resume/reset, cancel does not kill, no JS exception and no CSP violation.  The Phase 1 exit criterion, literally: boot, see the console, reset and restore a snapshot from the browser without opening a terminal |
| Control channel (Phase 2) | `bash tools/mgmt-gate.sh` (needs KVM, ~3 min) | mgmtd against the REAL VM over COM4 (`0x2E8`): it starts only when the UART exists and with EXACTLY 8 I/O ports, the kernel DENIES the 12 foreign ports it probes, hello/version negotiation, `NOHELLO` before the hello, ping/health/sessions/processes/chain/dave/stos return coherent data (uptime advances 3001 ms in the guest for 3001 ms of host clock), all eight sotabi CONTROL ops (9..16) come back `DENIED` while nonexistent ones come back `BADOP` (not the same thing), the channel survives garbage + a bad CRC + a truncated frame and COUNTS them, and it keeps answering while a live SSH attacker has orch in its fault loop. Adding COM4 with no COM2 must not change the boot mode |
| Control channel invisibility (R1) | `bash tools/mgmt-invisibility-gate.sh` (needs KVM and ssh, ~10 min) | boots the VM TWICE, with and without the control UART, and runs the same probes: from lucAs through the decoy SSH (Alpine, then Debian after the lateral pivot) and from daVE with a real PE (`mgmtprobe.exe`). Absolute (COM4/ttyS3/sotOs-mgmtd answer exactly like names that do not exist) AND differential (every deterministic probe identical with and without the channel). It caught a real bug: `execve`/`stat` resolved `sotOs-*` against the whole binstore, so the native ELFs were visible and runnable from a glibc persona |
| Live telemetry (Phase 3) | `bash tools/telemetry-gate.sh` (needs KVM, ~5 min) | sottrace -> COM2 -> daemon against the REAL VM, with the daemon KILLED and re-adopted mid-stream: the database holds `seq` 1..N with no gap and no repeat, the WebSocket (both daemons together), the database, the rotated NDJSON file and UDP syslog carry EXACTLY the same events, and one event's text is byte-identical in the WebSocket and in the file (same `metadata.uid`, same `seq`) -- the Phase 3 exit criterion. Every exported line validates against the JSON Schema (host view); rejected lines, guest-lost events and duplicates are metrics (all 0 here); both personalities appear (lucAs and daVE), including the CPUID/RDTSC probe and daVE's provenance (`plost` = 0); the process tree grows; p95 event->browser < 3 s (measured 821 ms); the clock fit is ready and no `time` is later than its reception |
| Telemetry flood (experiment) | `bash tools/telemetry-flood.sh` (needs KVM, ~6 min; NOT in the baseline) | how much the audit channel carries and what it costs the attacker: calibrates the exportable events per iteration, then requires `stored + announced-lost = events the load produces`. Measured 229 events/s sustained with 4 parallel SSH sessions, 0 lost, x0.99 cost with the drain on (3 repetitions per variant: below the ~3 % this can resolve). The channel's ceiling was NOT reached -- the guest's own single-threaded syscall service is the limit |
| Sigma rules CI (Phase 4) | `bash tools/siem-rules-gate.sh` (host only; needs `uv`, downloads Zircolite once, SKIPs without network and without cache; ~7 s) | every Sigma rule in `host/siem/rules` is run with Zircolite v4.2.0 (sha256 pinned) over RECORDED sessions of the real VM and must detect EXACTLY what an independent oracle says, event by event; each rule must have positives AND near-misses (same event kind it must NOT detect); the sessions satisfy the contract and the strict OpenSearch mapping; a lint forbids field modifiers (Security Analytics turns `\|gte` into free text that never matches, silently); boundary cases through Zircolite's `--test-rules`. Mutation-tested: a rule that drops `synth`, one with `\|gte`, and one with the threshold inverted all fail with an exact diagnosis |
| SIEM end to end (Phase 4) | `bash tools/siem-gate.sh` (needs KVM, Docker, Chrome, ~5 GB free RAM, ~20 min; NOT in the parallel sweep: its sandbox has no Docker socket) | the exit criterion, live: operator-run activity inside the deception on the REAL VM (24 phantom forks, 2 timing probes) becomes exactly 26 findings in OpenSearch via Fluent Bit and a Security Analytics detector, none for the negative controls (benign programs of both personalities, an SSH session with 6 real forks), one finding per (event, rule); documents in OpenSearch = lines of the exported file; replaying everything adds neither documents nor findings; the Painless pipeline equals its Python mirror; the dashboard draws in a real Chrome; event->finding latency by stage with the detector at 10 s (p95 10.9 s) and 60 s (p95 52.9 s) |
| Control protocol parser | `bash tools/mgmt-fuzz-gate.sh [secs]` (host only; needs clang) | the C parser: vectors from an independent Python implementation, the unit test under ASan+UBSan (394 checks), the fuzzer's regression inputs, then libFuzzer with invariants (bijection: decode then re-encode returns the input; frame round-trip; bounded receiver; the writer's text is always valid) |
| containment | `bash tools/escape-deny-gate.sh`, `bash tools/ls-churn-oom-gate.sh` | escape denial and arena churn/OOM regression |
| filesystem/install | `just gate-fs`, `just gate-apk-install`, `just gate-install` | sotfs, apk, and dpkg extraction paths |
| glibc/GNU/git | `just gate-glibc`, `just gate-glibcdyn`, `just gate-gnu`, `just gate-git` | compatibility workloads |
| graphics | `just gate-gtk3-window`, `bash tools/gtk-gate.sh`, `bash tools/doomwl-gate.sh` | Wayland/compositor workloads |
| SSH | `bash tools/ssh-kex-gate.sh`, `just gate-ssh-auth`, `just gate-ssh-shell`, `bash tools/ssh-busybox-gate.sh` | transport through interactive shell |
| TLS | `just tls13-gate`, `bash tools/ja3s-ems-gate.sh` | live TLS interop and fingerprint checks |
| Wine | `just gate-mapfixed`, `just wine-gate`, `bash tools/wine-crt-gate.sh` | Wine preloader and console bring-up |

## Live Egress or Environment-Sensitive Gates

Run these only when the operator intentionally permits the required environment.

| Command | Requirement | Reason |
| --- | --- | --- |
| `EGRESS_LIVE=1 just gate-egress-dns` | internet DNS allowed | exercises Tier-0e real forwarding plus Tier-2 canary synthesis |
| `bash tools/apt-update-gate.sh` | external Debian archive access | real apt update path |
| `tools/eval/t1-tls-fp/run.sh` | live host tools and reference service | produces paper TLS fingerprint evidence |
| `tools/eval/t2-tcp-fp/run.sh` | nmap/p0f and same-path Alpine reference | produces active/passive TCP/IP fingerprint evidence |
| `tools/eval/run-all.sh --install` | explicit host package-install approval | optional dependency installation; default run records missing tools without using apt/pip |
| `just v15-endurance` | long-running real KVM | produces endurance evidence bundle |

## Claim-Oriented Gate Inventory

Use this section when a paper or README claim changes. "Artifact status" records
whether this repository currently retains evidence for the gate result, separate
from whether a script exists.

| Claim | Smallest gate/test | Affected regression group | Artifact status |
| --- | --- | --- | --- |
| JA3S/JA4S match | `just tls13-gate`; for the nginx reference cross-check, `bash tools/tls13-ja3s-compare.sh`; for TLS 1.2 parser coverage, `python3 tests/host/fingerprints/test_ja3s.py` | TLS wire/fingerprint gates | `docs/v1.0-rc1-report.txt` retains parsed PASS output; raw `/tmp/tls13gate.pcap` is not retained. |
| TCP/IP coherence | `just test-tcpfp-concordance-artifact` (retained same-path captures, before/after fix) + `just test-sotnet-fp-unit` (option-mirroring KATs); parser unit `python3 tests/host/fingerprints/test_tcpfp.py`; live active/passive `tools/eval/t2-tcp-fp/run.sh` | TCP/IP fingerprint evaluation | `docs/evidence/t2-tcp-fp-concordance.md`: post-fix sotOs SYN-ACK is byte-identical to real Alpine 3.20 (6.6.134) under a bare SYN (8/8, `sig_os 4:*:mss`); pre-fix witness retained. nmap/p0f-over-tap + rich-SYN verdict still missing. |
| Reconnaissance battery zero structural divergence | `just test-t3-recon-artifact` (retained battery result + SSH exit-status & ip-facade fixes) + `just test-ssh-kex-unit`; live re-run `tools/eval/t3-shell-recon/run.sh` with an Alpine sshd reference; point checks via `bash tools/abi-gate.sh` | SSH/recon/fidelity gates | `docs/evidence/t3-shell-recon-divergence.md` + `tools/eval/t3-shell-recon/results/`: two fixes landed (structural 23 → 9 → 7 — SSH exit-status + ip/AF_NETLINK facade; honey exits now real not 255); 7 tells remain (bash-not-ash, ldd, proc-cpuinfo, find). |
| Containment escape denial | `just test-escape-deny-artifact` and `just test-canary-shadow-classification`; live refresh via `bash tools/escape-deny-gate.sh`; dangerous syscall leg via `bash tools/abi-gate.sh`; truth-view leg via `bash tools/f12-gate.sh` | Labyrinth/containment gates | Direct SSH attacker-path artifact retained in `docs/evidence/escape-deny.md`; design and broader coverage are documented in `docs/labyrinth-validation-cert.md`. |
| Single-operation reclaim | `just test-reap-resource-artifact`; live refresh via `bash tools/ls-churn-oom-gate.sh`; broader soak via `scripts/soak.sh <log>` | Arena/reclaim/endurance gates | Direct focused artifact retained in `docs/evidence/reap-resource-single-operation.md`; repeated reclaim is also evidenced by `docs/v1.5-endurance-smoke-report.md`. |
| Zero leak watermark | `scripts/soak.sh <serial-log>`; full proxy via `DURATION=3600 scripts/v1.5-endurance-run.sh` | Endurance/soak gates | A fresh 1h proxy bundle on `git 862fb2af` is retained at `docs/evidence/v1.5-endurance-1h-862fb2af/` (**241 boots, 70,500 survivors, root_pages delta 0, 0 faults, PASS**). 25-boot smoke in `docs/v1.5-endurance-smoke-report.md`. Literal-24h (`DURATION=86400`) = operator KVM-CI run. |
| Real busybox execution | `just test-ssh-busybox-artifact`; live serial path via `bash tools/bbsh-gate.sh`; live SSH path via `bash tools/ssh-busybox-gate.sh` and `bash tools/ssh-shell-fidelity-gate.sh` | SSH shell and ABI gates | Serial PASS is retained in `docs/v1.0-rc1-report.txt`; direct SSH PASS artifact retained in `docs/evidence/ssh-busybox.md`. |
| Real CPython execution | `just test-python-canary-artifact`; live focused path via `bash tools/python-canary-gate.sh`; broader Python path via `bash tools/py-e2e-gate.sh` | Python/LucAs heavy-arena gates | `docs/v1.0-rc1-report.txt` retains CPython PASS; direct current artifact retained in `docs/evidence/python-canary.md`. |
| SDL2/GTK3/Doom execution | `bash tools/doomwl-gate.sh`, `bash tools/gtk-gate.sh`, `just gate-gtk3-window`; framebuffer Doom via `bash tools/doom-gate.sh` | Wayland/compositor graphical gates | Certificates retain results in `docs/v2-compat-host-cert.md` and `docs/v2.5-linux-gtk-production-cert.md`; raw KVM logs are not retained. |
| Wine bring-up checkpoints | `just gate-mapfixed`, `just wine-gate`, `bash tools/wine-crt-gate.sh` | Wine loader/preloader/sysroot gates | `docs/wine-spike.md` restored — M0 live PASS 9/9 (`just gate-mapfixed`); M1 (`hello.exe`) + M2 (`hello_crt.exe`) gate-verified at 0 host faults (`f5344ef7`/`dfea2618`); GUI spike at the memory-budget wall. M1/M2 need `tools/wine-stage.sh` + rebuild to re-run live. |
| Observation invisibility | `just test-sottrace-unit` plus a boot `antidbg` probe; future focused gate should assert `[antidbg] ... invisible=YES` | sottrace/anti-debug gates | `docs/sottrace-invisibility-cert.md` and checked-in serial logs retain the anti-ptrace verdict; broader side channels are out of scope. |

## Missing Gate Backlog

These are the smallest gates or artifacts needed to close the unsupported rows
in `docs/evidence-map.md`.

| Missing evidence | Proposed gate/action | Notes |
| --- | --- | --- |
| nmap/p0f active+passive verdict over a tap path | Install nmap/p0f and run `tools/eval/t2-tcp-fp/run.sh` over a non-proxied tap; the same-path captures + the bare-SYN fix are already retained (`just test-tcpfp-concordance-artifact`). | The retained captures settle the static fields and the bare-SYN SYN-ACK (now matching Alpine); SLIRP cannot exercise the rich-SYN / OS-verdict case. |
| Recon divergences fixed (re-run) | SSH exec exit-status + `ip`/AF_NETLINK are fixed (`just test-t3-recon-artifact`, 23 → 9 → 7 structural). Next: `ldd` musl facade, `/proc/cpuinfo` session-bleed, `find` exit semantics (bash-vs-ash is a persona design choice), then re-run + re-retain. | Point SSH/ABI gates remain useful smoke checks. |
| ~~Wine checkpoint report~~ DONE | `docs/wine-spike.md` written (M0 live PASS 9/9 + M1/M2 gate-verified outputs + GUI-spike frontier). Re-run M1/M2 live via `tools/wine-stage.sh` + the wine gates when revisiting. | Kept checkpointed (console done, GUI spike), not generalized compatibility. |

## Local Escalation Rule

For documentation, inventory, or parser-only changes, run the relevant parser
unit and skip boot gates with that reason. For LucAs or containment runtime
changes, run the smallest host unit first, then the focused boot gate that
exercises the changed behavior. For TLS/TCP wire changes, do not stop at parser
goldens; run the relevant live gate with pinned reference pcaps.
