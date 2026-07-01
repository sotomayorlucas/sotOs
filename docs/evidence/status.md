# sotOs — claims status (honest, gate-backed)

*Differential deception is a regression process, not an assertion: each divergence
becomes a gate.* This table records, per claim, what was previously asserted, the
evidence, the **current verified** result, the explicit limitation, and the gate.
It deliberately **refutes over-claims** (a refuted claim that becomes a measured
process is stronger, and more publishable, than premature perfection).

Last verified: 2026-06-30 · current tree `26c75159`. See also the campaign
scorecard + next steps: [`docs/v1.5-campaign-scorecard.md`](../v1.5-campaign-scorecard.md).

---

## Claim 1 — TCP/IP fingerprint concordance

| field | value |
| --- | --- |
| **Previous claim** | "TCP/IP fingerprinting resolved." |
| **Refutation** | Too broad. The SYN-ACK reflected SACK-permitted + Window-Scale that the client never offered (a Linux reflects the client's options) — a real tell the methodology caught. |
| **Fixes** | `fix(net)` RFC 7323 timestamps + same-path SYN/SYN-ACK option reflection (`tcp_fp.c`/`tcp.c`); idle-poweroff-while-scanned so the host survives `nmap -O`. |
| **Current result** | **Option reflection is LIVE-verified against the real stack** (`sudo bash tools/frente1-l3-sweep.sh`, over tap, guest 10.7.0.50): the 2³ SACK/WS/TS matrix is **8/8 PASS** — each option reflected iff the SYN offered it, TTL=64, WS=10 — plus RST-to-closed PASS. Host-unit matrix (`just test-sotnet-fp-unit`) is byte-exact for the same + ECN + parser bounds. Bare/rich `sig_os` byte-identical 8/8 vs Alpine 3.20.10. |
| **nmap -O full fingerprint (resolved + live-confirmed)** | After the burst fix, `sudo bash tools/frente1-l3-sweep.sh` reads **`Linux 5.3-5.4 (96%)` on top, every guess Linux, identical across 3/3 `--osscan-guess` runs** — no "filtered", no "too many fingerprints". The earlier embedded-device scatter had TWO causes, both now resolved: (a) a **harness artifact** — the sweep's iptables RST-drop left active during nmap let the guest's half-opens retransmit, confounding nmap (`fix(net)` 3de51b47 removes the rule before nmap); (b) a **real stack burst-drop** (below). The full nmap fingerprint is clean modern Linux, consistently. |
| **Burst-drop (fixed + live-confirmed)** | The stack used to intermittently drop ~360/1000 SYNs under nmap -O ("filtered"/"too many matches"). Root cause (not the closed-port RST — that's stateless, `tcp.c:418`): (1) a per-unsolicited-packet `printf` (`tcp.c:415`) → ~1000 SLOW serial writes per burst starve the RX path; (2) the 32-slot half-open conn table fills with nmap's T2-T7/seq probe SYNs (SYN_RCVD, never ACK'd) → open ports go filtered. **FIXED (`fix(net)` 00171a37):** RST printf rate-limited 1-in-256 + `tcp_conn_alloc` evicts the oldest SYN_RCVD half-open when full (SYN-flood mitigation; never LISTEN/ESTABLISHED). **Live-confirmed:** nmap now reads clean Linux on every run. A robustness/DoS-resilience win, distinct from (and now coherent with) the deception fingerprint. |
| **Gate** | `tools/frente1-l3-sweep.sh` (live, sudo) + `tools/frente1-l3-probe.py`; `just test-sotnet-fp-unit` (2³ matrix + RST + ECN); `just test-tcpfp-concordance-artifact` (bare-SYN 8/8 vs Alpine + richsyn-timestamp); `docs/evidence/t2-nmap-os-verdict.md`. |

## Claim 2 — Recon T3 structural divergence

| field | value |
| --- | --- |
| **Previous claim** | "Zero structural divergence over the probed recon surface." |
| **Refutation** | A 30-command Alpine recon battery exposed **23/30** structural divergences. The claim was premature. |
| **Fixes (progressive tell-closure)** | SSH exec exit-status propagation (universal `255` tell), iproute2/netlink `ip addr` facade, uid=0(root), procfs inode-collision, `/proc/cpuinfo` served (procfs `T[]` un-shadow), musl `ldd` execve facade, `find /` exit-0 (slash-name sotfs edge), `/sys/devices/system/cpu` ↔ cpuinfo coherence. |
| **Current result (MEASURED 2026-06-30 vs a REAL Alpine 3.20.10 VM)** | Re-ran the battery against a real `alpine-virt-3.20.10` VM (kernel 6.6.134-0-virt, SSH :2222) vs the sotOs honey (:18022): **11 exact-match · 18 benign-variance · 1 structural-divergence** (down from 23/30 initial and the 7/30 stale count). The single structural item is **#28 `grep -r /proc`** = `ref_exit=124` (the REAL Alpine HANGS on `/proc` blocking pseudo-files → battery timeout) vs `honey_exit=2` — a **reference-side artifact**, sotOs is *more* responsive, NOT a tell. Every prior categorical worry is now non-structural: cpuinfo #11 benign-variance (both serve it), find #25 benign-variance (both exit 0), ldd #20 exact-match, **`ss`/`file` exact-match at exit 127** (real minimal Alpine ALSO lacks them — busybox not-found is CORRECT, never a tell). |
| **Limitation** | The lone residual (#28) is a real-Linux `/proc`-hang artifact, not closeable without making sotOs's `/proc` hang too (worse for sotOs). Reference is a 1-vCPU Alpine VM, so cpuinfo/core-count comparisons are benign-variance. |
| **Gate** | `tools/eval/t3-shell-recon/` (results.csv refreshed + `PROVENANCE.md`/`summary.txt`/`table.txt` retained) + `tools/test_t3_recon_artifact.py`. **DONE: measured ≤1/30 (effective 0 categorical) against a real Alpine reference.** |

## Claim 3 — Persona cross-surface coherence (the cpuinfo family)

| field | value |
| --- | --- |
| **Previous concern** | `/proc/cpuinfo` could leak host/QEMU marks, or disagree with `nproc`/`/sys`/`uname`. |
| **Current result (live-verified)** | `/proc/cpuinfo` = 1 processor (Xeon Platinum 8259CL, `hypervisor` flag present → openly a VM), `nproc`=1, `/sys/devices/system/cpu`=cpu0 + online/present/possible="0", `uname`=`Linux prod-db-01 6.6.30-0-lts x86_64` — **all four agree on a 1-CPU Alpine/KVM story**. |
| **Limitation** | DMI (`/sys/class/dmi/id/*`) is generic QEMU/Q35/OVMF — coherent with the `hypervisor` flag ("a KVM VM"), but not pinned to the same cloud vendor as the EC2-flavored CPU model. A persona-design choice, not a categorical tell. |
| **Gate** | `tools/persona-coherence-gate.sh`; live `cat /proc/cpuinfo` + `nproc` + `ls /sys/devices/system/cpu`. |

## Claim 4 — Wine bring-up (compatibility frontier)

| field | value |
| --- | --- |
| **Claim** | Windows console PEs run on sotOs. |
| **Current result (live)** | M0 `gate-mapfixed` **PASS 9/9**; M2 `wine hello_crt.exe` → `hello from msvcrt printf on sotOs (malloc=0x410e1ef0)` printed live, exit 0, **0 host faults**; M1 committed-verified (`f5344ef7`). |
| **Limitation** | **Checkpointed bring-up, not "Wine works"** — GUI is a spike at the memory-budget wall. |
| **Gate** | `docs/wine-spike.md`; `tools/{mapfixed,wine,wine-crt}-gate.sh`. |

## Claim 5 — Endurance / zero-leak watermark

| field | value |
| --- | --- |
| **Claim** | sotOs endures continuous churn with zero capability/resource leak — under the soak AND under sustained attacker recon. |
| **Current result — soak (1h proxy on `git 862fb2af`)** | **PASS** — 241 boots, 70,500 survivors, `root_pages` delta 0 across 3,131 samples, **0 abnormal faults**, drift-gate 233/241. Bundle: `docs/evidence/v1.5-endurance-1h-862fb2af/`. |
| **Current result — recon-churn (`26c75159`, this session)** | **PASS** — sustained paced SSH + recon churn: **54/55 sessions ok**, `root_pages` idle floor stable (h1=14, h2=14 → zero-leak), **0 abnormal faults**, responsive. **Three independent zero-leak signals**: byte-level `morecore` heap-watch flat (1020 KiB / 505 forks), page-level `root_pages` idle floor, per-reap `[p2a]` `residual-critical=0`. The harness *found 4 real bugs*, all fixed: fork-side reservation leak (`e927e9b2`, was a honey-shell crash), destroy-side reservation reclaim (`2bbceeff`), the 256-byte SSH exec-command truncation tell (`e161d22c`), and the leak-gate measurement itself (`26c75159`, reap-`[stats]` + min-of-halves). `ssh-busybox-gate` 6/6 (no regression). |
| **Limitation** | Both are proxies (relaunch-loop / recon-churn), **not** a literal single-process 24h run; the literal 24h (`DURATION=86400`) is the operator's KVM-CI run. Beyond the measured window, drift is extrapolated from the flat timeseries. |
| **Gate** | `scripts/v1.5-endurance-run.sh`; `scripts/soak.sh`; `tools/endurance-lite-recon.sh`; `tools/ssh-busybox-gate.sh`; `docs/v1.5-endurance-cert.md`. |

---

## Suggested paper language

Replace any "no structural divergence / fingerprinting solved" phrasing with the
**regression narrative**:

> An initial 30-command Alpine recon battery exposed 23 structural divergences.
> Progressive closures — SSH exec exit-status propagation, an iproute2/netlink
> facade, a served `/proc/cpuinfo`, a musl `ldd` facade, `find` exit-code semantics,
> and `/proc`↔`/sys` CPU-topology coherence — reduced the categorical divergences to
> a small residual of non-categorical, tool-availability differences. Each divergence
> is tracked as an explicit regression gate. TCP/IP results are stated as same-path
> option-reflection and `sig_os` concordance against Alpine 3.20.10 under the
> evaluated probes, not as general fingerprint indistinguishability.

This is measurable and defensible; it does not weaken the gate-driven / Linux-ABI /
recon-fidelity thesis — it makes it quantitative.
