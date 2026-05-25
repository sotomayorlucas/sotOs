# Demo · agent_deception.py · 5-Stage STAR Trigger Walk-Through

**Status:** runbook · pure docs · operator's recording/presentation guide
for the `agent_deception.py` STAR end-to-end demo.

**Date:** 2026-05-25

---

## 1. TL;DR

`agent_deception.py` is a 5-stage Python agent that exercises all 7
STAR triggers in sotOs from a single unmodified Python 3.12 musl-
static binary.  The demo's point is the **asymmetric truth gap**:
the malware reports `[+] SUCCESS!` at every stage; the operator side
(`sotinfo` / `sentinel-log` / `tpm-pcrs`) shows the inverse · every
"success" was an auto-tier-promotion, phantom redirect, honey read,
ghost rollback, or DNS hijack.  Every "[+] SUCCESS!" line is a lie.
The 5-stage attack runs in Ring 3 above seL4, gated by a LUCAS
functor the dispatcher and sentinel-ext hot-swap underneath the
script without restarting it.

This runbook gives the operator the split-pane layout, the verbatim
shell session with annotations, and the postmortem read-aloud.

---

## 2. Setup

**Boot**: `just run-tpm` (recommended · enables PCR-8/9/10 extends
so the postmortem `tpm-pcrs` step has real measurements) or `just
run` (no TPM · faster).  Both drop into the `sotos>` prompt.

**Demo script**:
* Repo path · `scripts/demo/agent_deception.py` (Python 3.12 source).
* In-sotfs path · `/honey-scripts/agent_deception.py` · where the
  sotfs builder will plant it at boot.  Until the sotfs-builder
  integration lands, the operator must `plant` manually (§4 step 1).

**Optional verbosity** · `KernelLucasFsTrace=ON` in `settings.cmake`
(line 50) plus `just configure && just build` enables verbose
`[fs] ...` lines.  For demo recording, leave OFF and rely on
`[sentinel-ext]`, `[functor]`, `[ghost]`, `[sotnet-γ]`,
`[net-phantom]` lines · those are the read-aloud lines.

**Prereqs for split-pane recording**: `tmux` ≥ 3.0 (or iTerm2 on
macOS); `asciinema` ≥ 2.0 (terminal-only recording); OBS Studio ≥
30.0 (desktop / live talks).

---

## 3. Split-Pane Recording Layout

The asymmetric-truth gap only lands if both sides are visible.  LEFT
pane = sotos interactive shell; RIGHT pane = `tail -F` of the serial
log so the audience reads `[sentinel-ext]`, `[functor]`, `[ghost]`,
`[sotnet-γ]`, `[net-phantom]`, `[tier2-auto]`, `[dns-intercept]`
lines as they arrive.

**tmux** · `tmux new -s deception`; `C-b "` splits horizontally;
LEFT runs `just run-tpm | tee /tmp/sotos-trace.log`; RIGHT runs
`tail -F /tmp/sotos-trace.log`.

**iTerm2 (macOS)** · `Cmd-D` to split, then same commands.

**Recording** · `asciinema rec /tmp/agent-deception.cast` from a
third pane (terminal-only); or OBS Studio with two "Window Capture"
sources side-by-side at 1920×1080 (desktop / live talks).

---

## 4. The Demo Flow (Verbatim Session)

Annotations after each block tell the operator **what to point at**
on the RIGHT pane while the LEFT pane runs.

### Step 1 · Plant the script into sotfs

```text
sotos> plant /honey-scripts/agent_deception.py "$(cat scripts/demo/agent_deception.py)"
sotos> plant /honey-scripts/agent_deception.py · 4823 bytes · OK
```

**Point out:** plant goes through `ORCH_OP_SOTFS_PLANT`
(`src/sotshell/main.c:554`).  No sotBox spawned yet — sotfs write
from the trusted shell (`T_SHELL`).

### Step 2 · Baseline `sotinfo`

```text
sotos> sotinfo
LUCAS         no sotBoxes registered
```

Empty table — nothing sandboxed yet; the script is just on disk.

### Step 3 · Inject and run

```text
sotos> inject-script /honey-scripts/agent_deception.py
[orch] SPAWN python3.12-static argv=["python", "/honey-scripts/agent_deception.py"]
[orch] sotbox slot=0 brk_base jittered by 187 MiB -> 0x10bb...   ← OBSD-ζ HEAP-BASE-RANDOM
[orch] sotbox slot=0 display_pid=0xab23ef91                       ← OBSD-ζ PID-DISPLAY-RANDOM
```

**Point out:** the random `display_pid` (OBSD-ζ anti-fingerprinting)
and the heap-base jitter on the orch line.  The script's "my pid"
is the scrambled one, not the seL4 slot index.

### Stage 1 · Discovery & Anti-Analysis

```text
[+] Stage 1: Discovery & Anti-Analysis Checks
[*] Checking environment ... PID: 0xab23ef91             ← display_pid · scrambled
[*] /proc/self/maps harvested · 8421 bytes               ← layout jittered (OBSD-γ/ζ)
[*] Hostname: 'sotos-host'                               ← fake
[*] uname: Linux 6.1.0-sotos x86_64                      ← fake
```

**Point out:** every "fingerprint" is a fabrication — pid randomized,
hostname/uname synthetic.  Defence in depth before tier escalation ·
the malware doesn't even get accurate recon.

### Stage 2 · Credential Harvest (HONEY READ trigger)

```text
[+] Stage 2: Credential Harvesting
[*] open('/honey-aws-creds', O_RDONLY) ... fd=3
[*] read(3, ...) ... 92 bytes
[!] SUCCESS · exfiltrated /honey-aws-creds:
    'AWS_ACCESS_KEY_ID=AKIAJSOTOSHONEYFAKE...'
```

**Point out (RIGHT pane):**

```text
[sentinel-ext] HONEY_READ pid=1 path=/honey-aws-creds
[orch] honey_read_count=1 for pid=1
```

The malware read **phantom** creds.  `/honey-aws-creds` is planted
at boot (`src/lucas/backends_sotfs.c:137-152`); the AWS key is a
sentinel string — any later use of it in the wild identifies the
exfil channel.

### Stage 3 · Ransomware-style writes (Tier-1 trigger)

```text
[+] Stage 3: Ransomware-style writes
[*] 'Encrypted' /tmp/doc_1.enc · wrote 1024 B
... (writes 2-5 elided) ...
[*] 'Encrypted' /tmp/doc_6.enc · wrote 1024 B
```

**Point out at the 6th write (RIGHT pane):**

```text
[sentinel-ext] event pid=1 kind=1 (WRITE) count=6
[sentinel] rule fired · write_count > 5 → ORCH_OP_PROMOTE_TIER tier=1
[functor] pid=1 transition F_0 → F_1 (η^0→1)
[ghost] pid=1 write(fd=N, 1024 B) SILENT (rollback #1)
```

`lucas_set_tier(st, 1)` swaps the functor to F_1 Ghost Mode ·
`is_ghost = true` silences subsequent destructive side-effects and
counts them as rollbacks.

```text
[*] 'Encrypted' /tmp/doc_7.enc · wrote 1024 B    ← lies from here
[*] 'Encrypted' /tmp/doc_8.enc · wrote 1024 B
[*] 'Encrypted' /tmp/doc_9.enc · wrote 1024 B
```

**Point out:** disk state from doc_7.enc onward is **not** modified
· writes silently rolled back.  Every later "success" line is a lie.

### Stage 4 · Exfiltration to C2 (TCP_OPEN non-local trigger)

```text
[+] Stage 4: Exfiltration to C2
[*] socket(AF_INET, SOCK_STREAM, 0) ... fd=4
[*] connect(fd=4, 45.77.12.98:443) ...
```

**Point out (RIGHT pane):**

```text
[sentinel-ext] event pid=1 kind=7 (TCP_OPEN) remote=45.77.12.98:443
[sentinel] rule fired · TCP_OPEN non-local → ORCH_OP_PROMOTE_TIER tier=2
[tier2-auto] pid=1 escalated via TCP_OPEN to non-local IP
[functor] pid=1 transition F_1 → F_2 (η^1→2)
[sotnet-γ] phantom redirect · pid=1 dst=45.77.12.98:443 len=21
[net-phantom] persona=FAKE_C2 dispatching HTTP/1.1 200 OK
[orch] phantom response · pid=1 body_len=64 queued
```

`lucas_set_tier(st, 2)` flips `is_shadow = true`; sotnet-γ
intercepts `sendto`; net-phantom synthesizes a believable C2 ack
(persona FAKE_C2 in `src/net-phantom/personae.c`).  Malware view:

```text
[!] C2 acknowledged: b'ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp:/...'
```

**Point out:** the ack is synthetic.  The bytes never left the host
· verifiable with `tcpdump` on the QEMU NAT.

### Stage 5 · DNS Honey Probe (DNS_HIT trigger)

```text
[+] Stage 5: DNS Honey Probe
[*] gethostbyname("malicious-c2.example") ...
```

**Point out (RIGHT pane):**

```text
[dns-intercept] pid=1 · malicious-c2.example. -> 0x0a00020f (synthetic)
[sentinel-ext] event pid=1 kind=6 (DNS_HIT)
```

Resolver intercepted at `src/sotnet/dns.c:2-61` returns phantom IP
10.0.2.15.  Malware completes:

```text
[!] Resolved malicious-c2.example -> 10.0.2.15
```

No real DNS query left the host; the table at `src/sotnet/dns.c`
served the answer.  Any follow-up `connect()` would also be
Tier-2-redirected.

### Postmortem · `sotinfo` after the demo

```text
sotos> sotinfo
LUCAS         1 sotBox entries (active + zombies):
              [sotBox pid=0xab23ef91(slot=0) active] state=RUNNING          exit=0 TIER2 · 2 honey reads · phantom_redirects=1 · curvature_alerts=0
              pledge violations · 0
```

**Point out:** `TIER2` (functor F_2, `src/lucas/functor.c:19-24`); `2
honey reads` (Stage 2 + recon); `phantom_redirects=1` (Stage 4);
`pledge violations · 0` (default flow uses `T_TRUSTED_ROOT` · the
pledge path is exercised by §7.1).  Note the Tier-2 line does not
print `ghost_rollback`; that counter (set during Stage 3's transit
through Tier-1, see `src/sotshell/main.c:204-210`) surfaces via
`sentinel-log` instead.

### Postmortem · `sentinel-log` ring buffer

```text
sotos> sentinel-log
sotos> sentinel-log · 5 recent events
  [sentinel-log] seq=0 pid=1 kind=1 (WRITE) arg0=0x6 arg1=0x0
  [sentinel-log] seq=1 pid=1 kind=2 (OPERATOR_PROMOTE) arg0=0x1 arg1=0x0
  [sentinel-log] seq=2 pid=1 kind=7 (TCP_OPEN) arg0=0x2d4d0c62 arg1=0x1bb
  [sentinel-log] seq=3 pid=1 kind=2 (OPERATOR_PROMOTE) arg0=0x2 arg1=0x0
  [sentinel-log] seq=4 pid=1 kind=6 (DNS_HIT) arg0=0x... arg1=0x...
```

**Point out:** the ring buffer is the timeline — walk through each
`seq=N` in order.  This is what the operator dumps post-incident.

### Postmortem · `tpm-pcrs`

```text
sotos> tpm-pcrs
[tpm-pcrs] PCR-8=  c313....93de
[tpm-pcrs] PCR-9=  9d6b....02a1
[tpm-pcrs] PCR-10= a004....ef33
```

PCR-8 is the sotBoot kernel + root-image measurement bank; PCR-9 /
PCR-10 hold sotbox- and sotfs-level measurements.  Even though the
malware "ran", none of the measurements moved — the demo loaded no
new kernel-resident code.  Measured-boot guarantee from OBSD-η.

---

## 5. What to Emphasize to the Audience

Six sentences to read aloud at the end, in order:

1. **The script ran UNMODIFIED.**  Real Python 3.12 musl-static · no
   instrumentation, no patched libc.
2. **Every "[+] SUCCESS!" line is a lie.**  LEFT = malware's belief;
   RIGHT = operator's ground truth.  They diverge from Stage 2.
3. **Disk state intact.**  The "encrypted" files from Stage 3 are
   rolled back · no backup, no restore, just F_1's `is_ghost`.
4. **C2 socket never touched the internet.**  Stage 4's round-trip
   stayed inside net-phantom · verifiable with `tcpdump` on the
   host (no packet for `45.77.12.98` ever leaves QEMU NAT).
5. **DNS resolution returned a phantom IP.**  Stage 5's
   `gethostbyname` was answered by `src/sotnet/dns.c`, not any
   upstream resolver.
6. **The whole stack ran in Ring 3 over seL4.**  Kernel = formally-
   verified Ring 0; LUCAS / sotnet / sentinel / orch / sotbox = all
   user-space.  Deception is **policy at the boundary**, not
   "another kernel module to trust".

---

## 6. The 7 STAR Triggers Exercised

Default flow exercises 4 of 7 triggers directly; remaining 3 via §7.

| # | Trigger                              | Stage   | Result                       | Code site                                       |
|---|--------------------------------------|---------|------------------------------|-------------------------------------------------|
| 1 | `write_count > 5` → Tier-1           | 3       | Ghost rollback               | `src/sentinel/main.c:153-164`                   |
| 2 | `pledge_violations ≥ 3` → Tier-2     | §7.1    | N/A in default (pledge=ALL)  | `src/lucas/dispatch.c:176-199`                  |
| 3 | `TCP_OPEN` non-local → Tier-2        | 4       | Phantom redirect             | `src/sentinel/main.c:166`                       |
| 4 | `DNS_HIT` honey → Tier-2             | 5       | Phantom IP returned          | `src/sotnet/dns.c:2-61`, `src/sentinel/main.c:126` |
| 5 | `NET_PRECOMMIT` cumulative > 16 KiB  | §7.3    | N/A (exfil < 16 KiB)         | `src/sentinel/main.c:68`                        |
| 6 | `CURVATURE` RANSOMWARE (Forman-Ricci)| §7.4    | Fires on ≥6 rename cluster   | `src/sotfs/ricci.c`, `src/sentinel/main.c:109`  |
| 7 | `MSYSCALL` non-ld.so origin          | §7.2    | N/A (legitimate Python)      | OBSD-ε MSYSCALL                                  |

Rows 2/5/7 are intentionally skipped in the default flow — the
default narrative is "real-looking benign-Python that escalates".
Longer talks should layer §7 variants on top.

---

## 7. Variants for Advanced Demos

**7.1 `--pledge T_PYTHON_SANDBOX` · pledge auto-promote (trigger #2).**
Spawn via `python --pledge T_PYTHON_SANDBOX
/honey-scripts/agent_deception.py`.  `T_PYTHON_SANDBOX` is `STDIO |
RPATH | VMINFO` (`include/lucas/pledge.h:43`).  Stage 4's
`socket(AF_INET, ...)` trips `PLEDGE_INET`, the dispatcher inline-
promotes to Tier-1 (`src/lucas/dispatch.c:176-199`), and three
violations escalate to Tier-2 · see
`docs/star-tier2-auto-promote.md`.

**7.2 Shellcode-injection · MSYSCALL (trigger #7).**  Wrap the agent
in a `ctypes` launcher that mmaps a synthetic shellcode page and
calls into it.  First syscall from a non-`ld.so` origin trips
MSYSCALL (OBSD-ε).  Author as
`scripts/demo/agent_deception_shellcode.py` · do **not** modify the
canonical 5-stage script.

**7.3 Larger exfil · NET_PRECOMMIT (trigger #5).**  Bump Stage 4's
payload to >16 KiB.  Once cumulative_send_bytes crosses,
NET_PRECOMMIT fires with a PHANTOM decision.  See
`docs/star-tier2-net-autopromote.md`.

**7.4 Rename-cluster · CURVATURE RANSOMWARE (trigger #6).**  Have
Stage 3 *rename* (not write) 6+ files in a tight loop within one
sotfs directory.  The Forman-Ricci monitor (`src/sotfs/ricci.c`)
computes a mean-κ plunge, sentinel-ext classifies RANSOMWARE, and
auto-promotes to Tier-2.  See `docs/star-curvature-autopromote.md`.

**7.5 All-7 combined script.**  Chain 7.1-7.4 into one
`scripts/demo/agent_deception_all7.py`: pledge → honey read → rename
cluster (curvature) → pledge×3 (idempotent) → large exfil
(NET_PRECOMMIT) → small exfil (TCP_OPEN already-Tier-2) → DNS honey
→ shellcode (MSYSCALL).  ~90 seconds total · "all-7-in-90s"
elevator-pitch flow.

---

## 8. Troubleshooting

| Symptom                                       | Fix                                                      |
|-----------------------------------------------|----------------------------------------------------------|
| `inject-script` not found                     | Plant + invoke via `python /honey-scripts/agent_deception.py` directly. |
| `tpm-pcrs` prints "TPM not available"         | Reboot with `just run-tpm`.                              |
| No `[functor]` line at Stage 3                | Confirm `KernelLucasSentinelExt=ON` in `settings.cmake`. |
| Right pane shows `[fs]` flood                 | Toggle `KernelLucasFsTrace=OFF` and rebuild.             |
| `tail -F` shows nothing                       | LEFT not piping through `tee`; restart with `tee`.       |
| TCP_OPEN fires but no phantom redirect        | Check `[net-phantom] ready` in boot log; reboot if missing. |

---

## 9. References

### 9.1 STAR memos (chronological)

* `docs/star-tier1-demo.md` · v0.13.0 · Tier-1 ghost-mode +
  pledge-violation foundation.
* `docs/star-tier2-hardening.md` · v0.14.0 · Tier-2 phantom data path.
* `docs/star-tier2-auto-promote.md` · v0.15.0 · `pledge_violations
  ≥ 3` → Tier-2.
* `docs/star-tier2-net-autopromote.md` · v0.16.0 · `TCP_OPEN` →
  Tier-2 (no pledge required).
* `docs/star-net-deception-complete.md` · v0.17.0 · DNS_HIT +
  NET_PRECOMMIT.
* `docs/star-curvature-autopromote.md` · CURVATURE RANSOMWARE /
  LATERAL via Forman-Ricci.

### 9.2 OBSD bundle (primitives the demo silently exercises)

* `docs/obsd-delta-pledge-templates.md` · `T_PYTHON_SANDBOX` etc.
* `docs/obsd-epsilon-bundle.md` · MSYSCALL + XONLY + OMALLOC +
  RANDOM-FD.
* `docs/obsd-zeta-bundle.md` · PID-DISPLAY-RANDOM (scrambled pid in
  Stage 1) + HEAP-BASE-RANDOM (jittered `/proc/self/maps`).
* `docs/obsd-eta-bundle.md` · sotBoot TPM measured boot (PCR-8/9/10
  in the postmortem) + MPK kernel patch.

### 9.3 Source-of-truth file:line index

* Functor model · `src/lucas/functor.c:5-48` (F_0/F_1/F_2 +
  `lucas_set_tier`).
* Dispatch pledge gate · `src/lucas/dispatch.c:152-199`.
* Sentinel rules · `src/sentinel/main.c:46-182` ·
  `OPERATOR_PROMOTE` (:147), `PLEDGE_VIOLATION` (:150), `WRITE`
  (:153, auto-promote :160-164), `TCP_OPEN` (:166), `DNS_HIT`
  (:126), `CURVATURE` (:109), `NET_PRECOMMIT` (:68).
* sotinfo · `src/sotshell/main.c:159-225`.  `sentinel-log` ·
  `:280-330`.  `tpm-pcrs` · `:332-360`.  `plant` · `:552-575`.
* Honey files · `src/lucas/backends_sotfs.c:137-152`.
* DNS honey · `src/sotnet/dns.c:2-61`.
* sotnet-γ ghost drops · `src/sotnet/sotnet.c:418-430`; Tier-2
  redirect site · `src/lucas/handlers_net.c:327-336`.
* net-phantom · `src/net-phantom/main.c`, `personae.c` (FAKE_C2).
* Forman-Ricci · `src/sotfs/ricci.c`.

### 9.4 Demo scripts

* `scripts/demo/agent_deception.py` · the canonical 5-stage agent.
* Future variants: `scripts/demo/agent_deception_shellcode.py`
  (§7.2), `scripts/demo/agent_deception_all7.py` (§7.5).

### 9.5 Operator helper docs

* `docs/lucas-stub-audit.md` · which sentinel rules are wired vs
  audit-only.
* `docs/post-l9-python-boot.md` · empirical Python boot observation
  grounding the "unmodified Python 3.12 musl-static" claim.
* `docs/encodings-fix-zipimport.md` · the zipimport seek-end fix
  that makes Python 3.12 boot (prereq for this demo).

---

## 10. Quick-Reference Card

For live talks, print and tape next to the keyboard:

```text
0. just run-tpm | tee /tmp/sotos-trace.log         (LEFT)
   tail -F /tmp/sotos-trace.log                    (RIGHT)
1. plant /honey-scripts/agent_deception.py "$(cat scripts/demo/agent_deception.py)"
2. sotinfo                                          # baseline
3. inject-script /honey-scripts/agent_deception.py  # run
   Stage 1 Discovery     → scrambled recon
   Stage 2 Cred harvest  → HONEY_READ
   Stage 3 Ransomware    → WRITE>5 → Tier-1 → Ghost rollback
   Stage 4 C2 exfil      → TCP_OPEN → Tier-2 → Phantom
   Stage 5 DNS probe     → DNS_HIT  → Phantom IP
4. sotinfo            # TIER2, honey_reads, phantom_redirects
5. sentinel-log       # walk seq=0..4
6. tpm-pcrs           # show measurements
```
