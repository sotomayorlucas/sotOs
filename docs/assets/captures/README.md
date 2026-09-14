# sotOs · Attacker-vs-Operator comparison captures

Side-by-side figures of sotOs's core thesis — the **asymmetric truth gap**: what the
adversary *believes* happened (left pane) vs the operator's *ground truth* (right pane).
Built for slides / the paper / the deck.

Two scenarios, each produced in **two variants**: a fast *representative* render and a
**live capture** from a real boot. The live ones are the defensible artifacts; the
representative ones are kept for comparison and as editable templates.

## Artifacts

| File | Variant | What it shows |
|------|---------|---------------|
| `scenario-A-inhost-REAL.{svg,png}` | **LIVE** | In-host payload — `inject-script /simulated_attacker.py` (7 stages) on a real boot. Left = the malware's own stdout; right = the serial: `anomaly-ext` score→tier (21→T1, 41→T2), `functor F_0→F_1→F_2`, `EV_SYNTH_FORK` (no real TCB), Forman-Ricci `RANSOMWARE` curvature alert. |
| `scenario-B-recon-REAL.{svg,png}` | **LIVE** | External recon — real `openssl s_client -tls1_3` + `ssh` recon session. Left = attacker transcript (TLS 1.3, honey `/etc/passwd`, contained tamper); right = serial: `SSH cred conn=… user=root pass=hunter2`, `[canary] read /etc/passwd`, write containment (EBADF). |
| `sottrace-netgraph-REAL.{svg,png}` | **LIVE** | Forensic graph from the **real** `.dot` produced by `tools/sottrace_netgraph.py` over the recon serial: `peer:10.0.2.2` (the attacker via the QEMU NAT gateway) → `honeypot`, HTTPS:443 + SSH:22 edges. |
| `sottrace.netgraph.real.dot` | **LIVE** | Genuine `sottrace_netgraph.py` output over the captured recon serial. |
| `scenario-A-inhost.{svg,png}` | representative | Same layout, text verbatim from the runbook (the older `write_count=50` narrative — superseded by the live `anomaly-ext` score path; kept for comparison). |
| `scenario-B-recon.{svg,png}` | representative | Same layout, text from the TLS/SSH gates + net-deception memo. |
| `sottrace-netgraph.{svg,png}` + `sottrace.netgraph.dot` | representative | Netgraph over `sample-sottrace.log` (shows the C2-egress / RED-peer case the live recon boot didn't exercise). |
| `sample-sottrace.log` | — | A representative serial in the exact `[sottrace]` line format the tool parses. |

## How these were generated (the pipeline)

There are **two independent pipelines**; do not confuse them.

### A. The live captures (the `-REAL` artifacts) — authentic, two-source

Each scenario is driven by a headless QEMU boot script that captures the attacker and
operator sides as **separate logs** (independent sources — that is what makes the
"truth gap" *proven*, not narrated):

- **`tools/captures/grab-inhost.sh`** (Scenario A): boots `qemu-system-x86_64 -display
  none -accel tcg -serial file:<log> -monitor unix:<sock>`, waits for the canary shell,
  then drives the operator console *through the QEMU monitor socket* with `sendkey`
  (F12 → types `inject-script /simulated_attacker.py` char-by-char → waits for
  `7/7 stages exercised` → `sotinfo`). **Provenance:** `/simulated_attacker.py` is
  embedded in the lucas binary (`xxd -i`, see `src/lucas/CMakeLists.txt`) and installed
  at boot — it is real OS behavior, not a payload injected by the capture tool.
  Output → `build/capture-inhost-serial.log`.
- **`tools/captures/grab-recon.sh`** (Scenario B): boots with QEMU
  `hostfwd tcp::18443-:443,tcp::18022-:22,tcp::18080-:80`, waits for inbound LISTEN,
  then runs **real host-side probes**: `/dev/tcp` liveness, `openssl s_client -tls1_3`,
  `ssh-keyscan`, and a real `ssh -tt` password recon session (via `SSH_ASKPASS`).
  Captures both the attacker transcript (`build/capture-recon-client.log`) and the
  operator serial (`build/capture-recon-serial.log`), then runs `sottrace_netgraph.py`
  over the serial to emit the real `.dot`.

The captured lines are then transcribed into the figure generators
(`make_figure_A_real.py`, `make_figure_B_real.py`) — only the *selection, layout and
colour* are authored; every line is verbatim from the logs above.

### B. The representative renders — verbatim text, no live boot

`make_figures.py` carries the line content lifted verbatim from the repo docs/gates
(no live boot for that render). Sources for defensibility:
- Scenario A → `docs/demo-agent-deception-runbook.md` (§4 verbatim session).
- Scenario B → `tools/tls13-gate.sh`, `tools/ja3s-ems-gate.sh` (JA3S md5 `1af33e16…302c == nginx`), `tools/ssh-kex-gate.sh`/`ssh-auth-gate.sh`, `docs/star-net-deception-complete.md`.

### Rendering (both pipelines): hand-authored SVG → PNG

No drawing library and no real screen grab. The generators emit **SVG XML directly**
(two "terminal" panes, colour via `<tspan>`, the truth-gap links as red Bézier curves).
The netgraph renderer (`render_netgraph.py`) parses a `.dot` and draws it (graphviz, if
present, would draw the same graph). SVG is then rasterised to PNG with headless
Chromium at 2× scale.

**Gotchas hit (so a re-runner doesn't repeat them):**
- `convert` on Windows is the disk-volume converter, **not** ImageMagick.
- Chrome `--headless --screenshot` silently no-ops if a normal Chrome is already
  running; use **Edge with an isolated `--user-data-dir`** (what produced the PNGs).
- No graphviz here → `render_netgraph.py` draws the `.dot` itself (parse line-by-line
  so edge labels don't overwrite node labels).

### Authenticity by layer

| Layer | `-REAL` artifacts | representative |
|-------|-------------------|----------------|
| text / data | 100% from the live serial + client logs | verbatim from docs/gates |
| netgraph `.dot` | real tool output over real serial | tool output over `sample-sottrace.log` |
| SVG layout / style | authored here | authored here |
| SVG → PNG | Edge headless | Edge headless |

### Honest caveats on the live captures
- The live boots ran on branch `feat/wine-m1-loader` under **QEMU/TCG** (no KVM here).
- Scenario A: on this branch the honey-cred / phantom-C2 / DNS-phantom **net** paths
  were not wired, so the malware saw `ENOENT`/`timeout` for those (shown as-is). The
  deception that *did* fire live: score→tier, functor rebind, synth-fork, curvature.
- Scenario B: the attacker appears as `10.0.2.2` (the QEMU NAT gateway). In a real
  deployment that is the attacker's public IP — which the netgraph would flag RED.

## Regenerate

```bash
# ── live captures (run on a real boot; ~5–15 min under TCG, faster on KVM) ──
bash tools/captures/grab-inhost.sh   build/capture-inhost-serial.log   # Scenario A
bash tools/captures/grab-recon.sh    build/capture-recon-serial.log    # Scenario B (+ netgraph .dot)
# then transcribe fresh lines into make_figure_{A,B}_real.py and:
python tools/captures/make_figure_A_real.py
python tools/captures/make_figure_B_real.py
python tools/captures/render_netgraph.py docs/assets/captures/sottrace.netgraph.real.dot \
       docs/assets/captures/sottrace-netgraph-REAL.svg

# ── representative renders (no boot) ──
python tools/captures/make_figures.py
python tools/sottrace_netgraph.py docs/assets/captures/sample-sottrace.log   # -> sottrace.netgraph.dot
python tools/captures/render_netgraph.py

# ── (legacy) tmux split-pane + asciinema live recording ──
tools/captures/capture.sh inhost     # scenario A · interactive split-pane
tools/captures/capture.sh recon      # scenario B · attacker probes + netgraph
```

## SVG → PNG

SVG is slide-ready (PowerPoint/Google Slides/LaTeX accept it; scales cleanly). For PNG,
any of:

```bash
# headless Chromium (what produced the committed PNGs · wrap the .svg in a 0-margin
# <img> HTML, then screenshot at the SVG's intrinsic size):
msedge --headless=new --hide-scrollbars --force-device-scale-factor=2 \
  --user-data-dir="$(mktemp -d)" --window-size=W,H --screenshot=out.png file:///wrap.html
# or, if installed:
rsvg-convert -z 2 figure.svg -o out.png      # librsvg
inkscape figure.svg --export-type=png -d 192 # inkscape
dot -Tpng sottrace.netgraph.real.dot -o ng.png  # graphviz, straight from the .dot
```
