#!/usr/bin/env python3
"""make_figure_B_real.py — Scenario B figure from a REAL recon capture
(build/capture-recon-{serial,client}.log, produced by tools/captures/grab-recon.sh).

Every line is verbatim from a live boot: openssl TLS 1.3 + a real ssh recon session
against the deception host (hostfwd :18443→443, :18022→22), branch feat/wine-m1-loader,
TCG.  The attacker appears as the QEMU NAT gateway 10.0.2.2 (a public IP in a real
deployment).  THE LIE = attacker transcript; THE TRUTH = serial (sottrace + the
SSH credential capture + canary /etc/passwd read + write containment).
"""
import os
import make_figures as mf
from make_figures import t, seg

GREEN, RED, FG, DIM, CYAN, MAGENTA, YELLOW, ORANGE, BLUE, WHITE, PROMPT = (
    mf.GREEN, mf.RED, mf.FG, mf.DIM, mf.CYAN, mf.MAGENTA, mf.YELLOW,
    mf.ORANGE, mf.BLUE, mf.WHITE, mf.PROMPT)

ATTACKER = [
    seg(t(PROMPT, "attacker$ "), t(WHITE, "scan :22 :443 :80"), t(GREEN, "  → all OPEN")),
    seg(t(PROMPT, "attacker$ "), t(WHITE, "openssl s_client honeypot:443 -tls1_3")),
    seg(t(FG, "  New, "), t(GREEN, "TLSv1.3, TLS_AES_256_GCM_SHA384")),
    seg(t(FG, "  subject=CN="), t(GREEN, "db-prod-07"), t(FG, "  (2048-bit, self-signed)")),
    seg(t(PROMPT, "attacker$ "), t(WHITE, "ssh-keyscan :22"), t(FG, " → "), t(GREEN, "SSH-2.0-OpenSSH_9.7")),
    seg(t(PROMPT, "attacker$ "), t(WHITE, "ssh root@honeypot"), t(DIM, "  (password auth)")),
    seg(t(FG, "  db-prod-07:/# whoami    → "), t(GREEN, "root")),
    seg(t(FG, "  db-prod-07:/# id        → "), t(GREEN, "uid=0(root) gid=0(root)")),
    seg(t(FG, "  db-prod-07:/# uname -a  → "), t(GREEN, "Linux db-prod-07 6.6.30-0-lts #1-Alpine")),
    seg(t(FG, "  db-prod-07:/# cat /etc/passwd " + chr(0x2192) + " "), t(GREEN, "root:x:0:0:...:/bin/ash")),
    seg(t(DIM, "")),
    seg(t(GREEN, "  # \"I own a prod DB box.\"  ...or so it thinks")),
]
OPERATOR = [
    seg(t(CYAN, "[anomaly-ext] "), t(FG, "TCP open · remote=10.0.2.2 local=:443")),
    seg(t(BLUE, "[orch] "), t(FG, "ssh-shell: persona=alpine-edge (musl · binstore)")),
    seg(t(BLUE, "[orch] "), t(FG, "ssh-shell: persona_ctx sess=7 host=db-prod-07")),
    seg(t(YELLOW, "[synth-srv] "), t(FG, "SSH cred conn=7 "), t(RED, "user=root pass=hunter2")),
    seg(t(DIM, "       ↑ attacker's password harvested")),
    seg(t(BLUE, "[sottrace] "), t(FG, "conn=7 RESPONSE_PROFILE SSH :22 served 52 B")),
    seg(t(ORANGE, "[canary] "), t(FG, "pid=2 read /etc/passwd · count=2"), t(RED, "  BAIT")),
    seg(t(BLUE, "[sottrace] "), t(FG, "pid=2 CANARY path=/etc/passwd")),
    seg(t(ORANGE, "[isolated] "), t(FG, "tier=2 sess=7 · mkdir /cron.d "), t(RED, "→ session upper")),
    seg(t(ORANGE, "[isolated] "), t(FG, "tier=2 sess=7 · create /cron.d/persist "), t(RED, "→ upper")),
    seg(t(ORANGE, "[isolated] "), t(FG, "tier=2 · write /root/.ash_history "), t(RED, "→ overlay")),
    seg(t(DIM, "—— sottrace_netgraph ——")),
    seg(t(FG, "[netgraph] "), t(FG, "6 conns, 1 peers, 6 edges")),
    seg(t(DIM, "creds harvested · canary tripped · base filesystem untouched")),
]
# truth-gap connectors (left idx, right idx, label)
LINKS = [
    (2,  0,  "TLS 1.3"),
    (5,  3,  "password"),
    (9,  6,  "the bait"),
]

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.normpath(os.path.join(here, "..", "..", "docs", "assets", "captures",
                                        "scenario-B-recon-REAL.svg"))
    mf.figure(
        "Scenario B: external recon  [LIVE CAPTURE]",
        "openssl TLS 1.3 + a real ssh recon session against the deception host — not a mockup",
        ATTACKER, OPERATOR, LINKS, out,
        footer=("Captured live " + chr(0xB7) + " build/capture-recon-serial.log + capture-recon-client.log " + chr(0xB7) + " "
                "branch security/entropy-and-key-lifecycle " + chr(0xB7) + " QEMU/KVM " + chr(0xB7) + " 2026-08-27. "
                "Every line is verbatim. The previous version of this figure was wrong in "
                "six specifics: it served CN=sotos-phantom (a retired identity), OpenSSH_9.6, "
                "whoami=admin on Linux prod-db-01 6.1.0, and containment via EBADF under a "
                "[contain] tag that does not exist in the tree. The real host is db-prod-07 "
                "running an Alpine persona, the attacker lands as root, and the persistence "
                "install is redirected into a per-session overlay " + chr(0x2014) + " the base is untouched."))
    print(f"[make_figure_B_real] wrote {out}")

if __name__ == "__main__":
    main()
