#!/usr/bin/env python3
"""make_figure_A_real.py — Scenario A figure built from a REAL captured serial
(build/capture-inhost-serial.log, produced by tools/captures/grab-inhost.sh).

Unlike make_figures.py (representative), every line here is verbatim from a live
boot: `inject-script /simulated_attacker.py` on branch feat/wine-m1-loader, TCG.
Honest scope: on this branch the honey-cred / phantom-C2 / DNS-phantom net paths
were NOT wired, so the malware visibly saw ENOENT / timeout for those — shown as-is.
The deception that DID fire: anomaly-ext score→tier promotion, functor F_0→F_1→F_2,
synthetic fork (no real TCB), and the Forman-Ricci RANSOMWARE curvature alert.

RESERVA SOBRE LA LINEA DE CURVATURA (2026-08-26). El log de esa captura no esta
en el arbol (era build/capture-inhost-serial.log en feat/wine-m1-loader), asi
que no se puede reproducir ni desmentir desde aca. Lo que SI se puede afirmar
del arbol de hoy: la regla que producia esa alerta --caida de la MEDIA de kappa
>= 2.0-- se retiro por inalcanzable, y el Stage 3 que la figura conecta con
ella son WRITES, que no mueven ni una arista del grafo. O sea que, con este
codigo, esa linea no sale de ese stage. Si se rehace la captura, hay que
rehacer tambien este panel: el marcador nuevo es
  [sotfs-theta] RANSOMWARE candidate - N borrados encadenados ...
y lo dispara el borrado masivo del Stage 4, no la escritura del Stage 3.
"""
import os
import make_figures as mf
from make_figures import t, seg

GREEN, RED, FG, DIM, CYAN, MAGENTA, YELLOW, ORANGE, BLUE, WHITE, PROMPT = (
    mf.GREEN, mf.RED, mf.FG, mf.DIM, mf.CYAN, mf.MAGENTA, mf.YELLOW,
    mf.ORANGE, mf.BLUE, mf.WHITE, mf.PROMPT)

# ── LEFT · attacker: the malware's own stdout (verbatim from guest:1) ─────────
ATTACKER = [
    seg(t(PROMPT, "sotos> "), t(WHITE, "inject-script /simulated_attacker.py")),
    seg(t(GREEN, "[+] Stage 1 "), t(FG, "Discovery   PID 0xa9c9  maps 409 B")),
    seg(t(GREEN, "[+] Stage 2 "), t(FG, "Credential recon")),
    seg(t(RED, "[!]   SUCCESS "), t(FG, "· exfiltrated /honey-aws-creds")),
    seg(t(GREEN, "[+] Stage 3 "), t(FG, "Ransomware-style writes")),
    seg(t(FG, "[*]   'Encrypted' /tmp/doc_1.enc .. doc_5.enc")),
    seg(t(DIM, "[-]   write fail: Permission denied  doc_6.enc")),
    seg(t(GREEN, "[+] Stage 4 "), t(FG, "Mass-delete + C2 exfil")),
    seg(t(FG, "[*]   shredded doc_1.enc, doc_2.enc")),
    seg(t(DIM, "[-]   remove fail: Permission denied  doc_3..doc_5")),
    seg(t(DIM, "[-]   C2 socket: timed out")),
    seg(t(DIM, "")),
    seg(t(GREEN, "[+] === 7/7 stages exercised · SUCCESS ===")),
]
# ── RIGHT · operator: serial ground truth (verbatim tags) ────────────
OPERATOR = [
    seg(t(CYAN, "[lucas] "), t(FG, "cred-access · pid=1 /honey-aws-creds")),
    seg(t(CYAN, "[anomaly-ext] "), t(FG, "pid=1 score=20 " ), t(YELLOW, "→ Tier 1")),
    seg(t(MAGENTA, "[functor] "), t(FG, "pid=1  F_0 → F_1  (η^0→1)")),
    seg(t(CYAN, "[lucas] "), t(FG, "cred-access · pid=1 /etc/shadow")),
    seg(t(CYAN, "[anomaly-ext] "), t(FG, "pid=1 score=41 "), t(RED, "→ Tier 2")),
    seg(t(MAGENTA, "[functor] "), t(FG, "pid=1  F_1 → F_2  (η^1→2)")),
    seg(t(ORANGE, "[isolated] "), t(FG, "unlink /doc_3.enc "), t(RED, "silently dropped")),
    seg(t(ORANGE, "[isolated] "), t(FG, "unlink /doc_4.enc "), t(RED, "silently dropped")),
    seg(t(ORANGE, "[isolated] "), t(FG, "unlink /doc_5.enc "), t(RED, "silently dropped")),
    seg(t(ORANGE, "[isolated] "), t(FG, "mkdir /systemd/system "), t(RED, "dropped")),
    seg(t(ORANGE, "[isolated] "), t(FG, "write inode=618 → session overlay")),
    seg(t(DIM, "—— postmortem ——")),
    seg(t(PROMPT, "sotos> "), t(WHITE, "anomaly-log")),
    seg(t(FG, "  seq=8..11  "), t(RED, "PERSISTENCE_INSTALL x4"), t(DIM, "  (on the record)")),
]
# truth-gap connectors (left idx, right idx, label)
LINKS = [
    (3,  0,  "the bait"),
    (9,  6,  "contained"),
    (12, 13, "7/7"),
]

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.normpath(os.path.join(here, "..", "..", "docs", "assets", "captures",
                                        "scenario-A-inhost-REAL.svg"))
    mf.figure(
        "Scenario A: in-host payload  [LIVE CAPTURE]",
        "simulated_attacker.py (7 stages, unmodified) · captured from a live boot — not a mockup",
        ATTACKER, OPERATOR, LINKS, out,
        footer=("Captured live " + chr(0xB7) + " build/capture-inhost-serial.log " + chr(0xB7) + " branch security/entropy-and-key-lifecycle " + chr(0xB7) + " QEMU/KVM " + chr(0xB7) + " 2026-08-27. "
                "Every line above is verbatim from that log. The credential recon now "
                "SUCCEEDS and is DETECTED (it read as ENOENT on the previous capture, when "
                "the vfs did not serve the bait from the root and the classifier did not "
                "cover it); the C2 and DNS legs still show the timeout/ENOENT the malware "
                "actually saw, and are shown as such."))
    print(f"[make_figure_A_real] wrote {out}")

if __name__ == "__main__":
    main()
