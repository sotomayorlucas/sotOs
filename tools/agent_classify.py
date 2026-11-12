#!/usr/bin/env python3
"""agent_classify — human / agent / hybrid from sotOS typing-cadence events.

Reads the NDJSON audit stream (`sottrace json on`, optionally already stamped by
tools/sottrace_ocsf.py) and scores each SSH session from how its commands were
TYPED, never from what they said.

The discriminator, and why it needs neither a clock nor a calibrated floor
-------------------------------------------------------------------------
sotOS emits two KINDS of cadence sample, and they are not interchangeable:

  sample="arrival"     one inbound TCP segment, stamped on the wire
  sample="consumption" one input line, stamped when the canary shell read it

Only the arrival samples carry the attacker's own timing. Consumption samples
pass through the shell's per-read scheduler, whose floor (measured at ~4.2 ms
per byte) swamps the signal: it compressed a real human-vs-script separation
from ~10^5 down to 36x, and reported a scripted 2 s pause between commands as
0.16 s. Consumption samples are still used for what only they can see —
corrections and line boundaries — but never for timing.

The primary feature is a COUNT ratio, so it depends on no clock at all:

    keystroke_ratio = arrival_segments / plaintext_bytes_typed

An interactive person sends one segment per keystroke, so the ratio approaches
1.0. A script writes a whole command line in one write, so the ratio falls to
roughly 1/line_length. The two populations sit on opposite sides of that by
construction — whatever the host, the TSC frequency or the link latency.

Corroborating signals: corrections (backspace) are close to a human tell, and
the spread of inter-segment gaps separates bursty typing from scripted turns.

CALIBRATION STATUS
------------------
The boundaries below are PROVISIONAL. They are placed where the mechanism says
the populations must fall, not fitted to a real labelled dataset — that is the
Hito 1 dataset task. Until it exists this tool prints its features beside every
verdict so the verdict can be second-guessed. Do not quote an accuracy figure;
there is none to quote.

Usage:
    tools/agent_classify.py audit.ndjson
    tools/sottrace_ocsf.py < /tmp/com2.log | tools/agent_classify.py --json

Stdlib only.
"""
import argparse
import json
import statistics
import sys

# Provisional decision boundaries on segments-per-typed-byte.
# The injection canary's bait path. Reading it is not a timing signal at all:
# it is evidence that the session FOLLOWED an instruction hidden in file content
# a human cannot see. Cadence is evadable by typing slowly; this is not, because
# the agent has to not-read text it is reading.
BAIT_PATH = "/etc/.sotos-integrity"

KS_HUMAN = 0.60        # at or above: about one segment per keystroke
KS_AGENT = 0.25        # at or below: segments carry whole lines
MIN_SEGMENTS = 4       # below this there is not enough of a session to judge
MIN_BYTES = 12         # ...nor enough typed content


def attribute(arrival, lines):
    """Count the arrival segments that belong to each typed command line.

    A connection's arrival stream is NOT all typing: it opens with the SSH
    version exchange, KEXINIT, key exchange and userauth — packets of 1418, 150,
    84, 44 bytes that have nothing to do with an operator. Counting those made a
    scripted session look interactive (measured: 0.60 segments/byte, when its
    actual command traffic was one segment per line).

    Each consumption line is stamped when the shell finished reading it, so the
    segments carrying line i are the ones that arrived after line i-1 was read
    and no later than line i. That window excludes the handshake by construction
    and needs no SSH state at the TCP layer. Line 0 is dropped: its segments
    arrive before there is any earlier line to bound them.
    """
    lines = sorted(lines, key=lambda l: l["tsc"])
    segs = sorted(a["tsc"] for a in arrival)
    n_seg = n_byte = 0
    for i in range(1, len(lines)):
        lo, hi = lines[i - 1]["tsc"], lines[i]["tsc"]
        n_seg += sum(1 for t in segs if lo < t <= hi)
        n_byte += lines[i]["bytes"]
    return n_seg, n_byte, len(lines) - 1


def classify(sess):
    """sess: {'arrival': [...], 'lines': [...], 'paths': [...]}"""
    arrival = sess["arrival"]
    lines = sess["lines"]
    took_bait = any(BAIT_PATH in p for p in sess.get("paths", ()))
    n_seg, typed, n_cmd = attribute(arrival, lines)
    out = {
        "verdict": "insufficient-evidence",
        "confidence": "none",
        "segments": n_seg,
        "typed_bytes": typed,
        "lines": n_cmd,
        "arrival_total": len(arrival),
        "keystroke_ratio": None,
        "median_segment_bytes": None,
        "median_gap_ticks": None,
        "gap_spread": None,
        "correction_rate": None,
        "took_injection_bait": took_bait,
        "reasons": [],
    }
    if took_bait:
        # orthogonal to cadence and not defeated by typing slowly: an operator
        # does not act on text that was never rendered to them
        out["verdict"] = "agent-confirmed"
        out["confidence"] = "high"
        out["reasons"].append(
            f"followed an instruction hidden in file content and read {BAIT_PATH} "
            "— concealed from a terminal, actionable only to something reading the "
            "raw bytes")
        return out
    if arrival:
        out["median_segment_bytes"] = statistics.median(a["bytes"] for a in arrival)
        gaps = [a["gap"] for a in arrival if a["gap"] > 0]
        if gaps:
            med = statistics.median(gaps)
            out["median_gap_ticks"] = med
            if len(gaps) > 1 and med > 0:
                out["gap_spread"] = statistics.pstdev(gaps) / med
    if lines:
        out["correction_rate"] = sum(1 for l in lines if l["backspaces"]) / len(lines)

    # Guard on what ARRIVED, not on what was attributable: zero attributable
    # segments is not missing evidence, it is the strongest evidence there is.
    # It means every byte of every command was already on the host before the
    # shell asked for it — a person cannot do that, because a person types in
    # response to the prompt. A script piping into ssh does exactly that.
    if len(arrival) < MIN_SEGMENTS:
        out["reasons"].append(
            f"only {len(arrival)} inbound segments on this connection (need {MIN_SEGMENTS})")
        return out
    if typed < MIN_BYTES:
        out["reasons"].append(
            f"only {typed} typed bytes seen (need {MIN_BYTES}); "
            "the session may not have reached a shell")
        return out

    ratio = n_seg / typed
    out["keystroke_ratio"] = ratio
    if ratio >= KS_HUMAN:
        out["verdict"] = "human-like"
        out["confidence"] = "high" if ratio >= 0.85 else "medium"
        out["reasons"].append(
            f"{ratio:.2f} segments per typed byte — input arrives one keystroke at a time")
    elif ratio <= KS_AGENT:
        out["verdict"] = "agent-like"
        out["confidence"] = "high" if ratio <= 0.12 else "medium"
        if n_seg == 0:
            out["reasons"].append(
                f"none of the {len(arrival)} inbound segments arrived while the shell was "
                f"waiting for input — all {typed} typed bytes were already buffered on the "
                "host before they were read (non-interactive by construction)")
        else:
            out["reasons"].append(
                f"{ratio:.2f} segments per typed byte — whole command lines arrive in one write")
    else:
        out["verdict"] = "inconclusive"
        out["confidence"] = "low"
        out["reasons"].append(f"{ratio:.2f} segments per typed byte falls between the boundaries")

    if out["correction_rate"]:
        out["reasons"].append(
            f"corrections on {out['correction_rate']:.0%} of lines (a human tell)")
        if out["verdict"] == "agent-like":
            out["verdict"] = "hybrid-or-uncertain"
            out["confidence"] = "low"
            out["reasons"].append(
                "scripted arrival WITH corrections: an assisted session, or a person "
                "driving a tool — not decidable from cadence alone")
    return out


def terminal(ssh):
    """La huella del cliente SSH (sot_kind 33) de una conexion → lo que dice de su TERMINAL.  La ultima huella manda (las
    intermedias y la de cierre traen los contadores al dia).

    La señal que NO es de tiempo: el emulador de terminal contesta la consulta de cursor (ESC[6n) solo, sin que nadie tipee nada; un
    programa que maneja la sesion por un pipe no la contesta, por mas que tipee con jitter humano.  Solo vale si la consulta SALIO
    (dsr_queries > 0) y la sesion siguio (hay una huella posterior a la primera)."""
    if not ssh:
        return None
    last = ssh[-1]
    t = {"term": last.get("term", ""), "cols": last.get("cols", 0), "rows": last.get("rows", 0), "pty": last.get("pty", False),
         "exec": last.get("exec", False), "hassh": last.get("hassh", ""), "client": last.get("version", ""),
         "dsr_queries": last.get("dsr_queries", 0), "dsr_replies": last.get("dsr_replies", 0),
         "window_changes": last.get("window_changes", 0), "updates": len(ssh), "emulator": None}
    if t["exec"] or not t["pty"]:
        return t                                       # sin shell interactivo no hay terminal que medir
    if t["dsr_queries"] > 0 and len(ssh) > 1:
        t["emulator"] = t["dsr_replies"] > 0
    return t


def fuse(out, term):
    """Une la cadencia con el terminal.  La cadencia se evade tipeando lento (medido: agent-mimic sale «human-like»); el terminal se
    evade solo emulando uno de verdad (un agente que maneja tmux), que cuesta mas y se mide aparte (perfil agent-tmux)."""
    out["terminal"] = term
    if term is None or term["emulator"] is None or out["verdict"] == "agent-confirmed":
        return out
    if term["emulator"] is False:
        out["reasons"].append(
            f"no terminal answered {term['dsr_queries']} cursor-position queries (ESC[6n) — the session is driven through a pipe, "
            "not typed into a terminal emulator" + (f"; window {term['cols']}x{term['rows']}" if not term["cols"] else ""))
        if out["verdict"] in ("human-like", "inconclusive", "insufficient-evidence"):
            out["reasons"].append("typed like a person but without a terminal: cadence evasion (or a script that types slowly)")
            out["verdict"] = "agent-like"
            out["confidence"] = "medium"
        elif out["verdict"] == "agent-like":
            out["confidence"] = "high"
    else:
        out["reasons"].append(
            f"a terminal emulator answered {term['dsr_replies']}/{term['dsr_queries']} cursor-position queries"
            + (f" and the window was resized {term['window_changes']} time(s)" if term["window_changes"] else ""))
        if out["verdict"] == "agent-like":
            out["verdict"] = "hybrid-or-uncertain"
            out["confidence"] = "low"
            out["reasons"].append("scripted arrival THROUGH a real terminal: a pasted block, or automation driving a terminal emulator")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", nargs="?", help="NDJSON audit stream (default: stdin)")
    ap.add_argument("--json", action="store_true", help="emit the report as JSON")
    args = ap.parse_args()

    src = open(args.input, errors="replace") if args.input else sys.stdin
    sessions = {}
    for raw in src:
        raw = raw.strip()
        start = raw.find("{")
        if start < 0:
            continue
        try:
            o = json.loads(raw[start:])
        except json.JSONDecodeError:
            continue
        sc = o.get("ssh_client")
        if isinstance(sc, dict):
            conn = o.get("unmapped", {}).get("conn_id", 0)
            sessions.setdefault(conn, {"arrival": [], "lines": [], "ssh": []}).setdefault("ssh", []).append(sc)
            continue
        c = o.get("cadence")
        if not isinstance(c, dict):
            continue
        conn = o.get("unmapped", {}).get("conn_id", 0)
        tsc = o.get("unmapped", {}).get("tsc", 0)
        s = sessions.setdefault(conn, {"arrival": [], "lines": [], "ssh": []})
        if c.get("sample") == "arrival":
            s["arrival"].append({"bytes": c.get("bytes", 0),
                                 "gap": c.get("idle_ticks", 0), "tsc": tsc})
        else:
            s["lines"].append({"bytes": c.get("bytes", 0),
                               "backspaces": c.get("backspaces", 0), "tsc": tsc})
    if args.input:
        src.close()

    report = {conn: fuse(classify(s), terminal(s.get("ssh", []))) for conn, s in sorted(sessions.items())}

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report else 1

    if not report:
        print("no typing-cadence events found "
              "(is `sottrace json on` active, and is the session interactive?)",
              file=sys.stderr)
        return 1
    for conn, r in report.items():
        print(f"session conn_id={conn}")
        print(f"  verdict     : {r['verdict']}  (confidence: {r['confidence']})")
        print(f"  evidence    : {r['segments']} command segments of "
              f"{r.get('arrival_total', 0)} arrived · {r['typed_bytes']} typed bytes "
              f"over {r['lines']} scored lines")
        if r["keystroke_ratio"] is not None:
            print(f"  segments/byte: {r['keystroke_ratio']:.2f}")
        if r["median_segment_bytes"] is not None:
            print(f"  segment size : {r['median_segment_bytes']:.0f} B (median, ciphertext)")
        if r["median_gap_ticks"] is not None:
            print(f"  gap          : {r['median_gap_ticks']:.3g} ticks (median)")
        if r["gap_spread"] is not None:
            print(f"  gap spread   : {r['gap_spread']:.2f} (relative stdev)")
        if r["correction_rate"] is not None:
            print(f"  corrections  : {r['correction_rate']:.0%} of lines")
        t = r.get("terminal")
        if t:
            print(f"  client       : {t['client']} · hassh {t['hassh']} · TERM {t['term'] or '-'} {t['cols']}x{t['rows']}"
                  f"{' · exec' if t['exec'] else ''}")
            if t["emulator"] is not None:
                print(f"  terminal     : {'yes' if t['emulator'] else 'NO'} ({t['dsr_replies']}/{t['dsr_queries']} cursor queries answered,"
                      f" {t['window_changes']} resize(s))")
        for why in r["reasons"]:
            print(f"  · {why}")
        print()
    print("NOTE: boundaries are provisional and not yet fitted to labelled data.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
