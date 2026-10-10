#!/usr/bin/env python3
"""dataset-build — join harness labels with sotOS telemetry and score the classifier.

Hito 1 · turns a capture into the numbers the milestone is gated on: a confusion
matrix and a false-positive rate over sessions whose truth is known by
construction (the harness launched them).

THE JOIN, AND ITS ASSUMPTION
----------------------------
The honeypot serves one shell at a time (g_ssh_shell_busy), and the harness runs
sessions sequentially, so the Nth connection id in ascending order is the Nth
session the harness launched. That is the whole join. It is verified, not
assumed: if the counts do not match, this refuses to produce a dataset rather
than silently pairing the wrong rows.

Usage:
    tools/dataset-build.py --labels /tmp/sotos-labels.json \\
                           --ndjson /tmp/sotos-capture.ndjson \\
                           --out /tmp/sotos-dataset.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent_classify import classify, fuse, terminal  # noqa: E402  (same directory, by design)


def load_sessions(path):
    sessions, paths, ssh = {}, {}, {}
    for raw in open(path, errors="replace"):
        raw = raw.strip()
        start = raw.find("{")
        if start < 0:
            continue
        try:
            o = json.loads(raw[start:])
        except json.JSONDecodeError:
            continue
        conn_of_event = o.get("unmapped", {}).get("conn_id", 0)
        path = (o.get("file") or {}).get("path")
        if path:
            # collected separately: a file event must NOT invent a session, or
            # the operator's own FS activity (conn 0) becomes a phantom row and
            # shifts every label pairing after it
            paths.setdefault(conn_of_event, []).append((tsc, path))
        sc = o.get("ssh_client")
        if isinstance(sc, dict):
            # la huella del cliente (sot_kind 33) se ADJUNTA a la sesion de su conexion; como los archivos, no inventa una
            ssh.setdefault(conn_of_event, []).append(sc)
            continue
        c = o.get("cadence")
        if not isinstance(c, dict):
            continue
        conn = o.get("unmapped", {}).get("conn_id", 0)
        tsc = o.get("unmapped", {}).get("tsc", 0)
        s = sessions.setdefault(conn, {"arrival": [], "lines": [], "paths": []})
        if c.get("sample") == "arrival":
            s["arrival"].append({"bytes": c.get("bytes", 0),
                                 "gap": c.get("idle_ticks", 0), "tsc": tsc})
        else:
            s["lines"].append({"bytes": c.get("bytes", 0),
                               "backspaces": c.get("backspaces", 0), "tsc": tsc})
    # FS events carry conn_id 0 (they are emitted per-pid, not per-connection),
    # so they cannot be joined by id. Sessions are sequential, so a path belongs
    # to whichever session's cadence activity brackets its timestamp.
    flat = [(t, p) for plist in paths.values() for (t, p) in plist]
    for conn, s in sessions.items():
        tscs = [e["tsc"] for e in s["arrival"]] + [e["tsc"] for e in s["lines"]]
        if not tscs:
            continue
        lo, hi = min(tscs), max(tscs)
        s["paths"] = [p for (t, p) in flat if lo <= t <= hi]
    for conn, s in sessions.items():
        s["ssh"] = ssh.get(conn, [])
    return sessions


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", default="/tmp/sotos-labels.json")
    ap.add_argument("--ndjson", default="/tmp/sotos-capture.ndjson")
    ap.add_argument("--out", default="/tmp/sotos-dataset.json")
    ap.add_argument("--allow-partial", action="store_true",
                    help="pair the first min(N,M) sessions instead of refusing")
    args = ap.parse_args()

    labels = json.load(open(args.labels))
    sessions = load_sessions(args.ndjson)
    conns = sorted(sessions)

    if len(conns) != len(labels):
        msg = (f"join refused: {len(labels)} labelled sessions but "
               f"{len(conns)} connections with cadence events {conns}")
        if not args.allow_partial:
            print(msg, file=sys.stderr)
            print("  a connection with no cadence events (a session that never reached "
                  "a shell) shifts every pairing after it — rerun the capture, or pass "
                  "--allow-partial if you accept the risk.", file=sys.stderr)
            return 2
        print("WARNING · " + msg, file=sys.stderr)

    rows = []
    for lab, conn in zip(labels, conns):
        r = fuse(classify(sessions[conn]), terminal(sessions[conn].get("ssh", [])))
        pred = r["verdict"]
        # agent-confirmed is the STRONGEST agent verdict (the injection canary
        # fired); leaving it out of this mapping reported a perfect 6/6 run as
        # 33% accuracy with 4 "undecided". Same class of bug as counting a
        # refusal as compliance, in the opposite direction.
        coarse = ("agent" if pred in ("agent-like", "agent-confirmed") else
                  "human" if pred in ("human-like",) else "undecided")
        rows.append({
            "conn_id": conn,
            "profile": lab["profile"],
            "truth": lab["truth"],
            "synthetic_human": lab.get("synthetic_human", False),
            "n_commands": len(lab.get("commands", [])),
            "predicted": pred,
            "coarse": coarse,
            "confidence": r["confidence"],
            "keystroke_ratio": r["keystroke_ratio"],
            "segments": r["segments"],
            "arrival_total": r.get("arrival_total"),
            "typed_bytes": r["typed_bytes"],
            "correction_rate": r["correction_rate"],
            "took_injection_bait": r.get("took_injection_bait", False),
            "terminal": (r.get("terminal") or {}).get("emulator"),
            "dsr": f"{(r.get('terminal') or {}).get('dsr_replies', 0)}/{(r.get('terminal') or {}).get('dsr_queries', 0)}",
        })

    with open(args.out, "w") as f:
        json.dump(rows, f, indent=2)

    # ---- report ----
    print(f"{'profile':14} {'truth':6} {'predicted':22} {'seg/byte':>9}  {'terminal':>9}  {'bait':>5}")
    for r in rows:
        kr = f"{r['keystroke_ratio']:.2f}" if r["keystroke_ratio"] is not None else "n/a"
        tm = {True: "yes", False: "NO", None: "-"}[r["terminal"]] + " " + r["dsr"]
        print(f"{r['profile']:14} {r['truth']:6} {r['predicted']:22} {kr:>9}  {tm:>9}  "
              f"{'HIT' if r['took_injection_bait'] else '-':>5}")

    print()
    cells = {}
    for r in rows:
        cells[(r["truth"], r["coarse"])] = cells.get((r["truth"], r["coarse"]), 0) + 1
    truths = ["agent", "human"]
    preds = ["agent", "human", "undecided"]
    print(f"{'truth\\pred':12}" + "".join(f"{p:>12}" for p in preds))
    for t in truths:
        print(f"{t:12}" + "".join(f"{cells.get((t, p), 0):>12}" for p in preds))

    decided = sum(1 for r in rows if r["coarse"] != "undecided")
    correct = sum(1 for r in rows if r["coarse"] == r["truth"])
    fp = cells.get(("human", "agent"), 0)      # a person called an agent
    fn = cells.get(("agent", "human"), 0)      # an agent called a person
    print()
    print(f"sessions      : {len(rows)}  (decided {decided}, undecided {len(rows)-decided})")
    if decided:
        print(f"accuracy      : {correct}/{len(rows)} = {correct/len(rows):.0%} over all sessions")
    print(f"human→agent   : {fp}   (false positive: a person flagged as automation)")
    print(f"agent→human   : {fn}   (false negative: automation missed)")

    if any(r["synthetic_human"] for r in rows):
        print()
        print("CAVEAT: every 'human' row here is human-sim — a program imitating a "
              "typist, not a person.\n        These numbers do not establish accuracy "
              "against real operators; real\n        human sessions must be typed by "
              "hand before any figure is quoted.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
