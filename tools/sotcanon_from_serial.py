#!/usr/bin/env python3
"""sotOs live drain (COM2, `sottrace on`) -> sotcanon JSONL.

Consumes the lines printed by sottrace_format_line():
  [sottrace] tsc=T pid=P ENTER sys=N args=a0,a1,a2,a3,a4,a5 rip=0x..
  [sottrace] tsc=T pid=P EXIT  sys=N ret=R rip=0x..
  [sottrace] tsc=T pid=P FS OPEN bytes=B path=...
Anything else (other event kinds, console noise, the tsc-anchor) is ignored.

Must read the LIVE drain, not a ring snapshot: the ring keeps 1024 events
and a normal session emits tens of thousands of ENTER/EXIT (see the
"[forensic] ... lost=" footer).  A snapshot would diff only a tail window.

Path args: the ENTER arm carries raw pointers only.  The dereferenced path
comes from an FS OPEN event of the same pid between ENTER and EXIT; it is
attached to the syscall's first path-class argument.  Paths are cut at 63
chars by sotguard_event_t; records mark that with "trunc" so the diff can
compare by prefix instead of flagging a false divergence.  A path arg with
no FS event stays null (= unseen, reported as unverified by the diff).

FS events emitted with no lucAs caller carry pid=0; such a path is attached
only when exactly one in-flight syscall takes a path, and flagged
"path_inferred".

Under a fixed seed the trace timestamp is logical (src/lucas/clock.c), so
dt is only meaningful for runs in real-TSC mode; pass --no-dt otherwise.
"""
import argparse
import re
import sys

from sotcanon_common import Canonicalizer, SYSCALLS, SOTOS_PATH_MAX, dump

# Two producers print syscall lines:
#  live drain  (sottrace_format_line):  ... ENTER sys=N args=a0,..,a5 rip=0x..
#  sotshell `sottrace` snapshot (commands_observe.c): ... ENTER sys=N arg0=0x..
# The snapshot carries only arg0, and its "tsc=" is the ring seq, not a TSC.
RX_ENTER = re.compile(
    r"\[sottrace\] tsc=(\d+) pid=(\d+) ENTER sys=(\d+) "
    r"(?:args=([0-9a-fA-F,]+) rip=|arg0=0x([0-9a-fA-F]+))")
RX_EXIT = re.compile(
    r"\[sottrace\] tsc=(\d+) pid=(\d+) EXIT\s+sys=(\d+) ret=(-?\d+)")
RX_FSOPEN = re.compile(
    r"\[sottrace\] tsc=(\d+) pid=(\d+) FS OPEN bytes=\d+ path=(.*?)\s*$")


def convert(lines, run, use_dt=True, warn=sys.stderr):
    canon = Canonicalizer("sotos", run)
    pending = {}            # pid -> dict(sysno, args, tsc, path)
    out, unmatched = [], 0
    for line in lines:
        m = RX_ENTER.search(line)
        if m:
            tsc, pid, sysno = int(m[1]), int(m[2]), int(m[3])
            if m[4] is not None:
                args, snap = [int(x, 16) for x in m[4].split(",")], False
            else:                       # snapshot: args 1..5 unseen
                args, snap = [int(m[5], 16)] + [None] * 5, True
            if pid in pending:
                unmatched += 1          # ENTER without EXIT (exit_group, lost line)
                out.append(_flush(canon, pid, pending.pop(pid), None, None, use_dt))
            pending[pid] = {"sysno": sysno, "args": args, "tsc": tsc,
                            "path": None, "inferred": False, "snap": snap}
            continue
        m = RX_FSOPEN.search(line)
        if m:
            fpid = int(m[2])
            p = pending.get(fpid)
            inferred = False
            if p is None and fpid == 0:
                # trace_emit_fs passes pid 0 when lucas_get_current_caller()
                # is NULL.  Attach only if exactly one in-flight syscall takes
                # a path; mark it, never pretend it was attributed.
                cand = [q for q in pending.values() if q["path"] is None and
                        "path" in SYSCALLS.get(q["sysno"], ("", [], ""))[1]]
                if len(cand) == 1:
                    p, inferred = cand[0], True
            if p is not None and p["path"] is None:
                p["path"], p["inferred"] = m[3], inferred
            continue
        m = RX_EXIT.search(line)
        if m:
            tsc, pid, sysno, ret = int(m[1]), int(m[2]), int(m[3]), int(m[4])
            p = pending.pop(pid, None)
            if p is None or p["sysno"] != sysno:
                unmatched += 1
                continue
            out.append(_flush(canon, pid, p, ret, tsc, use_dt))
    for pid, p in pending.items():      # syscalls that never returned
        out.append(_flush(canon, pid, p, None, None, use_dt))
    if unmatched:
        print("sotcanon_from_serial: %d unpaired ENTER/EXIT" % unmatched, file=warn)
    out.sort(key=lambda r: r["lseq"])
    return out


def _flush(canon, pid, p, ret, tsc_exit, use_dt):
    classes = SYSCALLS.get(p["sysno"], ("", [], ""))[1]
    paths = {}
    if p["path"] is not None and "path" in classes:
        paths[classes.index("path")] = p["path"]
    dt = (tsc_exit - p["tsc"]
          if (use_dt and tsc_exit is not None and not p["snap"]) else None)
    rec = canon.record(pid, p["sysno"], p["args"], ret,
                       dt=dt, dtu="tsc" if dt is not None else None, paths=paths)
    if p["path"] is not None and len(p["path"]) >= SOTOS_PATH_MAX:
        rec["trunc"] = True
    if p["inferred"]:
        rec["path_inferred"] = True
    if p["snap"]:
        rec["snap"] = True
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("serial_log")
    ap.add_argument("-o", "--out", default="-")
    ap.add_argument("--run", default="sotos")
    ap.add_argument("--no-dt", action="store_true",
                    help="drop timing (fixed-seed runs have logical timestamps)")
    a = ap.parse_args()
    with open(a.serial_log, encoding="utf-8", errors="replace") as fh:
        recs = convert(fh, a.run, use_dt=not a.no_dt)
    fh = sys.stdout if a.out == "-" else open(a.out, "w", encoding="utf-8")
    dump(recs, fh)


if __name__ == "__main__":
    main()
