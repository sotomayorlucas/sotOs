#!/usr/bin/env python3
"""sottrace ocsf — stamp the guest's NDJSON audit stream with host wall-clock time.

sotOS emits its structured export (`sottrace json on`) as one OCSF-shaped JSON
object per event on COM2.  Those objects deliberately carry NO OCSF `time`
field: the guest ring stamps events with a monotonic TSC, not wall-clock, and
writing a made-up epoch into a field a SIEM will index is worse than leaving it
out.  The wall-clock mapping is a HOST concern, and this is the host side.

How the mapping is recovered: the guest periodically prints

    [sottrace] tsc-anchor tsc=<TSC>

and this tool stamps each anchor with the host clock as it reads it.  Two
anchors give a TSC frequency by linear fit; from there every event's
`unmapped.tsc` converts to epoch milliseconds and lands in `time` (plus an ISO
`time_dt`, which OCSF allows alongside).

Usage:
    socat -u UNIX-CONNECT:/tmp/sotos-com2.sock - | tools/sottrace_ocsf.py
    tools/sottrace_ocsf.py audit.ndjson > audit.ocsf.ndjson

Options:
    --no-time     pass events through untouched (never stamp `time`)
    --tsc-hz HZ   use a known TSC frequency instead of fitting two anchors
                  (still needs one anchor to fix the origin)
    --stats       report anchor/event/stamped counts on stderr at EOF

Replaying a SAVED log: the anchors are stamped with the clock at REPLAY time,
which is not when the events happened.  Pass --no-time for that, or stream live.

Stdlib only.
"""
import argparse
import json
import re
import sys
import time

ANCHOR_RE = re.compile(r"\[sottrace\]\s+tsc-anchor\s+tsc=(\d+)")


class TscClock:
    """Linear TSC -> epoch-seconds map, fitted from (tsc, host_time) anchors."""

    def __init__(self, tsc_hz=None):
        self.anchors = []          # [(tsc, host_epoch_seconds)]
        self.tsc_hz = tsc_hz

    def add_anchor(self, tsc, now=None):
        self.anchors.append((tsc, time.time() if now is None else now))

    @property
    def ready(self):
        if not self.anchors:
            return False
        return self.tsc_hz is not None or len(self.anchors) >= 2

    def _fit(self):
        """(tsc0, t0, hz) from the outermost anchors — the widest baseline
        available gives the least frequency error."""
        first, last = self.anchors[0], self.anchors[-1]
        if self.tsc_hz is not None:
            return first[0], first[1], self.tsc_hz
        d_tsc = last[0] - first[0]
        d_t = last[1] - first[1]
        if d_tsc <= 0 or d_t <= 0:
            return None
        return first[0], first[1], d_tsc / d_t

    def epoch_seconds(self, tsc):
        if not self.ready:
            return None
        fit = self._fit()
        if fit is None:
            return None
        tsc0, t0, hz = fit
        return t0 + (tsc - tsc0) / hz


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", nargs="?", help="NDJSON/serial log (default: stdin)")
    ap.add_argument("--no-time", action="store_true",
                    help="pass events through without stamping `time`")
    ap.add_argument("--tsc-hz", type=float, default=None,
                    help="known TSC frequency; skips the two-anchor fit")
    ap.add_argument("--stats", action="store_true",
                    help="report counts on stderr at EOF")
    args = ap.parse_args()

    src = open(args.input, "r", errors="replace") if args.input else sys.stdin
    clock = TscClock(args.tsc_hz)
    pending = []                 # events seen before the map was usable
    n_events = n_stamped = n_anchors = n_skipped = 0

    def emit(ev):
        nonlocal n_stamped
        tsc = ev.get("unmapped", {}).get("tsc")
        if not args.no_time and tsc is not None:
            secs = clock.epoch_seconds(tsc)
            if secs is not None:
                ev["time"] = int(secs * 1000)
                ev["time_dt"] = time.strftime("%Y-%m-%dT%H:%M:%S",
                                              time.gmtime(secs)) + \
                    f".{int(secs * 1000) % 1000:03d}Z"
                n_stamped += 1
        sys.stdout.write(json.dumps(ev, separators=(",", ":")) + "\n")

    for line in src:
        line = line.strip()
        if not line:
            continue

        m = ANCHOR_RE.search(line)
        if m:
            clock.add_anchor(int(m.group(1)))
            n_anchors += 1
            # the map may only now have become usable — release what we held
            if clock.ready and pending:
                for ev in pending:
                    emit(ev)
                pending.clear()
                sys.stdout.flush()
            continue

        # the stream interleaves human lines (COM1 noise, boot chatter) with the
        # JSON objects; anything that is not a JSON object is not ours.
        start = line.find("{")
        if start < 0:
            continue
        try:
            ev = json.loads(line[start:])
        except json.JSONDecodeError:
            n_skipped += 1
            continue
        if not isinstance(ev, dict) or "class_uid" not in ev:
            continue
        n_events += 1

        # El ancla tambien viaja como EVENTO por el canal de auditoria (clase 0, actividad «Clock Anchor»): el archivo
        # de COM2 se basta solo.  Antes el ancla era un printf a COM1 y este archivo no traia ninguna, asi que
        # `sottrace_ocsf.py < audit.ndjson` no podia estampar nada.  El evento sigue su camino (es parte del registro),
        # pero ademas alimenta el ajuste.
        if ev.get("class_uid") == 0 and ev.get("activity_name") == "Clock Anchor":
            anchor_tsc = ev.get("unmapped", {}).get("tsc")
            if isinstance(anchor_tsc, int):
                clock.add_anchor(anchor_tsc)
                n_anchors += 1
                if clock.ready and pending:
                    for held in pending:
                        emit(held)
                    pending.clear()

        # Hold events until the map is usable, so the early ones are not
        # published unstamped and then silently never corrected.  Bounded: past
        # the cap we give up on stamping the backlog and stream it through.
        if not args.no_time and not clock.ready and len(pending) < 10000:
            pending.append(ev)
            continue
        if pending:
            for held in pending:
                emit(held)
            pending.clear()
        emit(ev)
        sys.stdout.flush()

    for ev in pending:           # EOF with an unusable map → emit unstamped
        emit(ev)
    sys.stdout.flush()

    if args.stats or (n_events and not n_stamped and not args.no_time):
        print(f"[sottrace_ocsf] events={n_events} stamped={n_stamped} "
              f"anchors={n_anchors} unparsable={n_skipped}", file=sys.stderr)
        if n_events and not n_stamped and not args.no_time:
            print("[sottrace_ocsf] no `time` written: need two tsc-anchor lines "
                  "(or --tsc-hz plus one). Events kept their unmapped.tsc.",
                  file=sys.stderr)

    if args.input:
        src.close()


if __name__ == "__main__":
    main()
