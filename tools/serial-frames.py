#!/usr/bin/env python3
"""sotOs · the framed console channel: who wrote what, and whether all of it arrived.

WHY THIS EXISTS
    COM1 is a byte stream that every component writes into.  A line there says
    nothing about who printed it, a writer's line can land inside another
    writer's, and a missing line is indistinguishable from one that was never
    printed (tools/serial-log-integrity.sh measures that damage;
    tools/serial-absent.py refuses to read absence out of it).

    The kernel now also emits every console write as a RECORD on a second
    channel (QEMU's debugcon, port 0xE9, `-debugcon file:frames.log`).  The
    kernel stamps the record, not the writer:

        SOH  seq:8hex  SP  writer:4hex.4hex  SP  len:2hex  STX  payload  ETX  sum:2hex  LF

      seq      one counter for the whole boot; a record the kernel could not
               emit still consumes its number, so loss shows as a gap
      writer   the kernel's name for the thread, slot.generation
               (ffff.0000 is the kernel itself)
      len      payload bytes (1..128); the payload is raw and may hold anything
      sum      sum of the payload bytes, mod 256

    This tool reads that file and answers four questions, each of which the
    raw stream cannot: was anything LOST (sequence gaps), was anything
    TRUNCATED or CORRUPTED (length, checksum, delimiters), which WRITERS spoke,
    and what did each one say with its lines put back together (interleaving
    is undone per writer, never by guessing).

WHAT IT DOES NOT DO
    It does not authenticate component NAMES.  The writer is a kernel thread
    identity; which program that thread belongs to is something the root task
    and orch print, as ordinary (attributed) lines.  A guest's output is
    written by the orch thread that serves it.

    It does not repair anything.  A damaged channel is reported as damaged and
    `--absent` then answers INCONCLUSIVE, never PASS.  The raw COM1 log is not
    read, not rewritten, and stays the record of what the operator saw.

Usage
    serial-frames.py FRAMES                  verdict + per-writer summary
    serial-frames.py FRAMES --lines          every completed line, attributed
    serial-frames.py FRAMES --json OUT       machine-readable report
    serial-frames.py FRAMES --absent RE ...  prove no line matches (regex)
    serial-frames.py FRAMES --present RE ... require a line that matches
    serial-frames.py FRAMES --raw SERIAL     is the COM1 capture these records, byte for byte?

Exit   0 intact (and every --absent/--present holds)
       1 an --absent pattern was found, or a --present one was not
       2 usage / unreadable input
       3 INCONCLUSIVE: the channel is damaged or empty, nothing is proven
"""
import argparse
import json
import re
import sys
from pathlib import Path

SOH, STX, ETX, LF = 1, 2, 3, 10
HEADER = re.compile(rb"([0-9a-f]{8}) ([0-9a-f]{4})\.([0-9a-f]{4}) ([0-9a-f]{2})\x02")
HEADER_LEN = 1 + 8 + 1 + 9 + 1 + 2 + 1          # SOH .. STX
TRAILER_LEN = 1 + 2 + 1                         # ETX sum LF
KERNEL = "ffff.0000"


def parse(data):
    """Return (records, damage).  A record is (seq, writer, payload, offset)."""
    records, damage = [], []
    pos, size = 0, len(data)
    while pos < size:
        if data[pos] != SOH:
            nxt = data.find(bytes([SOH]), pos)
            end = size if nxt < 0 else nxt
            damage.append({"kind": "stray-bytes", "offset": pos, "length": end - pos})
            pos = end
            continue
        head = HEADER.match(data, pos + 1)
        if head is None:
            if size - pos < HEADER_LEN:
                damage.append({"kind": "truncated-header", "offset": pos})
                break
            damage.append({"kind": "bad-header", "offset": pos})
            pos += 1
            continue
        seq = int(head.group(1), 16)
        writer = f"{head.group(2).decode()}.{head.group(3).decode()}"
        length = int(head.group(4), 16)
        body = pos + HEADER_LEN
        end = body + length + TRAILER_LEN
        if length == 0 or length > 128:
            damage.append({"kind": "bad-length", "offset": pos, "seq": seq, "length": length})
            pos += 1
            continue
        if end > size:
            damage.append({"kind": "truncated-record", "offset": pos, "seq": seq, "writer": writer,
                           "expected": length, "available": max(0, size - body)})
            break
        payload = data[body:body + length]
        trailer = data[body + length:end]
        if trailer[0] != ETX or trailer[3] != LF or not re.fullmatch(rb"[0-9a-f]{2}", trailer[1:3]):
            damage.append({"kind": "bad-trailer", "offset": pos, "seq": seq, "writer": writer})
            pos += 1
            continue
        if int(trailer[1:3], 16) != sum(payload) & 0xFF:
            damage.append({"kind": "checksum", "offset": pos, "seq": seq, "writer": writer})
            pos = end
            continue
        records.append((seq, writer, payload, pos))
        pos = end
    return records, damage


def sequence_damage(records):
    """Gaps (lost records), repeats and reordering, from the kernel's counter."""
    damage, expected = [], None
    for seq, writer, _payload, offset in records:
        if expected is not None and seq != expected:
            if seq > expected:
                damage.append({"kind": "lost-records", "first": expected, "last": seq - 1,
                               "count": seq - expected, "offset": offset})
            else:
                damage.append({"kind": "sequence-went-back", "expected": expected, "seq": seq,
                               "writer": writer, "offset": offset})
        expected = seq + 1
    if records and records[0][0] != 0:
        damage.insert(0, {"kind": "lost-records", "first": 0, "last": records[0][0] - 1,
                          "count": records[0][0], "offset": records[0][3]})
    return damage


def lines_by_writer(records):
    """Reassemble each writer's lines.  -> (lines, open_tails)

    lines: (seq of the record that completed the line, writer, text)
    open_tails: writer -> text that never saw its newline
    """
    pending, starts, lines = {}, {}, []
    for seq, writer, payload, _offset in records:
        buf = pending.get(writer, b"") + payload
        while True:
            cut = buf.find(b"\n")
            if cut < 0:
                break
            lines.append((seq, writer, buf[:cut].rstrip(b"\r").decode("utf-8", "replace")))
            buf = buf[cut + 1:]
        pending[writer] = buf
        starts.setdefault(writer, seq)
    tails = {w: b.decode("utf-8", "replace") for w, b in pending.items() if b}
    return lines, tails


def raw_tears(records):
    """Lines that are torn on the RAW console, counted exactly.

    The raw stream carries the records' payloads in this same order.  A line is
    torn there when another writer's record lands between the first and the
    last record of it.  Here that costs nothing (lines are rebuilt per writer);
    on COM1 it is the damage tools/serial-log-integrity.sh can only estimate.
    """
    open_since, torn, examples = {}, 0, []
    for seq, writer, payload, _offset in records:
        for other, state in open_since.items():
            if other != writer and not state["torn"]:
                state["torn"] = True
                torn += 1
                if len(examples) < 5:
                    examples.append({"writer": other, "line_started_at_seq": state["seq"],
                                     "intruder": writer, "intruder_seq": seq})
        if payload.endswith(b"\n"):
            open_since.pop(writer, None)
        elif writer not in open_since:
            open_since[writer] = {"seq": seq, "torn": False}
    return torn, examples


def agrees_with_raw(records, raw):
    """Is `raw` (the COM1 capture) the same boot, byte for byte?  -> (bool, why, tail)

    The kernel sends a user write to COM1 and to this channel from the same
    buffer, so the payloads in sequence order, with the CR the kernel puts
    before every LF, ARE the raw stream.  The capture may also hold QEMU's own
    stderr (lines beginning `qemu-system-`), which is not console output.
    A raw log that agrees is complete, and these records are its attribution.

    One difference is expected and allowed: a boot that is KILLED (most gates
    stop QEMU at a deadline) can die after a write reached COM1 and before its
    record was emitted.  Then the raw log is these records plus at most one
    write (128 bytes, each LF preceded by a CR).  That surplus is returned as
    `tail`: it is console text no record attributes, and a caller proving
    absence must search it too.
    """
    expected = b"".join(payload for _seq, _writer, payload, _offset in records).replace(b"\n", b"\r\n")
    kept = b"".join(line for line in raw.splitlines(keepends=True) if not line.startswith(b"qemu-system-"))
    if kept == expected:
        return True, f"{len(expected)} bytes identical", b""
    if kept.startswith(expected) and len(kept) - len(expected) <= 2 * 128:
        tail = kept[len(expected):]
        return True, (f"{len(expected)} bytes identical, then {len(tail)} bytes of the write in flight "
                      "when the boot was cut (no record)"), tail
    limit = min(len(kept), len(expected))
    at = next((i for i in range(limit) if kept[i] != expected[i]), limit)
    return False, (f"first difference at byte {at} of the raw log "
                   f"(raw has {len(kept)} console bytes, the records {len(expected)})"), b""


def analyse(data):
    records, damage = parse(data)
    damage += sequence_damage(records)
    lines, tails = lines_by_writer(records)
    torn, torn_examples = raw_tears(records)
    writers = {}
    for _seq, writer, payload, _offset in records:
        entry = writers.setdefault(writer, {"records": 0, "bytes": 0, "lines": 0})
        entry["records"] += 1
        entry["bytes"] += len(payload)
    for _seq, writer, _text in lines:
        writers[writer]["lines"] += 1
    if not records:
        status = "EMPTY"
    elif damage:
        status = "DAMAGED"
    else:
        status = "INTACT"
    return {"status": status, "records": len(records), "bytes": sum(w["bytes"] for w in writers.values()),
            "writers": writers, "damage": damage, "open_tails": tails,
            "lines": len(lines), "raw_torn_lines": torn, "raw_torn_examples": torn_examples,
            "first_seq": records[0][0] if records else None,
            "last_seq": records[-1][0] if records else None}, lines


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read the kernel's framed console channel.")
    ap.add_argument("frames", type=Path)
    ap.add_argument("--lines", action="store_true", help="print every completed line as 'seq writer | text'")
    ap.add_argument("--json", type=Path, help="write the report here")
    ap.add_argument("--absent", action="append", default=[], metavar="RE")
    ap.add_argument("--present", action="append", default=[], metavar="RE")
    ap.add_argument("--raw", type=Path, help="the COM1 capture of the same boot: check it is these records, byte for byte")
    ap.add_argument("--writer", help="restrict --absent/--present/--lines to this writer (slot.gen)")
    args = ap.parse_args(argv)

    try:
        data = args.frames.read_bytes()
    except OSError as error:
        print(f"[frames] ERROR: {error}", file=sys.stderr)
        return 2
    report, lines = analyse(data)
    if args.writer:
        lines = [entry for entry in lines if entry[1] == args.writer]

    if args.lines:
        for seq, writer, text in lines:
            print(f"{seq:08x} {writer} | {text}")

    checks, verdict = [], 0
    for kind, patterns in (("absent", args.absent), ("present", args.present)):
        for pattern in patterns:
            try:
                regex = re.compile(pattern)
            except re.error as error:
                print(f"[frames] ERROR: bad pattern {pattern!r}: {error}", file=sys.stderr)
                return 2
            hits = [(seq, writer, text) for seq, writer, text in lines if regex.search(text)]
            # A tail without its newline is still something a writer said.
            tail_hits = [w for w, text in report["open_tails"].items()
                         if (not args.writer or w == args.writer) and regex.search(text)]
            found = bool(hits or tail_hits)
            if kind == "present":
                result = "PASS" if found else ("INCONCLUSIVE" if report["status"] != "INTACT" else "FAIL")
            else:
                result = "FAIL" if found else ("INCONCLUSIVE" if report["status"] != "INTACT" else "PASS")
            checks.append({"kind": kind, "pattern": pattern, "result": result, "hits": len(hits) + len(tail_hits),
                           "first": {"seq": hits[0][0], "writer": hits[0][1], "text": hits[0][2]} if hits else None})
    report["checks"] = checks
    if args.raw:
        try:
            same, why, tail = agrees_with_raw(parse(data)[0], args.raw.read_bytes())
        except OSError as error:
            print(f"[frames] ERROR: {error}", file=sys.stderr)
            return 2
        report["raw"] = {"path": str(args.raw), "agrees": same, "detail": why,
                         "unrecorded_tail": tail.decode("utf-8", "replace")}

    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not args.lines:
        print(f"[frames] {report['status']} · {report['records']} records · {report['bytes']} bytes · "
              f"{len(report['writers'])} writer(s) · seq {report['first_seq']}..{report['last_seq']}")
        for writer, entry in sorted(report["writers"].items()):
            name = " (kernel)" if writer == KERNEL else ""
            print(f"  {writer}{name}: {entry['records']} records, {entry['bytes']} bytes, {entry['lines']} lines")
        print(f"  {report['lines']} lines · {report['raw_torn_lines']} of them torn on the raw console "
              "(another writer inside the line; rebuilt here)")
        for item in report["raw_torn_examples"]:
            print("    torn " + json.dumps(item, sort_keys=True))
        for item in report["damage"][:20]:
            print("  DAMAGE " + json.dumps(item, sort_keys=True))
        if len(report["damage"]) > 20:
            print(f"  ... and {len(report['damage']) - 20} more")
        for writer, text in sorted(report["open_tails"].items()):
            print(f"  open tail {writer}: {text[:80]!r}")
    if args.raw:
        print(f"[frames] raw log {'AGREES' if report['raw']['agrees'] else 'DIFFERS'} · {report['raw']['detail']}",
              file=sys.stderr if args.lines else sys.stdout)
    for check in checks:
        print(f"[frames] {check['result']} · {check['kind']} /{check['pattern']}/ · {check['hits']} hit(s)",
              file=sys.stderr if args.lines else sys.stdout)

    results = {check["result"] for check in checks}
    if "FAIL" in results:
        verdict = 1
    elif "INCONCLUSIVE" in results or report["status"] != "INTACT" or not report.get("raw", {}).get("agrees", True):
        verdict = 3
    return verdict


if __name__ == "__main__":
    sys.exit(main())
