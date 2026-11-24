#!/usr/bin/env python3
"""sotLinux strace output -> sotcanon JSONL (semantic channel, v0).

Expected invocation on sotLinux (flags matter):

  strace -f -qq -xx -s 4096 -ttt -T -X raw -o trace.txt -- <cmd>

  -f        follow children (lines get a pid prefix)
  -xx       hex-escape every string byte (unambiguous decoding)
  -s 4096   don't truncate paths at strace's default 32 bytes
  -X raw    constants as numbers (flags must compare against sotOs raw args)
  -T        per-syscall duration -> dt in ns.  Includes ptrace overhead, so it
            is NOT a timing-channel measurement; that is eBPF's job (v1).

Handles <unfinished ...> / <... X resumed> pairs, skips signal and exit lines.
"""
import argparse
import re
import sys

from sotcanon_common import (Canonicalizer, NAME_TO_NR, ERRNO_BY_NAME,
                             AT_FDCWD, dump)

RX_LINE = re.compile(r"^(?:\[pid\s+)?(\d+)\]?\s+(\d+\.\d+)\s+(.*)$")
RX_LINE_NOPID = re.compile(r"^(\d+\.\d+)\s+(.*)$")
RX_CALL = re.compile(r"^([a-z_0-9]+)\((.*)\)\s*=\s*(.*)$")
RX_UNFIN = re.compile(r"^([a-z_0-9]+)\((.*?)\s*<unfinished \.\.\.>\s*$")
RX_RESUMED = re.compile(r"^<\.\.\. ([a-z_0-9]+) resumed>\s*(.*)$")
RX_RET = re.compile(r"^(\S+)(?:\s+(E[A-Z0-9]+))?.*?(?:<(\d+\.\d+)>)?\s*$")
RX_COMMENT = re.compile(r"/\*.*?\*/")
SYMBOLIC = {"NULL": 0, "AT_FDCWD": AT_FDCWD}


def split_args(s):
    """Split on top-level commas; respects quotes, (), {}, []."""
    out, depth, cur, i, q = [], 0, [], 0, False
    while i < len(s):
        c = s[i]
        if q:
            cur.append(c)
            if c == "\\" and i + 1 < len(s):
                cur.append(s[i + 1]); i += 1
            elif c == '"':
                q = False
        elif c == '"':
            q = True; cur.append(c)
        elif c in "({[":
            depth += 1; cur.append(c)
        elif c in ")}]":
            depth -= 1; cur.append(c)
        elif c == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def decode_str(tok):
    """'"\\x2f\\x65"...' -> ('/e', truncated?)"""
    end = tok.rfind('"')
    body, trunc = tok[1:end], tok[end + 1:].startswith("...")
    b = bytearray()
    i = 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            n = body[i + 1]
            if n == "x":
                b.append(int(body[i + 2:i + 4], 16)); i += 4; continue
            b.append({"n": 10, "t": 9, "\\": 92, '"': 34, "0": 0}.get(n, ord(n)))
            i += 2; continue
        b.append(ord(body[i])); i += 1
    return b.decode("utf-8", errors="surrogateescape"), trunc


def parse_int(tok):
    tok = tok.strip()
    if tok in SYMBOLIC:
        return SYMBOLIC[tok]
    try:
        if re.fullmatch(r"-?0[0-7]+", tok):
            return int(tok, 8)
        return int(tok, 0)
    except ValueError:
        return None


class Stats:
    symbolic = 0
    unknown = 0


def to_raw(tok, stats):
    """strace token -> int | str (path) | None"""
    tok = RX_COMMENT.sub("", tok).strip()
    if tok.startswith('"'):
        return decode_str(tok)
    tok = tok.lstrip("|")               # strace prints "|0x800" for some masks
    if tok.startswith(("{", "[", "~[", "&")):
        return 1                        # struct/array behind a pointer: non-null
    v = parse_int(tok)
    if v is None:
        stats.symbolic += 1             # -X raw missing, or a decoded flag set
        return tok
    return v


def convert(lines, run, warn=sys.stderr):
    canon = Canonicalizer("linux", run)
    unfinished = {}                     # pid -> (name, argtext)
    stats, out = Stats(), []
    for line in lines:
        line = line.rstrip("\n")
        m = RX_LINE.match(line)
        if m:
            pid, body = int(m[1]), m[3]
        else:
            m = RX_LINE_NOPID.match(line)
            if not m:
                continue
            pid, body = 0, m[2]
        if body.startswith(("---", "+++")):
            continue
        mu = RX_UNFIN.match(body)
        if mu:
            unfinished[pid] = (mu[1], mu[2])
            continue
        mr = RX_RESUMED.match(body)
        if mr:
            name, argtext = unfinished.pop(pid, (mr[1], ""))
            body = "%s(%s%s" % (name, argtext, mr[2])
        mc = RX_CALL.match(body)
        if not mc:
            continue
        out.append(_record(canon, pid, mc[1], mc[2], mc[3], stats))
    if stats.symbolic:
        print("sotcanon_from_strace: %d symbolic args (run strace with -X raw)"
              % stats.symbolic, file=warn)
    if stats.unknown:
        print("sotcanon_from_strace: %d syscalls outside the signature table"
              % stats.unknown, file=warn)
    return out


def _record(canon, pid, name, argtext, rettext, stats):
    sysno = NAME_TO_NR.get(name, -1)
    if sysno < 0:
        stats.unknown += 1
    raws = [to_raw(t, stats) for t in split_args(argtext)]
    args, paths, trunc = [], {}, False
    for i, r in enumerate(raws):
        if isinstance(r, tuple):        # decoded string
            paths[i], t = r
            trunc = trunc or t
            args.append(paths[i])
        else:
            args.append(r)
    mr = RX_RET.match(rettext.strip())
    ret, err_hint, dt = None, None, None
    if mr and mr[1] != "?":
        if mr[2]:
            n = ERRNO_BY_NAME.get(mr[2])
            ret, err_hint = (-n, None) if n else (None, mr[2])
        else:
            ret = parse_int(mr[1])
        if mr[3]:
            dt = int(round(float(mr[3]) * 1e9))
    # symbolic leftovers can't be fed to the canonicaliser as ints
    args = [a if not isinstance(a, str) or i in paths else None
            for i, a in enumerate(args)]
    rec = canon.record(pid, sysno, args, ret, dt=dt,
                       dtu="ns" if dt is not None else None, paths=paths,
                       name_hint=name, err_hint=err_hint)
    rec["tr"] = "strace"
    if trunc:
        rec["trunc"] = True
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("strace_out")
    ap.add_argument("-o", "--out", default="-")
    ap.add_argument("--run", default="linux")
    a = ap.parse_args()
    with open(a.strace_out, encoding="utf-8", errors="replace") as fh:
        recs = convert(fh, a.run)
    fh = sys.stdout if a.out == "-" else open(a.out, "w", encoding="utf-8")
    dump(recs, fh)


if __name__ == "__main__":
    main()
