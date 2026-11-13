#!/usr/bin/env python3
"""sottrace tree -- turn a guest's OCSF NDJSON trace (sotkernel/root/vmm_trace.c, `TRACE=json`) into a report of what ran and what it touched.

The stream is what `tools/sottrace_ocsf.py` writes, or the raw console of the VMM (lines that are not JSON objects are skipped).  The report is a
process tree: for each process its pid, name, program (the path of the execve that started it), how many events it caused, the files it read
or wrote or deleted, and the network peers it opened or sent to -- with the name the client asked for, when the synthetic network saw it.

Usage:
    tools/sottrace_tree.py trace.ndjson            # the tree
    tools/sottrace_tree.py --json trace.ndjson     # the same as one JSON document
    ... | tools/sottrace_tree.py -                 # from stdin

Stdlib only.
"""
import argparse
import collections
import json
import sys


def load(src):
    for line in src:
        s = line.find("{")
        if s < 0:
            continue
        try:
            ev = json.loads(line[s:])
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict) and "class_uid" in ev:
            yield ev


class Proc:
    def __init__(self, pid):
        self.pid = pid
        self.name = "?"
        self.program = None
        self.parent = None
        self.events = 0
        self.files = collections.OrderedDict()      # path -> set of activities
        self.peers = collections.OrderedDict()      # "host:port" -> set of activities
        self.children = []
        self.exited = False


def build(events):
    procs = {}
    flows = []          # events with no process (the network card sees no process)
    dns = collections.Counter()

    def get(pid):
        if pid not in procs:
            procs[pid] = Proc(pid)
        return procs[pid]

    for ev in events:
        cls = ev["class_uid"]
        act = ev.get("activity_name", "")
        pid = ev.get("actor", {}).get("process", {}).get("pid", 0)
        name = ev.get("actor", {}).get("process", {}).get("name")
        if cls == 4003:                              # DNS Activity: the card, not a process
            q = ev.get("query", {})
            dns[(q.get("hostname", "?"), ev.get("rcode", "ok"))] += 1
            continue
        if cls in (4001, 4004, 2004) and not pid:
            flows.append(ev)
            continue
        if cls == 0 or not pid:
            continue
        p = get(pid)
        if name:
            p.name = name
        p.events += 1
        if cls == 1007 and act == "Launch":
            child = ev.get("process", {}).get("pid")
            path = ev.get("process", {}).get("file", {}).get("path")
            if child and not path:                   # clone / fork: a child
                c = get(child)
                if c.parent is None:
                    c.parent = pid
                    p.children.append(child)
            elif path:                               # execve: this process becomes that program
                p.program = path
        elif cls == 1007 and act == "Terminate":
            p.exited = True
        elif cls == 1001:
            path = ev.get("file", {}).get("path", "?")
            p.files.setdefault(path, set()).add(act)
        elif cls == 4001:
            ep = ev.get("dst_endpoint") or ev.get("src_endpoint") or {}
            peer = "%s:%s" % (ep.get("hostname") or ep.get("ip") or ep.get("name", "?"), ep.get("port", ""))
            p.peers.setdefault(peer, set()).add(act)
    return procs, flows, dns


def show(procs, flows, dns, out):
    roots = [p for p in procs.values() if p.parent is None or p.parent not in procs]
    roots.sort(key=lambda p: p.pid)

    def walk(p, depth):
        pad = "  " * depth
        prog = " (%s)" % p.program if p.program else ""
        out.write("%s%s[%d]%s%s  %d events\n" % (pad, p.name, p.pid, prog, " exited" if p.exited else "", p.events))
        for path, acts in list(p.files.items())[:8]:
            out.write("%s  file %s  %s\n" % (pad, path, "/".join(sorted(acts))))
        if len(p.files) > 8:
            out.write("%s  ... and %d more files\n" % (pad, len(p.files) - 8))
        for peer, acts in p.peers.items():
            out.write("%s  net  %s  %s\n" % (pad, peer, "/".join(sorted(acts))))
        for c in sorted(p.children):
            if c in procs:
                walk(procs[c], depth + 1)

    for r in roots:
        walk(r, 0)
    if dns:
        out.write("\nDNS queries (name, result, count):\n")
        for (name, rc), n in sorted(dns.items(), key=lambda kv: -kv[1])[:20]:
            out.write("  %-40s %-8s %d\n" % (name, rc, n))
    if flows:
        kinds = collections.Counter((f["class_name"], f.get("activity_name")) for f in flows)
        out.write("\nNetwork events with no process (the virtual card): %s\n" % ", ".join("%s %s x%d" % (c, a, n) for (c, a), n in kinds.items()))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="NDJSON/console log, or - for stdin")
    ap.add_argument("--json", action="store_true", help="write one JSON document instead of text")
    args = ap.parse_args()
    src = sys.stdin if args.input == "-" else open(args.input, errors="replace")
    procs, flows, dns = build(load(src))
    if args.json:
        doc = {"processes": [{"pid": p.pid, "name": p.name, "program": p.program, "parent": p.parent, "events": p.events, "exited": p.exited,
                              "files": {k: sorted(v) for k, v in p.files.items()}, "peers": {k: sorted(v) for k, v in p.peers.items()}}
                             for p in sorted(procs.values(), key=lambda p: p.pid)],
               "dns": [{"name": n, "result": r, "count": c} for (n, r), c in dns.items()]}
        json.dump(doc, sys.stdout, indent=1)
        print()
    else:
        show(procs, flows, dns, sys.stdout)


if __name__ == "__main__":
    main()
