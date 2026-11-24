#!/usr/bin/env python3
"""Differential report between two sotcanon traces.

  sotcanon_diff.py REF.jsonl CAND.jsonl [--json report.json] [--timing --tsc-hz HZ]

REF is the oracle (sotLinux), CAND the candidate (sotOs/lucAs).  Per logical
tid, syscall sequences are aligned by name (difflib, no autojunk), then each
aligned pair is compared field by field.

Categories:
  missing   REF made the syscall, CAND did not
  extra     CAND made a syscall REF did not
  args      same syscall, an argument differs
  ret       same syscall, return value differs
  errno     same syscall, error differs (incl. success vs failure)
Not divergences, but counted so the report states what it could not check:
  unverified  an argument one side could not observe (null path on sotOs)
  trunc_match paths equal up to sotOs' 63-char cut
  path_inferred  sotOs path attached from a pid=0 FS event (heuristic)
  snapshot_only  record came from the sotshell snapshot (arg0 only)

Exit status: 0 no divergences, 1 divergences, 2 usage/input error.

Timing (--timing) compares per-syscall dt distributions with a two-sample
Kolmogorov-Smirnov statistic.  Only meaningful when both sides measured dt
on the same hardware with a non-perturbing tracer (eBPF / real-TSC mode);
strace -T durations include ptrace overhead and are rejected unless --force.
"""
import argparse
import difflib
import json
import math
import sys
from collections import defaultdict

from sotcanon_common import load, SOTOS_PATH_MAX

CATS = ("missing", "extra", "args", "ret", "errno")


def by_ltid(recs):
    g = defaultdict(list)
    for r in recs:
        g[r["ltid"]].append(r)
    for v in g.values():
        v.sort(key=lambda r: r["lseq"])
    return g


def cmp_arg(a, b, ra, rb, notes):
    if a is None or b is None:
        notes["unverified"] += 1
        return True
    if isinstance(a, str) and isinstance(b, str) and (ra.get("trunc") or rb.get("trunc")):
        n = min(len(a), len(b), SOTOS_PATH_MAX)
        if a[:n] == b[:n]:
            if a != b:
                notes["trunc_match"] += 1
            return True
    return a == b


def compare_pair(ra, rb, notes):
    """-> list of (category, detail)"""
    d = []
    for r in (ra, rb):
        if r.get("path_inferred"):
            notes["path_inferred"] += 1
        if r.get("snap"):
            notes["snapshot_only"] += 1
    for i in range(max(len(ra["args"]), len(rb["args"]))):
        a = ra["args"][i] if i < len(ra["args"]) else None
        b = rb["args"][i] if i < len(rb["args"]) else None
        if not cmp_arg(a, b, ra, rb, notes):
            d.append(("args", "arg%d: ref=%r cand=%r" % (i, a, b)))
    if ra["err"] != rb["err"]:
        d.append(("errno", "ref=%s cand=%s" % (ra["err"] or "ok", rb["err"] or "ok")))
    elif ra["ret"] != rb["ret"]:
        d.append(("ret", "ref=%r cand=%r" % (ra["ret"], rb["ret"])))
    return d


def fmt(r):
    if r is None:
        return "-"
    s = "%s(%s)" % (r["name"], ", ".join("?" if a is None else repr(a) for a in r["args"]))
    return s + (" = -1 %s" % r["err"] if r["err"] else " = %r" % (r["ret"],))


def diff(ref, cand, ignore=()):
    gr, gc = by_ltid(ref), by_ltid(cand)
    counts = {c: 0 for c in CATS}
    notes = defaultdict(int)
    divs = []               # dicts
    matched = 0
    for lt in sorted(set(gr) | set(gc)):
        A = [r for r in gr.get(lt, []) if r["name"] not in ignore]
        B = [r for r in gc.get(lt, []) if r["name"] not in ignore]
        sm = difflib.SequenceMatcher(None, [r["name"] for r in A],
                                     [r["name"] for r in B], autojunk=False)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op == "equal":
                for k, (ra, rb) in enumerate(zip(A[i1:i2], B[j1:j2])):
                    matched += 1
                    for cat, det in compare_pair(ra, rb, notes):
                        counts[cat] += 1
                        divs.append({"ltid": lt, "cat": cat, "detail": det,
                                     "ref": ra, "cand": rb, "pos": i1 + k})
                continue
            for k, ra in enumerate(A[i1:i2]):
                counts["missing"] += 1
                divs.append({"ltid": lt, "cat": "missing", "detail": fmt(ra),
                             "ref": ra, "cand": None, "pos": i1 + k})
            for rb in B[j1:j2]:
                counts["extra"] += 1
                divs.append({"ltid": lt, "cat": "extra", "detail": fmt(rb),
                             "ref": None, "cand": rb, "pos": i1})
    return {"matched": matched, "counts": counts, "notes": dict(notes),
            "ref_n": len(ref), "cand_n": len(cand), "divergences": divs}


# ---- timing channel -----------------------------------------------------------

def ks_2samp(x, y):
    x, y = sorted(x), sorted(y)
    n, m, i, j, d = len(x), len(y), 0, 0, 0.0
    while i < n and j < m:
        v = min(x[i], y[j])
        while i < n and x[i] <= v:
            i += 1
        while j < m and y[j] <= v:
            j += 1
        d = max(d, abs(i / n - j / m))
    en = math.sqrt(n * m / (n + m))
    lam = (en + 0.12 + 0.11 / en) * d          # Numerical Recipes approximation
    if lam < 0.2:                                # series diverges; p is ~1 here
        return d, 1.0
    p = 2 * sum((-1) ** (k - 1) * math.exp(-2 * (k * lam) ** 2) for k in range(1, 101))
    return d, max(0.0, min(1.0, p))


def timing(ref, cand, tsc_hz, min_n):
    def ns(r):
        if r.get("dt") is None:
            return None
        if r["dtu"] == "ns":
            return r["dt"]
        if r["dtu"] == "tsc" and tsc_hz:
            return r["dt"] * 1e9 / tsc_hz
        return None
    sa, sb = defaultdict(list), defaultdict(list)
    for r in ref:
        v = ns(r)
        if v is not None:
            sa[r["name"]].append(v)
    for r in cand:
        v = ns(r)
        if v is not None:
            sb[r["name"]].append(v)
    rows = []
    for name in sorted(set(sa) & set(sb)):
        if len(sa[name]) < min_n or len(sb[name]) < min_n:
            continue
        d, p = ks_2samp(sa[name], sb[name])
        med = lambda v: sorted(v)[len(v) // 2]
        rows.append({"name": name, "n_ref": len(sa[name]), "n_cand": len(sb[name]),
                     "med_ref_ns": med(sa[name]), "med_cand_ns": med(sb[name]),
                     "ks_d": d, "p": p})
    rows.sort(key=lambda r: -r["ks_d"])
    return rows


# ---- report -------------------------------------------------------------------

def report_text(rep, limit, fh):
    c, n = rep["counts"], rep["notes"]
    total = sum(c.values())
    print("sotcanon diff · ref=%d cand=%d matched=%d divergences=%d"
          % (rep["ref_n"], rep["cand_n"], rep["matched"], total), file=fh)
    print("  " + "  ".join("%s=%d" % (k, c[k]) for k in CATS), file=fh)
    print("  unverified=%d trunc_match=%d path_inferred=%d snapshot_only=%d"
          % (n.get("unverified", 0), n.get("trunc_match", 0),
             n.get("path_inferred", 0), n.get("snapshot_only", 0)), file=fh)
    if n.get("unverified"):
        print("  (unverified args are NOT evidence of fidelity: the candidate "
              "could not show them)", file=fh)
    first = {}
    for d in sorted(rep["divergences"], key=lambda d: (d["ltid"], d["pos"])):
        first.setdefault(d["ltid"], d)
    if first:
        print("\nfirst divergence per ltid:", file=fh)
        for lt, d in sorted(first.items()):
            print("  t%d #%d [%s] %s" % (lt, d["pos"], d["cat"], d["detail"]), file=fh)
            print("      ref : %s" % fmt(d["ref"]), file=fh)
            print("      cand: %s" % fmt(d["cand"]), file=fh)
    for cat in CATS:
        ex = [d for d in rep["divergences"] if d["cat"] == cat][:limit]
        if ex:
            print("\n%s (first %d of %d):" % (cat, len(ex), c[cat]), file=fh)
            for d in ex:
                print("  t%d #%d %s" % (d["ltid"], d["pos"], d["detail"]), file=fh)
    if "timing" in rep:
        print("\ntiming (KS, sorted by D):", file=fh)
        for r in rep["timing"]:
            print("  %-16s n=%d/%d  med %.0f/%.0f ns  D=%.3f p=%.2g"
                  % (r["name"], r["n_ref"], r["n_cand"], r["med_ref_ns"],
                     r["med_cand_ns"], r["ks_d"], r["p"]), file=fh)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("ref")
    ap.add_argument("cand")
    ap.add_argument("--json", help="write full report as JSON")
    ap.add_argument("--limit", type=int, default=10, help="examples per category")
    ap.add_argument("--ignore", default="", help="comma-separated syscall names")
    ap.add_argument("--timing", action="store_true")
    ap.add_argument("--tsc-hz", type=float, default=0.0)
    ap.add_argument("--min-n", type=int, default=20)
    ap.add_argument("--force", action="store_true",
                    help="allow timing on strace-derived dt")
    a = ap.parse_args()
    try:
        ref, cand = load(a.ref), load(a.cand)
    except (OSError, ValueError) as e:
        print("sotcanon_diff: %s" % e, file=sys.stderr)
        sys.exit(2)
    rep = diff(ref, cand, ignore=set(filter(None, a.ignore.split(","))))
    if a.timing:
        if any(r.get("tr") == "strace" for r in ref + cand) and not a.force:
            print("sotcanon_diff: dt is strace-derived (ptrace overhead); "
                  "use eBPF dt or --force", file=sys.stderr)
        else:
            rep["timing"] = timing(ref, cand, a.tsc_hz, a.min_n)
    report_text(rep, a.limit, sys.stdout)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=1, ensure_ascii=False)
    sys.exit(1 if sum(rep["counts"].values()) else 0)


if __name__ == "__main__":
    main()
