#!/usr/bin/env python3
"""tcb-loc: count the Ring 0 lines the TCB budget is measured in.

Rule (fixed here so the number cannot be argued later): non-blank, non-comment lines of C and
assembly under core/ (the kernel proper), excluding test_*.c and cbmc_*.c (verification harnesses, not kernel).  Headers count; comments and blank
lines do not; a line with code AND a comment counts once.  Usage: loc.py [--budget N] [-v]
"""
import argparse, pathlib, re, sys

def count(path):
    text = path.read_text()
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)   # keep line count
    n = 0
    for line in text.splitlines():
        line = re.sub(r"//.*$", "", line) if path.suffix in (".c", ".h") else re.sub(r"[#;].*$", "", line)
        if line.strip():
            n += 1
    return n

ap = argparse.ArgumentParser()
ap.add_argument("--budget", type=int, default=0)  # the project cap is 10000 (docs/tcb-budget.md)
ap.add_argument("-v", action="store_true")
a = ap.parse_args()
root = pathlib.Path(__file__).resolve().parent.parent / "core"
files = sorted(p for p in root.rglob("*") if p.suffix in (".c", ".h", ".S", ".s") and not p.name.startswith(("test_", "cbmc_")))
rows = [(count(p), p.relative_to(root)) for p in files]
total = sum(n for n, _ in rows)
if a.v:
    for n, p in rows:
        print(f"{n:6d}  {p}")
print(f"TCB (Ring 0) = {total} lines" + (f" / budget {a.budget}" if a.budget else ""))
sys.exit(1 if a.budget and total > a.budget else 0)
