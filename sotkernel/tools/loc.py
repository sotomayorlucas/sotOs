#!/usr/bin/env python3
"""tcb-loc: count the Ring 0 lines the TCB budget is measured in.

Rule (fixed here so the number cannot be argued later): non-blank, non-comment lines of what is LINKED INTO RING 0.
The sources are the ones tools/build_kernel.sh compiles (its KERNEL_SRCS list = the production image, SOTK_PRODUCTION=1;
plus SELFTEST_SRCS = the full image the tests boot), and every header under core/ except the CBMC/test harnesses'.
Comments and blank lines do not count; a line with code AND a comment counts once.  K3: this used to exclude every
test_*.c by name while the image linked three of them, so the number was below what ran in ring 0.
Usage: loc.py [--budget N] [--full] [-v]     --full counts the full image (with the self-tests) instead of production.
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
ap.add_argument("--full", action="store_true")
a = ap.parse_args()
root = pathlib.Path(__file__).resolve().parent.parent / "core"
build = (pathlib.Path(__file__).resolve().parent / "build_kernel.sh").read_text()

def srclist(name):
    m = re.search(name + r'="([^"]*)"', build)
    if not m:
        sys.exit("loc.py: %s not found in build_kernel.sh" % name)
    return m.group(1).split()

srcs = srclist("KERNEL_SRCS") + (srclist("SELFTEST_SRCS") if a.full else [])
headers = [p for p in root.rglob("*.h") if not p.name.startswith(("test_", "cbmc_"))]
files = sorted(set([root / f for f in srcs] + headers))
rows = [(count(p), p.relative_to(root)) for p in files]
total = sum(n for n, _ in rows)
if a.v:
    for n, p in rows:
        print(f"{n:6d}  {p}")
print(f"TCB (Ring 0, {'full image with self-tests' if a.full else 'production image'}) = {total} lines" + (f" / budget {a.budget}" if a.budget else ""))
sys.exit(1 if a.budget and total > a.budget else 0)
