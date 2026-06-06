#!/usr/bin/env python3
"""Phase 2 — diff Wine's real startup syscall set against sotOs dispatch.c.

Emits a gap table: {syscall, sotOs status (impl | no-op | ENOSYS/missing)}.
Status is derived from src/lucas/dispatch.c:
  - a `case LX_SYS_<name>:` with a handler in lucas_dispatch()  -> impl
  - membership in the safe_noop[] array                         -> no-op
  - otherwise                                                   -> ENOSYS (gap)

The repo's case-label token is LX_SYS_<name> (verified dispatch.c:344+,
safe_noop[] at :318); __NR_/SYS_ are accepted too for robustness.

Usage:
  scripts/wine-spike/phase2-diff.py \
    src/lucas/dispatch.c /tmp/wine-spike/syscall-set.txt
"""
import re
import sys


def parse_dispatch(path):
    text = open(path, encoding="utf-8", errors="replace").read()

    # Implemented: any `case LX_SYS_<name>:` (or __NR_/SYS_ form).
    impl = set()
    for m in re.finditer(r"case\s+(?:LX_SYS_|__NR_|SYS_)([A-Za-z_][A-Za-z0-9_]*)\s*:", text):
        impl.add(m.group(1))

    # no-op allowlist: the safe_noop[] initializer body.
    noop = set()
    arr = re.search(r"safe_noop\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if arr:
        for m in re.finditer(r"(?:LX_SYS_|__NR_|SYS_)([A-Za-z_][A-Za-z0-9_]*)", arr.group(1)):
            noop.add(m.group(1))
    return impl, noop


def main():
    disp, wine_set = sys.argv[1], sys.argv[2]
    impl, noop = parse_dispatch(disp)
    needed = [l.strip() for l in open(wine_set) if l.strip()]

    print(f"{'syscall':<24} {'sotOs status':<14}")
    print("-" * 40)
    gaps = []
    for s in sorted(needed):
        if s in impl:
            status = "impl"
        elif s in noop:
            status = "no-op"
        else:
            status = "ENOSYS/missing"
            gaps.append(s)
        print(f"{s:<24} {status:<14}")
    print("-" * 40)
    print(f"needed={len(needed)} impl={len(needed)-len(gaps)} gaps={len(gaps)}")
    print("GAPS:", " ".join(gaps))


if __name__ == "__main__":
    main()
