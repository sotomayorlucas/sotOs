#!/usr/bin/env python3
"""Inspect raw boot logs for fixture startup and virtio-blk failure context."""
import pathlib
import re
import sys

for argument in sys.argv[1:]:
    path = pathlib.Path(argument)
    for log in sorted(path.glob("*.log")) if path.is_dir() else [path]:
        lines = log.read_text(errors="replace").replace("\x00", "").splitlines()
        hits = [(i, line) for i, line in enumerate(lines) if re.search(
            r"ransom|udp.send|virtio-blk.*(?:TIMEOUT|COLGADO|lento|completo igual)", line)]
        print(f"\n{log}: {len(lines)} lines")
        shown = set()
        for index, _ in hits:
            for i in range(max(0, index - 2), min(len(lines), index + 3)):
                if i not in shown:
                    print(f"{i + 1}: {lines[i]}")
                    shown.add(i)
