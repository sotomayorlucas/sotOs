#!/usr/bin/env python3
"""sotOs · doc-linter · every gate a document cites must exist.

WHY THIS EXISTS
    docs/v1.0-release-cert.md carried a row reading

        | Attacker CPython 3.12 runs in the honey shell, contained (heavy arena)
        | `python-honey-gate.sh` | PASS |

    and `tools/python-honey-gate.sh` did not exist.  The gate did -- under
    `python-canary-gate.sh`, after the `honey` -> `canary` rename recorded in
    docs/terminology.md.  The rename was clean; the pointer into it was not.

    That matters more in this document than anywhere else, because the cert's
    own framing is that it "states exactly what was verified, where, and what
    was NOT".  A verdict whose evidence cannot be located reads, to a skeptical
    reviewer, as an invitation to doubt the twenty rows that ARE sound.  This
    linter makes a stale pointer fail instead of aging quietly.

SCOPE
    Checks the CURRENT docs.  CHANGELOG.md is excluded on purpose:
    docs/terminology.md states that historical docs keep the old terminology
    by design, because they record what shipped under the old names.
"""
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from repo.inventory import documentation_paths

ROOT = Path(__file__).resolve().parents[3]
# Historical by design -- see docs/terminology.md, "Historical docs and
# CHANGELOG.md retain the old terminology by design".
EXCLUDE = {"CHANGELOG.md"}
# A citation is a gate/probe/test script named in prose or a table.
REF = re.compile(r"`?((?:tools/|scripts/)?[A-Za-z0-9_./-]*?"
                 r"(?:[-_]gate\.sh|[-_]probe\.py|^test_[A-Za-z0-9_]+\.py))`?")
CAND = re.compile(r"[A-Za-z0-9_./-]+(?:-gate\.sh|_gate\.sh|-probe\.py)")


def resolve(name: str) -> bool:
    """A citation may be bare or path-qualified; try the ways a doc writes it."""
    name = name.strip("`")
    if (ROOT / name).is_file():
        return True
    base = Path(name).name
    for d in ("tools", "scripts", "tools/eval"):
        if (ROOT / d / base).is_file():
            return True
    # some live in tools/eval/<subdir>/
    return any(p.name == base for p in (ROOT / "tools").rglob(base))


def main() -> int:
    docs = list(documentation_paths(ROOT, EXCLUDE))
    missing, checked = [], 0
    for doc in docs:
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            # A footnote DEFINITION that explains a retired name is not a
            # citation -- it is the record of the correction.  Skipping it is
            # what lets a document say "this used to point at X, which is gone"
            # without the linter reading that sentence as a fresh dangling
            # pointer.  Ordinary prose and table rows are still checked.
            if line.lstrip().startswith("[^"):
                continue
            for m in sorted(set(CAND.findall(line))):
                checked += 1
                if not resolve(m):
                    missing.append((doc.relative_to(ROOT).as_posix(), m))

    print(f"[doc-gate-refs] {len(docs)} documents · {checked} gate citations")
    if missing:
        for doc, name in missing:
            print(f"  FAIL · {doc} cites {name}, which does not exist")
        print(f"[doc-gate-refs] {len(missing)} stale citation(s)")
        print("  A document naming a gate that is not there cannot be reproduced by")
        print("  a reader.  Point it at the gate that exists, or say the row is")
        print("  unsupported -- do not leave the pointer dangling.")
        return 1
    print("\033[1;32m[doc-gate-refs] every cited gate exists\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
