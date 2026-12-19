#!/usr/bin/env python3
"""sotOs · doc-linter · the syscall-surface number must match dispatch.c.

WHY THIS EXISTS
    The README and the paper draft both said

        205 dispatch cases (194 distinct handlers)

    and `src/lucas/dispatch.c` had 205 cases resolving to 195 distinct
    handlers.  Someone added a handler and the prose stayed where it was.

    One off by one is not the problem.  The problem is that the pair was
    written in FIVE places -- README three times, the paper draft twice
    including its abstract -- and recomputed in ZERO.  A number copied by hand
    into five documents drifts on the next commit that touches the dispatch
    table, and nothing anywhere notices.  It is the single most quotable
    number in the project: it is what "runs unmodified Linux binaries" cashes
    out to, and it is the first thing a skeptical reader greps for.

    So this recomputes it from the source of truth and fails on disagreement,
    instead of asking the next person to remember.

WHAT COUNTS
    A dispatch case is a line of the form

        case LX_SYS_<name>:  return <handler>;

    in the dispatch table.  "Cases" is how many there are; "distinct handlers"
    is how many different functions they resolve to.  The two differ because
    aliases are deliberate -- `lstat` resolves to `lucas_sys_stat` because L2
    has no symlinks, the three xattr families share one handler each -- and
    that gap is exactly what the second number is for.  Do not collapse them.
"""
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from repo.inventory import documentation_paths

ROOT = Path(__file__).resolve().parents[3]
DISPATCH = ROOT / "src" / "lucas" / "dispatch.c"

CASE = re.compile(r"^\s*case\s+LX_SYS_[A-Za-z0-9_]+\s*:\s*return\s+([A-Za-z0-9_]+)\s*;",
                  re.MULTILINE)

# The two shapes the prose actually uses.  Both are checked; a doc that
# invents a third shape is not covered and should be added here.
CLAIMS = [
    re.compile(r"(\d+)\s+(?:Linux syscall )?dispatch cases[^(]*\((\d+) distinct handlers\)"),
    re.compile(r"\*\*(\d+)\*\* dispatch cases → (\d+) distinct syscall handlers"),
    re.compile(r"(\d+) casos de despacho \((\d+) manejadores distintos\)"),
    # src/lucas/README.md · this shape went unchecked and sat at 205 / 194.
    re.compile(r"\*\*(\d+) dispatch cases → (\d+) distinct handlers\*\*"),
]

# Historical by design -- see docs/terminology.md.  A changelog records what
# shipped under the numbers of the day.
EXCLUDE = {"CHANGELOG.md"}
# Same reason, by directory: the archived paper drafts are kept for comparison
# and say so in their first line; they record the numbers of their day.
EXCLUDE_DIRS = ("docs/papers/archive/",)


def measure():
    """Recount from dispatch.c.  This is the ground truth, not the docs."""
    if not DISPATCH.exists():
        print(f"[syscall-count] FAIL - {DISPATCH} not found")
        sys.exit(2)
    handlers = CASE.findall(DISPATCH.read_text(encoding="utf-8", errors="replace"))
    # Un piso, no una comodidad.  La primera version de este linter olvido
    # re.MULTILINE, midio CERO casos, y reporto que los cuatro claims de los
    # documentos estaban desactualizados contra ese cero.  O sea que casi
    # convierte un linter roto en cuatro correcciones falsas a documentos que
    # estaban bien.  Un dispatch vacio significa que el que no anda es ESTE
    # archivo, y tiene que decirlo asi en vez de acusar a la prosa.
    if len(handlers) < 50:
        print(f"[syscall-count] FAIL - solo {len(handlers)} casos en {DISPATCH.name}.")
        print("  Eso no es una medicion, es este linter roto: el patron dejo de")
        print("  matchear la tabla de despacho.  Arreglar el patron antes de creerle")
        print("  una sola palabra sobre los documentos.")
        sys.exit(2)
    return len(handlers), len(set(handlers))


def main():
    cases, distinct = measure()
    print(f"[syscall-count] dispatch.c - {cases} cases, {distinct} distinct handlers")

    docs = [d for d in documentation_paths(ROOT, EXCLUDE)
            if not d.relative_to(ROOT).as_posix().startswith(EXCLUDE_DIRS)]

    bad, seen = [], 0
    for doc in sorted(docs):
        text = doc.read_text(encoding="utf-8", errors="replace")
        for pat in CLAIMS:
            for m in pat.finditer(text):
                seen += 1
                c, d = int(m.group(1)), int(m.group(2))
                if (c, d) != (cases, distinct):
                    rel = doc.relative_to(ROOT).as_posix()
                    bad.append((rel, c, d))

    if seen == 0:
        print("[syscall-count] FAIL - no document states the pair at all")
        print("  Either the claim was dropped or the phrasing changed and this")
        print("  linter no longer recognises it.  A gate that matches nothing")
        print("  passes forever; that is worse than the drift it was meant to catch.")
        return 1

    if bad:
        for rel, c, d in bad:
            print(f"  FAIL - {rel} says {c} cases / {d} distinct handlers")
        print(f"[syscall-count] {len(bad)} stale claim(s) of {seen} checked")
        print(f"  dispatch.c currently has {cases} cases resolving to {distinct}")
        print("  distinct handlers.  Update the prose, or if the count moved for a")
        print("  reason worth stating, say why next to the number.")
        return 1

    print(f"\033[1;32m[syscall-count] {seen} claim(s) agree with dispatch.c\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
