#!/usr/bin/env python3
"""Check (and with --fix, repair) the `file.c:NN` line numbers in the Obsidian code reference.

Every `### `name`` section carries the line where that function is defined.  Editing the code moves them, and a reference whose line
numbers point at the wrong place is worse than one with none: it sends the reader to a function that is not the one named.  This resolves
each name against the source the note declares in its `fuente:` front matter, preferring the definition closest to the recorded line.

  doc_lines.py          report how many are off
  doc_lines.py --fix    rewrite them, and report what could not be resolved
"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
VAULT = ROOT / "sotOs/13 Referencia de codigo"


def candidates(lines, name, is_asm, is_py=False):
    """1-based line numbers where `name` is defined, best kind first."""
    if is_py:                                   # the reference names a method as Class.method; Python defines it as `def method(`
        return [(1, i) for i, l in enumerate(lines, 1)
                if re.match(r"\s*(async\s+)?def\s+%s\s*\(" % re.escape(name.split(".")[-1]), l)
                or re.match(r"\s*class\s+%s\b" % re.escape(name.split(".")[-1]), l)]
    n = re.escape(name)
    pats = ([(1, rf"^\s*\.globl\s+.*\b{n}\b"), (1, rf"^{n}:")] if is_asm else
            [(1, rf"^{n}\s*\("),                               # a definition in this tree's style: the name at column 0
             (2, rf"^\s*#\s*define\s+{n}\s*\("),               # a function-like macro
             (3, rf"^(static\s+|inline\s+|const\s+|void\s+|int\s+|unsigned\s+|uint\d+_t\s+|int\d+_t\s+|size_t\s+|struct\s+\w+\s*\*?\s*|char\s+|long\s+|_Bool\s+).*\b{n}\s*\([^;]*$"),
             # Una definicion de UNA LINEA: `uint64_t obj_phys(void) { return pool_paddr; }`.  Ninguno de los de arriba la ve —
             # el 3 exige que la linea no tenga `;` y el 4 que termine en `)` — y por eso siete nombres quedaban SIN RESOLVER en
             # cuanto una edicion les corria el numero: hasta entonces pasaban solo porque el numero guardado seguia valiendo,
             # o sea que la herramienta no los comprobaba, los ignoraba.
             (3, rf"^[\w][\w\s\*]*\b{n}\s*\([^;]*\)\s*\{{"),
             (4, rf"\b{n}\s*\([^;]*\)\s*$")])
    out = []
    for rank, pat in pats:
        rx = re.compile(pat)
        for i, l in enumerate(lines, 1):
            if rx.search(l):
                out.append((rank, i))
    return out


def main():
    fix = "--fix" in sys.argv
    checked = off = fixed = unresolved = 0
    misses = []
    for note in sorted(VAULT.rglob("*.md")):
        text = note.read_text(encoding="utf-8")
        m = re.search(r"^fuente: (.*)$", text, re.M)
        if not m:
            continue
        src = ROOT / m.group(1).strip()
        if not src.exists():
            continue
        lines = src.read_text(errors="replace").split("\n")
        is_asm = src.suffix == ".S"
        is_py = src.suffix == ".py"
        new = text

        def ok(name, line):
            # a Python method is written Class.method in the reference and `def method(` in the source
            needle = name.split(".")[-1] if is_py else name
            return 1 <= line <= len(lines) and needle in "\n".join(lines[max(0, line - 3):line + 2])

        def repair(m):
            """Rewrite only THIS header's number: the same `file:NN` token appears in other sections too."""
            nonlocal checked, off, fixed, unresolved
            name, sep, file_part, line = m.group(1), m.group(2), m.group(3), int(m.group(4))
            checked += 1
            if ok(name, line):
                return m.group(0)
            off += 1
            cands = candidates(lines, name, is_asm, is_py)
            if not cands:
                unresolved += 1
                misses.append((note.name, name))
                return m.group(0)
            best_rank = min(r for r, _ in cands)
            best = min((i for r, i in cands if r == best_rank), key=lambda i: abs(i - line))
            if not fix:
                return m.group(0)
            fixed += 1
            return "### `%s`\n%s`%s:%d`" % (name, sep, file_part, best)   # sep keeps the note's own spacing

        new = re.sub(r"^### `([^`]+)`\n((?:(?!^### ).)*?·\s+)`([^`:]+):(\d+)`", repair, text, flags=re.M | re.S)

        if fix and new != text:
            note.write_text(new, encoding="utf-8")
    print("encabezados: %d · desfasados: %d%s · sin resolver: %d" %
          (checked, off, (" · corregidos: %d" % fixed) if fix else "", unresolved))
    for n, f in misses[:20]:
        print("   sin resolver:", n, f)
    return 1 if (off and not fix) or unresolved else 0


sys.exit(main())
