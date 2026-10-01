#!/usr/bin/env python3
"""Coverage of the code reference in the Obsidian vault: every function defined in a source file must have a `### `name`` section in its note.

  doc_coverage.py [--list] [source files relative to sotkernel/ ...]     (no files: every file under core/ include/ libsot/ rt/ root/)

Functions = C definitions at brace depth 0 (`name(...) {`), function-like macros, and assembly globals / column-0 labels.  The note for
`core/arch/x86_64/ipc.c` is `x86_64-ipc.c.md` (path under core/ and arch/ with '/' -> '-'; other trees keep their first directory: `include/sot/ipc.h`
-> `include-sot-ipc.h.md`), found anywhere under `sotOs/13 Referencia de codigo/`.  Exit 1 if anything is missing."""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT = os.path.join(os.path.dirname(ROOT), "sotOs", "13 Referencia de codigo")
KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "defined", "__attribute__", "_Static_assert", "typeof", "__typeof__", "asm", "__asm__", "_Alignof"}


def strip_c(t):
    out, i, n = [], 0, len(t)
    while i < n:
        c = t[i]
        if t.startswith("//", i):
            j = t.find("\n", i); i = n if j < 0 else j
        elif t.startswith("/*", i):
            j = t.find("*/", i + 2); j = n if j < 0 else j + 2
            out.append("\n" * t.count("\n", i, j)); i = j
        elif c in "\"'":
            q, j = c, i + 1
            while j < n and t[j] != q:
                j += 2 if t[j] == "\\" else 1
            out.append(q + q); i = j + 1
        else:
            out.append(c); i += 1
    return "".join(out)


def c_functions(path):
    raw = open(path, errors="replace").read()
    names = []
    for m in re.finditer(r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(", raw.replace("\\\n", " ")):
        if not m.group(1).startswith("_") or True:
            names.append(m.group(1))
    t = strip_c(raw)
    t = re.sub(r"(?m)^[ \t]*#.*(\\\n.*)*$", "", t)           # preprocessor lines, with continuations
    depth, i, n = 0, 0, len(t)
    while i < n:
        c = t[i]
        if c == "{":
            if depth == 0:
                j = i - 1
                while j >= 0 and t[j].isspace(): j -= 1
                if j >= 0 and t[j] == ")":
                    d, k = 0, j
                    while k >= 0:                                  # back to the matching "("
                        if t[k] == ")": d += 1
                        elif t[k] == "(":
                            d -= 1
                            if d == 0: break
                        k -= 1
                    m = re.search(r"([A-Za-z_]\w*)\s*$", t[:k])
                    if m and m.group(1) not in KEYWORDS:
                        names.append(m.group(1))
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    return names


def asm_functions(path):
    names = []
    for line in open(path, errors="replace"):
        m = re.match(r"\s*\.globl\s+(\w+)", line)
        if m: names.append(m.group(1))
        m = re.match(r"([A-Za-z_]\w*):", line)
        if m and not m.group(1).startswith(".L"): names.append(m.group(1))
    return names


def note_name(rel):
    parts = rel.split("/")
    if parts[0] == "core":
        parts = parts[1:]
        if parts[0] == "arch":
            parts = parts[1:]
    return "-".join(parts) + ".md"


def find_note(name):
    for d, _, fs in os.walk(VAULT):
        if name in fs: return os.path.join(d, name)
    return None


def sources(args):
    if args: return args
    out = []
    for top in ("core", "include", "libsot", "rt", "root"):
        for d, _, fs in os.walk(os.path.join(ROOT, top)):
            for f in sorted(fs):
                if f.endswith((".c", ".h", ".S")):
                    out.append(os.path.relpath(os.path.join(d, f), ROOT))
    return sorted(out)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    total = missing_total = 0
    for rel in sources(args):
        p = os.path.join(ROOT, rel)
        fns = sorted(set(asm_functions(p) if rel.endswith(".S") else c_functions(p)))
        if "--list" in sys.argv:
            print(rel, len(fns), " ".join(fns)); continue
        note = find_note(note_name(rel))
        text = open(note).read() if note else ""
        miss = [f for f in fns if "### `%s`" % f not in text]
        total += len(fns); missing_total += len(miss) if note else len(fns)
        status = "NO NOTE" if not note else ("ok" if not miss else "MISSING %d" % len(miss))
        print("%-45s %4d functions  %s %s" % (rel, len(fns), status, (" ".join(miss) if note and miss else "")))
    if "--list" not in sys.argv:
        print("TOTAL %d functions, %d without a section" % (total, missing_total))
        sys.exit(1 if missing_total else 0)


main()
