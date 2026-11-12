#!/usr/bin/env python3
r"""daVE · la tabla de NOMBRES DE NT que midio Windows, como cabecera de C para la prueba unitaria.

`test_nt_names` de `path.c` (Wine) abre sesenta y un nombres —con y sin directorio raiz— y anota lo que Windows contesta a cada uno: `\??\C:\\windows` es
exito, `C:\windows` es OBJECT_PATH_SYNTAX_BAD, `kernel32.dll\` es OBJECT_NAME_INVALID, `\??\C:/` es OBJECT_NAME_NOT_FOUND… No es una segunda
implementacion: es una MEDICION, y por eso se usa de oraculo del host (el gate de la VM la corre por su cuenta, pero tarda veinte minutos).

Genera `{ raiz, nombre, esperado, alternativo }` con los STATUS como numeros y las cadenas como literales de C (control con escape octal).

USO  tools/dave-nt-names-table.py [salida.h]       (por omision /tmp/dave_nt_names_table.h)
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "external", "wine-tests", "dlls", "ntdll", "tests", "path.c")
OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/dave_nt_names_table.h"
STATUS = {"STATUS_SUCCESS": 0x00000000, "STATUS_OBJECT_NAME_INVALID": 0xC0000033, "STATUS_OBJECT_PATH_NOT_FOUND": 0xC000003A,
          "STATUS_OBJECT_PATH_SYNTAX_BAD": 0xC000003B, "STATUS_OBJECT_NAME_NOT_FOUND": 0xC0000034, "STATUS_FILE_IS_A_DIRECTORY": 0xC00000BA,
          "STATUS_INVALID_PARAMETER": 0xC000000D}

with open(SRC, encoding="latin1") as f:
    src = f.read()
i0 = src.index("static void test_nt_names(void)")
blk = src[src.index("tests[] =", i0):src.index("unsigned int i;", i0)]
blk = blk[blk.index("{") + 1:blk.rindex("};")]


def unesc(lit):
    out, i = [], 0
    while i < len(lit):
        c = lit[i]
        if c == "\\" and i + 1 < len(lit):
            n = lit[i + 1]
            if n in "\\\"'":
                out.append(n); i += 2; continue
            if n in "01234567":
                j = i + 1
                while j < len(lit) and j < i + 4 and lit[j] in "01234567":
                    j += 1
                out.append(chr(int(lit[i + 1:j], 8))); i = j; continue
            if n == "n": out.append("\n"); i += 2; continue
        out.append(c); i += 1
    return "".join(out)


rows = []
for m in re.finditer(r"\{\s*((?:NULL|L\"(?:[^\"\\]|\\.)*\"(?:\s*L\"(?:[^\"\\]|\\.)*\")*))\s*,\s*((?:NULL|L\"(?:[^\"\\]|\\.)*\"(?:\s*L\"(?:[^\"\\]|\\.)*\")*))\s*,\s*(STATUS_\w+)\s*(?:,\s*(STATUS_\w+))?\s*\}", blk):
    def val(t):
        t = t.strip()
        if t == "NULL":
            return None
        return "".join(unesc(x) for x in re.findall(r'L"((?:[^"\\]|\\.)*)"', t))
    rows.append((val(m.group(1)), val(m.group(2)), STATUS[m.group(3)], STATUS[m.group(4)] if m.group(4) else 0xFFFFFFFF))


def clit(s):
    if s is None:
        return "NULL"
    o = []
    for ch in s:
        b = ord(ch)
        if ch == "\\": o.append("\\\\")
        elif ch == '"': o.append('\\"')
        elif b < 32 or b > 126: o.append("\\%03o" % b)
        else: o.append(ch)
    return '"' + "".join(o) + '"'


n_src = len(re.findall(r"STATUS_\w+", blk))
with open(OUT, "w") as f:
    f.write("/* GENERADO por tools/dave-nt-names-table.py de path.c (Wine) · %d filas · NO se edita. */\n" % len(rows))
    f.write("static const struct { const char *root, *name; uint32_t expect, broken; } NT_NAMES[] = {\n")
    for r in rows:
        f.write("    { %s, %s, 0x%08Xu, 0x%08Xu },\n" % (clit(r[0]), clit(r[1]), r[2], r[3]))
    f.write("};\n")
print("OK · %s · %d filas (de %d STATUS en el bloque)" % (OUT, len(rows), n_src))
