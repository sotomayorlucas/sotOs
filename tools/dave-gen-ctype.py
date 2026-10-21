#!/usr/bin/env python3
"""daVE · la tabla de CLASIFICACION de caracteres de ntdll (Latin-1) y la pagina de codigos ANSI 1252, como DATOS.

`isalpha`, `iswctype` y compania de ntdll devuelven las MASCARAS de `ctype.h` de Microsoft (C1_UPPER 0x1, C1_LOWER 0x2, C1_DIGIT 0x4, C1_SPACE 0x8, C1_PUNCT 0x10, C1_CNTRL 0x20, C1_BLANK 0x40, C1_XDIGIT 0x80,
C1_ALPHA 0x100) y no 0/1: el oraculo (string.c) las compara bit a bit para los 256 caracteres.  Antes daVE solo sabia ASCII, devolvia `ALPHA` donde NT devuelve `LOWER|UPPER`, y no clasificaba nada de Latin-1.

De donde sale el dato: se DERIVA de las categorias de Unicode (Python `unicodedata`) —una letra mayuscula es `UPPER|ALPHA`, un signo de puntuacion o simbolo es `PUNCT`, un control es `CNTRL`—, mas las ONCE excepciones
que NT tiene respecto de Unicode para Latin-1 (U+0085 es solo control; U+00AA y U+00BA —ordinales—, U+00AD, U+00B5 —micro—, U+00BC..00BE —fracciones— son `PUNCT`; U+00B2, U+00B3 y U+00B9 —exponentes— son
`PUNCT|DIGIT`).  El generador compara el resultado con la tabla del oraculo de Wine (`wctypes[256]` en dlls/ntdll/tests/string.c): si difiere en UN valor, no genera nada.

Y la pagina de codigos: la ANSI de un Windows en ingles/español es Windows-1252, no Latin-1: los bytes 0x80..0x9F son `€ ‚ ƒ „ … † ‡ ˆ ‰ Š ‹ Œ Ž ‘ ’ “ ” • – — ˜ ™ š › œ ž Ÿ`, no controles C1.  Sale del codec `cp1252` de Python, con los
cinco bytes que Windows deja como controles (0x81, 0x8D, 0x8F, 0x90, 0x9D) mapeados a si mismos.

Usage:  tools/dave-gen-ctype.py        (escribe dave/nt/native/ctype_nt.h)
"""
import os, re, unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "dave", "nt", "native", "ctype_nt.h")
WINE = os.path.join(HERE, "..", "external", "wine-tests", "dlls", "ntdll", "tests", "string.c")

UPPER, LOWER, DIGIT, SPACE, PUNCT, CNTRL, BLANK, XDIGIT, ALPHA = 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100

# las once que NT no deriva de la categoria de Unicode
EXC = {0x85: CNTRL, 0xAA: PUNCT, 0xAD: PUNCT, 0xB2: PUNCT | DIGIT, 0xB3: PUNCT | DIGIT, 0xB5: PUNCT, 0xB9: PUNCT | DIGIT,
       0xBA: PUNCT, 0xBC: PUNCT, 0xBD: PUNCT, 0xBE: PUNCT}


def derive(c):
    if c in EXC:
        return EXC[c]
    ch = chr(c)
    cat = unicodedata.category(ch)
    t = 0
    if cat == "Lu": t |= UPPER | ALPHA
    elif cat == "Ll": t |= LOWER | ALPHA
    elif cat in ("Lo", "Lm", "Lt"): t |= ALPHA
    if cat == "Nd" and c < 0x80: t |= DIGIT
    if cat[0] in "PS": t |= PUNCT
    if cat == "Cc": t |= CNTRL
    if c in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0): t |= SPACE
    if c in (0x09, 0x20, 0xA0): t |= BLANK
    if c < 0x80 and ch in "0123456789abcdefABCDEF": t |= XDIGIT
    return t


wct = [derive(c) for c in range(256)]
wct[0x09] = CNTRL | SPACE | BLANK            # el TAB lleva BLANK en la tabla ancha (y NO en la de `is*`: ver ntdll_native.c)

# el oraculo de Wine es el testigo
src = open(WINE, encoding="utf-8", errors="replace").read()
i = src.index("static const unsigned short wctypes[256]")
j = src.index("};", i)
ref = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{4})", src[i:j])]
assert len(ref) == 256, len(ref)
bad = [(hex(c), hex(wct[c]), hex(ref[c])) for c in range(256) if wct[c] != ref[c]]
assert not bad, f"la tabla derivada difiere de la del oraculo en {len(bad)} caracteres: {bad[:10]}"

cp = []
for b in range(0x80, 0xA0):
    try:
        cp.append(ord(bytes([b]).decode("cp1252")))
    except UnicodeDecodeError:
        cp.append(b)
assert cp[0] == 0x20AC and cp[0x1F] == 0x178 and cp[0x01] == 0x81

def rows(vals, per, width):
    return "\n".join("    " + ", ".join(f"0x{v:0{width}X}" for v in vals[k:k + per]) + "," for k in range(0, len(vals), per))

open(OUT, "w").write(f"""/* GENERADO por tools/dave-gen-ctype.py · NO se edita.
 *
 * `dn_wctype[c]` · las mascaras C1_* de ctype.h para los 256 primeros caracteres (identica a la tabla `wctypes` del oraculo de Wine;
 * el generador lo comprueba).  `dn_cp1252[b - 0x80]` · el Unicode de los bytes 0x80..0x9F de Windows-1252. */
#ifndef DAVE_CTYPE_NT_H
#define DAVE_CTYPE_NT_H

static const unsigned short dn_wctype[256] = {{
{rows(wct, 8, 4)}
}};

static const unsigned short dn_cp1252[32] = {{
{rows(cp, 8, 4)}
}};

#endif /* DAVE_CTYPE_NT_H */
""")
print(f"OK · {OUT} · 256 mascaras (identicas a las del oraculo) · cp1252 de {len(cp)} bytes")
