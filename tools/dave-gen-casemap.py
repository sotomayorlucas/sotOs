#!/usr/bin/env python3
"""daVE · la tabla de MAYUSCULAS Y MINUSCULAS de Unicode que usa el ntdll de NT, como DATO.

Por que existe: `RtlUpcaseUnicodeChar` y `RtlDowncaseUnicodeChar` de daVE solo sabian ASCII y la mitad de Latin-1.  Lo dijo el propio arbol: «es un DATO, no un algoritmo».  Sin la tabla, `string.c` y `rtlstr.c`
de la suite de Wine quedaron AFUERA de la corrida (1,2 millones de lineas de fallo cada uno), y todo lo que compara nombres de NT sin distinguir mayusculas (archivos, claves del registro, objetos con
nombre, mutex) se equivocaba fuera de ASCII.

Que es la tabla: el formato de `l_intl.nls` (el que lee `RtlInitNlsTables`).  Un arreglo de `USHORT`: [0] = version, [1] = desplazamiento de la tabla de MINUSCULAS, y desde [2] la de MAYUSCULAS; cada una
es de TRES niveles y devuelve un DELTA que se suma al caracter:

    mapeado = ch + t[ t[ t[ch >> 8] + ((ch >> 4) & 15) ] + (ch & 15) ]        (mod 65536)

con los indices relativos al comienzo de cada tabla.  Por eso la funcion en C son dos lineas y el dato es un arreglo que se pega tal cual.

De donde sale el dato: el `l_intl.nls` de Wine (el que genera su `tools/make_unicode` a partir de los datos de Unicode, con las excepciones que NT tiene respecto de Unicode puro: 54 caracteres, entre ellos
U+00B5, U+0131, U+017F, U+03C2 y los digrafos con titulo como U+01C5, que NT NO mapea).  Un `l_intl.nls` de Windows tiene el MISMO formato: pasarlo como argumento regenera la tabla con los datos de Windows,
y el resumen que imprime (cuantos caracteres mapea y en cuantos difiere de Unicode) es la comparacion.  Hasta tener ese archivo, el dato es el de Wine y el limite queda dicho en docs/dave-oracle.md.

Usage:  tools/dave-gen-casemap.py [ruta/a/l_intl.nls]       (por omision, el de Wine que hay en ~/.wine)
"""
import hashlib, os, struct, sys, unicodedata

SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.wine/drive_c/windows/system32/l_intl.nls")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dave", "nt", "native", "casemap.h")

raw = open(SRC, "rb").read()
assert len(raw) % 2 == 0, "el archivo no es un arreglo de USHORT"
t = struct.unpack("<%dH" % (len(raw) // 2), raw)
UP, LO = 2, 2 + t[1]


def cm(base, ch):
    tb = t[base:]
    return (ch + tb[tb[tb[ch >> 8] + ((ch >> 4) & 15)] + (ch & 15)]) & 0xFFFF


# Autocomprobaciones del dato: si el archivo no es lo que dice ser, no se genera nada.
assert len(t) > 1000 and t[0] == 1 and 0 < t[1] < len(t), f"cabecera inesperada: {t[:2]}"
for c in range(0x61, 0x7B):
    assert cm(UP, c) == c - 32 and cm(LO, c - 32) == c, "ASCII"
assert cm(UP, 0xE9) == 0xC9 and cm(UP, 0xFF) == 0x178 and cm(UP, 0x3B1) == 0x391 and cm(UP, 0x44F) == 0x42F, "Latin-1 / griego / cirilico"
assert cm(UP, 0xB5) == 0xB5 and cm(UP, 0x131) == 0x131 and cm(UP, 0x17F) == 0x17F, "excepciones de NT respecto de Unicode"
assert all(cm(UP, cm(UP, c)) == cm(UP, c) for c in range(65536)), "mayusculas no idempotente"
assert all(cm(UP, c) == c for c in range(0xD800, 0xE000)), "los sustitutos no se mapean"

n_up = sum(cm(UP, c) != c for c in range(65536))
n_lo = sum(cm(LO, c) != c for c in range(65536))
dif = []
for c in range(65536):
    if 0xD800 <= c < 0xE000:
        continue
    s = chr(c).upper()
    p = ord(s) if len(s) == 1 else c
    if p != cm(UP, c):
        dif.append(c)
sha = hashlib.sha256(raw).hexdigest()

rows = []
for i in range(0, len(t), 12):
    rows.append("    " + ", ".join(f"0x{v:04X}" for v in t[i:i + 12]) + ",")
open(OUT, "w").write(f"""/* GENERADO por tools/dave-gen-casemap.py · NO se edita.
 *
 * La tabla de mayusculas y minusculas de Unicode de NT, en el formato de `l_intl.nls`.
 *   fuente   : {os.path.basename(SRC)} · {len(raw)} bytes · sha256 {sha}
 *   mapeados : {n_up} a mayuscula · {n_lo} a minuscula
 *   difiere de Unicode puro (mapeo simple 1:1 de Python {unicodedata.unidata_version}): {len(dif)} caracteres que NT deja como estan
 * Los indices de cada tabla son relativos a su comienzo: la de mayusculas empieza en [2] y la de minusculas
 * en [2 + dn_casetable[1]].  Ver el comentario del generador para la formula de tres niveles. */
#ifndef DAVE_CASEMAP_H
#define DAVE_CASEMAP_H

#define DN_CASETABLE_N  {len(t)}u
static const unsigned short dn_casetable[DN_CASETABLE_N] = {{
{chr(10).join(rows)}
}};

#endif /* DAVE_CASEMAP_H */
""")
print(f"OK · {OUT} · {len(t)} palabras · mayusculas {n_up} · minusculas {n_lo} · difiere de Unicode: {len(dif)} · sha256 {sha[:16]}…")
