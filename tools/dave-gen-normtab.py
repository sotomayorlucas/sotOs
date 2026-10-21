#!/usr/bin/env python3
"""Genera dave/nt/native/normtab.h · las tablas de normalizacion Unicode del ntdll sintetizado.

Uso: python3 tools/dave-gen-normtab.py > dave/nt/native/normtab.h

Wine normaliza con normnfc/normnfd/normnfkc/normnfkd/normidna.nls (tablas de todo Unicode); la caja no las tiene.  Esto cubre lo que
un programa de escritorio en es-MX encuentra: las descomposiciones CANONICAS de una sola pareja de los bloques latinos (A0-24F), griego,
cirilico y el latino/griego extendido (1E00-1FFF); las de COMPATIBILIDAD de hasta tres caracteres de esos bloques mas puntuacion,
numeros, letras en circulo, ligaduras y anchos completos; las exclusiones de composicion; y las clases combinantes de los bloques de
marcas.  Hangul se descompone y compone por aritmetica (no necesita tabla).  Lo que queda fuera se trata como estable (clase 0, sin
descomposicion): correcto para casi todo texto, NO para escrituras con marcas fuera de estos bloques (indicas, vietnamita apilado).
"""
import sys, unicodedata as u

RANGES = [(0xA0, 0x250), (0x370, 0x500), (0x1E00, 0x2000), (0x2000, 0x2100), (0x2150, 0x2190), (0x2460, 0x24F0),
          (0x3000, 0x3001), (0xFB00, 0xFB07), (0xFF01, 0xFF5F)]
MARKS = list(range(0x300, 0x370)) + list(range(0x483, 0x488)) + list(range(0x1DC0, 0x1E00)) + list(range(0x20D0, 0x20F1)) + [0x3099, 0x309A]

canon, compat = [], []
for a, b in RANGES:
    for cp in range(a, b):
        d = u.decomposition(chr(cp))
        if not d:
            continue
        if d.startswith('<'):
            parts = [int(x, 16) for x in d.split()[1:]]
            if len(parts) <= 3 and all(p < 0x10000 for p in parts):
                compat.append((cp, parts + [0] * (3 - len(parts))))
        else:
            parts = [int(x, 16) for x in d.split()]
            if len(parts) <= 2:
                canon.append((cp, parts + [0] * (2 - len(parts))))
excl = [cp for cp, p in canon if p[1] == 0 or u.normalize('NFC', chr(cp)) != chr(cp)]
ccc = [(cp, u.combining(chr(cp))) for cp in MARKS if u.combining(chr(cp))]

def rows(items, per):
    for i in range(0, len(items), per):
        print('    ' + ' '.join(items[i:i + per]))

print('/* GENERADO por tools/dave-gen-normtab.py (Unicode %s) · no editar a mano. */' % u.unidata_version)
print('#ifndef DAVE_NT_NATIVE_NORMTAB_H\n#define DAVE_NT_NATIVE_NORMTAB_H')
print('/* { compuesto, base, marca } · ordenada por compuesto; marca 0 = singleton */')
print('static const u16 DN_NCANON[][3] = {'); rows(['{0x%04X,0x%04X,0x%04X},' % (c, *p) for c, p in canon], 6); print('};')
print('/* { caracter, hasta tres de compatibilidad } · ordenada */')
print('static const u16 DN_NCOMPAT[][4] = {'); rows(['{0x%04X,0x%04X,0x%04X,0x%04X},' % (c, *p) for c, p in compat], 5); print('};')
print('/* compuestos que NFC no recompone · ordenada */')
print('static const u16 DN_NEXCL[] = {'); rows(['0x%04X,' % c for c in excl], 12); print('};')
print('/* { marca, clase combinante } · ordenada */')
print('static const u16 DN_NCCC[][2] = {'); rows(['{0x%04X,%d},' % c for c in ccc], 8); print('};')
print('#endif')
