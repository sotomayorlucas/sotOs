#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Convierte un archivo de texto en una cabecera C con una cadena constante.

uso: txt2c.py <entrada> <salida.h> <nombre>

Lo usa el build para meter userland/wayland_bridge/keymap.xkb en el puente sin
copiarlo a mano: la fuente sigue siendo el .xkb, que también leen las pruebas.
"""
import sys

src, out, name = sys.argv[1:4]
with open(src, 'rb') as f:
    data = f.read()
with open(out, 'w') as f:
    f.write('/* Generado por tools/txt2c.py desde %s. No editar. */\n#pragma once\n' % src)
    f.write('static const char %s[] =\n' % name)
    for line in data.splitlines(keepends=True):         # byte por byte: ni un salto de más
        text = ''.join(chr(c) if 32 <= c < 127 and c not in (34, 92) else '\\%03o' % c for c in line)
        f.write('    "%s"\n' % text)
    f.write('    "";\n')
