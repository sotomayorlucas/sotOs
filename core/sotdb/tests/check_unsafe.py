#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Dónde hay `unsafe` en sotDB, contado.

El README afirma tres cosas y esto las comprueba contra el árbol, para que el
número escrito no se quede viejo:

  - el motor (`src/`) no tiene `unsafe` y lo prohíbe (`#![forbid(unsafe_code)]`);
  - del borde con C (`ffi/`), `api.rs` tampoco, y también lo prohíbe;
  - todo el `unsafe` de sotDB está en `ffi/raw.rs`, en exactamente UNSAFE_BLOCKS
    bloques, cada uno con su comentario `SAFETY` en la línea de arriba.

No es un análisis del lenguaje: cuenta texto fuera de comentarios. Alcanza
porque el compilador ya rechaza `unsafe` donde está prohibido; esto agrega que
el único archivo donde está permitido no crezca sin que alguien cambie el número.

uso: core/sotdb/tests/check_unsafe.py
"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNSAFE_BLOCKS = 8


def code_of(path):
    """Las líneas de un fuente sin sus comentarios de línea."""
    with open(path, encoding='utf-8') as f:
        return [re.sub(r'//.*', '', line) for line in f.read().split('\n')]


def main():
    problems = []
    safe = sorted(glob.glob(os.path.join(HERE, 'src', '*.rs'))) + [os.path.join(HERE, 'ffi', 'api.rs')]
    for path in safe:
        for number, line in enumerate(code_of(path), 1):
            if re.search(r'\bunsafe\b', line):
                problems.append('%s:%d: `unsafe` donde no puede haber' % (os.path.relpath(path, HERE), number))
    with open(os.path.join(HERE, 'src', 'lib.rs'), encoding='utf-8') as f:
        if '#![forbid(unsafe_code)]' not in f.read():
            problems.append('src/lib.rs ya no prohibe unsafe_code')
    with open(os.path.join(HERE, 'ffi', 'sotdb_ffi.rs'), encoding='utf-8') as f:
        root = f.read()
    if '#[forbid(unsafe_code)]\nmod api;' not in root or '#![deny(unsafe_code)]' not in root:
        problems.append('ffi/sotdb_ffi.rs ya no prohibe unsafe_code fuera de raw.rs')
    raw = os.path.join(HERE, 'ffi', 'raw.rs')
    with open(raw, encoding='utf-8') as f:
        full = f.read().split('\n')
    code = code_of(raw)
    blocks = [number for number, line in enumerate(code, 1) if re.search(r'\bunsafe\s*\{', line)]
    if len(blocks) != UNSAFE_BLOCKS:
        problems.append('ffi/raw.rs tiene %d bloques unsafe y la documentacion dice %d' % (len(blocks), UNSAFE_BLOCKS))
    for number in blocks:
        above = [line.strip() for line in full[max(0, number - 5):number - 1]]
        if not any(line.startswith('// SAFETY:') for line in above):
            problems.append('ffi/raw.rs:%d: bloque unsafe sin su comentario SAFETY' % number)
    for problem in problems:
        print('check_unsafe: ' + problem)
    if not problems:
        print('check_unsafe: ok, %d bloques unsafe, todos en ffi/raw.rs (%d lineas) y con su SAFETY; ninguno en src/ ni en ffi/api.rs'
              % (UNSAFE_BLOCKS, len(full)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
