#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Todos los enlaces internos de la documentación resuelven dentro del árbol.

Revisa cada archivo .md propio: enlaces e imágenes de Markdown con destino
relativo tienen que apuntar a un archivo o directorio que exista. También
rechaza rutas que salen del repositorio (`../` por encima de la raíz) y rutas
absolutas del sistema de archivos, que es como se cuelan las referencias a
carpetas hermanas de la máquina de quien escribió.

No sigue enlaces http(s) ni anclas (#seccion).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP = ('third_party/_cache', 'build', 'mercury/langsec/out', '.git')
LINK = re.compile(r'!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')


def markdown_files():
    for p in sorted(ROOT.rglob('*.md')):
        rel = p.relative_to(ROOT).as_posix()
        if not rel.startswith(SKIP):
            yield p


def main():
    bad, checked = [], 0
    for md in markdown_files():
        text = md.read_text(encoding='utf-8')
        text = re.sub(r'```.*?```', '', text, flags=re.S)        # los bloques de código no son enlaces
        for target in LINK.findall(text):
            if re.match(r'^(https?:|mailto:|#)', target):
                continue
            checked += 1
            path = target.split('#', 1)[0]
            where = md.relative_to(ROOT).as_posix()
            if path.startswith('/'):
                bad.append(f'{where}: ruta absoluta: {target}')
                continue
            dest = (md.parent / path).resolve()
            if ROOT not in dest.parents and dest != ROOT:
                bad.append(f'{where}: sale del repositorio: {target}')
            elif not dest.exists():
                bad.append(f'{where}: no existe: {target}')
    for b in bad:
        print('FALLA', b)
    print(f'check_links: {checked} enlaces internos en {len(list(markdown_files()))} archivos, {len(bad)} rotos')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
