#!/usr/bin/env bash
# ── EL TAMAÑO DECLARADO Y EL SERVIDO SON EL MISMO NUMERO ───────────────────
#
# Cada señuelo esta en dos lugares por necesidad: su CONTENIDO vive en la tabla
# estatica (para que se sirva como cualquier otro archivo) y su `size` vive en
# la persona (para que sea un hecho declarado, validable).  Dos numeros a mano
# en dos archivos distintos se separan siempre; este test los vuelve a calcular
# desde la fuente y falla si dejaron de coincidir.
#
# Tambien exige que TODO señuelo declarado este efectivamente servido: un
# señuelo que nadie sirve da ENOENT, nadie lo toca, y el centinela no anota
# nada — que es exactamente lo que pasaba antes de que existiera este test.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

python3 - <<'PY'
import re, sys, glob

src = open('src/lucas/backends_static.c').read()

def blob_len(name):
    """largo real de un literal de cadena C partido en varias lineas"""
    m = re.search(r'static const char %s\[\] =\n(.*?);\n' % re.escape(name), src, re.S)
    if not m: return None
    total = 0
    for lit in re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1)):
        total += len(lit.encode().decode('unicode_escape'))
    return total

# ruta servida → nombre del blob
served = {}
for path, sym in re.findall(r'ENTRY\("([^"]+)",\s*\n?\s*([A-Za-z_][A-Za-z0-9_]*),', src):
    served[path] = sym

bad = 0
for toml in sorted(glob.glob('persona/*.toml')):
    t = open(toml).read()
    for blk in t.split('[[decoys]]')[1:]:
        blk = blk.split('[[')[0]
        path = re.search(r'path\s*=\s*"([^"]+)"', blk).group(1)
        size = int(re.search(r'size\s*=\s*(\d+)', blk).group(1))
        if path not in served:
            print("FAIL %s · señuelo declarado y NO servido: %s" % (toml, path)); bad = 1; continue
        n = blob_len(served[path])
        if n is None:
            print("FAIL %s · %s apunta a %s, que no es un blob" % (toml, path, served[path])); bad = 1; continue
        if n != size:
            print("FAIL %s · %s declara size=%d y se sirven %d bytes" % (toml, path, size, n)); bad = 1
        else:
            print("ok   %s · %s · %d bytes" % (toml, path, n))
sys.exit(bad)
PY
rc=$?
[ $rc -eq 0 ] && echo "=== persona_decoys: PASS ===" || echo "=== persona_decoys: FAIL ==="
exit $rc
