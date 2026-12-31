#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El lector independiente de sotDB (tests/sotfs_image.py) contra una base que escribió el motor.

tests/host/store_test.c arma en memoria una base con historia (cien `.mrepro`,
blobs reemplazados, un árbol de más de un nivel y una cadena de libres) con el
mismo motor y el mismo store.c del PD, y la vuelca a un archivo. Acá se la lee
con la otra implementación del formato, la de Python, que no comparte código
con el motor:

  - las dos tienen que coincidir en generación, cantidad de claves y raíz;
  - el lector tiene que encontrar los artefactos, con sus claves y su troceo;
  - el superbloque anterior también tiene que llevar a una generación entera;
  - y un bit cambiado en CADA página del árbol, o en el superbloque vigente,
    tiene que hacer que el lector la rechace. Es el control: sin esto, que el
    lector "verifique" una imagen de QEMU no diría nada.

uso: tests/sotdb_image_check.py
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import sotfs_image

WORK = os.path.join(board.BUILD, 'test')
DUMP = os.path.join(WORK, 'sotdb_history.zone')
results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def rejected(zone):
    """¿El lector rechaza esta zona?"""
    try:
        sotfs_image.Db(zone, sotfs_image.db_superblocks(zone)[0])
    except (sotfs_image.DbError, IndexError):
        return True
    return False


def main():
    os.makedirs(WORK, exist_ok=True)
    said = subprocess.run([os.path.join(board.BUILD, 'host', 'store_test'), '--dump', DUMP], capture_output=True, text=True)
    m = re.search(r'generacion=(\d+) claves=(\d+) paginas=(\d+) niveles=(\d+) mrepro=(\d+) blobs=(\d+) raiz=([0-9a-f]{64})', said.stdout)
    check('el motor armo la base de prueba y la verifico', said.returncode == 0 and m, said.stdout + said.stderr)
    if not m:
        return 1
    gen, keys, pages, height, mrepro, blobs = (int(x) for x in m.groups()[:6])
    with open(DUMP, 'rb') as f:
        zone = f.read()
    supers = sotfs_image.db_superblocks(zone)
    db = sotfs_image.Db(zone, supers[0])
    check('el lector independiente encuentra la misma generacion, las mismas claves y la misma raiz que el motor',
          (db.gen, len(db.items), db.root.hex(), db.height, db.sb['page_count']) == (gen, keys, m.group(7), height, pages),
          (db.gen, len(db.items), db.root.hex(), db.height))
    check('el arbol tiene mas de un nivel y hay cadena de libres: no es el caso trivial',
          height >= 2 and len(db.tree_pages) > 10 and db.chain_pages and db.free_pages,
          (height, len(db.tree_pages), len(db.chain_pages), len(db.free_pages)))
    found = db.mrepros()
    check('los .mrepro estan bajo mrepro/<secuencia>, de 1 a n, y el contador dice el siguiente',
          len(found) == mrepro == 100 and all(a[:10] == b'MRP-PRUEBA' and a[10] == seq - 1 for seq, a in found), len(found))
    content = db.blobs()
    check('los blobs se rearman desde sus trozos y su SHA-256 es el del manifiesto; no hay trozos sueltos del blob reemplazado',
          len(content) == blobs == 2 and len(content['imagen']) == 3000 and len(content['nota']) == 300, {k: len(v) for k, v in content.items()})
    older = sotfs_image.Db(zone, supers[1]) if len(supers) == 2 else None
    check('el superbloque anterior lleva a la generacion anterior, entera', older and older.gen == gen - 1 and older.root != db.root)

    print('control: un bit cambiado en cada pagina')
    missed, harmless = [], 0
    for page in range(pages):
        damaged = bytearray(zone)
        damaged[page * sotfs_image.PAGE + (page * 977 + 41) % sotfs_image.PAGE] ^= 0x10
        refused = rejected(bytes(damaged))
        if page in db.tree_pages or page in db.chain_pages:
            missed += [] if refused else [page]
        elif page == gen % 2:
            still = sotfs_image.db_superblocks(bytes(damaged))
            missed += [] if len(still) == 1 and still[0]['gen'] == gen - 1 else [page]
        else:
            missed += [page] if refused else []
            harmless += 1
    check('en cada una de las %d paginas del arbol y de la cadena de libres, el lector la rechaza' % len(db.tree_pages | db.chain_pages),
          not missed, missed)
    check('en el superbloque vigente, lo descarta y queda el anterior; en las %d paginas que nadie apunta, no cambia nada' % harmless,
          not missed and harmless > 0, missed)
    failed = [n for n, ok in results if not ok]
    print('sotdb_image_check: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
