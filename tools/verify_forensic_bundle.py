#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprueba, fuera de sotOs, un paquete forense de sotTrace (`trace export` en sotsh).

    verify_forensic_bundle.py --key <clave> [--jsonl <salida>] <entrada>...

La entrada es el registro del puerto serie (o cualquier texto que tenga los renglones
`sotfs: traza {...}` y el `sotfs: traza-firma {...}` del final). `--key` es la clave pública de
sotfs: 64 dígitos hexadecimales, o la cabecera sotfs_pk.h que genera el build. Con `--jsonl` deja
el paquete limpio, un objeto JSON por renglón y la firma al final, para guardarlo.

Qué comprueba, en este orden:

  1. La firma Ed25519 de sotfs sobre la cantidad de registros, la posición del primero, la
     generación y la raíz Merkle de sotDB de donde salieron, y el SHA-256 de los registros tal
     como están guardados (core/ipc_contracts/include/sot/fs_ctl.h dice el formato exacto).
  2. Que estén todos los registros que la firma dice, en posiciones seguidas.
  3. La cadena de cada arranque: el hash de cada registro sale del anterior, de su número, de su
     fuente y de su evento (sot/trace.h). Sacar, cambiar o reordenar uno la rompe.
  4. Que los campos legibles de cada renglón digan lo mismo que el evento crudo.

Qué NO puede decir: que el registro esté completo (quien controla sot_trace puede no anotar), ni
cuándo pasó cada cosa (no hay hora), ni que el disco no haya vuelto a un estado anterior: para eso
hay que comparar la generación y la raíz con las de un paquete que uno ya haya visto. Si el paquete
no empieza en el primer registro de un arranque, la cadena se comprueba desde el primero que trae.

No comparte código con sotOs: el formato está escrito acá de nuevo, y Ed25519 es el de
verify_evidence.py (RFC 8032). Sale con 0 si el paquete vale, con 1 si no, con 2 si no encontró uno.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_evidence import read_key, signature_ok

DOMAIN = b'sotOs Clementina: paquete forense de sotTrace v1\0'
SOURCES = ('gate', 'shadow', 'z_core', 'orch')
NO_SLOT = 0xff
PROFILE = 10            # el cambio de perfil de la frontera no es de ningún slot, traiga lo que traiga


# Cómo empieza el renglón de otro: el nombre de un proceso y dos puntos, el monitor de Microkit, o
# un aviso del kernel de depuración (que empieza con una secuencia de escape de color).
INTRUDER = re.compile(r'[a-z_0-9]+: |MON\||\x1b\[')


def mended(text):
    """Los renglones del paquete, enteros. El serie lo comparten todos los procesos del sistema:
    un renglón largo puede venir partido por el de otro, y su resto sigue en el renglón siguiente
    que no empieza como el de nadie. Esto vuelve a juntar esos dos pedazos; no inventa texto."""
    rows = text.replace('\r', '').split('\n')
    out = []
    for i, row in enumerate(rows):
        at = row.find('sotfs: traza')
        if at < 0:
            continue
        row = row[at:]
        if not row.endswith('}'):
            cut = INTRUDER.search(row, len('sotfs: traza'))
            head = row[:cut.start()] if cut else row
            rest = next((r for r in rows[i + 1:i + 8] if r.endswith('}') and not INTRUDER.match(r)), '')
            row = head + rest
        out.append(row)
    return out


def parse(text):
    """(registros, firma): los objetos JSON de cada renglón del paquete más nuevo del texto."""
    records, seal = [], None
    for row in mended(text):
        kind, _, body = row.partition(' {')
        try:
            obj = json.loads('{' + body)
        except ValueError:
            continue
        if kind == 'sotfs: traza-firma':
            seal = (obj, list(records))
            records = []
        elif kind == 'sotfs: traza':
            records.append(obj)
    return (seal[1], seal[0]) if seal else ([], None)


def stored(rec):
    """Los 112 bytes del registro como están en sotDB (sot_trace_rec_t)."""
    return struct.pack('<QB3xI', rec['seq'], rec['src'], rec['montaje']) + bytes.fromhex(rec['ev']) + bytes.fromhex(rec['cadena'])


def chain(previous, rec):
    return hashlib.sha256(previous + struct.pack('<QB', rec['seq'], rec['src']) + bytes.fromhex(rec['ev'])).digest()


def judge(records, seal, public):
    """Lista de problemas; vacía si el paquete vale. Y lo que hay para contar de él."""
    bad = []
    try:
        count, first, last = seal['registros'], seal['desde'], seal['hasta']
        body = b''.join(struct.pack('<Q', r['pos']) + stored(r) for r in records)
        message = (DOMAIN + struct.pack('<QQQ', count, first, seal['generacion']) + bytes.fromhex(seal['raiz'])
                   + hashlib.sha256(body).digest())
        if not signature_ok(public, message, bytes.fromhex(seal['firma'])):
            bad.append('la firma no vale para estos registros: no los firmó esa clave, o alguno cambió')
        if hashlib.sha256(body).hexdigest() != seal['sha256']:
            bad.append('el SHA-256 de los registros no es el que dice el renglón de la firma')
        if [r['pos'] for r in records] != list(range(first, last + 1)) or len(records) != count:
            bad.append('faltan o sobran registros: la firma dice %d, de %d a %d, y hay %d' % (count, first, last, len(records)))
        previous, checked = {}, 0
        for r in records:
            ev = bytes.fromhex(r['ev'])
            kind, slot = ev[8], ev[9]
            if len(ev) != 64 or not 0 <= r['src'] < len(SOURCES):
                bad.append('registro %d: mal formado' % r['pos'])
                continue
            if r['fuente'] != SOURCES[r['src']] or r['slot'] != (-1 if slot == NO_SLOT or kind == PROFILE else slot):
                bad.append('registro %d: lo que dice el renglón no es lo que dice el evento' % r['pos'])
            before = previous.get(r['montaje'])
            if before is None and r['seq'] == 1:
                before = (0, bytes(32))
            if before is not None:
                if r['seq'] != before[0] + 1:
                    bad.append('registro %d: en el arranque %d falta el número %d' % (r['pos'], r['montaje'], before[0] + 1))
                elif chain(before[1], r).hex() != r['cadena']:
                    bad.append('registro %d: la cadena no cierra: ese registro o el anterior no son los originales' % r['pos'])
                else:
                    checked += 1
            previous[r['montaje']] = (r['seq'], bytes.fromhex(r['cadena']))
    except (KeyError, ValueError, TypeError, struct.error) as e:
        return ['el paquete no tiene la forma esperada: %r' % (e,)], {}
    lost = sum(struct.unpack_from('<I', bytes.fromhex(r['ev']), 24)[0] for r in records if bytes.fromhex(r['ev'])[8] == 63)
    return bad, {'registros': len(records), 'encadenados': checked, 'arranques': len({r['montaje'] for r in records}), 'perdidos': lost}


def main():
    parser = argparse.ArgumentParser(description='Comprueba un paquete forense de sotTrace.')
    parser.add_argument('--key', required=True, help='clave publica de sotfs: 64 digitos hexadecimales, o sotfs_pk.h')
    parser.add_argument('--jsonl', help='donde dejar el paquete limpio')
    parser.add_argument('inputs', nargs='+')
    args = parser.parse_args()
    public = read_key(args.key)
    text = ''.join(open(p, encoding='utf-8', errors='replace').read() for p in args.inputs)
    records, seal = parse(text)
    if seal is None:
        print('no hay ningun paquete forense de sotTrace en la entrada')
        return 2
    bad, facts = judge(records, seal, public)
    if args.jsonl:
        with open(args.jsonl, 'w', encoding='utf-8') as f:
            for r in records + [seal]:
                f.write(json.dumps(r, sort_keys=True) + '\n')
    for problem in bad:
        print('NO VALE: ' + problem)
    if bad:
        return 1
    print('paquete forense: vale. %d registros (posiciones %d a %d) de %d arranque(s), %d encadenados con el anterior%s'
          % (facts['registros'], seal['desde'], seal['hasta'], facts['arranques'], facts['encadenados'],
             ', %d eventos perdidos declarados' % facts['perdidos'] if facts['perdidos'] else ''))
    print('firmado por sotfs con su clave %s sobre la generacion %d de sotDB, raiz %s' % (seal.get('clave', '?'), seal['generacion'], seal['raiz']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
