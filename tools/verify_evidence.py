#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprueba, fuera de sotOs, los paquetes de evidencia que firma sotfs.

    verify_evidence.py --key <clave> [--seen <archivo>] <entrada>...

La entrada es lo que se tenga a mano: el registro del puerto serie, el texto que
mostró `fs export`, o el paquete en crudo. `--key` es la clave pública de sotfs:
64 dígitos hexadecimales, o la cabecera sotfs_pk.h que genera el build.

`--seen` es la memoria de quien verifica, y es lo que vuelve útil al contador:
ahí quedan el número y el SHA-256 del último paquete aceptado. Sin ella se puede
decir quién firmó un paquete, pero no si a la máquina le devolvieron un disco
viejo. Con ella:

  - un número ya visto con otro contenido, o menor que el último, es un RETROCESO;
  - el número que sigue tiene que encadenar con el último que se vio;
  - si se saltea alguno se acepta y se dice cuáles faltan.

No comparte código con sotfs: Ed25519 está escrito acá según la RFC 8032, y la
forma del paquete según core/ipc_contracts/include/sot/export.h. Sale con 0 si
todos los paquetes valen, con 1 si alguno no, con 2 si no encontró ninguno.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys

MAGIC, DOMAIN = b'SOTEVD1\0', b'sotos/evidence/v1\0'
HEADER = struct.Struct('<8sQQQQ32s32s32sII')
MREPRO = struct.Struct('<IBBHQHHIII32s')        # sot_mrepro_t
MREPRO_MAGIC = 0x3150524D
SIGNATURE = 64

# ---- Ed25519, solo verificar (RFC 8032, sección 5.1) ----
P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def add(a, b):
    e, f = (a[1] - a[0]) * (b[1] - b[0]) % P, (a[1] + a[0]) * (b[1] + b[0]) % P
    c, d = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = f - e, d - c, d + c, f + e
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(n, point):
    total = (0, 1, 1, 0)
    while n:
        if n & 1:
            total = add(total, point)
        point = add(point, point)
        n >>= 1
    return total


def decode_point(raw):
    """El punto de esos 32 bytes, o None si no es ninguno."""
    y = int.from_bytes(raw, 'little')
    sign, y = y >> 255, y & (1 << 255) - 1
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - square) % P or (x == 0 and sign):
        return None
    x = P - x if x & 1 != sign else x
    return x, y, 1, x * y % P


BASE = decode_point((4 * pow(5, P - 2, P) % P).to_bytes(32, 'little'))


def signature_ok(public, message, signature):
    point, r, s = decode_point(public), decode_point(signature[:32]), int.from_bytes(signature[32:], 'little')
    if not point or not r or s >= ORDER:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), 'little') % ORDER
    left, right = times(s, BASE), add(r, times(k, point))
    return not ((left[0] * right[2] - right[0] * left[2]) % P or (left[1] * right[2] - right[1] * left[2]) % P)


# ---- encontrar los paquetes ----
SERIAL_LINE = re.compile(r'sotfs: paquete (\d+) (\d+)/(\d+) ([A-Za-z0-9+/=]+)')
TEXT_BLOCK = re.compile(r'(?:^[A-Za-z0-9+/=]{1,64}\s*?\n?)+', re.M)


def from_base64(text):
    try:
        raw = base64.b64decode(''.join(text.split()), validate=True)
    except ValueError:
        return None
    return raw if raw.startswith(MAGIC) else None


def packages_in(data):
    """Los paquetes que hay en esos bytes, en el orden en que aparecen."""
    if data.startswith(MAGIC):
        return [data]
    text = data.decode('utf-8', 'replace').replace('\r', '')
    found, parts = [], {}
    for number, index, total, piece in SERIAL_LINE.findall(text):
        if index == '1':
            parts[number] = []
        parts.setdefault(number, []).append(piece)
        if index == total and (raw := from_base64(''.join(parts.pop(number)))):
            found.append(raw)
    return found or [raw for block in TEXT_BLOCK.findall(text) if (raw := from_base64(block))]


# ---- juzgar uno ----
def judge(raw, public, seen):
    """(problema o None, avisos, resumen, lo que hay que recordar)."""
    if len(raw) < HEADER.size + SIGNATURE:
        return 'esta cortado', [], '', None
    magic, counter, generation, seq, count, root, previous, digest, length, zero = HEADER.unpack_from(raw)
    signed, signature = raw[:-SIGNATURE], raw[-SIGNATURE:]
    artifact = signed[HEADER.size:]
    if magic != MAGIC or zero or length != len(artifact):
        return 'no tiene la forma de un paquete', [], '', None
    if not signature_ok(public, DOMAIN + signed, signature):
        return 'la FIRMA no vale', [], '', None
    if hashlib.sha256(artifact).digest() != digest:
        return 'el SHA-256 del .mrepro no es el que dice la cabecera', [], '', None
    summary = 'paquete %d: mrepro %d de %d, generacion %d, raiz %s' % (counter, seq, count, generation, root.hex())
    if len(artifact) >= MREPRO.size and struct.unpack_from('<I', artifact)[0] == MREPRO_MAGIC:
        _, slot, _, conn, _, contract, twin, at, asked, _, grammar = MREPRO.unpack_from(artifact)
        summary += '\n  slot %d, contrato %s, veredicto %d en el byte %d, gemelo %d, entrada %s' % (
            slot, grammar.hex()[:16], contract, at, twin, artifact[MREPRO.size:MREPRO.size + asked].hex())
    mine = hashlib.sha256(signed).hexdigest()
    now = {'counter': counter, 'sha256': mine, 'generation': generation, 'mrepro_count': count}
    if not seen:
        return None, ['no hay ninguno anterior con que comparar: no se puede saber si el disco volvio atras'], summary, now
    if counter == seen['counter'] and mine == seen['sha256']:
        return None, ['es el mismo que ya se vio'], summary, seen
    if counter <= seen['counter']:
        return 'RETROCESO: ya se vio el paquete %d y este dice %d' % (seen['counter'], counter), [], summary, None
    if generation <= seen['generation'] or count < seen['mrepro_count']:
        return 'RETROCESO: el numero avanzo, pero sotDB esta en una generacion o con una cantidad anterior', [], summary, None
    if counter == seen['counter'] + 1:
        chained = previous.hex() == seen['sha256']
        return (None if chained else 'RETROCESO: no sigue al ultimo que se vio, sino a otro con el mismo numero'), [], summary, now
    missing = 'faltan los paquetes %d a %d: la cadena entre medio no se comprobo' % (seen['counter'] + 1, counter - 1)
    return None, [missing], summary, now


def read_key(text):
    if os.path.exists(text):
        with open(text, encoding='utf-8') as f:
            text = ''.join(re.findall(r'0x([0-9a-f]{2})', f.read().split('= {')[1].split('}')[0]))
    key = bytes.fromhex(text)
    if len(key) != 32:
        raise ValueError('una clave publica son 32 bytes')
    return key


def main():
    parser = argparse.ArgumentParser(description='Comprueba los paquetes de evidencia de sotfs.')
    parser.add_argument('--key', required=True, help='clave publica de sotfs: 64 digitos hexadecimales, o sotfs_pk.h')
    parser.add_argument('--seen', help='donde se recuerda el ultimo paquete aceptado')
    parser.add_argument('inputs', nargs='+')
    args = parser.parse_args()
    public, seen = read_key(args.key), None
    if args.seen and os.path.exists(args.seen):
        with open(args.seen, encoding='utf-8') as f:
            seen = json.load(f)
    total = bad = 0
    for path in args.inputs:
        with open(path, 'rb') as f:
            packages = packages_in(f.read())
        for raw in packages:
            total += 1
            problem, notes, summary, now = judge(raw, public, seen)
            print(('NO VALE: %s\n%s' % (problem, summary)).rstrip() if problem else 'vale: ' + summary)
            for note in notes:
                print('  aviso: ' + note)
            bad += problem is not None
            seen = now or seen
    if args.seen and seen and not bad:
        with open(args.seen, 'w', encoding='utf-8') as f:
            json.dump(seen, f)
    print('verify_evidence: %d paquetes, %d no valen' % (total, bad))
    return 2 if total == 0 else 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
