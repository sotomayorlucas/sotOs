#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Corpus de mensajes RESP con el veredicto que les corresponde, para
tests/host/resp_wire_test.c.

Cada línea es `sentido tamaño esperado mensaje`:
    sentido   Q (pedido) o R (respuesta)
    tamaño    lo que tiene que decir la delimitación: el largo, 0 (falta) o -1 (no se puede)
    esperado  OK <registro>            la etapa a mano y el contrato la aceptan, y este es el registro
              WIRE                     la rechaza mercury/resp/resp_wire.c
              COMIC <estado> <offset>  pasa esa etapa y la rechaza el contrato generado
              -                        no se juzga: no se delimitó entera
    mensaje   hexadecimal

El veredicto sale de un modelo escrito acá con expresiones regulares y cortes de
Python, que no se parece al lector incremental en C ni importa nada del sistema.
Positivos: cada comando en cada tamaño que importa. Negativos: uno por cada
decisión del contrato y de la forma, y un barrido de mensajes válidos con un byte
cambiado, sacado o agregado. El generador es determinista.
"""
import random
import re
import sys

import resp_frames as r

E_ENUM, E_WHERE, E_TOOLONG = 4, 7, 11
# El registro más largo de cada contrato: comic lo mira antes de leer nada.
REQUEST_MAX, REPLY_MAX = 2 + 1 + 64 + 1 + 200, 1 + 1 + 200
MSG_MAX, ARGS_MAX = 292, 8
NUMBER = rb'(0|[1-9][0-9]{0,2})'
ARGC = {1: 1, 2: 2, 3: 2, 4: 2, 16: 3, 17: 2, 18: 2}


def element(b):
    """Un elemento al frente de `b`: (tamaño, clase, texto), 0 si falta, -1 si está mal."""
    if not b:
        return 0
    if b[:1] in (b'+', b'-', b':'):
        end = re.search(rb'[\r\n]', b)
        if not end:
            return 0
        if b[end.start():end.start() + 2] == b'\r\n':
            return end.start() + 2, b[:1], b[1:end.start()]
        return 0 if b[end.start():] == b'\r' else -1
    if b[:1] != b'$':
        return -1
    m = re.match(rb'\$' + NUMBER + rb'\r\n', b)
    if not m:
        # ¿Podría completarse? Si algún agregado lo haría casar, falta; si no, está mal.
        return 0 if re.fullmatch(rb'\$(|(0|[1-9][0-9]{0,2})(|\r))', b) else -1
    n = int(m.group(1))
    if n > MSG_MAX:
        return -1
    tail = b[m.end() + n:m.end() + n + 2]
    if len(b) < m.end() + n:
        return 0
    if not b'\r\n'.startswith(tail):
        return -1
    return (m.end() + n + 2, b'$', b[m.end():m.end() + n]) if tail == b'\r\n' else 0


def frame(b):
    if not b:
        return 0
    if b[:2] in (b'$', b'$-'):
        return 5 if b[:5] == r.NIL else 0 if r.NIL.startswith(b) else -1
    if b[:1] != b'*':
        e = element(b)
        return e if isinstance(e, int) else e[0]
    m = re.match(rb'\*' + NUMBER + rb'\r\n', b)
    if not m:
        return 0 if re.fullmatch(rb'\*(|(0|[1-9][0-9]{0,2})(|\r))', b) else -1
    if not 1 <= int(m.group(1)) <= ARGS_MAX:
        return -1
    at = m.end()
    for _ in range(int(m.group(1))):
        e = element(b[at:])
        if isinstance(e, int):
            return e
        at += e[0]
    return at


def request_verdict(msg):
    m = re.match(rb'\*' + NUMBER + rb'\r\n', msg)
    if not m:
        return 'WIRE'
    parts, at = [], m.end()
    for _ in range(int(m.group(1))):
        size, kind, text = element(msg[at:])
        if kind != b'$' or (parts and len(text) > 255):
            return 'WIRE'
        parts.append(text)
        at += size
    op = r.OPS.get(parts[0].upper(), 0)
    record = bytes([len(parts), op]) + b''.join(bytes([len(p)]) + p for p in parts[1:])
    if len(record) > REQUEST_MAX:
        return 'COMIC %d %d' % (E_TOOLONG, REQUEST_MAX)
    if op == 0:
        return 'COMIC %d 1' % E_ENUM
    if len(parts) != ARGC[op]:
        return 'COMIC %d 1' % E_WHERE
    at = 2
    for i, p in enumerate(parts[1:]):
        if not (1 <= len(p) <= 64 if i == 0 else len(p) <= 200):
            return 'COMIC %d %d' % (E_WHERE, at)
        at += 1 + len(p)
    return 'OK ' + record.hex()


def reply_verdict(msg):
    if msg == r.NIL:
        return 'OK 05'
    if msg[:1] == b'*':
        return 'WIRE'
    _, kind, text = element(msg)
    if kind == b':':
        if not re.fullmatch(rb'0|-?[1-9][0-9]{0,18}', text):
            return 'WIRE'
        v = int(text)
        if abs(v) > 2 ** 63 - 1:
            return 'COMIC %d 2' % E_WHERE
        return 'OK 03%02x%016x' % (v < 0, abs(v))
    if len(text) > 255:
        return 'WIRE'
    if 2 + len(text) > REPLY_MAX:
        return 'COMIC %d %d' % (E_TOOLONG, REPLY_MAX)
    code, low, high = {b'+': (1, 1, 32), b'-': (2, 1, 128), b'$': (4, 0, 200)}[kind]
    if not low <= len(text) <= high:
        return 'COMIC %d 1' % E_WHERE
    return 'OK %02x%02x%s' % (code, len(text), text.hex())


def requests(rng):
    def key(n):
        return bytes(rng.randrange(256) for _ in range(n))
    yield r.request('PING')
    yield r.request('pInG')
    for name in ('GET', 'EXISTS', 'strlen', 'DEL', 'Incr'):
        for n in (1, 2, 9, 10, 63, 64, 65, 99, 100, 0):
            yield r.request(name, key(n))
    for n in (0, 1, 9, 10, 99, 100, 199, 200, 201, 255):
        yield r.request('SET', key(3), key(n))
        yield r.request('SET', key(64), key(n))
    # Lo que un Redis tiene y este contrato no: por donde se lo toma.
    for args in (('CONFIG', 'SET', 'dir', '/root/.ssh'), ('EVAL', 'return 1', '0'), ('SLAVEOF', 'x', '1'), ('MODULE', 'LOAD', '/x.so'),
                 ('DEBUG', 'SLEEP', '5'), ('FLUSHALL',), ('AUTH', 'x'), ('SELECT', '1'), ('KEYS', '*'), ('',), ('PINGS',), ('PIN',)):
        yield r.request(*args)
    for args in (('PING', 'x'), ('GET',), ('GET', 'a', 'b'), ('SET', 'a'), ('SET', 'a', 'b', 'EX', '5'), ('DEL', 'a', 'b')):
        yield r.request(*args)
    # Formas que RESP no admite, o que admite y un pedido no lleva.
    yield from (b'*1\r\n+PING\r\n', b'*2\r\n$3\r\nGET\r\n:5\r\n', b'*2\r\n$3\r\nGET\r\n+a\r\n', b'*1\r\n-ERR\r\n', b'PING\r\n', b'*0\r\n',
                b'*9\r\n' + r.bulk('x') * 9, b'*01\r\n$4\r\nPING\r\n', b'*1\r\n$04\r\nPING\r\n', b'*1\r\n$+4\r\nPING\r\n', b'*1\r\n$-1\r\n',
                b'*-1\r\n', b'*1\r\n*1\r\n$4\r\nPING\r\n', b'*1\r\n$4\nPING\n', b'*1\r\n$4\r\nPINGG\r\n', b'*1\r\n$1000\r\n', b'*1\r\n$300\r\n',
                b'*1 \r\n$4\r\nPING\r\n', b'\r\n', b'*1\r\n$4\r\nPING\r\r')


def replies(rng):
    yield from (r.OK, r.PONG, r.NIL, r.integer(0), r.integer(1), r.integer(-1), r.integer(2 ** 63 - 1), r.integer(-2 ** 63 + 1),
                r.integer(2 ** 63), b':9999999999999999999\r\n', b':10000000000000000000\r\n', b':-0\r\n', b':01\r\n', b':\r\n', b':1a\r\n',
                b':+1\r\n', b':-\r\n')
    for n in (0, 1, 31, 32, 33, 127, 128, 129, 255, 256):
        yield r.text('x' * n)
        yield r.error('E' * n)
    for n in (0, 1, 9, 10, 99, 100, 199, 200, 201, 255, 256, 280):
        yield r.bulk(bytes(rng.randrange(256) for _ in range(n)))
    yield from (b'*1\r\n+OK\r\n', b'+a\nb\r\n', b'+a\rb\r\n', b'$-2\r\n', b'$-1\n', b'%1\r\n', b'_\r\n', b'#t\r\n')


def sweep(rng, messages, count):
    """Un byte cambiado, sacado o agregado en un mensaje de los de arriba, y prefijos."""
    interesting = b'\r\n$*+-:0123456789 aP\x00\xff'
    for _ in range(count):
        m = bytearray(rng.choice(messages))
        at = rng.randrange(len(m))
        what = rng.randrange(4)
        if what == 0:
            m[at] = rng.choice(interesting)
        elif what == 1:
            del m[at]
        elif what == 2:
            m.insert(at, rng.choice(interesting))
        else:
            del m[at:]
        yield bytes(m)


def main():
    rng = random.Random(6379)
    asks, answers = list(requests(rng)), list(replies(rng))
    cases = [('Q', m) for m in asks + list(sweep(rng, asks, 4000))] + [('R', m) for m in answers + list(sweep(rng, answers, 2000))]
    counts = {}
    for side, msg in cases:
        size = frame(msg)
        expected = '-' if size != len(msg) or not msg else request_verdict(msg) if side == 'Q' and msg[:1] == b'*' \
            else 'WIRE' if side == 'Q' else reply_verdict(msg)
        counts[expected.split()[0]] = counts.get(expected.split()[0], 0) + 1
        print(side, size, expected, msg.hex() or '-')
    print('resp_vectors: %d mensajes: %s' % (len(cases), ', '.join('%s %d' % kv for kv in sorted(counts.items()))), file=sys.stderr)


if __name__ == '__main__':
    main()
