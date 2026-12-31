#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Corpus de tramas DNP3 con el veredicto que les corresponde, para
tests/host/dnp3_link_test.c.

Cada línea es `sentido esperado trama`:
    sentido   Q (pedido) o R (respuesta)
    esperado  OK                       la etapa de enlace y el contrato la aceptan
              LINK <código>            la rechaza mercury/dnp3/dnp3_link.c (tamaño o un CRC)
              COMIC <estado> <offset>  pasa el enlace y la rechaza el contrato generado, con
                                       ese estado de comic en ese offset del registro
    trama     hexadecimal, tal como va por el cable

El veredicto esperado sale de un modelo del contrato escrito acá, en Python, sin
importar nada del sistema: es una tercera lectura (las otras dos son el .comic
y la etapa de enlace en C). Positivas: toda función admitida, con objetos de
todos los largos (así los datos cruzan cada frontera de bloque de 16 bytes).
El sondeo del enlace, que va sin datos, y su contestación.
Negativas: una por cada campo de la cabecera de enlace, del transporte y de la
aplicación, una por cada CRC de una trama de tamaño máximo, y tamaños que no
coinciden con LEN. El generador es determinista.
"""
import random
import sys

import dnp3_frames as d

LINK_SIZE, LINK_HEADER_CRC, LINK_BLOCK_CRC = 1, 2, 3
E_TRUNC, E_TRAIL, E_CONST, E_ENUM, E_PAD, E_WHERE = 1, 2, 3, 4, 5, 7

NO_OBJECTS = {0, 13, 14, 23, 24}
REQUEST_FUNCTIONS = set(range(0, 15)) | {22, 23, 24}


def record(frame, fixed):
    """El registro que arma la etapa de enlace, o (código de enlace) si la rechaza."""
    if len(frame) < 10 or frame[2] < 5:
        return LINK_SIZE
    user_len = frame[2] - 5
    if len(frame) != 10 + user_len + 2 * ((user_len + 15) // 16):
        return LINK_SIZE
    if d.with_crc(frame[:8]) != frame[:10]:
        return LINK_HEADER_CRC
    user, pos = b'', 10
    while len(user) < user_len:
        take = min(16, user_len - len(user))
        if d.with_crc(frame[pos:pos + take]) != frame[pos:pos + take + 2]:
            return LINK_BLOCK_CRC
        user += frame[pos:pos + take]
        pos += take + 2
    return bytes([max(user_len - fixed, 0)]) + frame[:8] + user


def contract(rec, is_request):
    """(estado, offset) del contrato sobre un registro: el primer campo que falla, en orden."""
    fixed = 3 if is_request else 5
    n = rec[0]
    if n > (247 if is_request else 245):
        return E_WHERE, 0
    if len(rec) < 3:
        return E_TRUNC, 1
    if rec[1:3] != b'\x05\x64':
        return E_CONST, 1
    # Una trama sin datos de usuario (LEN = 5) solo puede ser el sondeo del enlace o su contestación.
    user_data, link_only = (0xC4, d.CTRL_REQUEST_LINK_STATUS) if is_request else (0x44, d.CTRL_LINK_STATUS)
    empty = len(rec) > 3 and rec[3] == 5 and n == 0
    checks = [(3, 1, lambda v: v == n + 5 + fixed or empty),
              (4, 1, lambda v: v == (link_only if empty else user_data)),
              (5, 2, lambda v: v <= 0xFFEF),
              (7, 2, lambda v: v <= 0xFFEF)]
    if empty:
        for off, width, ok in checks:
            if len(rec) < off + width:
                return E_TRUNC, off
            if not ok(int.from_bytes(rec[off:off + width], 'little')):
                return E_WHERE, off
        return (0, 0) if len(rec) == 9 else (E_TRAIL, 9)
    checks += [(9, 1, lambda v: v & 0xC0 == 0xC0),
              (10, 1, lambda v: v & (0xF0 if is_request else 0xD0) == 0xC0)]
    for off, width, ok in checks:
        if len(rec) < off + width:
            return E_TRUNC, off
        if not ok(int.from_bytes(rec[off:off + width], 'little')):
            return E_WHERE, off
    if len(rec) < 12:
        return E_TRUNC, 11
    fc = rec[11]
    pos = 12
    if is_request:
        if fc not in REQUEST_FUNCTIONS:
            return E_ENUM, 11
        if not ((n == 0 and fc in NO_OBJECTS) or (n >= 3 and fc not in NO_OBJECTS)):
            return E_WHERE, 11
    else:
        if fc != 129:
            return E_ENUM, 11
        if len(rec) < 14:
            return E_TRUNC, 12 if len(rec) < 13 else 13
        if rec[13] & 0xC0:
            return E_PAD, 13
        pos = 14
    if len(rec) < pos + n:
        return E_TRUNC, pos
    if len(rec) > pos + n:
        return E_TRAIL, pos + n
    return 0, 0


def verdict(frame, is_request):
    rec = record(frame, 3 if is_request else 5)
    if isinstance(rec, int):
        return 'LINK %d' % rec
    status, at = contract(rec, is_request)
    return 'OK' if status == 0 else 'COMIC %d %d' % (status, at)


def positives(rng):
    for fc in sorted(REQUEST_FUNCTIONS):
        sizes = [0] if fc in NO_OBJECTS else [3, 4, 13, 14, 29, 30, 45, 100, 246, 247]
        for size in sizes:
            objects = bytes(rng.randrange(256) for _ in range(size))
            yield 'Q', d.request(fc, objects, seq=rng.randrange(16), dst=rng.randrange(0xFFF0), src=rng.randrange(0xFFF0))
    for size in list(range(0, 40)) + [100, 244, 245]:
        objects = bytes(rng.randrange(256) for _ in range(size))
        yield 'R', d.response(objects, seq=rng.randrange(16), iin=(rng.randrange(256), rng.randrange(64)),
                              dst=rng.randrange(0xFFF0), src=rng.randrange(0xFFF0))
    yield 'R', d.link_frame(d.transport(3) + d.app_control(3, con=True) + bytes([129, 0, 0]),
                            ctrl=d.CTRL_OUTSTATION_UNCONFIRMED, dst=d.MASTER, src=d.OUTSTATION)


def link_status_cases(rng):
    """El sondeo del enlace y su contestación: con cualquier dirección admitida, y una diferencia por vez."""
    for side, ctrl in (('Q', d.CTRL_REQUEST_LINK_STATUS), ('R', d.CTRL_LINK_STATUS)):
        for _ in range(4):
            yield side, d.link_frame(b'', ctrl=ctrl, dst=rng.randrange(0xFFF0), src=rng.randrange(0xFFF0))
        for bit in range(8):
            yield side, d.link_frame(b'', ctrl=ctrl ^ (1 << bit))
        for address in (0xFFF0, 0xFFFC, 0xFFFF):
            yield side, d.link_frame(b'', ctrl=ctrl, dst=address)
            yield side, d.link_frame(b'', ctrl=ctrl, src=address)
        yield side, d.link_frame(b'\x00', ctrl=ctrl)                                  # con un dato
        yield side, d.link_frame(user_of(side == 'Q'), ctrl=ctrl)                     # con un pedido entero
        yield side, d.link_frame(b'', ctrl=0xC4 if side == 'Q' else 0x44)             # datos de usuario, sin datos
        yield side, d.link_frame(b'', ctrl=d.CTRL_LINK_STATUS if side == 'Q' else d.CTRL_REQUEST_LINK_STATUS)


def user_of(is_request, objects=d.CLASS_0):
    return d.transport(1) + d.app_control(1) + (bytes([d.READ]) if is_request else bytes([129, 0, 0])) + objects


def field_negatives():
    """Una trama por cada campo fuera de contrato, con los CRC bien: el rechazo es del contrato."""
    for side, is_request in (('Q', True), ('R', False)):
        ctrl = d.CTRL_MASTER_UNCONFIRMED if is_request else d.CTRL_OUTSTATION_UNCONFIRMED
        user = user_of(is_request)
        good = d.link_frame(user, ctrl=ctrl)
        for first, second in ((0x04, 0x64), (0x05, 0x65), (0x64, 0x05), (0x00, 0x00)):
            yield side, d.with_crc(bytes([first, second]) + good[2:8]) + good[10:]
        for bit in range(8):
            yield side, d.link_frame(user, ctrl=ctrl ^ (1 << bit))
        for address in (0xFFF0, 0xFFFB, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF):
            yield side, d.link_frame(user, ctrl=ctrl, dst=address)
            yield side, d.link_frame(user, ctrl=ctrl, src=address)
        for fir, fin in ((False, True), (True, False), (False, False)):
            yield side, d.link_frame(d.transport(1, fir=fir, fin=fin) + user[1:], ctrl=ctrl)
            yield side, d.link_frame(user[:1] + d.app_control(1, fir=fir, fin=fin) + user[2:], ctrl=ctrl)
        yield side, d.link_frame(user[:1] + d.app_control(1, uns=True) + user[2:], ctrl=ctrl)
        yield side, d.link_frame(user[:1] + d.app_control(1, con=True) + user[2:], ctrl=ctrl)   # válida en R
        for fc in (15, 16, 19, 20, 21, 25, 31, 32, 33, 34, 70, 128, 129, 130, 131, 255):
            yield side, d.link_frame(user[:2] + bytes([fc]) + user[3:], ctrl=ctrl)
        for cut in range(0, len(user)):                     # datos de usuario más cortos que la parte fija
            yield side, d.link_frame(user[:cut], ctrl=ctrl)
    for fc in sorted(REQUEST_FUNCTIONS):                    # objetos donde no van, y ninguno donde van
        for objects in (b'', b'\x3c', b'\x3c\x01', d.CLASS_0):
            yield 'Q', d.request(fc, objects)
    for iin2 in (0x40, 0x80, 0xC0):                         # bits reservados de IIN2
        yield 'R', d.response(iin=(0, iin2))
    yield 'R', d.response(function=130)                     # no solicitada
    yield 'R', d.link_frame(d.transport(0) + d.app_control(0, uns=True) + bytes([130, 0, 0]),
                            ctrl=d.CTRL_OUTSTATION_UNCONFIRMED, dst=d.MASTER, src=d.OUTSTATION)


def link_negatives(rng):
    """Cada CRC de una trama de tamaño máximo, un bit de cada bloque, y tamaños que no cierran."""
    full = d.request(d.WRITE, bytes(rng.randrange(256) for _ in range(247)))
    crc_at = [8] + [10 + 18 * i + 16 for i in range(15)] + [len(full) - 2]
    for at in crc_at:
        for delta in (0, 1):
            bad = bytearray(full)
            bad[at + delta] ^= 0x01
            yield 'Q', bytes(bad)
    for block in range(16):                                 # un bit de dato de cada bloque
        bad = bytearray(full)
        bad[10 + 18 * block + 5] ^= 0x80
        yield 'Q', bytes(bad)
    for at in (2, 3, 4, 7):                                 # un bit de la cabecera sin rehacer su CRC
        bad = bytearray(full)
        bad[at] ^= 0x10
        yield 'Q', bytes(bad)
    small = d.request(d.READ, d.CLASS_0)
    yield 'Q', small[:-1]
    yield 'Q', small + b'\x00'
    yield 'Q', small[:9]
    for declared in (0, 4, 5, 10, 12, 255):                 # LEN que no es el real, con su CRC bien
        yield 'Q', d.link_frame(user_of(True), length=declared)
    yield 'R', d.response(d.CLASS_0)[:-2] + b'\x00\x00'


def main():
    rng = random.Random(1815)
    cases = list(positives(rng)) + list(field_negatives()) + list(link_negatives(rng)) + list(link_status_cases(rng))
    counts = {}
    for side, frame in cases:
        expected = verdict(frame, side == 'Q')
        counts[expected.split()[0]] = counts.get(expected.split()[0], 0) + 1
        print(side, expected, frame.hex())
    print('dnp3_vectors: %d tramas: %s' % (len(cases), ', '.join('%s %d' % kv for kv in sorted(counts.items()))),
          file=sys.stderr)


if __name__ == '__main__':
    main()
