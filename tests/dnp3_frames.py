#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tramas DNP3 para las pruebas: una tercera lectura de la capa de enlace.

No importa nada del sistema: el CRC-16/DNP, el armado en bloques de 16 bytes y
las cabeceras de transporte y de aplicación están escritos acá otra vez, en
Python, a partir de IEEE 1815. Las pruebas comparan lo que arma este archivo
con lo que hacen mercury/dnp3/dnp3_link.c (el gate y Shadow Twin) y opendnp3
(el legado). Lo escribió el mismo autor que el código que prueba: detecta un
error de transcripción, no un malentendido compartido de la norma.
"""

MASTER = 1          # dirección de enlace del maestro de las pruebas
OUTSTATION = 1024   # la que opendnp3 le da a una estación remota por defecto

# Control de enlace: DIR | PRM | función. Datos de usuario sin confirmación de enlace.
CTRL_MASTER_UNCONFIRMED = 0xC4
CTRL_OUTSTATION_UNCONFIRMED = 0x44
# El sondeo del enlace (función 9, primaria) y su contestación (función 11, secundaria): sin datos.
CTRL_REQUEST_LINK_STATUS = 0xC9
CTRL_LINK_STATUS = 0x0B

# Códigos de función de aplicación (IEEE 1815, tabla 4-2), los que nombran las pruebas.
CONFIRM, READ, WRITE, SELECT, OPERATE, DIRECT_OPERATE, DIRECT_OPERATE_NR = 0, 1, 2, 3, 4, 5, 6
COLD_RESTART, WARM_RESTART = 13, 14
RESPONSE, UNSOLICITED = 129, 130

CLASS_0 = bytes([60, 1, 0x06])      # objeto 60 variación 1, "todos": los datos estáticos


def crc(data):
    """CRC-16/DNP: polinomio 0x3D65 reflejado (0xA6BC), inicial 0, complementado al final."""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ 0xA6BC if value & 1 else value >> 1
    return ~value & 0xFFFF


def with_crc(block):
    """El bloque seguido de su CRC, byte bajo primero."""
    c = crc(block)
    return bytes(block) + bytes([c & 0xFF, c >> 8])


def link_frame(user_data, ctrl=CTRL_MASTER_UNCONFIRMED, dst=OUTSTATION, src=MASTER, length=None):
    """Una trama de enlace completa: cabecera con su CRC y los datos en bloques de hasta 16
    bytes, cada uno con el suyo. `length` permite declarar un LEN distinto del real."""
    declared = 5 + len(user_data) if length is None else length
    header = bytes([0x05, 0x64, declared, ctrl, dst & 0xFF, dst >> 8, src & 0xFF, src >> 8])
    out = with_crc(header)
    for i in range(0, len(user_data), 16):
        out += with_crc(user_data[i:i + 16])
    return out


def transport(seq=0, fir=True, fin=True):
    return bytes([(0x80 if fin else 0) | (0x40 if fir else 0) | (seq & 0x3F)])


def app_control(seq=0, fir=True, fin=True, con=False, uns=False):
    return bytes([(0x80 if fir else 0) | (0x40 if fin else 0) | (0x20 if con else 0) | (0x10 if uns else 0) | (seq & 0x0F)])


def request(function, objects=b'', seq=0, **link):
    """Un pedido de un solo fragmento en una sola trama."""
    return link_frame(transport(seq) + app_control(seq) + bytes([function]) + bytes(objects), **link)


def response(objects=b'', seq=0, iin=(0, 0), function=RESPONSE, **link):
    """Una respuesta de un solo fragmento en una sola trama."""
    link.setdefault('ctrl', CTRL_OUTSTATION_UNCONFIRMED)
    link.setdefault('dst', MASTER)
    link.setdefault('src', OUTSTATION)
    return link_frame(transport(seq) + app_control(seq) + bytes([function]) + bytes(iin) + bytes(objects), **link)


def link_status_request(**link):
    return link_frame(b'', ctrl=CTRL_REQUEST_LINK_STATUS, **link)


def link_status_reply(**link):
    link.setdefault('dst', MASTER)
    link.setdefault('src', OUTSTATION)
    return link_frame(b'', ctrl=CTRL_LINK_STATUS, **link)


def crob(index, code=0x03, count=1, on_ms=100, off_ms=100, status=0):
    """Objeto 12 variación 1 (bloque de control de relé), un índice de un byte: lo que lleva
    un SELECT, un OPERATE o un DIRECT_OPERATE."""
    body = bytes([code, count]) + on_ms.to_bytes(4, 'little') + off_ms.to_bytes(4, 'little') + bytes([status])
    return bytes([12, 1, 0x17, 1, index]) + body


def deblock(frame):
    """(cabecera de 8 bytes, datos de usuario) de una trama bien armada, o None."""
    if len(frame) < 10 or frame[:2] != b'\x05\x64' or with_crc(frame[:8]) != frame[:10]:
        return None
    user_len = frame[2] - 5
    if user_len < 0:
        return None
    user, pos = b'', 10
    while len(user) < user_len:
        take = min(16, user_len - len(user))
        block = frame[pos:pos + take + 2]
        if len(block) != take + 2 or with_crc(block[:take]) != block:
            return None
        user += block[:take]
        pos += take + 2
    return (frame[:8], user) if pos == len(frame) else None


if __name__ == '__main__':
    # Vector publicado: el CRC de la cabecera "05 64 05 C0 01 00 00 04" es E9 21.
    assert with_crc(bytes.fromhex('056405c001000004')).hex() == '056405c001000004e921'
    assert deblock(request(READ, CLASS_0)) is not None
    print('dnp3_frames: ok')
