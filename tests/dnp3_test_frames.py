#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Las tramas DNP3 que usan las pruebas del gate, con nombre.

Salen de tests/dnp3_frames.py, que no comparte código con el sistema, así que lo
que el gate arma (negativas y señuelos, con sus CRC) se compara byte a byte con
una trama armada por otra implementación. Las usan tests/host/gate_test.c (como
cabecera de C: `dnp3_test_frames.py --c`) y las pruebas en QEMU (importándolo).

`DECOY_*` repite a mano la tabla del slot 2 de mercury/gate/decoy_tables.c: si
se cambia esa tabla hay que cambiar esto, y es a propósito.
"""
import sys

import dnp3_frames as d

# Lo que aparenta el slot 2 en deception (mercury/gate/decoy_tables.c).
SLOT2_IIN1 = 0x00
SLOT2_BINARIES = bytes([0x81, 0x01, 0x81, 0x81, 0x01, 0x01])
SLOT2_ANALOGS = [13200, 13180, 13215, 412, 398, 405, 5000]
SLOT2_RESTART_MS = 30000

G1V2 = bytes([1, 2, 0x00, 0, len(SLOT2_BINARIES) - 1]) + SLOT2_BINARIES
G30V2 = bytes([30, 2, 0x00, 0, len(SLOT2_ANALOGS) - 1]) + b''.join(b'\x01' + v.to_bytes(2, 'little') for v in SLOT2_ANALOGS)
WRITE_IIN = bytes([80, 1, 0x00, 7, 7, 0x00])        # escribir el bit de reinicio de IIN en 0
ANALOG_0_1 = bytes([30, 2, 0x00, 0, 1])             # leer las analógicas 0 y 1


def decoy(objects=b'', seq=0, iin2=0):
    return d.response(objects, seq=seq, iin=(SLOT2_IIN1, iin2))


FRAMES = {
    # ---- pedidos dentro de contrato ----
    'READ_CLASS0': d.request(d.READ, d.CLASS_0, seq=1),
    'READ_ANALOGS': d.request(d.READ, ANALOG_0_1, seq=8),
    'READ_COUNTERS': d.request(d.READ, bytes([20, 1, 0x06]), seq=9),
    'CONFIRM': d.request(d.CONFIRM, seq=1),
    'DIRECT_OPERATE': d.request(d.DIRECT_OPERATE, d.crob(1), seq=2),
    'SELECT': d.request(d.SELECT, d.crob(2), seq=3),
    'OPERATE': d.request(d.OPERATE, d.crob(2), seq=4),
    'WRITE': d.request(d.WRITE, WRITE_IIN, seq=5),
    'COLD_RESTART': d.request(d.COLD_RESTART, seq=6),
    'DIRECT_OPERATE_NR': d.request(d.DIRECT_OPERATE_NR, d.crob(3), seq=7),
    # Los mismos controles por SELECT y OPERATE, con una diferencia por vez (SELECT va con secuencia 3).
    'OPERATE_OTHER_OBJECT': d.request(d.OPERATE, d.crob(3), seq=4),
    'OPERATE_OTHER_TIME': d.request(d.OPERATE, d.crob(2, on_ms=101), seq=4),
    'OPERATE_SAME_SEQ': d.request(d.OPERATE, d.crob(2), seq=3),
    'OPERATE_LATER': d.request(d.OPERATE, d.crob(2), seq=5),
    'OPERATE_OTHER_STATION': d.request(d.OPERATE, d.crob(2), seq=4, dst=77),
    'OPERATE_ANALOG': d.request(d.OPERATE, bytes([41, 2, 0x17, 1, 0, 0x10, 0x27, 0]), seq=4),
    'LINK_STATUS_REQUEST': d.link_status_request(),
    'READ_OTHER_STATION': d.request(d.READ, d.CLASS_0, seq=10, dst=77),
    # Una trama de tamaño máximo (292 bytes): no entra en un `.mrepro`, que guarda hasta 260.
    'WRITE_LONGEST': d.request(d.WRITE, bytes((7 * i) & 0xFF for i in range(247)), seq=0),
    # ---- pedidos fuera de contrato ----
    'READ_NO_OBJECTS': d.request(d.READ, seq=11),                           # AN2013-004b: READ siempre lleva objetos
    'FCB_SET': d.link_frame(d.transport(12) + d.app_control(12) + bytes([d.READ]) + d.CLASS_0, ctrl=0xE4),
    'FUNCTION_15': d.request(15, d.CLASS_0, seq=13),
    'BAD_HEADER_CRC': d.request(d.READ, d.CLASS_0, seq=1)[:8] + b'\x00\x00' + d.request(d.READ, d.CLASS_0, seq=1)[10:],
    'BAD_BLOCK_CRC': d.request(d.READ, d.CLASS_0, seq=1)[:-1] + b'\x00',
    'RESET_LINK': d.link_frame(b'', ctrl=0xC0),                             # modo confirmado del enlace: afuera
    'LINK_STATUS_WITH_DATA': d.link_frame(d.transport(1) + d.app_control(1) + bytes([d.READ]) + d.CLASS_0,
                                          ctrl=d.CTRL_REQUEST_LINK_STATUS),
    'TWO_FRAGMENTS': d.link_frame(d.transport(14, fin=False) + d.app_control(14) + bytes([d.READ]) + d.CLASS_0),
    # ---- respuestas del slot ----
    'RESPONSE_1': d.response(G1V2[:5] + G1V2[5:], seq=1, iin=(0x80, 0)),    # contesta a READ_CLASS0
    'RESPONSE_10': d.response(seq=10, iin=(0, 0), src=77),                  # contestaría a READ_OTHER_STATION
    'RESPONSE_SELECT': d.response(d.crob(2), seq=3, iin=(0, 0)),            # el eco exacto: seleccionado
    'RESPONSE_SELECT_FAILED': d.response(d.crob(2, status=4), seq=3, iin=(0, 0)),   # no soportado: no quedó
    'RESPONSE_SELECT_REFUSED': d.response(d.crob(2), seq=3, iin=(0, 0x04)),
    'RESPONSE_OPERATE': d.response(d.crob(2), seq=4, iin=(0, 0)),
    'LINK_STATUS_REPLY': d.link_status_reply(),
    'RESPONSE_WRONG_SEQ': d.response(seq=15, iin=(0, 0)),
    'RESPONSE_WRONG_ADDRESS': d.response(seq=1, iin=(0, 0), src=5),
    'UNSOLICITED': d.link_frame(d.transport(0) + d.app_control(0, uns=True) + bytes([d.UNSOLICITED, 0, 0]),
                                ctrl=d.CTRL_OUTSTATION_UNCONFIRMED, dst=d.MASTER, src=d.OUTSTATION),
    'RESPONSE_BAD_CRC': d.response(seq=1)[:-2] + b'\xff\xff',
    # ---- lo que el gate contesta él ----
    'REFUSED_DIRECT_OPERATE': d.response(seq=2, iin=(0, 0x01)),             # hardening: función no soportada
    'REFUSED_WRITE': d.response(seq=5, iin=(0, 0x01)),
    'DECOY_READ_CLASS0': decoy(G1V2 + G30V2, seq=1),
    'DECOY_READ_ANALOGS': decoy(G30V2, seq=8),
    'DECOY_READ_COUNTERS': decoy(seq=9, iin2=0x02),                         # objeto desconocido
    'DECOY_DIRECT_OPERATE': decoy(d.crob(1), seq=2),
    'DECOY_SELECT': decoy(d.crob(2), seq=3),
    'DECOY_OPERATE': decoy(d.crob(2), seq=4),
    'DECOY_OPERATE_NO_SELECT': decoy(d.crob(2, status=2), seq=4),           # sin selección (IEEE 1815)
    'DECOY_OPERATE_ANALOG_NO_SELECT': decoy(seq=4, iin2=0x04),
    'DECOY_WRITE': decoy(seq=5),
    'DECOY_COLD_RESTART': decoy(bytes([52, 2, 0x07, 1]) + SLOT2_RESTART_MS.to_bytes(2, 'little'), seq=6),
    'DECOY_READ_NO_OBJECTS': decoy(seq=11, iin2=0x04),                      # error de parámetros
    'DECOY_FUNCTION_15': decoy(seq=13, iin2=0x01),                          # función no soportada
}


def c_header():
    lines = ['/* GENERADO por tests/dnp3_test_frames.py. No editar. */', '#pragma once', '#include <stdint.h>', '']
    for name, frame in FRAMES.items():
        body = ', '.join('0x%02x' % b for b in frame)
        lines.append('static const uint8_t DNP3_%s[%d] = { %s };' % (name, len(frame), body))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    if sys.argv[1:] == ['--c']:
        sys.stdout.write(c_header())
    else:
        for name, frame in FRAMES.items():
            print('%-24s %s' % (name, frame.hex()))
