#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Lector independiente de una imagen de disco de sotFS.

No comparte código con core/sotfs/sotfs.c: vuelve a implementar el formato que
documenta core/sotfs/sotfs.h (superbloque, registros, CRC-64/XZ encadenado)
para que una prueba pueda mirar el archivo que dejó QEMU sin preguntarle al
sistema que lo escribió. Solo biblioteca estándar.

uso: tests/sotfs_image.py <imagen>      lista los registros válidos
"""
import struct
import sys

BLOCK = 4096
REC_HDR = 32
PAYLOAD_MAX = 1536
T_MOUNT, T_EVENT, T_MREPRO, T_BLOB_BEGIN, T_BLOB_DATA, T_BLOB_END = 1, 2, 3, 4, 5, 6
TYPE_NAMES = {T_MOUNT: 'montaje', T_EVENT: 'evento', T_MREPRO: 'mrepro', T_BLOB_BEGIN: 'blob-inicio',
              T_BLOB_DATA: 'blob-datos', T_BLOB_END: 'blob-fin'}
MREPRO = struct.Struct('<IBBHQHHIII32s')        # sot_mrepro_t (core/ipc_contracts/include/sot/evidence.h)
MEV = struct.Struct('<QBBHHHIIB7x32s')          # sot_mev_t (sot/mercury_events.h)

_POLY = 0xC96C5795D7870F42
_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ (_POLY if _c & 1 else 0)
    _TABLE.append(_c)


def crc64(data, crc=0xFFFFFFFFFFFFFFFF, final=True):
    """CRC-64/XZ. Con final=False devuelve el estado para seguir acumulando."""
    for b in data:
        crc = _TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF if final else crc


assert crc64(b'123456789') == 0x995DC9BBDF1939FA


class Record:
    def __init__(self, seq, kind, payload, offset):
        self.seq, self.kind, self.payload, self.offset = seq, kind, payload, offset

    def mrepro(self):
        """Los campos de un .mrepro, como diccionario."""
        (magic, slot, differential, conn, tap_seq, contract_status, twin_status, err_at, input_len, reply_len,
         grammar) = MREPRO.unpack_from(self.payload)
        body = self.payload[MREPRO.size:]
        assert magic == 0x3150524D and len(body) == input_len + reply_len
        return dict(slot=slot, differential=differential, conn=conn, tap_seq=tap_seq, contract_status=contract_status,
                    twin_status=twin_status, err_at=err_at, input=body[:input_len], reply=body[input_len:],
                    grammar=grammar)

    def event(self):
        seq, kind, slot, conn, status, field, err_at, length, fc, head = MEV.unpack_from(self.payload)
        return dict(seq=seq, kind=kind, slot=slot, conn=conn, status=status, err_at=err_at, len=length, fc=fc,
                    head=head[:min(length, 32)])


def read_image(path):
    """Devuelve (superbloque, registros válidos, había_resto). Lanza ValueError si el superbloque no verifica."""
    with open(path, 'rb') as f:
        image = f.read()
    sb = image[:BLOCK]
    if sb[:8] != b'SOTFS\x00v1':
        raise ValueError('sin superbloque de sotFS')
    version, block_size, total, first, count, epoch, crc = struct.unpack_from('<IIQQQQQ', sb, 8)
    if version != 1 or block_size != BLOCK or crc != crc64(sb[:48]) or first != 1 or count != total - 1:
        raise ValueError('superbloque invalido')
    log = image[BLOCK:BLOCK * total]
    records, pos, chain, seq = [], 0, crc, 1
    while pos + REC_HDR <= len(log):
        magic, kind, rsvd, length, rsvd2, rseq, rcrc = struct.unpack_from('<IHHIIQQ', log, pos)
        payload = log[pos + REC_HDR:pos + REC_HDR + length]
        ok = (magic == 0x43455253 and rsvd == 0 and rsvd2 == 0 and 0 < kind < 8 and length <= PAYLOAD_MAX
              and rseq == seq and len(payload) == length)
        if ok:
            state = crc64(struct.pack('<Q', chain), final=False)
            state = crc64(log[pos:pos + 24], state, final=False)
            ok = crc64(payload, state) == rcrc
        if not ok:
            break
        records.append(Record(seq, kind, payload, pos))
        chain, seq = rcrc, seq + 1
        pos += REC_HDR + (length + 7) // 8 * 8
    leftover = any(log[pos:pos + REC_HDR])
    return dict(total_blocks=total, epoch=epoch), records, leftover


def main():
    sb, records, leftover = read_image(sys.argv[1])
    print('sotFS: %d bloques, %d registros validos%s' % (sb['total_blocks'], len(records),
                                                       ', con un resto sin verificar' if leftover else ''))
    for r in records:
        extra = ''
        if r.kind == T_MREPRO:
            m = r.mrepro()
            extra = ' slot=%d tap=%d contrato=%d@%d gemelo=%d entrada=%s' % (
                m['slot'], m['tap_seq'], m['contract_status'], m['err_at'], m['twin_status'], m['input'].hex())
        print('fs%d %s %d bytes%s' % (r.seq, TYPE_NAMES.get(r.kind, '?'), len(r.payload), extra))
    return 0


if __name__ == '__main__':
    sys.exit(main())
