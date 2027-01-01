#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Lector independiente de una imagen de disco de sotFS, con su zona de sotDB.

No comparte código con core/sotfs/ ni con core/sotdb/: vuelve a implementar,
desde las tablas que documentan core/sotfs/sotfs.h, core/sotfs/store.h y
core/sotdb/README.md, los tres formatos que hay en el disco desde v0.6:

  - el superbloque de sotFS y el reparto en dos zonas;
  - la bitácora de eventos (registros con CRC-64/XZ encadenado);
  - sotDB: el superbloque dual, el B-Tree con punteros Merkle (SHA-256 de
    cada página en quien la apunta) y la cadena de páginas libres; y, encima,
    las claves del almacén de artefactos (`.mrepro`, manifiestos y trozos).

Sirve para que una prueba mire el archivo que dejó QEMU sin preguntarle al
sistema que lo escribió. Solo biblioteca estándar (hashlib para SHA-256).

Lo que verifica de sotDB, todo o nada (lanza DbError a la primera diferencia):
suma de cada superbloque y relaciones entre sus campos; hash de cada página
contra el de su puntero, desde la raíz; forma canónica de cada nodo (ceros
después de las entradas, claves estrictamente crecientes, nivel, relleno
mínimo, la clave de un puntero es la primera de su hija); cantidad de claves;
la cadena de libres hasta el cursor; y que ninguna página esté dos veces en el
árbol, ni en el árbol y en la cadena, ni en el árbol y libre.

Lo que NO puede decir: si el disco entero es una versión anterior coherente,
o si alguien lo reescribió con hashes coherentes. Eso no está en el disco.

uso: tests/sotfs_image.py <imagen>      lista los eventos y lo que hay en sotDB
"""
import hashlib
import struct
import sys

BLOCK = 4096
REC_HDR = 32
PAYLOAD_MAX = 1536
MIN_BLOCKS = 16
T_MOUNT, T_EVENT = 1, 2
TYPE_NAMES = {T_MOUNT: 'montaje', T_EVENT: 'evento'}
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


# ---------------------------------------------------------------------- #
# sotFS: superbloque, reparto y bitácora                                  #
# ---------------------------------------------------------------------- #

def parse_mrepro(payload):
    """Los campos de un .mrepro, como diccionario."""
    (magic, slot, differential, conn, tap_seq, contract_status, twin_status, err_at, input_len, reply_len,
     grammar) = MREPRO.unpack_from(payload)
    body = payload[MREPRO.size:]
    assert magic == 0x3150524D and len(body) == input_len + reply_len
    return dict(slot=slot, differential=differential, conn=conn, tap_seq=tap_seq, contract_status=contract_status,
                twin_status=twin_status, err_at=err_at, input=body[:input_len], reply=body[input_len:],
                grammar=grammar)


class Record:
    def __init__(self, seq, kind, payload, offset):
        self.seq, self.kind, self.payload, self.offset = seq, kind, payload, offset

    def event(self):
        seq, kind, slot, conn, status, field, err_at, length, fc, head = MEV.unpack_from(self.payload)
        return dict(seq=seq, kind=kind, slot=slot, conn=conn, status=status, err_at=err_at, len=length, fc=fc,
                    head=head[:min(length, 32)])


def layout(total):
    """El reparto que le toca a un disco de `total` bloques: (bloques de bitácora, primer bloque de sotDB, bloques de sotDB)."""
    db_blocks = total // 2
    log_blocks = total - 1 - db_blocks
    return log_blocks, 1 + log_blocks, db_blocks


def read_super(image):
    """El superbloque de sotFS (formato 2). Lanza ValueError si no verifica."""
    sb = image[:BLOCK]
    if sb[:8] == b'SOTFS\x00v1':
        raise ValueError('superbloque del formato 1 (v0.3 a v0.5)')
    if sb[:8] != b'SOTFS\x00v2':
        raise ValueError('sin superbloque de sotFS')
    version, block_size, total, first, count, epoch, db_first, db_blocks, crc = struct.unpack_from('<IIQQQQQQQ', sb, 8)
    if version != 2 or block_size != BLOCK or crc != crc64(sb[:64]) or any(sb[72:]):
        raise ValueError('superbloque invalido')
    if total < MIN_BLOCKS or total * BLOCK > len(image) or (count, db_first, db_blocks) != layout(total) or first != 1:
        raise ValueError('el reparto del superbloque no es el de un disco de %d bloques' % total)
    return dict(total_blocks=total, epoch=epoch, log_first=first, log_blocks=count, db_first=db_first,
                db_blocks=db_blocks, crc=crc)


def read_image(path):
    """Devuelve (superbloque, registros válidos de la bitácora, había_resto). Lanza ValueError si el superbloque no verifica."""
    with open(path, 'rb') as f:
        image = f.read()
    sb = read_super(image)
    log = image[BLOCK:BLOCK * (1 + sb['log_blocks'])]
    records, pos, chain, seq = [], 0, sb['crc'], 1
    while pos + REC_HDR <= len(log):
        magic, kind, rsvd, length, rsvd2, rseq, rcrc = struct.unpack_from('<IHHIIQQ', log, pos)
        payload = log[pos + REC_HDR:pos + REC_HDR + length]
        ok = (magic == 0x43455253 and rsvd == 0 and rsvd2 == 0 and kind in TYPE_NAMES and length <= PAYLOAD_MAX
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
    return sb, records, leftover


# ---------------------------------------------------------------------- #
# sotDB: superbloque dual, árbol Merkle y cadena de libres                #
# ---------------------------------------------------------------------- #

PAGE = 4096
KEY_MAX, VAL_MAX, HASH_LEN = 128, 1024, 32
MAX_HEIGHT = 12
NODE_HEADER = 16
NODE_MIN_FILL = (PAGE - NODE_HEADER) // 5
FL_HEADER = 64
FL_PER_PAGE = (PAGE - FL_HEADER) // 8
ZERO_HASH = bytes(HASH_LEN)
SB_FIELDS = struct.Struct('<8sIIHHHHQQQ32sIIQQ32sQQ')       # los 152 bytes con sentido de un superbloque


class DbError(ValueError):
    """La zona de sotDB no verifica."""


def sha256(data):
    return hashlib.sha256(data).digest()


def _need(cond, why):
    if not cond:
        raise DbError(why)


def parse_db_super(page, slot):
    """Un superbloque de sotDB leído de la ranura `slot`, o DbError."""
    (magic, version, page_size, hash_id, hash_len, key_max, val_max, gen, page_count, root_page, root_hash, height,
     reserved, entries, fl_top, fl_hash, fl_next_seq, fl_consumed) = SB_FIELDS.unpack_from(page)
    _need(magic == b'SOTDB\x00SB', 'ranura %d: sin magia de sotDB' % slot)
    _need((version, page_size, hash_id, hash_len, key_max, val_max) == (1, PAGE, 1, HASH_LEN, KEY_MAX, VAL_MAX),
          'ranura %d: otro formato de sotDB' % slot)
    _need(sha256(page[:PAGE - HASH_LEN]) == page[PAGE - HASH_LEN:], 'ranura %d: la suma del superbloque no cierra' % slot)
    _need(reserved == 0 and not any(page[SB_FIELDS.size:PAGE - HASH_LEN]), 'ranura %d: relleno distinto de cero' % slot)
    _need(gen % 2 == slot and page_count >= 2, 'ranura %d: generacion %d fuera de su ranura' % (slot, gen))
    if root_page == 0:
        _need(height == 0 and entries == 0 and root_hash == ZERO_HASH, 'ranura %d: arbol vacio con campos' % slot)
    else:
        _need(2 <= root_page < page_count and 1 <= height <= MAX_HEIGHT, 'ranura %d: raiz fuera de rango' % slot)
    if fl_top == 0:
        _need(fl_next_seq == 0 and fl_consumed == 0 and fl_hash == ZERO_HASH, 'ranura %d: cadena vacia con campos' % slot)
    else:
        _need(2 <= fl_top < page_count and fl_next_seq >= 1 and fl_consumed <= fl_next_seq, 'ranura %d: cadena de libres incoherente' % slot)
    return dict(slot=slot, gen=gen, page_count=page_count, root_page=root_page, root_hash=root_hash, height=height,
                entries=entries, fl_top=fl_top, fl_hash=fl_hash, fl_next_seq=fl_next_seq, fl_consumed=fl_consumed)


class Db:
    """Una generación de sotDB leída y verificada entera desde su superbloque."""

    def __init__(self, zone, sb):
        self.zone, self.sb = zone, sb
        self.gen, self.root, self.height = sb['gen'], sb['root_hash'], sb['height']
        self.items = {}             # clave -> valor, en orden
        self.where = {}             # clave -> (página, offset del valor dentro de la página)
        self.tree_pages, self.chain_pages, self.free_pages = set(), set(), set()
        _need(sb['page_count'] * PAGE <= len(zone), 'la base dice tener mas paginas que la zona')
        if sb['root_page']:
            first = self._node(sb['root_page'], sb['root_hash'], sb['height'] - 1, True)
            _need(first is not None, 'la raiz no tiene entradas')
        _need(len(self.items) == sb['entries'], 'el superbloque dice %d claves y el arbol tiene %d' % (sb['entries'], len(self.items)))
        self._chain()

    def _page(self, page_no, expected, what):
        _need(2 <= page_no < self.sb['page_count'], '%s: la pagina %d cae fuera de la base' % (what, page_no))
        page = self.zone[page_no * PAGE:(page_no + 1) * PAGE]
        _need(sha256(page) == expected, '%s: la pagina %d no es la que apunta su padre (SHA-256)' % (what, page_no))
        return page

    def _node(self, page_no, expected, level, is_root):
        """Verifica el subárbol que cuelga de `page_no` y devuelve su primera clave."""
        page = self._page(page_no, expected, 'arbol')
        _need(page_no not in self.tree_pages, 'la pagina %d esta dos veces en el arbol' % page_no)
        self.tree_pages.add(page_no)
        kind, node_level, nkeys, used, gen = struct.unpack_from('<BBHIQ', page)
        _need(kind == (1 if level == 0 else 2) and node_level == level, 'pagina %d: tipo o nivel que no corresponde' % page_no)
        _need(NODE_HEADER <= used <= PAGE and not any(page[used:]), 'pagina %d: bytes despues de las entradas' % page_no)
        _need(gen <= self.gen and nkeys >= (1 if kind == 1 else 2), 'pagina %d: encabezado invalido' % page_no)
        _need(is_root or used - NODE_HEADER >= NODE_MIN_FILL, 'pagina %d: menos relleno que el minimo' % page_no)
        pos, previous, first = NODE_HEADER, None, None
        for _ in range(nkeys):
            if kind == 1:
                _need(pos + 4 <= used, 'pagina %d: entrada cortada' % page_no)
                klen, vlen = struct.unpack_from('<HH', page, pos)
                _need(klen <= KEY_MAX and vlen <= VAL_MAX and pos + 4 + klen + vlen <= used, 'pagina %d: entrada de hoja invalida' % page_no)
                key = page[pos + 4:pos + 4 + klen]
                self.items[key] = page[pos + 4 + klen:pos + 4 + klen + vlen]
                self.where[key] = (page_no, pos + 4 + klen)
                pos += 4 + klen + vlen
            else:
                _need(pos + 42 <= used, 'pagina %d: entrada cortada' % page_no)
                klen, child = struct.unpack_from('<HQ', page, pos)
                _need(klen <= KEY_MAX and pos + 42 + klen <= used, 'pagina %d: entrada interna invalida' % page_no)
                key = page[pos + 42:pos + 42 + klen]
                _need(self._node(child, page[pos + 10:pos + 42], level - 1, False) == key,
                      'pagina %d: la clave de un puntero no es la primera de su hija' % page_no)
                pos += 42 + klen
            _need(previous is None or key > previous, 'pagina %d: claves que no crecen' % page_no)
            previous = key
            first = key if first is None else first
        _need(pos == used, 'pagina %d: las entradas no terminan donde dice el encabezado' % page_no)
        return first

    def _chain(self):
        """La cadena de libres, del tope hasta donde llega el cursor. Lo de más abajo ya se reutilizó."""
        sb = self.sb
        page_no, expected, end = sb['fl_top'], sb['fl_hash'], sb['fl_next_seq']
        while end > sb['fl_consumed']:
            page = self._page(page_no, expected, 'cadena de libres')
            _need(page_no not in self.chain_pages and page_no not in self.tree_pages, 'la pagina %d esta en la cadena y en otro lado' % page_no)
            self.chain_pages.add(page_no)
            kind, rsvd8, count, rsvd32, gen, first_seq, next_page = struct.unpack_from('<BBHIQQQ', page)
            _need(kind == 3 and rsvd8 == 0 and rsvd32 == 0 and 1 <= count <= FL_PER_PAGE and gen <= self.gen,
                  'pagina %d: encabezado de cadena invalido' % page_no)
            _need(first_seq + count == end, 'pagina %d: la secuencia de libres no encadena' % page_no)
            _need(not any(page[FL_HEADER + 8 * count:]), 'pagina %d: bytes despues de las entradas' % page_no)
            _need((next_page == 0) == (first_seq == 0), 'pagina %d: fin de cadena incoherente' % page_no)
            for i, freed in enumerate(struct.unpack_from('<%dQ' % count, page, FL_HEADER)):
                if first_seq + i >= sb['fl_consumed']:
                    _need(2 <= freed < sb['page_count'] and freed not in self.free_pages, 'pagina libre %d repetida o fuera de rango' % freed)
                    self.free_pages.add(freed)
            page_no, expected, end = next_page, page[32:64], first_seq
        _need(not (self.free_pages & (self.tree_pages | self.chain_pages)), 'una pagina libre sigue en uso')

    # ---- las claves del almacén de artefactos (core/sotfs/store.h) ----

    def mrepros(self):
        """Los .mrepro, en orden de secuencia: lista de (secuencia, bytes)."""
        found = [(int.from_bytes(k[7:], 'big'), v) for k, v in sorted(self.items.items()) if k.startswith(b'mrepro/')]
        _need(all(len(k) == 15 for k in self.items if k.startswith(b'mrepro/')), 'una clave mrepro/ sin secuencia de 8 bytes')
        _need([seq for seq, _ in found] == list(range(1, len(found) + 1)), 'las secuencias de .mrepro no son 1..n')
        nxt = self.items.get(b'meta/mrepro-next')
        _need(nxt is None and not found or nxt is not None and len(nxt) == 8 and struct.unpack('<Q', nxt)[0] == len(found) + 1,
              'meta/mrepro-next no es la cantidad de .mrepro mas uno')
        return found

    def mrepro_place(self, seq):
        """Dónde está, en la zona, el valor del .mrepro `seq`: (página, offset)."""
        return self.where[b'mrepro/' + seq.to_bytes(8, 'big')]

    def blobs(self):
        """Los blobs, rearmados desde sus trozos y comparados con su manifiesto: nombre -> contenido."""
        out, used = {}, set()
        for key, manifest in self.items.items():
            if not key.startswith(b'manifest/'):
                continue
            name = key[9:]
            _need(len(manifest) == 40, 'manifiesto de %r con otra forma' % name)
            length, chunks = struct.unpack_from('<II', manifest)
            _need(chunks == (length + 1023) // 1024, 'manifiesto de %r: cantidad de trozos' % name)
            keys = [b'blob/' + name + b'/' + i.to_bytes(4, 'big') for i in range(chunks)]
            _need(all(k in self.items for k in keys), 'al blob %r le falta un trozo' % name)
            content = b''.join(self.items[k] for k in keys)
            _need(len(content) == length and all(len(self.items[k]) == 1024 for k in keys[:-1]), 'blob %r: trozos de otro tamaño' % name)
            _need(sha256(content) == manifest[8:], 'blob %r: su SHA-256 no es el del manifiesto' % name)
            out[name.decode()] = content
            used.update(keys)
        _need(all(k in used for k in self.items if k.startswith(b'blob/')), 'hay trozos que no son de ningun manifiesto')
        return out


def db_superblocks(zone):
    """Los superbloques válidos de la zona, del más nuevo al más viejo."""
    found = []
    for slot in (0, 1):
        try:
            found.append(parse_db_super(zone[slot * PAGE:(slot + 1) * PAGE], slot))
        except DbError:
            pass
    return sorted(found, key=lambda sb: -sb['gen'])


def db_zone(path):
    """Los bytes de la zona de sotDB de una imagen de sotFS."""
    with open(path, 'rb') as f:
        image = f.read()
    sb = read_super(image)
    return image[sb['db_first'] * BLOCK:(sb['db_first'] + sb['db_blocks']) * BLOCK]


def read_db(path, older=False):
    """La generación vigente de la zona de sotDB (o, con `older`, la del otro superbloque), verificada entera."""
    zone = db_zone(path)
    supers = db_superblocks(zone)
    _need(supers, 'ninguna de las dos ranuras tiene un superbloque valido')
    _need(not older or len(supers) == 2, 'no hay un segundo superbloque valido')
    return Db(zone, supers[1 if older else 0])


def main():
    sb, records, leftover = read_image(sys.argv[1])
    print('sotFS: %d bloques (bitacora %d, sotDB %d desde el %d), %d registros validos%s' % (
        sb['total_blocks'], sb['log_blocks'], sb['db_blocks'], sb['db_first'], len(records),
        ', con un resto sin verificar' if leftover else ''))
    for r in records:
        print('fs%d %s %d bytes' % (r.seq, TYPE_NAMES.get(r.kind, '?'), len(r.payload)))
    try:
        db = read_db(sys.argv[1])
    except DbError as why:
        print('sotDB: NO VERIFICA: %s' % why)
        return 1
    print('sotDB: generacion %d, %d claves, %d niveles, raiz %s; %d paginas de arbol, %d de cadena, %d libres' % (
        db.gen, len(db.items), db.height, db.root.hex(), len(db.tree_pages), len(db.chain_pages), len(db.free_pages)))
    for seq, artifact in db.mrepros():
        m = parse_mrepro(artifact)
        print('mrepro #%d slot=%d tap=%d contrato=%d@%d gemelo=%d entrada=%s' % (
            seq, m['slot'], m['tap_seq'], m['contract_status'], m['err_at'], m['twin_status'], m['input'].hex()))
    for name, content in sorted(db.blobs().items()):
        print('blob %s %d bytes sha256=%s' % (name, len(content), sha256(content).hex()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
