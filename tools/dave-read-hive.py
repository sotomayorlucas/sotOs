#!/usr/bin/env python3
"""daVE · lee VALORES de una colmena del registro de Windows (formato regf) sin dependencias.  Para MEDIR lo que la persona de
daVE tiene que contestar (idioma, paginas de codigos…) en vez de escribirlo de memoria.

Uso: dave-read-hive.py COLMENA 'Ruta\\De\\Clave' [valor ...]      (sin valores: lista todos los de la clave)
Solo lee: celdas nk (clave), vk (valor), listas lf/lh/li/ri.  Datos REG_SZ/EXPAND_SZ/MULTI_SZ/DWORD/QWORD/BINARY."""
import struct, sys

class Hive:
    def __init__(self, path):
        self.b = open(path, "rb").read()
        assert self.b[:4] == b"regf", "no es una colmena regf"
        self.root = struct.unpack_from("<I", self.b, 0x24)[0]

    def cell(self, off):
        o = 0x1000 + off
        size = struct.unpack_from("<i", self.b, o)[0]
        return o + 4, -size if size < 0 else size

    def subkeys(self, nk):
        n = struct.unpack_from("<I", self.b, nk + 0x14)[0]
        lst = struct.unpack_from("<I", self.b, nk + 0x1C)[0]
        if not n or lst == 0xFFFFFFFF:
            return []
        return list(self._list(lst))

    def _list(self, off):
        o, _ = self.cell(off)
        sig = self.b[o:o + 2]; cnt = struct.unpack_from("<H", self.b, o + 2)[0]
        if sig in (b"lf", b"lh"):
            for i in range(cnt):
                yield struct.unpack_from("<I", self.b, o + 4 + i * 8)[0]
        elif sig == b"li":
            for i in range(cnt):
                yield struct.unpack_from("<I", self.b, o + 4 + i * 4)[0]
        elif sig == b"ri":
            for i in range(cnt):
                yield from self._list(struct.unpack_from("<I", self.b, o + 4 + i * 4)[0])

    def name(self, nk):
        flags = struct.unpack_from("<H", self.b, nk + 2)[0]
        ln = struct.unpack_from("<H", self.b, nk + 0x48)[0]
        raw = self.b[nk + 0x4C:nk + 0x4C + ln]
        return raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le")

    def key(self, path):
        nk, _ = self.cell(self.root)
        for comp in [c for c in path.split("\\") if c]:
            for sk in self.subkeys(nk):
                o, _ = self.cell(sk)
                if self.name(o).lower() == comp.lower():
                    nk = o; break
            else:
                return None
        return nk

    def values(self, nk):
        n = struct.unpack_from("<I", self.b, nk + 0x24)[0]
        lst = struct.unpack_from("<I", self.b, nk + 0x28)[0]
        if not n or lst == 0xFFFFFFFF:
            return {}
        lo, _ = self.cell(lst); out = {}
        for i in range(n):
            vo, _ = self.cell(struct.unpack_from("<I", self.b, lo + i * 4)[0])
            ln, dlen, doff, typ, flags = struct.unpack_from("<HIIIH", self.b, vo + 2)
            nm = self.b[vo + 0x14:vo + 0x14 + ln]
            nm = (nm.decode("latin-1") if flags & 1 else nm.decode("utf-16-le")) if ln else "(predeterminado)"
            inline = dlen & 0x80000000; dlen &= 0x7FFFFFFF
            if inline:
                data = struct.pack("<I", doff)[:dlen]
            else:
                do, _ = self.cell(doff); data = self.b[do:do + dlen]
            out[nm] = (typ, data)
        return out


def show(typ, data):
    if typ in (1, 2):
        return data.decode("utf-16-le", "replace").rstrip("\0")
    if typ == 7:
        return [s for s in data.decode("utf-16-le", "replace").split("\0") if s]
    if typ == 4:
        return struct.unpack_from("<I", data)[0]
    if typ == 11:
        return struct.unpack_from("<Q", data)[0]
    return data.hex()


if __name__ == "__main__":
    h = Hive(sys.argv[1]); k = h.key(sys.argv[2])
    if k is None:
        sys.exit(f"no existe la clave {sys.argv[2]}")
    vals = h.values(k); want = sys.argv[3:] or list(vals)
    for w in want:
        if w in vals:
            print(f"{w} = {show(*vals[w])!r} (tipo {vals[w][0]})")
        else:
            print(f"{w} = (no esta)")
