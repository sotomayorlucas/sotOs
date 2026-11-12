#!/usr/bin/env python3
"""mgmt_vectors · la TERCERA implementacion del protocolo del canal de control, y la que genera los vectores de prueba.

El protocolo (docs/management-plane.md §4) tiene dos implementaciones de produccion, en C (el guest: src/mgmtd/) y en
Rust (el host: host/sothostd/src/ctl.rs).  Si las dos se escribieron leyendo el mismo documento, un error de lectura se
repite en las dos y los tests de cada una pasan.  Esta tercera, en Python y escrita aparte, genera los vectores que las
DOS consumen; para que un malentendido pase tiene que repetirse tres veces.

Genera, en tests/vectors/:
  mgmt-cbor.tsv     `ok|bad <TAB> hex <TAB> comentario`: CBOR canonico que se acepta, y no canonico que se rechaza
  mgmt-frames.tsv   mensajes completos con su payload y su trama (SYNC | LEN | payload | CRC32C)

Y se AUTOVERIFICA: todo `ok` valida, todo `bad` se rechaza, y todo `ok` decodificado y re-codificado da los mismos bytes
(la biyeccion canonica).  `--check` falla si los archivos commiteados no son los que salen de aca.

Stdlib solamente.
"""
import argparse
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "vectors"

DEPTH_MAX, STR_MAX, COUNT_MAX, ITEMS_MAX = 8, 4096, 256, 2048
PAYLOAD_MAX = 8192

# ───────────────────────────── CRC32C ─────────────────────────────

def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    return c ^ 0xFFFFFFFF

assert crc32c(b"123456789") == 0xE3069283, "CRC32C de referencia"

# ───────────────────────────── CBOR canonico: codificador ─────────────────────────────

def head(major: int, v: int) -> bytes:
    m = major << 5
    if v < 24:
        return bytes([m | v])
    for ai, nb in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < (1 << (8 * nb)):
            return bytes([m | ai]) + v.to_bytes(nb, "big")
    raise ValueError("entero fuera de rango")

class NInt:
    """Entero negativo -1 - n (para poder representar el rango completo)."""
    def __init__(self, n): self.n = n

def enc(v) -> bytes:
    if v is True: return b"\xf5"
    if v is False: return b"\xf4"
    if v is None: return b"\xf6"
    if isinstance(v, NInt): return head(1, v.n)
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        ks = list(v.keys())
        assert ks == sorted(ks) and all(isinstance(k, int) and k >= 0 for k in ks), "claves enteras crecientes"
        return head(5, len(v)) + b"".join(head(0, k) + enc(v[k]) for k in ks)
    raise TypeError(type(v))

# ───────────────────────────── CBOR canonico: decodificador estricto (independiente del de C y del de Rust) ─────────────────────────────

class Bad(Exception):
    pass

class Reader:
    def __init__(self, b):
        self.b, self.i, self.items = b, 0, 0

    def take(self, n):
        if self.i + n > len(self.b): raise Bad("truncado")
        s = self.b[self.i:self.i + n]; self.i += n; return s

    def head(self):
        ib = self.take(1)[0]
        major, ai = ib >> 5, ib & 31
        if major == 6: raise Bad("tag")
        if major == 7:
            if ai not in (20, 21, 22): raise Bad("simple/float/undefined")
            return major, ai
        if ai < 24: return major, ai
        if ai > 27: raise Bad("indefinido/reservado")
        nb = 1 << (ai - 24)
        v = int.from_bytes(self.take(nb), "big")
        if v < (24, 0x100, 0x10000, 0x100000000)[ai - 24]: raise Bad("no minimal")
        return major, v

    def value(self, depth=0):
        if depth > DEPTH_MAX: raise Bad("profundidad")
        self.items += 1
        if self.items > ITEMS_MAX: raise Bad("demasiados items")
        major, arg = self.head()
        if major == 0: return arg
        if major == 1: return NInt(arg)
        if major == 7: return {20: False, 21: True, 22: None}[arg]
        if major in (2, 3):
            if arg > STR_MAX: raise Bad("cadena larga")
            raw = self.take(arg)
            if major == 2: return bytes(raw)
            try: return bytes(raw).decode("utf-8")        # el decodificador de Python ES estricto (rechaza sustitutos, largos no minimos)
            except UnicodeDecodeError: raise Bad("utf8")
        if major == 4:
            if arg > COUNT_MAX: raise Bad("arreglo largo")
            return [self.value(depth + 1) for _ in range(arg)]
        if major == 5:
            if arg > COUNT_MAX: raise Bad("mapa largo")
            out, last = {}, None
            for _ in range(arg):
                self.items += 1
                if self.items > ITEMS_MAX: raise Bad("demasiados items")
                km, k = self.head()
                if km != 0: raise Bad("clave no entera")
                if last is not None and k <= last: raise Bad("claves desordenadas o repetidas")
                last = k
                out[k] = self.value(depth + 1)
            return out
        raise Bad("mayor")

def decode(b: bytes):
    r = Reader(b)
    v = r.value()
    if r.i != len(b): raise Bad("bytes sobrantes")
    return v

def valid(hexs: str) -> bool:
    try:
        decode(bytes.fromhex(hexs)); return True
    except Bad:
        return False

# ───────────────────────────── los vectores ─────────────────────────────

def h(b: bytes) -> str: return b.hex()

def cbor_vectors():
    ok = []
    # RFC 8949 Apendice A, los que son canonicos y entran en el subconjunto
    for hx, c in [
        ("00", "0"), ("01", "1"), ("0a", "10"), ("17", "23"), ("1818", "24"), ("1819", "25"), ("1864", "100"),
        ("1903e8", "1000"), ("1a000f4240", "1000000"), ("1b000000e8d4a51000", "10^12"), ("1bffffffffffffffff", "2^64-1"),
        ("20", "-1"), ("29", "-10"), ("3863", "-100"), ("3903e7", "-1000"), ("3bffffffffffffffff", "-2^64"),
        ("f4", "false"), ("f5", "true"), ("f6", "null"),
        ("60", "\"\""), ("6161", "\"a\""), ("6449455446", "\"IETF\""), ("62225c", "\"\\\"\\\\\""), ("62c3bc", "\"\\u00fc\""),
        ("63e6b0b4", "\"\\u6c34\""), ("64f0908591", "\"\\ud800\\udd51\" (U+10151)"),
        ("40", "h''"), ("4401020304", "h'01020304'"),
        ("80", "[]"), ("83010203", "[1,2,3]"), ("8301820203820405", "[1,[2,3],[4,5]]"),
        ("a0", "{}"), ("a201020304", "{1:2,3:4}"),
    ]:
        ok.append((hx, "RFC 8949 A: " + c))
    # limites exactos
    ok.append((h(enc("a" * STR_MAX)), "texto de 4096 bytes: el tope"))
    ok.append((h(enc(b"\x00" * STR_MAX)), "bytes de 4096: el tope"))
    ok.append((h(enc([0] * COUNT_MAX)), "arreglo de 256: el tope"))
    ok.append((h(enc({i: 0 for i in range(COUNT_MAX)})), "mapa de 256: el tope"))
    d = 1
    for _ in range(DEPTH_MAX): d = [d]
    ok.append((h(enc(d)), "8 arreglos anidados y una hoja: profundidad 8"))
    d = []
    for _ in range(DEPTH_MAX): d = [d]
    ok.append((h(enc(d)), "9 arreglos anidados, el de adentro vacio: profundidad 8"))
    ok.append((h(enc({0: 1, 1: 2, 5: 3, 200: 4, 70000: 5})), "mapa con claves de distinto ancho, en orden"))
    ok.append((h(enc("café ñ 日本 \U0001F600")), "UTF-8 multibyte de 2, 3 y 4 bytes"))
    ok.append((h(enc("\x00\x01\x1f")), "controles C0 en un texto: validos para CBOR (el filtrado es de la capa de arriba)"))

    bad = []
    for hx, c in [
        ("1800", "0 en un byte de argumento: no minimal"), ("1817", "23 en un byte: no minimal"),
        ("1900ff", "255 en 2 bytes: no minimal"), ("1a0000ffff", "65535 en 4 bytes: no minimal"),
        ("1b00000000ffffffff", "2^32-1 en 8 bytes: no minimal"), ("3800", "-1 en un byte: no minimal"),
        ("5801ff", "bytes: largo 1 en 1 byte de argumento"), ("7800", "texto: largo 0 en 1 byte"), ("9800", "arreglo: cuenta 0 en 1 byte"),
        ("5fff", "bytes de longitud indefinida"), ("7fff", "texto de longitud indefinida"), ("9fff", "arreglo indefinido"), ("bfff", "mapa indefinido"),
        ("1c", "ai=28 reservado"), ("1d", "ai=29 reservado"), ("1e", "ai=30 reservado"), ("1f", "ai=31 sin contexto"),
        ("f90000", "float16"), ("fa00000000", "float32"), ("fb0000000000000000", "float64"), ("f7", "undefined"),
        ("f0", "simple 16"), ("f820", "simple de 1 byte"), ("e0", "simple 0"), ("f3", "simple 19"), ("f8ff", "simple 255"),
        ("c11a514b67b0", "tag 1 (fecha)"), ("c074323031332d30332d32315432303a30343a30305a", "tag 0"), ("d82076687474703a2f2f7777772e6578616d706c652e636f6d", "tag 32"),
        ("a203040102", "mapa con claves DESORDENADAS"), ("a201020102", "mapa con claves REPETIDAS"),
        ("a1616101", "mapa con clave de texto"), ("a14101", "mapa con clave bytes"), ("a1f401", "mapa con clave booleana"),
        ("62c328", "UTF-8: continuador invalido"), ("62c080", "UTF-8: C0 80 (largo no minimo de U+0000)"), ("62c180", "UTF-8: C1 80"),
        ("63e08080", "UTF-8: E0 80 80 (largo no minimo)"), ("63eda080", "UTF-8: sustituto U+D800"), ("63edbfbf", "UTF-8: sustituto U+DFFF"),
        ("64f4908080", "UTF-8: U+110000, fuera de rango"), ("64f0808080", "UTF-8: F0 80 80 80 (largo no minimo)"), ("61ff", "UTF-8: 0xFF"), ("61bf", "UTF-8: continuador suelto"),
        ("62e282", "UTF-8: secuencia cortada"),
        ("0000", "dos valores: bytes sobrantes"), ("00ff", "un valor y basura"), ("", "vacio"),
        ("1903", "truncado: falta un byte de argumento"), ("6461", "texto: dice 4 y trae 1"),
        ("8301", "arreglo: dice 3 y trae 1"),
    ]:
        bad.append((hx, c))     # `self_check` EXIGE que Python rechace cada uno: un «malo» que se acepta es un error mio
    bad.append((h(enc("a" * (STR_MAX + 1))), "texto de 4097: pasa el tope"))
    bad.append((h(enc(b"\x00" * (STR_MAX + 1))), "bytes de 4097: pasa el tope"))
    bad.append((h(enc([0] * (COUNT_MAX + 1))), "arreglo de 257: pasa el tope"))
    bad.append((h(enc({i: 0 for i in range(COUNT_MAX + 1)})), "mapa de 257: pasa el tope"))
    d = 1
    for _ in range(DEPTH_MAX + 1): d = [d]
    bad.append((h(enc(d)), "9 arreglos anidados y una hoja: profundidad 9"))
    d = []
    for _ in range(DEPTH_MAX + 2): d = [d]
    bad.append((h(enc(d)), "10 arreglos anidados: profundidad 9"))
    # demasiados items: arreglos de arreglos de ceros hasta pasar 2048 items en total
    bad.append((h(enc([[0] * 200] * 11)), "mas de 2048 items en total"))
    return ok, bad


def message(type_, id_, op=None, status=None, body=None):
    m = {0: 1, 1: type_, 2: id_}
    if op is not None: m[3] = op
    if status is not None: m[4] = status
    if body is not None: m[5] = body
    return enc(dict(sorted(m.items())))


def frame(payload: bytes) -> bytes:
    n = struct.pack(">H", len(payload))
    return b"\x5e\xa7" + n + payload + struct.pack(">I", crc32c(n + payload))


def frame_vectors():
    M = [
        (0, 0, None, None, {0: 1, 1: 1, 2: "sothostd/0.1", 3: ["ro"]}, "HELLO del host"),
        (1, 0, None, None, {0: 1, 1: "a1b2c3d", 2: [], 3: ["ro"], 4: 42}, "HELLO_ACK del guest"),
        (2, 1, 0, None, None, "REQ ping, sin body"),
        (2, 2, 3, None, {0: 0}, "REQ processes con argumentos"),
        (3, 2, 3, 0, [{0: 1, 1: "init"}, {0: 2, 1: "é日本"}], "RSP ok con un arreglo de mapas"),
        (3, 3, 9, 3, None, "RSP DENIED a la op 9 (control de sotabi): no hay capacidad"),
        (4, 0, None, 1, {0: "sin version comun"}, "ERR BADVER"),
        (2, 2**64 - 1, 65535, None, None, "REQ con id y op en su maximo"),
        (3, 7, 1, 0, {0: 123456789, 1: 4096, 2: NInt(0)}, "RSP health con un entero negativo"),
    ]
    rows = []
    for t, i, op, st, body, c in M:
        p = message(t, i, op, st, body)
        rows.append((t, i, op, st, body is not None and enc(body).hex() or "-", p.hex(), frame(p).hex(), c))
    return rows


def self_check(ok, bad, frames):
    for hx, c in ok:
        v = decode(bytes.fromhex(hx))
        assert enc(v).hex() == hx, f"{c}: no es biyectivo ({enc(v).hex()} != {hx})"
    for hx, c in bad:
        assert not valid(hx), f"se esperaba que Python rechace: {c} ({hx[:40]})"
    for t, i, op, st, body, payload, fr, c in frames:
        assert decode(bytes.fromhex(payload))
        assert bytes.fromhex(fr)[:2] == b"\x5e\xa7" and len(bytes.fromhex(fr)) == len(bytes.fromhex(payload)) + 8
    assert len({hx for hx, _ in ok}) == len(ok), "vector repetido en ok"


def render():
    ok, bad = cbor_vectors()
    frames = frame_vectors()
    self_check(ok, bad, frames)
    cb = ["# GENERADO por tools/mgmt_vectors.py -- no editar.  ok|bad <TAB> hex <TAB> comentario"]
    cb += [f"ok\t{hx}\t{c}" for hx, c in ok] + [f"bad\t{hx}\t{c}" for hx, c in bad]
    fr = ["# GENERADO por tools/mgmt_vectors.py -- no editar.  type <TAB> id <TAB> op|- <TAB> status|- <TAB> body-hex|- <TAB> payload-hex <TAB> trama-hex <TAB> comentario"]
    fr += [f"{t}\t{i}\t{'-' if op is None else op}\t{'-' if st is None else st}\t{b}\t{p}\t{f}\t{c}" for t, i, op, st, b, p, f, c in frames]
    return {"mgmt-cbor.tsv": "\n".join(cb) + "\n", "mgmt-frames.tsv": "\n".join(fr) + "\n"}, len(ok), len(bad), len(frames)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="falla si los archivos commiteados no son los generados")
    ap.add_argument("--corpus", metavar="DIR", help="escribe los vectores como archivos binarios: semillas para el fuzzer")
    a = ap.parse_args()
    files, nok, nbad, nfr = render()
    if a.corpus:
        import hashlib
        d = pathlib.Path(a.corpus); d.mkdir(parents=True, exist_ok=True)
        n = 0
        for name in files:
            for line in files[name].splitlines():
                if line.startswith("#") or not line:
                    continue
                cols = line.split("\t")
                # mgmt-cbor.tsv: la columna 1 es el hex; mgmt-frames.tsv: el payload (5) y la trama (6)
                for hx in ([cols[1]] if name == "mgmt-cbor.tsv" else [cols[5], cols[6]]):
                    b = bytes.fromhex(hx)
                    (d / hashlib.sha1(b).hexdigest()).write_bytes(b); n += 1
        print(f"corpus: {n} semillas en {d}")
        return
    if a.check:
        bad = [n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_text(encoding="utf-8") != t]
        if bad:
            print("FAIL · desactualizado:", ", ".join(bad), "· corre `python3 tools/mgmt_vectors.py`")
            sys.exit(1)
        print(f"OK · los vectores commiteados son los generados ({nok} ok, {nbad} bad, {nfr} tramas)")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    for n, t in files.items():
        (OUT / n).write_text(t, encoding="utf-8")
    print(f"escritos {nok} vectores ok, {nbad} bad, {nfr} tramas en {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
