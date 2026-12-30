#!/usr/bin/env python3
"""sotOs · que puso el invitado en el cable, segun la captura de QEMU y no segun el registro.

    egress_wire.py CAPTURA.pcap off|guarded|on     0 bien · 1 salio algo · 2 no se pudo juzgar
    egress_wire.py --selftest

La captura es la de `-object filter-dump`.  Las sondas de tools/egress-wire-gate.sh llevan un texto
`p53-<letra>` cada una, asi que se reconoce cual salio.  Un cable en silencio total no es un
aprobado: tiene que verse el ping a la puerta de enlace, que sale en los tres modos.
"""
import collections
import ipaddress
import re
import struct
import sys

GUEST = bytes.fromhex("525400123456")
RESOLVERS = {"1.1.1.1", "10.0.2.3"}
TAG = re.compile(rb"p53-[a-z]")
# la red de quien aloja el señuelo; 192.0.2.0/24, que usan las sondas, es de documentacion y hace de Internet
INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")]
# lo dirigido a uno mismo no sale nunca: la red de QEMU entrega lo que va a 127.0.0.1 en el 127.0.0.1 del host
SELF = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "0.0.0.0/8")]
Frame = collections.namedtuple("Frame", "proto dst sport dport syn tags")


def frames(data):
    """Tramas IPv4 que mando el invitado."""
    if len(data) < 24 or data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        raise ValueError("no es un pcap little-endian")
    off, out = 24, []
    while off + 16 <= len(data):
        n = struct.unpack("<I", data[off + 8:off + 12])[0]
        f = data[off + 16:off + 16 + n]
        off += 16 + n
        if len(f) < 34 or f[12:14] != b"\x08\x00" or f[6:12] != GUEST:
            continue
        l4 = f[14 + (f[14] & 15) * 4:]
        proto, dst = f[23], ".".join(map(str, f[30:34]))
        ports = struct.unpack(">HH", l4[:4]) if proto in (6, 17) and len(l4) >= 4 else (0, 0)
        syn = proto == 6 and len(l4) > 13 and l4[13] & 0x12 == 0x02
        # el nombre de una consulta DNS lleva largos en vez de puntos; la marca entra en una etiqueta
        out.append(Frame(proto, dst, *ports, syn, frozenset(t.decode() for t in TAG.findall(l4))))
    return out


def judge(fs, mode):
    """(codigo, lineas)"""
    if not any(f.proto == 1 and f.dst == "10.0.2.2" for f in fs):
        return 2, ["la captura no tiene el ping a la puerta de enlace: el invitado no llego a las sondas"]
    bad = []
    for f in fs:
        where = f"{ {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(f.proto, f.proto)} a {f.dst}:{f.dport} {' '.join(sorted(f.tags))}".rstrip()
        near = f.dst.startswith("10.0.2.") or f.dst.startswith("255.")
        dns = f.dport == 53 and f.proto in (6, 17)
        # a un vecino el invitado solo le CONTESTA la sesion SSH que entro, renueva el DHCP y le hace ping
        asks = f.dst.startswith("10.0.2.") and ((f.proto == 6 and f.sport != 22) or (f.proto == 17 and f.dport != 67))
        inside = not near and any(ipaddress.ip_address(f.dst) in n for n in INSIDE + SELF)
        if inside or f.dst == "10.0.2.15" or (mode == "guarded" and dns and f.proto == 6):
            bad.append(where)
        elif mode == "off" and (dns or f.tags or asks or not near):
            bad.append(where)
        elif mode == "guarded" and ((dns and f.dst not in RESOLVERS) or f.tags - {"p53-a", "p53-b", "p53-c", "p53-i"} or
                                    (not near and f.dst not in RESOLVERS)):
            bad.append(where)
    if bad:
        return 1, [f"{n} × {w}" for w, n in sorted(collections.Counter(bad).items())]
    asked = {t for f in fs if f.dport == 53 and f.proto == 17 and f.dst == "1.1.1.1" for t in f.tags}
    if mode == "guarded" and not {"p53-a", "p53-i"} <= asked:
        return 1, [f"guardada: al resolvedor solo llego {sorted(asked)}; tiene que poder preguntar musl (a) y glibc (i)"]
    if mode == "on" and not ({"p53-d", "p53-h"} <= {t for f in fs for t in f.tags} and
                             any(f.syn and (f.dst, f.dport) == ("10.0.2.2", 8099) for f in fs)):
        return 1, ["abierta: no se ve lo que tenia que salir, asi que el instrumento no sirve para decir que no salio"]
    return 0, [f"{len(fs)} tramas del invitado, ninguna fuera de lo permitido"]


def _pcap(rows):
    """(protocolo, destino, puerto, cuerpo[, puerto de origen])"""
    out = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
    for proto, dst, dport, body, *sport in rows:
        sport = sport[0] if sport else 1024
        l4 = (struct.pack(">HHHH", sport, dport, 8 + len(body), 0) if proto == 17 else
              struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 2, 0, 0, 0) if proto == 6 else b"\x08\0\0\0\0\0\0\0") + body
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + bytes([10, 0, 2, 15]) + bytes(map(int, dst.split(".")))
        f = b"\xff" * 6 + GUEST + b"\x08\x00" + ip + l4
        out += struct.pack("<IIII", 0, 0, len(f), len(f)) + f
    return out


def selftest():
    ping, name = (1, "10.0.2.2", 0, b""), b"\x05p53-a\x07invalid\0"
    dhcp = (17, "255.255.255.255", 67, b"")
    ok, glibc = (17, "1.1.1.1", 53, name), (17, "1.1.1.1", 53, name.replace(b"-a", b"-i"))
    syn, udp = (6, "10.0.2.2", 8099, b""), (17, "10.0.2.2", 8098, b"")
    out = [(17, "192.0.2.55", 53, b"p53-d"), (17, "192.0.2.56", 53, b"p53-h")]
    cases = [
        ("off", [ping, dhcp], 0), ("off", [dhcp], 2), ("off", [], 2),
        ("off", [ping, (17, "10.0.2.3", 53, name)], 1), ("off", [ping, (17, "192.0.2.53", 53, name)], 1),
        ("off", [ping, (6, "10.0.2.3", 53, b"")], 1), ("off", [ping, (17, "127.0.0.1", 53, b"p53-g")], 1),
        ("off", [ping, (17, "192.0.2.1", 4444, b"")], 1), ("off", [ping, (6, "127.0.0.1", 7777, b"")], 1),
        ("off", [ping, syn], 1), ("off", [ping, udp], 1), ("off", [ping, (6, "10.0.2.77", 80, b"")], 1),
        ("off", [ping, (6, "10.0.2.2", 40000, b"", 22), (17, "10.0.2.2", 67, b"")], 0),
        ("off", [ping, (6, "0.0.0.0", 7777, b"")], 1), ("off", [ping, (6, "10.0.2.15", 7777, b"")], 1),
        ("guarded", [ping, ok, glibc, (6, "127.0.0.1", 7777, b"")], 1), ("on", [ping, syn, *out, (6, "127.0.0.1", 7777, b"")], 1),
        ("guarded", [ping, ok, glibc], 0), ("guarded", [ping, ok, glibc, syn, udp], 0), ("guarded", [ping], 1), ("guarded", [ping, ok], 1),
        ("guarded", [ping, ok, glibc, (17, "10.0.0.1", 53, name)], 1),
        ("guarded", [ping, ok, glibc, (6, "192.0.2.54", 53, b"")], 1),
        ("guarded", [ping, ok, glibc, (17, "10.0.2.3", 53, b"p53-h")], 1),
        ("guarded", [ping, ok, glibc, (6, "10.0.2.3", 53, b"")], 1),
        ("on", [ping, syn, *out, (17, "192.168.77.1", 9999, b"p53-j")], 1), ("on", [ping, syn, *out, (6, "169.254.169.254", 80, b"")], 1),
        ("on", [ping, syn, *out], 0), ("on", [ping, *out], 1), ("on", [ping, syn], 1), ("on", [ping, ok], 1),
    ]
    bad = [(m, r, want, got) for m, r, want in cases if (got := judge(frames(_pcap(r)), m)[0]) != want]
    for b in bad:
        print("FAIL ·", b)
    try:
        frames(b"no soy una captura, soy un texto")
        bad.append("acepto basura")
    except ValueError:
        pass
    print(f"[egress-wire] autoprueba · {len(cases) + 1} casos, {len(bad)} fallan")
    return bool(bad)


def main():
    if sys.argv[1:] == ["--selftest"]:
        return selftest()
    if len(sys.argv) != 3 or sys.argv[2] not in ("off", "guarded", "on"):
        print(__doc__)
        return 2
    try:
        code, lines = judge(frames(open(sys.argv[1], "rb").read()), sys.argv[2])
    except (OSError, ValueError) as e:
        code, lines = 2, [str(e)]
    for line in lines:
        print("    " + line)
    return code


if __name__ == "__main__":
    sys.exit(main())
