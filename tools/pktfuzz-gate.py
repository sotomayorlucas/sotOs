#!/usr/bin/env python3
"""pktfuzz · tramas hostiles en la red no tiran ni cuelgan a orch.

  tools/pktfuzz-gate.py [--frames N] [--seed S]

Punto H10 de docs/hardening.md, primer paso.  La pila TCP/IP del sensor
(src/sotnet: arp, dhcp, dns, ipv6, tcp) y lwIP corren DENTRO de orch, el proceso
que tiene las caps de todo: un parser que se cuelga o explota con una trama de
afuera se lleva el sensor entero.  Antes de sacarlos de orch hay que saber si
aguantan.  Este gate inyecta tramas Ethernet malformadas directo a la cola RX de
virtio-net (filter-redirector de QEMU, sin tocar slirp) mientras la sesion descarga en bucle (orch solo atiende la RX cuando lucAs sirve
una syscall de red), y exige:

  1. ningun fallo del host durante ni despues de la rafaga;
  2. la shell del atacante contesta;
  3. la red sigue andando: la sesion baja un archivo del host despues.

Las tramas salen de plantillas validas (ARP, IPv4/TCP con opciones, UDP/DNS,
UDP/DHCP, IPv6 con cabeceras de extension) mutadas con una semilla fija:
longitudes que mienten, opciones que se pasan del paquete, fragmentos, flags
imposibles.  Con la misma semilla, las mismas tramas.

Mutante: -DMUT_PKTFUZZ_ARP en src/sotnet/sotnet.c (handle_arp confia en hlen y
desreferencia NULL con hlen=255): el gate tiene que dar FAIL.
"""
import argparse
import functools
import http.server
import os
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
os.environ.setdefault("SOTOS_DEMO_EGRESS", "on")
from demo import script as S  # noqa: E402
from demo.stage import Stage  # noqa: E402

ATTACKER_PROMPT = r"[A-Za-z0-9_.-]+:[^\r\n#]*# "
GUEST_MAC = bytes.fromhex("525400123456")
GW_MAC = bytes.fromhex("52550a000202")
GUEST_IP = bytes([10, 0, 2, 15])
GW_IP = bytes([10, 0, 2, 2])
DNS_IP = bytes([10, 0, 2, 3])
VM_MIB = 4096
MARGIN_MIB = 1536
# Huellas que SOLO dejan las tramas fabricadas (evidencia de que la rafaga llego a
# src/sotnet): slirp no manda ARP desde 10.0.2.2 con esa frecuencia ni NS de IPv6
# desde la fe80 inventada.  Los caminos de IPv4/TCP/UDP descartan en silencio: desde
# el serial no se puede contar cuantas tramas llegaron ahi (limite dicho en el tablero).
PARSERS = {
    "arp": rb"\[arp\] learn 10\.0\.2\.200 ",
    "ipv6": rb"\[ipv6\] NS from fe80:[0-9a-f:]*fa22",
}
CONTROL_EVERY = 50      # una trama de control valida cada tantas basura
INFO = {"dns": rb"\[dns\]", "dhcp": rb"\[dhcp\]"}


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def eth(etype, payload, src=GW_MAC):
    return GUEST_MAC + src + struct.pack("!H", etype) + payload


def l4sum(proto, seg, src, dst=GUEST_IP):
    """Checksum de TCP/UDP con la pseudo-cabecera: sin el, la pila descarta la
    trama antes del parser que se quiere probar."""
    off = 16 if proto == 6 else 6
    if len(seg) < off + 2:
        return seg
    seg = seg[:off] + b"\0\0" + seg[off + 2:]
    c = csum(src + dst + struct.pack("!BBH", 0, proto, len(seg)) + seg)
    return seg[:off] + struct.pack("!H", c) + seg[off + 2:]


def ipv4(proto, payload, src=GW_IP, ihl=5, tot=None, frag=0, ttl=64, opts=b""):
    if proto in (6, 17):
        payload = l4sum(proto, payload, src)
    tot = 20 + len(opts) + len(payload) if tot is None else tot
    h = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, tot & 0xFFFF, 0x1234, frag, ttl, proto, 0,
                    src, GUEST_IP) + opts
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def tcp(sport, dport, flags, opts=b"", data=b"", doff=None, seq=1, ack=0):
    doff = (20 + len(opts)) // 4 if doff is None else doff
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (doff & 0xF) << 4, flags, 65535, 0, 0) + opts + data


def udp(sport, dport, data, ulen=None):
    ulen = 8 + len(data) if ulen is None else ulen
    return struct.pack("!HHHH", sport, dport, ulen & 0xFFFF, 0) + data


def dns_answer(rng):
    qname = b"".join(bytes([len(l)]) + l for l in (b"example", b"com")) + b"\0"
    hdr = struct.pack("!HHHHHH", rng.randrange(65536), 0x8180, 1, rng.choice([1, 5, 255]), 0, 0)
    ans = b"\xc0" + bytes([rng.choice([0x0c, 0xff, 0x00, 0x3f])])      # punteros que se apuntan solos
    ans += struct.pack("!HHIH", 1, 1, 60, rng.choice([4, 0, 255, 65535])) + bytes(4)
    return hdr + qname + struct.pack("!HH", 1, 1) + ans * rng.randint(1, 4)


def dhcp_offer(rng):
    b = bytearray(240)
    b[0], b[1], b[2] = 2, 1, 6
    b[236:240] = b"\x63\x82\x53\x63"
    opts = bytearray()
    for _ in range(rng.randint(1, 8)):
        code = rng.choice([1, 3, 6, 15, 51, 53, 54, 255, 0, rng.randrange(256)])
        ln = rng.choice([0, 1, 4, 255, rng.randrange(256)])
        opts += bytes([code, ln]) + os.urandom(min(ln, rng.randrange(0, 64)))
    return bytes(b) + bytes(opts)


def ipv6(nh, payload, plen=None):
    plen = len(payload) if plen is None else plen
    src = bytes.fromhex("fe80000000000000525500fffe0a0202")
    dst = bytes.fromhex("ff020000000000000000000000000001")
    return struct.pack("!IHBB", 6 << 28, plen & 0xFFFF, nh, 255) + src + dst + payload


def control(i):
    """Tramas validas con remitentes que solo existen en este gate: si sus huellas
    aparecen en el serial, la corriente de la rafaga llega a los parsers."""
    if i % 2 == 0:
        mac = bytes([0x02, 0, 0, 0, 0xfa, (i // 2) & 0xff])
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + bytes([10, 0, 2, 200]) + bytes(6) + GUEST_IP
        return eth(0x0806, arp, src=mac)
    src = bytes.fromhex("fe80000000000000000000000000fa22")
    dst = bytes.fromhex("ff0200000000000000000001ff123456")
    target = bytes.fromhex("fe800000000000000000000000000bad")      # no es nuestra
    icmp = struct.pack("!BBHI", 135, 0, 0, 0) + target
    c = csum(src + dst + struct.pack("!IxxxB", len(icmp), 58) + icmp)
    icmp = icmp[:2] + struct.pack("!H", c) + icmp[4:]
    hdr = struct.pack("!IHBB", 6 << 28, len(icmp), 58, 255) + src + dst
    return eth(0x86DD, hdr + icmp)


def templates(rng):
    """Una trama casi valida de cada parser."""
    t = rng.randrange(9)
    if t == 0:                                             # ARP con longitudes que mienten
        hl, pl = rng.choice([(6, 4), (255, 4), (6, 255), (0, 0)])
        arp = struct.pack("!HHBBH", 1, 0x0800, hl, pl, rng.choice([1, 2, 7])) + GW_MAC + GW_IP + GUEST_MAC + GUEST_IP
        return eth(0x0806, arp[:rng.randint(0, len(arp))])
    if t == 1:                                             # TCP con opciones rotas a un puerto abierto
        opts = bytes([rng.choice([2, 3, 4, 5, 8, 30]), rng.choice([0, 1, 2, 40, 255])]) + os.urandom(rng.randrange(0, 38))
        opts = opts[:40] + b"\0" * ((4 - len(opts[:40]) % 4) % 4)
        seg = tcp(rng.randrange(1024, 65535), rng.choice([22, 80, 443, 23]), rng.choice([0x02, 0x12, 0x3f, 0xff, 0x00]),
                  opts, os.urandom(rng.randrange(0, 64)), doff=rng.choice([None, 0, 1, 15]))
        return eth(0x0800, ipv4(6, seg))
    if t == 2:                                             # IPv4 con IHL/total que mienten
        return eth(0x0800, ipv4(rng.choice([6, 17, 1, 0, 255]), os.urandom(rng.randrange(0, 80)),
                                ihl=rng.choice([0, 1, 4, 5, 15]), tot=rng.choice([None, 0, 19, 65535])))
    if t == 3:                                             # fragmentos solapados / ultimo sin primero
        frag = rng.choice([0x2000, 0x2001, 0x0001, 0x1fff, 0x3fff])
        return eth(0x0800, ipv4(6, tcp(1234, 22, 0x02), frag=frag))
    if t == 4:                                             # DNS desde el resolver de slirp
        return eth(0x0800, ipv4(17, udp(53, rng.randrange(1024, 65535), dns_answer(rng)), src=DNS_IP))
    if t == 5:                                             # DHCP con opciones que se salen
        return eth(0x0800, ipv4(17, udp(67, 68, dhcp_offer(rng))))
    if t == 6:                                             # UDP con longitud que miente
        return eth(0x0800, ipv4(17, udp(rng.randrange(65536), rng.randrange(65536), os.urandom(rng.randrange(0, 64)),
                                       ulen=rng.choice([0, 7, 8, 65535]))))
    if t == 7:                                             # IPv6: cadena de cabeceras de extension
        chain = b""
        for _ in range(rng.randint(1, 6)):
            chain += bytes([rng.choice([0, 43, 44, 60, 58, 6, 59]), rng.choice([0, 1, 255])]) + os.urandom(6)
        return eth(0x86DD, ipv6(rng.choice([0, 43, 44, 60, 58]), chain, plen=rng.choice([None, 0, 65535])))
    return eth(rng.choice([0x0800, 0x86DD, 0x0806, 0x8100, 0x88cc]), os.urandom(rng.randrange(0, 1500)))


def mutate(rng, f):
    f = bytearray(f)
    for _ in range(rng.choice([0, 0, 1, 2, 4])):
        if len(f) > 14:
            f[rng.randrange(14, len(f))] = rng.randrange(256)
    if rng.random() < 0.1:
        f = f[:rng.randrange(14, max(15, len(f)))]
    return bytes(f)


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def meminfo_mib(key):
    for line in open("/proc/meminfo"):
        if line.startswith(key + ":"):
            return int(line.split()[1]) // 1024
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=0x5071)
    ap.add_argument("--res", default="1280x800")
    args = ap.parse_args()
    if meminfo_mib("MemAvailable") < VM_MIB + MARGIN_MIB:
        print("SKIP · no hay memoria para la VM")
        return 0

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    fport = lsock.getsockname()[1]
    os.environ["SOTOS_DEMO_QEMU_EXTRA"] = (
        "-chardev socket,id=fz,host=127.0.0.1,port=%d "
        "-object filter-redirector,id=fzr,netdev=net0,queue=tx,indev=fz" % fport)
    srvdir = Path(tempfile.mkdtemp(prefix="sotpktfuzz-srv-"))
    (srvdir / "big.bin").write_bytes(os.urandom(1 << 20))
    (srvdir / "ok.txt").write_text("ok\n")
    httpd = serve(srvdir)
    hport = httpd.server_address[1]
    work = Path("/tmp/sotpktfuzz-%d" % int(time.time()))
    stage = Stage(ROOT, work, display="none", res=args.res)
    stage.start()
    fails = []
    try:
        lsock.settimeout(30)
        conn, _ = lsock.accept()
        if stage.boot(240, S.BOOT_READY, S.SETUP_LOGIN, S.OPERATOR_PASSWORD, S.OPERATOR_VIEW) is None:
            print("FAIL · no arranco")
            return 2
        if not stage.ensure_view("attacker", S.VIEW_MARKERS["attacker"]):
            print("FAIL · no se llego a la vista del atacante")
            return 2
        ready = stage.wait(S.BOOT_READY, 5)
        if ready is None or stage.wait(ATTACKER_PROMPT, 60, start=ready) is None:
            print("FAIL · la shell del atacante no mostro el prompt")
            return 2
        b = stage.offset()
        stage.type_line("wget -q -O /tmp/a http://10.0.2.2:%d/ok.txt; echo ANTES-$?" % hport)
        if stage.wait(r"ANTES-0", 120, start=b) is None:
            print("FAIL · la red no andaba antes de la rafaga: el gate no prueba nada")
            return 2

        rng = random.Random(args.seed)
        # orch no atiende la RX solo: sotnet_poll() corre cuando lucAs sirve una syscall
        # de red.  Con la sesion quieta las tramas se apilan y QEMU las tira, asi que la
        # sesion descarga en bucle mientras dura la rafaga: el parser ve trafico real y
        # basura mezclados, que es lo que veria con un atacante en la LAN.
        b = stage.offset()
        stage.type_line("for i in $(seq 400); do wget -q -O /dev/null http://10.0.2.2:%d/big.bin; done; echo CARGA-FIN" % hport)
        time.sleep(3)
        t0 = time.time()
        for i in range(args.frames):
            f = mutate(rng, templates(rng))
            conn.sendall(struct.pack("!I", len(f)) + f)
            if i % CONTROL_EVERY == 0:
                c = control(i // CONTROL_EVERY)
                conn.sendall(struct.pack("!I", len(c)) + c)
            time.sleep(0.02)
        print("info · %d tramas en %.1f s (semilla 0x%x)" % (args.frames, time.time() - t0, args.seed))
        data = stage.serial_bytes()[b:]
        # La descarga no termina sola durante la rafaga: Ctrl-C corta el bucle (si orch
        # quedo colgado tampoco llega, y eso lo dice el `vivo` de abajo).
        if b"CARGA-FIN" not in data:
            stage.sendkey("ctrl-c")
            stage.wait(ATTACKER_PROMPT, 30, start=stage.offset() - 200)
        # Evidencia de que las tramas llegaron a cada parser (si no, un PASS no dice nada).
        seen = {k: len(re.findall(p, data)) for k, p in PARSERS.items()}
        info = {k: len(re.findall(p, data)) for k, p in INFO.items()}
        print("info · huellas de la rafaga en src/sotnet · %s"
              % " ".join("%s=%d" % kv for kv in list(seen.items()) + list(info.items())))
        sent = args.frames // CONTROL_EVERY // 2
        print("info · tramas de control vistas: arp %d/%d, ipv6 %d/%d"
              % (seen["arp"], sent, seen["ipv6"], sent))
        mute = [k for k, n in seen.items() if n < sent // 4]
        if mute:
            fails.append("la rafaga casi no llego a: %s (el gate no prueba esos parsers)" % ", ".join(mute))
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
        if host:
            fails.append("fallo del host durante la rafaga: %s" % host)

        b = stage.offset()
        stage.type_line("echo vivo-$((6*7))")
        if stage.wait(r"vivo-42", 60, start=b) is None:
            fails.append("la shell del atacante no contesta despues de la rafaga")
        else:
            b = stage.offset()
            stage.type_line("wget -q -O /tmp/b http://10.0.2.2:%d/ok.txt; echo DESPUES-$?" % hport)
            if stage.wait(r"DESPUES-0", 120, start=b) is None:
                fails.append("la red no anda despues de la rafaga")
        data = stage.serial_bytes()
        host = [p for p in S.HOST_FAULTS if re.search(p.encode(), data)]
        if host and not any("durante" in f for f in fails):
            fails.append("fallo del host: %s" % host)

        for f in fails:
            print("FAIL · " + f)
        if not fails:
            print("PASS · %d tramas hostiles: orch sigue de pie y la red anda" % args.frames)
        print("=== PKTFUZZ: %s ===" % ("PASS" if not fails else "FAIL"))
        return 0 if not fails else 1
    finally:
        stage.stop()
        httpd.shutdown()
        import shutil
        shutil.rmtree(srvdir, ignore_errors=True)
        print("serial: %s" % (work / "serial.log"))


if __name__ == "__main__":
    sys.exit(main())
