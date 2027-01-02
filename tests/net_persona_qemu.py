#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""La huella de red de los slots, vista desde el cable (v1.2).

Los slots de producción no hacen nada para parecer otra cosa; los señuelos sí
(drivers/net_stack/persona.h, system/include/layout.h). Esta prueba es el otro
extremo del cable: QEMU le entrega y le recibe tramas Ethernet crudas, sin la
red de usuario de QEMU en el medio (que rearmaría el SYN a su manera y no
dejaría ver nada). Hace lo que hace un escáner: manda un SYN armado a mano a
cada puerto y mira lo que vuelve, byte por byte.

Comprueba, de cada puerto:
 - el TTL, la ventana, el MSS y las opciones del SYN-ACK, según lo que ofreció
   el SYN, y el TTL y la ventana de los segmentos con datos;
 - que la suma de verificación de todo segmento es correcta: la forma se le da
   antes de calcularla;
 - que el servicio de atrás sigue contestando bien.
Y de los señuelos:
 - que lo acordado al escalar ventanas se cumple en los dos sentidos;
 - con el gate contestando por el slot 4: que cada respuesta tarda lo que le
   toca a su contenido, ni menos ni mucho más; que varias retenidas a la vez
   salen cada una a su hora y un slot de producción contesta mientras tanto; y
   que el slot 4 contesta las excepciones del equipo que aparenta y el slot 0,
   de producción, lo de siempre.

Desde v1.3 cada slot señuelo es otro host, con su dirección IP: la prueba les
habla a los tres (producción, el señuelo linux y el señuelo plc), comprueba que
cada uno atiende solo lo suyo y que hasta un puerto cerrado o un ping contestan
con el TTL de ese host.

Los límites conocidos también se comprueban, para que la documentación no
mienta: los tres hosts comparten la dirección MAC.

Uso: net_persona_qemu.py
"""
import os
import random
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import resp_frames as resp
from qemu_harness import Qemu, split_pattern, without_others

# Un host por clase de slot (system/include/layout.h, L_SLOT_IPS): los de producción comparten una
# dirección, y cada señuelo tiene la suya.
PROD_IP = bytes([10, 0, 2, 15])             # L_NET_IP
LINUX_IP = bytes([10, 0, 2, 16])            # L_DECOY3_IP
PLC_IP = bytes([10, 0, 2, 17])              # L_DECOY4_IP
HOSTS = (PROD_IP, LINUX_IP, PLC_IP)
HOST_OF = {502: PROD_IP, 5020: PROD_IP, 20000: PROD_IP, 6379: LINUX_IP, 5030: PLC_IP}
dotted = lambda ip: '.'.join(str(b) for b in ip)
MY_IP = bytes([10, 0, 2, 2])
MY_MAC = bytes.fromhex('0200005ca77e')
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16

# Lo que cada pila ofrece en su SYN.
SYN_LINUX = bytes.fromhex('020405b4' '0402' '080a' '0011223300000000' '01' '030307')
SYN_BARE = bytes.fromhex('020405b4')
SYN_ONLY_SACK = bytes.fromhex('020405b4' '01010402')

# Lo que tiene que contestar cada clase de puerto (persona.c).
MSS_ONLY = bytes.fromhex('020405b4')
LINUX_FULL = bytes.fromhex('020405b4' '01010402' '01030307')
PLAIN = {'name': 'produccion', 'ttl': 255, 'window': 11680, 'options': MSS_ONLY, 'data_window': lambda w: w <= 11680 and w > 2000}
LINUX = {'name': 'linux', 'ttl': 64, 'window': 64240, 'options': LINUX_FULL, 'data_window': lambda w: 0 < w <= 11680 >> 7}
PLC = {'name': 'plc', 'ttl': 30, 'window': 8192, 'options': MSS_ONLY, 'data_window': lambda w: 0 < w <= 8192}
PLC_DELAY_MS = (8, 32)                      # mínimo y recorrido de la demora del perfil plc

READ_0_2 = '%04x00000006010300000002'       # leer 2 registros desde 0, con el id de transacción que se pida
PING = resp.request('PING')

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))
    return bool(cond)


def csum(data):
    if len(data) & 1:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def fnv1a(data):
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xffffffff
    return h


class Segment:
    """Un segmento TCP que mandó el invitado, con lo que importa de su cabecera IP."""

    def __init__(self, ip, when):
        ihl = (ip[0] & 15) * 4
        self.when = when
        self.ttl = ip[8]
        self.src = bytes(ip[12:16])
        self.dont_fragment = bool(ip[6] & 0x40)
        tcp = ip[ihl:struct.unpack('!H', ip[2:4])[0]]
        self.sport, self.dport, self.seq, self.ack, off_flags, self.window = struct.unpack('!HHIIHH', tcp[:16])
        self.flags = off_flags & 0x3f
        header = (off_flags >> 12) * 4
        self.options = tcp[20:header]
        self.payload = tcp[header:]
        pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
        self.sums_ok = csum(ip[:ihl]) == 0 and csum(pseudo + tcp) == 0


class Wire:
    """El otro extremo del cable. QEMU manda y recibe cada trama Ethernet como un datagrama UDP."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        spare = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        spare.bind(('127.0.0.1', 0))
        self.qemu_port = spare.getsockname()[1]
        spare.close()
        self.macs = {}                      # la dirección MAC con que contesta cada host
        self.pongs = []                     # respuestas a ping: (host, TTL)
        self.conns = {}
        self.bad_sums = 0
        self.segments = 0
        self.next_port = random.randrange(20000, 50000)

    def qemu_args(self):
        return ['-netdev', 'socket,id=n0,udp=127.0.0.1:%d,localaddr=127.0.0.1:%d' % (self.sock.getsockname()[1], self.qemu_port),
                '-device', 'virtio-net-device,netdev=n0,bus=' + board.bus('NET')]

    def send(self, frame):
        self.sock.sendto(frame.ljust(60, b'\0'), ('127.0.0.1', self.qemu_port))

    def arp(self, op, target_mac, target_ip):
        self.send((target_mac if op == 2 else b'\xff' * 6) + MY_MAC + b'\x08\x06'
                  + struct.pack('!HHBBH', 1, 0x0800, 6, 4, op) + MY_MAC + MY_IP + (target_mac if op == 2 else b'\0' * 6) + target_ip)

    def send_ip(self, host, protocol, body):
        ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), random.randrange(65536), 0x4000, 64, protocol, 0) + MY_IP + host
        ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
        self.send(self.macs[host] + MY_MAC + b'\x08\x00' + ip + body)

    def send_tcp(self, host, sport, dport, seq, ack, flags, window, options=b'', payload=b''):
        options = options.ljust((len(options) + 3) // 4 * 4, b'\x01')
        tcp = struct.pack('!HHIIHHHH', sport, dport, seq, ack, ((20 + len(options)) // 4) << 12 | flags, window, 0, 0) + options + payload
        pseudo = MY_IP + host + struct.pack('!BBH', 0, 6, len(tcp))
        self.send_ip(host, 6, tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:])

    def ping(self, host, seconds=3):
        """Un eco ICMP a ese host: el TTL con que contesta, o None."""
        have = len(self.pongs)
        body = struct.pack('!BBHHH', 8, 0, 0, 0x5074, len(self.pongs) + 1) + b'clementina'
        self.send_ip(host, 1, body[:2] + struct.pack('!H', csum(body)) + body[4:])
        self.pump(seconds, lambda: len(self.pongs) > have)
        return next((ttl for h, ttl in self.pongs[have:] if h == host), None)

    def on_frame(self, frame, when):
        kind = frame[12:14]
        if kind == b'\x08\x06' and len(frame) >= 42:
            op, sender_mac, sender_ip, target_ip = frame[20:22], frame[22:28], frame[28:32], frame[38:42]
            if sender_ip in HOSTS:
                self.macs[sender_ip] = sender_mac
            if op == b'\x00\x01' and target_ip == MY_IP:
                self.arp(2, sender_mac, sender_ip)
        elif kind == b'\x08\x00' and len(frame) >= 42 and frame[23] == 1 and frame[26:30] in HOSTS and frame[30:34] == MY_IP and frame[34] == 0:
            self.pongs.append((frame[26:30], frame[22]))
        elif kind == b'\x08\x00' and len(frame) >= 54 and frame[23] == 6 and frame[26:30] in HOSTS and frame[30:34] == MY_IP:
            s = Segment(frame[14:], when)
            self.segments += 1
            self.bad_sums += not s.sums_ok
            c = self.conns.get(s.dport)
            if c and s.sport == c.port and s.src == c.host:
                c.feed(s)

    def pump(self, seconds, until=lambda: False):
        """Atiende el cable hasta que `until` se cumple o pasan `seconds`. Devuelve si se cumplió."""
        deadline = time.monotonic() + seconds
        while not until():
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            self.sock.settimeout(left)
            try:
                frame = self.sock.recv(2048)
            except socket.timeout:
                return until()
            self.on_frame(frame, time.monotonic())
        return True

    def find_hosts(self, seconds=20):
        """Pregunta por ARP quién tiene cada dirección. Devuelve si contestaron las tres."""
        deadline = time.monotonic() + seconds
        while len(self.macs) < len(HOSTS) and time.monotonic() < deadline:
            for host in HOSTS:
                if host not in self.macs:
                    self.arp(1, None, host)
            self.pump(0.5, lambda: len(self.macs) == len(HOSTS))
        return len(self.macs) == len(HOSTS)


class Conn:
    """Lo mínimo de TCP para hablar con un puerto del invitado, mirando cada segmento que vuelve."""

    def __init__(self, wire, port, window=64240, host=None):
        self.wire, self.port, self.window = wire, port, window
        self.host = host or HOST_OF.get(port, PROD_IP)
        wire.next_port += 1
        self.sport = wire.next_port
        wire.conns[self.sport] = self
        self.seq = random.randrange(1 << 32)
        self.ack = 0
        self.synack = None
        self.reset = None
        self.data = []                      # los segmentos con datos nuevos, en orden

    def send(self, flags, payload=b'', options=b''):
        self.wire.send_tcp(self.host, self.sport, self.port, self.seq, self.ack if flags & ACK else 0, flags, self.window, options, payload)
        self.seq = (self.seq + len(payload) + bool(flags & SYN)) & 0xffffffff

    def feed(self, s):
        if s.flags & RST:
            self.reset = s
        elif s.flags & SYN:
            if not self.synack:
                self.synack = s
                self.ack = (s.seq + 1) & 0xffffffff
        elif s.payload:
            if s.seq == self.ack:
                self.ack = (self.ack + len(s.payload)) & 0xffffffff
                self.data.append(s)
            self.send(ACK)                  # lo nuevo y lo repetido: que no lo retransmita

    def open(self, options=SYN_LINUX, seconds=4, then_window=None):
        """Manda el SYN y, si contestan, termina de abrir. Devuelve el SYN-ACK, o None.
        `then_window`: la ventana que se anuncia desde el ACK que termina de abrir."""
        self.send(SYN, options=options)
        self.wire.pump(seconds, lambda: self.synack or self.reset)
        if self.synack:
            self.window = then_window if then_window is not None else self.window
            self.send(ACK)
        return self.synack

    def ask(self, payload, seconds=4):
        """Manda un pedido y espera un segmento con datos. Devuelve (segmento, segundos que tardó)."""
        have = len(self.data)
        sent = time.monotonic()
        self.send(PSH | ACK, payload)
        if not self.wire.pump(seconds, lambda: len(self.data) > have or self.reset):
            return None, None
        if len(self.data) <= have:
            return None, None
        return self.data[have], self.data[have].when - sent

    def close(self):
        self.send(RST | ACK)
        del self.wire.conns[self.sport]


def ports():
    """(slot, puerto, lo que tiene que parecer, pedido de prueba, comprobación de la respuesta).

    net_stack escucha en los cinco puertos en todas las placas: donde el slot no está, el SYN se
    contesta igual (con la huella de ese puerto) y es el gate el que después corta. Por eso la
    huella se mira en los cinco, y el servicio (pedido None: no se prueba) solo donde hay slot."""
    modbus = lambda tid: bytes.fromhex(READ_0_2 % tid)
    good_modbus = lambda tid, r: len(r) == 13 and r[:2] == struct.pack('!H', tid) and r[7:9] == b'\x03\x04'
    return [(0, 502, PLAIN, modbus, good_modbus),
            (1, 5020, PLAIN, modbus if board.has_sothyper() else None, good_modbus),
            (2, 20000, PLAIN, None, None),                  # DNP3: aca solo se mira como contesta el SYN
            (3, 6379, LINUX, lambda tid: PING, lambda tid, r: r == resp.PONG),
            (4, 5030, PLC, modbus if board.has_dave() else None, good_modbus)]


def wait_slot1(wire):
    """El invitado del slot 1 tarda en arrancar: hasta que su servidor contesta."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        c = Conn(wire, 5020)
        reply = c.ask(bytes.fromhex(READ_0_2 % 1), 3)[0] if c.open() else None
        c.close()
        if reply:
            return True
        time.sleep(2)
    return False


def fingerprints(q, wire):
    print('lo que dice net_stack al arrancar')
    # El serie lo comparten todos los PDs: una linea puede venir partida por la de otro.
    serial = q.serial()
    said = lambda text: split_pattern(text).search(serial) is not None or text in without_others(serial, 'net_stack')
    check('anuncia como señuelos el puerto 6379 (linux) y el 5030 (plc), con lo que van a mostrar',
          said('net_stack: escuchando en 10.0.2.16:6379 (senuelo: huella linux, TTL 64, ventana 64240, demora 0 a 3 ms)')
          and said('net_stack: escuchando en 10.0.2.17:5030 (senuelo: huella plc, TTL 30, ventana 8192, demora 8 a 40 ms)'))
    check('y a los tres de produccion, no, y en la direccion de siempre',
          all(said('net_stack: escuchando en 10.0.2.15:%d' % p) and (':%d (senuelo' % p) not in serial for p in (502, 5020, 20000)))

    seen = {}
    for slot, port, want, request, good in ports():
        print('slot %d, puerto %d: tiene que parecer %s' % (slot, port, want['name']))
        c = Conn(wire, port)
        s = c.open(SYN_LINUX)
        if not check('contesta el SYN', s is not None, c.reset and 'RST'):
            continue
        seen[port] = (s.ttl, s.window, s.options)
        check('SYN-ACK: TTL %d' % want['ttl'], s.ttl == want['ttl'], s.ttl)
        check('SYN-ACK: ventana %d' % want['window'], s.window == want['window'], s.window)
        check('SYN-ACK: las opciones de esa pila, en su orden, a un SYN que ofrecio de todo', s.options == want['options'], s.options.hex())
        check('SYN-ACK: confirma nuestro numero de secuencia', s.flags == SYN | ACK and s.ack == c.seq, (s.flags, s.ack, c.seq))
        if not request:
            c.close()
            continue
        reply, took = c.ask(request(7))
        if check('el servicio contesta por esa conexion', reply is not None and good(7, reply.payload), reply and reply.payload.hex()):
            check('respuesta: el mismo TTL', reply.ttl == want['ttl'], reply.ttl)
            check('respuesta: una ventana de esa pila', want['data_window'](reply.window), reply.window)
        c.close()

    plain = {seen[p] for _, p, want, _, _ in ports() if want is PLAIN and p in seen}
    check('todos los puertos de produccion contestan igual: la pila, tal cual', len(plain) == 1, plain)
    check('y ningun señuelo contesta como ellos', all(seen[p] not in plain for _, p, want, _, _ in ports() if want is not PLAIN and p in seen), seen)


def only_what_was_offered(wire):
    print('una pila real contesta solo las opciones que le ofrecieron')
    for options, want, what in ((SYN_BARE, MSS_ONLY, 'a un SYN que solo trae MSS, solo MSS'),
                                (SYN_ONLY_SACK, bytes.fromhex('020405b4' '01010402'), 'a uno que ofrece solo SACK, MSS y sackOK')):
        c = Conn(wire, 6379)
        s = c.open(options)
        check('el señuelo linux: ' + what, s is not None and s.options == want and s.ttl == 64 and s.window == 64240, s and s.options.hex())
        if s:
            reply, _ = c.ask(PING)
            check('  y sin escala acordada, su ventana va sin escalar', reply is not None and 2000 < reply.window <= 11680, reply and reply.window)
        c.close()

    print('escalar ventanas, cumplido en los dos sentidos')
    # Con la escala acordada (7), una ventana de 2 quiere decir 256 bytes. Si la pila la leyera sin
    # escalar creeria que entran 2, y la respuesta, que tiene 7, saldria de a pedacitos.
    c = Conn(wire, 6379)
    s = c.open(SYN_LINUX, then_window=2)
    reply, _ = c.ask(PING, 6) if s else (None, None)
    check('la ventana que anuncia el par se lee escalada: con "2" (256 bytes) la respuesta de 7 bytes llega entera',
          reply is not None and reply.payload == resp.PONG, reply and reply.payload)
    c.close()


def decoy_reply(tid):
    """Lo que el gate contesta por el slot 4 cerrado a la lectura de dos registros con ese id."""
    return struct.pack('!H', tid) + bytes.fromhex('0000000701030402800280')


def decoy_delay(tid):
    low, span = PLC_DELAY_MS
    return low + fnv1a(decoy_reply(tid)) % (span + 1)


def decoy_delays(wire):
    """Con el slot 4 cerrado contesta el gate, y el camino tarda menos de un milisegundo: lo que
    tarda una respuesta es su demora. (Con el programa del slot atras el camino tarda de 70 a 130
    ms, y la demora no se distingue.) Lo que contesta se sabe de antemano, asi que tambien la
    demora que le toca."""
    print('la demora de las respuestas del señuelo plc, con el gate contestando')
    c = Conn(wire, 5030)
    if not check('abre', c.open() is not None):
        return
    rows = []                               # (id, la demora que le toca, las que se midieron)
    for tid in range(300, 324):
        times = []
        for _ in range(4):
            reply, t = c.ask(bytes.fromhex(READ_0_2 % tid))
            if reply and reply.payload == decoy_reply(tid):
                times.append(t * 1000)
        rows.append((tid, decoy_delay(tid), times))
    c.close()
    if not check('24 pedidos distintos, cuatro veces cada uno: todas las respuestas son las de la tabla', all(len(t) == 4 for _, _, t in rows),
                 [(tid, len(t)) for tid, _, t in rows if len(t) != 4]):
        return
    low, span = PLC_DELAY_MS
    wants = sorted({w for _, w, _ in rows})
    check('la demora que le toca a cada respuesta depende de su contenido: hay de varias, entre %d y %d ms' % (low, low + span),
          len(wants) >= 8 and wants[0] >= low and wants[-1] <= low + span, wants)
    check('ninguna respuesta llega antes de su demora', all(min(t) >= w - 0.5 for _, w, t in rows),
          [(w, round(min(t), 1)) for _, w, t in rows if min(t) < w - 0.5])
    check('y sale apenas se cumple: la mejor de cuatro, a menos de 12 ms', all(min(t) <= w + 12 for _, w, t in rows),
          [(w, round(min(t), 1)) for _, w, t in rows if min(t) > w + 12])
    print('  (medido, demora que le toca -> mejor tiempo: %s)' % ', '.join('%d -> %.1f' % (w, min(t)) for _, w, t in rows[:8]))


def held_together(wire):
    """Con el slot 4 cerrado contesta el gate, y a todas las conexiones a la vez (el programa del
    slot atiende de a una). Lo que contesta a una lectura de dos registros se sabe de antemano: se
    elige el id de transaccion al que le toca la demora mas larga."""
    print('varias respuestas retenidas a la vez, y un slot de produccion mientras tanto')
    tid = max(range(300, 400), key=decoy_delay)
    hold = decoy_delay(tid)
    request = bytes.fromhex(READ_0_2 % tid)
    group = [Conn(wire, 5030) for _ in range(3)]
    opened = all(x.open() is not None for x in group)
    p = Conn(wire, 502)
    p.open()
    first = group[0].ask(request)[0]
    if not check('el gate contesta por el slot 4 lo que dice su tabla, a las tres conexiones',
                 opened and first is not None and first.payload == decoy_reply(tid), first and first.payload.hex()):
        return
    alone = min(t for t in (group[0].ask(request)[1] for _ in range(8)) if t is not None) * 1000
    p_alone = min(t for t in (p.ask(bytes.fromhex(READ_0_2 % 9))[1] for _ in range(8)) if t is not None) * 1000
    # Si retener fuera esperar, tres respuestas retenidas saldrian una detras de otra (la ultima,
    # dos demoras mas tarde), y lo que el slot 0 contesta en ese rato esperaria con ellas. Se toma
    # el menor de varios intentos, que es el que menos ruido tiene.
    last = p_took = None
    for _ in range(8):
        have, have_p = [len(x.data) for x in group], len(p.data)
        sent = time.monotonic()
        for x in group:
            x.send(PSH | ACK, request)
        p.send(PSH | ACK, bytes.fromhex(READ_0_2 % 9))
        if not wire.pump(3, lambda: all(len(x.data) > h for x, h in zip(group, have)) and len(p.data) > have_p):
            continue
        last = min(last or 1e9, max(x.data[h].when - sent for x, h in zip(group, have)) * 1000)
        p_took = min(p_took or 1e9, (p.data[have_p].when - sent) * 1000)
        if last <= alone + hold and p_took <= p_alone + hold:
            break
    print('  (medido: sola, la respuesta de %d ms de demora tarda %.0f ms; la ultima de tres a la vez, %s; el slot 0 solo, %.0f ms; a la vez, %s)'
          % (hold, alone, last and round(last), p_alone, p_took and round(p_took)))
    check('la demora elegida es larga: %d ms' % hold, hold >= 36, hold)
    check('tres respuestas retenidas a la vez salen cada una a su hora, no una detras de otra', last is not None and last <= alone + hold, last)
    check('y el slot 0, pedido en ese mismo momento, contesta en su tiempo de siempre', p_took is not None and p_took <= p_alone + hold, p_took)
    p.close()
    for x in group:
        x.close()


def faithful_errors(q, wire):
    if not board.has_dave():
        board.omitted('la demora de las respuestas de un señuelo, medida en el cable',
                      'hace falta el slot 4: el otro señuelo demora de 0 a 3 ms, que no se distingue del ruido')
        board.omitted('las excepciones del equipo que aparenta el slot 4, en deception', 'la placa no tiene el slot 4')
        return
    print('deception, con los slots 0 y 4 cerrados: contesta el gate, cada uno como lo que aparenta')
    q.type('mercury profile deception\n')
    time.sleep(1.0)
    q.type('mercury attenuate slot4 none\n')
    time.sleep(1.5)
    decoy_delays(wire)
    held_together(wire)
    q.type('mercury attenuate slot0 none\n')
    time.sleep(1.5)
    asks = (('leer registros que tiene', '000100000006010300000002'), ('leer un registro que no tiene', '0002000000060103012c0001'),
            ('escribir una bobina', '0003000000060105000aff00'), ('escribir un registro', '000400000006010600051234'))
    got = {}
    for port in (5030, 502):
        c = Conn(wire, port)
        c.open()
        replies = [c.ask(bytes.fromhex(a))[0] for _, a in asks]
        got[port] = [s.payload.hex() if s else '' for s in replies]
        c.close()
    tank, pump = got[5030], got[502]
    check('slot 4 (el tanque): lee sus registros', tank[0] == '000100000007010304' + '0280' * 2, tank[0])
    check('slot 4: un registro fuera de su mapa es la excepcion 02', tank[1] == '000200000003018302', tank[1])
    check('slot 4: no tiene bobinas, escribir una es la excepcion 01', tank[2] == '000300000003018501', tank[2])
    check('slot 4: escribir un registro si lo hace: el eco', tank[3] == asks[3][1], tank[3])
    check('slot 0 (produccion): lo de siempre, sin excepciones nuevas: valores de relleno y ecos',
          pump[1] == '0002000000050103020000' and pump[2] == asks[2][1] and pump[3] == asks[3][1], pump)
    q.type('mercury attenuate slot0 rw\n')
    time.sleep(1.0)
    q.type('mercury attenuate slot4 rw\n')
    time.sleep(1.0)
    q.type('mercury profile hardening\n')
    time.sleep(1.5)
    c = Conn(wire, 502)
    c.open()
    reply, _ = c.ask(bytes.fromhex(READ_0_2 % 5))
    check('control: de vuelta en hardening y rw, el slot 0 contesta su servicio', reply is not None and reply.payload[7:9] == b'\x03\x04',
          reply and reply.payload.hex())
    c.close()


def separate_hosts(wire):
    """Cada slot señuelo es otro host: su direccion, su puerto y nada mas, y todo lo que contesta
    lleva el TTL de su perfil, tambien lo que contesta sin conexion."""
    print('tres hosts en la red: produccion (10.0.2.15), el señuelo linux (10.0.2.16) y el señuelo plc (10.0.2.17)')
    want_ttl = {PROD_IP: 255, LINUX_IP: 64, PLC_IP: 30}
    pongs = {host: wire.ping(host) for host in HOSTS}
    check('los tres contestan un ping, cada uno con el TTL de lo que aparenta: 255, 64 y 30', pongs == want_ttl,
          {dotted(h): t for h, t in pongs.items()})

    def knock(host, port):
        """Un SYN a ese puerto de ese host: ('abre' o 'cerrado', TTL), o None si nadie contesta."""
        c = Conn(wire, port, host=host)
        s = c.open(SYN_LINUX, 3)
        seen = ('abre', s.ttl) if s else ('cerrado', c.reset.ttl) if c.reset else None
        c.close()
        return seen
    check('el puerto del señuelo linux (6379) esta cerrado en el host de produccion, y el RST sale con el TTL de la pila',
          knock(PROD_IP, 6379) == ('cerrado', 255), knock(PROD_IP, 6379))
    check('el del señuelo plc (5030), tambien', knock(PROD_IP, 5030) == ('cerrado', 255), knock(PROD_IP, 5030))
    check('los puertos de produccion estan cerrados en los señuelos, y cada RST sale con el TTL de ese señuelo',
          [knock(LINUX_IP, 502), knock(LINUX_IP, 20000), knock(PLC_IP, 502), knock(PLC_IP, 20000)]
          == [('cerrado', 64), ('cerrado', 64), ('cerrado', 30), ('cerrado', 30)], [knock(LINUX_IP, 502), knock(PLC_IP, 502)])
    check('y un señuelo no atiende el puerto del otro', (knock(LINUX_IP, 5030), knock(PLC_IP, 6379)) == (('cerrado', 64), ('cerrado', 30)),
          (knock(LINUX_IP, 5030), knock(PLC_IP, 6379)))
    check('un puerto que nadie atiende (81): cerrado en los tres, cada uno con su TTL',
          [knock(h, 81) for h in HOSTS] == [('cerrado', 255), ('cerrado', 64), ('cerrado', 30)], [knock(h, 81) for h in HOSTS])


def known_limits(wire):
    print('limites conocidos (ARCHITECTURE.md, seccion 6)')
    check('los tres hosts contestan ARP con la misma direccion MAC: son la misma placa, y se nota',
          len(set(wire.macs.values())) == 1, {dotted(h): m.hex() for h, m in wire.macs.items()})
    c = Conn(wire, 6379)
    s = c.open(SYN_LINUX)
    check('el señuelo linux no contesta marcas de tiempo aunque se las ofrezcan, y un Linux si lo haria',
          s is not None and b'\x08\x0a' not in s.options, s and s.options.hex())
    c.close()


def main():
    wire = Wire()
    q = Qemu(net=False, extra=wire.qemu_args())
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        q.wait_serial('net_stack: escuchando en 10.0.2.17:5030', 30, split_ok=True)
        time.sleep(2)
        if not check('los tres hosts contestan ARP en el cable, cada uno por su direccion', wire.find_hosts()):
            raise RuntimeError('sin ARP del invitado')
        if board.has_sothyper():
            check('el servidor del slot 1 arranca', wait_slot1(wire))
        fingerprints(q, wire)
        only_what_was_offered(wire)
        faithful_errors(q, wire)
        separate_hosts(wire)
        known_limits(wire)
        check('la suma de verificacion de todos los segmentos que mando el invitado es correcta (%d)' % wire.segments,
              wire.bad_sums == 0 and wire.segments >= 12, wire.bad_sums)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        q.close()
    good = sum(ok for _, ok in results)
    print('net_persona_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
