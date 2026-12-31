#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El túnel Wayland de sotHyper con sockets de Linux reales, en el host.

La cadena que en la imagen va de un cliente dentro de la nanoVM hasta el
compositor, sin seL4, sin libvmm y sin un kernel invitado en el medio:

    wl_demo (aarch64)  ->  socket Unix  ->  wl_proxy (aarch64)  ==tramas==>  tunnel_host
    bajo qemu-aarch64      de Linux         bajo qemu-aarch64    socketpair   wl_tunnel.c + bridge.c + wl_server.c

wl_demo y wl_proxy son los binarios que van al initramfs del invitado;
wl_tunnel.c, bridge.c y wl_server.c son los .c del VMM y del compositor. Lo que
esta prueba NO ejercita es el dispositivo: acá el túnel es un socketpair y en la
imagen es una virtio-console (eso lo prueba tests/smoke_qemu.py).

La segunda parte hace de proxy hostil: le escribe a tunnel_host tramas que un
invitado comprometido podría mandar y comprueba que no pasa nada fuera de lo
previsto.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

ROOT = board.ROOT
HOST = os.path.join(board.BUILD, 'host', 'tunnel_host')
PROXY = os.path.join(board.BUILD, 'guest', 'wl_proxy.elf')
CLIENT = os.path.join(board.BUILD, 'guest', 'wl_demo.elf')

# execution/sothyper/wl_tunnel_proto.h
G_CONNECT, G_DISCONNECT, G_POOL_OPEN, G_POOL_DATA, G_DATA = 1, 2, 3, 4, 5
H_EVENTS, H_FILE, H_FILE_DATA, H_POOL_CLOSE, H_HANGUP = 16, 17, 18, 19, 20
ARENA = 0x400000

results = []


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail and not cond else ''))


def frame(kind, arg0=0, arg1=0, payload=b''):
    return b'WT' + bytes([kind, 0]) + struct.pack('<III', len(payload), arg0, arg1) + payload


def start_host(*flags):
    """tunnel_host con un extremo de un socketpair; devuelve el proceso y el otro extremo."""
    ours, theirs = socket.socketpair()
    host = subprocess.Popen([HOST, str(theirs.fileno())] + list(flags), stdout=subprocess.PIPE, text=True,
                            pass_fds=[theirs.fileno()])
    theirs.close()
    assert host.stdout.readline().strip() == 'listo'
    return host, ours


def finish_host(host):
    try:
        out, _ = host.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        host.kill()
        out, _ = host.communicate()
    return out.splitlines()


def wait_for(path, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline and not os.path.exists(path):
        time.sleep(0.05)
    return os.path.exists(path)


def wl_demo_through_tunnel():
    print('wl_demo -> socket Unix -> wl_proxy (los dos binarios Linux de la arquitectura del build, en su emulador de usuario) -> tunel -> wayland_bridge -> servidor')
    runtime = tempfile.mkdtemp(prefix='clementina-wt-')
    path = os.path.join(runtime, 'wayland-0')
    host, ours = start_host('--clic')
    proxy = subprocess.Popen([board.qemu_user(), PROXY, 'fd:%d' % ours.fileno(), path], stdout=subprocess.PIPE, text=True,
                             pass_fds=[ours.fileno()])
    ours.close()
    check('el proxy abre el socket Wayland estandar del invitado', wait_for(path))
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime, WAYLAND_DISPLAY='wayland-0')
    client = subprocess.Popen([board.qemu_user(), CLIENT], env=env, stdout=subprocess.PIPE, text=True)
    time.sleep(3.0)
    client.kill()                       # el cliente no termina solo: se lo corta, como un cierre de socket
    said = client.communicate()[0]
    time.sleep(0.5)
    proxy.kill()
    proxy_said = proxy.communicate()[0]
    lines = finish_host(host)
    check('abre dos ventanas a traves del tunel', 'ventana 0' in lines and 'ventana 1' in lines, lines)
    check('el compositor recibe el contenido de la principal con el tamano que configuro y su titulo',
          'contenido 0 300x200 titulo=wl_demo muestra=d03030' in lines, lines)
    check('y el de la segunda, de otra zona del mismo pool',
          any(l.startswith('contenido 1 300x200 titulo=wl_demo: paleta') for l in lines), lines)
    check('el cliente recibe el mapa de teclado con descriptor: el proxy lo armo con lo que mando el VMM',
          'mapa de teclado xkb de 6843 bytes' in said, said)
    check('un clic y una tecla del compositor llegan al cliente',
          'wl_demo: clic 1 en 200,150' in said and 'wl_demo: tecla 30' in said, said)
    check('y lo que redibuja vuelve a cruzar el tunel', 'contenido 0 300x200 titulo=wl_demo muestra=30b040' in lines, lines)
    check('al irse el cliente el proxy avisa, el puente cierra sus ventanas y el compositor no lo dio por detenido',
          'cerrada 0' in lines and 'cerrada 1' in lines and 'cliente desconectado' in proxy_said
          and any('detenido=0' in l for l in lines), (lines, proxy_said))
    end = next((l for l in lines if l.startswith('fin:')), '')
    check('el tunel no descarto ni corto nada', 'cortes=0' in end and 'malas=0' in end and 'desbordes=0' in end, end)
    sent = int(end.split('bytes_de_pool=')[1].split()[0]) if 'bytes_de_pool=' in end else -1
    check('solo viajaron los bloques que cambiaron: bastante menos que el pool de 2 MiB', 0 < sent < 0x200000 // 2, sent)


def read_frames(sock, timeout=1.0):
    """Las tramas que tunnel_host mandó, como lista de (tipo, arg0, arg1, contenido)."""
    sock.settimeout(timeout)
    data = b''
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    frames = []
    while len(data) >= 16:
        length, arg0, arg1 = struct.unpack('<III', data[4:16])
        frames.append((data[2], arg0, arg1, data[16:16 + length]))
        data = data[16 + length:]
    return frames


def hostile(name, sent, expect):
    """Manda `sent` a un tunnel_host recién arrancado y le pasa a `expect` sus tramas y su línea final."""
    host, ours = start_host()
    ours.sendall(sent)
    frames = read_frames(ours)
    ours.close()
    lines = finish_host(host)
    end = next((l for l in lines if l.startswith('fin:')), '')
    check(name, expect(frames, end, lines), (frames[:4], end))


def hostile_proxy():
    print('proxy hostil: tramas que un invitado comprometido podria mandar')
    registry = struct.pack('<III', 1, (12 << 16) | 1, 2)        # wl_display.get_registry(2)
    kinds = lambda frames: [f[0] for f in frames]

    hostile('control: una conexion bien formada recibe los globals del compositor',
            frame(G_CONNECT) + frame(G_DATA, 0, 0, registry),
            lambda f, end, _: H_EVENTS in kinds(f) and b'wl_compositor' in b''.join(x[3] for x in f) and 'malas=0' in end)
    hostile('una marca invalida deja el tunel inservible: se corta y lo que sigue se descarta',
            frame(G_CONNECT) + b'XX' + bytes(14) + frame(G_DATA, 0, 0, registry),
            lambda f, end, _: kinds(f) == [H_HANGUP] and 'error=encabezado de trama invalido' in end)
    hostile('un largo mayor que el maximo, tambien',
            frame(G_CONNECT) + b'WT' + bytes([G_DATA, 0]) + struct.pack('<III', 0x7fffffff, 0, 0),
            lambda f, end, _: kinds(f) == [H_HANGUP] and 'error=encabezado de trama invalido' in end)
    hostile('un bloque de pixeles mas alla del pool se descarta entero',
            frame(G_CONNECT) + frame(G_POOL_OPEN, 0, 8192) + frame(G_POOL_DATA, 0, 8000, bytes(4096))
            + frame(G_POOL_DATA, 0, 0xfffff000, bytes(4096)),
            lambda f, end, _: 'malas=2' in end and 'bytes_de_pool=0' in end)
    hostile('control: el mismo bloque dentro del pool se aplica',
            frame(G_CONNECT) + frame(G_POOL_OPEN, 0, 8192) + frame(G_POOL_DATA, 0, 4096, bytes(4096)),
            lambda f, end, _: 'malas=0' in end and 'bytes_de_pool=4096' in end)
    hostile('un pool con id fuera de rango, o mas grande que la arena, no se abre',
            frame(G_CONNECT) + frame(G_POOL_OPEN, 9, 4096) + frame(G_POOL_OPEN, 0, ARENA + 1)
            + frame(G_POOL_OPEN, 0, ARENA) + frame(G_POOL_OPEN, 1, 4096),
            lambda f, end, _: 'malas=3' in end)
    hostile('datos con mas descriptores de los que entran, o con ids que no son de pool, se descartan',
            frame(G_CONNECT) + frame(G_DATA, 9, 0, registry) + frame(G_DATA, 1, 0x10, registry),
            lambda f, end, _: 'malas=2' in end and H_EVENTS not in kinds(f))
    hostile('tramas sin conexion no llegan al puente',
            frame(G_DATA, 0, 0, registry) + frame(G_POOL_OPEN, 0, 4096),
            lambda f, end, _: f == [] and 'conexiones=0' in end)
    # El compositor de la prueba deja de atender en cuanto detiene al cliente: lo que
    # sigue llegando no puede acumularse sin límite ni frenar a quien lo manda.
    garbage = struct.pack('<II', 77, (8 << 16) | 0)             # pedido a un objeto que no existe
    sync = struct.pack('<III', 1, (12 << 16) | 0, 3)            # wl_display.sync: el puente lo reenvia sin mirarlo
    flood = frame(G_CONNECT) + frame(G_DATA, 0, 0, garbage) + frame(G_DATA, 0, 0, sync * 300) * 40
    hostile('si el compositor deja de consumir, el tunel corta la conexion en vez de acumular',
            flood, lambda f, end, _: H_HANGUP in kinds(f) and 'desbordes=1' in end and 'detenido=1' in end)


def main():
    wl_demo_through_tunnel()
    hostile_proxy()
    failed = results.count(False)
    print('wl_tunnel_on_host: %d de %d ok' % (len(results) - failed, len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
