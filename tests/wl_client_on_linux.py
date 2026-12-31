#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El cliente Wayland del sotBox es un cliente Wayland de Linux.

Corre build/guest/wl_demo.elf bajo la emulación de usuario de QEMU (ABI de
Linux real, sin seL4, sin LucAs y sin wayland_bridge) contra un servidor
Wayland mínimo escrito acá, que escucha en un socket Unix de verdad en
$XDG_RUNTIME_DIR/wayland-0.

Qué prueba, y por qué importa: que el camino que wayland_bridge emula dentro
del sotBox es comportamiento real de Linux y no algo que solo nuestro LucAs
entiende.
  - el cliente se conecta por AF_UNIX y habla el formato de cable de Wayland;
  - manda el descriptor de su pool por SCM_RIGHTS: este proceso lo recibe, lo
    mapea y LEE LOS PÍXELES que el cliente dibujó en su memfd;
  - recibe el descriptor del mapa de teclado por SCM_RIGHTS y lo mapea;
  - reacciona a puntero y teclado (los píxeles cambian) y contesta el ping.

Este servidor no es un compositor: no compone ni muestra nada, y solo conoce
los pedidos que wl_demo usa. Su papel es ser "el otro extremo estándar".

uso: tests/wl_client_on_linux.py
"""
import array
import mmap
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
CLIENT = os.path.join(board.BUILD, 'guest', 'wl_demo.elf')
KEYMAP = os.path.join(ROOT, 'userland', 'wayland_bridge', 'keymap.xkb')

RED, GREEN, GRAY, WHITE = 0xD03030, 0x30B040, 0x505050, 0xF0F0F0
CLICK_BOX, KEY_BOX = (40, 80), (104, 80)          # centros de los dos cuadros de wl_demo
BTN_LEFT, KEY_A = 0x110, 30

results = []


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + detail + ']') if detail and not cond else ''))


def string_arg(s):
    data = s.encode() + b'\0'
    return struct.pack('<I', len(data)) + data + b'\0' * (-len(data) % 4)


class Server:
    """Un extremo servidor de Wayland para UN cliente, lo justo para wl_demo."""

    def __init__(self, conn):
        self.conn = conn
        self.buf = b''
        self.fds = []
        self.types = {1: 'wl_display'}
        self.serial = 1
        self.pool = None            # mmap del pool del cliente
        self.buffers = {}           # id -> (offset, w, h, stride)
        self.surfaces = {}          # id -> {'pending': buffer, 'buffer': buffer, 'commits': n}
        self.toplevels = {}         # toplevel -> (xdg_surface, surface, title)
        self.xdg = {}               # xdg_surface -> surface
        self.acked = set()
        self.pongs = []
        self.keyboard = self.pointer = self.wm_base = None
        self.titles = {}

    # ---- cable ----
    def send(self, obj, opcode, payload=b'', fds=()):
        msg = struct.pack('<II', obj, ((8 + len(payload)) << 16) | opcode) + payload
        anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else []
        self.conn.sendmsg([msg], anc)

    def pump(self, timeout):
        """Atiende lo que llegue durante `timeout` segundos."""
        deadline = time.time() + timeout
        while True:
            self.conn.settimeout(max(0.01, deadline - time.time()))
            try:
                data, anc, _flags, _addr = self.conn.recvmsg(4096, socket.CMSG_SPACE(16))
            except socket.timeout:
                return True
            if not data:
                return False
            for level, kind, payload in anc:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds = array.array('i')
                    fds.frombytes(payload[:len(payload) - len(payload) % 4])
                    self.fds += list(fds)
            self.buf += data
            while len(self.buf) >= 8:
                obj, word = struct.unpack_from('<II', self.buf)
                size = word >> 16
                if len(self.buf) < size:
                    break
                self.request(obj, word & 0xffff, self.buf[8:size])
                self.buf = self.buf[size:]
            if time.time() >= deadline:
                return True

    def wait(self, cond, timeout=5.0):
        deadline = time.time() + timeout
        while not cond() and time.time() < deadline:
            if not self.pump(0.05):
                break
        return cond()

    # ---- pedidos ----
    def request(self, obj, op, a):
        kind = self.types.get(obj)
        u = lambda i: struct.unpack_from('<I', a, 4 * i)[0]
        if kind == 'wl_display' and op == 0:                         # sync
            self.send(u(0), 0, struct.pack('<I', 0))
        elif kind == 'wl_display' and op == 1:                       # get_registry
            self.types[u(0)] = 'wl_registry'
            for name, (iface, ver) in enumerate([('wl_compositor', 4), ('wl_shm', 1), ('xdg_wm_base', 1),
                                                 ('wl_seat', 5)], start=1):
                self.send(u(0), 0, struct.pack('<I', name) + string_arg(iface) + struct.pack('<I', ver))
        elif kind == 'wl_registry' and op == 0:                      # bind(name, iface, version, new_id)
            length = u(1)
            iface = a[8:8 + length - 1].decode()
            new_id = struct.unpack_from('<I', a, 8 + (length + 3) // 4 * 4 + 4)[0]
            self.types[new_id] = iface
            if iface == 'wl_seat':
                self.send(new_id, 0, struct.pack('<I', 3))           # capabilities: puntero | teclado
            elif iface == 'xdg_wm_base':
                self.wm_base = new_id
        elif kind == 'wl_compositor' and op == 0:
            self.types[u(0)] = 'wl_surface'
            self.surfaces[u(0)] = {'pending': None, 'buffer': None, 'commits': 0}
        elif kind == 'wl_shm' and op == 0:                           # create_pool(new_id, fd, size)
            fd = self.fds.pop(0)
            self.types[u(0)] = 'wl_shm_pool'
            self.pool_size = u(1)
            self.pool_file_size = os.fstat(fd).st_size
            self.pool = mmap.mmap(fd, self.pool_size, mmap.MAP_SHARED, mmap.PROT_READ)
            os.close(fd)
        elif kind == 'wl_shm_pool' and op == 0:                      # create_buffer
            self.types[u(0)] = 'wl_buffer'
            self.buffers[u(0)] = (u(1), u(2), u(3), u(4))
        elif kind == 'wl_buffer' and op == 0:
            del self.types[obj]
        elif kind == 'wl_surface' and op == 1:                       # attach
            self.surfaces[obj]['pending'] = u(0)
        elif kind == 'wl_surface' and op == 6:                       # commit
            s = self.surfaces[obj]
            s['commits'] += 1
            if s['pending']:
                s['buffer'], s['pending'] = s['pending'], None
            elif s['commits'] == 1:                                  # commit inicial: toca configurar
                self.configure(obj)
        elif kind == 'xdg_wm_base' and op == 2:                      # get_xdg_surface(new_id, surface)
            self.types[u(0)] = 'xdg_surface'
            self.xdg[u(0)] = u(1)
        elif kind == 'xdg_wm_base' and op == 3:
            self.pongs.append(u(0))
        elif kind == 'xdg_surface' and op == 1:                      # get_toplevel
            self.types[u(0)] = 'xdg_toplevel'
            self.toplevels[u(0)] = obj
        elif kind == 'xdg_surface' and op == 4:
            self.acked.add(obj)
        elif kind == 'xdg_toplevel' and op == 2:
            self.titles[obj] = a[4:4 + u(0) - 1].decode()
        elif kind == 'wl_seat' and op == 0:
            self.types[u(0)] = 'wl_pointer'
            self.pointer = u(0)
        elif kind == 'wl_seat' and op == 1:
            self.types[u(0)] = 'wl_keyboard'
            self.keyboard = u(0)
            self.send_keymap()

    def configure(self, surface):
        xdg = next(x for x, s in self.xdg.items() if s == surface)
        toplevel = next(t for t, x in self.toplevels.items() if x == xdg)
        # La primera ventana recibe un tamaño impuesto; la segunda, 0x0: elige el cliente.
        w, h = (400, 200) if toplevel == min(self.toplevels) else (0, 0)
        self.send(toplevel, 0, struct.pack('<iiI', w, h, 0))
        self.send(xdg, 0, struct.pack('<I', self.serial))
        self.serial += 1

    def send_keymap(self):
        with open(KEYMAP, 'rb') as f:
            text = f.read() + b'\0'
        fd = os.memfd_create('keymap')
        os.write(fd, text)
        self.send(self.keyboard, 0, struct.pack('<II', 1, len(text)), fds=[fd])
        os.close(fd)

    # ---- lo que una prueba mira ----
    def surface_of(self, toplevel):
        return self.xdg[self.toplevels[toplevel]]

    def pixel(self, toplevel, x, y):
        buf = self.surfaces[self.surface_of(toplevel)]['buffer']
        off, _w, _h, stride = self.buffers[buf]
        return struct.unpack_from('<I', self.pool, off + y * stride + x * 4)[0] & 0xffffff


def main():
    runtime = tempfile.mkdtemp(prefix='clementina-wl-')
    path = os.path.join(runtime, 'wayland-0')
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    listener.settimeout(10)
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime, WAYLAND_DISPLAY='wayland-0')
    client = subprocess.Popen([board.qemu_user(), CLIENT], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        conn, _ = listener.accept()
        check('el cliente se conecta al socket Unix de $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY', True)
        s = Server(conn)
        ready = s.wait(lambda: len(s.toplevels) == 2 and
                       all(s.surfaces[s.surface_of(t)]['buffer'] for t in s.toplevels))
        check('abre dos ventanas y confirma un buffer en cada una', ready, repr(s.toplevels))
        if not ready:
            raise RuntimeError('el cliente no llego a dibujar')
        main_win, second = sorted(s.toplevels)
        check('el descriptor del pool llego por SCM_RIGHTS y es un archivo del tamano declarado',
              s.pool is not None and s.pool_file_size >= s.pool_size, '%r' % getattr(s, 'pool_file_size', None))
        check('acuso cada configure', s.acked == set(s.xdg))
        check('titulos por xdg_toplevel.set_title', sorted(s.titles.values()) == ['wl_demo', 'wl_demo: paleta'],
              repr(s.titles))
        _off, w, h, _stride = s.buffers[s.surfaces[s.surface_of(main_win)]['buffer']]
        check('la ventana principal tiene el tamano que le impuso el servidor', (w, h) == (400, 200), '%dx%d' % (w, h))
        _off2, w2, h2, _s2 = s.buffers[s.surfaces[s.surface_of(second)]['buffer']]
        check('la segunda eligio su tamano (configure 0x0)', (w2, h2) == (320, 200), '%dx%d' % (w2, h2))
        check('los dos buffers no se pisan dentro del pool', _off + _stride * h <= _off2 or _off2 + _s2 * h2 <= _off)

        check('los pixeles que dibujo el cliente se leen desde este proceso (memfd compartido)',
              s.pixel(main_win, *CLICK_BOX) == RED and s.pixel(main_win, *KEY_BOX) == GRAY,
              '%06x %06x' % (s.pixel(main_win, *CLICK_BOX), s.pixel(main_win, *KEY_BOX)))
        check('la segunda ventana tiene su propio contenido', s.pixel(second, 300, 150) == 0xD0C030,
              '%06x' % s.pixel(second, 300, 150))

        s.wait(lambda: s.keyboard and s.pointer)
        check('pidio wl_pointer y wl_keyboard', s.keyboard and s.pointer)
        surface = s.surface_of(main_win)
        commits = s.surfaces[surface]['commits']
        s.send(s.pointer, 0, struct.pack('<IIii', s.serial, surface, 200 * 256, 150 * 256))     # enter
        s.send(s.pointer, 3, struct.pack('<IIII', s.serial + 1, 0, BTN_LEFT, 1))                # button
        s.send(s.pointer, 5)                                                                    # frame
        s.wait(lambda: s.pixel(main_win, *CLICK_BOX) == GREEN, 3)
        check('un clic por wl_pointer cambia lo que dibuja', s.pixel(main_win, *CLICK_BOX) == GREEN,
              '%06x' % s.pixel(main_win, *CLICK_BOX))
        check('y marca el puntero donde el servidor dijo', s.pixel(main_win, 200, 150) == 0xFFFFFF)
        check('volvio a confirmar la superficie', s.surfaces[surface]['commits'] > commits)

        s.send(s.keyboard, 1, struct.pack('<III', s.serial + 2, surface, 0))                    # enter
        s.send(s.keyboard, 3, struct.pack('<IIII', s.serial + 3, 0, KEY_A, 1))                  # key
        s.wait(lambda: s.pixel(main_win, *KEY_BOX) == WHITE, 3)
        check('una tecla por wl_keyboard cambia lo que dibuja', s.pixel(main_win, *KEY_BOX) == WHITE,
              '%06x' % s.pixel(main_win, *KEY_BOX))

        s.send(s.wm_base, 0, struct.pack('<I', 4242))                                           # ping
        s.wait(lambda: s.pongs, 3)
        check('contesta xdg_wm_base.ping', s.pongs == [4242], repr(s.pongs))

        s.send(main_win, 1)                                                                     # close
        s.wait(lambda: False, 0.5)
        code = client.wait(timeout=5)
        output = client.stdout.read().decode()
        check('con xdg_toplevel.close termina con codigo 0', code == 0, 'codigo %r' % code)
        check('recibio y mapeo el mapa de teclado xkb por descriptor',
              'mapa de teclado xkb de %d bytes' % (os.path.getsize(KEYMAP) + 1) in output, output[-300:])
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        if client.poll() is None:
            client.kill()
            print(client.stdout.read().decode()[-600:])
    failed = results.count(False)
    print('wl_client_on_linux: %d de %d ok' % (len(results) - failed, len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
