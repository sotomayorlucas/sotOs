#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""wayland_bridge con clientes Wayland reales, en el host.

build/host/bridge_host aloja el traductor (bridge.c) y el servidor de protocolo
del compositor (wl_server.c), los mismos .c del sistema, detrás de un socket
Unix de Linux. Contra él se corren dos clientes:

1. wl_demo, el binario Linux aarch64 del sotBox, bajo qemu-aarch64. Es el
   camino de la imagen (cliente -> socket -> puente -> anillos -> servidor) sin
   seL4 ni LucAs en el medio: si algo falla en QEMU y acá no, está en LucAs.

2. La libwayland-client del host (x86_64, la biblioteca real), manejada con
   ctypes porque en esta máquina no están sus cabeceras. Con ella se llega
   hasta donde llegan las interfaces que la biblioteca exporta: registry,
   wl_compositor, wl_shm (el pool viaja por SCM_RIGHTS, lo arma libwayland),
   wl_seat y wl_keyboard (el mapa xkb llega por fd, lo desarma libwayland).
   NO se prueba xdg-shell con libwayland: sus interfaces las genera
   wayland-scanner, que acá no está. Eso sí lo cubre wl_demo.

Si falta libwayland-client.so.0 la segunda parte se omite y la prueba sale con
77 (omitida, no aprobada).
"""
import ctypes
import mmap
import os
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

ROOT = board.ROOT
HOST = os.path.join(board.BUILD, 'host', 'bridge_host')
CLIENT = os.path.join(board.BUILD, 'guest', 'wl_demo.elf')
KEYMAP = os.path.join(ROOT, 'userland', 'wayland_bridge', 'keymap.xkb')

results = []


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail and not cond else ''))


def start_host(*flags):
    runtime = tempfile.mkdtemp(prefix='clementina-wb-')
    path = os.path.join(runtime, 'wayland-0')
    host = subprocess.Popen([HOST, path] + list(flags), stdout=subprocess.PIPE, text=True)
    assert host.stdout.readline().strip() == 'escuchando'
    return runtime, host


def finish_host(host):
    try:
        out, _ = host.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        host.kill()
        out, _ = host.communicate()
    return out.splitlines()


def wl_demo_through_bridge():
    print('wl_demo (binario Linux de la arquitectura del build, en su emulador de usuario) -> socket -> wayland_bridge -> servidor de protocolo')
    runtime, host = start_host('--clic')
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime, WAYLAND_DISPLAY='wayland-0')
    client = subprocess.Popen([board.qemu_user(), CLIENT], env=env, stdout=subprocess.PIPE, text=True)
    time.sleep(2.0)
    client.kill()                       # el cliente no termina solo: se lo corta, como un cierre de socket
    said = client.communicate()[0]
    lines = finish_host(host)
    check('abre dos ventanas a traves del puente', 'ventana 0' in lines and 'ventana 1' in lines, lines)
    check('el compositor recibe el contenido de la principal con el tamano que configuro y su titulo',
          'contenido 0 300x200 titulo=wl_demo muestra=d03030' in lines, lines)
    check('y el de la segunda, de otra zona del mismo pool',
          any(l.startswith('contenido 1 300x200 titulo=wl_demo: paleta') for l in lines), lines)
    check('recibe por el puente el mapa de teclado con descriptor', 'mapa de teclado xkb de' in said, said)
    check('un clic y una tecla del compositor llegan al cliente',
          'wl_demo: clic 1 en 200,150' in said and 'wl_demo: tecla 30' in said, said)
    check('y lo que redibuja vuelve a cruzar el puente', 'contenido 0 300x200 titulo=wl_demo muestra=30b040' in lines, lines)
    check('al irse el cliente el puente cierra sus ventanas y el compositor no lo dio por detenido',
          'cerrada 0' in lines and 'cerrada 1' in lines and any('detenido=0' in l and 'resets=1' in l for l in lines), lines)


class Libwayland:
    """Lo mínimo de libwayland-client por ctypes. Las firmas son las de wayland.xml."""

    def __init__(self, path):
        self.lib = ctypes.CDLL('libwayland-client.so.0')
        lib = self.lib
        lib.wl_display_connect.restype = ctypes.c_void_p
        lib.wl_display_connect.argtypes = [ctypes.c_char_p]
        lib.wl_display_roundtrip.argtypes = [ctypes.c_void_p]
        lib.wl_display_get_error.argtypes = [ctypes.c_void_p]
        lib.wl_display_disconnect.argtypes = [ctypes.c_void_p]
        lib.wl_proxy_marshal_flags.restype = ctypes.c_void_p
        lib.wl_proxy_add_listener.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        self.keep = []                  # las funciones de retorno tienen que seguir vivas
        self.display = lib.wl_display_connect(path.encode())

    def interface(self, name):
        return ctypes.c_void_p(ctypes.addressof(ctypes.c_char.in_dll(self.lib, name + '_interface')))

    def request(self, proxy, opcode, new_interface, *args):
        """wl_proxy_marshal_flags(proxy, opcode, interface, version, flags, ...)."""
        return self.lib.wl_proxy_marshal_flags(ctypes.c_void_p(proxy), ctypes.c_uint32(opcode),
                                               self.interface(new_interface) if new_interface else None,
                                               ctypes.c_uint32(1), ctypes.c_uint32(0), *args)

    def listen(self, proxy, *handlers):
        table = (ctypes.c_void_p * len(handlers))()
        for i, (signature, function) in enumerate(handlers):
            callback = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, *signature)(function)
            self.keep.append(callback)
            table[i] = ctypes.cast(callback, ctypes.c_void_p).value
        self.keep.append(table)
        self.lib.wl_proxy_add_listener(proxy, table, None)

    def roundtrip(self):
        return self.lib.wl_display_roundtrip(self.display)


def libwayland_through_bridge():
    print('libwayland-client real (host, ctypes) -> socket -> wayland_bridge -> servidor de protocolo')
    try:
        ctypes.CDLL('libwayland-client.so.0')
    except OSError:
        print('  OMITIDA: el host no tiene libwayland-client.so.0')
        return False
    U, I, S, P = ctypes.c_uint32, ctypes.c_int32, ctypes.c_char_p, ctypes.c_void_p
    runtime, host = start_host()
    wl = Libwayland(os.path.join(runtime, 'wayland-0'))
    check('wl_display_connect() conecta', wl.display)
    if not wl.display:
        finish_host(host)
        return True
    seen = {'globals': {}, 'formats': set(), 'caps': None, 'keymap': None}

    registry = wl.request(wl.display, 1, 'wl_registry', None)              # wl_display.get_registry
    wl.listen(registry,
              ((U, S, U), lambda d, r, name, iface, ver: seen['globals'].__setitem__(iface.decode(), (name, ver))),
              ((U,), lambda d, r, name: None))
    check('wl_display_roundtrip() vuelve', wl.roundtrip() >= 0)
    check('el registro anuncia los cuatro globals',
          {k: v[1] for k, v in seen['globals'].items()} == {'wl_compositor': 4, 'wl_shm': 1, 'xdg_wm_base': 1, 'wl_seat': 5},
          seen['globals'])

    def bind(iface):                                                        # wl_registry.bind(name, iface, ver, new_id)
        name, _ver = seen['globals'][iface]
        return wl.request(registry, 0, iface, U(name), S(iface.encode()), U(1), None)

    compositor, shm, seat = bind('wl_compositor'), bind('wl_shm'), bind('wl_seat')
    wl.listen(shm, ((U,), lambda d, s, fmt: seen['formats'].add(fmt)))
    wl.listen(seat, ((U,), lambda d, s, caps: seen.__setitem__('caps', caps)), ((S,), lambda d, s, n: None))
    wl.roundtrip()
    check('wl_shm anuncia ARGB8888 y XRGB8888; wl_seat, puntero y teclado',
          seen['formats'] == {0, 1} and seen['caps'] == 3, (seen['formats'], seen['caps']))

    keyboard = wl.request(seat, 1, 'wl_keyboard', None)                      # wl_seat.get_keyboard
    nothing = lambda *a: None
    wl.listen(keyboard,
              ((U, I, U), lambda d, k, fmt, fd, size: seen.__setitem__('keymap', (fmt, fd, size))),
              ((U, P, P), nothing), ((U, P), nothing), ((U, U, U, U), nothing), ((U, U, U, U, U), nothing),
              ((I, I), nothing))
    wl.roundtrip()
    with open(KEYMAP, 'rb') as f:
        expected = f.read() + b'\0'
    km = seen['keymap']
    check('libwayland desarma wl_keyboard.keymap: formato xkb v1, un descriptor y el tamano',
          km and km[0] == 1 and km[1] >= 0 and km[2] == len(expected), km)
    if km and km[1] >= 0:
        got = mmap.mmap(km[1], km[2], mmap.MAP_PRIVATE, mmap.PROT_READ)[:]
        check('el descriptor trae el mapa de teclado del puente', got == expected)

    # Un pool de verdad: memfd con un píxel conocido en (40,80) de un buffer de 64x100.
    size, stride = 64 * 100 * 4, 64 * 4
    fd = os.memfd_create('pool')
    os.ftruncate(fd, size)
    pixels = mmap.mmap(fd, size)
    struct.pack_into('<I', pixels, 80 * stride + 40 * 4, 0x00ABCDEF)
    pool = wl.request(shm, 0, 'wl_shm_pool', None, I(fd), I(size))           # wl_shm.create_pool: el fd va por SCM_RIGHTS
    buffer = wl.request(pool, 0, 'wl_buffer', None, I(0), I(64), I(100), I(stride), U(1))
    surface = wl.request(compositor, 0, 'wl_surface', None)                  # wl_compositor.create_surface
    wl.request(surface, 1, None, P(buffer), I(0), I(0))                      # wl_surface.attach
    wl.request(surface, 6, None)                                             # wl_surface.commit
    check('create_pool (con fd), create_buffer, attach y commit: roundtrip sin error de protocolo',
          wl.roundtrip() >= 0 and wl.lib.wl_display_get_error(wl.display) == 0)
    wl.lib.wl_display_disconnect(wl.display)
    lines = finish_host(host)
    check('los pixeles del memfd de libwayland cruzaron el puente a la region del compositor',
          any(l.startswith('contenido 0 64x100') and l.endswith('muestra=abcdef') for l in lines), lines)
    check('al desconectarse, el compositor no habia detenido al cliente',
          any('detenido=0' in l and 'resets=1' in l for l in lines), lines)
    return True


def main():
    wl_demo_through_bridge()
    ran = libwayland_through_bridge()
    failed = results.count(False)
    print('wl_bridge_on_host: %d de %d ok%s' % (len(results) - failed, len(results),
                                               '' if ran else ' (parte de libwayland OMITIDA)'))
    if failed:
        return 1
    return 0 if ran else 77


if __name__ == '__main__':
    sys.exit(main())
