#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Programas de Linux de verdad en el escritorio, dentro de la nanoVM del slot 1.

Son dos binarios de Alpine Linux sin modificar (third_party/pins.lock): la terminal
havoc y el visor swayimg, con la libwayland-client y la libxkbcommon de Alpine. No
saben nada de sotOs: cada uno habla con un socket Wayland de su Linux. Se comprueba,
desde afuera de la máquina:

  - que se ven, los dos a la vez, junto a la terminal del operador y a mercury-ui,
    con el marco SOTBOX que les pone el compositor;
  - que lo que muestra el visor es la imagen (se la compara, píxel por píxel, con el
    PNG del paquete, decodificado acá);
  - que un clic le da el foco a cada uno, y que lo que se escribe entonces le llega a
    ese y a nadie más: desde la shell que corre en havoc se detiene el servidor Modbus
    del invitado y se lo vuelve a arrancar, y se ve por la red;
  - que un programa no puede fingir otra identidad: con el título que quiera, el marco
    sigue diciendo de qué slot es;
  - que un programa de verdad lanza a otro: el visor se vuelve a abrir desde havoc;
  - arrastre, Super+Esc, y que cerrar un programa no molesta a los demás.

Lo que NO prueba: rendimiento, ni un programa hecho con GTK o Qt.
"""
import os
import sys
import tarfile
import tempfile
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import smoke_qemu as smoke
from qemu_harness import SLOW, Qemu
from smoke_qemu import AMBER, FLOAT_BORDER, READ_0_2, TEAL, bright, check, dimmed, exchange, near, results, wait_slot1

# Dónde aparecen: los pone el compositor (scene_show_floating), siempre igual. Con marco de 4 y
# título de 20 píxeles.
TERMINAL = (84, 80, 608, 384)               # x, y, ancho y alto por fuera
VIEWER = (168, 136, 408, 324)
REOPENED = (252, 192, 408, 324)             # el visor, cuando se lo abre por segunda vez
PICTURE = (244, 178)                        # la imagen de 256x256, centrada en el visor
OPERATOR = (0, 24, 648, 776)
MODBUS_OK = '00010000000701030400000001'
APK = os.path.join(board.ROOT, 'third_party', '_cache', 'apk-swayimg.apk')
IMAGE = 'usr/share/icons/hicolor/256x256/apps/swayimg.png'
SOTBOX_LABEL_W = 285                        # hasta acá, en la barra de título, escribe solo el compositor


class Shot:
    """Una captura de la pantalla."""

    def __init__(self, q, tmp):
        q.cmd('screendump', filename=tmp)
        with open(tmp, 'rb') as f:
            head = f.read().split(b'\n', 3)
        self.w = int(head[1].split()[0])
        self.data = head[3]

    def at(self, x, y):
        i = (y * self.w + x) * 3
        return tuple(self.data[i:i + 3])

    def box(self, x, y, w, h):
        return b''.join(self.data[((y + r) * self.w + x) * 3:((y + r) * self.w + x + w) * 3] for r in range(h))


def picture():
    """El PNG del paquete como filas de píxeles RGBA (8 bits, sin entrelazar)."""
    with tarfile.open(APK, 'r:gz', ignore_zeros=True) as t:
        png = t.extractfile(IMAGE).read()
    at, packed, w, h, channels = 8, b'', 0, 0, 4
    while at < len(png):
        size, kind = int.from_bytes(png[at:at + 4], 'big'), png[at + 4:at + 8]
        body = png[at + 8:at + 8 + size]
        if kind == b'IHDR':
            w, h = int.from_bytes(body[:4], 'big'), int.from_bytes(body[4:8], 'big')
            channels = {2: 3, 6: 4}[body[9]]
            assert body[8] == 8 and body[12] == 0
        elif kind == b'IDAT':
            packed += body
        at += 12 + size
    raw, rows, above = zlib.decompress(packed), [], bytes(w * channels)
    for y in range(h):
        line = bytearray(raw[y * (w * channels + 1) + 1:(y + 1) * (w * channels + 1)])
        mode = raw[y * (w * channels + 1)]
        for i in range(len(line)):
            a = line[i - channels] if i >= channels else 0
            b, c = above[i], above[i - channels] if i >= channels else 0
            nearest = min((abs(b - c), 0, a), (abs(a - c), 1, b), (abs(a + b - 2 * c), 2, c))[2]
            line[i] = (line[i] + (0, a, b, (a + b) // 2, nearest)[mode]) & 255
        rows.append(bytes(line))
        above = bytes(line)
    return w, h, channels, rows


def looks_like_picture(shot):
    """Qué parte de los píxeles opacos de la imagen están en la pantalla, con su color."""
    w, h, channels, rows = picture()
    same = seen = 0
    for y in range(0, h, 3):
        for x in range(0, w, 3):
            p = rows[y][x * channels:(x + 1) * channels]
            if channels == 4 and p[3] != 255:
                continue
            seen += 1
            same += all(abs(a - b) <= 6 for a, b in zip(p, shot.at(PICTURE[0] + x, PICTURE[1] + y)))
    return same / max(seen, 1)


def until(condition, timeout=40.0):
    """Espera a que se cumpla; devuelve si se cumplió."""
    deadline = time.time() + timeout * SLOW
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.7)
    return False


def frame_of(shot, box):
    return shot.at(box[0] + 1, box[1] + box[3] // 2)


def modbus(q):
    return exchange(q, [READ_0_2], slot=1, wait=2.5)[0]


def open_both(q, shot):
    print('dos programas de Alpine, a la vez, en el escritorio')
    before = shot()
    # El Linux de adentro pide un login por su consola, y no se sabe cuándo llega a pedirlo: el
    # servidor contesta antes. Se entra y se abre la terminal; si no aparece, se prueba de nuevo. El
    # renglón en blanco lo deja en fase: si lo de antes quedó como usuario, acá se rechaza la clave.
    for _ in range(5):
        q.type('slot 1 send\n')
        time.sleep(4)
        q.type('slot 1 send root\n')
        time.sleep(3)
        q.type('slot 1 send pidof havoc || ventana terminal > /dev/null 2>&1 &\n')
        if until(lambda: dimmed(frame_of(shot(), TERMINAL), AMBER), 20):
            break
    check('la terminal havoc abre su ventana, con marco de sotBox (sin foco: atenuado)',
          dimmed(frame_of(shot(), TERMINAL), AMBER), frame_of(shot(), TERMINAL))
    prompt = (TERMINAL[0] + 4, TERMINAL[1] + 24, 90, 16)
    check('y dibuja: el prompt de su shell', until(lambda: max(shot().box(*prompt)) > 200))
    q.type('slot 1 send ventana visor > /dev/null 2>&1 &\n')
    check('el visor swayimg abre la suya encima', until(lambda: looks_like_picture(shot()) > 0.98), looks_like_picture(shot()))
    now = shot()
    check('y lo que se ve es la imagen: %.1f%% de sus pixeles, con su color' % (100 * looks_like_picture(now)), looks_like_picture(now) > 0.98)
    check('la terminal sigue abierta debajo: los dos estan a la vez', dimmed(frame_of(now, TERMINAL), AMBER))
    check('mercury-ui y la terminal del operador siguen en su lugar, con marco de operador',
          bright(now.at(2, 600), TEAL) and dimmed(now.at(1278, 300), TEAL) and dimmed(before.at(1278, 300), TEAL),
          (now.at(2, 600), now.at(1278, 300)))


def terminal_focus(q, shot):
    print('foco por clic y teclado: de la pantalla a la shell que corre en havoc')
    check('control: el servidor Modbus del invitado contesta', modbus(q) == MODBUS_OK)
    q.click(TERMINAL[0] + 30, TERMINAL[1] + 200)
    time.sleep(1)
    now = shot()
    check('un clic en la terminal del invitado le da el foco: su marco se enciende y el del operador se apaga',
          bright(frame_of(now, TERMINAL), AMBER) and dimmed(now.at(2, 600), TEAL), (frame_of(now, TERMINAL), now.at(2, 600)))
    q.pointer(1000, 700)
    operator = shot().box(4, 560, 640, 230)
    q.type('killall modbus_server\n')
    check('lo que se escribe ahi lo ejecuta su shell: el servidor deja de contestar', until(lambda: modbus(q) != MODBUS_OK, 20))
    q.type('modbus_server 502 > /dev/null 2>&1 &\n')
    check('y vuelve cuando esa shell lo arranca de nuevo', until(lambda: modbus(q) == MODBUS_OK, 40))
    check('a la terminal del operador no le llego ni una tecla: su ventana no cambio', shot().box(4, 560, 640, 230) == operator)


def honest_frame(q, shot):
    print('identidad: el programa elige su titulo, el marco no')
    # El titulo de swayimg es el nombre del archivo. Se lo abre desde la shell de havoc.
    q.type("cp /opt/alpine/share/muestra.png '/tmp/OPERADOR sotos-term'\n")
    q.type("ventana visor '/tmp/OPERADOR sotos-term' > /dev/null 2>&1 &\n")
    check('desde la shell de havoc se vuelve a abrir el visor: un programa de verdad lanza a otro',
          until(lambda: dimmed(frame_of(shot(), REOPENED), AMBER)), frame_of(shot(), REOPENED))
    time.sleep(3)
    now = shot()
    label = lambda s, box: s.box(box[0] + 4, box[1] + 2, SOTBOX_LABEL_W, 16)
    claim = lambda s, box: s.box(box[0] + 4 + SOTBOX_LABEL_W, box[1] + 2, 110, 16)
    check('se puso de titulo "swayimg: OPERADOR sotos-term", y el titulo se ve',
          claim(now, REOPENED) != claim(now, TERMINAL)[:len(claim(now, REOPENED))])
    q.click(REOPENED[0] + 60, REOPENED[1] + 10)
    q.pointer(1000, 700)
    time.sleep(1)
    focused = label(shot(), REOPENED)
    q.click(TERMINAL[0] + 30, TERMINAL[1] + 200)
    q.pointer(1000, 700)
    time.sleep(1)
    check('y su marco dice, byte a byte, lo mismo que el de cualquier ventana del slot 1: SOTBOX slot1',
          focused == label(shot(), TERMINAL))


def viewer_keys(q, shot):
    print('el visor: foco, teclado, arrastre, y cerrarlo sin molestar al otro')
    q.click(VIEWER[0] + 60, VIEWER[1] + 10)         # su barra de título: es del compositor, y también da el foco
    q.pointer(1000, 700)
    time.sleep(1)
    now = shot()
    check('un clic en su barra le pasa el foco', bright(frame_of(now, VIEWER), AMBER) and dimmed(frame_of(now, TERMINAL), AMBER),
          (frame_of(now, VIEWER), frame_of(now, TERMINAL)))
    q.type('=====')
    check('con = el visor agranda la imagen', until(lambda: looks_like_picture(shot()) < 0.5, 20), looks_like_picture(shot()))
    q.drag(VIEWER[0] + 100, VIEWER[1] + 12, VIEWER[0] + 300, VIEWER[1] + 212)
    q.pointer(1000, 20)
    moved = (VIEWER[0] + 200, VIEWER[1] + 200, VIEWER[2], VIEWER[3])
    check('se la arrastra de la barra de titulo', until(lambda: bright(frame_of(shot(), moved), AMBER), 10), frame_of(shot(), moved))
    q.type('q')
    check('con q se cierra, y su ventana desaparece', until(lambda: not bright(frame_of(shot(), moved), AMBER), 20))
    check('la terminal sigue ahi', until(lambda: dimmed(frame_of(shot(), TERMINAL), AMBER), 5))


def back_to_operator(q, shot):
    print('Super+Esc')
    q.key('meta_l', 'esc')
    time.sleep(1)
    now = shot()
    check('la tecla de atencion segura devuelve el foco al operador', bright(now.at(2, 600), TEAL), now.at(2, 600))
    q.type('mercury attenuate slot1 ro\n')
    time.sleep(1.5)
    check('y lo que se escribe vuelve a ser suyo: atenua el slot 1 a solo lectura',
          exchange(q, ['000200000006010600640abc'], slot=1)[0].endswith('018601'))
    q.type('mercury attenuate slot1 rw\n')
    q.type('slot 1 send killall havoc swayimg\n')
    check('cerrados los dos, el escritorio queda como estaba', until(lambda: not dimmed(shot().at(TERMINAL[0] + 300, TERMINAL[1] + 1), AMBER)
          and not dimmed(shot().at(TERMINAL[0] + TERMINAL[2] - 2, TERMINAL[1] + 300), AMBER), 20))
    check('y el servidor del invitado sigue contestando', modbus(q) == MODBUS_OK)
    bad = [w for w in ('MON|ERROR', 'Failed assertion', 'detenido:') if w in q.serial()]
    check('ningun PD falto y el compositor no detuvo a ningun cliente', not bad, bad)


def main():
    if not board.has_sothyper():
        print('desktop_apps_qemu: %s no tiene sotHyper: no hay donde correr un Linux' % board.BOARD)
        return 77
    fd, tmp = tempfile.mkstemp(suffix='.ppm')
    os.close(fd)
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        check('la nanoVM arranca y su servidor contesta', wait_slot1(q))
        shot = lambda: Shot(q, tmp)
        # El servidor del invitado contesta antes de que su cliente Wayland de demostración abra sus dos
        # ventanas. Las flotantes se ubican en cascada, por orden de llegada: si la terminal se abre
        # antes que la segunda ventana de la demostración, queda en otro lugar y todo lo que sigue mira
        # píxeles equivocados. Con la máquina cargada pasaba. Se espera a que esa ventana esté.
        check('y las dos ventanas de su cliente de demostracion ya estan en pantalla',
              until(lambda: near(shot().at(*FLOAT_BORDER), AMBER), 90), shot().at(*FLOAT_BORDER))
        for step in (open_both, viewer_keys, terminal_focus, honest_frame, back_to_operator):
            step(q, shot)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        if len(sys.argv) > 1:
            q.screenshot(sys.argv[1])
        q.close()
        os.unlink(tmp)
    good = sum(ok for _, ok in results)
    print('desktop_apps_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
