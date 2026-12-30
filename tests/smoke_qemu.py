#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prueba de humo del corte vertical v0.1 y del escritorio interactivo de v0.2,
sobre la imagen real en QEMU.

No hay dobles: el cliente Modbus corre en el host y habla por TCP con el
dispositivo virtio-net del invitado; las teclas entran por el dispositivo
virtio-keyboard y el puntero por el dispositivo virtio-tablet; lo que se
verifica son las respuestas que vuelven por la red, el serie de depuración y
píxeles de la pantalla.

La segunda mitad (escritorio interactivo) ejercita el camino completo de una
ventana Wayland de un invitado: wl_demo (un cliente Wayland de socket, proceso
Linux dentro del sotBox del slot 1) -> LucAs -> wayland_bridge -> compositor.

Cada afirmación de confinamiento se prueba en los dos sentidos: lo válido tiene
que pasar y lo inválido tiene que no pasar. Varias son diferenciales (el mismo
pedido bajo dos perfiles tiene que dar resultados distintos), así que una
frontera que no hiciera nada no las aprueba.

uso: tests/smoke_qemu.py [--keep-screenshots DIR]
"""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from qemu_harness import Qemu

READ_0_2 = '000100000006010300000002'        # leer 2 registros desde 0
WRITE_100 = '000200000006010600640abc'       # escribir 0x0abc en el registro 100
READ_100 = '000300000006010300640001'
WRITE_200 = '000700000006010600c81234'       # escribir 0x1234 en el registro 200
READ_200 = '000800000006010300c80001'
BAD_PROTO = '000400010006010300000002'       # Protocol ID = 1: fuera de contrato

TEAL = (0x22, 0xA0, 0x90)
AMBER = (0xD0, 0x8A, 0x20)
PURPLE = (0xB0, 0x50, 0xC8)

# ---- escritorio interactivo: geometría del mosaico en 1280x800 ----
# Ventana principal de wl_demo (slot 1): tercer tercio de la columna derecha.
DEMO_ORIGIN = (652, 560)                 # esquina de su contenido
DEMO_CLICK_BOX = (652 + 40, 560 + 80)    # centro del cuadro que cambia con cada clic
DEMO_KEY_BOX = (652 + 104, 560 + 80)     # centro del cuadro que cambia con cada tecla
DEMO_NEUTRAL = (1100, 760)               # contenido de wl_demo donde no hay nada
DEMO_FRAME = (1278, 700)                 # borde derecho de su marco
# Segunda ventana de wl_demo: flotante, sobre la terminal.
FLOAT_TITLE = (300, 334)
FLOAT_BORDER = (241, 450)                # su borde izquierdo
FLOAT_MOVE = (200, 120)                  # cuánto se la arrastra
PARK = (900, 420)                        # donde se deja el puntero para que no tape lo que se mide
RED, GREEN, WHITE_BOX = (0xD0, 0x30, 0x30), (0x30, 0xB0, 0x40), (0xF0, 0xF0, 0xF0)
YELLOW = (0xD0, 0xC0, 0x30)
BAR = (0x18, 0x24, 0x30)

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + detail + ']') if detail and not cond else ''))


def exchange(q, requests, wait=3.0):
    """Abre una conexión, manda cada pedido y devuelve lo que volvió por cada uno ('' = cerraron)."""
    out = []
    s = socket.create_connection(('127.0.0.1', q.host_port), timeout=5)
    s.settimeout(wait)
    try:
        for r in requests:
            s.sendall(bytes.fromhex(r))
            try:
                out.append(s.recv(300).hex())
            except socket.timeout:
                out.append('timeout')
    finally:
        s.close()
    return out


def pixel(q, x, y, tmp):
    """Color de un píxel de la pantalla (screendump en PPM)."""
    q.cmd('screendump', filename=tmp)
    with open(tmp, 'rb') as f:
        data = f.read()
    parts = data.split(b'\n', 3)
    w, _h = map(int, parts[1].split())
    off = (y * w + x) * 3
    return tuple(parts[3][off:off + 3])


def near(a, b, tol=40):
    """El marco sin foco se dibuja atenuado: se compara el tono, no el valor exacto."""
    return all(abs(x - y) <= tol for x, y in zip(a, b)) or all(abs(x * 2 - y) <= tol for x, y in zip(a, b))


def interactive_desktop(q, tmp, keep):
    """Puntero, foco por clic, apilado, arrastre y un cliente Wayland real por wayland_bridge."""
    def px(x, y):
        return pixel(q, x, y, tmp)

    def moved(point, by=FLOAT_MOVE):
        return (point[0] + by[0], point[1] + by[1])

    print('cliente Wayland del invitado, por wayland_bridge')
    q.wait_serial('slot1| wl_demo: mapa de teclado xkb', 20)
    check('wl_demo (proceso Linux del slot 1) se conecto al socket Wayland que emula LucAs',
          'slot1| wl_demo: conectado a /run/sot/wayland-0' in q.serial())
    check('su ventana se ve: pixeles copiados por el puente desde el memfd del invitado',
          px(*DEMO_CLICK_BOX) == RED, str(px(*DEMO_CLICK_BOX)))
    check('con marco de sotBox puesto por el compositor (sin foco: atenuado)',
          dimmed(px(*DEMO_FRAME), AMBER), str(px(*DEMO_FRAME)))
    # La segunda ventana quedo detras de la terminal cuando Super+Esc trajo al operador al
    # frente. Super+Tab recorre las ventanas (slot0, mercury-ui, wl_demo, su segunda ventana).
    hidden = px(290, 500)
    for _ in range(4):
        q.key('meta_l', 'tab')
        time.sleep(0.3)
    check('abrio una segunda ventana sobre el mismo pool; Super+Tab la trae al frente con el foco',
          hidden != RED and px(290, 500) == RED and bright(px(*FLOAT_BORDER), AMBER),
          '%s %s %s' % (hidden, px(290, 500), px(*FLOAT_BORDER)))

    print('puntero real (virtio-tablet) -> compositor')
    q.pointer(300, 300)
    drawn = (px(300, 300), px(301, 303))
    q.pointer(*PARK)
    check('el cursor se dibuja donde esta el puntero', drawn == ((0, 0, 0), (255, 255, 255)), str(drawn))
    check('y al moverlo se restaura lo que tapaba', px(301, 303) not in ((0, 0, 0), (255, 255, 255)), str(px(301, 303)))

    print('foco por clic')
    mark = len(q.serial())
    q.click(*DEMO_NEUTRAL)
    q.pointer(*PARK)
    check('un clic en la ventana le da el foco: su marco pasa a color pleno y el de la otra se atenua',
          bright(px(*DEMO_FRAME), AMBER) and dimmed(px(*FLOAT_BORDER), AMBER),
          '%s %s' % (px(*DEMO_FRAME), px(*FLOAT_BORDER)))
    q.click(*DEMO_CLICK_BOX)
    q.wait_serial('slot1| wl_demo: clic 1 en 40,80', 10, mark)
    q.pointer(*PARK)
    time.sleep(0.4)
    check('el clic que dio el foco NO llego al cliente; el siguiente si, con coordenadas de su superficie',
          q.serial().count('slot1| wl_demo: clic ') == 1)
    check('y el cliente redibujo: el cuadro cambio de color en pantalla', px(*DEMO_CLICK_BOX) == GREEN,
          str(px(*DEMO_CLICK_BOX)))
    q.key('a')
    q.wait_serial('slot1| wl_demo: tecla 30', 10, mark)
    time.sleep(0.4)
    check('una tecla llega por wl_keyboard a la ventana con foco', px(*DEMO_KEY_BOX) == WHITE_BOX, str(px(*DEMO_KEY_BOX)))
    if keep:
        os.makedirs(keep, exist_ok=True)
        q.pointer(DEMO_ORIGIN[0] + 60, DEMO_ORIGIN[1] + 96)
        q.screenshot(os.path.join(keep, 'v02_desktop.png'))
        q.pointer(*PARK)

    print('arrastre y orden de apilado')
    q.drag(FLOAT_TITLE[0], FLOAT_TITLE[1], *moved(FLOAT_TITLE))
    q.pointer(*PARK)
    check('arrastrar la barra de titulo mueve la ventana',
          bright(px(*moved(FLOAT_BORDER)), AMBER) and not near(px(*FLOAT_BORDER), AMBER),
          '%s %s' % (px(*moved(FLOAT_BORDER)), px(*FLOAT_BORDER)))
    stripe = moved((290, 500))                   # franja roja de la flotante, ahora sobre la terminal
    q.click(100, 700)                            # clic en la terminal, que queda arriba
    q.pointer(*PARK)
    behind = px(*stripe)
    q.click(750, 500)                            # clic en lo que se ve de la flotante
    q.pointer(*PARK)
    check('un clic trae una ventana al frente', behind != RED and px(*stripe) == RED, '%s %s' % (behind, px(*stripe)))
    q.drag(moved(FLOAT_TITLE)[0], moved(FLOAT_TITLE)[1], moved(FLOAT_TITLE)[0], 2)
    q.pointer(*PARK)
    check('una ventana no se puede arrastrar sobre la barra superior',
          px(600, 3) == BAR and bright(px(moved(FLOAT_BORDER)[0], 30), AMBER),
          '%s %s' % (px(600, 3), px(moved(FLOAT_BORDER)[0], 30)))

    print('la tecla de atencion segura sigue mandando')
    q.key('meta_l', 'esc')
    time.sleep(0.6)
    check('Super+Esc devuelve el foco al operador y trae su ventana al frente',
          bright(px(2, 400), TEAL) and px(stripe[0], 300) != RED and dimmed(px(*DEMO_FRAME), AMBER),
          '%s %s %s' % (px(2, 400), px(stripe[0], 300), px(*DEMO_FRAME)))

    print('ciclo de vida del slot grafico')
    mark = len(q.serial())
    q.type('slot 1 stop\n')
    time.sleep(1.5)
    check('detener el slot cierra sus ventanas en el compositor',
          not near(px(*DEMO_FRAME), AMBER) and px(*DEMO_CLICK_BOX) != GREEN, '%s %s' % (px(*DEMO_FRAME), px(*DEMO_CLICK_BOX)))
    q.type('slot 1 start\n')
    q.wait_serial('slot1| wl_demo: mapa de teclado xkb', 20, mark)
    time.sleep(1.0)
    check('y al reiniciarlo el cliente se reconecta y vuelve a dibujar desde cero',
          px(*DEMO_CLICK_BOX) == RED and near(px(*DEMO_FRAME), AMBER), '%s %s' % (px(*DEMO_CLICK_BOX), px(*DEMO_FRAME)))


def bright(a, b, tol=12):
    """Color pleno: el marco de la ventana con foco (near() también acepta el atenuado)."""
    return all(abs(x - y) <= tol for x, y in zip(a, b))


def dimmed(a, b, tol=12):
    """El mismo tono a media intensidad: el marco de una ventana sin foco."""
    return all(abs(x * 2 - y) <= tol for x, y in zip(a, b))


def main():
    keep = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == '--keep-screenshots' else None
    q = Qemu()
    tmp = os.path.join(q.dir, 'screen.ppm')
    try:
        print('arranque')
        q.wait_serial('compositor: scanout', 30)
        q.wait_serial('mercury_gate: listo', 30)
        q.wait_serial('mercury_shadow: listo', 30)
        check('seL4 + Microkit arrancan hasta el compositor', True)
        time.sleep(3)

        print('escritorio')
        check('ventana del operador con marco de operador', near(pixel(q, 2, 400, tmp), TEAL), str(pixel(q, 2, 400, tmp)))
        check('ventana del sotBox con marco de sotBox (hardening)', near(pixel(q, 1277, 200, tmp), AMBER), str(pixel(q, 1277, 200, tmp)))

        print('perfil hardening')
        r = exchange(q, [READ_0_2, WRITE_100, READ_100])
        check('lectura valida llega al legado y vuelve', r[0] == '00010000000701030400000001', r[0])
        check('escritura valida se ejecuta', r[1] == WRITE_100, r[1])
        check('la escritura quedo en el legado', r[2] == '0003000000050103020abc', r[2])
        r = exchange(q, [BAD_PROTO])
        check('pedido fuera de contrato: sin respuesta y conexion cortada', r[0] == '', r[0])
        q.wait_serial('alerta TIPO-I', 20)
        check('Shadow Twin detecta que el legado lo habria aceptado (Tipo I)', True)

        print('teclado real -> sotsh -> Mercury: perfil deception')
        q.type('mercury profile deception\n')
        time.sleep(1.5)
        r = exchange(q, [BAD_PROTO])
        check('el mismo pedido ahora recibe un senuelo', r[0] == '000400000003018304', r[0])
        check('el marco del sotBox cambio de color con el perfil', near(pixel(q, 1277, 200, tmp), PURPLE), str(pixel(q, 1277, 200, tmp)))

        print('atenuacion semantica: solo lectura')
        q.type('mercury attenuate ro\n')
        time.sleep(1.5)
        r = exchange(q, [WRITE_200, READ_200])
        check('escritura bien formada rechazada por atenuacion', r[0] == '000700000003018601', r[0])
        check('la escritura atenuada NO llego al legado', r[1] == '00080000000501030200c8', r[1])
        q.type('mercury attenuate rw\n')
        time.sleep(1.5)
        r = exchange(q, [WRITE_200, READ_200])
        check('control: con rw la misma escritura si llega', r[1] == '0008000000050103021234', r[1])

        print('ciclo de vida del slot')
        q.type('slot 0 start\n')
        time.sleep(2.5)
        r = exchange(q, [READ_100])
        check('tras reiniciar el sotBox el estado del legado es el inicial', r[0] == '0003000000050103020064', r[0])

        print('tecla de atencion segura')
        q.key('meta_l', 'tab')
        time.sleep(0.6)
        q.key('meta_l', 'esc')
        time.sleep(0.8)
        q.type('pd\n')
        time.sleep(1.5)
        check('Super+Esc devuelve el foco al operador', near(pixel(q, 2, 400, tmp), TEAL, tol=12), str(pixel(q, 2, 400, tmp)))

        interactive_desktop(q, tmp, keep)
        serial = q.serial()
        check('ningun PD falto durante la prueba', 'MON|ERROR' not in serial and 'Failed assertion' not in serial)
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
        print(q.serial()[-2000:])
    finally:
        q.close()
    failed = [n for n, ok in results if not ok]
    print('smoke_qemu: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
