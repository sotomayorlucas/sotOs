#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Z Server tolera que su política falle: z-wm muerto o colgado, con el escritorio en uso.

Con la terminal del operador, mercury-ui y tres ventanas de la nanoVM abiertas
(wl_demo y dos programas de Alpine: la terminal havoc y el visor swayimg):

  1. Se mata a z-wm en vivo (una falta de verdad: Super+F11 es un gancho de
     prueba). z-core lo nota, lo reinicia y le vuelve a contar las ventanas. Se
     comprueba que cada ventana sigue donde estaba, que sus píxeles siguen ahí
     (la imagen del visor, comparada con su PNG), que la terminal del operador no
     perdió ni la línea que tenía a medio escribir ni el foco, y que z-wm vuelve a
     trabajar: un clic cambia el foco y lo que se escribe le llega a ese programa.
  2. Se lo cuelga (un lazo sin fin de verdad: Super+F12). MIENTRAS está colgado
     se comprueba que la pantalla se sigue componiendo (mercury-ui muestra el
     tráfico que entra) y que Super+Esc le devuelve el foco al operador sin él.
     Después el watchdog lo reinicia, y se vuelve a comprobar todo, y que se puede
     arrastrar una ventana.

Lo que NO prueba: un z-wm malicioso (publica lo que quiere): eso es
tests/host/zserver_test.c y el arnés de CBMC, sobre zscene.c.
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import desktop_apps_qemu as apps
from desktop_apps_qemu import MODBUS_OK, TERMINAL, VIEWER, Shot, frame_of, looks_like_picture, modbus, until
from qemu_harness import Qemu
from smoke_qemu import AMBER, READ_0_2, TEAL, bright, check, dimmed, exchange, results, wait_slot1

OPERATOR_EDGE = (2, 600)                    # borde izquierdo de la terminal del operador
MERCUI_EDGE = (1278, 300)
DEMO_EDGE = (1278, 500)
MERCUI_BOX = (652, 240, 620, 160)           # el contenido de mercury-ui
WRITE_100 = '000200000006010600640abc'
DENIED = '018601'                           # la excepción con la que el gate contesta una escritura en solo lectura


def places(shot):
    """Dónde está cada ventana, por el color de su marco: para comparar antes y después."""
    now = shot()
    return {'operador': now.at(*OPERATOR_EDGE), 'mercury-ui': now.at(*MERCUI_EDGE), 'wl_demo': now.at(*DEMO_EDGE),
            'havoc': frame_of(now, TERMINAL), 'swayimg': frame_of(now, VIEWER)}


def framed(seen):
    """Cada ventana tiene su marco: de operador (verde azulado) o de sotBox (ámbar), con o sin foco."""
    def is_color(pixel, color):
        return bright(pixel, color) or dimmed(pixel, color)
    return (is_color(seen['operador'], TEAL) and is_color(seen['mercury-ui'], TEAL) and is_color(seen['wl_demo'], AMBER)
            and is_color(seen['havoc'], AMBER) and is_color(seen['swayimg'], AMBER))


def wait_restart(q, number, why, timeout=30):
    """Espera a que z-core diga que reinició a z-wm por esa razón, y a que z-wm vuelva a publicar."""
    try:
        q.wait_serial('z_wm %s: reiniciado (#%d)' % (why, number), timeout, split_ok=True)
        q.wait_serial('z_wm listo (arranque %d' % (number + 1), timeout, split_ok=True)
        return True
    except TimeoutError:
        return False


def everything_still_there(q, shot, before, what):
    time.sleep(1.5)
    now = places(shot)
    check('%s: las cinco ventanas siguen en su lugar, con su marco' % what, now == before and framed(now), (before, now))
    check('%s: y con sus pixeles: la imagen del visor sigue entera' % what, looks_like_picture(shot()) > 0.98, looks_like_picture(shot()))
    check('%s: ningun cliente quedo detenido' % what, 'detenido:' not in q.serial())


def crash(q, shot):
    print('1. z-wm muere con el escritorio en uso')
    before = places(shot)
    check('antes: las cinco ventanas, cada una con su marco, y el foco en la terminal del operador',
          framed(before) and bright(before['operador'], TEAL), before)
    q.type('mercury attenuate ')                     # media línea, antes de la falta
    q.key('meta_l', 'f11')
    check('z-core recibe la falta de z-wm y lo reinicia', wait_restart(q, 1, 'falto'))
    everything_still_there(q, shot, before, 'despues de la falta')
    q.type('slot0 ro\n')                             # la otra media
    check('la terminal del operador no perdio la linea a medio escribir ni el foco: el comando entero se ejecuto',
          until(lambda: exchange(q, [WRITE_100])[0].endswith(DENIED), 15), exchange(q, [WRITE_100]))
    q.type('mercury attenuate slot0 rw\n')
    q.click(TERMINAL[0] + 30, TERMINAL[1] + 200)
    q.pointer(1000, 700)
    check('z-wm volvio a trabajar: un clic le da el foco a la terminal del invitado',
          until(lambda: bright(frame_of(shot(), TERMINAL), AMBER) and dimmed(shot().at(*OPERATOR_EDGE), TEAL), 10), places(shot))
    q.type('killall modbus_server\n')
    check('y la shell que corria en havoc sigue siendo la misma: lo que se escribe, lo ejecuta', until(lambda: modbus(q) != MODBUS_OK, 20))
    q.type('modbus_server 502 > /dev/null 2>&1 &\n')
    check('(el servidor del invitado vuelve)', until(lambda: modbus(q) == MODBUS_OK, 40))


def hang(q, shot):
    print('2. z-wm se cuelga: z-core sigue sin el')
    for attempt in range(1, 4):
        number = 1 + attempt                         # el reinicio que va a provocar este intento
        before = places(shot)
        quiet = shot().box(*MERCUI_BOX)
        q.key('meta_l', 'f12')
        q.key('meta_l', 'esc')
        exchange(q, [READ_0_2])                      # tráfico: mercury-ui lo muestra
        time.sleep(0.4)
        during = shot()
        still_hung = 'reiniciado (#%d)' % number not in q.serial()
        if still_hung:
            break
        wait_restart(q, number, 'no contesta')       # el watchdog llegó antes que la prueba: de nuevo
        time.sleep(2)
    check('z-wm esta colgado y todavia nadie lo reinicio (intento %d)' % attempt, still_hung)
    covered = not (bright(frame_of(during, TERMINAL), AMBER) or dimmed(frame_of(during, TERMINAL), AMBER))
    check('con z-wm colgado, Super+Esc le devuelve el foco al operador y lo pone arriba de todo: es de z-core',
          bright(during.at(*OPERATOR_EDGE), TEAL) and covered, (during.at(*OPERATOR_EDGE), frame_of(during, TERMINAL)))
    check('y la pantalla se sigue componiendo: mercury-ui muestra el trafico que entro', during.box(*MERCUI_BOX) != quiet)
    check('con las demas ventanas donde las dejo la ultima escena valida',
          (during.at(*MERCUI_EDGE), during.at(*DEMO_EDGE)) == (before['mercury-ui'], before['wl_demo']))
    check('el watchdog nota que no contesta y lo reinicia', wait_restart(q, number, 'no contesta'))
    time.sleep(1.5)
    check('despues del cuelgue el operador sigue arriba y con el foco', bright(shot().at(*OPERATOR_EDGE), TEAL), shot().at(*OPERATOR_EDGE))
    q.type('mercury attenuate slot0 ro\n')
    check('y su terminal sigue siendo la misma sesion', until(lambda: exchange(q, [WRITE_100])[0].endswith(DENIED), 15))
    q.type('mercury attenuate slot0 rw\n')
    return number


def works_again(q, shot, restarts):
    print('3. z-wm, reiniciado dos veces, sigue haciendo su trabajo; y nadie perdio nada')
    # Las dos ventanas de Alpine quedaron debajo de la terminal del operador. Super+Tab recorre
    # las ventanas y trae al frente a la que le toca: es z-wm el que lo decide.
    def front(box):
        for _ in range(12):
            if bright(frame_of(shot(), box), AMBER):
                return True
            q.key('meta_l', 'tab')
            time.sleep(0.6)
        return False
    check('Super+Tab trae al frente la terminal del invitado', front(TERMINAL), frame_of(shot(), TERMINAL))
    check('y despues el visor, con su imagen entera: los buffers de los clientes sobrevivieron a los dos reinicios',
          front(VIEWER) and looks_like_picture(shot()) > 0.98, (frame_of(shot(), VIEWER), looks_like_picture(shot())))
    check('las dos donde estaban', dimmed(frame_of(shot(), TERMINAL), AMBER), frame_of(shot(), TERMINAL))
    q.drag(VIEWER[0] + 100, VIEWER[1] + 12, VIEWER[0] + 300, VIEWER[1] + 212)
    q.pointer(1000, 20)
    moved = (VIEWER[0] + 200, VIEWER[1] + 200, VIEWER[2], VIEWER[3])
    check('arrastrar la ventana del visor la mueve', until(lambda: bright(frame_of(shot(), moved), AMBER), 10), frame_of(shot(), moved))
    q.key('meta_l', 'esc')
    check('Super+Esc vuelve al operador', until(lambda: bright(shot().at(*OPERATOR_EDGE), TEAL), 10))
    serial = q.serial()
    check('z-core conto %d reinicios: uno por la falta y los demas por no contestar' % restarts,
          serial.count(': reiniciado (#') == restarts and serial.count('z_wm falto') == 1, serial.count(': reiniciado (#'))
    bad = [w for w in ('MON|ERROR', 'Failed assertion', 'detenido:') if w in serial]
    check('ningun otro PD falto y ningun cliente quedo detenido', not bad, bad)


def main():
    if not board.has_sothyper():
        # Sin nanoVM no hay ventanas de invitado: la tolerancia a fallos se prueba igual, con lo que hay.
        print('zserver_qemu: %s no tiene sotHyper: se omite (la logica se prueba en tests/host/zserver_test.c)' % board.BOARD)
        return 77
    fd, tmp = tempfile.mkstemp(suffix='.ppm')
    os.close(fd)
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        check('la nanoVM arranca y su servidor contesta', wait_slot1(q))
        shot = lambda: Shot(q, tmp)
        # Como en desktop_apps_qemu.py: la cascada de flotantes depende de quién llega primero.
        apps.until(lambda: apps.near(shot().at(*apps.FLOAT_BORDER), apps.AMBER), 90)
        apps.open_both(q, shot)
        q.wait_serial('z_wm listo (arranque 1', 5, split_ok=True)
        crash(q, shot)
        restarts = hang(q, shot)
        works_again(q, shot, restarts)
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
    print('zserver_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
