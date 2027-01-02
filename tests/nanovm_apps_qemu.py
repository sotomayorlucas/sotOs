#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""La nanoVM como puesto de trabajo desechable (v1.4): un editor, diagnóstico, y `slot 1 reset`.

En el Linux del slot 1 hay, desde v1.4, más programas de Alpine sin modificar: nano, htop, lsof,
ip y ss. Esta prueba los usa como los usaría alguien:

 - abre la terminal del invitado (havoc), le da el foco con un clic y escribe;
 - edita un archivo con nano, lo guarda y sale;
 - corre ss, ip y lsof, y abre htop;
 - `slot 1 reset` desde la consola del operador: el invitado vuelve a arrancar desde su imagen,
   sin nada de lo que se hizo (el archivo ya no está), y mientras tanto sotsh contesta, el slot 0
   atiende y las ventanas del operador no se mueven.

La consola del invitado no sale por el puerto serie. Para saber qué pasó adentro se usa la única
señal que sale: su servidor Modbus. "Si el comando anduvo, matar el servidor": si deja de contestar,
anduvo. Después se lo vuelve a arrancar. Es indirecto, y alcanza.

Solo donde hay sotHyper.

Uso: nanovm_apps_qemu.py [captura-final.png]
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from desktop_apps_qemu import TERMINAL, Shot, frame_of, modbus, until
from qemu_harness import Qemu, lines_of
from smoke_qemu import AMBER, FLOAT_BORDER, READ_0_2, TEAL, bright, dimmed, exchange, near, wait_slot1

MODBUS_OK = '00010000000701030400000001'
NOTE = 'bomba 2 fuera de servicio'
CONTENT = (TERMINAL[0] + 4, TERMINAL[1] + 20, TERMINAL[2] - 8, TERMINAL[3] - 24)      # lo de adentro de la terminal
results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail)[:300] + ']') if detail != '' and not cond else ''))
    return bool(cond)


def login_and_open(q, shot):
    """Entra por la consola del invitado y abre la terminal. Reintenta: no se sabe cuándo pide el login."""
    for _ in range(5):
        q.type('slot 1 send\n')
        time.sleep(4)
        q.type('slot 1 send root\n')
        time.sleep(3)
        q.type('slot 1 send pidof havoc || ventana terminal > /dev/null 2>&1 &\n')
        if until(lambda: near(frame_of(shot(), TERMINAL), AMBER), 20):
            return True
    return False


def worked(q, command, timeout=25):
    """Corre `command` en la shell de havoc; si termina bien, el servidor del invitado muere. Devuelve
    si murió, y lo deja andando de nuevo."""
    q.type('%s && killall modbus_server\n' % command)
    down = until(lambda: modbus(q) != MODBUS_OK, timeout)
    q.type('modbus_server 502 > /dev/null 2>&1 &\n')
    up = until(lambda: modbus(q) == MODBUS_OK, 40)
    return down and up


def lit(shot, box):
    """Cuántos píxeles claros hay en una caja: texto, o una barra en video inverso."""
    data = shot.box(*box)
    return sum(1 for i in range(0, len(data), 3) if data[i] > 150 and data[i + 1] > 150 and data[i + 2] > 150)


def editor(q, shot):
    print('un editor de verdad: nano')
    q.click(TERMINAL[0] + 30, TERMINAL[1] + 200)
    time.sleep(1)
    check('un clic en la terminal del invitado le da el foco', bright(frame_of(shot(), TERMINAL), AMBER), frame_of(shot(), TERMINAL))
    q.pointer(1000, 700)
    check('control: el servidor Modbus del invitado contesta, y la señal funciona (`true` lo mata, `false` no)',
          modbus(q) == MODBUS_OK and worked(q, 'true') and not worked(q, 'false', 8))
    top = (CONTENT[0], CONTENT[1], CONTENT[2], 18)
    bottom = (CONTENT[0], CONTENT[1] + CONTENT[3] - 40, CONTENT[2], 40)
    before = lit(shot(), top)
    q.type('nano /tmp/nota.txt\n')
    check('nano abre en la terminal: su barra de titulo, en video inverso, cruza el renglon de arriba',
          until(lambda: lit(shot(), top) > before + 3000, 20), (before, lit(shot(), top)))
    # nano dibuja de arriba hacia abajo: con la barra ya en pantalla, los renglones de abajo pueden faltar todavía.
    check('y sus dos renglones de ayuda, abajo', until(lambda: lit(shot(), bottom) > 800, 10), lit(shot(), bottom))
    q.type(NOTE)
    time.sleep(1)
    q.key('ctrl', 'o')
    time.sleep(1)
    q.key('ret')
    time.sleep(1)
    q.key('ctrl', 'x')
    check('Ctrl+O, Enter y Ctrl+X: guarda y sale; la barra de nano ya no esta', until(lambda: lit(shot(), top) < before + 1500, 15), lit(shot(), top))
    check('el archivo quedo escrito, con lo que se tipeo', worked(q, 'grep -q "^%s$" /tmp/nota.txt' % NOTE))
    check('y no dice otra cosa (la señal no da siempre que si)', not worked(q, 'grep -q "bomba 3" /tmp/nota.txt', 8))


def diagnostics(q, shot):
    print('red y diagnostico')
    check('ss ve al servidor escuchando en el 502', worked(q, 'ss -ltn | grep -q ":502 "'))
    check('ip muestra una interfaz con direccion', worked(q, 'ip -o addr | grep -q "inet "'))
    check('lsof lista los archivos abiertos de la shell', worked(q, 'lsof -p $$ | grep -q /'))
    quiet = shot().box(*CONTENT)
    q.type('clear; htop\n')
    check('htop dibuja su pantalla', until(lambda: shot().box(*CONTENT) != quiet and lit(shot(), CONTENT) > 4000, 20), lit(shot(), CONTENT))
    moving = shot().box(*CONTENT)
    time.sleep(4)
    check('y se actualiza solo', shot().box(*CONTENT) != moving)
    q.type('q')
    time.sleep(1.5)
    q.type('clear\n')
    time.sleep(1)


def reset(q, shot):
    print('`slot 1 reset`: el invitado es desechable')
    q.key('meta_l', 'esc')
    time.sleep(1)
    operator = shot()
    check('Super+Esc devuelve el foco al operador', bright(operator.at(2, 600), TEAL), operator.at(2, 600))
    start = len(q.serial())
    began = time.time()
    q.type('slot 1 reset\n')
    check('la terminal del invitado desaparece', until(lambda: not near(frame_of(shot(), TERMINAL), AMBER), 20))
    during = shot()
    check('mientras el invitado arranca: las ventanas del operador y las de los otros slots, donde estaban',
          bright(during.at(2, 600), TEAL) and near(during.at(1278, 300), TEAL) and near(during.at(1277, 100), AMBER) and near(during.at(1278, 700), AMBER),
          (during.at(2, 600), during.at(1278, 300), during.at(1277, 100)))
    check('el slot 0 atiende', exchange(q, [READ_0_2])[0].startswith('0001000000070103'))
    # sotsh toma de a un pedido: hasta que el VMM le contesta el reinicio (copia la imagen del
    # invitado: un par de segundos) no manda otro. Se espera esa respuesta y recién ahí se le pide algo.
    q.wait_serial('Copying guest kernel image', 20, start=start, split_ok=True)
    time.sleep(3)
    q.type('trace slot 1\n')
    kept = lambda: lines_of(q.serial()[start:].replace('\r', ''), 'sot_trace: #')      # el serie lo comparten todos
    check('con el invitado todavia arrancando, sotsh ya atiende otro pedido: el reinicio esta en sotTrace, a nombre del slot 1',
          until(lambda: 'orch SLOT-ARRANCA slot=1' in kept(), 20), (kept() or q.serial()[start:])[-300:])
    # Las flotantes se ubican en cascada y la cuenta de este escritorio ya avanzó. Para encontrar las
    # ventanas nuevas donde se las espera, el operador se muda con su terminal al tercer escritorio,
    # que está vacío: las ventanas del invitado aparecen donde esté el operador.
    q.key('meta_l', 'shift', '3')
    time.sleep(0.6)
    q.key('meta_l', '3')
    time.sleep(0.6)
    check('el invitado vuelve: su servidor contesta de nuevo', wait_slot1(q, 120))
    took = time.time() - began
    print('       (del comando a su servidor contestando: %.0f s)' % took)
    check('y sus ventanas de demostracion, tambien', until(lambda: near(shot().at(*FLOAT_BORDER), AMBER), 60))
    check('abre la terminal otra vez', login_and_open(q, shot))
    q.click(TERMINAL[0] + 30, TERMINAL[1] + 200)
    time.sleep(1)
    q.pointer(1000, 700)
    check('en el invitado nuevo la señal funciona', worked(q, 'test -e /etc/passwd'))
    # La señal es indirecta (se tipea en la terminal del invitado y se mira si su servidor muere), y una
    # tecla perdida o un servidor que tarda en volver la confunden. Cada respuesta se pregunta hasta dos
    # veces: si el archivo estuviera, "no esta" fallaria las dos y "esta" daria que si las dos.
    gone = worked(q, 'test ! -e /tmp/nota.txt') or worked(q, 'test ! -e /tmp/nota.txt')
    time.sleep(2)
    there = worked(q, 'test -e /tmp/nota.txt', 8) and worked(q, 'test -e /tmp/nota.txt', 8)
    check('y el archivo que se habia escrito con nano no esta: arranco de su imagen, sin nada de antes', gone and not there, (gone, there))
    check('ningun PD falto', 'MON|ERROR' not in q.serial())


def main():
    if not board.has_sothyper():
        print('nanovm_apps_qemu: %s no tiene sotHyper: no hay donde correr un Linux' % board.BOARD)
        return 77
    fd, tmp = tempfile.mkstemp(suffix='.ppm')
    os.close(fd)
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        check('la nanoVM arranca y su servidor contesta', wait_slot1(q))
        shot = lambda: Shot(q, tmp)
        check('y las dos ventanas de su cliente de demostracion estan en pantalla', until(lambda: near(shot().at(*FLOAT_BORDER), AMBER), 90))
        check('la terminal havoc abre', login_and_open(q, shot))
        for step in (editor, diagnostics, reset):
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
    print('nanovm_apps_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
