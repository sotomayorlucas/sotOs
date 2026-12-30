#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prueba de humo del corte vertical v0.1, sobre la imagen real en QEMU.

No hay dobles: el cliente Modbus corre en el host y habla por TCP con el
dispositivo virtio-net del invitado; las teclas entran por el dispositivo
virtio-keyboard; lo que se verifica son las respuestas que vuelven por la red,
el serie de depuración y píxeles de la pantalla.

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

        if keep:
            os.makedirs(keep, exist_ok=True)
            q.screenshot(os.path.join(keep, 'v01_desktop.png'))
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
