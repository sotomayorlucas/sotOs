#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El programa del slot 3 es un ejecutable Linux común: un almacén clave-valor
que lee RESP con hiredis 0.14.1 sin modificar. Se lo corre bajo la emulación de
usuario de QEMU (ABI de Linux real, sin seL4 ni LucAs) y se le hace por TCP lo
mismo que se le hace en el sotBox.

Sirve para lo mismo que tests/dnp3_guest_on_linux.py: que el invitado funciona;
dejar fijado, contra el binario sin instrumentar, qué hace este legado con lo que
el contrato de Mercury rechaza (es la línea de base del diferencial de Shadow
Twin); y que no usa llamadas al sistema fuera de las 17 que atiende LucAs.

uso: tests/resp_guest_on_linux.py
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import resp_frames as r
from dnp3_guest_on_linux import LUCAS_SYSCALLS
from qemu_harness import free_port

ELF = os.path.join(board.BUILD, 'guest', 'kv_server.elf')
results = []


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def ask(s, data, wait=2.0):
    s.sendall(data)
    s.settimeout(wait)
    try:
        return s.recv(2048)
    except socket.timeout:
        return None


def connect(port):
    for _ in range(100):
        try:
            return socket.create_connection(('127.0.0.1', port), timeout=2)
        except OSError:
            time.sleep(0.05)
    raise SystemExit('el servidor no arranco')


def talk(port):
    s = connect(port)
    print('comandos')
    got = [ask(s, r.request(*c)) for c in (('PING',), ('GET', 'a'), ('SET', 'a', 'hola'), ('GET', 'a'), ('get', 'a'), ('STRLEN', 'a'),
                                           ('EXISTS', 'a'), ('INCR', 'n'), ('INCR', 'n'), ('DEL', 'a'), ('EXISTS', 'a'))]
    want = [r.PONG, r.NIL, r.OK, r.bulk('hola'), r.bulk('hola'), r.integer(4), r.integer(1), r.integer(1), r.integer(2), r.integer(1),
            r.integer(0)]
    check('los siete comandos hacen lo suyo, sin distinguir mayusculas', got == want, got)
    check('un valor con bytes que no son texto vuelve igual', ask(s, r.request('SET', 'b', bytes(range(256))))
          == r.OK and ask(s, r.request('GET', 'b')) == r.bulk(bytes(range(256))))
    half = r.request('GET', 'n')
    s.sendall(half[:9])
    time.sleep(0.1)
    check('un pedido partido en dos se junta', ask(s, half[9:]) == r.bulk('2'))
    s.close()

    print('la linea de base del diferencial: lo que el contrato rechaza y este legado atiende')
    s = connect(port)
    check('un comando escrito con cadenas simples ("+PING") en lugar de cadenas con largo', ask(s, b'*1\r\n+PING\r\n') == r.PONG)
    check('una clave de 65 bytes, una mas que la cota del contrato',
          ask(s, r.request('SET', 'k' * 65, 'v')) == r.OK and ask(s, r.request('GET', 'k' * 65)) == r.bulk('v'))
    print('y lo que rechazan los dos')
    for name, data in (('un comando desconocido', r.request('CONFIG', 'GET', '*')), ('argumentos de mas', r.request('GET', 'a', 'b')),
                       ('una clave vacia', r.request('GET', ''))):
        got = ask(s, data)
        check(name, got is not None and got.startswith(b'-ERR'), got)
    s.close()
    s = connect(port)
    got = ask(s, b'*01\r\n$4\r\nPING\r\n')
    check('un largo con ceros a la izquierda: hiredis no lo lee, y el servidor corta', got is not None and got.startswith(b'-ERR'), got)
    s.close()
    # Un lector por conexión: si su memoria no volviera, la arena (64 KiB) se agotaría.
    for _ in range(300):
        s = connect(port)
        if ask(s, r.request('PING')) != r.PONG:
            break
        s.close()
    else:
        s = connect(port)
    check('trescientas conexiones despues sigue atendiendo: su memoria no crece', ask(s, r.request('PING')) == r.PONG)
    s.close()


def main():
    qemu = board.qemu_user()
    if not qemu:
        print('falta %s' % board.get('QEMU_USER'))
        return 77
    port = free_port()
    with tempfile.NamedTemporaryFile('r', suffix='.strace') as trace:
        p = subprocess.Popen([qemu, '-strace', '-D', trace.name, ELF, str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            talk(port)
        finally:
            p.kill()
            p.wait()
        used = set(re.findall(r'^\d+ (\w+)\(', trace.read(), re.M))
    check('ninguna llamada al sistema fuera de las 17 de LucAs', used and used <= LUCAS_SYSCALLS, sorted(used - LUCAS_SYSCALLS))
    print('resp_guest_on_linux: %d de %d ok' % (sum(results), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
