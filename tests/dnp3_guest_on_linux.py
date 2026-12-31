#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El programa del slot DNP3 es un ejecutable Linux común: opendnp3 2.0.1 sin
modificar. Se lo corre bajo la emulación de usuario de QEMU (ABI de Linux real,
sin seL4 ni LucAs) y se le hace por TCP lo mismo que se le hace en el sotBox.

Sirve para tres cosas:

1. Que el invitado funciona como estación remota: lee, opera, escribe.
2. Dejar fijado, contra el binario sin instrumentar, lo que este legado hace con
   las tramas que el contrato de Mercury rechaza. Es la línea de base del
   diferencial que Shadow Twin encuentra en vivo (tests/smoke_qemu.py,
   tests/persist_two_boots.py): si acá cambia, cambió el legado.
3. Que no usa ninguna llamada al sistema fuera de las 17 que atiende LucAs. Se
   mira con la traza de llamadas (`-strace`) del emulador de usuario sobre esta misma corrida; es evidencia de las
   llamadas que esta conversación ejercita, no de todas las que el binario
   podría hacer.

uso: tests/dnp3_guest_on_linux.py
"""
import os
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import dnp3_frames as d
from dnp3_test_frames import FRAMES

ELF = os.path.join(board.BUILD, 'guest', 'dnp3_outstation.elf')
# Las 17 llamadas que atiende LucAs (tests/check_lucas_syscalls.py), por nombre.
LUCAS_SYSCALLS = {'ioctl', 'close', 'write', 'pselect6', 'exit', 'exit_group', 'nanosleep', 'socket', 'bind', 'listen',
                  'accept', 'sendto', 'recvfrom', 'setsockopt', 'shutdown', 'brk', 'accept4'}
# Lo que dnp3_outstation.cpp carga al arrancar: 8 binarias (impares cerradas), 8 contadores
# desde 1000 y 8 analógicas desde 100, todo en línea. opendnp3 las devuelve en este orden.
CLASS_0 = (bytes([1, 2, 0x00, 0, 7]) + bytes(0x81 if i & 1 else 0x01 for i in range(8))
           + bytes([20, 1, 0x00, 0, 7]) + b''.join(b'\x01' + (1000 + i).to_bytes(4, 'little') for i in range(8))
           + bytes([30, 1, 0x00, 0, 7]) + b''.join(b'\x01' + (100 + i).to_bytes(4, 'little') for i in range(8)))

results = []


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def ask(conn, frame, wait=2.0):
    """Manda una trama y devuelve (función, iin1, iin2, objetos) de la respuesta, o None si calló."""
    conn.sendall(frame)
    conn.settimeout(wait)
    try:
        reply = conn.recv(600)
    except socket.timeout:
        return None
    parts = d.deblock(reply)
    if parts is None or len(parts[1]) < 5:
        return ('?', reply.hex())
    user = parts[1]
    return user[2], user[3], user[4], user[5:]


def main():
    if not board.qemu_user():
        print('dnp3_guest_on_linux: FALLA, no hay %s en este host' % board.get('QEMU_USER'))
        return 1
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    listener.close()
    guest = subprocess.Popen([board.qemu_user(), '-strace', ELF, str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        time.sleep(1.0)
        conn = socket.create_connection(('127.0.0.1', port), timeout=3)

        print('la estacion remota contesta como una estacion remota')
        r = ask(conn, FRAMES['READ_CLASS0'])
        check('una lectura de clase 0 devuelve binarias, contadores y analogicas con su contenido inicial',
              r and r[0] == d.RESPONSE and r[2] == 0 and r[3] == CLASS_0, r)
        check('y avisa que acaba de arrancar (IIN1.7)', r and r[1] & 0x80, r)
        r = ask(conn, FRAMES['DIRECT_OPERATE'])
        check('un control directo se ejecuta: contesta el eco de su objeto', r and r[2] == 0 and r[3] == d.crob(1), r)
        r1, r2 = ask(conn, FRAMES['SELECT']), ask(conn, FRAMES['OPERATE'])
        check('seleccionar y despues operar, tambien', r1 and r2 and r1[3] == d.crob(2) and r2[3] == d.crob(2), (r1, r2))
        r = ask(conn, FRAMES['WRITE'])
        check('una escritura del bit de reinicio lo apaga', r and r[1] & 0x80 == 0 and r[2] == 0 and r[3] == b'', r)

        print('lo que este legado hace con lo que el contrato rechaza')
        r = ask(conn, FRAMES['FUNCTION_15'])
        check('funcion que no soporta: contesta una respuesta vacia con IIN2.0', r and r[2] & 0x01 and r[3] == b'', r)
        check('una trama con un CRC malo: calla', ask(conn, FRAMES['BAD_BLOCK_CRC'], wait=0.7) is None)
        check('un fragmento que no es el unico: calla', ask(conn, FRAMES['TWO_FRAGMENTS'], wait=0.7) is None)
        conn.close()
        # Lo anterior dejó a la capa de transporte con medio mensaje: conexión nueva para lo que sigue.
        conn = socket.create_connection(('127.0.0.1', port), timeout=3)
        r = ask(conn, FRAMES['READ_NO_OBJECTS'])
        check('DIFERENCIAL: un READ sin ningun encabezado de objeto lo contesta sin marcar error en IIN2 '
              '(AN2013-004b pide IIN2.2)', r and r[0] == d.RESPONSE and r[2] == 0 and r[3] == b'', r)
        r = ask(conn, FRAMES['FCB_SET'])
        check('DIFERENCIAL de severidad: con FCB en 1 y FCV en 0 atiende el pedido (la norma manda ignorar FCB)',
              r and r[0] == d.RESPONSE and r[2] == 0 and r[3] == CLASS_0, r)
        conn.close()
        time.sleep(0.3)
    finally:
        guest.kill()
    out, trace = guest.communicate()
    text = out.decode(errors='replace')
    check('lo que opero quedo anotado en su salida', 'OPERA rele indice=1' in text and 'OPERA rele indice=2' in text, text[-400:])
    check('y lo que descarto por CRC, tambien', 'CRC failure in body' in text, text[-400:])

    print('llamadas al sistema')
    used = set(re.findall(r'^\d+ (\w+)\(', trace.decode(errors='replace'), re.M))
    check('la corrida hizo llamadas al sistema y qemu las registro', {'socket', 'accept', 'recvfrom', 'sendto'} <= used, sorted(used))
    check('todas estan entre las 17 que atiende LucAs', used <= LUCAS_SYSCALLS, sorted(used - LUCAS_SYSCALLS))

    print('dnp3_guest_on_linux: %d de %d ok' % (sum(results), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
