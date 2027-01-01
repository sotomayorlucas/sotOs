#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Lo que `sotfs` dice por el serie de depuración, para las pruebas de QEMU que lo leen.

En el escritorio lo que sotsh contesta va a una ventana; lo que una prueba puede
leer es el serie, donde sotfs repite cada cosa que entrega después de leerla del
disco y verificarla. Acá están esas líneas (una expresión regular por cada una)
y lo que las pruebas de persistencia hacen todas igual: arrancar con un disco,
esperar el montaje, tipear en sotsh y mandar un pedido a la frontera.

Las líneas las escribe core/sotfs/sotfs_pd.c; si cambian allá, cambian acá.
"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from qemu_harness import Qemu, lines_of

MOUNT_LINE = re.compile(r'sotfs: montado \(#(\d+)\)(, disco en blanco formateado)?: (\d+) registros de bitacora verificados '
                        r'con CRC64 \((\d+) eventos\)(; habia un resto sin verificar al final)?')
DB_LINE = re.compile(r'sotfs: sotDB (abierta(?:, CORRUPTA[^:]*)?)(, zona en blanco formateada)?: generacion (\d+), (\d+) claves '
                     r'\((\d+) mrepro, (\d+) blobs\), raiz ([0-9a-f]{64})')
MREPRO_LINE = re.compile(r'sotfs: mrepro #(\d+) slot=(\d+) tap=(\d+) (\S+) contrato=E_(\w+)@(\d+) gemelo=(\S+) '
                         r'merkle=ok entrada=([0-9a-f]+)')
VERIFY_LINE = re.compile(r'sotfs: verify (confirmada|fijada) generacion=(\d+) claves=(\d+) raiz=([0-9a-f]{64}) (OK|NO VERIFICA)')
SNAPSHOT_LINE = re.compile(r'sotfs: snapshot (\d+) generacion=(\d+) claves=(\d+) raiz=([0-9a-f]{64})')

READ_0_2 = '000100000006010300000002'       # un pedido Modbus válido
READ_OK = '00010000000701030400000001'      # y lo que contesta el slot 0


def bad_request(tid):
    """Un pedido con Protocol ID = 1 (fuera de contrato; el legado lo aceptaría), con ese transaction id."""
    return '%04x00010006010300070002' % tid


def exchange(q, request, wait=3.0, port=None):
    """Un pedido por una conexión nueva a :502 (o al puerto del host `port`). '' si la cortaron."""
    try:
        s = socket.create_connection(('127.0.0.1', port or q.host_port), timeout=5)
    except OSError:
        return 'sin-conexion'
    s.settimeout(wait)
    try:
        s.sendall(bytes.fromhex(request))
        return s.recv(300).hex()
    except socket.timeout:
        return 'timeout'
    except OSError:
        return ''
    finally:
        s.close()


def boot(disk, image=None):
    q = Qemu(disk=disk, image=image)
    q.wait_serial('mercury_gate: listo', 30, split_ok=True)
    q.wait_serial('sotfs: ', 30, split_ok=True)
    q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
    time.sleep(3)
    return q


def said(q, pattern, timeout=20, start=0):
    """La primera vez que sotfs dijo algo con esa forma desde `start`, o None. Le da tiempo a
    que la línea termine de salir, y la rearma si la de otro PD la partió en el serie."""
    deadline = time.time() + timeout
    while True:
        text = q.serial()[start:]
        m = pattern.search(text) or pattern.search(lines_of(text, 'sotfs: '))
        if m or time.time() >= deadline:
            return m
        time.sleep(0.5)


def mount_line(q, timeout=20):
    """Lo que sotfs dijo al montar la bitácora, o None si no lo dijo."""
    m = said(q, MOUNT_LINE, timeout)
    if not m:
        print('  (sotfs dijo: %r)' % lines_of(q.serial(), 'sotfs: ')[-400:])
        return None
    return dict(mount=int(m.group(1)), formatted=bool(m.group(2)), records=int(m.group(3)), events=int(m.group(4)),
                leftover=bool(m.group(5)))


def db_line(q, timeout=20):
    """Lo que sotfs dijo al abrir sotDB, o None si no la abrió."""
    m = said(q, DB_LINE, timeout)
    if not m:
        print('  (sotfs dijo: %r)' % lines_of(q.serial(), 'sotfs: ')[-400:])
        return None
    return dict(state=m.group(1), formatted=bool(m.group(2)), gen=int(m.group(3)), keys=int(m.group(4)),
                mrepro=int(m.group(5)), blobs=int(m.group(6)), root=m.group(7))


def sotsh(q, line, expect, timeout=15):
    """Tipea una línea en sotsh y espera que aparezca `expect` en el serie después de tipearla."""
    start = len(q.serial())
    q.type(line + '\n')
    try:
        q.wait_serial(expect, timeout, start=start)
    except TimeoutError:
        pass
    time.sleep(1.0)
    return q.serial()[start:]


def mrepros(text):
    return [dict(seq=int(m[0]), slot=int(m[1]), tap=int(m[2]), kind=m[3], status=m[4], err_at=int(m[5]), twin=m[6], input=m[7])
            for m in MREPRO_LINE.findall(lines_of(text, 'sotfs: '))]


def verify(q):
    """Corre `fs verify` y devuelve lo que dijo de cada generación: lista de dicts, la confirmada primero."""
    out = sotsh(q, 'fs verify', 'sotfs: verify', timeout=30)
    return [dict(which=m[0], gen=int(m[1]), keys=int(m[2]), root=m[3], ok=m[4] == 'OK')
            for m in VERIFY_LINE.findall(lines_of(out, 'sotfs: '))]


def wait_type_one(q, count, timeout=30):
    """Espera a que Shadow Twin haya anunciado `count` alertas de Tipo I en total."""
    deadline = time.time() + timeout
    while q.serial().count('alerta TIPO-I') < count and time.time() < deadline:
        time.sleep(0.3)
    return q.serial().count('alerta TIPO-I') >= count


def no_pd_faulted(q):
    return not [w for w in ('MON|ERROR', 'Failed assertion') if w in q.serial()]
