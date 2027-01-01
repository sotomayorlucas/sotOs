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
                     r'\((\d+) mrepro, (\d+) blobs\), raiz ([0-9a-f]{64})(?![^\r\n])')
MREPRO_LINE = re.compile(r'sotfs: mrepro #(\d+) slot=(\d+) tap=(\d+) (\S+) contrato=E_(\w+)@(\d+) gemelo=(\S+) '
                         r'merkle=ok entrada=([0-9a-f]+)')
VERIFY_LINE = re.compile(r'sotfs: verify (confirmada|fijada) generacion=(\d+) claves=(\d+) raiz=([0-9a-f]{64}) (OK|NO VERIFICA)')
SNAPSHOT_LINE = re.compile(r'sotfs: snapshot (\d+) generacion=(\d+) claves=(\d+) raiz=([0-9a-f]{64})(?![^\r\n])')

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
    # Que la red ya escuche: con más PDs arrancando, net_stack puede tardar más, y un pedido mandado
    # antes vuelve como conexión cortada sin que nada haya fallado. Se espera su anuncio, sin mandar
    # nada: un pedido de prueba dejaría un evento de más en la bitácora que estas pruebas cuentan.
    try:
        q.wait_serial('net_stack: escuchando en 10.0.2.15:502', 30, split_ok=True)
    except TimeoutError:
        pass
    time.sleep(1)
    return q


def mended(pattern, text, around=700):
    """Busca una línea que otros PDs partieron en dos, en cualquier lugar, y devuelve el resultado
    de la búsqueda sobre la línea ya unida, o None.

    Quien interrumpe escribe lo suyo hasta un fin de línea y después sigue el interrumpido; lo
    ajeno puede ser el final de otra línea, así que no se lo reconoce por cómo empieza. Se prueba
    sacar cada pedazo que termina en un fin de línea, y se acepta el que deja una línea que
    `pattern` reconoce entera, a través de la unión. Entre varios, el que saca menos: así un número
    partido no pierde cifras. Y la línea tiene que terminar donde termina el renglón: si lo ajeno
    empieza con algo que parece una cifra, sobra al final. No inventa nada: solo saca."""
    text = text.replace('\r', '')
    best = None
    end = text.find('\n')
    while end >= 0:
        after = text[end + 1:end + 1 + around]
        for cut in range(end, max(0, end - around), -1):
            if best and end + 1 - cut >= best[0]:
                break
            before = text[max(0, cut - around):cut]
            m = pattern.search(before + after)
            if m and m.start() < len(before) < m.end() and (before + after)[m.end():m.end() + 1] in ('', '\n'):
                best = (end + 1 - cut, m)
                break
        end = text.find('\n', end + 1)
    return best[1] if best else None


def said(q, pattern, timeout=20, start=0):
    """La primera vez que sotfs dijo algo con esa forma desde `start`, o None. Le da tiempo a
    que la línea termine de salir, y la rearma si la de otro PD la partió en el serie."""
    deadline = time.time() + timeout
    while True:
        text = q.serial()[start:]
        m = pattern.search(text) or pattern.search(lines_of(text, 'sotfs: ')) or mended(pattern, text)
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
        # El renglón del arranque salió partido por más de un proceso y no se pudo rearmar. Qué
        # generación quedó abierta se le puede preguntar a sotfs ahora, con el sistema quieto:
        # `fs verify` dice la confirmada, con su raíz.
        print('  (sotfs dijo: %r)' % lines_of(q.serial(), 'sotfs: ')[-400:])
        if 'CORRUPTA' in q.serial():
            return None
        confirmed = [v for v in verify(q) if v['which'] == 'confirmada']
        if not confirmed:
            return None
        print('  (el renglon del arranque no se pudo leer entero: generacion y raiz, de `fs verify`)')
        # Cuántos .mrepro hay también se puede preguntar ahora; cuántos blobs, no: queda sin decir.
        count = len(MREPRO_LINE.findall(lines_of(sotsh(q, 'fs mrepro', 'sotfs: mrepro'), 'sotfs: ')))
        return dict(state='abierta', formatted=False, gen=confirmed[0]['gen'], keys=confirmed[0]['keys'], mrepro=count, blobs=None,
                    root=confirmed[0]['root'])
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


def self_test():
    """El lector, contra líneas partidas en cada uno de sus lugares por pedazos de otras."""
    root = 'ce0c880d28841cac52cc96e37f19e3b03405f94f26b959b5380f2d83fe43932a'
    lines = ((MOUNT_LINE, 'sotfs: montado (#4): 41 registros de bitacora verificados con CRC64 (38 eventos)'),
             (DB_LINE, 'sotfs: sotDB abierta: generacion 14, 36 claves (13 mrepro, 11 blobs), raiz ' + root),
             (VERIFY_LINE, 'sotfs: verify confirmada generacion=14 claves=36 raiz=%s OK' % root))
    foreign = ('uest kernel image to 0x40000000 (0x294da00 bytes)\n', 'net_stack: escuchando en :502\n',
               'adow: listo\nsothyper_vmm_0|INFO: Copying guest DTB to GPA 0x4f000000\n')
    noise = 'mercury_gate: listo, perfil hardening\n'
    wrong = 0
    for pattern, line in lines:
        want = pattern.search(line).groups()
        for piece in foreign:
            for cut in range(1, len(line)):
                text = noise + line[:cut] + piece + line[cut:] + '\n' + noise
                m = pattern.search(text) or mended(pattern, text)
                wrong += m is None or m.groups() != want
        for damaged in (line[:30] + line[31:60], line.replace('sotfs', 'sotfz'), line[:-9]):
            wrong += pattern is not VERIFY_LINE and mended(pattern, noise + damaged + '\n' + noise) is not None
    print('sotfs_serial: %s, una linea partida en cualquier lugar se lee igual, y una rota no' % ('ok' if not wrong else 'FALLA (%d)' % wrong))
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(self_test())
