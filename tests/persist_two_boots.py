#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Persistencia de evidencia entre arranques y recuperación de Shadow Twin, en QEMU.

Tres arranques de la imagen del escritorio (build/loader.img) con un disco
virtio-blk real. El disco es un archivo de build/test/, nunca del árbol.

  Arranque 1, disco en blanco. Un pedido fuera de contrato produce un
  diferencial de Shadow Twin (Tipo I: el contrato rechaza, el legado acepta) y
  su `.mrepro` queda en sotFS. Después se cuelga al gemelo con el gancho de
  prueba `shadow inject stall`: el watchdog tiene que vencer por tiempo real,
  contarlo y reiniciar al gemelo, mientras el slot 0 sigue atendiendo.

  Entre arranques, el archivo del disco se lee con tests/sotfs_image.py, que
  implementa el formato por su cuenta: los `.mrepro` están, con su CRC64.

  Arranque 2, EL MISMO disco, sin regenerarlo. sotFS lo monta verificando
  CRC64 y sotsh (por el teclado virtio) lee los `.mrepro`, los eventos y un
  blob: lo que entrega tiene que ser lo que se escribió en el arranque 1.

  Arranque 3, una copia del disco con UN bit cambiado dentro del primer
  `.mrepro`. Es el control: el montaje tiene que cortar la bitácora ahí y no
  entregar ese artefacto. Si esto pasara igual, lo de arriba no probaría nada.

En el escritorio lo que sotsh contesta va a una ventana; lo que la prueba lee
es el serie de depuración, donde sotfs repite cada registro que entrega
después de releerlo del disco y verificarlo.

uso: tests/persist_two_boots.py
"""
import hashlib
import os
import re
import shutil
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from qemu_harness import Qemu, blank_disk
import sotfs_image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, 'build', 'test')
DISK = os.path.join(WORK, 'sotfs_persist.img')
CORRUPT = os.path.join(WORK, 'sotfs_corrupt.img')

READ_0_2 = '000100000006010300000002'
READ_OK = '00010000000701030400000001'
# Tres pedidos con Protocol ID = 1 (fuera de contrato), distinguibles por su transaction id.
BAD_FIRST = '0a5a00010006010300070002'
BAD_STALLED = '0b5b00010006010300000001'
BAD_AFTER = '0c5c00010006010300090003'
NOTE = 'evidencia-del-arranque-1'

E_CONST = 3                 # COMIC_E_CONST
SHADOW_I = 16               # SOT_MEV_SHADOW_I
TWIN_ACCEPTED = 0
MEV_REJECT = 4
WATCHDOG_SECONDS = 3.0      # TWIN_TIMEOUT_TICKS (30) x 100 ms, mercury/shadow_twin/shadow.c

MREPRO_LINE = re.compile(r'sotfs: mrepro fs(\d+) slot=(\d+) tap=(\d+) (\S+) contrato=E_(\w+)@(\d+) gemelo=(\S+) '
                         r'crc64=ok entrada=([0-9a-f]+)')
MOUNT_LINE = re.compile(r'sotfs: montado \(#(\d+)\)(, disco en blanco formateado)?: (\d+) registros verificados con CRC64 '
                        r'\((\d+) eventos, (\d+) mrepro, (\d+) blobs\)(; habia un resto sin verificar al final)?')
results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def exchange(q, request, wait=3.0):
    """Un pedido por una conexión nueva a :502. '' si la cortaron."""
    s = socket.create_connection(('127.0.0.1', q.host_port), timeout=5)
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


def boot(disk):
    q = Qemu(disk=disk)
    q.wait_serial('mercury_gate: listo', 30, split_ok=True)
    q.wait_serial('sotfs: ', 30, split_ok=True)
    q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
    time.sleep(3)
    return q


def mount_line(q):
    m = MOUNT_LINE.search(q.serial())
    if not m:
        return None
    return dict(mount=int(m.group(1)), formatted=bool(m.group(2)), records=int(m.group(3)), events=int(m.group(4)),
                mrepro=int(m.group(5)), blobs=int(m.group(6)), leftover=bool(m.group(7)))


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
    return [dict(fs=int(m[0]), slot=int(m[1]), tap=int(m[2]), kind=m[3], status=m[4], err_at=int(m[5]), twin=m[6], input=m[7])
            for m in MREPRO_LINE.findall(text)]


def first_boot():
    print('arranque 1: disco en blanco, diferencial de Shadow Twin, watchdog del gemelo')
    q = boot(blank_disk(DISK))
    shown = []
    try:
        mounted = mount_line(q)
        check('sotFS da formato al disco en blanco y lo monta', mounted and mounted['formatted'] and mounted['records'] == 0
              and mounted['mount'] == 1, mounted)
        check('control: un pedido valido pasa', exchange(q, READ_0_2) == READ_OK)
        check('un pedido fuera de contrato se corta (hardening)', exchange(q, BAD_FIRST) == '')
        q.wait_serial('alerta TIPO-I', 20)
        check('Shadow Twin lo marca Tipo I: el contrato rechaza, el legado lo habria aceptado', True)

        print('  el gemelo se cuelga con una muestra en curso')
        sotsh(q, 'shadow inject stall', 'no-hay-eco-en-el-serie', timeout=1)
        started = time.time()
        check('el pedido que va a colgar al gemelo se corta igual en la frontera', exchange(q, BAD_STALLED) == '')
        answers = [exchange(q, READ_0_2) for _ in range(4)]
        check('con el gemelo colgado, el slot 0 sigue atendiendo', answers == [READ_OK] * 4, answers)
        serial = q.serial()
        check('y todavia no vencio: el plazo es tiempo que pasa, no un contador que se fuerza',
              'alerta TIMEOUT' not in serial or time.time() - started > WATCHDOG_SECONDS, time.time() - started)
        try:
            q.wait_serial('alerta TIMEOUT', 40)
        except TimeoutError:
            pass
        elapsed = time.time() - started
        check('el watchdog vence, lo cuenta y lo anuncia', q.serial().count('alerta TIMEOUT') == 1, q.serial()[-600:])
        check('no antes del plazo (%.1f s medidos, plazo %.1f s)' % (elapsed, WATCHDOG_SECONDS),
              elapsed >= WATCHDOG_SECONDS - 0.4, elapsed)
        type_one = q.serial().count('alerta TIPO-I')
        check('otro pedido fuera de contrato se corta', exchange(q, BAD_AFTER) == '')
        deadline = time.time() + 30
        while q.serial().count('alerta TIPO-I') == type_one and time.time() < deadline:
            time.sleep(0.5)
        check('el gemelo fue reiniciado solo y vuelve a auditar: otro Tipo I',
              q.serial().count('alerta TIPO-I') == type_one + 1, q.serial().count('alerta TIPO-I'))
        check('y el slot 0 nunca dejo de atender', exchange(q, READ_0_2) == READ_OK)

        print('  lo persistido en este arranque')
        sotsh(q, 'fs put nota ' + NOTE, 'no-hay-eco-en-el-serie', timeout=3)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee dos .mrepro: los dos Tipo I, y ninguno por el cuelgue provocado',
              [m['input'] for m in shown] == [BAD_FIRST, BAD_AFTER], shown)
        serial = q.serial()
        bad = [w for w in ('MON|ERROR', 'Failed assertion') if w in serial]
        check('ningun PD falto en el arranque 1', not bad, bad)
    finally:
        q.close()
    return shown


def between_boots(shown):
    print('entre arranques: el archivo del disco, leido por una implementacion independiente del formato')
    _, records, leftover = sotfs_image.read_image(DISK)
    found = [r for r in records if r.kind == sotfs_image.T_MREPRO]
    parsed = [r.mrepro() for r in found]
    check('la imagen tiene un superbloque valido y sus registros encadenan con CRC64, sin restos',
          len(records) > 10 and not leftover, (len(records), leftover))
    check('hay dos .mrepro, con la entrada cruda byte a byte', [m['input'].hex() for m in parsed] == [BAD_FIRST, BAD_AFTER],
          [m['input'].hex() for m in parsed])
    check('cada uno con el veredicto del contrato (E_CONST en el offset 2), el del gemelo (acepta), el slot y la secuencia',
          all(m['contract_status'] == E_CONST and m['err_at'] == 2 and m['twin_status'] == TWIN_ACCEPTED
              and m['differential'] == SHADOW_I and m['slot'] == 0 for m in parsed)
          and [m['tap_seq'] for m in parsed] == [m['tap'] for m in shown], parsed)
    check('y con lo que contesto el gemelo: una respuesta Modbus normal al mismo transaction id',
          all(len(m['reply']) >= 9 and m['reply'][:2] == m['input'][:2] and m['reply'][7] == 3 for m in parsed),
          [m['reply'].hex() for m in parsed])
    rejects = [r.event() for r in records if r.kind == sotfs_image.T_EVENT]
    rejects = [e['head'].hex() for e in rejects if e['kind'] == MEV_REJECT]
    check('la bitacora de eventos del gate esta en el disco: los tres rechazos',
          rejects == [BAD_FIRST, BAD_STALLED, BAD_AFTER], rejects)
    return records, found


def second_boot(records, shown_before):
    print('arranque 2: el mismo disco, sin regenerarlo')
    digest = hashlib.sha256(open(DISK, 'rb').read()).hexdigest()
    q = boot(DISK)
    try:
        mounted = mount_line(q)
        check('sotFS monta el disco del arranque anterior verificando CRC64: los mismos registros, sin formatear',
              mounted and not mounted['formatted'] and mounted['mount'] == 2 and mounted['records'] == len(records)
              and mounted['mrepro'] == 2 and mounted['blobs'] == 1 and not mounted['leftover'], mounted)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee los .mrepro del arranque anterior, intactos y con CRC64 valido',
              shown == shown_before and len(shown) == 2, shown)
        check('con el veredicto del contrato y el del gemelo',
              all(m['kind'] == 'TIPO-I' and m['status'] == 'CONST' and m['err_at'] == 2 and m['twin'] == 'acepta'
                  for m in shown), shown)
        log = sotsh(q, 'fs log', 'sotfs: evento')
        check('y `fs log` muestra los eventos de la frontera de antes del reinicio',
              'RECHAZA' in log and 'E_CONST@2 12b ' + BAD_AFTER in log and 'crc64=ok' in log, log[-500:])
        blob = sotsh(q, 'fs get nota', 'sotfs: blob')
        want = 'sotfs: blob nota %d bytes sha256=%s verificado' % (len(NOTE), hashlib.sha256(NOTE.encode()).hexdigest())
        check('el blob registrado en el arranque 1 se entrega con su SHA-256 verificado', want in blob, blob[-300:])
        check('y la frontera funciona con el disco ya escrito', exchange(q, READ_0_2) == READ_OK)
        serial = q.serial()
        bad = [w for w in ('MON|ERROR', 'Failed assertion') if w in serial]
        check('ningun PD falto en el arranque 2', not bad, bad)
    finally:
        q.close()
    check('el arranque 2 escribio en ese mismo archivo (su registro de montaje): no era una copia',
          hashlib.sha256(open(DISK, 'rb').read()).hexdigest() != digest)


def corrupted_boot(records, found):
    print('arranque 3 (control): una copia del disco con un bit cambiado dentro del primer .mrepro')
    shutil.copyfile(DISK, CORRUPT)
    target = found[0]
    with open(CORRUPT, 'r+b') as f:
        f.seek(sotfs_image.BLOCK + target.offset + sotfs_image.REC_HDR + 70)     # un byte de su entrada cruda
        byte = f.read(1)[0]
        f.seek(-1, 1)
        f.write(bytes([byte ^ 0x04]))
    q = boot(CORRUPT)
    try:
        mounted = mount_line(q)
        check('el montaje corta la bitacora en el registro dañado y avisa del resto sin verificar',
              mounted and mounted['records'] == target.seq - 1 and mounted['mrepro'] == 0 and mounted['leftover'], mounted)
        out = sotsh(q, 'fs mrepro', 'sotfs: mrepro', timeout=4)
        check('y sotsh no recibe ese .mrepro: no se entrega nada que no verifique', mrepros(out) == [], out[-300:])
        check('la frontera sigue funcionando con el disco dañado', exchange(q, READ_0_2) == READ_OK)
    finally:
        q.close()


def main():
    os.makedirs(WORK, exist_ok=True)
    try:
        shown = first_boot()
        records, found = between_boots(shown)
        second_boot(records, shown)
        corrupted_boot(records, found)
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
    failed = [n for n, ok in results if not ok]
    print('persist_two_boots: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
