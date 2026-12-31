#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Persistencia de evidencia entre arranques y recuperación de Shadow Twin, en QEMU.

Tres arranques de la imagen del escritorio (build/loader.img) con un disco
virtio-blk real. El disco es un archivo de build/test/, nunca del árbol.

  Arranque 1, disco en blanco. Un pedido fuera de contrato produce un
  diferencial de Shadow Twin (Tipo I: el contrato rechaza, el legado acepta) y
  su `.mrepro` queda en sotFS. Después se cuelga al gemelo con el gancho de
  prueba `shadow inject stall`: el watchdog tiene que vencer por tiempo real,
  contarlo y reiniciar al gemelo, mientras el slot 0 sigue atendiendo. Y, por
  el puerto del slot 2, una trama DNP3 que su contrato rechaza y que opendnp3
  atiende (un READ sin encabezados de objeto): otro Tipo I, de otro slot, con
  otro gemelo y otro contrato, y su `.mrepro` también queda en sotFS.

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
import board
import dnp3_frames
from dnp3_test_frames import FRAMES as DNP3
from qemu_harness import Qemu, blank_disk, lines_of
import sotfs_image

ROOT = board.ROOT
WORK = os.path.join(board.BUILD, 'test')
DISK = os.path.join(WORK, 'sotfs_persist.img')
CORRUPT = os.path.join(WORK, 'sotfs_corrupt.img')

READ_0_2 = '000100000006010300000002'
READ_OK = '00010000000701030400000001'
# Tres pedidos con Protocol ID = 1 (fuera de contrato), distinguibles por su transaction id.
BAD_FIRST = '0a5a00010006010300070002'
BAD_STALLED = '0b5b00010006010300000001'
BAD_AFTER = '0c5c00010006010300090003'
NOTE = 'evidencia-del-arranque-1'

# El diferencial DNP3: un READ sin encabezados de objeto. El contrato lo rechaza en la función
# (offset 11 del registro) y opendnp3 2.0.1 lo contesta con una respuesta vacía sin error.
DNP3_BAD = DNP3['READ_NO_OBJECTS'].hex()
DNP3_SLOT = 2

E_CONST = 3                 # COMIC_E_CONST
E_WHERE = 7                 # COMIC_E_WHERE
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


def contract_hash(name):
    """La identidad de un contrato (SHA-256 de su IR canónica), calculada por comic-rs en este momento."""
    import subprocess
    grammar = os.path.join(ROOT, 'mercury', 'langsec', 'grammars', name + '.comic')
    return bytes.fromhex(subprocess.run([os.path.join(board.BUILD, 'comic-rs'), 'hash', grammar], capture_output=True,
                                        text=True, check=True).stdout.strip())


def exchange(q, request, wait=3.0, port=None):
    """Un pedido por una conexión nueva a :502 (o al puerto del host `port`). '' si la cortaron."""
    s = socket.create_connection(('127.0.0.1', port or q.host_port), timeout=5)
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


def mount_line(q, timeout=20):
    """Lo que sotfs dijo al montar, o None si no lo dijo. Montar es leer el disco: se le da
    tiempo a que la línea termine de salir, en vez de suponer cuánto tarda."""
    def said():
        # Tal cual salió, o rearmada si la línea de otro PD la partió en el serie.
        return MOUNT_LINE.search(q.serial()) or MOUNT_LINE.search(lines_of(q.serial(), 'sotfs: '))

    deadline = time.time() + timeout
    m = said()
    while not m and time.time() < deadline:
        time.sleep(0.5)
        m = said()
    if not m:
        print('  (sotfs dijo: %r)' % lines_of(q.serial(), 'sotfs: ')[-400:])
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
            for m in MREPRO_LINE.findall(lines_of(text, 'sotfs: '))]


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

        print('  el segundo protocolo: un diferencial DNP3 en el slot 2')
        answer = dnp3_frames.deblock(bytes.fromhex(exchange(q, DNP3['READ_CLASS0'].hex(), port=q.host_port2)))
        check('control: una lectura DNP3 valida pasa y el legado la contesta', answer is not None and answer[1][2] == dnp3_frames.RESPONSE,
              answer)
        type_one = q.serial().count('alerta TIPO-I')
        check('un READ sin encabezados de objeto se corta en la frontera', exchange(q, DNP3_BAD, port=q.host_port2) == '')
        deadline = time.time() + 30
        while q.serial().count('alerta TIPO-I') == type_one and time.time() < deadline:
            time.sleep(0.5)
        check('Shadow Twin lo marca Tipo I en el slot 2: opendnp3 lo habria atendido',
              q.serial().count('alerta TIPO-I') == type_one + 1 and ') slot2' in q.serial(), q.serial()[-300:])

        print('  lo persistido en este arranque')
        sotsh(q, 'fs put nota ' + NOTE, 'no-hay-eco-en-el-serie', timeout=3)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee tres .mrepro: los dos Tipo I de Modbus y el de DNP3, y ninguno por el cuelgue provocado',
              [m['input'] for m in shown] == [BAD_FIRST, BAD_AFTER, DNP3_BAD], shown)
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
    check('hay tres .mrepro, con la entrada cruda byte a byte',
          [m['input'].hex() for m in parsed] == [BAD_FIRST, BAD_AFTER, DNP3_BAD], [m['input'].hex() for m in parsed])
    modbus, dnp3 = parsed[:2], parsed[2] if len(parsed) == 3 else {}
    check('los de Modbus con el veredicto del contrato (E_CONST en el offset 2), el del gemelo (acepta), el slot y la secuencia',
          all(m['contract_status'] == E_CONST and m['err_at'] == 2 and m['twin_status'] == TWIN_ACCEPTED
              and m['differential'] == SHADOW_I and m['slot'] == 0 for m in modbus)
          and [m['tap_seq'] for m in parsed] == [m['tap'] for m in shown], parsed)
    check('y con lo que contesto el gemelo: una respuesta Modbus normal al mismo transaction id',
          all(len(m['reply']) >= 9 and m['reply'][:2] == m['input'][:2] and m['reply'][7] == 3 for m in modbus),
          [m['reply'].hex() for m in modbus])
    check('el de DNP3 es del slot 2, con el veredicto de SU contrato: E_WHERE en la funcion (offset 11 del registro)',
          dnp3 and dnp3['slot'] == DNP3_SLOT and dnp3['contract_status'] == E_WHERE and dnp3['err_at'] == 11
          and dnp3['differential'] == SHADOW_I and dnp3['twin_status'] == TWIN_ACCEPTED, dnp3)
    reply = dnp3_frames.deblock(dnp3['reply']) if dnp3 else None
    request = dnp3_frames.deblock(bytes.fromhex(DNP3_BAD))
    check('y con lo que contesto su gemelo: una respuesta DNP3 con sus CRC, la misma secuencia y ningun error en IIN2',
          reply is not None and len(reply[1]) == 5 and reply[1][2] == dnp3_frames.RESPONSE and reply[1][4] == 0
          and reply[1][1] & 0x0F == request[1][1] & 0x0F, dnp3 and dnp3['reply'].hex())
    check('cada .mrepro lleva la identidad del contrato que dio el veredicto: el de Modbus o el de DNP3',
          all(m['grammar'] == contract_hash('modbus_tcp_request') for m in modbus)
          and dnp3 and dnp3['grammar'] == contract_hash('dnp3_request') and dnp3['grammar'] != modbus[0]['grammar'],
          [m['grammar'].hex() for m in parsed])
    rejects = [r.event() for r in records if r.kind == sotfs_image.T_EVENT]
    rejects = [e['head'].hex() for e in rejects if e['kind'] == MEV_REJECT]
    check('la bitacora de eventos del gate esta en el disco: los cuatro rechazos',
          rejects == [BAD_FIRST, BAD_STALLED, BAD_AFTER, DNP3_BAD], rejects)
    return records, found


def second_boot(records, shown_before):
    print('arranque 2: el mismo disco, sin regenerarlo')
    digest = hashlib.sha256(open(DISK, 'rb').read()).hexdigest()
    q = boot(DISK)
    try:
        mounted = mount_line(q)
        check('sotFS monta el disco del arranque anterior verificando CRC64: los mismos registros, sin formatear',
              mounted and not mounted['formatted'] and mounted['mount'] == 2 and mounted['records'] == len(records)
              and mounted['mrepro'] == 3 and mounted['blobs'] == 1 and not mounted['leftover'], mounted)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee los .mrepro del arranque anterior, intactos y con CRC64 valido',
              shown == shown_before and len(shown) == 3, shown)
        check('con el veredicto del contrato y el del gemelo',
              all(m['kind'] == 'TIPO-I' and m['status'] == 'CONST' and m['err_at'] == 2 and m['twin'] == 'acepta'
                  and m['slot'] == 0 for m in shown[:2]), shown)
        check('y el diferencial DNP3 del slot 2 sobrevivio al reinicio: la misma trama, el mismo veredicto',
              len(shown) == 3 and shown[2]['slot'] == DNP3_SLOT and shown[2]['input'] == DNP3_BAD and shown[2]['kind'] == 'TIPO-I'
              and shown[2]['status'] == 'WHERE' and shown[2]['err_at'] == 11 and shown[2]['twin'] == 'acepta', shown[2:])
        check('y un pedido DNP3 valido sigue pasando en este arranque',
              dnp3_frames.deblock(bytes.fromhex(exchange(q, DNP3['READ_CLASS0'].hex(), port=q.host_port2))) is not None)
        log = sotsh(q, 'fs log', 'sotfs: evento')
        # `fs log` muestra los últimos eventos: los del tráfico DNP3, que fue lo último del arranque 1.
        check('y `fs log` muestra los eventos de la frontera de antes del reinicio',
              'RECHAZA' in log and 'slot2' in log and 'E_WHERE@11 15b ' + DNP3_BAD[:24] in log and 'crc64=ok' in log,
              log[-900:])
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
