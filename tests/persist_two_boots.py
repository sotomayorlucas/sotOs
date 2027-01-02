#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Persistencia de evidencia entre arranques y recuperación de Shadow Twin, en QEMU.

Tres arranques de la imagen del escritorio (build/loader.img) con un disco
virtio-blk real. El disco es un archivo de build/test/, nunca del árbol.

  Arranque 1, disco en blanco. sotfs le da formato a sus dos zonas: la
  bitácora de eventos y sotDB. Un pedido fuera de contrato produce un
  diferencial de Shadow Twin (Tipo I: el contrato rechaza, el legado acepta) y
  su `.mrepro` queda en sotDB. Después se cuelga al gemelo con el gancho de
  prueba `shadow inject stall`: el watchdog tiene que vencer por tiempo real,
  contarlo y reiniciar al gemelo, mientras el slot 0 sigue atendiendo. Y, por
  el puerto del slot 2, una trama DNP3 que su contrato rechaza y que opendnp3
  atiende (un READ sin encabezados de objeto): otro Tipo I, de otro slot, con
  otro gemelo y otro contrato, y su `.mrepro` también queda. Al final se fija
  la generación (`fs snapshot`) y se verifica el árbol entero (`fs verify`).

  Entre arranques, el archivo del disco se lee con tests/sotfs_image.py, que
  implementa los formatos por su cuenta: la bitácora con su CRC64 y sotDB con
  sus hashes desde la raíz. Lo que encuentra tiene que ser lo que el sistema
  dijo: los mismos `.mrepro`, el blob, la misma generación y la misma raíz.

  Arranque 2, EL MISMO disco, sin regenerarlo. sotfs monta la bitácora y abre
  la base, y sotsh (por el teclado virtio) lee los `.mrepro`, los eventos y un
  blob: lo que entrega tiene que ser lo que se escribió en el arranque 1.
  Después fija la generación, guarda otro `.mrepro` y verifica: la confirmada
  avanzó y la fijada sigue entera, con su raíz de antes.

  Arranque 3, una copia del disco con UN bit cambiado dentro de un evento de
  la bitácora. Es el control de la bitácora: el montaje tiene que cortarla ahí
  y no entregar ese evento. La otra zona no se enteró: los `.mrepro` siguen.
  (El control de sotDB, un bit en una de sus páginas, está en
  tests/sotdb_faults_qemu.py.)

uso: tests/persist_two_boots.py
"""
import hashlib
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import dnp3_frames
from dnp3_test_frames import FRAMES as DNP3
from qemu_harness import blank_disk
import sotfs_image
from sotfs_serial import (READ_0_2, READ_OK, SNAPSHOT_LINE, boot, db_line, exchange, mount_line, mrepros, no_pd_faulted, said,
                          sotsh, verify, wait_type_one)

ROOT = board.ROOT
WORK = os.path.join(board.BUILD, 'test')
DISK = os.path.join(WORK, 'sotfs_persist.img')
CORRUPT = os.path.join(WORK, 'sotfs_corrupt.img')

# Cuatro pedidos con Protocol ID = 1 (fuera de contrato), distinguibles por su transaction id.
BAD_FIRST = '0a5a00010006010300070002'
BAD_STALLED = '0b5b00010006010300000001'
BAD_AFTER = '0c5c00010006010300090003'
BAD_SECOND_BOOT = '0d5d00010006010300050001'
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
extra = 0                   # .mrepro de clase TIMEOUT que el watchdog dejó de más en una máquina lenta (ver second boot)
WATCHDOG_SECONDS = 3.0      # TWIN_TIMEOUT_TICKS (30) x 100 ms, mercury/shadow_twin/shadow.c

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


def first_boot():
    print('arranque 1: disco en blanco, diferencial de Shadow Twin, watchdog del gemelo')
    q = boot(blank_disk(DISK))
    shown, verified = [], []
    try:
        mounted, opened = mount_line(q), db_line(q)
        check('sotFS da formato al disco en blanco y monta la bitacora', mounted and mounted['formatted'] and mounted['records'] == 0
              and mounted['mount'] == 1, mounted)
        check('y le da formato a la zona de sotDB: generacion 0, sin claves, raiz en cero',
              opened and opened['formatted'] and opened['state'] == 'abierta' and (opened['gen'], opened['keys']) == (0, 0)
              and opened['root'] == '0' * 64, opened)
        check('control: un pedido valido pasa', exchange(q, READ_0_2) == READ_OK)
        check('un pedido fuera de contrato se corta (hardening)', exchange(q, BAD_FIRST) == '')
        q.wait_serial('alerta TIPO-I', 20, split_ok=True)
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
            # Sin split_ok: acá se mide CUÁNDO aparece. El patrón que tolera un renglón partido acepta
            # "alerta " de la alerta anterior y "TIMEOUT" de otro renglón, y daría el plazo por vencido antes.
            q.wait_serial('alerta TIMEOUT', 40)
        except TimeoutError:
            pass
        elapsed = time.time() - started
        check('el watchdog vence, lo cuenta y lo anuncia', q.serial().count('alerta TIMEOUT') == 1, q.serial()[-600:])
        # El plazo son 30 períodos del planificador. Si el anfitrión dejó a QEMU sin procesador, los
        # atrasados llegan juntos y se cuentan de golpe: medido desde afuera puede dar algo menos.
        check('espero el plazo, y no un instante (%.1f s medidos, plazo %.1f s)' % (elapsed, WATCHDOG_SECONDS),
              elapsed >= WATCHDOG_SECONDS * 2 / 3, elapsed)
        type_one = q.serial().count('alerta TIPO-I')
        check('otro pedido fuera de contrato se corta', exchange(q, BAD_AFTER) == '')
        check('el gemelo fue reiniciado solo y vuelve a auditar: otro Tipo I', wait_type_one(q, type_one + 1),
              q.serial().count('alerta TIPO-I'))
        check('y el slot 0 nunca dejo de atender', exchange(q, READ_0_2) == READ_OK)

        print('  el segundo protocolo: un diferencial DNP3 en el slot 2')
        answer = dnp3_frames.deblock(bytes.fromhex(exchange(q, DNP3['READ_CLASS0'].hex(), port=q.host_port2)))
        check('control: una lectura DNP3 valida pasa y el legado la contesta', answer is not None and answer[1][2] == dnp3_frames.RESPONSE,
              answer)
        type_one = q.serial().count('alerta TIPO-I')
        check('un READ sin encabezados de objeto se corta en la frontera', exchange(q, DNP3_BAD, port=q.host_port2) == '')
        check('Shadow Twin lo marca Tipo I en el slot 2: opendnp3 lo habria atendido',
              wait_type_one(q, type_one + 1) and ') slot2' in q.serial(), q.serial()[-300:])

        print('  lo persistido en este arranque')
        sotsh(q, 'fs put nota ' + NOTE, 'no-hay-eco-en-el-serie', timeout=3)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee de sotDB tres .mrepro: los dos Tipo I de Modbus y el de DNP3, y ninguno por el cuelgue provocado',
              [m['input'] for m in shown] == [BAD_FIRST, BAD_AFTER, DNP3_BAD] and [m['seq'] for m in shown] == [1, 2, 3], shown)
        time.sleep(2.5)                     # que sotTrace termine de guardar lo suyo: desde v1.3 sotDB tiene otro escritor
        start = len(q.serial())
        sotsh(q, 'fs snapshot', 'sotfs: snapshot')
        pinned = said(q, SNAPSHOT_LINE, 5, start)
        verified = verify(q)
        check('`fs snapshot` fija la generacion confirmada y la informa: por lo menos cuatro transacciones (tres .mrepro y el blob) y seis claves',
              pinned and int(pinned.group(2)) >= 4 and int(pinned.group(3)) >= 6, pinned and pinned.groups())
        check('`fs verify` recorre el arbol entero: la confirmada y la fijada verifican, con la misma generacion y la misma raiz Merkle',
              len(verified) == 2 and all(v['ok'] and v['gen'] == int(pinned.group(2)) and v['root'] == pinned.group(4) for v in verified)
              and [v['which'] for v in verified] == ['confirmada', 'fijada'], verified)
        check('ningun PD falto en el arranque 1', no_pd_faulted(q))
    finally:
        q.close()
    return shown, verified


def between_boots(shown, verified):
    print('entre arranques: el archivo del disco, leido por una implementacion independiente de los formatos')
    sb, records, leftover = sotfs_image.read_image(DISK)
    db = sotfs_image.read_db(DISK)
    check('la imagen tiene un superbloque valido, con el disco repartido en dos zonas, y su bitacora encadena con CRC64, sin restos',
          len(records) > 10 and not leftover and (sb['log_blocks'], sb['db_first'], sb['db_blocks']) == (2047, 2048, 2048),
          (len(records), leftover, sb))
    evidence = sorted(k for k in db.items if not k.startswith((b'trace/', b'payload/')) and k not in (b'meta/trace-next', b'meta/payload-next'))
    check('la zona de sotDB verifica entera: cada pagina con el SHA-256 que guarda quien la apunta, desde la raiz',
          db.tree_pages and len(evidence) == 6, (len(db.tree_pages), evidence))
    traced = [k for k in db.items if k.startswith(b'trace/')]
    check('y ademas de esas seis claves de evidencia estan los registros de sotTrace de ese arranque, con su contador',
          len(traced) >= 6 and int.from_bytes(db.items.get(b'meta/trace-next', b''), 'little') == len(traced) + 1
          and all(len(db.items[k]) == 112 for k in traced), len(traced))
    check('y es la generacion y la raiz que `fs verify` mostro en el arranque 1',
          verified and (db.gen, db.root.hex()) == (verified[0]['gen'], verified[0]['root']), (db.gen, db.root.hex()))
    found = db.mrepros()
    parsed = [sotfs_image.parse_mrepro(artifact) for _, artifact in found]
    check('hay tres .mrepro, bajo mrepro/1 a mrepro/3, con la entrada cruda byte a byte',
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
    check('el blob esta en sotDB: su manifiesto, su trozo, y su SHA-256 es el del contenido',
          db.blobs() == {'nota': NOTE.encode()}, db.blobs())
    rejects = [r.event() for r in records if r.kind == sotfs_image.T_EVENT]
    rejects = [e['head'].hex() for e in rejects if e['kind'] == MEV_REJECT]
    check('la bitacora de eventos del gate sigue en su zona del disco: los cuatro rechazos',
          rejects == [BAD_FIRST, BAD_STALLED, BAD_AFTER, DNP3_BAD], rejects)
    return records, db


def second_boot(records, db, shown_before):
    print('arranque 2: el mismo disco, sin regenerarlo')
    digest = hashlib.sha256(open(DISK, 'rb').read()).hexdigest()
    q = boot(DISK)
    try:
        mounted, opened = mount_line(q), db_line(q)
        check('sotFS monta la bitacora del arranque anterior verificando CRC64: los mismos registros, sin formatear',
              mounted and not mounted['formatted'] and mounted['mount'] == 2 and mounted['records'] == len(records)
              and not mounted['leftover'], mounted)
        check('y abre la base sin formatearla: la misma generacion y la misma raiz que leyo el lector independiente',
              opened and not opened['formatted'] and opened['state'] == 'abierta' and (opened['gen'], opened['root']) == (db.gen, db.root.hex())
              and (opened['mrepro'], opened['blobs']) == (3, 1), opened)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sotsh lee los .mrepro del arranque anterior, intactos, cada pagina verificada desde la raiz',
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

        print('  una generacion fijada sigue entera despues de escribir')
        time.sleep(2.5)                     # sin escrituras de sotTrace en camino
        start = len(q.serial())
        sotsh(q, 'fs snapshot', 'sotfs: snapshot')
        pinned = said(q, SNAPSHOT_LINE, 5, start)
        type_one = q.serial().count('alerta TIPO-I')
        check('otro pedido fuera de contrato se corta', exchange(q, BAD_SECOND_BOOT) == '')
        wait_type_one(q, type_one + 1)
        time.sleep(2)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        # El watchdog del gemelo corre por tiempo real. En una máquina lenta puede vencer una vez de más con
        # un pedido válido, y eso deja un .mrepro de clase TIMEOUT que esta prueba no provocó: es lo que
        # Shadow Twin tiene que hacer. Se lo cuenta aparte y se lo dice; lo demás se exige igual.
        global extra
        extra = sum(m['kind'] == 'TIMEOUT' for m in shown)
        if extra:
            print('  (el watchdog del gemelo vencio %d vez de mas en este arranque: maquina lenta; su .mrepro se cuenta aparte)' % extra)
        check('su .mrepro es el cuarto: la secuencia siguio donde habia quedado antes del reinicio',
              [m['seq'] for m in shown] == list(range(1, 5 + extra)) and shown[-1]['input'] == BAD_SECOND_BOOT
              and sum(m['kind'] != 'TIMEOUT' for m in shown) == 4, shown)
        verified = verify(q)
        fixed = (int(pinned.group(2)), pinned.group(4)) if pinned else (None, None)
        check('`fs verify`: la confirmada avanzo y tiene otra raiz',
              len(verified) == 2 and verified[0]['ok'] and fixed[0] is not None and verified[0]['gen'] > fixed[0] and verified[0]['root'] != fixed[1],
              verified)
        check('y la fijada antes de escribir sigue entera, con la generacion y la raiz que tenia al fijarla (copy-on-write)',
              len(verified) == 2 and verified[1]['ok'] and (verified[1]['gen'], verified[1]['root']) == fixed and fixed[0] >= db.gen, verified)
        check('ningun PD falto en el arranque 2', no_pd_faulted(q))
    finally:
        q.close()
    check('el arranque 2 escribio en ese mismo archivo: no era una copia',
          hashlib.sha256(open(DISK, 'rb').read()).hexdigest() != digest)
    after = sotfs_image.read_db(DISK)
    check('y el lector independiente encuentra ahi los cuatro .mrepro, en una generacion posterior a la del arranque 1',
          len(after.mrepros()) == 4 + extra and after.gen > db.gen, (len(after.mrepros()), after.gen))


def corrupted_boot(records):
    print('arranque 3 (control de la bitacora): una copia del disco con un bit cambiado dentro de un evento')
    shutil.copyfile(DISK, CORRUPT)
    target = [r for r in records if r.kind == sotfs_image.T_EVENT and r.event()['kind'] == MEV_REJECT][0]
    with open(CORRUPT, 'r+b') as f:
        f.seek(sotfs_image.BLOCK + target.offset + sotfs_image.REC_HDR + 40)     # un byte de la trama que guarda el evento
        byte = f.read(1)[0]
        f.seek(-1, 1)
        f.write(bytes([byte ^ 0x04]))
    q = boot(CORRUPT)
    try:
        mounted, opened = mount_line(q), db_line(q)
        check('el montaje corta la bitacora en el registro dañado y avisa del resto sin verificar',
              mounted and mounted['records'] == target.seq - 1 and mounted['leftover'], mounted)
        log = sotsh(q, 'fs log', 'sotfs: evento', timeout=6)
        check('y `fs log` no entrega ese evento ni los que seguian: nada que no verifique',
              BAD_FIRST[:24] not in log and 'RECHAZA' not in log, log[-300:])
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('la zona de sotDB no se entero: la base abre y los cuatro .mrepro se leen verificados',
              opened and opened['state'] == 'abierta' and opened['mrepro'] == 4 + extra and len(shown) == 4 + extra, (opened, shown))
        check('la frontera sigue funcionando con el disco dañado', exchange(q, READ_0_2) == READ_OK)
    finally:
        q.close()


def main():
    os.makedirs(WORK, exist_ok=True)
    try:
        shown, verified = first_boot()
        records, db = between_boots(shown, verified)
        second_boot(records, db, shown)
        corrupted_boot(records)
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
    failed = [n for n, ok in results if not ok]
    print('persist_two_boots: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
