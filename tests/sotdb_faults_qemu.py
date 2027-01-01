#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sotDB dentro de sotfs frente a lo que le puede pasar al disco y al motor, en QEMU.

Son arranques de la imagen del escritorio con un disco virtio-blk real (un
archivo de build/test/), y entre uno y otro el archivo se lee con
tests/sotfs_image.py, la implementación independiente de los formatos.

  1. Poblar. Disco en blanco, dos `.mrepro` y un blob; se apaga bien.
  2. Cortar a QEMU en medio de una escritura. Se guarda un tercer `.mrepro` y
     después llega una ráfaga de pedidos fuera de contrato. La prueba mira el
     archivo del disco mientras QEMU corre y, en cuanto ve páginas de sotDB
     cambiadas sin que haya cambiado ningún superbloque (una transacción a
     medio escribir), mata a QEMU con SIGKILL.
  3. Reabrir. El lector independiente tiene que encontrar una generación
     CONFIRMADA entera; el sistema tiene que abrir esa misma (generación y
     raíz), verificarla y seguir guardando.
  4. Un bit cambiado en una página de sotDB (dentro de un `.mrepro`):
     `fs verify` lo detecta, y ese artefacto no se entrega.
  5. Vuelta atrás de un superbloque: la ranura del más nuevo vuelve a tener lo
     que tenía antes. La base abre en la generación anterior, entera. Es un
     límite conocido y la prueba lo deja asentado: nada en el disco dice que
     hubo una generación posterior.
  6. Un disco con el formato 1 de sotFS (v0.3 a v0.5): no se monta, se dice por
     qué, y no se le escribe un byte.
  7. Pánico del motor. Con la imagen de prueba (build/probe/, donde `fs verify`
     provoca un pánico de sotDB): sotfs lo dice, se detiene y no vuelve a
     escribir el disco; la frontera sigue atendiendo y cortando.

Qué NO prueba: un corte de energía del host (QEMU muere, el sistema operativo
del host no: lo que QEMU ya le entregó queda en su caché y llega al archivo),
ni un medio que deje sectores a medio escribir. El corte en CADA operación del
dispositivo, con escrituras perdidas o a medias, está en
tests/host/store_test.c y en `make -C core/sotdb test`.

uso: tests/sotdb_faults_qemu.py
"""
import hashlib
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from qemu_harness import DISK_BYTES, blank_disk, lines_of
import sotfs_image
from sotfs_serial import (READ_0_2, READ_OK, bad_request, boot, db_line, exchange, mount_line, mrepros, no_pd_faulted, sotsh,
                          verify, wait_type_one)

WORK = os.path.join(board.BUILD, 'test')
DISK = os.path.join(WORK, 'sotdb_faults.img')
KILLED = os.path.join(WORK, 'sotdb_killed.img')
FLIPPED = os.path.join(WORK, 'sotdb_bitflip.img')
ROLLED = os.path.join(WORK, 'sotdb_rollback.img')
OLD = os.path.join(WORK, 'sotfs_format1.img')
PANIC = os.path.join(WORK, 'sotdb_panic.img')
PROBE_IMAGE = os.path.join(board.BUILD, 'probe', 'loader.img')
NOTE = 'antes-del-corte'
WATCHED_PAGES = 96          # páginas del principio de la zona de sotDB que se miran para ver una transacción en curso

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def differential(q, tid):
    """Un pedido fuera de contrato, y esperar a que Shadow Twin lo marque (su .mrepro sale hacia sotfs)."""
    seen = q.serial().count('alerta TIPO-I')
    cut = exchange(q, bad_request(tid)) == ''
    return cut and wait_type_one(q, seen + 1)


def populate():
    print('1. poblar: disco en blanco, dos .mrepro y un blob')
    q = boot(blank_disk(DISK))
    try:
        check('el disco en blanco queda montado y con la base abierta', mount_line(q) and db_line(q))
        check('dos pedidos fuera de contrato: dos Tipo I', differential(q, 0x1101) and differential(q, 0x1102))
        sotsh(q, 'fs put nota ' + NOTE, 'no-hay-eco-en-el-serie', timeout=3)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('sus .mrepro estan en sotDB', [m['input'] for m in shown] == [bad_request(0x1101), bad_request(0x1102)], shown)
        time.sleep(2)                       # que sotTrace termine de guardar lo suyo: desde v1.3 sotDB tiene otro escritor
        verified = verify(q)
        check('y el arbol verifica: por lo menos tres transacciones (dos .mrepro y el blob; las demas son de sotTrace)',
              len(verified) == 1 and verified[0]['ok'] and verified[0]['gen'] >= 3, verified)
    finally:
        q.close()
    return sotfs_image.read_db(DISK)


def watch_and_kill(q, path, zone_offset, timeout):
    """Mata a QEMU cuando el archivo del disco muestra una transacción de sotDB a medio escribir:
    páginas de datos distintas de las de la última vez que cambió un superbloque, con los dos
    superbloques iguales. Devuelve si lo vio (si no, mata igual al vencer el plazo)."""
    def look():
        with open(path, 'rb') as f:
            f.seek(zone_offset)
            return f.read(WATCHED_PAGES * sotfs_image.PAGE)

    supers = 2 * sotfs_image.PAGE
    settled = look()
    deadline = time.time() + timeout
    while time.time() < deadline:
        now = look()
        if now[:supers] != settled[:supers]:
            settled = now                   # se confirmó una transacción: esta es la nueva base
        elif now != settled:
            q.kill()
            return True
        time.sleep(0.002)
    q.kill()
    return False


def killed_mid_write(base):
    print('2. cortar a QEMU (SIGKILL) en medio de una escritura de sotDB')
    shutil.copyfile(DISK, KILLED)
    zone_offset = sotfs_image.layout(DISK_BYTES // sotfs_image.BLOCK)[1] * sotfs_image.BLOCK
    q = boot(KILLED)
    confirmed, in_flight = None, False
    try:
        opened = db_line(q)
        check('la base abre donde habia quedado', opened and (opened['gen'], opened['root']) == (base.gen, base.root.hex()), opened)
        check('un tercer .mrepro, confirmado antes del corte', differential(q, 0x1103))
        time.sleep(2.5)                     # que la bitácora y sotTrace terminen de escribir lo de ese pedido
        confirmed = verify(q)
        check('`fs verify` lo ve: la generacion avanzo', len(confirmed) == 1 and confirmed[0]['ok'] and confirmed[0]['gen'] > base.gen,
              confirmed)
        burst = threading.Thread(target=lambda: [exchange(q, bad_request(0x2200 + i), wait=1.0) for i in range(8)])
        burst.start()
        in_flight = watch_and_kill(q, KILLED, zone_offset, timeout=25)
        burst.join()
        check('QEMU murio con una transaccion de sotDB a medio escribir: paginas nuevas en el disco, ningun superbloque nuevo', in_flight)
    finally:
        q.close()
    return confirmed[0] if confirmed else None


def reopened_after_kill(base, confirmed):
    print('3. reabrir despues del corte')
    sb, records, _ = sotfs_image.read_image(KILLED)
    db = sotfs_image.read_db(KILLED)
    found = [sotfs_image.parse_mrepro(a)['input'].hex() for _, a in db.mrepros()]
    burst = [bad_request(0x2200 + i) for i in range(8)]
    check('el lector independiente encuentra una generacion entera: cada pagina verifica desde la raiz',
          db.tree_pages and len(records) > 0, len(db.tree_pages))
    # Desde v1.3 la transacción que se estaba escribiendo puede ser de sotTrace (los registros de la
    # ráfaga) y no un .mrepro: por eso no se cuenta cuántas generaciones avanzó, sino que no retrocedió.
    check('es la ultima confirmada antes del corte, o una posterior si su superbloque llego a escribirse; nunca una anterior',
          confirmed and db.gen >= confirmed['gen'] and (db.gen != confirmed['gen'] or db.root.hex() == confirmed['root']), (db.gen, confirmed))
    check('con los tres .mrepro confirmados, y de la rafaga solo los que se llegaron a confirmar, en orden',
          found[:3] == [bad_request(0x1101), bad_request(0x1102), bad_request(0x1103)] and found[3:] == burst[:len(found) - 3]
          and len(found) - 3 <= db.gen - confirmed['gen'], found)
    check('y el blob de antes del corte', db.blobs() == {'nota': NOTE.encode()}, db.blobs())
    q = boot(KILLED)
    try:
        mounted, opened = mount_line(q), db_line(q)
        check('el sistema monta ese disco y abre esa misma generacion, con esa misma raiz',
              mounted and opened and opened['state'] == 'abierta' and (opened['gen'], opened['root']) == (db.gen, db.root.hex())
              and opened['mrepro'] == len(found), (mounted, opened))
        verified = verify(q)
        check('`fs verify`: el arbol entero verifica', len(verified) == 1 and verified[0]['ok'] and verified[0]['root'] == db.root.hex(),
              verified)
        check('y sigue guardando: otro diferencial', differential(q, 0x3301))
        time.sleep(2)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('su .mrepro lleva la secuencia siguiente y se lee verificado',
              shown and shown[-1]['input'] == bad_request(0x3301) and shown[-1]['seq'] == len(found) + 1, shown[-2:])
        check('la frontera atiende', exchange(q, READ_0_2) == READ_OK)
        check('ningun PD falto', no_pd_faulted(q))
    finally:
        q.close()
    return sotfs_image.read_db(KILLED)


def bit_flip(final):
    print('4. un bit cambiado en una pagina de sotDB')
    shutil.copyfile(KILLED, FLIPPED)
    sb = sotfs_image.read_image(KILLED)[0]
    page, offset = final.mrepro_place(1)
    with open(FLIPPED, 'r+b') as f:
        f.seek((sb['db_first'] + page) * sotfs_image.BLOCK + offset + 70)       # un byte de la entrada cruda del .mrepro 1
        byte = f.read(1)[0]
        f.seek(-1, 1)
        f.write(bytes([byte ^ 0x04]))
    try:
        sotfs_image.read_db(FLIPPED)
        check('el lector independiente rechaza la imagen', False)
    except sotfs_image.DbError as why:
        check('el lector independiente rechaza la imagen: ' + str(why), 'SHA-256' in str(why))
    q = boot(FLIPPED)
    try:
        mounted = mount_line(q)
        check('la bitacora monta: el daño esta en la otra zona', mounted and not mounted['leftover'], mounted)
        verified = verify(q)
        check('`fs verify` lo detecta: la generacion confirmada NO VERIFICA',
              len(verified) == 1 and not verified[0]['ok'] and verified[0]['gen'] == final.gen, verified)
        shown = mrepros(sotsh(q, 'fs mrepro 1', 'sotfs: mrepro', timeout=4) + sotsh(q, 'fs mrepro', 'sotfs: mrepro', timeout=4))
        check('y el .mrepro dañado no se entrega, ni ningun otro dato de esa pagina', shown == [], shown)
        check('la frontera sigue atendiendo y cortando', exchange(q, READ_0_2) == READ_OK and exchange(q, bad_request(0x4401)) == '')
        check('ningun PD falto', no_pd_faulted(q))
    finally:
        q.close()


def superblock_rollback(base, final):
    print('5. vuelta atras del superbloque mas nuevo (limite conocido)')
    shutil.copyfile(KILLED, ROLLED)
    sb = sotfs_image.read_image(KILLED)[0]
    slot = final.gen % 2
    at = (sb['db_first'] + slot) * sotfs_image.BLOCK
    with open(DISK, 'rb') as old, open(ROLLED, 'r+b') as f:
        old.seek(at)
        f.seek(at)
        f.write(old.read(sotfs_image.PAGE))        # lo que esa ranura tenía al terminar el paso 1
    rolled = sotfs_image.read_db(ROLLED)
    before, after = [a for _, a in rolled.mrepros()], [a for _, a in final.mrepros()]
    check('para el lector independiente queda vigente la generacion anterior, entera, sin la ultima transaccion',
          rolled.gen == final.gen - 1 and rolled.root != final.root and before == after[:len(before)] and len(rolled.items) <= len(final.items),
          (rolled.gen, final.gen, len(before), len(after)))
    q = boot(ROLLED)
    try:
        opened = db_line(q)
        check('el sistema abre esa generacion anterior, con su raiz, sin avisar nada',
              opened and opened['state'] == 'abierta' and (opened['gen'], opened['root']) == (rolled.gen, rolled.root.hex()), opened)
        verified = verify(q)
        check('limite conocido: `fs verify` la da por buena. Es un estado anterior coherente y en el disco no hay nada que diga que hubo otro despues',
              len(verified) == 1 and verified[0]['ok'] and verified[0]['root'] == rolled.root.hex(), verified)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('se perdio la ultima transaccion y nada mas', [m['seq'] for m in shown][-1:] == [len(rolled.mrepros())], shown[-2:])
    finally:
        q.close()


def old_format_disk():
    print('6. un disco con el formato 1 de sotFS (v0.3 a v0.5)')
    import struct
    total = DISK_BYTES // sotfs_image.BLOCK
    sb = b'SOTFS\x00v1' + struct.pack('<IIQQQQ', 1, sotfs_image.BLOCK, total, 1, total - 1, 1)
    sb += struct.pack('<Q', sotfs_image.crc64(sb))
    with open(blank_disk(OLD), 'r+b') as f:
        f.write(sb)
        f.seek(sotfs_image.BLOCK)
        f.write(b'SREC' + bytes(range(200)))        # algo que parece el principio de una bitácora vieja
    digest = hashlib.sha256(open(OLD, 'rb').read()).hexdigest()
    q = boot(OLD)
    try:
        # Se espera a que sotfs lo diga, no un tiempo fijo; y como al arrancar el renglón puede salir
        # partido por el de otro proceso, se le pide que lo repita con el sistema quieto (`fs status`).
        why = 'NO MONTADO: el disco tiene el formato 1 de sotFS'
        try:
            q.wait_serial('NO MONTADO', timeout=20, split_ok=True)
        except TimeoutError:
            pass
        time.sleep(1)
        said = lines_of(q.serial(), 'sotfs: ')
        if why not in said:
            said = lines_of(sotsh(q, 'fs status', 'sotfs: ', timeout=10), 'sotfs: ')
        check('sotfs no lo monta y dice por que', why in said and 'montado (#' not in lines_of(q.serial(), 'sotfs: '), said[-300:])
        shown = sotsh(q, 'fs mrepro', 'sotfs: mrepro', timeout=3)
        check('no entrega nada de ese disco', mrepros(shown) == [], shown[-200:])
        check('la frontera funciona sin almacen', exchange(q, READ_0_2) == READ_OK and exchange(q, bad_request(0x6601)) == '')
        time.sleep(2)
        check('ningun PD falto', no_pd_faulted(q))
    finally:
        q.close()
    check('y no le escribio un solo byte: ni lo migra ni lo reformatea', hashlib.sha256(open(OLD, 'rb').read()).hexdigest() == digest)


def engine_panic():
    print('7. panico del motor de sotDB (imagen de prueba, build/probe/)')
    q = boot(blank_disk(PANIC), image=PROBE_IMAGE)
    try:
        check('la imagen de prueba arranca, monta y guarda como la otra', mount_line(q) and db_line(q) and differential(q, 0x7701))
        time.sleep(2)
        shown = mrepros(sotsh(q, 'fs mrepro', 'sotfs: mrepro'))
        check('su .mrepro se lee', [m['input'] for m in shown] == [bad_request(0x7701)], shown)
        check('y todavia no falto ningun PD', no_pd_faulted(q))
        said = sotsh(q, 'fs verify', 'sotfs: PANICO en sotDB', timeout=15)
        time.sleep(1)
        check('en esta imagen `fs verify` provoca el panico: sotfs lo dice, con el archivo y la linea del motor',
              'sotfs: PANICO en sotDB (' in said and 'raw.rs:' in said and 'sotfs se detiene' in said, said[-300:])
        check('y se detiene: el monitor de Microkit informa la falta de sotfs', 'MON|ERROR' in q.serial() and 'sotfs' in q.serial()[q.serial().find('MON|ERROR'):],
              q.serial()[-400:])
        time.sleep(1)
        digest = hashlib.sha256(open(PANIC, 'rb').read()).hexdigest()
        answers = [exchange(q, READ_0_2) for _ in range(6)]
        check('la frontera sigue atendiendo con sotfs detenido', answers == [READ_OK] * 6, answers)
        check('y sigue cortando y auditando: otro Tipo I', differential(q, 0x7702))
        shown = sotsh(q, 'fs mrepro', 'sotfs: mrepro', timeout=4)
        check('sotfs ya no contesta', mrepros(shown) == [], shown[-200:])
        check('ni vuelve a escribir el disco', hashlib.sha256(open(PANIC, 'rb').read()).hexdigest() == digest)
        check('y la frontera sigue despues de todo eso', exchange(q, READ_0_2) == READ_OK)
    finally:
        q.close()
    left = sotfs_image.read_db(PANIC)
    check('lo que habia confirmado antes del panico esta entero en el disco', len(left.mrepros()) == 1 and left.gen >= 1 and left.tree_pages, left.gen)


def main():
    os.makedirs(WORK, exist_ok=True)
    try:
        base = populate()
        confirmed = killed_mid_write(base)
        final = reopened_after_kill(base, confirmed)
        bit_flip(final)
        superblock_rollback(base, final)
        old_format_disk()
        engine_panic()
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    failed = [n for n, ok in results if not ok]
    print('sotdb_faults_qemu: %d de %d ok' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
