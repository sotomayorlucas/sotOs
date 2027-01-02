#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Evidencia firmada que sale de la máquina, y programas firmados que entran por sotDB.

  1. Con el disco en blanco, dos diferenciales de Shadow Twin quedan en sotDB.
     `fs export` los saca como paquetes firmados y numerados; los comprueba
     tools/verify_evidence.py, que no comparte código con sotfs. Un byte cambiado
     o una clave que no es la de sotfs, y no valen.
  2. Con la máquina apagada se guardan imágenes de programas en ese disco
     (tools/sotfs_put.c): una firmada para el slot 3, la misma con un byte
     cambiado, y otras. Al volver, el slot 3 corre la suya; las demás no, y el
     programa que estaba corriendo ni se entera. Donde hay dAVE, lo mismo con el
     programa de Windows del slot 4.
  3. Se le devuelve al sistema el disco de antes. sotDB lo abre sin ver nada raro,
     porque está entero; el próximo paquete repite un número, y el que verifica
     afuera lo dice: RETROCESO. Es para lo que sirve el contador.

Lo que NO prueba: que alguien que tenga la semilla no pueda firmar (puede), ni
que se note una imagen de programa vieja pero bien firmada (no se nota: sot/image.h).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import resp_frames as resp
import sotfs_image
from qemu_harness import blank_disk
from sotfs_serial import bad_request, boot, exchange, no_pd_faulted, said, sotsh

WORK = os.path.join(board.BUILD, 'test')
DISK, OLD_DISK = os.path.join(WORK, 'evidence.img'), os.path.join(WORK, 'evidence_old.img')
SEEN = os.path.join(WORK, 'evidence_seen.json')
VERIFIER = os.path.join(board.ROOT, 'tools', 'verify_evidence.py')
KEYS = os.path.join(board.BUILD, 'gen', 'keys')
IMAGES = os.path.join(board.BUILD, 'images')
GET_VERSION = resp.request('GET', 'version').hex()
V1, V2 = b'$-1\r\n'.hex(), b'$1\r\n2\r\n'.hex()
GAUGE_READ, GAUGE_V1, GAUGE_V2 = '000100000006010300000001', '00010000000501030203e8', '00010000000501030207d0'

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def verify(data, key='sotfs_pk.h', seen=None):
    """(código de salida, lo que dijo) del verificador sobre esos bytes, por un archivo."""
    path = os.path.join(WORK, 'evidence_in')
    with open(path, 'wb') as f:
        f.write(data)
    cmd = [sys.executable, VERIFIER, '--key', os.path.join(KEYS, key)] + (['--seen', seen] if seen else []) + [path]
    done = subprocess.run(cmd, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def export(q, nth, number):
    """Pide un paquete y devuelve lo que salió por el serie hasta su último renglón."""
    start = len(q.serial())
    q.type('fs export %d\n' % nth)
    deadline = time.time() + 25
    while time.time() < deadline:
        text = q.serial()[start:]
        lines = [line for line in text.splitlines() if 'sotfs: paquete %d ' % number in line]
        if lines and len(lines) == int(lines[0].split('/')[1].split()[0]) and text.endswith('\n'):
            return text.encode()
        time.sleep(0.3)
    return q.serial()[start:].encode()


def differentials(q, *tids):
    for tid in tids:
        exchange(q, bad_request(tid))
        time.sleep(1.5)
    time.sleep(2)


def first_boot():
    print('1. evidencia que sale: paquetes numerados y firmados')
    q = boot(DISK)
    try:
        differentials(q, 0x0a5a, 0x0b5b)
        one = export(q, 2, 1)
        rc, text = verify(one, seen=SEEN)
        check('`fs export` saca un .mrepro firmado, y el verificador lo acepta', rc == 0 and 'vale: paquete 1: mrepro 1 de 2' in text, text)
        check('adentro esta la entrada que lo provoco, tal cual', bad_request(0x0a5a) in text, text)
        with open(SEEN, encoding='utf-8') as f:
            check('sin ninguno anterior, el verificador avisa que no puede hablar de retrocesos', 'aviso' in text and json.load(f)['counter'] == 1)
        shutil.copy(DISK, OLD_DISK)                 # el disco de despues del paquete 1
        two = export(q, 1, 2)
        rc, text = verify(two, seen=SEEN)
        check('el segundo sigue la cadena del primero', rc == 0 and 'vale: paquete 2: mrepro 2 de 2' in text and 'aviso' not in text, text)
        rc, text = verify(one + two)
        check('los dos juntos, de un registro del serie, tambien valen', rc == 0 and '2 paquetes, 0 no valen' in text, text)
        check('con otra clave no valen', verify(two, 'images_pk.h')[0] == 1)
        at = two.index(b' 2/') + 12
        changed = two[:at] + (b'A' if two[at:at + 1] != b'A' else b'B') + two[at + 1:]
        rc, text = verify(changed)
        check('con un caracter cambiado, tampoco', rc == 1 and 'NO VALE' in text, text)
        check('ningun PD falto', no_pd_faulted(q))
    finally:
        q.close()


def flipped(path, at):
    """Una copia de ese archivo con un bit cambiado."""
    with open(path, 'rb') as f:
        raw = bytearray(f.read())
    raw[at] ^= 0x10
    out = os.path.join(WORK, 'image_%d' % (at % 1000))
    with open(out, 'wb') as f:
        f.write(raw)
    return out


def rehashed(path):
    """La misma imagen con el programa cambiado y su SHA-256 puesto al día: lo que haría quien
    puede escribir el disco y no tiene la clave."""
    with open(path, 'rb') as f:
        raw = bytearray(f.read())
    raw[-1] ^= 1
    raw[24:56] = hashlib.sha256(raw[120:]).digest()
    out = os.path.join(WORK, 'image_rehashed')
    with open(out, 'wb') as f:
        f.write(raw)
    return out


MARK = hashlib.sha256(b'danada').digest() * 32       # 1024 bytes que no estan en ningun otro lado


def marked():
    """Otra imagen bien firmada para el slot 3, con una marca al final del programa (que el cargador
    no mira): permite encontrar sus bytes, y solo los suyos, en el disco. El relleno que le sigue
    es para que ningún otro blob comparta página con ella: una página dañada se lleva todo lo que
    guarda."""
    program, out = os.path.join(WORK, 'image_marked.elf'), os.path.join(WORK, 'image_marked')
    with open(os.path.join(board.BUILD, 'guest', 'kv_server_v2.elf'), 'rb') as f, open(program, 'wb') as g:
        g.write(f.read() + 2 * MARK + bytes(8 * 1024))
    subprocess.run([os.path.join(board.BUILD, 'host', 'sotimg'), '3', '3', program, out], check=True)
    return out


def damage_on_disk():
    """Un bit cambiado en cada lugar del disco donde esta la marca, por debajo de sotfs."""
    with open(DISK, 'r+b') as f:
        data = f.read()
        at, places = data.find(MARK[:64]), 0
        while at >= 0:
            f.seek(at + 7)
            f.write(bytes([data[at + 7] ^ 4]))
            places, at = places + 1, data.find(MARK[:64], at + 1)
    return places


def put(name, path):
    done = subprocess.run([os.path.join(board.BUILD, 'host', 'sotfs_put'), DISK, name, path], capture_output=True, text=True)
    return done.returncode == 0, done.stdout + done.stderr


def provision():
    kv = os.path.join(IMAGES, 'kv2.img')
    done = [put('kv2', kv), put('tocada', flipped(kv, 5000)), put('reescrita', rehashed(kv)), put('no-es', os.path.join(KEYS, 'sotfs_pk.h')),
            put('danada', marked())]
    if board.has_dave():
        done.append(put('gauge2', os.path.join(IMAGES, 'gauge2.img')))
    check('con la maquina apagada, %d blobs entran a sotDB con la herramienta del host' % len(done), all(ok for ok, _ in done), done)
    db = sotfs_image.read_db(DISK)
    check('y el lector independiente encuentra el arbol entero', db is not None)
    check('le cambio un bit a la imagen `danada` en el disco', damage_on_disk() > 0)


def load(q, slot, name, expect):
    """`slot <n> load <blob>`: lo que dijo el slot por el serie, o None."""
    import re
    start = len(q.serial())
    pattern = re.compile('slot%d: imagen de sotDB %s' % (slot, expect))
    q.type('slot %d load %s\n' % (slot, name))
    m = said(q, pattern, timeout=15 if expect else 6, start=start)
    if m is None and expect:
        # sotsh toma de a un pedido: si todavía esperaba la respuesta del anterior, lo tipeado se pierde
        # (ARCHITECTURE.md, sección 6). Se vuelve a pedir una vez; cargar dos veces no cambia el resultado.
        q.type('slot %d load %s\n' % (slot, name))
        m = said(q, pattern, timeout=20, start=start)
    return m


def second_boot():
    print('2. programas que entran: el slot 3 carga el suyo desde sotDB')
    provision()
    q = boot(DISK)
    try:
        ask = lambda request, port: exchange(q, request, port=port)
        check('al arrancar corre el programa del sistema', ask(GET_VERSION, q.host_port3) == V1)
        ask(resp.request('SET', 'marca', 'sigue').hex(), q.host_port3)
        check('una imagen con un byte cambiado se rechaza', load(q, 3, 'tocada', 'rechazada: el SHA-256'))
        check('con el SHA-256 puesto al dia tambien: la firma no vale', load(q, 3, 'reescrita', 'rechazada: la firma'))
        check('un blob que no es una imagen, tambien', load(q, 3, 'no-es', 'rechazada: eso no es'))
        if board.has_dave():
            check('y una bien firmada, pero para otro slot', load(q, 3, 'gauge2', 'rechazada: esa imagen se firmo para otro slot'))
        start = len(q.serial())
        q.type('slot 3 load danada\n')
        time.sleep(6)
        check('si a una pagina de la imagen le cambiaron un bit en el disco, sotfs no la entrega y el slot no la llega a juzgar',
              'slot3: imagen' not in q.serial()[start:], q.serial()[start:])
        check('en todo ese rato el programa que corria no se toco',
              ask(resp.request('GET', 'marca').hex(), q.host_port3) == b'$5\r\nsigue\r\n'.hex())
        check('la firmada para este slot vale', load(q, 3, 'kv2', 'version 2, firma y SHA-256 verificados'))
        check('y es la que corre: el almacen arranca de cero, con su clave de mas', ask(GET_VERSION, q.host_port3) == V2)
        q.type('slot 3 start\n')
        time.sleep(1.5)
        check('al reiniciar el slot sigue siendo esa', ask(GET_VERSION, q.host_port3) == V2)
        q.type('slot 3 load builtin\n')
        time.sleep(1.5)
        check('y se puede volver a la del sistema', ask(GET_VERSION, q.host_port3) == V1)
        if board.has_dave():
            check('el programa de Windows del slot 4: corre el del sistema', ask(GAUGE_READ, q.host_port4) == GAUGE_V1)
            check('se carga el otro', load(q, 4, 'gauge2', 'version 2, firma y SHA-256 verificados'))
            check('y corre: sus registros empiezan en 2000', ask(GAUGE_READ, q.host_port4) == GAUGE_V2)
        else:
            board.omitted('cargar desde sotDB el programa de Windows del slot 4', 'no hay Windows para esta arquitectura')
        check('ningun PD falto', no_pd_faulted(q))
    finally:
        q.close()


def rolled_back_boot():
    print('3. el disco de antes: el sistema no lo nota, el que verifica si')
    q = boot(OLD_DISK)
    try:
        check('sotfs monta el disco viejo sin objeciones: esta entero', 'CORRUPTA' not in q.serial())
        differentials(q, 0x0c5c)
        again = export(q, 1, 2)
        rc, text = verify(again)
        check('el paquete que saca esta bien firmado', rc == 0 and 'vale: paquete 2' in text, text)
        rc, text = verify(again, seen=SEEN)
        check('pero repite un numero que el verificador ya vio: RETROCESO', rc == 1 and 'RETROCESO' in text, text)
        rc, text = verify(export(q, 1, 3), seen=SEEN)
        check('y si el numero ya paso, la cadena no es la que se vio: RETROCESO', rc == 1 and 'RETROCESO' in text, text)
    finally:
        q.close()


def main():
    os.makedirs(WORK, exist_ok=True)
    if os.path.exists(SEEN):
        os.remove(SEEN)
    blank_disk(DISK)
    try:
        first_boot()
        second_boot()
        rolled_back_boot()
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    good = sum(ok for _, ok in results)
    print('evidence_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
