#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sotTrace en QEMU (v1.3): de un evento a un paquete forense que se comprueba afuera.

Un arranque con tráfico de verdad y con el operador haciendo cosas: un pedido que pasa, uno que el
contrato rechaza (y su diferencial de Shadow Twin), uno que frena la atenuación, un señuelo, un
cambio de perfil, un slot reiniciado y z_wm roto a propósito. Después:

 - `trace tail`, `trace slot <n>` y `trace status` muestran esos registros, de las cuatro fuentes
   (la frontera, Shadow Twin, z_core y sotsh_orch), numerados sin saltos;
 - `trace export` saca el paquete por el serie y tools/verify_forensic_bundle.py lo da por bueno:
   la firma de sotfs, la cantidad, y la cadena de hashes de punta a punta;
 - el mismo paquete con un byte cambiado, con un registro de menos, con dos cambiados de lugar, o
   comprobado con otra clave, NO vale;
 - en un segundo arranque con el mismo disco lo anterior sigue ahí: las posiciones siguen donde
   habían quedado, y cada arranque tiene su propia cadena, que empieza en 1.

Lo que la prueba no puede ver está en ARCHITECTURE.md, sección 6: sotTrace no demuestra que el
registro sea completo.

Uso: trace_qemu.py
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import board
import verify_forensic_bundle as bundle
from qemu_harness import Qemu, lines_of
from smoke_qemu import BAD_PROTO, READ_0_2, WRITE_100, WRITE_200, exchange
from verify_evidence import read_key

KEY = os.path.join(board.BUILD, 'gen', 'keys', 'sotfs_pk.h')
TOOL = os.path.join(board.ROOT, 'tools', 'verify_forensic_bundle.py')
KIND = {'ACEPTA': 3, 'RECHAZA': 4, 'ATENUA': 5, 'SENUELO': 6, 'PERFIL': 10, 'TIPO-I': 16, 'WM-FALTA': 33, 'SLOT-ARRANCA': 48}

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))
    return bool(cond)


def boot(disk):
    q = Qemu(disk=disk)
    q.wait_serial('mercury_gate: listo', 60, split_ok=True)
    q.wait_serial('sot_trace: listo', 30, split_ok=True)
    q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
    time.sleep(5)
    return q


def said(q, start, command, ending, timeout=20):
    """Escribe un comando en sotsh y devuelve lo que salió por el serie desde entonces."""
    q.type(command + '\n')
    try:
        q.wait_serial(ending, timeout, start=start, split_ok=True)
    except TimeoutError:
        pass
    time.sleep(1.0)
    return q.serial()[start:]


def export(q, command='trace export'):
    """El paquete que saca ese comando: (registros, firma, el texto del serie)."""
    start = len(q.serial())
    text = said(q, start, command, 'sotfs: traza-firma', 40)
    records, seal = bundle.parse(text)
    return records, seal, text


def events(records):
    """(fuente, tipo, slot) de cada registro, leídos del evento crudo."""
    out = []
    for r in records:
        ev = bytes.fromhex(r['ev'])
        out.append((bundle.SOURCES[r['src']], ev[8], r['slot']))
    return out


def first_boot(disk):
    q = boot(disk)
    try:
        print('un arranque con trafico y con el operador haciendo cosas')
        r = exchange(q, [READ_0_2, WRITE_100])
        check('control: el slot 0 atiende', r[0] == '00010000000701030400000001', r)
        check('un pedido fuera de contrato se corta', exchange(q, [BAD_PROTO])[0] == '')
        try:
            q.wait_serial('alerta TIPO-I', 20, split_ok=True)
        except TimeoutError:
            pass
        q.type('mercury attenuate ro\n')
        time.sleep(1.5)
        check('y con el slot en solo lectura una escritura no pasa', exchange(q, [WRITE_200])[0].endswith('8601'))
        q.type('mercury attenuate rw\n')
        time.sleep(1.2)
        q.type('mercury profile deception\n')
        time.sleep(1.5)
        check('en deception el pedido fuera de contrato recibe un señuelo', exchange(q, [BAD_PROTO])[0] == '000400000003018304')
        q.type('mercury profile hardening\n')
        time.sleep(1.5)
        q.type('slot 0 start\n')
        time.sleep(3)
        before = len(q.serial())
        q.key('meta_l', 'f11')
        try:
            q.wait_serial('reiniciado (#1)', 15, start=before, split_ok=True)
        except TimeoutError:
            pass
        time.sleep(2)

        print('lo que ve el operador')
        start = len(q.serial())
        text = said(q, start, 'trace tail 40', 'WM-FALTA')
        shown = lines_of(text, 'sot_trace: #').split('\n')
        numbers = [int(l.split('#')[1].split()[0]) for l in shown if '#' in l]
        check('`trace tail` muestra los ultimos registros, numerados sin saltos', numbers and numbers == list(range(numbers[0], numbers[0] + len(numbers))), numbers)
        for source, kind in (('gate', 'ACEPTA'), ('gate', 'RECHAZA'), ('shadow', 'TIPO-I'), ('gate', 'ATENUA'), ('gate', 'SENUELO'), ('gate', 'PERFIL'),
                             ('orch', 'SLOT-ARRANCA'), ('z_core', 'WM-FALTA')):
            check('  hay un registro %s de %s' % (kind, source), any(' %s %s' % (source, kind) in l for l in shown), shown[-3:])
        check('el pedido rechazado quedo con sus primeros bytes, y el slot reiniciado con su numero',
              any('RECHAZA slot=0' in l and BAD_PROTO in l for l in shown) and any('SLOT-ARRANCA slot=0' in l for l in shown), shown)
        start = len(q.serial())
        text = said(q, start, 'trace slot 0', 'SLOT-ARRANCA')
        of_slot = [l for l in lines_of(text, 'sot_trace: #').split('\n') if '#' in l]
        check('`trace slot 0` muestra solo lo del slot 0: ni el cambio de perfil ni lo de z_core',
              of_slot and all('slot=0' in l for l in of_slot) and not any('WM-FALTA' in l or 'PERFIL' in l for l in of_slot), of_slot)
        start = len(q.serial())
        q.type('trace slot 3\n')
        time.sleep(2)
        check('y de un slot donde no paso nada, nada', 'sot_trace: #' not in q.serial()[start:])

        print('el paquete forense, y su comprobacion fuera del sistema')
        records, seal, text = export(q)
        if not check('`trace export` saca el paquete por el serie: registros y firma', seal is not None and len(records) >= 8, len(records)):
            return None
        public = read_key(KEY)
        bad, facts = bundle.judge(records, seal, public)
        check('el paquete vale: firma de sotfs, cantidad y cadena de punta a punta', not bad and facts['encadenados'] == len(records), bad)
        check('tiene lo que se vio en `trace tail`, en el mismo orden, y todos del montaje 1',
              [r['seq'] for r in records][-len(numbers):] == numbers and records[0]['seq'] == 1 and {r['montaje'] for r in records} == {1},
              [r['seq'] for r in records])
        seen = events(records)
        check('y de las cuatro fuentes', {s for s, _, _ in seen} == {'gate', 'shadow', 'z_core', 'orch'}, seen)
        check('el diferencial de Shadow Twin, el señuelo, el reinicio del slot y la falta de z_wm estan, cada uno con su slot',
              ('shadow', KIND['TIPO-I'], 0) in seen and ('gate', KIND['SENUELO'], 0) in seen and ('orch', KIND['SLOT-ARRANCA'], 0) in seen
              and ('z_core', KIND['WM-FALTA'], -1) in seen, seen)
        check('ni una apertura o cierre de conexion ni una respuesta que salio bien: eso no se guarda',
              not any(kind in (1, 2, 8) for _, kind, _ in seen), seen)
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write(text)
        clean = f.name + '.jsonl'
        run = subprocess.run([sys.executable, TOOL, '--key', KEY, '--jsonl', clean, f.name], capture_output=True, text=True)
        check('tools/verify_forensic_bundle.py lo da por bueno, leyendo el serie tal cual', run.returncode == 0 and 'vale' in run.stdout, run.stdout + run.stderr)
        rows = [json.loads(l) for l in open(clean, encoding='utf-8')]
        payloads = seal[bundle.PAYLOADS]
        check('y deja el paquete limpio: un objeto JSON por renglon (registros, cargas) y la firma al final',
              len(rows) == len(records) + len(payloads) + 1 and 'firma' in rows[-1] and bundle.PAYLOADS not in rows[-1], len(rows))
        check('el pedido que recibio un señuelo esta guardado entero, enlazado con su registro',
              len(payloads) == 1 and payloads[0]['bytes'] == BAD_PROTO and payloads[0]['slot'] == 0 and facts['cargas_con_registro'] == 1, payloads)
        os.unlink(f.name)
        os.unlink(clean)

        print('el mismo paquete, falsificado')
        def broken(change):
            copy = [dict(r) for r in records]
            change(copy)
            return bundle.judge(copy, dict(seal), public)[0]
        def flip(copy):
            ev = bytearray.fromhex(copy[2]['ev'])
            ev[9] ^= 1                                   # el slot de un registro
            copy[2]['ev'] = ev.hex()
        check('un byte cambiado en un evento: no vale', broken(flip))
        check('un registro de menos: no vale', broken(lambda copy: copy.pop(3)))
        check('dos registros cambiados de lugar: no vale', broken(lambda copy: copy.insert(1, copy.pop(2))))
        def relabel(copy):
            copy[1]['fuente'] = 'orch'
        check('el renglon dice otra fuente que el evento: no vale', broken(relabel))
        def rechain(copy):
            # Quien falsifica recalcula la cadena desde el registro que cambió: la cadena cierra, la firma no.
            ev = bytearray.fromhex(copy[2]['ev'])
            ev[9] ^= 1
            copy[2]['ev'] = ev.hex()
            previous = bytes.fromhex(copy[1]['cadena'])
            for r in copy[2:]:
                previous = bundle.chain(previous, r)
                r['cadena'] = previous.hex()
        problems = broken(rechain)
        check('con la cadena recalculada por quien falsifica: la cadena cierra, y la firma lo delata',
              problems and all('cadena' not in p for p in problems) and any('firma' in p for p in problems), problems)
        check('y comprobado con otra clave publica: no vale', bundle.judge(records, seal, bytes([public[0] ^ 1]) + public[1:])[0])
        older = dict(seal, generacion=seal['generacion'] - 1)
        check('tampoco si se le cambia la generacion de sotDB que dice la firma', bundle.judge(records, older, public)[0])

        print('un paquete parcial')
        part, part_seal, _ = export(q, 'trace export 3')
        bad, facts = bundle.judge(part, part_seal, public) if part_seal else (['sin paquete'], {})
        check('`trace export 3` saca los ultimos tres, firmados; la cadena se comprueba desde el primero que trae',
              not bad and len(part) == 3 and part[-1]['pos'] == records[-1]['pos'] and facts['encadenados'] == 2, bad or facts)
        start = len(q.serial())
        text = said(q, start, 'trace status', 'perdidos')
        q.type('fs status\n')
        time.sleep(2)
        return records
    finally:
        q.close()


def second_boot(disk, before):
    q = boot(disk)
    try:
        print('segundo arranque, con el mismo disco')
        exchange(q, [READ_0_2])
        exchange(q, [BAD_PROTO])
        time.sleep(2)
        records, seal, _ = export(q)
        if not check('el paquete de este arranque tambien sale', seal is not None and len(records) > len(before), len(records)):
            return
        bad, facts = bundle.judge(records, seal, read_key(KEY))
        check('y vale: dos arranques, cada uno con su cadena', not bad and facts['arranques'] == 2, bad or facts)
        check('lo del arranque anterior sigue ahi, igual, en las mismas posiciones',
              [(r['pos'], r['ev'], r['cadena']) for r in records[:len(before)]] == [(r['pos'], r['ev'], r['cadena']) for r in before])
        new = records[len(before):]
        check('lo nuevo sigue donde habia quedado, es del montaje 2 y su cadena empieza en 1',
              new[0]['pos'] == before[-1]['pos'] + 1 and {r['montaje'] for r in new} == {2} and new[0]['seq'] == 1, new[0])
        check('la generacion de sotDB que firma avanzo', seal['generacion'] > 0)
        check('ningun PD falto', 'MON|ERROR' not in q.serial().replace('reiniciado', ''))
    finally:
        q.close()


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-trace-')
    disk = os.path.join(tmp, 'sotfs.img')
    try:
        from qemu_harness import blank_disk
        blank_disk(disk)
        before = first_boot(disk)
        if before:
            second_boot(disk, before)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    good = sum(ok for _, ok in results)
    print('trace_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
