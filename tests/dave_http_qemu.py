#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Un servicio de Windows de verdad detrás de la frontera (v1.4): httpd.exe en el slot 6.

httpd.exe (execution/dave/guest/httpd.rs) es un ejecutable PE32+ ARM64 de consola: un servidor de
notas HTTP. Corre sobre dAVE, que le atiende 27 funciones de Windows y ninguna más. Esta prueba
habla con él por la red, a través de mercury_gate, y comprueba lo que v1.4 le agregó a dAVE:

 - el cargador: la nota arranca diciendo "sin novedad" (datos inicializados de `.data`), y las rutas
   contestan (una tabla con direcciones absolutas en `.rdata`, que pasó por las reubicaciones porque
   la imagen no se carga donde el archivo prefiere);
 - argumentos y entorno: la página lleva el nombre de `--name`, y el estado, el slot de `SOTOS_SLOT`;
 - la frontera: HTTP estricto, y `mercury attenuate slot6 ro` en vivo (405 a lo que escribe);
 - Shadow Twin: un pedido que el contrato rechaza y el programa, que lee con tolerancia, atendería,
   da un diferencial Tipo I en su gemelo (otro dAVE con el mismo ejecutable), y queda en sotTrace;
 - detener y arrancar el slot lo deja como recién cargado; los otros slots no se enteran.

Solo donde la placa tiene dAVE.

Uso: dave_http_qemu.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import http_qemu as web
from qemu_harness import SLOW, Qemu, lines_of
from smoke_qemu import READ_0_2, exchange

results = []
HOST = web.HOST


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail)[:300] + ']') if detail != '' and not cond else ''))
    return bool(cond)


def until(condition, timeout=20.0):
    deadline = time.time() + timeout * SLOW
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.5)
    return False


def note(q, c):
    r = c.ask(web.get(b'/api/v1/notes'))
    return r[2] if r else None


def main():
    if not board.has_dave():
        print('dave_http_qemu: %s no tiene dAVE: no hay donde correr un programa de Windows' % board.BOARD)
        return 77
    q = Qemu()
    port = q.host_port6
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
        time.sleep(6)
        boot = lines_of(q.serial().replace('\r', ''), 'mercury_shadow: ')      # el serie lo comparten todos
        check('el oraculo de Shadow Twin cargo los cuatro contratos', 'oraculo cargado' in boot and 'rechazo el contenedor' not in boot, boot[-200:])

        print('el programa, cargado')
        c = web.Client(q, port)
        check('la nota arranca diciendo "sin novedad": los datos inicializados del ejecutable estan en su lugar', note(q, c) == b'sin novedad', note(q, c))
        r = c.ask(web.get(b'/'))
        check('la pagina lleva el nombre que recibio por argumento (--name planta)', r and r[0] == 200 and r[2] == b'<h1>Notas de planta</h1>', r)
        r = c.ask(web.get(b'/api/v1/status'))
        check('el estado dice su numero de proceso y el slot que leyo del entorno (SOTOS_SLOT=6)',
              r and r[0] == 200 and b'"pid":4' in r[2] and b'"slot":"6"' in r[2] and b'"note_bytes":11' in r[2], r)
        r = c.ask(web.with_body(b'POST', b'/api/v1/notes', b'valvula 3 abierta'))
        check('POST guarda la nota', r and r[0] == 201 and r[2] == b'{"saved":17}' and note(q, c) == b'valvula 3 abierta', r)
        r = c.ask(b'HEAD /api/v1/notes HTTP/1.1\r\n' + HOST + b'\r\n', head=True)
        check('HEAD: las cabeceras, sin cuerpo y sin Content-Length', r and r[0] == 200 and 'content-length' not in r[1] and not c.pending, r)
        r = c.ask(web.with_body(b'PUT', b'/api/v1/notes', b'valvula 3 cerrada'))
        check('PUT la reemplaza', r and r[0] == 200 and note(q, c) == b'valvula 3 cerrada', r)
        r = c.ask(b'DELETE /api/v1/notes HTTP/1.1\r\n' + HOST + b'\r\n')
        check('DELETE la borra', r and r[0] == 200 and note(q, c) == b'', r)
        r = c.ask(web.get(b'/no-existe'))
        check('lo que no esta en su tabla de rutas: 404', r and r[0] == 404, r)
        r = c.ask(web.with_body(b'POST', b'/', b'x'))
        check('y un metodo que esa ruta no tiene: 405, con su Allow', r and r[0] == 405 and r[1].get('allow') == 'GET, HEAD', r)
        c.ask(web.with_body(b'PUT', b'/api/v1/notes', b'tanque 1 al 40'))

        print('la frontera: solo lectura en vivo')
        q.type('mercury attenuate slot6 ro\n')
        time.sleep(1.5)
        check('con la conexion abierta, un GET sigue pasando', note(q, c) == b'tanque 1 al 40')
        r = c.ask(web.with_body(b'POST', b'/api/v1/notes', b'ROTO'))
        check('y un POST lo contesta la frontera: 405, y no llega al programa', r and r[0] == 405 and r[1].get('allow') == 'GET, HEAD' and note(q, c) == b'tanque 1 al 40', r)
        q.type('mercury attenuate slot6 rw\n')
        time.sleep(1.5)
        c.close()

        print('Shadow Twin: lo que la frontera rechaza y el programa atenderia')
        alerts = q.serial().count('alerta TIPO-I')
        r, cut = web.one(q, b'GET /api/v1/notes HTTP/1.1\r\n\r\n', port, timeout=4.0)
        check('un pedido sin Host: la frontera lo corta', r is None and cut, r)
        check('su gemelo (otro dAVE, con el mismo ejecutable) lo habria atendido: diferencial Tipo I en el slot 6',
              until(lambda: q.serial().count('alerta TIPO-I') > alerts and 'slot6' in q.serial()[q.serial().rfind('alerta TIPO-I'):][:80], 25),
              q.serial()[-200:])
        alerts = q.serial().count('alerta TIPO-I')
        r, cut = web.one(q, b'GET /api/v1/notes HTTP/1.0\r\n' + HOST + b'\r\n', port, timeout=4.0)
        check('y otro con HTTP/1.0: tambien cortado, tambien Tipo I', r is None and cut and until(lambda: q.serial().count('alerta TIPO-I') > alerts, 25))
        alerts = q.serial().count('alerta TIPO-')
        c = web.Client(q, port)
        check('un pedido dentro del contrato no da ninguna alerta, y el programa de verdad conserva su nota',
              note(q, c) == b'tanque 1 al 40' and not until(lambda: q.serial().count('alerta TIPO-') > alerts, 6))
        c.close()
        start = len(q.serial())
        q.type('trace slot 6\n')
        kept = lambda: lines_of(q.serial()[start:].replace('\r', ''), 'sot_trace: #')
        check('en sotTrace quedaron los rechazos de la frontera y los diferenciales de Shadow Twin, a nombre del slot 6',
              until(lambda: 'gate RECHAZA slot=6' in kept() and 'shadow TIPO-I slot=6' in kept(), 15), kept()[-400:])

        print('detener y arrancar')
        q.type('slot 6 stop\n')
        time.sleep(2)
        r, cut = web.one(q, web.get(b'/'), port, timeout=4.0)
        check('detenido, no contesta', r is None, r)
        q.type('slot 6 start\n')
        time.sleep(3)
        c = web.Client(q, port)
        check('arrancado de nuevo es el programa recien cargado: la nota vuelve a decir "sin novedad"', until(lambda: note(q, c) == b'sin novedad', 10))
        c.close()

        print('los vecinos')
        check('el slot 0 (Modbus) atiende', exchange(q, [READ_0_2])[0].startswith('0001000000070103'))
        r, _ = web.one(q, web.get(b'/'))
        check('el slot 5 (el mismo servicio, sobre LucAs) atiende lo suyo, con su propia nota', r and r[0] == 200 and b'Notas de planta' in r[2], r)
        check('el otro programa de Windows (slot 4) tambien', exchange(q, [READ_0_2], slot=4)[0] != '')
        check('ningun PD falto', 'MON|ERROR' not in q.serial())
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        q.close()
    good = sum(ok for _, ok in results)
    print('dave_http_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
