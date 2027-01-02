#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Estrés de sotWeb (v1.5): el panel bajo maltrato por la red, con la producción mirando el reloj.

`sot_web` es código que lee bytes de desconocidos. tests/webapp_qemu.py comprueba que hace lo que
dice; esto, que aguanta lo que no se espera, y que mientras tanto un slot de producción ni se entera:

  1. miles de pedidos rotos (los buenos, con bytes cambiados, borrados, agregados o cortados), de a
     cuatro a la vez. Ninguno sin el token obtiene estado ni provoca una acción, y todo lo que se
     contesta es una respuesta HTTP entera, con un código de la lista;
  2. cuerpos de acción que no valen, con el token bueno: ninguno llega a la consola como una orden;
  3. descargas largas abandonadas por la mitad, cientos de veces;
  4. conexiones que se abren y no piden nada, sin parar, durante un rato.

Todo el tiempo, otro hilo le lee dos registros al slot 0 cada medio segundo: no puede fallar ni una
vez ni tardar. Al final el panel tiene que seguir andando y no puede haber faltado ningún PD.

Uso: stress_web_qemu.py [pedidos rotos]      (por defecto 3000)
"""
import json
import os
import random
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import webapp_qemu as web
from qemu_harness import SLOW, blank_disk
from smoke_qemu import READ_0_2, exchange
from sotfs_serial import no_pd_faulted

check, until = web.check, web.until
CODES = {200, 202, 400, 401, 404, 405, 409, 413, 414, 431, 503, 505}
ALPHABET = b'\r\n :/?=&-0123456789GETPOSTHhostcontent-lengthtransfer-encodingx-sot-token\t\x00\x7f\xff'


class Prober(threading.Thread):
    """Le pide dos registros al slot 0 cada medio segundo y anota cuánto tardó cada vez."""

    def __init__(self, q):
        super().__init__(daemon=True)
        self.q, self.running, self.asked, self.failed, self.worst = q, True, 0, 0, 0.0

    def run(self):
        while self.running:
            start = time.monotonic()
            try:
                ok = exchange(self.q, [READ_0_2], wait=5.0)[0].startswith('0001000000')
            except OSError:
                ok = False
            took = time.monotonic() - start
            self.asked += 1
            self.failed += not ok
            self.worst = max(self.worst, took)
            time.sleep(0.5)


def broken(rng, seed):
    """Ese pedido con una, dos o tres cosas rotas."""
    m = bytearray(seed)
    for _ in range(rng.randint(1, 3)):
        if len(m) < 3:
            break
        at = rng.randrange(len(m))
        kind = rng.randrange(4)
        if kind == 0:
            m[at] = rng.choice(ALPHABET)
        elif kind == 1:
            del m[at]
        elif kind == 2:
            m.insert(at, rng.choice(ALPHABET))
        else:
            del m[at + 1:]
    return bytes(m)


def shoot(q, data, timeout=3.0):
    """Manda esos bytes y devuelve (código o 0, lo que volvió)."""
    try:
        s = socket.create_connection(('127.0.0.1', q.host_port_web), timeout=5)
    except OSError:
        return 0, b''
    s.settimeout(timeout)
    got = b''
    try:
        s.sendall(data)
        while True:
            piece = s.recv(65536)
            if not piece:
                break
            got += piece
    except OSError:
        pass
    finally:
        s.close()
    if not got.startswith(b'HTTP/1.1 '):
        return 0, got
    return (int(got[9:12]) if got[9:12].isdigit() else -1), got


def whole(answer):
    """Si una respuesta es HTTP entera: cabeceras terminadas y el cuerpo del largo que dice."""
    head, sep, body = answer.partition(b'\r\n\r\n')
    if not sep:
        return False
    for row in head.split(b'\r\n')[1:]:
        if row.lower().startswith(b'content-length:'):
            return int(row.split(b':')[1]) == len(body)
    return False


def flood(q, token, total):
    print('1. %d pedidos rotos, de a cuatro a la vez' % total)
    wrong = 'f' * 24
    seeds = [b'GET / HTTP/1.1\r\nHost: x\r\n\r\n',
             ('GET /api/state?since=7 HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\nAccept: */*\r\n\r\n' % wrong).encode(),
             ('POST /api/action HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\nContent-Length: 28\r\n\r\naccion=atenuar&slot=0&arg=none' % wrong).encode(),
             ('GET /api/bundle HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\n\r\n' % wrong).encode(),
             ('GET /api/caps HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\n\r\n' % token[::-1]).encode()]
    tally, bad, lock = {}, [], threading.Lock()

    def worker(index):
        rng = random.Random(0x50750 + index)
        for _ in range(total // 4):
            seed = rng.choice(seeds)
            data = broken(rng, seed)
            code, answer = shoot(q, data, 2.0)
            with lock:
                tally[code] = tally.get(code, 0) + 1
                if code and (code not in CODES or not whole(answer)):
                    bad.append(('respuesta mal formada', code, data[:80], answer[:80]))
                # Sin el token bueno, de /api no puede salir ni un 200 ni un 202.
                if code in (200, 202) and b'/api/' in data.split(b'\r\n')[0] and token.encode() not in data:
                    bad.append(('/api contesto sin token', code, data[:120], answer[:80]))
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    before = web.state(q, token)
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    check('todo lo que contesto es una respuesta HTTP entera, con un codigo de su lista; y nada de /api sin el token', not bad, bad[:2])
    check('contesto a casi todos (a los que no, les corto o no llego a haber pedido)', sum(v for k, v in tally.items() if k) > total * 0.5, tally)
    print('     codigos: ' + ', '.join('%s x%d' % (k or 'sin respuesta', v) for k, v in sorted(tally.items())))
    after = None
    until(lambda: web.state(q, token) is not None, 30)
    after = web.state(q, token)
    check('el panel sigue atendiendo, y la consola no recibio ninguna orden: mismo perfil, misma atenuacion, ningun pedido atendido de mas',
          after and after['frontera']['perfil'] == before['frontera']['perfil']
          and [s['atenuacion'] for s in after['slots']] == [s['atenuacion'] for s in before['slots']]
          and after['panel']['atendido'] - before['panel']['atendido'] <= after['panel']['sin_token'] // 32 + 2, after and after['panel'])


def bad_actions(q, token, total=400):
    print('2. %d cuerpos de accion que no valen, con el token bueno' % total)
    rng = random.Random(0xacc10)
    letters = 'abcdefghijklmnopqrstuvwxyz0123456789'
    known = ('atenuar', 'perfil', 'reset', 'zwm', 'paquete')
    before = web.state(q, token)['panel']['pedidos']
    codes = {}
    for _ in range(total):
        word = ''.join(rng.choice(letters) for _ in range(rng.randint(1, 14)))
        body = rng.choice(['accion=%s' % word, 'accion=%s&slot=%d' % (word, rng.randrange(10)), 'accion=%s&arg=%s' % (word, word),
                           'accion=zwm&accion=%s' % word, '%s=zwm' % word.upper(), 'accion=atenuar&slot=0&arg=%s' % word, 'accion=perfil&arg=%s' % word,
                           'accion=reset&slot=%s' % word, 'accion==zwm', 'accion=zwm&', '&accion=zwm', 'accion=zwm&x', 'accion=%s%%20' % word])
        if any(body == 'accion=' + k for k in known) or word in ('rw', 'ro', 'none', 'hardening', 'deception') or (body.startswith('accion=reset&slot=') and word.isdigit() and len(word) == 1):
            continue                                    # por azar salió una que vale: no es de esta prueba
        code = web.call(q, 'POST', '/api/action', token, body.encode())[0]
        codes[code] = codes.get(code, 0) + 1
    check('todos se contestan 400', set(codes) == {400}, codes)
    check('y ninguno llego a la consola', web.state(q, token)['panel']['pedidos'] == before, web.state(q, token)['panel'])


def abandoned(q, token):
    print('3. descargas abandonadas por la mitad')
    check('armar un paquete para bajar', web.act(q, token, 'accion=paquete') == 'ok' and until(lambda: web.state(q, token)['panel']['paquete'] == 'listo', 40))
    request = ('GET %%s HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\n\r\n' % token).encode()
    for path, times in ((b'/api/caps', 150), (b'/api/bundle', 60)):
        cut = 0
        for i in range(times):
            try:
                s = socket.create_connection(('127.0.0.1', q.host_port_web), timeout=5)
                s.settimeout(3)
                s.sendall(request % path)
                cut += len(s.recv(700 if i % 3 else 1)) > 0
                s.close()
            except OSError:
                pass
        check('%d veces %s, cortando despues del primer pedazo: casi todas llegaron a empezar' % (times, path.decode()), cut > times * 0.6, cut)
    check('y despues el panel entrega el paquete entero', until(lambda: web.call(q, 'GET', '/api/bundle', token)[0] == 200, 30)
          and len(web.call(q, 'GET', '/api/bundle', token)[2]) == web.state(q, token)['panel']['paquete_bytes'])


def idle_storm(q, token, seconds=15):
    print('4. %d segundos abriendo conexiones que no piden nada' % seconds)
    held, opened, deadline = [], 0, time.time() + seconds
    while time.time() < deadline:
        try:
            held.append(socket.create_connection(('127.0.0.1', q.host_port_web), timeout=1))
            opened += 1
        except OSError:
            pass
        if len(held) > 64:
            held.pop(0).close()
        time.sleep(0.02)
    for s in held:
        s.close()
    check('se abrieron cientos', opened > 100, opened)
    check('y cuando paran, el panel vuelve', until(lambda: web.state(q, token) is not None, 30))


def main():
    total = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    tmp = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'clementina-webstress-%d.img' % os.getpid())
    q = None
    try:
        q = web.boot(blank_disk(tmp))
        q.type('web token\n')
        token = web.token_for(web.mounts_of(q))
        check('el panel abre', until(lambda: web.call(q, 'GET', '/api/state', token)[0] == 200, 15))
        prober = Prober(q)
        prober.start()
        flood(q, token, total)
        bad_actions(q, token)
        abandoned(q, token)
        idle_storm(q, token)
        prober.running = False
        prober.join(10)
        print('el slot 0, mientras tanto: %d pedidos, %d fallas, el mas lento %.2f s' % (prober.asked, prober.failed, prober.worst))
        check('durante todo eso el slot 0 contesto SIEMPRE', prober.asked > 50 and prober.failed == 0, (prober.asked, prober.failed))
        check('y sin demorarse: nunca mas de 2 segundos', prober.worst < 2.0 * SLOW, prober.worst)
        final = web.state(q, token)
        check('al final el panel entrega el estado, entero', final is not None and len(final['slots']) >= 4)
        check('net_stack no descarto ninguna respuesta de un slot por falta de memoria', 'tcp_write fall' not in q.serial())
        check('ningun PD falto', no_pd_faulted(q), q.serial()[-400:])
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        if q:
            q.close()
        if os.path.exists(tmp):
            os.unlink(tmp)
    good = sum(ok for _, ok in web.results)
    print('stress_web_qemu: %d de %d ok' % (good, len(web.results)))
    return 0 if good == len(web.results) else 1


if __name__ == '__main__':
    sys.exit(main())
