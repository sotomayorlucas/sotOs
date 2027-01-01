#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El programa del slot HTTP es un ejecutable Linux común: un servidor de notas
(execution/lucas/guest/http/http_server.c). Se lo corre bajo la emulación de
usuario de QEMU (ABI de Linux real, sin seL4 ni LucAs) y se le habla por TCP
como se le va a hablar en el sotBox.

Sirve para lo mismo que tests/resp_guest_on_linux.py:

  - que el invitado funciona;
  - que TODO lo que contesta está dentro del subconjunto de la frontera: cada
    respuesta se pasa por el modelo del contrato de salida (tests/http_model.py),
    y la de un HEAD no trae Content-Length ni cuerpo. Si no fuera así, el gate
    cortaría la conexión de un cliente legítimo;
  - dejar fijado, contra el binario sin instrumentar, qué hace este legado con
    lo que la frontera rechaza (la línea de base del diferencial de Shadow Twin);
  - que no usa llamadas al sistema fuera de las 17 que atiende LucAs.

La arquitectura es la de SOTOS_ARCH.

uso: tests/http_guest_on_linux.py
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import http_model as m
from dnp3_guest_on_linux import LUCAS_SYSCALLS
from qemu_harness import free_port

ELF = os.path.join(board.BUILD, 'guest', 'http_server.elf')
NOTES, STATUS = b'/api/v1/notes', b'/api/v1/status'
POST = b'POST /api/v1/notes HTTP/1.1\r\nHost: a\r\n'       # el comienzo de un pedido que guarda una nota
EMPTY = b'Content-Length: 0\r\n\r\n'                      # como termina una respuesta sin cuerpo
results = []
replies = []        # (pedido, respuesta) de todo lo que contestó, para medirlo al final


def check(name, cond, detail=''):
    results.append(bool(cond))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail != '' and not cond else ''))


def connect(port):
    for _ in range(100):
        try:
            return socket.create_connection(('127.0.0.1', port), timeout=2)
        except OSError:
            time.sleep(0.05)
    raise SystemExit('el servidor no arranco')


def receive(s, wait=2.0):
    """Una respuesta entera: hasta donde dice el modelo que termina."""
    s.settimeout(wait)
    got = b''
    try:
        while m.frame(got) == 0:
            chunk = s.recv(2048)
            if not chunk:
                break
            got += chunk
    except OSError:             # se acabo el tiempo, o el otro lado corto
        pass
    return got or None


def ask(s, data, head=False):
    s.sendall(data)
    got = receive(s)
    if got is not None:
        replies.append((data, got, head))
    return got


def request(method, target, body=None, extra=b''):
    length = b'' if body is None else b'Content-Length: %d\r\n' % len(body)
    return b'%s %s HTTP/1.1\r\nHost: planta\r\n%s%s\r\n%s' % (method, target, extra, length, body or b'')


def get(s, target):
    return ask(s, request(b'GET', target))


def code(reply):
    return int(reply[9:12]) if reply and reply.startswith(b'HTTP/1.1 ') else None


def body(reply):
    return reply.split(b'\r\n\r\n', 1)[1] if reply and b'\r\n\r\n' in reply else None


def talk(port):
    s = connect(port)
    print('las rutas')
    got = get(s, b'/')
    check('GET / es una pagina',
          code(got) == 200 and b'Content-Type: text/html\r\n' in got and body(got).startswith(b'<h1>'), got)
    got = get(s, STATUS)
    check('GET /api/v1/status es JSON con un contador',
          code(got) == 200 and body(got) == b'{"status":"ok","requests":2,"note_bytes":0}', got)
    check('y el contador avanza', body(get(s, STATUS)) == b'{"status":"ok","requests":3,"note_bytes":0}')
    check('sin nota, GET /api/v1/notes es un cuerpo vacio', get(s, NOTES).endswith(EMPTY))
    got = ask(s, request(b'POST', NOTES, b'valvula 3 cerrada'))
    check('POST /api/v1/notes guarda la nota', code(got) == 201 and body(got) == b'{"saved":17}', got)
    got = get(s, NOTES)
    check('GET /api/v1/notes la devuelve', code(got) == 200 and body(got) == b'valvula 3 cerrada', got)
    check('lo que sigue a un "?" no cambia la ruta', body(get(s, NOTES + b'?x=1')) == b'valvula 3 cerrada')
    got = ask(s, request(b'PUT', NOTES, bytes(range(200))))
    check('PUT la reemplaza, con bytes que no son texto',
          code(got) == 200 and body(get(s, NOTES)) == bytes(range(200)), got)
    check('una nota de 201 bytes no entra: 413', code(ask(s, request(b'POST', NOTES, b'x' * 201))) == 413)
    check('y la anterior sigue', body(get(s, NOTES)) == bytes(range(200)))
    check('DELETE la borra', code(ask(s, request(b'DELETE', NOTES))) == 200 and get(s, NOTES).endswith(EMPTY))

    print('HEAD, 404 y 405')
    for target in (b'/', STATUS, NOTES, b'/nada'):
        got = ask(s, request(b'HEAD', target), head=True)
        want = 404 if target == b'/nada' else 200
        check('HEAD %s: las cabeceras, sin cuerpo ni Content-Length' % target.decode(),
              code(got) == want and body(got) == b'' and b'content-length' not in got.lower(), got)
    check('un destino que no existe: 404',
          code(get(s, b'/nada')) == 404 and code(ask(s, request(b'POST', b'/nada', b'x'))) == 404)
    got = ask(s, request(b'PATCH', NOTES, b'x'))
    check('PATCH a la nota: 405, con la lista de los que si',
          code(got) == 405 and b'\r\nAllow: GET, HEAD, POST, PUT, DELETE\r\n' in got, got)
    got = ask(s, request(b'POST', STATUS, b'x'))
    check('POST a una ruta que solo se lee: 405', code(got) == 405 and b'\r\nAllow: GET, HEAD\r\n' in got, got)
    check('DELETE a la pagina: 405', code(ask(s, request(b'DELETE', b'/'))) == 405)

    parts = request(b'POST', NOTES, b'en tres partes')
    s.sendall(parts[:30])
    time.sleep(0.1)
    s.sendall(parts[30:-4])
    time.sleep(0.1)
    check('un pedido partido en tres se junta',
          code(ask(s, parts[-4:])) == 201 and body(get(s, NOTES)) == b'en tres partes')
    s.close()

    print('la linea de base del diferencial: lo que la frontera rechaza y este legado atiende')
    baseline = (
        ('HTTP/1.0', b'GET / HTTP/1.0\r\nHost: a\r\n\r\n', m.E_VERSION),
        ('sin Host', b'GET / HTTP/1.1\r\n\r\n', m.E_HOST),
        ('fines de linea de un solo LF', b'GET / HTTP/1.1\nHost: a\n\n', m.E_END),
        ('el metodo en minusculas', b'get / HTTP/1.1\r\nHost: a\r\n\r\n', None),
        ('dos espacios entre el metodo y el destino', b'GET  / HTTP/1.1\r\nHost: a\r\n\r\n', m.E_TARGET),
        ('Content-Length con signo', POST + b'Content-Length: +2\r\n\r\nok', m.E_LENGTH),
        ('Content-Length con ceros a la izquierda', POST + b'Content-Length: 002\r\n\r\nok', m.E_LENGTH),
        ('Content-Length repetido', POST + b'Content-Length: 2\r\nContent-Length: 2\r\n\r\nok', m.E_LENGTH),
        ('un espacio antes de los dos puntos', b'GET / HTTP/1.1\r\nHost : a\r\n\r\n', m.E_HEADER),
        ('una cabecera plegada', b'GET / HTTP/1.1\r\nHost: a\r\nX-A: b\r\n c\r\n\r\n', m.E_FOLD),
        ('un cuerpo en un GET', b'GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok', None),
    )
    for name, data, reason in baseline:
        s = connect(port)
        got = ask(s, data)
        verdict = m.verdict('Q', data)
        rejected = verdict.startswith('WIRE %d ' % reason) if reason else verdict.startswith('COMIC ')
        check('%s: la frontera lo rechaza y el legado contesta %s' % (name, code(got)),
              rejected and code(got) in (200, 201), (verdict, got))
        s.close()
    s = connect(port)
    two = request(b'GET', b'/') + request(b'GET', NOTES)
    s.sendall(two)
    first, second = receive(s), receive(s)
    check('dos pedidos encadenados en un envio: el legado contesta los dos (la frontera, de a uno)',
          code(first) == 200 and (code(second) == 200 or second is None and first.count(b'HTTP/1.1 200 OK') == 2), (first, second))
    s.close()
    s = connect(port)
    chunked = POST + b'Transfer-Encoding: chunked\r\n\r\n'
    got = ask(s, chunked + b'2\r\nok\r\n0\r\n\r\n')
    check('Transfer-Encoding: el legado no lo entiende y lee el cuerpo como otro pedido; la frontera no lo deja llegar',
          m.verdict('Q', chunked).startswith('WIRE %d ' % m.E_TRANSFER) and code(got) == 201
          and body(got) == b'{"saved":0}', got)
    s.close()

    print('y lo que rechazan los dos')
    s = connect(port)
    check('una linea que no es un pedido: 400 y corta', code(ask(s, b'\r\n\r\n')) == 400 and receive(s, 0.5) is None)
    s.close()
    s = connect(port)
    check('un pedido que no entra en su memoria (1023 bytes sin fin de cabeceras): 413 y corta',
          code(ask(s, b'GET /' + b'a' * 1018)) == 413)
    s.close()
    for _ in range(200):
        s = connect(port)
        if code(ask(s, request(b'GET', b'/'))) != 200:
            break
        s.close()
    else:
        s = connect(port)
    check('doscientas conexiones despues sigue atendiendo', code(ask(s, request(b'GET', b'/'))) == 200)
    s.close()


def within_the_boundary():
    """Todo lo que contestó, contra el modelo del contrato de salida de la frontera."""
    outside = []
    for asked, got, head in replies:
        verdict = m.verdict('R', got)
        sized = b'\r\ncontent-length:' in got.lower()
        if not verdict.startswith('OK ') or len(got) > m.MSG_MAX or sized == head:
            outside.append((asked[:40], verdict, len(got)))
    check('las %d respuestas pasan el contrato de salida, miden a lo sumo %d bytes (la mas larga, %d) '
          'y solo la de un HEAD va sin Content-Length' % (len(replies), m.MSG_MAX, max(len(g) for _, g, _ in replies)),
          replies and not outside, outside[:3])


def main():
    qemu = board.qemu_user()
    if not qemu:
        print('falta %s' % board.get('QEMU_USER'))
        return 77
    port = free_port()
    with tempfile.NamedTemporaryFile('r', suffix='.strace') as trace:
        p = subprocess.Popen([qemu, '-strace', '-D', trace.name, ELF, str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            talk(port)
        finally:
            p.kill()
            p.wait()
        used = set(re.findall(r'^\d+ (\w+)\(', trace.read(), re.M))
    within_the_boundary()
    check('ninguna llamada al sistema fuera de las 17 de LucAs (usa %s)' % ', '.join(sorted(used)), used and used <= LUCAS_SYSCALLS,
          sorted(used - LUCAS_SYSCALLS))
    print('http_guest_on_linux: %d de %d ok' % (sum(results), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
