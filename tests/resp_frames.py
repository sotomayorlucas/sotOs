#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Mensajes RESP2 para las pruebas: otra lectura del formato, en Python.

No importa nada del sistema. Arma pedidos y respuestas, y los lee, a partir de
la especificación publicada de RESP. Las pruebas comparan lo que sale de acá con
lo que hacen mercury/resp/resp_wire.c (el gate y Shadow Twin) y el servidor sobre
hiredis (el legado). Lo escribió el mismo autor que el código que prueba.
"""
OPS = {b'PING': 1, b'GET': 2, b'EXISTS': 3, b'STRLEN': 4, b'SET': 16, b'DEL': 17, b'INCR': 18}


def as_bytes(x):
    return x if isinstance(x, bytes) else str(x).encode()


def bulk(x):
    x = as_bytes(x)
    return b'$%d\r\n%s\r\n' % (len(x), x)


def request(*parts):
    """Un comando como lo manda un cliente de Redis: un arreglo de cadenas con largo."""
    return b'*%d\r\n' % len(parts) + b''.join(bulk(p) for p in parts)


def text(s):
    return b'+' + as_bytes(s) + b'\r\n'


def error(s):
    return b'-' + as_bytes(s) + b'\r\n'


def integer(v):
    return b':%d\r\n' % v


NIL = b'$-1\r\n'
OK, PONG = text('OK'), text('PONG')

if __name__ == '__main__':
    assert request('SET', 'clave', 'valor') == b'*3\r\n$3\r\nSET\r\n$5\r\nclave\r\n$5\r\nvalor\r\n'
    print('resp_frames: ok')
