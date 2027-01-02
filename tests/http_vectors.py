#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Corpus de mensajes HTTP con el veredicto que les corresponde, para tests/host/http_wire_test.c.

Cada línea es `sentido tamaño esperado mensaje`:
    sentido   Q (pedido) o R (respuesta); en minúscula, se juzga aunque no se pueda delimitar
    tamaño    lo que tiene que decir la delimitación: el largo, 0 (falta) o -1 (no se puede)
    esperado  OK <registro>            la etapa a mano y el contrato la aceptan, y este es el registro
              WIRE <motivo> <offset>   la rechaza mercury/http/http_wire.c, por eso y ahí
              COMIC <estado> <offset>  pasa esa etapa y la rechaza el contrato generado
              -                        no se juzga: no se delimitó entera
    mensaje   hexadecimal

El veredicto sale del modelo de tests/http_model.py. Tres partes:
  1. casos elegidos, uno por lo menos por cada regla del subconjunto, con el motivo escrito acá a
     mano: si el modelo no dice eso mismo, este generador falla y no hay corpus;
  2. los bordes de cada límite (292 bytes, 96 de destino, 8 cabeceras, 200 y 240 de cuerpo);
  3. un barrido: mensajes válidos con un byte cambiado, sacado o agregado, en cada posición.
El generador es determinista.
"""
import random
import sys

import http_model as m

HOST = b'Host: planta.local'


def request(method, target, *headers, body=b'', version=b'HTTP/1.1'):
    lines = [method + b' ' + target + b' ' + version] + list(headers)
    return b'\r\n'.join(lines) + b'\r\n\r\n' + body


def response(code, reason, *headers, body=b''):
    return b'\r\n'.join([b'HTTP/1.1 ' + code + b' ' + reason] + list(headers)) + b'\r\n\r\n' + body


def length(n):
    return b'Content-Length: %d' % n


def padded(total):
    """Un pedido bien formado de exactamente `total` bytes: lo que varía es el valor de una cabecera."""
    base = request(b'POST', b'/', HOST, b'X-Pad: ', length(100), body=b'b' * 100)
    return request(b'POST', b'/', HOST, b'X-Pad: ' + b'p' * (total - len(base)), length(100), body=b'b' * 100)


POST = request(b'POST', b'/api/v1/notes', HOST, b'Content-Type: text/plain', length(4), body=b'hola')
GOOD_REQUESTS = [
    request(b'GET', b'/', HOST),
    request(b'GET', b'/api/v1/status?verbose=1', HOST, b'Accept: application/json', b'User-Agent: curl/8.5.0'),
    request(b'HEAD', b'/api/v1/status', b'host: planta'),
    request(b'GET', b'/', HOST, length(0)),
    POST,
    request(b'PUT', b'/api/v1/notes', b'HOST:\tplanta \t', b'content-length:  7 ', body=b'\x00\xff\r\n\r\n!'),
    request(b'DELETE', b'/api/v1/notes', HOST, b'X-Empty:', b'X-Token: !#$%&\'*+-.^_`|~'),
    request(b'PATCH', b'/a', HOST, length(1), body=b'x'),
]
GOOD_RESPONSES = [
    response(b'200', b'OK', b'Content-Type: text/plain', length(2), body=b'ok'),
    response(b'404', b'Not Found', b'Server: nginx', length(0)),
    response(b'200', b'OK', b'Server: nginx'),                      # sin Content-Length: la de un HEAD
    response(b'201', b'', length(3), body=b'\x00\r\n'),
    response(b'401', b'Unauthorized', b'WWW-Authenticate: Basic realm="admin"', length(0)),
    response(b'599', b'\tRaro pero valido ', length(1), body=b'z'),
]

# (nombre, sentido, mensaje, quién rechaza, motivo): el motivo escrito a mano, para cada regla.
CHOSEN = [
    ('contrabando: Content-Length y despues Transfer-Encoding', 'Q',
     request(b'POST', b'/', HOST, length(4), b'Transfer-Encoding: chunked', body=b'hola'), 'WIRE', m.E_TE_AND_CL),
    ('contrabando: Transfer-Encoding y despues Content-Length', 'Q',
     request(b'POST', b'/', HOST, b'Transfer-Encoding: chunked', length(4), body=b'hola'), 'WIRE', m.E_TE_AND_CL),
    ('Transfer-Encoding solo', 'Q', request(b'POST', b'/', HOST, b'Transfer-Encoding: chunked'), 'WIRE', m.E_TRANSFER),
    ('Transfer-Encoding: identity, que seria inocuo, tampoco', 'Q',
     request(b'GET', b'/', HOST, b'transfer-encoding: identity'), 'WIRE', m.E_TRANSFER),
    ('dos Content-Length iguales', 'Q', request(b'POST', b'/', HOST, length(4), length(4), body=b'hola'), 'WIRE', m.E_LENGTH),
    ('dos Content-Length distintos', 'Q', request(b'POST', b'/', HOST, length(4), length(0), body=b'hola'), 'WIRE', m.E_LENGTH),
    ('Content-Length con signo', 'Q', request(b'POST', b'/', HOST, b'Content-Length: +4'), 'WIRE', m.E_LENGTH),
    ('Content-Length con un espacio adentro', 'Q', request(b'POST', b'/', HOST, b'Content-Length: 1 0'), 'WIRE', m.E_LENGTH),
    ('Content-Length con ceros a la izquierda', 'Q', request(b'POST', b'/', HOST, b'Content-Length: 04', body=b'hola'), 'WIRE', m.E_LENGTH),
    ('Content-Length en hexadecimal', 'Q', request(b'POST', b'/', HOST, b'Content-Length: 0x4'), 'WIRE', m.E_LENGTH),
    ('Content-Length con una lista', 'Q', request(b'POST', b'/', HOST, b'Content-Length: 4, 4'), 'WIRE', m.E_LENGTH),
    ('Content-Length vacio', 'Q', request(b'POST', b'/', HOST, b'Content-Length:'), 'WIRE', m.E_LENGTH),
    ('el cuerpo mide menos que Content-Length', 'q', request(b'POST', b'/', HOST, length(5), body=b'hola'), 'WIRE', m.E_BODY),
    ('el cuerpo mide mas que Content-Length', 'q', request(b'POST', b'/', HOST, length(3), body=b'hola'), 'WIRE', m.E_BODY),
    ('cuerpo sin Content-Length', 'q', request(b'POST', b'/', HOST, body=b'hola'), 'WIRE', m.E_BODY),
    ('linea plegada con espacio', 'Q', request(b'GET', b'/', HOST, b'X-A: uno', b' dos'), 'WIRE', m.E_FOLD),
    ('linea plegada con tabulador', 'Q', request(b'GET', b'/', HOST, b'X-A: uno', b'\tdos'), 'WIRE', m.E_FOLD),
    ('un LF suelto como fin de linea', 'Q', b'GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n', 'WIRE', m.E_HEADER),
    ('un CR suelto en un valor', 'Q', request(b'GET', b'/', HOST, b'X-A: uno\rdos'), 'WIRE', m.E_HEADER),
    ('un LF suelto despues de la linea inicial', 'Q', b'GET / HTTP/1.1\nHost: a\r\n\r\n', 'WIRE', m.E_VERSION),
    ('espacio antes de los dos puntos', 'Q', request(b'GET', b'/', b'Host : a'), 'WIRE', m.E_HEADER),
    ('cabecera sin dos puntos', 'Q', request(b'GET', b'/', HOST, b'X-Sin-Valor'), 'WIRE', m.E_HEADER),
    ('cabecera sin nombre', 'Q', request(b'GET', b'/', HOST, b': valor'), 'WIRE', m.E_HEADER),
    ('un NUL en un valor', 'Q', request(b'GET', b'/', HOST, b'X-A: a\x00b'), 'WIRE', m.E_HEADER),
    ('un byte fuera de ASCII en un valor', 'Q', request(b'GET', b'/', HOST, b'X-A: caf\xc3\xa9'), 'WIRE', m.E_HEADER),
    ('un nombre de 33 bytes', 'Q', request(b'GET', b'/', HOST, b'X' * 33 + b': a'), 'WIRE', m.E_LIMIT),
    ('un valor de 129 bytes', 'Q', request(b'GET', b'/', HOST, b'X: ' + b'a' * 129), 'WIRE', m.E_LIMIT),
    ('Host ausente', 'Q', request(b'GET', b'/', b'Accept: */*'), 'WIRE', m.E_HOST),
    ('Host ausente y ninguna cabecera', 'Q', request(b'GET', b'/'), 'WIRE', m.E_HOST),
    ('Host repetida', 'Q', request(b'GET', b'/', HOST, b'host: otra'), 'WIRE', m.E_HOST),
    ('Host vacia', 'Q', request(b'GET', b'/', b'Host:  '), 'WIRE', m.E_HOST),
    ('metodo desconocido', 'Q', request(b'OPTIONS', b'/', HOST), 'COMIC', m.C_ENUM),
    ('CONNECT', 'Q', request(b'CONNECT', b'/', HOST), 'COMIC', m.C_ENUM),
    ('TRACE', 'Q', request(b'TRACE', b'/', HOST), 'COMIC', m.C_ENUM),
    ('el metodo en minusculas es otro metodo', 'Q', request(b'get', b'/', HOST), 'COMIC', m.C_ENUM),
    ('metodo con un caracter que no es de token', 'Q', request(b'GE(T', b'/', HOST), 'WIRE', m.E_LINE),
    ('un tabulador en lugar del espacio despues del metodo', 'Q', b'GET\t/ HTTP/1.1\r\nHost: a\r\n\r\n', 'WIRE', m.E_LINE),
    ('un tabulador en lugar del espacio antes de la version', 'Q', b'GET /\tHTTP/1.1\r\nHost: a\r\n\r\n', 'WIRE', m.E_TARGET),
    ('linea inicial vacia', 'Q', b'\r\nHost: a\r\n\r\n', 'WIRE', m.E_LINE),
    ('espacio antes del metodo', 'Q', b' GET / HTTP/1.1\r\nHost: a\r\n\r\n', 'WIRE', m.E_LINE),
    ('linea inicial sin version', 'Q', b'GET /\r\nHost: a\r\n\r\n', 'WIRE', m.E_LINE),
    ('linea inicial de una sola palabra', 'Q', b'GET\r\nHost: a\r\n\r\n', 'WIRE', m.E_LINE),
    ('destino absoluto', 'Q', request(b'GET', b'http://planta.local/', HOST), 'WIRE', m.E_TARGET),
    ('destino asterisco', 'Q', request(b'GET', b'*', HOST), 'WIRE', m.E_TARGET),
    ('destino de autoridad', 'Q', request(b'GET', b'planta.local:80', HOST), 'WIRE', m.E_TARGET),
    ('dos espacios antes del destino', 'Q', b'GET  / HTTP/1.1\r\nHost: a\r\n\r\n', 'WIRE', m.E_TARGET),
    ('un tabulador en el destino', 'Q', request(b'GET', b'/a\tb', HOST), 'WIRE', m.E_TARGET),
    ('un NUL en el destino', 'Q', request(b'GET', b'/a\x00b', HOST), 'WIRE', m.E_TARGET),
    ('un byte fuera de ASCII en el destino', 'Q', request(b'GET', b'/caf\xc3\xa9', HOST), 'WIRE', m.E_TARGET),
    ('version 1.0', 'Q', request(b'GET', b'/', HOST, version=b'HTTP/1.0'), 'WIRE', m.E_VERSION),
    ('version 2', 'Q', request(b'GET', b'/', HOST, version=b'HTTP/2'), 'WIRE', m.E_VERSION),
    ('version en minusculas', 'Q', request(b'GET', b'/', HOST, version=b'http/1.1'), 'WIRE', m.E_VERSION),
    ('espacio despues de la version', 'Q', request(b'GET', b'/', HOST, version=b'HTTP/1.1 '), 'WIRE', m.E_VERSION),
    ('un destino con espacio: sobra una palabra', 'Q', b'GET /a b HTTP/1.1\r\nHost: a\r\n\r\n', 'WIRE', m.E_VERSION),
    ('GET con cuerpo', 'Q', request(b'GET', b'/', HOST, length(4), body=b'hola'), 'COMIC', m.C_WHERE),
    ('HEAD con cuerpo', 'Q', request(b'HEAD', b'/', HOST, length(1), body=b'x'), 'COMIC', m.C_WHERE),
    ('un destino de 97 bytes', 'Q', request(b'GET', b'/' + b'a' * 96, HOST), 'COMIC', m.C_WHERE),
    ('nueve cabeceras', 'Q', request(b'GET', b'/', HOST, *[b'X-%d: a' % i for i in range(8)]), 'COMIC', m.C_WHERE),
    ('un cuerpo de 201 bytes', 'Q', request(b'POST', b'/', HOST, length(201), body=b'b' * 201), 'COMIC', m.C_WHERE),
    ('un mensaje de 293 bytes', 'q', padded(293), 'WIRE', m.E_SIZE),
    ('cabeceras que no terminan', 'q', b'GET / HTTP/1.1\r\nHost: a\r\n', 'WIRE', m.E_END),
    ('respuesta con version 1.0', 'R', b'HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n', 'WIRE', m.E_VERSION),
    ('respuesta sin espacio despues del codigo', 'R', b'HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n', 'WIRE', m.E_STATUS),
    ('respuesta con codigo de dos cifras', 'R', b'HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n', 'WIRE', m.E_STATUS),
    ('respuesta con codigo de cuatro cifras', 'R', b'HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n', 'WIRE', m.E_STATUS),
    ('respuesta con un control en la razon', 'R', response(b'200', b'O\x07K', length(0)), 'WIRE', m.E_STATUS),
    ('respuesta con Transfer-Encoding', 'R', response(b'200', b'OK', b'Transfer-Encoding: chunked'), 'WIRE', m.E_TRANSFER),
    ('respuesta con Transfer-Encoding y Content-Length', 'R',
     response(b'200', b'OK', b'Transfer-Encoding: chunked', length(0)), 'WIRE', m.E_TE_AND_CL),
    ('respuesta con dos Content-Length', 'R', response(b'200', b'OK', length(0), length(0)), 'WIRE', m.E_LENGTH),
    ('respuesta con cuerpo y sin Content-Length', 'r', response(b'200', b'OK', body=b'ok'), 'WIRE', m.E_BODY),
    ('respuesta con menos cuerpo que Content-Length', 'r', response(b'200', b'OK', length(3), body=b'ok'), 'WIRE', m.E_BODY),
    ('respuesta con una linea plegada', 'R', response(b'200', b'OK', length(0), b'X: a', b' b'), 'WIRE', m.E_FOLD),
    ('respuesta informativa (100)', 'R', response(b'100', b'Continue', length(0)), 'COMIC', m.C_WHERE),
    ('respuesta 204', 'R', response(b'204', b'No Content', length(0)), 'COMIC', m.C_WHERE),
    ('respuesta 304', 'R', response(b'304', b'Not Modified', length(0)), 'COMIC', m.C_WHERE),
    ('respuesta 600', 'R', response(b'600', b'Nada', length(0)), 'COMIC', m.C_WHERE),
    ('respuesta 199', 'R', response(b'199', b'Nada', length(0)), 'COMIC', m.C_WHERE),
    ('respuesta con nueve cabeceras', 'R', response(b'200', b'OK', length(0), *[b'X-%d: a' % i for i in range(8)]), 'COMIC', m.C_WHERE),
    ('respuesta con un cuerpo de 241 bytes', 'R', response(b'200', b'OK', length(241), body=b'b' * 241), 'COMIC', m.C_TOOLONG),
]


def edges():
    """Cada límite, de los dos lados."""
    out = [('Q', padded(291)), ('Q', padded(292))]      # el mensaje más largo: entra justo, y uno menos
    out.append(('Q', request(b'GET', b'/' + b'a' * 95, HOST)))                          # destino de 96
    out.append(('Q', request(b'GET', b'/', HOST, *[b'X-%d: a' % i for i in range(7)])))   # 8 cabeceras
    out.append(('Q', request(b'POST', b'/', HOST, length(200), body=b'b' * 200)))
    out.append(('Q', request(b'GET', b'/', HOST, b'X' * 32 + b': ' + b'a' * 128)))      # nombre y valor en su límite
    out.append(('R', response(b'200', b'OK', length(240), body=b'b' * 240)))
    out.append(('R', response(b'200', b'OK', length(0), *[b'X-%d: a' % i for i in range(7)])))
    for code in (b'200', b'203', b'205', b'303', b'305', b'599'):
        out.append(('R', response(code, b'X', length(0))))
    return out


def sweep(side, good, rng, share):
    """Cada mensaje válido con un byte cambiado, sacado o agregado. `share`: qué parte se queda."""
    changes = (0x00, 0x09, 0x0a, 0x0d, 0x20, 0x2f, 0x3a, 0x30, 0x39, 0x41, 0x7a, 0x7f, 0x80)
    out = []
    for msg in good:
        for at in range(len(msg) + 1):
            variants = [msg[:at] + bytes([c]) + msg[at + 1:] for c in changes if at < len(msg) and c != msg[at]]
            variants += [msg[:at] + msg[at + 1:]] if at < len(msg) else []
            variants += [msg[:at] + bytes([c]) + msg[at:] for c in (0x0d, 0x0a, 0x20, 0x3a, 0x41)]
            out += [(side, v) for v in variants if rng.random() < share]
    return out


def row(side, msg):
    size = m.frame(msg)
    judged = size == len(msg) or side.islower()
    return '%s %d %s %s' % (side, size, m.verdict(side.upper(), msg) if judged else '-', msg.hex())


def main():
    rng = random.Random(20261231)
    rows = []
    for side, good in (('Q', GOOD_REQUESTS), ('R', GOOD_RESPONSES)):
        for msg in good:
            if not m.accepts(side, msg) or m.frame(msg) != len(msg):
                sys.exit('http_vectors: un mensaje que tenia que valer no vale: %r -> %s' % (msg, m.verdict(side, msg)))
            rows.append(row(side, msg))
    for name, side, msg, who, code in CHOSEN:
        got = m.verdict(side.upper(), msg).split()
        if got[:2] != [who, str(code)]:
            sys.exit('http_vectors: "%s" tenia que rechazarse con %s %d y el modelo dice %s' % (name, who, code, ' '.join(got)))
        if side.isupper() and m.frame(msg) != len(msg):
            sys.exit('http_vectors: "%s" no se delimita entero (%d de %d)' % (name, m.frame(msg), len(msg)))
        rows.append(row(side, msg))
    for side, msg in edges():
        if not m.accepts(side, msg):
            sys.exit('http_vectors: un borde que tenia que valer no vale: %s' % m.verdict(side, msg))
        rows.append(row(side, msg))
    rows += [row(side, msg) for side, msg in sweep('Q', GOOD_REQUESTS, rng, 0.45) + sweep('R', GOOD_RESPONSES, rng, 0.45)]
    print('\n'.join(rows))
    print('http_vectors: %d mensajes, %d casos elegidos' % (len(rows), len(CHOSEN)), file=sys.stderr)


if __name__ == '__main__':
    main()
