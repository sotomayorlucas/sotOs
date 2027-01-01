#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Modelo independiente del HTTP/1.1 estricto de la frontera (v1.3).

Dice, de un mensaje, lo mismo que tienen que decir mercury/http/http_wire.c (la etapa escrita a
mano) y los dos contratos generados por comic (http_request, http_response): dónde termina, y si
se acepta, con qué registro; y si no, quién lo rechaza, con qué motivo y en qué offset.

Está escrito con expresiones regulares y cortes de Python sobre el mensaje entero. No se parece
al lector en C, que avanza de a un byte, ni importa nada del sistema: por eso sirve de segundo
testigo. Lo usan tests/http_vectors.py (el corpus de tests/host/http_wire_test.c) y
tests/http_guest_on_linux.py.

La regla para elegir el motivo cuando un mensaje viola varias: el primero en orden de lectura.
Primero la línea inicial, de izquierda a derecha; después cada cabecera en su orden (su forma
antes que lo que dice); después el largo del cuerpo; y al final, en un pedido, que Host esté.
"""
import re

MSG_MAX, NAME_MAX, VALUE_MAX = 292, 32, 128

# Motivos de la etapa escrita a mano (http_wire_status_t).
(E_SIZE, E_END, E_LINE, E_TARGET, E_VERSION, E_STATUS, E_FOLD, E_HEADER, E_LIMIT, E_HOST, E_TRANSFER, E_TE_AND_CL, E_LENGTH,
 E_BODY) = range(1, 15)
# Estados de comic (build/gen/http_request.h).
C_ENUM, C_WHERE, C_TOOLONG = 4, 7, 11

METHODS = {b'GET': 1, b'HEAD': 2, b'POST': 16, b'PUT': 17, b'DELETE': 18, b'PATCH': 19}
READS = (1, 2)
TOKEN = rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]"
NOT_TOKEN = rb"[^!#$%&'*+\-.^_`|~0-9A-Za-z]"
NOT_TEXT = rb'[^\x20-\x7e\t]'           # lo que no puede ir en un valor ni en la razón de una respuesta
REQUEST_MAX, RESPONSE_MAX = 300, 245    # el registro más largo de cada contrato (MAX_BYTES)


class Rejected(Exception):
    """Un rechazo: quién ('WIRE' o 'COMIC'), con qué código y dónde."""

    def __init__(self, who, code, at):
        super().__init__('%s %d %d' % (who, code, at))
        self.who, self.code, self.at = who, code, at


def named(line, name):
    """Si esa línea de cabecera tiene ese nombre (en minúsculas), mirando solo hasta los dos puntos."""
    head, colon, _ = line.partition(b':')
    return bool(colon) and head.lower() == name


def frame(b):
    """Lo que tiene que decir la delimitación: el largo del mensaje al frente de `b`, 0 o -1."""
    end = b[:MSG_MAX].find(b'\r\n\r\n')
    if end < 0:
        return 0 if len(b) < MSG_MAX else -1
    body = 0
    for line in b[:end].split(b'\r\n')[1:]:
        if named(line, b'content-length'):
            value = line.partition(b':')[2].strip(b' \t')
            body = int(value) if re.fullmatch(rb'[0-9]{1,3}', value) else 0
            break
    total = end + 4 + body
    if total > MSG_MAX:
        return -1
    return total if len(b) >= total else 0


def lines_of(msg):
    """La línea inicial, las cabeceras con su offset, y dónde empieza el cuerpo."""
    if len(msg) > MSG_MAX:
        raise Rejected('WIRE', E_SIZE, MSG_MAX)
    end = msg.find(b'\r\n\r\n')
    if end < 0:
        raise Rejected('WIRE', E_END, len(msg))
    lines, at = [], 0
    for line in msg[:end].split(b'\r\n'):
        lines.append((at, line))
        at += len(line) + 2
    return lines[0][1], lines[1:], end + 4


def headers(msg, lines, body_at):
    """Juzga las cabeceras y el largo del cuerpo. Devuelve (cuántas, si está Host, lo que dice Content-Length o None)."""
    count, has_host, length = 0, False, None
    any_length = any(named(line, b'content-length') for _, line in lines)
    for at, line in lines:
        if line[:1] in (b' ', b'\t'):
            raise Rejected('WIRE', E_FOLD, at)
        name, colon, raw = line.partition(b':')
        if not colon or not name:
            raise Rejected('WIRE', E_HEADER, at)
        bad = re.search(NOT_TOKEN, name)
        if bad:
            raise Rejected('WIRE', E_HEADER, at + bad.start())
        if len(name) > NAME_MAX:
            raise Rejected('WIRE', E_LIMIT, at)
        value = raw.strip(b' \t')
        lead = len(raw) - len(raw.lstrip(b' \t')) if value else 0
        bad = re.search(NOT_TEXT, value)
        if bad:
            raise Rejected('WIRE', E_HEADER, at + len(name) + 1 + lead + bad.start())
        if len(value) > VALUE_MAX:
            raise Rejected('WIRE', E_LIMIT, at)
        count += 1
        if name.lower() == b'host':
            if has_host or not value:
                raise Rejected('WIRE', E_HOST, at)
            has_host = True
        elif name.lower() == b'transfer-encoding':
            raise Rejected('WIRE', E_TE_AND_CL if any_length else E_TRANSFER, at)
        elif name.lower() == b'content-length':
            if length is not None or not re.fullmatch(rb'0|[1-9][0-9]{0,2}', value):
                raise Rejected('WIRE', E_LENGTH, at)
            length = int(value)
    if len(msg) - body_at != (length or 0):
        raise Rejected('WIRE', E_BODY, body_at)
    return count, has_host, length


def request_record(msg):
    """El registro de un pedido, o Rejected('WIRE', ...)."""
    first, lines, body_at = lines_of(msg)
    method_end = re.match(TOKEN + rb'*', first).end()
    if method_end in (0, len(first)) or first[method_end:method_end + 1] != b' ':
        raise Rejected('WIRE', E_LINE, method_end)
    target_at = method_end + 1
    target_end = target_at + re.match(rb'[\x21-\x7e]*', first[target_at:]).end()
    if target_end == target_at or first[target_at:target_at + 1] != b'/':
        raise Rejected('WIRE', E_TARGET, target_at)
    if target_end == len(first):
        raise Rejected('WIRE', E_LINE, target_end)
    if first[target_end:target_end + 1] != b' ':
        raise Rejected('WIRE', E_TARGET, target_end)
    if first[target_end + 1:] != b'HTTP/1.1':
        raise Rejected('WIRE', E_VERSION, target_end + 1)
    count, has_host, _ = headers(msg, lines, body_at)
    if not has_host:
        raise Rejected('WIRE', E_HOST, body_at - 2)
    target, body = first[target_at:target_end], msg[body_at:]
    return bytes([METHODS.get(first[:method_end], 0), len(target)]) + target + bytes([count, len(body)]) + body


def request_contract(record):
    """Lo que dice http_request.comic de un registro: nada, o Rejected('COMIC', ...)."""
    method, target_len = record[0], record[1]
    count, body_len = record[2 + target_len], record[3 + target_len]
    if len(record) > REQUEST_MAX:
        raise Rejected('COMIC', C_TOOLONG, REQUEST_MAX)
    if method not in METHODS.values():
        raise Rejected('COMIC', C_ENUM, 0)
    if not 1 <= target_len <= 96:
        raise Rejected('COMIC', C_WHERE, 1)
    if not 1 <= count <= 8:
        raise Rejected('COMIC', C_WHERE, 2 + target_len)
    if body_len > 200 or (method in READS and body_len):
        raise Rejected('COMIC', C_WHERE, 3 + target_len)


def response_record(msg):
    """El registro de una respuesta, o Rejected('WIRE', ...)."""
    first, lines, body_at = lines_of(msg)
    if not first.startswith(b'HTTP/1.1 '):
        raise Rejected('WIRE', E_VERSION, 0)
    if not re.fullmatch(rb'[0-9]{3}', first[9:12]):
        raise Rejected('WIRE', E_STATUS, 9)
    if first[12:13] != b' ':
        raise Rejected('WIRE', E_STATUS, 12)
    bad = re.search(NOT_TEXT, first[13:])
    if bad:
        raise Rejected('WIRE', E_STATUS, 13 + bad.start())
    count, _, length = headers(msg, lines, body_at)
    body = msg[body_at:]
    return int(first[9:12]).to_bytes(2, 'big') + bytes([count, length is not None, len(body)]) + body


def response_contract(record):
    code = int.from_bytes(record[:2], 'big')
    if len(record) > RESPONSE_MAX:
        raise Rejected('COMIC', C_TOOLONG, RESPONSE_MAX)
    if not 200 <= code <= 599 or code in (204, 304):
        raise Rejected('COMIC', C_WHERE, 0)
    if record[2] > 8:
        raise Rejected('COMIC', C_WHERE, 2)
    if record[4] > 240:
        raise Rejected('COMIC', C_WHERE, 4)


def verdict(side, msg):
    """El veredicto de las dos etapas, con la forma del corpus: 'OK <registro>', 'WIRE c o' o 'COMIC c o'."""
    try:
        record = request_record(msg) if side == 'Q' else response_record(msg)
        (request_contract if side == 'Q' else response_contract)(record)
    except Rejected as r:
        return str(r)
    return 'OK ' + record.hex()


def accepts(side, msg):
    return verdict(side, msg).startswith('OK')
