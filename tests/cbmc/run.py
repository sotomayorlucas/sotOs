#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verificación acotada con CBMC del C escrito a mano de la frontera.

  dnp3      mercury/dnp3/dnp3_link.c, la etapa de enlace escrita a mano
  ring      core/ipc_contracts/include/sot/ring.h, el anillo de un solo escritor
  capsule   mercury/capsules/capsule_open.c y capsule_seal.c, con el reconocedor generado de MCP1
  resp      mercury/resp/resp_wire.c, los largos en decimal de RESP, escritos a mano
  session   mercury/gate/session.c y las tablas de sesión de DNP3, de RESP y de HTTP
  http      mercury/http/http_wire.c, las líneas y cabeceras de HTTP/1.1, escritas a mano
  trace     core/sottrace/trace.c, la lógica de sotTrace (el hash, abstraído)

Qué se comprueba y con qué cotas está en el encabezado de cada arnés (*_harness.c). Este
programa los reparte en casos independientes, los corre a la vez y junta los resultados.

Qué es y qué no es. CBMC recorre TODAS las entradas dentro de las cotas: no es un muestreo,
como una prueba, ni una prueba formal para cualquier tamaño. Mira el fuente C con su propio
modelo de la máquina (LP64, little-endian, como los dos destinos): no dice nada del
compilador, del binario ni del orden de la memoria.

Un caso que se queda sin tiempo o sin memoria es NO CONCLUYENTE: se informa y hace fallar la
corrida. Nunca cuenta como aprobado.

`--mutants` planta defectos en una COPIA de los fuentes y exige que el arnés los encuentre: es
lo que dice que las aserciones se alcanzan y que las suposiciones no las vacían.

uso: tests/cbmc/run.py [--mutants] [--jobs N] [--only TEXTO] [FAMILIA ...]
sale con 0 si todo cierra, 1 si algo falla o no concluye, 77 si CBMC no está en _cache.
"""
import argparse
import os
import re
import resource
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CBMC = ROOT / 'third_party/_cache/cbmc-6.11.0/usr/bin/cbmc'
BUILD = ROOT / os.environ.get('SOTOS_BUILD', 'build')
OUT = BUILD / 'verify' / 'cbmc'
HARNESS = 'tests/cbmc/%s_harness.c'

TIME_LIMIT = 150                # segundos por caso; los más largos tardan menos de 60
MEMORY_LIMIT = 2 * 1024 ** 3    # bytes de espacio de direcciones por caso
# Lo que se reserva por caso al decidir cuántos van a la vez: los de RESP usan hasta 910 MiB, los
# demás no pasan de 230.
MEMORY_PER_JOB = {'resp': 1000 * 1024 ** 2, 'http': 1000 * 1024 ** 2, 'trace': 1300 * 1024 ** 2}
MEMORY_PER_JOB_OTHERS = 300 * 1024 ** 2

CHECKS = ['--no-standard-checks', '--bounds-check', '--pointer-check', '--pointer-overflow-check',
          '--signed-overflow-check', '--undefined-shift-check', '--div-by-zero-check', '--unwinding-assertions']


class Case:
    def __init__(self, family, name, defines, unwind, options=(), limit=None):
        self.family, self.name, self.defines, self.unwind, self.options = family, name, defines, unwind, list(options)
        self.limit = limit or TIME_LIMIT        # segundos: casi todos usan el de todos; los de Z Server con 12 ventanas, más


# Por familia: los fuentes que se verifican, dónde buscan sus cabeceras y opciones propias.
SOURCES = {
    # Acá ninguna cuenta sin signo tiene que dar la vuelta: se comprueba también.
    'dnp3': (['mercury/dnp3/dnp3_link.c'], ['mercury/dnp3'],
             ['--unsigned-overflow-check', '--slice-formula', '--sat-solver', 'cadical', '--max-field-sensitivity-array-size', '300']),
    # Los índices de un anillo dan la vuelta a 2^32 a propósito: esa opción no va.
    'ring': ([], ['core/ipc_contracts/include'],
             ['--slice-formula', '--max-field-sensitivity-array-size', '128']),
    'capsule': (['mercury/capsules/capsule_open.c', 'mercury/capsules/capsule_seal.c'], ['mercury/capsules', '@gen'],
                ['--paths', 'lifo']),
    'resp': (['mercury/resp/resp_wire.c'], ['mercury/resp'],
             ['--unsigned-overflow-check', '--slice-formula', '--sat-solver', 'cadical']),
    # Los arneses de las tablas incluyen el .c del protocolo, con sus reconocedores generados.
    'session': (['mercury/gate/session.c'],
                ['mercury/gate', 'mercury/dnp3', 'mercury/resp', 'mercury/http', 'core/ipc_contracts/include', '@gen'],
                ['--slice-formula', '--drop-unused-functions']),
    # HTTP (v1.4). Como RESP: un lector de texto, con una cota por lazo.
    # Sin la última opción un mensaje de más de 64 bytes se trata como un solo valor, y un byte
    # cualquiera vuelve cualquiera a todo el mensaje: el problema deja de entrar.
    'http': (['mercury/http/http_wire.c'], ['mercury/http', '@gen'],
             ['--unsigned-overflow-check', '--slice-formula', '--sat-solver', 'cadical', '--max-field-sensitivity-array-size', '320']),
    # sotTrace (v1.4). El arnés incluye trace.c: le cambia cómo se lee el índice de una fuente.
    'trace': ([], ['core/sottrace', 'core/ipc_contracts/include', 'mercury/capsules'],
              ['--slice-formula', '--sat-solver', 'cadical']),
    # Z Server (v1.1). El arnés de zsurface incluye el .c: le cambia cómo se lee la página.
    'zsurface': ([], ['userland/zserver', 'core/ipc_contracts/include'],
                 ['--unsigned-overflow-check', '--slice-formula', '--sat-solver', 'cadical']),
    'zscene': (['userland/zserver/zscene.c', 'userland/zserver/scene.c'],
               ['userland/zserver', 'userland/libsotui', 'core/ipc_contracts/include'],
               ['--slice-formula', '--drop-unused-functions', '--sat-solver', 'cadical']),
}
FAMILIES = {
    'dnp3': 'DNP3, etapa de enlace: memoria, tamanos, y desarmar y rearmar da la misma trama',
    'ring': 'sot/ring.h: el otro extremo es hostil; memoria, cotas, quien escribe que, y FIFO',
    'capsule': 'capsulas MCP1: memoria, que se exige para aceptar, y que un rechazo no cambia nada',
    'resp': 'RESP, largos en decimal: memoria, cotas, y que delimitar y reconocer no se contradicen',
    'session': 'maquinas de sesion: ningun OPERATE sin su SELECT, ninguna respuesta de otra clase',
    'http': 'HTTP, lineas y cabeceras: memoria, y que lo aceptado tiene un solo final posible',
    'trace': 'sotTrace: con las fuentes hostiles, memoria; numeros sin saltos, fuente cierta y los recientes',
    'zsurface': 'Z Server, superficies: con la pagina del cliente cambiando en cada lectura, lo aceptado cabe en su region',
    'zscene': 'Z Server, escena y recorte: la vista, a que le pega el puntero y la copia final de pixeles',
}
DNP3_USER_MAX = 250
CAPSULE_PAYLOAD_MAX = 292
RING_CAPS = (1, 4, 8, 16, 23, 32)       # bytes de datos: potencias de 2, y una que no lo es
RESP_LEN_MAX = 20
SESSION_STEPS = 6
FIFO_CAPS = (1, 4, 8, 16, 23)           # dos registros simbólicos en 32 bytes ya no entran en el tiempo
# HTTP: bytes todos cualesquiera por función (más no entra en la memoria de un caso), y cabeceras por pedido con forma.
HTTP_ANY_FRAME, HTTP_ANY_REQUEST, HTTP_ANY_RESPONSE = 12, 6, 8
HTTP_HEADERS = 3
# sotTrace: eventos por página, registros recientes y lecturas del índice por llamada.
TRACE_CAP, TRACE_TAIL_SMALL, TRACE_READS = 3, 3, 12
TRACE_ORDER_CAP = 2                     # con la página quieta el lazo recorre todos sus eventos: con 3 un caso usa 1,8 GiB


def dnp3_user(n):
    return Case('dnp3', 'user_len=%d' % n, ['HARNESS_USER_LEN', 'USER_LEN=%d' % n], 20)


def ring_op(side, op, cap):
    return Case('ring', '%s %s cap=%d' % (side.lower(), op.lower(), cap),
                ['HARNESS_' + side, 'OP_' + op, 'CAP=%du' % cap], max(cap + 9, 34))


def ring_fifo(cap):
    return Case('ring', 'fifo cap=%d' % cap, ['HARNESS_FIFO', 'CAP=%du' % cap], max(cap + 9, 34))


def capsule_seal(n):
    return Case('capsule', 'seal len=%d' % n, ['HARNESS_SEAL', 'LEN=%d' % n], 66)


def resp_wire(what, n):
    # La cota de cada lazo, y no una sola para todos: con una sola el problema no entra en memoria.
    # Las aserciones de desenrollado comprueban que ninguna se queda corta.
    loops = {'read_number.0': 5, 'nil_size.0': 6, 'command_op.0': 8, 'command_op.1': 8,
             'resp_frame_size.0': n // 3 + 2, 'resp_request_record.0': n // 3 + 2}
    return Case('resp', '%s len=%d' % (what.lower(), n), ['HARNESS_' + what, 'LEN=%du' % n], max(n + 2, 10),
                ['--unwindset', ','.join('%s:%d' % kv for kv in loops.items())])


def session(what, unwind, steps=SESSION_STEPS):
    return Case('session', what.lower(), ['HARNESS_' + what, 'STEPS=%d' % steps], unwind)


# HTTP: el mensaje es una forma con huecos (tests/cbmc/http_harness.c): `shape` es el texto y `mask`
# dice qué bytes son fijos ('.'), cualesquiera ('?') o una letra en cualquier mayúscula ('^').
# Los nombres van en minúscula: el hueco 'c' deja una letra en cualquiera de las dos.
HTTP_LINES = {'H': 'host:a', 'C': 'content-length:1', 'T': 'transfer-encoding:x', 'X': 'xy:z'}
HTTP_FIRST = {'REQUEST': 'POST / HTTP/1.1', 'RECORD': 'POST /a HTTP/1.1', 'RESPONSE': 'HTTP/1.1 200 OK', 'WIRE': 'GET / HTTP/1.1'}


def c_text(text):
    return ''.join('\\x%02x""' % ord(ch) if ch in '\r\n"\\' or not ch.isprintable() else ch for ch in text)


def http_case(what, name, shape, mask, extra=()):
    t = len(shape)
    loops = {'is_token.0': 17, 'is_name.0': min(18, t) + 1, 'is_word.0': min(10, t) + 1, 'method_op.0': 8, 'http_method_name.0': 8,
             'read_length.0': 5, 'find_crlf.0': t + 1, 'find_head_end.0': t + 1, 'split_header.0': t + 1, 'split_header.1': t + 1,
             'split_header.2': t + 1, 'has_header.0': t // 2 + 2, 'check_header.0': min(33, t) + 1, 'check_header.1': t + 1,
             'check_head.0': t // 2 + 2, 'check_request_line.0': t + 1, 'check_request_line.1': t + 1, 'put_counted.0': t + 1,
             'check_status_line.0': t + 1, 'http_peek_method.0': t + 1, 'oracle_named.0': 18}
    return Case('http', '%s %s' % (what.lower(), name), ['HARNESS_' + what, 'SHAPE="%s"' % c_text(shape), 'MASK="%s"' % mask] + list(extra),
                t + 6, ['--unwindset', ','.join('%s:%d' % kv for kv in loops.items())])


def http_any(only, n):
    """`n` bytes cualesquiera, por una sola de las funciones."""
    return http_case('WIRE', '%s bytes=%d' % (only.lower(), n), 'x' * n, '?' * n, ['WIRE_' + only])


def http_shape(what, kinds, holes='Vb', body=None, first=''):
    """La línea inicial, las cabeceras de `kinds` (letras de HTTP_LINES) y `body` bytes de cuerpo (si no se
    dice, uno cuando hay Content-Length y ninguno cuando no: así el mensaje se puede aceptar). `holes`
    dice qué queda cualquiera: 'V' el valor de cada cabecera, 'C' el de cada Content-Length, 'b' el cuerpo, 'v<i>' el valor de
    la cabecera i, 'c<i>.<k>' la letra k de su nombre en cualquier mayúscula, 'f<k>' el byte k de la
    línea inicial."""
    holes = holes.split(',') if ',' in holes or holes[:1] in 'vcf' else list(holes)
    natural = 1 if 'C' in kinds else 0
    body = natural if body is None else body
    line = first or HTTP_FIRST[what]
    shape, mask = line + '\r\n', ''.join('?' if 'f%d' % k in holes else '.' for k in range(len(line))) + '..'
    for i, kind in enumerate(kinds):
        text = HTTP_LINES[kind]
        marks = ['.'] * len(text)
        if 'v%d' % i in holes or 'V' in holes or ('C' in holes and kind == 'C'):
            marks[-1] = '?'
        for k in range(len(text)):
            if 'c%d.%d' % (i, k) in holes:
                marks[k] = '^'
        shape, mask = shape + text + '\r\n', mask + ''.join(marks) + '..'
    name = '%s%s%s %s' % ('respuesta ' if first.startswith('HTTP') else '', kinds or '-', '+%d' % body if body != natural else '', ','.join(holes))
    return http_case(what, name, shape + '\r\n' + 'b' * body, mask + '..' + ('?' if 'b' in holes else '.') * body)


def http_sequences(kinds, longest):
    """Todas las secuencias de cabeceras de hasta `longest`, con repeticiones."""
    found, last = [''], ['']
    for _ in range(longest):
        last = [s + k for s in last for k in kinds]
        found += last
    return found


def http_cases():
    # Memoria, con todos los bytes cualesquiera: cada función hasta donde el resolvedor llega.
    cases = [http_any('REQUEST', n) for n in range(HTTP_ANY_REQUEST, 0, -1)]
    cases += [http_any('RESPONSE', n) for n in range(HTTP_ANY_RESPONSE, 0, -1)]
    cases += [http_any('FRAME', n) for n in range(HTTP_ANY_FRAME, 0, -1)]
    # Las cinco funciones sobre pedidos y respuestas con forma: también el lector equivocado.
    cases += [http_shape('WIRE', k, first=first) for first in (HTTP_FIRST['REQUEST'], HTTP_FIRST['RESPONSE']) for k in ('HCT', 'CX', 'H', '')]
    # Pedidos: todas las secuencias de hasta tres cabeceras, con todo valor y el cuerpo cualesquiera.
    cases += [http_shape('REQUEST', k) for k in ('HCTX', 'HXCC')]
    cases += [http_shape('REQUEST', k) for k in reversed(http_sequences('HCTX', HTTP_HEADERS))]
    cases += [http_shape('REQUEST', k, body=body) for k, body in (('HC', 0), ('HC', 2), ('HC', 3), ('CH', 2), ('H', 1), ('HT', 1))]
    # Cada letra del nombre de las tres cabeceras que importan, en cualquier mayúscula.
    for kind in 'HCT':
        kinds = 'H' if kind == 'H' else 'H' + kind
        cases += [http_shape('REQUEST', kinds, 'c%d.%d' % (len(kinds) - 1, k))
                  for k, ch in enumerate(HTTP_LINES[kind].split(':')[0]) if ch.isalpha()]
    # Cada byte de la línea inicial.
    cases += [http_shape('REQUEST', 'H', 'f%d' % k) for k in range(len(HTTP_FIRST['REQUEST']))]
    # El registro de un pedido aceptado, y el reconocedor generado sobre él.
    cases += [http_shape('RECORD', k, 'f6,V,b', body=body) for k, body in (('HCXX', 1), ('HCX', 1), ('HC', 2), ('HC', 1), ('HX', 0), ('H', 0), ('HC', 0))]
    # Respuestas.
    cases += [http_shape('RESPONSE', k) for k in reversed(http_sequences('CTX', 2))]
    cases += [http_shape('RESPONSE', 'C', 'f%d,V,b' % k) for k in (9, 10, 11)]
    cases += [http_shape('RESPONSE', k, body=body) for k, body in (('C', 0), ('C', 2), ('X', 1))]
    return cases


def trace(what, defines, unwind, loops=None):
    return Case('trace', what.lower(), ['HARNESS_' + what] + defines, unwind,
                ['--unwindset', ','.join('%s:%d' % kv for kv in loops.items())] if loops else [])


TRACE_SIZES = ['CAP=%du' % TRACE_CAP, 'TRACE_TAIL=%du' % TRACE_TAIL_SMALL]


def trace_hostile(which, turn):
    case = trace('HOSTILE', TRACE_SIZES + ['HOSTILE_PAGE', 'READS=%du' % TRACE_READS, 'WHICH=%du' % which, 'TURN=%du' % turn], 10, {'from_source.0': TRACE_READS // 2 + 2})
    case.name = 'hostile fuente=%d turno=%d' % (which, turn)
    return case




def trace_order(which, turn):
    case = trace('ORDER', ['CAP=%du' % TRACE_ORDER_CAP, 'TRACE_TAIL=%du' % TRACE_TAIL_SMALL, 'WHICH=%du' % which, 'TURN=%du' % turn], 10,
                 {'from_source.0': TRACE_ORDER_CAP + 3})
    case.name = 'order fuente=%d turno=%d' % (which, turn)
    return case


TRACE_RECENT = trace('RECENT', TRACE_SIZES, 10)


ZS_SNAPSHOT = Case('zsurface', 'snapshot', ['HARNESS_SNAPSHOT', 'HOSTILE_PAGE'], 6)
ZS_PIXEL = Case('zsurface', 'pixel', ['HARNESS_SNAPSHOT', 'HOSTILE_PAGE', 'PIXEL_SIDE=64u'], 6)
# Con la página hostil cada lectura ya devuelve cualquier cosa: reintentar la copia no agrega casos.
ZS_FIND = Case('zsurface', 'find', ['HARNESS_FIND', 'HOSTILE_PAGE', 'COPY_TRIES=1'], 6)
ZS_STABLE = Case('zsurface', 'stable', ['HARNESS_STABLE'], 6)
ZSC_BLIT = Case('zscene', 'blit', ['HARNESS_BLIT'], 6)


def zscene(what, n, limit=None):
    return Case('zscene', '%s n=%d' % (what.lower(), n), ['HARNESS_' + what, 'SCENE_MAX_WIN=%d' % n, 'Z_SCENE_MAX=%du' % n], n + 2, limit=limit)


CAPSULE_OPEN = Case('capsule', 'open', ['HARNESS_OPEN'], 34)
DNP3_REFUSE = Case('dnp3', 'refuse', ['HARNESS_REFUSE'], 1)
DNP3_FRAME_SIZE = Case('dnp3', 'frame_size', ['HARNESS_FRAME_SIZE'], 1)
RING_CAPACITY = Case('ring', 'capacity', ['HARNESS_CAPACITY'], 33)
RING_DUPLEX = Case('ring', 'duplex', ['HARNESS_DUPLEX'], 33)


def all_cases():
    # Los más largos primero: así el final de la corrida no espera a uno solo.
    cases = [dnp3_user(n) for n in range(DNP3_USER_MAX, -1, -1)] + [DNP3_REFUSE, DNP3_FRAME_SIZE]
    cases += [ring_fifo(cap) for cap in reversed(FIFO_CAPS)] + [RING_CAPACITY, RING_DUPLEX]
    cases += [ring_op('CONSUMER', op, cap) for op in ('READ', 'PEEK', 'REC') for cap in RING_CAPS]
    cases += [ring_op('PRODUCER', op, cap) for op in ('WRITE', 'REC') for cap in RING_CAPS]
    cases += [resp_wire(what, n) for n in range(RESP_LEN_MAX, 0, -1) for what in ('REQUEST', 'REPLY', 'FRAME')]
    cases += [session('SELECT', 20), session('TURN', 12), session('HTTP', 12), session('ENGINE', 10)]
    cases += http_cases()
    cases += [trace_hostile(which, turn) for which in range(4) for turn in range(4)] + [trace_order(which, turn) for which in range(4) for turn in range(4)] + [TRACE_RECENT]
    cases += [ZS_SNAPSHOT, ZS_PIXEL, ZS_FIND, ZS_STABLE, zscene('APPLY', 12, 2400), zscene('HIT', 8, 2400), zscene('HIT', 6, 2400), zscene('APPLY', 6), zscene('APPLY', 4), zscene('HIT', 4), ZSC_BLIT]
    cases += [CAPSULE_OPEN] + [capsule_seal(n) for n in range(CAPSULE_PAYLOAD_MAX + 8, -1, -1)]
    return cases


# (archivo, texto, reemplazo, casos que lo tienen que encontrar, qué defecto es)
RING_H = 'core/ipc_contracts/include/sot/ring.h'
LINK_C, OPEN_C, SEAL_C = 'mercury/dnp3/dnp3_link.c', 'mercury/capsules/capsule_open.c', 'mercury/capsules/capsule_seal.c'
RESP_C, SESSION_C = 'mercury/resp/resp_wire.c', 'mercury/gate/session.c'
ZSURFACE_C, ZSCENE_C, SCENE_C, DECOR_C = (('userland/zserver/%s.c' % n) for n in ('zsurface', 'zscene', 'scene', 'decor'))
DNP3_P, RESP_P = 'mercury/gate/proto_dnp3.c', 'mercury/gate/proto_resp.c'
HTTP_C, HTTP_P, TRACE_C = 'mercury/http/http_wire.c', 'mercury/gate/proto_http.c', 'core/sottrace/trace.c'
MEV_H = 'core/ipc_contracts/include/sot/mercury_events.h'
MUTANTS = [
    (LINK_C, 'return n >= total ? (int)total : 0;', 'return n + 1 >= total ? (int)total : 0;', [DNP3_FRAME_SIZE],
     'da por completa una trama a la que le falta un byte'),
    (LINK_C, 'if (len != dnp3_wire_size(user_len))', 'if (len < dnp3_wire_size(user_len))', [DNP3_REFUSE],
     'acepta una trama con bytes de mas'),
    (LINK_C, 'if (1 + DNP3_LINK_HEADER + user_len > cap)', 'if (DNP3_LINK_HEADER + user_len > cap)', [DNP3_REFUSE],
     'olvida el byte objects_len al medir el buffer'),
    (LINK_C, 'if (total > cap) return 0;', '', [DNP3_REFUSE], 'arma una trama sin mirar si entra'),
    (LINK_C, '*record_len = 0;', '', [DNP3_REFUSE], 'un rechazo deja un largo viejo'),
    (LINK_C, 'in += take + DNP3_CRC;', 'in += take;', [dnp3_user(17)], 'no saltea el CRC entre bloques'),
    (LINK_C, 'at[1] = (uint8_t)(crc >> 8);', 'at[1] = (uint8_t)(crc >> 7);', [dnp3_user(1)], 'arma mal el byte alto del CRC'),
    (LINK_C, 'if (!crc_matches(frame + in, take))', 'if (!crc_matches(frame + in, take + 1))', [dnp3_user(16)],
     'lee un byte mas alla del ultimo bloque'),
    (RING_H, '(p << 1) <= v', 'p <= v', [RING_CAPACITY], 'deduce una capacidad mayor que la region'),
    (RING_H, 'return used > r->cap ? r->cap + 1 : used;', 'return used;', [ring_op('CONSUMER', 'READ', 16)],
     'no detecta un indice imposible'),
    (RING_H, 'if (len > SOT_REC_MAX || len > max) {', 'if (len > SOT_REC_MAX) {', [ring_op('CONSUMER', 'REC', 16)],
     'copia un registro mas largo que el buffer de quien lo pide'),
    (RING_H, 'sot_ring_skip(r, 4 + len);', 'sot_ring_skip(r, len);', [ring_op('CONSUMER', 'REC', 16)],
     'no consume el encabezado del registro'),
    (RING_H, 'len > used - off) return 0;', 'len > used) return 0;', [ring_op('CONSUMER', 'PEEK', 16)],
     'espia mas alla de lo pendiente'),
    (RING_H, '    if (used > max) {\n        used = max;\n    }\n', '    if (used > max) {\n        used = max;\n    }\n    if (sot_ring_used(r) > used) used = sot_ring_used(r);\n',
     [ring_op('CONSUMER', 'READ', 16)], 'vuelve a leer el indice ajeno despues de haberlo acotado'),
    (RING_H, 'len + 4 > sot_ring_space(r)', 'len > sot_ring_space(r)', [ring_op('PRODUCER', 'REC', 16)],
     'olvida el encabezado al medir el lugar'),
    (RING_H, 'r->data[(at + i) & (r->cap - 1)] = p[i];', 'r->data[(at + i) & r->cap] = p[i];', [ring_op('PRODUCER', 'WRITE', 16)],
     'enmascara mal la posicion'),
    (RING_H, 'atomic_store_explicit(&r->h->tail, tail + 4 + len, memory_order_release);',
     'atomic_store_explicit(&r->h->tail, tail + len, memory_order_release);', [ring_fifo(16)], 'publica menos de lo que escribio'),
    (RING_H, 'void *b_to_a = (uint8_t *)base + data_bytes + SOT_RING_ACK_BYTES;', 'void *b_to_a = (uint8_t *)base + data_bytes;',
     [RING_DUPLEX], 'el segundo anillo pisa la pagina del primero'),
    (OPEN_C, 'if (inlen > MC_CAPSULE_MAX) return MC_CAP_E_SIZE;', '', [CAPSULE_OPEN], 'acepta una capsula mas larga que la cota'),
    (OPEN_C, 'in, signature->off, in + signature->off', 'in, dst->off, in + signature->off', [CAPSULE_OPEN],
     'verifica la firma sobre una parte del encabezado'),
    (OPEN_C, 'if (mc_ct_diff(in + src->off, rx->peer_id, 32)) return MC_CAP_E_DST;', '', [CAPSULE_OPEN], 'no mira de quien viene'),
    (OPEN_C, 'if (seq->val != rx->seq) return', 'if (seq->val != rx->seq++) return', [CAPSULE_OPEN],
     'una capsula rechazada gasta un numero de secuencia'),
    (OPEN_C, 'if (mc_ct_diff(digest, in + payload_hash->off, 32)) return MC_CAP_E_HASH;', '', [CAPSULE_OPEN], 'no compara el hash'),
    (SEAL_C, 'cap < MC_CAPSULE_HDR + len', 'cap < len', [capsule_seal(12)], 'sella en un buffer donde no entra el encabezado'),
    (RESP_C, 'if (digits == DIGITS_MAX || ', 'if (', [resp_wire('FRAME', 16)], 'lee numeros de cualquier largo'),
    (RESP_C, 'if (n - *text_at < *text_len) return NOT_YET;', '', [resp_wire('FRAME', 12)], 'da por llegado un texto que todavia no esta'),
    (RESP_C, 'cap - *at < 1 + len', 'cap - *at < len', [resp_wire('REPLY', 8)], 'olvida el byte del largo al medir el registro'),
    (RESP_C, 'if (at != len) return RESP_WIRE_E_FORM;', '', [resp_wire('REQUEST', 16)], 'acepta un pedido con bytes de mas'),
    (SESSION_C, 'if (e->key_len > SESSION_KEY_MAX) {', 'if (false) {', [session('ENGINE', 10)], 'recuerda una clave que no entra'),
    (SESSION_C, '    s->state = 0;\n    return false;\n}', '    s->state = 0;\n    return true;\n}', [session('ENGINE', 10)],
     'deja pasar lo que ninguna regla nombra'),
    (DNP3_P, '{ SELECTED,  EV_OPERATE, SESSION_IF_SAME_TAG | SESSION_IF_SAME_KEY, IDLE,', '{ SELECTED,  EV_OPERATE, SESSION_IF_SAME_TAG, IDLE,',
     [session('SELECT', 20)], 'opera sobre un punto que no es el seleccionado'),
    (DNP3_P, '{ SELECTING, EV_OPERATE, 0, IDLE,      SESSION_REFUSE },', '{ SELECTING, EV_OPERATE, 0, IDLE,      SESSION_PASS },',
     [session('SELECT', 20)], 'opera sin esperar la confirmacion'),
    (DNP3_P, '{ SELECTED,  SESSION_ANY, 0, IDLE,     SESSION_PASS },', '{ SELECTED,  SESSION_ANY, 0, SELECTED, SESSION_PASS },',
     [session('SELECT', 20)], 'otro pedido en el medio no anula la seleccion'),
    (RESP_P, '{ WANTS_VALUE,  GOT_VALUE,  0, IDLE, SESSION_PASS },', '{ WANTS_VALUE,  GOT_TEXT,   0, IDLE, SESSION_PASS },',
     [session('TURN', 12)], 'da por respuesta de un GET un texto'),
    ('@gen/mcp1_envelope.h', 'if (w > c->end - c->pos) return COMIC_E_TRUNC;', '', [CAPSULE_OPEN],
     'el reconocedor generado lee un entero sin comprobar que este entero'),
    # ---- HTTP (v1.4) ----
    (HTTP_C, '        return other_length ? HTTP_WIRE_E_TE_AND_CL : HTTP_WIRE_E_TRANSFER;', '        (void)other_length;',
     [http_shape('REQUEST', 'HT')], 'deja pasar un pedido con Transfer-Encoding'),
    (HTTP_C, '        if (head->has_length) return HTTP_WIRE_E_LENGTH;\n', '', [http_shape('REQUEST', 'HCC')], 'deja pasar dos Content-Length'),
    (HTTP_C, '    if (len - head->end != (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;\n', '', [http_shape('REQUEST', 'HC')],
     'acepta un cuerpo que no mide lo que dice Content-Length'),
    (HTTP_C, '    has_header(b, first + 2, head_end, "content-length", &body);\n', '', [http_shape('REQUEST', 'HC')],
     'delimita sin mirar Content-Length: corta antes del cuerpo'),
    (HTTP_C, '        if (!is_visible(b[i]) && !is_blank(b[i])) return HTTP_WIRE_E_HEADER;\n', '', [http_shape('REQUEST', 'H')],
     'acepta un CR o un LF sueltos en el valor de una cabecera'),
    (HTTP_C, 'for (uint32_t i = 0; i + 3 < n; i++) {', 'for (uint32_t i = 0; i + 2 < n; i++) {', [http_any('FRAME', 4)],
     'busca la linea vacia un byte mas alla del mensaje'),
    (HTTP_C, 'if (head->has_host || h.value_at == h.value_end) return HTTP_WIRE_E_HOST;', 'if (h.value_at == h.value_end) return HTTP_WIRE_E_HOST;',
     [http_shape('REQUEST', 'HH')], 'deja pasar dos Host'),
    (HTTP_C, "return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;", 'return c;', [http_shape('REQUEST', 'HT', 'c1.0')],
     'compara los nombres de las cabeceras mirando las mayusculas: TRANSFER-ENCODING pasa'),
    (HTTP_C, 'if (len > 255 || cap - *at < 1 + len) return false;', 'if (len > 255 || cap - *at < len) return false;',
     [http_shape('WIRE', 'H', first='POST / HTTP/1.1')], 'olvida el byte del largo al medir el registro'),
    (HTTP_C, '    record[out++] = (uint8_t)view.headers;', '    record[out++] = (uint8_t)(view.headers + 1);', [http_shape('RECORD', 'HC', 'f6,V,b')],
     'el registro dice una cabecera de mas'),
    (HTTP_C, '    record[HTTP_REC_SIZED] = head.has_length;', '    record[HTTP_REC_SIZED] = 1;', [http_shape('RESPONSE', 'X')],
     'el registro de una respuesta dice siempre que traia Content-Length'),
    (HTTP_P, '{ WANTS_HEAD, GOT_BARE,  0, IDLE,       SESSION_PASS },', '{ WANTS_HEAD, GOT_SIZED, 0, IDLE,       SESSION_PASS },',
     [session('HTTP', 12)], 'da por respuesta de un HEAD una con Content-Length'),
    # ---- sotTrace (v1.4) ----
    (TRACE_C, '(uint32_t)((bytes - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t));', '(uint32_t)(bytes / sizeof(sot_mev_t));', [trace_hostile(0, 0)],
     'cree que en la pagina entra un evento mas: no descuenta el encabezado'),
    (TRACE_C, 'if (!sot_mev_next(s->log, s->cap, &s->cursor, &out->ev)) return 0;', 'if (!sot_mev_next(s->log, s->log->cap, &s->cursor, &out->ev)) return 0;',
     [trace_hostile(1, 1)], 'le cree a la pagina cuantos eventos tiene'),
    (MEV_H, '    *out = l->ev[*cursor % cap];', '    *out = l->ev[*cursor % (cap + 1)];', [trace_hostile(2, 2)], 'lee un evento mas alla de la pagina'),
    (TRACE_C, '    r->seq = ++t->seq;', '    r->seq = t->seq++;', [trace_order(0, 0)], 'repite el numero del registro anterior'),
    (TRACE_C, '        out->source = (uint8_t)source;\n        if (!sot_mev_next', '        out->source = (uint8_t)t->turn;\n        if (!sot_mev_next',
     [trace_order(1, 1)], 'le pone a un registro la fuente que sigue en el turno'),
    (TRACE_C, '        if (sot_trace_wanted(out->ev.kind)) return 1;', '        return 1;', [trace_order(2, 2)], 'guarda tambien lo que el contrato dice que no'),
    (TRACE_C, '            uint64_t lost = written - s->cap - s->cursor;', '            uint64_t lost = written - s->cursor;', [trace_order(3, 3)],
     'dice que se perdieron mas eventos de los que fueron'),
    (TRACE_C, '    t->tail[(r->seq - 1) % TRACE_TAIL] = *r;', '    t->tail[r->seq % TRACE_TAIL] = *r;', [trace_order(0, 1)], 'guarda los recientes corridos un lugar'),
    (TRACE_C, '        if (slot >= 0 && (int)sot_trace_slot(&r->ev) != slot) continue;\n', '', [TRACE_RECENT], 'pedir los de un slot los da todos'),
    (TRACE_C, '(int)sot_trace_slot(&r->ev) != slot) continue;', 'sot_trace_slot(&r->ev) != (uint8_t)slot) continue;', [TRACE_RECENT],
     'toma un slot de 256 o mas por su resto (el defecto que este arnes encontro)'),
    (TRACE_C, 'back < have && n < max; back++)', 'back < have && n <= max; back++)', [TRACE_RECENT], 'deja un registro mas que el tope pedido'),
    # ---- Z Server (v1.1) ----
    (ZSURFACE_C, '    if (mine->active_buf_idx >= mine->num_bufs) return ZS_E_INDEX;\n', '', [ZS_SNAPSHOT], 'no mira que el indice de buffer exista'),
    (ZSURFACE_C, '    uint32_t span = mine->stride * mine->height;\n    if ((offset & 3u) || (uint64_t)offset + span > (uint64_t)frame_bytes) return ZS_E_BOUNDS;',
     '    uint32_t span = mine->stride * mine->height;\n    if ((offset & 3u) || offset + span > frame_bytes) return ZS_E_BOUNDS;', [ZS_SNAPSHOT],
     'suma el offset en 32 bits: da la vuelta'),
    (ZSURFACE_C, '    return judge(&mine, frame_bytes, out);\n}', '    zs_status_t status = judge(&mine, frame_bytes, out);\n    out->height = ZS_LOAD(shared->height);\n    return status;\n}',
     [ZS_SNAPSHOT], 'vuelve a leer el alto de la pagina despues de validarlo (TOCTOU)'),
    (ZSURFACE_C, '    uint32_t offset = mine->buf_offset[mine->active_buf_idx];', '    uint32_t offset = mine->buf_offset[ZS_LOAD(mine->active_buf_idx)];',
     [ZS_SNAPSHOT], 'elige el buffer con otra lectura del indice'),
    (ZSURFACE_C, 'mine->stride < mine->width * 4u || ', '', [ZS_SNAPSHOT], 'acepta un stride menor que el ancho'),
    (ZSURFACE_C, ' || mine->height > Z_SURFACE_SIDE_MAX) return ZS_E_SIZE;', ') return ZS_E_SIZE;', [ZS_SNAPSHOT], 'no le pone tope al alto: el producto desborda'),
    (ZSURFACE_C, '&& snap.surface_id == surface_id) {', ') {', [ZS_FIND], 'devuelve la primera superficie valida, sea de quien sea'),
    (ZSURFACE_C, '    if (mine->format != Z_FORMAT_ARGB8888 && mine->format != Z_FORMAT_XRGB8888) return ZS_E_FORMAT;\n', '', [ZS_STABLE], 'acepta cualquier formato'),
    (ZSCENE_C, 'if (id < 0 || view->win[id].used || !rect_ok(e)) {', 'if (id < 0 || !rect_ok(e)) {', [zscene('APPLY', 4)], 'pone dos veces la misma superficie'),
    (ZSCENE_C, 'if (id < 0 || view->win[id].used || !rect_ok(e)) {', 'if (id < 0 || view->win[id].used) {', [zscene('APPLY', 4)], 'acepta un rectangulo imposible'),
    (ZSCENE_C, '    uint32_t count = mine->count < Z_SCENE_MAX ? mine->count : Z_SCENE_MAX;', '    uint32_t count = mine->count;', [zscene('APPLY', 4)],
     'cree la cantidad de entradas que dice z-wm'),
    (ZSCENE_C, 'if (focus >= 0 && view->win[focus].used && view->win[focus].visible) {', 'if (focus >= 0) {', [zscene('APPLY', 4)],
     'le da el foco a una ventana que no esta en la vista'),
    (SCENE_C, "    if (y < SCENE_BAR_H) {\n        z = SCENE_ZONE_BAR;             /* la barra tapa cualquier ventana */\n    } else {", '    {', [zscene('HIT', 4)],
     'un clic sobre la barra le pega a la ventana de abajo'),
    (SCENE_C, '            if (w->visible && rect_has(w->outer, x, y)) {', '            if (rect_has(w->outer, x, y)) {', [zscene('HIT', 4)], 'le pega a una ventana que no se ve'),
    (DECOR_C, '    if (!scene_rect_intersect(r, screen, &r)) return;\n    for (int j', '    for (int j', [ZSC_BLIT], 'copia sin recortar contra la pantalla'),
    (DECOR_C, '    if (!scene_rect_intersect(content, buffer, &r)) return;\n', '    r = content;\n', [ZSC_BLIT], 'copia todo el contenido aunque el buffer sea mas chico'),
]


def place(path):
    """Una ruta de las tablas de arriba, en el árbol. `@gen` es donde el build deja lo generado."""
    return BUILD / 'gen' / path[len('@gen/'):] if path.startswith('@gen') else ROOT / path


def command(case, overlay=None):
    """La línea de cbmc de un caso. `overlay`: (ruta original, directorio con su copia cambiada)."""
    sources, includes, options = SOURCES[case.family]
    line = [str(CBMC)] + ['-D' + d for d in case.defines] + ['--unwind', str(case.unwind)] + CHECKS + options + case.options
    changed, copy = overlay or (None, None)
    if copy:
        line.append('-I' + str(copy))
    line += ['-I' + str(BUILD / 'gen' if i == '@gen' else ROOT / i) for i in includes]
    line.append(str(ROOT / (HARNESS % case.family)))
    return line + [str(copy / Path(s).name if s == changed else ROOT / s) for s in sources]


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))


def verdict(case, tag, overlay=None):
    """Corre un caso: ('ok' | 'falla' | 'no concluye', propiedades, segundos, MiB, lo que falló)."""
    log = OUT / ('%s.log' % re.sub(r'[^\w=.-]+', '_', '%s_%s' % (case.family, tag)))
    start = time.time()
    with open(log, 'w') as f:
        proc = subprocess.Popen(command(case, overlay), stdout=f, stderr=subprocess.STDOUT, cwd=OUT, preexec_fn=limits)
        timed_out = False
        while True:
            pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
            if pid:
                break
            if time.time() - start > case.limit:
                proc.kill()
                timed_out = True
                _, status, usage = os.wait4(proc.pid, 0)
                break
            time.sleep(0.02)
        proc.returncode = os.waitstatus_to_exitcode(status)
    text = log.read_text(errors='replace')
    counted = re.search(r'\*\* (\d+) of (\d+) failed', text)
    failed = re.findall(r'^\[(\S+)\] (?:line \d+ )?(.*): FAILURE$', text, re.M)
    if proc.returncode == 0 and 'VERIFICATION SUCCESSFUL' in text and counted and counted.group(1) == '0':
        result = 'ok'
    elif proc.returncode == 10 and failed:
        result = 'falla'
    else:
        result = 'no concluye'
        failed = [('', 'vencio a los %d s' % case.limit if timed_out else 'cbmc salio con %s: %s' % (proc.returncode, log))]
    return result, int(counted.group(2)) if counted else 0, time.time() - start, usage.ru_maxrss // 1024, failed


def default_jobs(family):
    """Cuántos casos a la vez: los que entran en la memoria libre, sin tomar todos los procesadores."""
    available = int(re.search(r'MemAvailable:\s+(\d+)', Path('/proc/meminfo').read_text()).group(1)) * 1024
    return max(1, min((os.cpu_count() or 2) * 2 // 3, available // 2 // MEMORY_PER_JOB.get(family, MEMORY_PER_JOB_OTHERS)))


def run_cases(cases, jobs):
    failed = False
    for family in dict.fromkeys(c.family for c in cases):
        with ThreadPoolExecutor(jobs or default_jobs(family)) as pool:
            mine = list(pool.map(lambda c: (c, verdict(c, c.name)), [c for c in cases if c.family == family]))
        bad = [(c, v) for c, v in mine if v[0] != 'ok']
        failed = failed or bool(bad)
        print('  %s %s: %d casos, %d propiedades; el mas largo %.0f s y %d MiB' % (
            'ok   ' if not bad else 'FALLA', FAMILIES[family], len(mine), sum(v[1] for _, v in mine),
            max(v[2] for _, v in mine), max(v[3] for _, v in mine)))
        for case, v in bad[:12]:
            print('        %s [%s] %s' % (v[0].upper(), case.name, '; '.join(sorted({d for _, d in v[4]})[:3])))
    return failed


def plant(index, mutant):
    path, old, new, _, _ = mutant
    text = place(path).read_text()
    if old not in text:
        raise SystemExit('el defecto %d ya no se puede plantar: no esta %r en %s' % (index, old, path))
    copy = OUT / 'mutants' / str(index)
    # Una cabecera se busca por -I: la copia conserva la parte de la ruta con que se la incluye.
    include = 'core/ipc_contracts/include/'
    target = copy / (path[len(include):] if path.startswith(include) else Path(path).name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text.replace(old, new, 1))
    return path, copy


def run_mutants(families, jobs):
    shutil.rmtree(OUT / 'mutants', ignore_errors=True)
    todo = [(i, m) for i, m in enumerate(MUTANTS, 1) if m[3][0].family in families]
    planted = {i: plant(i, m) for i, m in todo}
    with ThreadPoolExecutor(jobs or min(default_jobs(f) for f in families)) as pool:
        results = list(pool.map(lambda im: [verdict(c, 'mutant%d' % im[0], planted[im[0]]) for c in im[1][3]], todo))
    missed = 0
    for (i, m), verdicts in zip(todo, results):
        found = [d for v in verdicts if v[0] == 'falla' for _, d in v[4]]
        missed += not found
        print('  %s defecto %2d, %s: %s%s' % ('ok   ' if found else 'FALLA', i, Path(m[0]).name, m[4],
                                             ' -> ' + found[0] if found else ' -> NO SE DETECTA (%s)' % verdicts[0][0]))
    print('  defectos plantados detectados: %d de %d' % (len(todo) - missed, len(todo)))
    return missed > 0


def main():
    sys.stdout.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--mutants', action='store_true')
    parser.add_argument('--jobs', type=int, default=0)
    parser.add_argument('--only', default='', help='solo los casos cuyo nombre contiene este texto')
    parser.add_argument('families', nargs='*', metavar='FAMILIA')
    args = parser.parse_args()
    if not set(args.families) <= set(FAMILIES):
        parser.error('las familias son: ' + ', '.join(FAMILIES))
    if not CBMC.exists():
        print('CBMC no esta en third_party/_cache: correr third_party/fetch_verify.sh')
        return 77
    if not (BUILD / 'gen/mcp1_envelope.h').exists():
        print('falta %s/gen/mcp1_envelope.h, que genera el build: correr make' % BUILD)
        return 1
    OUT.mkdir(parents=True, exist_ok=True)
    families = args.families or list(FAMILIES)
    start = time.time()
    print('CBMC %s%s' % (
        subprocess.run([str(CBMC), '--version'], capture_output=True, text=True).stdout.split()[0],
        ', defectos plantados' if args.mutants else ''))
    failed = run_mutants(families, args.jobs) if args.mutants else run_cases([c for c in all_cases() if c.family in families and args.only in c.name], args.jobs)
    print('  %.0f s' % (time.time() - start))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
