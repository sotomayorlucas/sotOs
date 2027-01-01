#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verificación acotada con CBMC del C escrito a mano de la frontera.

  dnp3      mercury/dnp3/dnp3_link.c, la etapa de enlace escrita a mano
  ring      core/ipc_contracts/include/sot/ring.h, el anillo de un solo escritor
  capsule   mercury/capsules/capsule_open.c y capsule_seal.c, con el reconocedor generado de MCP1
  resp      mercury/resp/resp_wire.c, los largos en decimal de RESP, escritos a mano
  session   mercury/gate/session.c y las tablas de sesión de DNP3 y de RESP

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

uso: tests/cbmc/run.py [--mutants] [--jobs N] [FAMILIA ...]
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
MEMORY_PER_JOB = {'resp': 1000 * 1024 ** 2}
MEMORY_PER_JOB_OTHERS = 300 * 1024 ** 2

CHECKS = ['--no-standard-checks', '--bounds-check', '--pointer-check', '--pointer-overflow-check',
          '--signed-overflow-check', '--undefined-shift-check', '--div-by-zero-check', '--unwinding-assertions']


class Case:
    def __init__(self, family, name, defines, unwind, options=()):
        self.family, self.name, self.defines, self.unwind, self.options = family, name, defines, unwind, list(options)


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
                ['mercury/gate', 'mercury/dnp3', 'mercury/resp', 'core/ipc_contracts/include', '@gen'],
                ['--slice-formula', '--drop-unused-functions']),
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
    'zsurface': 'Z Server, superficies: con la pagina del cliente cambiando en cada lectura, lo aceptado cabe en su region',
    'zscene': 'Z Server, escena y recorte: la vista, a que le pega el puntero y la copia final de pixeles',
}
DNP3_USER_MAX = 250
CAPSULE_PAYLOAD_MAX = 292
RING_CAPS = (1, 4, 8, 16, 23, 32)       # bytes de datos: potencias de 2, y una que no lo es
RESP_LEN_MAX = 20
SESSION_STEPS = 6
FIFO_CAPS = (1, 4, 8, 16, 23)           # dos registros simbólicos en 32 bytes ya no entran en el tiempo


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


ZS_SNAPSHOT = Case('zsurface', 'snapshot', ['HARNESS_SNAPSHOT', 'HOSTILE_PAGE'], 6)
ZS_PIXEL = Case('zsurface', 'pixel', ['HARNESS_SNAPSHOT', 'HOSTILE_PAGE', 'PIXEL_SIDE=64u'], 6)
# Con la página hostil cada lectura ya devuelve cualquier cosa: reintentar la copia no agrega casos.
ZS_FIND = Case('zsurface', 'find', ['HARNESS_FIND', 'HOSTILE_PAGE', 'COPY_TRIES=1'], 6)
ZS_STABLE = Case('zsurface', 'stable', ['HARNESS_STABLE'], 6)
ZSC_BLIT = Case('zscene', 'blit', ['HARNESS_BLIT'], 6)


def zscene(what, n):
    return Case('zscene', '%s n=%d' % (what.lower(), n), ['HARNESS_' + what, 'SCENE_MAX_WIN=%d' % n, 'Z_SCENE_MAX=%du' % n], n + 2)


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
    cases += [session('SELECT', 20), session('TURN', 12), session('ENGINE', 10)]
    cases += [ZS_SNAPSHOT, ZS_PIXEL, ZS_FIND, ZS_STABLE, zscene('APPLY', 4), zscene('APPLY', 6), zscene('HIT', 4), ZSC_BLIT]
    cases += [CAPSULE_OPEN] + [capsule_seal(n) for n in range(CAPSULE_PAYLOAD_MAX + 8, -1, -1)]
    return cases


# (archivo, texto, reemplazo, casos que lo tienen que encontrar, qué defecto es)
RING_H = 'core/ipc_contracts/include/sot/ring.h'
LINK_C, OPEN_C, SEAL_C = 'mercury/dnp3/dnp3_link.c', 'mercury/capsules/capsule_open.c', 'mercury/capsules/capsule_seal.c'
RESP_C, SESSION_C = 'mercury/resp/resp_wire.c', 'mercury/gate/session.c'
ZSURFACE_C, ZSCENE_C, SCENE_C, DECOR_C = (('userland/zserver/%s.c' % n) for n in ('zsurface', 'zscene', 'scene', 'decor'))
DNP3_P, RESP_P = 'mercury/gate/proto_dnp3.c', 'mercury/gate/proto_resp.c'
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
            if time.time() - start > TIME_LIMIT:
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
        failed = [('', 'vencio a los %d s' % TIME_LIMIT if timed_out else 'cbmc salio con %s: %s' % (proc.returncode, log))]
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
    target = copy / ('sot/ring.h' if path == RING_H else Path(path).name)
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
    failed = run_mutants(families, args.jobs) if args.mutants else run_cases([c for c in all_cases() if c.family in families], args.jobs)
    print('  %.0f s' % (time.time() - start))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
