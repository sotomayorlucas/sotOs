#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sotWeb en QEMU (v1.5): el panel web del operador, de punta a punta y por la red.

Qué comprueba, en el orden en que lo haría alguien que no confía:

 1. CERRADO. Recién arrancado el panel no entrega nada de /api: nadie pidió el token todavía.
 2. SIN TOKEN. Con el panel abierto, lo único que se obtiene sin token es la página (tres archivos,
    que no cargan nada de afuera). Estado, capacidades, paquete y acciones contestan 401, no pasa
    nada en el sistema, y el intento queda en sotTrace. En la dirección de un señuelo el puerto no
    existe. Los pedidos mal formados se rechazan con su código y el panel sigue atendiendo.
 3. CON TOKEN. El estado coincide con el sistema; el mapa de capacidades es el del SDF con que se
    armó la imagen; cada acción de la lista hace lo que dice (y se ve por la red, no solo en el
    panel), queda en sotTrace a nombre del panel, y lo que no está en la lista no se hace.
 4. EL PAQUETE FORENSE bajado del panel vale para tools/verify_forensic_bundle.py y trae lo que el
    panel hizo.
 5. CUPO. Ocho conexiones que no piden nada ocupan el cupo del panel y NO el de un slot; a los diez
    segundos se las corta y el panel vuelve.
 6. OTRO ARRANQUE. El token viejo ya no vale.

El token se calcula acá igual que lo calcula sotfs: sale de su semilla de firma, que en una imagen
de desarrollo es pública. Es el límite que dice ARCHITECTURE.md, sección 6, y esta prueba lo usa.

Uso: webapp_qemu.py
"""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import board
import verify_forensic_bundle as bundle
from qemu_harness import SLOW, Qemu, blank_disk
from smoke_qemu import BAD_PROTO, READ_0_2, READ_100, WRITE_100, exchange
from sotfs_serial import no_pd_faulted
from verify_evidence import read_key

KEY = os.path.join(board.BUILD, 'gen', 'keys', 'sotfs_pk.h')
SEED = os.path.join(board.BUILD, 'gen', 'keys', 'sotfs_sk.h')
CAPS = os.path.join(board.BUILD, 'gen', 'web_caps.json')
DOMAIN = b'sotOs Clementina: token de operador de sotWeb v1\0'
ACT = {'atenuar': 1, 'perfil': 2, 'reset': 3, 'zwm': 4, 'paquete': 5}       # SOT_WEB_ACT_* (sot/web.h)

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail)[:300] + ']') if detail != '' and not cond else ''))
    return bool(cond)


def until(condition, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.4)
    return False


# ---- el token, como lo calcula sotfs ----

def seed():
    text = open(SEED, encoding='utf-8').read()
    body = re.search(r'mc_sotfs_seed\[32\]\s*=\s*\{([^}]*)\}', text).group(1)
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]{2})', body))


def token_for(mounts):
    return hashlib.sha256(DOMAIN + seed() + mounts.to_bytes(8, 'little')).hexdigest()[:24]


def mounts_of(q):
    found = re.findall(r'sotfs: montado \(#(\d+)\)', q.serial())
    return int(found[-1]) if found else 0


# ---- HTTP, a mano: una conexión, un pedido, y leer hasta que cierren ----

def raw(q, data, port=None, timeout=10):
    """Lo que vuelve por esos bytes: (código, cabeceras, cuerpo), o (0, {}, b'') si cortaron sin contestar."""
    try:
        s = socket.create_connection(('127.0.0.1', port or q.host_port_web), timeout=5)
    except OSError:
        return 0, {}, b''
    s.settimeout(timeout * SLOW)            # en una máquina lenta la respuesta tarda más, no falta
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
    head, _, body = got.partition(b'\r\n\r\n')
    lines = head.decode('latin-1').split('\r\n')
    m = re.match(r'HTTP/1\.1 (\d{3}) ', lines[0]) if lines else None
    if not m:
        return 0, {}, b''
    headers = dict((k.lower(), v.strip()) for k, _, v in (row.partition(':') for row in lines[1:]))
    return int(m.group(1)), headers, body


def call(q, method, path, token=None, body=b''):
    head = '%s %s HTTP/1.1\r\nHost: panel\r\n' % (method, path)
    if token is not None:
        head += 'X-Sot-Token: %s\r\n' % token
    if body:
        head += 'Content-Length: %d\r\n' % len(body)
    answer = raw(q, head.encode() + b'\r\n' + body)
    # Una consulta que quedó sin respuesta (la conexión no llegó a abrirse, o venció) se repite una
    # vez: leer no cambia nada. Un pedido de acción NO se repite: podría hacerse dos veces.
    if answer[0] == 0 and method == 'GET':
        time.sleep(1)
        answer = raw(q, head.encode() + b'\r\n' + body)
    return answer


def state(q, token, since=0):
    code, _, body = call(q, 'GET', '/api/state?since=%d' % since, token)
    if code == 503:                 # sot_trace estaba escribiendo su página: el panel dice que se pruebe de nuevo
        time.sleep(0.5)
        code, _, body = call(q, 'GET', '/api/state?since=%d' % since, token)
    return json.loads(body) if code == 200 else None


def act(q, token, body):
    """Manda una acción y espera a que la consola la atienda: ('ok' | 'rechazado' | el código HTTP)."""
    code, _, answer = call(q, 'POST', '/api/action', token, body.encode())
    if code != 202:
        return code
    seq = json.loads(answer)['pedido']
    done = {}

    def attended():
        done['state'] = state(q, token)
        return done['state'] is not None and done['state']['panel']['atendido'] >= seq
    if not until(attended, 20 * SLOW):
        return 'sin atender'
    return done['state']['panel']['resultado']


def feed(q, token):
    """Todos los registros de sotTrace que el panel todavía tiene, del más viejo al más nuevo."""
    s = state(q, token)
    return s['traza']['registros'] if s else []


def seen(q, token, kind, **fields):
    return [r for r in feed(q, token) if r['tipo'] == kind and all(r[k] == v for k, v in fields.items())]


def boot(disk):
    q = Qemu(disk=disk)
    q.wait_serial('mercury_gate: listo', 60, split_ok=True)
    q.wait_serial('sot_web: listo', 30, split_ok=True)
    q.wait_serial('sotfs: montado', 40, split_ok=True)
    q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
    time.sleep(5)
    return q


# ---- 0. lo que se puede comprobar sin arrancar nada ----

def static_checks():
    print('0. sin arrancar: la pagina no carga nada de afuera, y la tabla de slots es la de la frontera')
    ui = os.path.join(board.ROOT, 'userland', 'sotweb', 'ui')
    text = ''.join(open(os.path.join(ui, f), encoding='utf-8').read() for f in ('index.html', 'app.css', 'app.js'))
    outside = re.findall(r'''(?:src|href|action)\s*=\s*["'](?!/|data:,)[^"']*|url\(\s*["']?(?!data:)[a-z]+:|@import|https?://|//[a-z0-9.-]+\.[a-z]{2,}/''', text)
    check('los tres archivos de la pagina no nombran ningun otro servidor (cero CDN)', not outside, outside[:3])
    check('ni traen script o estilo en linea, ni arman HTML con texto del sistema',
          not re.search(r'<script(?![^>]*\bsrc=)|<style|\son[a-z]+\s*=|innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\(', text))
    # layout.h dice qué es cada slot para mostrarlo; lo que vale es la tabla de mercury_gate.
    layout = open(os.path.join(board.ROOT, 'system', 'include', 'layout.h'), encoding='utf-8').read()
    gate = open(os.path.join(board.ROOT, 'mercury', 'gate', 'gate.c'), encoding='utf-8').read()
    kinds = re.findall(r'"([^"]+)"', re.search(r'#define L_SLOT_KINDS\s+\{([^}]*)\}', layout).group(1))
    protos = re.findall(r'"([^"]+)"', re.search(r'#define L_SLOT_PROTOS\s+\{([^}]*)\}', layout).group(1))
    rows = re.findall(r'\.label = "slot(\d)", \.kind = "(\w+)".*?\.proto = &(\w+)', gate, re.S)
    names = {'proto_modbus_tcp': 'Modbus/TCP', 'proto_dnp3': 'DNP3', 'proto_resp': 'RESP', 'proto_http': 'HTTP/1.1'}
    check('motor y protocolo de cada slot en layout.h son los de la tabla de mercury_gate',
          len(rows) == len(kinds) == len(protos) and all(kinds[int(n)] == kind and protos[int(n)] == names[proto] for n, kind, proto in rows),
          (rows, kinds, protos))


# ---- 1 y 2 ----

def closed_and_tokenless(q):
    print('1. recien arrancado: cerrado')
    code, headers, body = call(q, 'GET', '/')
    check('la pagina se sirve', code == 200 and b'sotOs' in body and headers.get('content-type', '').startswith('text/html'), (code, headers))
    check('con politica de contenido que no deja cargar nada de otro origen, ni en un marco',
          "default-src 'none'" in headers.get('content-security-policy', '') and "script-src 'self'" in headers['content-security-policy']
          and headers.get('x-frame-options') == 'DENY' and headers.get('x-content-type-options') == 'nosniff'
          and headers.get('cache-control') == 'no-store', headers)
    good = token_for(mounts_of(q))
    check('el token correcto todavia no abre nada: el operador no lo pidio', call(q, 'GET', '/api/state', good)[0] == 503
          and call(q, 'POST', '/api/action', good, b'accion=zwm')[0] == 503, call(q, 'GET', '/api/state', good)[:1])

    print('2. el operador pide el token (`web token`); sin el, nada')
    q.type('web token\n')
    check('con `web token` el panel abre', until(lambda: call(q, 'GET', '/api/state', good)[0] == 200, 15), call(q, 'GET', '/api/state', good)[0])
    check('el token no sale por el serie de depuracion: solo se ve en la terminal del operador', good not in q.serial())
    before = state(q, good)
    for path in ('/api/state', '/api/caps', '/api/bundle'):
        check('GET %s sin token: 401' % path, call(q, 'GET', path)[0] == 401 and call(q, 'GET', path, 'f' * 24)[0] == 401)
    check('con el token de otro arranque: 401', call(q, 'GET', '/api/state', token_for(mounts_of(q) + 1))[0] == 401)
    check('con el token y algo mas pegado: 401', call(q, 'GET', '/api/state', good + '0')[0] == 401 and call(q, 'GET', '/api/state', good[:23])[0] == 401)
    # Un token distinto cuyo SHA-256 empieza igual que el del bueno: si se comparara solo el comienzo, entraría.
    first = hashlib.sha256(good.encode()).digest()[0]
    near = next(t for t in ('%024x' % n for n in range(1, 100000)) if t != good and hashlib.sha256(t.encode()).digest()[0] == first)
    check('con un token cuyo hash empieza igual que el del bueno: 401 (se compara entero)', call(q, 'GET', '/api/state', near)[0] == 401)
    check('el token en la URL no vale: va en su cabecera', call(q, 'GET', '/api/state?token=' + good)[0] == 401)
    check('una accion sin token: 401', call(q, 'POST', '/api/action', None, b'accion=perfil&arg=deception')[0] == 401)
    time.sleep(1.5)
    after = state(q, good)
    check('y no paso nada: el perfil sigue en hardening y la consola no atendio ningun pedido',
          after['frontera']['perfil'] == 'hardening' and after['panel']['atendido'] == before['panel']['atendido'], after['panel'])
    check('los intentos quedan contados, y en sotTrace a nombre de la consola', after['panel']['sin_token'] >= 9
          and until(lambda: seen(q, good, 'WEB-SIN-TOKEN', fuente='orch'), 10), after['panel'])
    check('en la direccion de un señuelo el puerto del panel no existe', raw(q, b'GET / HTTP/1.1\r\nHost: x\r\n\r\n', q.host_port_web_decoy, 4)[0] == 0)

    print('   pedidos mal formados')
    cases = [(505, 'HTTP/1.0', b'GET / HTTP/1.0\r\nHost: x\r\n\r\n'),
             (400, 'fin de linea con LF solo', b'GET / HTTP/1.1\nHost: x\n\n'),
             (400, 'Transfer-Encoding', b'POST /api/action HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'),
             (400, 'dos Content-Length', b'POST /api/action HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd'),
             (400, 'sin Host', b'GET / HTTP/1.1\r\n\r\n'),
             (405, 'DELETE', b'DELETE /api/state HTTP/1.1\r\nHost: x\r\n\r\n'),
             (405, 'OPTIONS (nadie de otro origen averigua que se permite)', b'OPTIONS /api/action HTTP/1.1\r\nHost: x\r\nOrigin: http://otro\r\n\r\n'),
             (413, 'un cuerpo de 4 KiB', b'POST /api/action HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n' + b'a' * 4096),
             (431, 'cabeceras de 6 KiB', b'GET / HTTP/1.1\r\nHost: x\r\nX-A: ' + b'a' * 6000 + b'\r\n\r\n'),
             (404, 'una ruta que no existe', b'GET /admin HTTP/1.1\r\nHost: x\r\n\r\n'),
             (404, 'salir de la raiz', b'GET /../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n'),
             (405, 'POST a la pagina', b'POST / HTTP/1.1\r\nHost: x\r\n\r\n')]
    for want, what, data in cases:
        got = raw(q, data)[0]
        check('%s: %d' % (what, want), got == want, got)
    check('basura que no es HTTP: 400', raw(q, b'\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03' + b'\r\n\r\n')[0] == 400)
    check('y el panel sigue atendiendo', call(q, 'GET', '/app.js')[0] == 200 and state(q, good) is not None)
    return good


# ---- 3 ----

def with_token(q, token):
    print('3. con token: lo que muestra es lo que hay')
    s = state(q, token)
    slots = {x['n']: x for x in s['slots']}
    want = {0, 2, 3, 5} | ({1} if board.has_sothyper() else set()) | ({4, 6} if board.has_dave() else set())
    check('los slots de esta placa, ni uno mas', set(slots) == want, sorted(slots))
    check('el slot 0: LucAs, Modbus/TCP en 10.0.2.15:502, de produccion, rw y corriendo',
          (slots[0]['motor'], slots[0]['protocolo'], slots[0]['ip'], slots[0]['puerto'], slots[0]['senuelo'], slots[0]['atenuacion'],
           slots[0]['estado']) == ('LucAs', 'Modbus/TCP', '10.0.2.15', 502, False, 'rw', 'corriendo'), slots[0])
    check('el slot 3 es un señuelo con direccion propia y huella de Linux',
          (slots[3]['ip'], slots[3]['puerto'], slots[3]['senuelo'], slots[3]['huella']) == ('10.0.2.16', 6379, True, 'linux'), slots[3])
    check('la placa y el escritorio', s['sistema']['placa'] == 'qemu_virt_' + board.ARCH and s['zserver']['presente'] is True, s['sistema'])
    code, headers, body = call(q, 'GET', '/api/caps', token)
    built = json.load(open(CAPS, encoding='utf-8'))
    caps = json.loads(body) if code == 200 else {}
    check('el mapa de capacidades es, byte por byte, el que se genero del SDF de esta imagen', code == 200 and caps == built
          and body.strip() == open(CAPS, 'rb').read().strip(), code)
    me = next((p for p in caps.get('pds', []) if p['n'] == 'sot_web'), {'m': [], 'c': []})
    writable = sorted(mr for mr, perms in me['m'] if 'w' in perms)
    check('y dice de sot_web lo que comprueba check_sdf: escribe su salida a la red, su pagina de acuse y sus pedidos, y nada mas',
          writable == ['mr_stream_net_web_a2b_ack', 'mr_stream_net_web_b2a', 'mr_web_bundle_ack', 'mr_web_req']
          and sorted(peer for _, peer in me['c']) == ['net_stack', 'sotfs', 'sotsh_orch'], (writable, me['c']))

    print('   la traza en vivo')
    last = s['traza']['ultimo']
    check('pedir desde el ultimo no trae nada', state(q, token, last)['traza']['registros'] == [])
    exchange(q, [BAD_PROTO])
    check('un mensaje fuera de contrato al slot 0 aparece en el panel: RECHAZA, slot 0, con sus primeros bytes',
          until(lambda: [r for r in state(q, token, last)['traza']['registros']
                         if r['tipo'] == 'RECHAZA' and r['slot'] == 0 and r['cabeza'] == BAD_PROTO], 10),
          state(q, token, last)['traza']['registros'][-3:])
    fresh = state(q, token, last)['traza']['registros']
    check('los numeros no saltan', [r['seq'] for r in fresh] == list(range(last + 1, last + 1 + len(fresh))), [r['seq'] for r in fresh])
    # Lo que manda un desconocido viaja como hexadecimal: no puede ser otra cosa que texto.
    hostile = b'GET /<script>alert(1)</script> HTTP/1.1\r\nHost: "x"\r\n\r\n'
    raw(q, hostile, q.host_port5, 3)
    code, headers, body = call(q, 'GET', '/api/state', token)
    check('lo que mando un desconocido al slot HTTP llega al panel solo como hexadecimal, en JSON valido',
          code == 200 and headers.get('content-type') == 'application/json' and b'<script' not in body
          and hostile[:32].hex().encode() in body and json.loads(body), body[-300:])

    print('   acciones: cada una hace lo que dice, y se ve por la red')
    check('atenuar el slot 0 a solo lectura', act(q, token, 'accion=atenuar&slot=0&arg=ro') == 'ok')
    check('el panel lo muestra', until(lambda: {x['n']: x for x in state(q, token)['slots']}[0]['atenuacion'] == 'ro', 10))
    answers = exchange(q, [READ_0_2, WRITE_100])
    check('y es cierto: por la red, leer del slot 0 anda y escribir no pasa', answers[0].startswith('0001000000') and not answers[1].startswith('00020000000601060064'), answers)
    check('queda en sotTrace: WEB-ACCION a nombre de la consola, y el ATENUA de esa escritura',
          until(lambda: seen(q, token, 'WEB-ACCION', fuente='orch', slot=0, estado=ACT['atenuar']) and seen(q, token, 'ATENUA', slot=0), 10),
          [(r['tipo'], r['slot'], r['estado']) for r in feed(q, token)][-8:])
    check('volver a rw', act(q, token, 'accion=atenuar&slot=0&arg=rw') == 'ok'
          and until(lambda: exchange(q, [WRITE_100, READ_100])[1].endswith('0abc'), 10))
    check('perfil deception', act(q, token, 'accion=perfil&arg=deception') == 'ok'
          and until(lambda: state(q, token)['frontera']['perfil'] == 'deception', 10))
    answer = exchange(q, [BAD_PROTO])[0]
    check('y es cierto: lo que antes se cortaba ahora recibe un señuelo', answer not in ('', 'timeout'), answer)
    check('perfil hardening', act(q, token, 'accion=perfil&arg=hardening') == 'ok'
          and until(lambda: state(q, token)['frontera']['perfil'] == 'hardening', 10) and exchange(q, [BAD_PROTO])[0] == '')
    check('reset del slot 2', act(q, token, 'accion=reset&slot=2') == 'ok'
          and until(lambda: seen(q, token, 'SLOT-ARRANCA', fuente='orch', slot=2), 10))
    check('el slot 0 no se entero', exchange(q, [READ_0_2])[0].startswith('0001000000'))
    restarts = state(q, token)['zserver']['reinicios_wm']
    check('reiniciar z-wm', act(q, token, 'accion=zwm') == 'ok'
          and until(lambda: state(q, token)['zserver']['reinicios_wm'] == restarts + 1, 15), state(q, token)['zserver'])
    check('z_core lo anoto como un reinicio pedido por el operador, no como una falla',
          until(lambda: seen(q, token, 'WM-REINICIO', fuente='z_core'), 10) and not seen(q, token, 'WM-FALTA'))

    print('   lo que no esta en la lista no se hace')
    for body in ('accion=apagar', 'accion=atenuar&slot=0&arg=wo', 'accion=reset&slot=0&slot=2', 'accion=zwm;reboot', 'accion=exec&arg=sh',
                 'accion=atenuar&slot=00&arg=ro', 'accion=6'):
        got = act(q, token, body)
        if got == 0:                    # quedó sin respuesta: un pedido que se rechaza se puede repetir
            got = act(q, token, body)
        check('`%s`: 400' % body, got == 400, got)
    check('un slot que no existe lo rechaza la consola, y queda anotado', act(q, token, 'accion=reset&slot=9') == 'rechazado'
          and until(lambda: seen(q, token, 'WEB-RECHAZADA', fuente='orch'), 10))
    check('sigue todo en su lugar: perfil hardening, slot 0 en rw', state(q, token)['frontera']['perfil'] == 'hardening'
          and {x['n']: x for x in state(q, token)['slots']}[0]['atenuacion'] == 'rw')


# ---- 4 ----

def forensic_bundle(q, token):
    print('4. el paquete forense, bajado del panel')
    check('antes de pedirlo no hay nada que bajar: 409', call(q, 'GET', '/api/bundle', token)[0] == 409)
    check('pedirlo', act(q, token, 'accion=paquete') == 'ok')
    check('queda listo', until(lambda: state(q, token)['panel']['paquete'] == 'listo', 40), state(q, token)['panel'])
    size = state(q, token)['panel']['paquete_bytes']
    # Mientras baja (son varios cientos de KiB por un anillo chico), la producción sigue atendiendo.
    code, headers, body = call(q, 'GET', '/api/bundle', token)
    check('baja entero, con su largo', code == 200 and len(body) == size == int(headers.get('content-length', -1)) and size > 2000,
          (code, len(body), size))
    check('como archivo para guardar', 'attachment' in headers.get('content-disposition', ''), headers)
    records, seal = bundle.parse(body.decode('utf-8', 'replace'))
    bad, facts = bundle.judge(records, seal, read_key(KEY)) if seal else (['sin firma'], {})
    check('tools/verify_forensic_bundle.py lo da por bueno: firma de sotfs y cadena entera', seal is not None and not bad, bad[:2])
    kinds = [bytes.fromhex(r['ev'])[8] for r in records]
    check('y trae lo que hizo el panel: sus acciones (51), un rechazo (52) y los intentos sin token (53)',
          kinds.count(51) >= 6 and 52 in kinds and 53 in kinds, sorted(set(kinds)))
    tmp = tempfile.mkdtemp(prefix='clementina-web-')
    try:
        path = os.path.join(tmp, 'paquete.txt')
        open(path, 'wb').write(body)
        tool = subprocess.run([sys.executable, os.path.join(board.ROOT, 'tools', 'verify_forensic_bundle.py'), '--key', KEY, path],
                              capture_output=True, text=True)
        check('la herramienta, sobre el archivo bajado, sale con 0', tool.returncode == 0 and 'paquete forense: vale' in tool.stdout, tool.stdout[-200:])
        forged = body.replace(b'"slot":0', b'"slot":2', 1)
        open(path, 'wb').write(forged)
        tool = subprocess.run([sys.executable, os.path.join(board.ROOT, 'tools', 'verify_forensic_bundle.py'), '--key', KEY, path],
                              capture_output=True, text=True)
        check('con un registro cambiado, NO vale', forged != body and tool.returncode == 1, tool.stdout[-200:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check('se puede bajar otra vez, igual', call(q, 'GET', '/api/bundle', token)[2] == body)
    check('sin token no se baja', call(q, 'GET', '/api/bundle')[0] == 401)
    check('la frontera siguio atendiendo', exchange(q, [READ_0_2])[0].startswith('0001000000'))


# ---- 5 ----

def quota(q, token):
    print('5. cupo: quien llena el del panel no toca el de un slot')
    idle = []
    try:
        for _ in range(8):
            s = socket.create_connection(('127.0.0.1', q.host_port_web), timeout=5)
            s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\n')          # un pedido que no termina nunca
            idle.append(s)
        time.sleep(1.5)
        check('con ocho conexiones que no piden nada, el panel no atiende a una novena', call(q, 'GET', '/')[0] == 0)
        check('y el slot 0 atiende igual: son cupos distintos', exchange(q, [READ_0_2])[0].startswith('0001000000'))
        check('a los diez segundos se las corta y el panel vuelve', until(lambda: state(q, token) is not None, 25))
    finally:
        for s in idle:
            s.close()
    # Una conexión que pide y no lee: tampoco se queda con su lugar.
    stuck = socket.create_connection(('127.0.0.1', q.host_port_web), timeout=5)
    stuck.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    stuck.sendall(('GET /api/bundle HTTP/1.1\r\nHost: x\r\nX-Sot-Token: %s\r\n\r\n' % token).encode())
    try:
        time.sleep(1)
        check('con una descarga que nadie lee trabada, el panel atiende a los demas', until(lambda: state(q, token) is not None, 25))
    finally:
        stuck.close()


def first_boot(disk):
    q = boot(disk)
    try:
        token = closed_and_tokenless(q)
        with_token(q, token)
        forensic_bundle(q, token)
        quota(q, token)
        print('   `web off`')
        q.type('web off\n')
        check('`web off` cierra el panel: el mismo token deja de abrir', until(lambda: call(q, 'GET', '/api/state', token)[0] == 503, 15))
        check('ningun PD falto', no_pd_faulted(q), q.serial()[-400:])
        return token, mounts_of(q)
    finally:
        q.close()


def second_boot(disk, old, mounts):
    print('6. otro arranque, mismo disco')
    q = boot(disk)
    try:
        q.type('web token\n')
        fresh = token_for(mounts_of(q))
        check('es otro montaje, y el token es otro', mounts_of(q) == mounts + 1 and fresh != old, (mounts, mounts_of(q)))
        check('el nuevo abre', until(lambda: call(q, 'GET', '/api/state', fresh)[0] == 200, 15))
        check('el viejo no', call(q, 'GET', '/api/state', old)[0] == 401)
        check('ningun PD falto', no_pd_faulted(q), q.serial()[-400:])
    finally:
        q.close()


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-webapp-')
    disk = os.path.join(tmp, 'sotfs.img')
    try:
        static_checks()
        blank_disk(disk)
        token, mounts = first_boot(disk)
        second_boot(disk, token, mounts)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    good = sum(ok for _, ok in results)
    print('webapp_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
