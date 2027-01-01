#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""HTTP/1.1 estricto en QEMU (v1.3): el slot 5 detrás de la frontera, de punta a punta.

El slot 5 corre un servidor de notas (execution/lucas/guest/http) que lee HTTP con tolerancia,
como cualquier servidor. Adelante tiene a mercury_gate con el contrato estricto de
mercury/http/http_wire.h. Esta prueba habla por la red, con bytes armados a mano:

 - lo normal pasa y vuelve: GET, HEAD, POST, PUT y DELETE, varios por la misma conexión;
 - lo ambiguo no llega al servidor: Transfer-Encoding con Content-Length, dos Content-Length, un
   pedido escondido en el cuerpo de otro, líneas plegadas, pedidos encadenados, y lo que no entra
   en el límite. Se comprueba por la red (la conexión se corta) y por adentro (la nota que guarda
   el servidor no cambió, y cada rechazo quedó en sotTrace con su motivo);
 - `mercury attenuate slot5 ro`, en vivo y con una conexión ya abierta: GET y HEAD siguen pasando;
   POST, PUT, DELETE y PATCH los contesta la frontera con 405 y no llegan;
 - en deception, con el slot cerrado, la frontera contesta ella: /login, /admin y /api/v1/status
   tienen su página señuelo. Lo que manda quien cae ahí (la contraseña que prueba) queda entero en
   sotDB y sale firmado en el paquete forense, enlazado con su registro de sotTrace;
 - los vecinos no se enteran de nada.

Uso: http_qemu.py
"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))
import board
import verify_forensic_bundle as bundle
from qemu_harness import SLOW, Qemu, lines_of
from smoke_qemu import READ_0_2, exchange
from verify_evidence import read_key

KEY = os.path.join(board.BUILD, 'gen', 'keys', 'sotfs_pk.h')
HOST = b'Host: planta\r\n'
# Los motivos de rechazo de la etapa escrita a mano (mercury/http/http_wire.h), como quedan en el
# evento: PROTO_E_STAGE (64) más el motivo.
STAGE = 64
E_SIZE, E_END, E_LINE, E_TARGET, E_VERSION, E_STATUS, E_FOLD, E_HEADER, E_LIMIT, E_HOST, E_TRANSFER, E_TE_AND_CL, E_LENGTH, E_BODY = range(1, 15)
E_SESSION = 96

results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail)[:300] + ']') if detail != '' and not cond else ''))
    return bool(cond)


class Client:
    """Una conexión TCP al slot 5, para mandar bytes tal cual y leer respuestas enteras."""

    def __init__(self, q, port=None):
        self.sock = socket.create_connection(('127.0.0.1', port or q.host_port5), timeout=10)
        self.pending = b''

    def send(self, data):
        self.sock.sendall(data)

    def response(self, timeout=8.0, head=False):
        """La próxima respuesta entera: (código, cabeceras en minúscula, cuerpo). None si la conexión
        se cerró o no llegó nada a tiempo. `head`: es la de un HEAD, que no trae cuerpo."""
        deadline = time.time() + timeout * SLOW     # en una máquina lenta la respuesta tarda más, no falta
        self.sock.settimeout(0.3)
        while True:
            end = self.pending.find(b'\r\n\r\n')
            if end >= 0:
                lines = self.pending[:end].split(b'\r\n')
                headers = {}
                for line in lines[1:]:
                    name, _, value = line.partition(b':')
                    headers[name.decode('latin1').lower()] = value.strip().decode('latin1')
                need = 0 if head else int(headers.get('content-length', '0'))
                if len(self.pending) >= end + 4 + need:
                    body = self.pending[end + 4:end + 4 + need]
                    self.pending = self.pending[end + 4 + need:]
                    status = lines[0].split(b' ')
                    return int(status[1]), headers, body
            if time.time() > deadline:
                return None
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            self.pending += chunk

    def ask(self, data, **kw):
        self.send(data)
        return self.response(**kw)

    def closed(self, timeout=6.0):
        """True si el otro extremo cerró (o cortó) sin mandar nada más."""
        deadline = time.time() + timeout * SLOW     # en una máquina lenta la respuesta tarda más, no falta
        self.sock.settimeout(0.3)
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return True
            if not chunk:
                return True
            self.pending += chunk
            return False
        return False

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def get(path, extra=b''):
    return b'GET ' + path + b' HTTP/1.1\r\n' + HOST + extra + b'\r\n'


def with_body(method, path, body, extra=b''):
    return method + b' ' + path + b' HTTP/1.1\r\n' + HOST + extra + b'Content-Length: %d\r\n\r\n' % len(body) + body


def one(q, data, port=None, **kw):
    """Una conexión, un pedido, su respuesta (o None) y si la conexión quedó cortada."""
    c = Client(q, port)
    try:
        r = c.ask(data, **kw)
        return r, (c.closed(2.0) if r is None else False)
    finally:
        c.close()


def note(q, c=None):
    """La nota que tiene guardada el servidor. Con `c`, por esa conexión: el servidor del slot atiende
    de a un cliente, y mientras una conexión está abierta otra espera."""
    if c is None:
        r, _ = one(q, get(b'/api/v1/notes'))
    else:
        r = c.ask(get(b'/api/v1/notes'))
    return r[2] if r else None


def operator(q, command, wait=1.5):
    q.type(command + '\n')
    time.sleep(wait)


def trace_of_slot5(q):
    """Lo que muestra `trace slot 5`: los últimos renglones de ese slot que entran en una respuesta."""
    start = len(q.serial())
    q.type('trace slot 5\n')
    time.sleep(3.0)
    return [l for l in lines_of(q.serial()[start:].replace('\r', ''), 'sot_trace: #').split('\n') if '#' in l]


def exported(q):
    """(registros, firma, texto) del paquete forense que saca `trace export` ahora."""
    start = len(q.serial())
    q.type('trace export\n')
    try:
        q.wait_serial('sotfs: traza-firma', 90, start=start, split_ok=True)
    except TimeoutError:
        pass
    time.sleep(1.5)
    text = q.serial()[start:]
    records, seal = bundle.parse(text)
    return records, seal, text


def gate_events(records, slot, kind):
    """El estado (por qué) de cada evento de esa clase que la frontera anotó para ese slot."""
    out = []
    for r in records:
        ev = bytes.fromhex(r['ev'])
        if r['src'] == 0 and ev[8] == kind and ev[9] == slot:
            out.append(int.from_bytes(ev[12:14], 'little'))
    return out


def normal(q):
    print('lo normal pasa y vuelve')
    c = Client(q)
    r = c.ask(get(b'/'))
    check('GET / llega al servidor del slot 5 y su respuesta vuelve', r and r[0] == 200 and b'Notas de planta' in r[2], r)
    r = c.ask(get(b'/api/v1/status'))
    check('por la misma conexion, otro: el estado, en JSON', r and r[0] == 200 and r[2].startswith(b'{"status":"ok","requests":'), r)
    r = c.ask(with_body(b'POST', b'/api/v1/notes', b'bomba 2 en mantenimiento'))
    check('un POST con su cuerpo guarda la nota', r and r[0] == 201 and r[2] == b'{"saved":24}', r)
    r = c.ask(get(b'/api/v1/notes'))
    check('y un GET la devuelve', r and r[0] == 200 and r[2] == b'bomba 2 en mantenimiento', r)
    r = c.ask(b'HEAD /api/v1/notes HTTP/1.1\r\n' + HOST + b'\r\n', head=True)
    check('un HEAD trae las cabeceras, sin cuerpo y sin Content-Length', r and r[0] == 200 and 'content-length' not in r[1] and not c.pending, r)
    r = c.ask(with_body(b'PUT', b'/api/v1/notes', b'bomba 2 lista'))
    check('PUT la reemplaza', r and r[0] == 200 and note(q, c) == b'bomba 2 lista', r)
    r = c.ask(get(b'/no-existe'))
    check('un destino que el servidor no tiene: su 404, que tambien pasa', r and r[0] == 404, r)
    r = c.ask(get(b'/api/v1/notes?formato=texto', b'Accept: text/plain\r\nUser-Agent: prueba/1.0\r\n'))
    check('con otras cabeceras y una consulta en el destino, tambien', r and r[0] == 200 and r[2] == b'bomba 2 lista', r)
    c.close()
    # En pedazos, como lo parte TCP: la frontera lo entrega cuando está entero.
    c = Client(q)
    whole = with_body(b'POST', b'/api/v1/notes', b'valvula 7 cerrada')
    for piece in (whole[:9], whole[9:40], whole[40:-5], whole[-5:]):
        c.send(piece)
        time.sleep(0.3)
    r = c.response()
    check('un pedido que llega en cuatro pedazos se entrega entero, una vez', r and r[0] == 201 and note(q, c) == b'valvula 7 cerrada', r)
    c.close()


def ambiguous(q):
    print('lo ambiguo no llega al servidor')
    before = note(q)
    hidden = b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: 4\r\n\r\nROTO'
    cases = [
        ('Transfer-Encoding con Content-Length', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nROTO',
         STAGE + E_TE_AND_CL),
        ('el clasico: un pedido escondido en el cuerpo de otro, con los dos largos',
         b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n' % (5 + len(hidden)) + hidden,
         STAGE + E_TE_AND_CL),
        ('Transfer-Encoding solo', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Transfer-Encoding: chunked\r\n\r\n4\r\nROTO\r\n0\r\n\r\n', STAGE + E_TRANSFER),
        ('dos Content-Length distintos', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: 4\r\nContent-Length: 0\r\n\r\nROTO', STAGE + E_LENGTH),
        ('un Content-Length con signo', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: +4\r\n\r\nROTO', STAGE + E_LENGTH),
        ('una cabecera plegada', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'X-A: 1\r\n Content-Length: 4\r\n\r\n', STAGE + E_FOLD),
        ('un espacio antes de los dos puntos', b'POST /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length : 4\r\n\r\nROTO', STAGE + E_HEADER),
        ('fines de linea de un solo LF', b'POST /api/v1/notes HTTP/1.1\nHost: planta\nContent-Length: 4\n\nROTO' + b'\r\n\r\n', None),
        ('HTTP/1.0', b'POST /api/v1/notes HTTP/1.0\r\n' + HOST + b'Content-Length: 4\r\n\r\nROTO', STAGE + E_VERSION),
        ('sin Host', b'POST /api/v1/notes HTTP/1.1\r\nContent-Length: 4\r\n\r\nROTO', STAGE + E_HOST),
        ('un metodo que no es de los seis', b'OPTIONS /api/v1/notes HTTP/1.1\r\n' + HOST + b'\r\n', None),
        ('un GET con cuerpo', b'GET /api/v1/notes HTTP/1.1\r\n' + HOST + b'Content-Length: 4\r\n\r\nROTO', None),
    ]
    for what, data, _ in cases:
        r, cut = one(q, data, timeout=4.0)
        check('  %s: sin respuesta, y la conexion se corta' % what, r is None and cut, r)
    check('el servidor no vio ninguno: su nota es la de antes', note(q) == before, note(q))
    # Encadenados: dos pedidos en un solo envío. El primero pasa; el segundo llega con el primero sin
    # contestar, y como en HTTP las respuestas van por orden, la frontera corta en vez de arriesgar.
    c = Client(q)
    c.send(get(b'/') + with_body(b'POST', b'/api/v1/notes', b'ROTO'))
    first = c.response(timeout=4.0)
    second = c.response(timeout=3.0)
    check('dos pedidos encadenados: el segundo no se contesta nunca y la conexion se corta', second is None and c.closed(3.0), (first, second))
    c.close()
    check('y el POST encadenado no llego', note(q) == before, note(q))
    r, cut = one(q, b'GET /' + b'a' * 400 + b' HTTP/1.1\r\n' + HOST + b'\r\n', timeout=4.0)
    check('un pedido mas largo que el limite (292 bytes): se corta', r is None and cut, r)
    r, cut = one(q, b'GET / HTTP/1.1\r\n' + HOST + b''.join(b'X-%d: 1\r\n' % i for i in range(9)) + b'\r\n', timeout=4.0)
    check('mas de ocho cabeceras: no pertenece al contrato', r is None and cut, r)
    r, _ = one(q, get(b'/'))
    check('despues de todo eso, el slot sigue atendiendo', r and r[0] == 200, r)
    records, seal, _ = exported(q)
    reasons = set(gate_events(records, 5, 4))            # 4: SOT_MEV_REJECT
    wanted = {status for _, _, status in cases if status} | {E_SESSION}
    check('cada rechazo quedo en sotTrace con su motivo: los dos largos, el Transfer-Encoding, el plegado, el pedido fuera de turno',
          seal is not None and wanted <= reasons, (sorted(wanted - reasons), sorted(reasons)))
    check('y los dos que no se pudieron delimitar, como tales', len(gate_events(records, 5, 7)) >= 1, gate_events(records, 5, 7))
    kept = trace_of_slot5(q)
    check('`trace slot 5` muestra los ultimos, y nada de otro slot', kept and all('slot=5' in l for l in kept) and any('RECHAZA' in l for l in kept), kept[:3])


def read_only(q):
    print('solo lectura, en vivo')
    before = note(q)
    c = Client(q)
    r = c.ask(get(b'/'))
    check('control: con el slot en lectura y escritura, la conexion atiende', r and r[0] == 200, r)
    operator(q, 'mercury attenuate slot5 ro')
    r = c.ask(get(b'/api/v1/notes'))
    check('atenuado a solo lectura CON esa conexion abierta: el GET siguiente pasa', r and r[0] == 200 and r[2] == before, r)
    r = c.ask(b'HEAD / HTTP/1.1\r\n' + HOST + b'\r\n', head=True)
    check('y HEAD', r and r[0] == 200 and not c.pending, r)
    for method in (b'POST', b'PUT', b'PATCH'):
        r = c.ask(with_body(method, b'/api/v1/notes', b'ROTO'))
        check('  %s: lo contesta la frontera, 405 y la lista de lo que si (GET, HEAD)' % method.decode(),
              r and r[0] == 405 and r[1].get('allow') == 'GET, HEAD' and r[2] == b'', r)
    r = c.ask(b'DELETE /api/v1/notes HTTP/1.1\r\n' + HOST + b'\r\n')
    check('  DELETE: lo mismo', r and r[0] == 405 and r[1].get('allow') == 'GET, HEAD', r)
    r = c.ask(get(b'/api/v1/notes'))
    check('ninguno llego: la nota es la de antes, y la conexion siguio abierta todo el tiempo', r and r[0] == 200 and r[2] == before, r)
    operator(q, 'mercury attenuate slot5 rw')
    r = c.ask(with_body(b'POST', b'/api/v1/notes', b'tanque 3 al 80'))
    check('de vuelta en lectura y escritura, por la misma conexion: el POST pasa', r and r[0] == 201 and note(q, c) == b'tanque 3 al 80', r)
    c.close()
    kept = trace_of_slot5(q)
    check('las cuatro escrituras frenadas quedaron en sotTrace', sum(' gate ATENUA slot=5' in l for l in kept) == 4, kept[-6:])


def deception(q):
    print('deception: la frontera contesta, y guarda lo que le mandan')
    real = note(q)
    operator(q, 'mercury profile deception')
    operator(q, 'mercury attenuate slot5 none')
    c = Client(q)
    r = c.ask(get(b'/login'))
    check('/login: un formulario de ingreso, de un servidor que dice ser otro', r and r[0] == 200 and b'<form' in r[2] and r[1].get('server') == 'nginx', r)
    r = c.ask(get(b'/admin'))
    check('/admin: pide credenciales', r and r[0] == 401 and 'basic' in r[1].get('www-authenticate', '').lower(), r)
    r = c.ask(get(b'/api/v1/status'))
    check('/api/v1/status: un estado creible, que no es el del servidor de verdad', r and r[0] == 200 and b'"version":"2.4.1"' in r[2] and b'requests' not in r[2], r)
    r = c.ask(get(b'/cualquier/otra/cosa'))
    check('lo demas no existe: 404', r and r[0] == 404 and r[1].get('server') == 'nginx', r)
    r = c.ask(b'HEAD /login HTTP/1.1\r\n' + HOST + b'\r\n', head=True)
    check('un HEAD: las cabeceras del señuelo, sin cuerpo', r and r[0] == 200 and not c.pending, r)
    secret = b'user=admin&pass=Tr0ub4dor%263-planta'
    login = with_body(b'POST', b'/login', secret, b'Content-Type: application/x-www-form-urlencoded\r\n')
    r = c.ask(login)
    check('quien manda credenciales a /login recibe un rechazo creible, y la conexion sigue', r and r[0] == 200 and b'Invalid username or password' in r[2], r)
    r = c.ask(with_body(b'PUT', b'/admin', b'{"role":"root"}', b'Authorization: Basic YWRtaW46YWRtaW4=\r\n'))
    check('y a /admin con una credencial: 401 otra vez', r and r[0] == 401, r)
    c.close()
    c = Client(q)
    r = c.ask(b'POST /login HTTP/1.1\r\n' + HOST + b'Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc')
    check('a un pedido mal formado: 400, avisa que cierra, y la conexion se cierra',
          r and r[0] == 400 and r[1].get('connection') == 'close' and c.closed(4.0), r)
    c.close()
    c = Client(q)
    r = c.ask(b'GET /' + b'A' * 400 + b' HTTP/1.1\r\n' + HOST + b'\r\n')
    check('a uno que no entra en el limite: 431, y se cierra', r and r[0] == 431 and c.closed(4.0), r)
    c.close()
    operator(q, 'mercury attenuate slot5 rw')
    operator(q, 'mercury profile hardening')
    check('de vuelta en hardening, el servidor de verdad tiene su nota: ningun señuelo lo toco', note(q) == real, note(q))

    print('el paquete forense')
    records, seal, text = exported(q)
    if not check('`trace export` saca los registros, las cargas y la firma', seal is not None and len(seal[bundle.PAYLOADS]) >= 8,
                 seal and len(seal[bundle.PAYLOADS])):
        return
    public = read_key(KEY)
    bad, facts = bundle.judge(records, seal, public)
    check('el paquete vale: firma, cadena, y cada carga con su registro de sotTrace',
          not bad and facts['cargas'] == facts['cargas_con_registro'] == len(seal[bundle.PAYLOADS]), bad or facts)
    payloads = [(p, bytes.fromhex(p['bytes'])) for p in seal[bundle.PAYLOADS]]
    mine = [data for p, data in payloads if p['slot'] == 5]
    check('lo que se mando a /login esta ENTERO, con la contraseña que se probo', login in mine, [d[:40] for d in mine])
    check('y el PUT a /admin con su cabecera Authorization', any(b'Authorization: Basic YWRtaW46YWRtaW4=' in d and d.startswith(b'PUT /admin') for d in mine))
    check('y el pedido mal formado, con el motivo del rechazo', any(p['slot'] == 5 and p['estado'] == STAGE + E_TE_AND_CL for p, _ in payloads))
    check('y del que no entraba, lo que llego hasta el limite (292 bytes)',
          any(p['slot'] == 5 and p['largo'] == 292 and data.startswith(b'GET /AAAA') for p, data in payloads))
    check('las lecturas de reconocimiento tambien: /admin, /login, /api/v1/status',
          all(any(d.startswith(b'GET ' + path + b' ') for d in mine) for path in (b'/admin', b'/login', b'/api/v1/status')))
    def broken(change):
        copy = dict(seal)
        copy[bundle.PAYLOADS] = [dict(p) for p in seal[bundle.PAYLOADS]]
        change(copy[bundle.PAYLOADS])
        return bundle.judge(records, copy, public)[0]
    def retouch(rows):
        at = next(i for i, p in enumerate(rows) if bytes.fromhex(p['bytes']) == login)
        rows[at]['bytes'] = rows[at]['bytes'].replace(secret.hex(), secret.replace(b'Tr0ub4dor', b'Tr0ub4dxr').hex())
    check('una carga con un byte cambiado: el paquete no vale', broken(retouch))
    check('una carga de menos: no vale', broken(lambda rows: rows.pop(0)))
    def elsewhere(rows):
        rows[0]['slot'] = 0
    check('una carga atribuida a otro slot: no vale', broken(elsewhere))
    run_tool(text)


def run_tool(text):
    """La herramienta, como la usaría alguien de afuera: con el serie en un archivo."""
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
        f.write(text)
    tool = os.path.join(board.ROOT, 'tools', 'verify_forensic_bundle.py')
    run = subprocess.run([sys.executable, tool, '--key', KEY, f.name], capture_output=True, text=True)
    os.unlink(f.name)
    check('tools/verify_forensic_bundle.py lo da por bueno y cuenta las cargas', run.returncode == 0 and 'cargas de señuelos' in run.stdout, run.stdout + run.stderr)


def main():
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        q.wait_serial('sot_trace: listo', 30, split_ok=True)
        q.wait_serial('mercury_shadow: listo', 30, split_ok=True)
        time.sleep(5)
        normal(q)
        ambiguous(q)
        read_only(q)
        deception(q)
        print('los vecinos')
        r = exchange(q, [READ_0_2])
        check('el slot 0 sigue atendiendo Modbus como siempre', r[0].startswith('0001000000070103'), r)
        check('ningun PD falto', 'MON|ERROR' not in q.serial())
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        q.close()
    good = sum(ok for _, ok in results)
    print('http_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
