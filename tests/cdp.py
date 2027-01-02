# SPDX-License-Identifier: MIT
"""Un Chrome sin cabeza manejado por su protocolo de depuración (CDP), con lo que trae Python.

Lo usa tests/webapp_browser.py para abrir la página de sotWeb en un navegador de verdad: cargarla,
escribir, hacer clic y mirar qué quedó en pantalla. No usa Selenium ni Playwright: habla WebSocket a
mano (RFC 6455, lo mínimo) con el puerto de depuración de un Chrome que arranca con un perfil vacío
en una carpeta temporal, sin tocar el del usuario.

    with Chrome() as c:
        c.goto('http://127.0.0.1:59090/')
        c.type('#token', '...'); c.click('#login button')
        print(c.eval("document.title"))
"""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request

NAMES = ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser')


def find():
    """La ruta de un Chrome o Chromium instalado, o None."""
    for name in NAMES:
        path = shutil.which(name)
        if path:
            return path
    return None


class Chrome:
    def __init__(self, size=(1280, 800), downloads=None):
        self.binary = find()
        if not self.binary:
            raise RuntimeError('no hay Chrome ni Chromium')
        self.profile = tempfile.mkdtemp(prefix='clementina-chrome-')
        self.downloads = downloads
        self.events = []                # todo lo que el navegador avisó sin que se le pregunte
        self.lock = threading.RLock()   # un pedido por vez: quien graba y quien maneja pueden ser dos hilos
        self.next_id = 0
        self.proc = subprocess.Popen(
            [self.binary, '--headless=new', '--remote-debugging-port=0', '--user-data-dir=' + self.profile, '--no-first-run',
             '--no-default-browser-check', '--disable-extensions', '--disable-background-networking', '--disable-sync',
             '--disable-gpu', '--hide-scrollbars', '--mute-audio', '--window-size=%d,%d' % size, 'about:blank'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            port = self._port()
            pages = json.loads(urllib.request.urlopen('http://127.0.0.1:%d/json/list' % port, timeout=10).read())
            target = next(p for p in pages if p.get('type') == 'page')
            self._connect(port, target['webSocketDebuggerUrl'])
            for domain in ('Page', 'Runtime', 'Log', 'Network'):
                self.cmd(domain + '.enable')
            self.cmd('Emulation.setDeviceMetricsOverride', width=size[0], height=size[1], deviceScaleFactor=1, mobile=False)
            if downloads:
                self.cmd('Browser.setDownloadBehavior', behavior='allow', downloadPath=downloads)
        except Exception:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _port(self):
        path = os.path.join(self.profile, 'DevToolsActivePort')
        deadline = time.time() + 30
        while time.time() < deadline:
            if os.path.exists(path):
                rows = open(path).read().split('\n')
                if rows and rows[0].strip().isdigit():
                    return int(rows[0])
            if self.proc.poll() is not None:
                raise RuntimeError('Chrome termino al arrancar (codigo %s)' % self.proc.returncode)
            time.sleep(0.1)
        raise RuntimeError('Chrome no abrio su puerto de depuracion')

    # ---- WebSocket, lo mínimo ----

    def _connect(self, port, url):
        path = url.split('127.0.0.1:%d' % port, 1)[1] if ('127.0.0.1:%d' % port) in url else '/' + url.split('/', 3)[3]
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(('GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                           'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n' % (path, port, key)).encode())
        head = b''
        while b'\r\n\r\n' not in head:
            piece = self.sock.recv(4096)
            if not piece:
                raise RuntimeError('Chrome corto el saludo de WebSocket')
            head += piece
        if b' 101 ' not in head.split(b'\r\n', 1)[0]:
            raise RuntimeError('Chrome no acepto el WebSocket: %r' % head[:80])
        self.pending = head.split(b'\r\n\r\n', 1)[1]

    def _read(self, n):
        while len(self.pending) < n:
            piece = self.sock.recv(65536)
            if not piece:
                raise RuntimeError('Chrome cerro la conexion')
            self.pending += piece
        out, self.pending = self.pending[:n], self.pending[n:]
        return out

    def _send(self, text, opcode=1):
        data = text.encode() if isinstance(text, str) else text
        mask = os.urandom(4)
        head = bytes([0x80 | opcode])
        if len(data) < 126:
            head += bytes([0x80 | len(data)])
        elif len(data) < 65536:
            head += bytes([0x80 | 126]) + struct.pack('>H', len(data))
        else:
            head += bytes([0x80 | 127]) + struct.pack('>Q', len(data))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _message(self):
        """El próximo mensaje de texto entero (junta los fragmentos y contesta los ping)."""
        whole = b''
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7f
            if n == 126:
                n = struct.unpack('>H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._read(8))[0]
            data = self._read(n)
            opcode = b0 & 0x0f
            if opcode == 9:
                self._send(data, opcode=10)
                continue
            if opcode == 8:
                raise RuntimeError('Chrome cerro el WebSocket')
            if opcode in (0, 1, 2):
                whole += data
                if b0 & 0x80:
                    return json.loads(whole.decode('utf-8', 'replace'))

    # ---- CDP ----

    def cmd(self, method, timeout=30, **params):
        with self.lock:
            self.next_id += 1
            mine = self.next_id
            self._send(json.dumps({'id': mine, 'method': method, 'params': params}))
            self.sock.settimeout(timeout)
            while True:
                m = self._message()
                if m.get('id') == mine:
                    if 'error' in m:
                        raise RuntimeError('%s: %s' % (method, m['error'].get('message')))
                    return m.get('result', {})
                if 'method' in m:
                    self.events.append(m)

    def eval(self, expression):
        """El valor de una expresión de JavaScript en la página (espera si es una promesa)."""
        r = self.cmd('Runtime.evaluate', expression=expression, returnByValue=True, awaitPromise=True)
        if 'exceptionDetails' in r:
            raise RuntimeError('JavaScript: ' + json.dumps(r['exceptionDetails'])[:300])
        return r['result'].get('value')

    def goto(self, url, timeout=20):
        self.cmd('Page.navigate', url=url)
        self.wait("document.readyState === 'complete'", timeout)

    def wait(self, expression, timeout=20):
        """Espera a que la expresión sea verdadera. Devuelve si lo fue."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.eval(expression):
                    return True
            except RuntimeError:
                pass
            time.sleep(0.25)
        return False

    def box(self, selector):
        """El centro de un elemento en la ventana, después de traerlo a la vista."""
        return self.eval('''(() => { const e = document.querySelector(%s); if (!e) return null;
            e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect();
            return [r.left + r.width / 2, r.top + r.height / 2]; })()''' % json.dumps(selector))

    def click(self, selector):
        """Un clic de verdad (eventos de mouse en las coordenadas del elemento), no un .click() de JavaScript."""
        at = self.box(selector)
        if not at:
            raise RuntimeError('no hay ningun elemento ' + selector)
        for kind in ('mousePressed', 'mouseReleased'):
            self.cmd('Input.dispatchMouseEvent', type=kind, x=at[0], y=at[1], button='left', clickCount=1)
        return at

    def type(self, selector, text):
        self.click(selector)
        self.cmd('Input.insertText', text=text)

    def select(self, selector, value):
        """Elige una opción de un <select> y avisa como lo haría el navegador."""
        self.eval('''(() => { const e = document.querySelector(%s); e.value = %s;
            e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); })()'''
                  % (json.dumps(selector), json.dumps(value)))

    def screenshot(self, path=None):
        data = base64.b64decode(self.cmd('Page.captureScreenshot', format='png')['data'])
        if path:
            with open(path, 'wb') as f:
                f.write(data)
        return data

    def problems(self):
        """Errores de la página desde que arrancó: excepciones, errores de consola y bloqueos de la política de contenido."""
        self.cmd('Runtime.evaluate', expression='0')        # para juntar los avisos que estén en camino
        out = []
        for e in self.events:
            if e['method'] == 'Runtime.exceptionThrown':
                out.append('excepcion: ' + json.dumps(e['params'].get('exceptionDetails', {}))[:200])
            elif e['method'] == 'Log.entryAdded' and e['params']['entry'].get('level') == 'error':
                out.append('%s: %s' % (e['params']['entry'].get('source'), e['params']['entry'].get('text', '')[:200]))
            elif e['method'] == 'Runtime.consoleAPICalled' and e['params'].get('type') == 'error':
                out.append('console.error: ' + json.dumps(e['params'].get('args', []))[:200])
        return out

    def requests(self):
        """Las URL que la página pidió."""
        self.cmd('Runtime.evaluate', expression='0')
        return [e['params']['request']['url'] for e in self.events if e['method'] == 'Network.requestWillBeSent']

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.profile, ignore_errors=True)
