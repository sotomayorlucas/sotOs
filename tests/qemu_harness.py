#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Arnés de QEMU para las pruebas de Clementina.

Arranca la imagen de la placa bajo prueba (tests/board.py: aarch64 por defecto,
o la de SOTOS_ARCH) sin ventana, con el serie a un archivo y QMP en un socket
Unix. Qué emulador, qué máquina y en qué transporte va cada dispositivo salen
de system/board/<placa>/board.mk; acá solo está qué dispositivos tiene el sistema. Permite esperar texto en el serie, inyectar teclas por el
dispositivo virtio-keyboard real (QMP `send-key`, no por el serie), mover y
apretar el puntero por el dispositivo virtio-tablet real (QMP
`input-send-event`) y capturar la pantalla (QMP `screendump`). Solo biblioteca
estándar.
"""
import json, os, re, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

ROOT = board.ROOT

KEYMAP = {' ': 'spc', '\n': 'ret', '-': 'minus', '=': 'equal', '.': 'dot', ',': 'comma', '/': 'slash',
          ';': 'semicolon', "'": 'apostrophe', '[': 'bracket_left', ']': 'bracket_right',
          '\\': 'backslash', '`': 'grave_accent', '\t': 'tab'}
SHIFTED = {'_': 'minus', '+': 'equal', '>': 'dot', '<': 'comma', '?': 'slash', ':': 'semicolon',
           '"': 'apostrophe', '{': 'bracket_left', '}': 'bracket_right', '|': 'backslash', '~': 'grave_accent',
           '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0'}


# Con qué empieza una línea del serie de depuración: el nombre de un PD que escribe ahí, el
# monitor de Microkit, o un aviso del kernel de depuración.
SERIAL_LINE_STARTS = ('mercury_gate: ', 'mercury_shadow: ', 'net_stack: ', 'z_core: ', 'compositor: ', 'virtio_input: ', 'sotfs: ',
                      'lucas: ', 'sothyper: ', 'sothyper_vmm_0|', 'MON|', '\x1b[0m\x1b[1m<<')


def lines_of(serial, prefix):
    """Las líneas que escribió en el serie quien las empieza con `prefix`, rearmadas.

    El serie lo comparten todos y cada uno escribe de a un carácter: si a un PD se le acaba el
    presupuesto a mitad de una línea, la de otro queda en el medio y la suya sigue en el renglón
    siguiente. Esto deshace ese caso (un corte por línea, que es el que se ve): si adentro de una
    línea de `prefix` empieza la de otro, lo que sigue a esa intrusa es el resto de la primera.
    Y el caso simétrico: una línea de `prefix` que empieza adentro de la de otro se toma desde
    donde empieza. No inventa texto: solo vuelve a juntar pedazos que ya estaban, en su orden."""
    rows = serial.replace('\r', '').split('\n')
    out = []
    for i, row in enumerate(rows):
        begins = row.find(prefix)
        if begins < 0:
            continue
        row = row[begins:]
        cut = min((k for k in (row.find(start, len(prefix)) for start in SERIAL_LINE_STARTS) if k > 0), default=-1)
        if cut < 0:
            out.append(row)
            continue
        rest = next((r for r in rows[i + 1:i + 6] if not r.startswith(SERIAL_LINE_STARTS)), '')
        out.append(row[:cut] + rest)
    return '\n'.join(out)


def split_pattern(text):
    """Una expresión que encuentra `text` aunque otros PDs lo hayan partido en dos.

    Lo ajeno que queda en el medio son hasta 300 caracteres cualesquiera; o, si varios PDs se
    interrumpieron entre sí, hasta 1500, pero entonces lo que falta de `text` tiene que empezar
    un renglón, que es donde sigue quien fue interrumpido."""
    gaps = (r'[\s\S]{0,300}?', r'[\s\S]{0,1500}?\n')
    return re.compile('|'.join(re.escape(text[:k]) + gap + re.escape(text[k:]) for gap in gaps for k in range(1, len(text))))


_handed_out = set()


def free_port():
    """Un puerto TCP libre del host (se suelta antes de que QEMU lo tome), distinto de los que ya se
    dieron: el sistema puede ofrecer dos veces el mismo, y QEMU no arranca con un puerto repetido."""
    while True:
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        if port not in _handed_out:
            _handed_out.add(port)
            return port


KERNEL_NOTICE = re.compile(r'\x1b\[0m\x1b\[1m<<.*?>>\x1b\[0m\n')
_PD_NAMES = ('mercury_gate', 'mercury_shadow', 'mercury_ui', 'net_stack', 'sotfs', 'sot_trace', 'sot_web', 'z_core', 'z_wm',
             'lucas', 'twin', 'dave', 'sothyper', 'hostil', 'slot0', 'slot1', 'slot2', 'slot3', 'slot4', 'slot5', 'slot6')


def without_others(text, mine):
    """El serie, sin lo que escribieron los demás: saca los avisos del kernel de depuración y cada renglón
    entero de otro proceso, empiece donde empiece (también en medio de un renglón de `mine`, que es
    como queda cuando lo interrumpen). Lo que era de `mine` vuelve a quedar pegado. No inventa texto:
    solo saca. Es para preguntar "¿dijo esto?", no para medir cuándo."""
    others = '|'.join(re.escape(n) for n in _PD_NAMES if not n.startswith(mine) and not mine.startswith(n))
    text = KERNEL_NOTICE.sub('', text.replace('\r', ''))
    return re.sub(r'(?:%s)\w*(?:: |\|)[^\n]*\n' % others, '', text)


DISK_BYTES = 16 * 1024 * 1024


def blank_disk(path, size=DISK_BYTES):
    """Crea (o deja en blanco) una imagen cruda de disco para sotFS y devuelve su ruta."""
    with open(path, 'wb') as f:
        f.truncate(size)
    return path


# En una máquina lenta (los corredores de CI, por ejemplo) estas pruebas esperan más: SOTOS_SLOW es
# por cuánto se multiplica cada espera fija y cada plazo para ver una línea en el serie. No cambia qué
# se comprueba, solo cuánto se aguarda. Las pruebas que miden tiempos los miden con su propio reloj.
SLOW = float(os.environ.get('SOTOS_SLOW', '1') or '1')
if SLOW != 1:
    _sleep = time.sleep
    time.sleep = lambda seconds: _sleep(seconds * SLOW)


class Qemu:
    def __init__(self, image=None, extra=None, net=True, disk=None):
        """`disk`: imagen cruda del disco de sotFS. Sin ella se usa una nueva, en blanco, que
        se pierde con el directorio temporal; con ella, lo persistido queda en ese archivo."""
        self.dir = tempfile.mkdtemp(prefix='clementina-qemu-')
        self.serial_path = os.path.join(self.dir, 'serial.log')
        self.qmp_path = os.path.join(self.dir, 'qmp.sock')
        image = image or os.path.join(board.BUILD, 'loader.img')
        args = board.qemu_system(image) + [
                '-display', 'none',
                '-device', 'virtio-gpu-device,bus=%s,edid=off,blob=off,max_outputs=1,'
                           'indirect_desc=off,event_idx=off' % board.bus('GPU'),
                '-device', 'virtio-keyboard-device,bus=' + board.bus('KBD'),
                '-device', 'virtio-tablet-device,bus=' + board.bus('TABLET'),
                '-serial', 'file:' + self.serial_path,
                '-qmp', 'unix:%s,server=on,wait=off' % self.qmp_path]
        # Un puerto del host por slot: host_port llega a :502 (slot 0), host_port1 a :5020 (slot 1)
        # host_port2 a :20000 (slot 2, DNP3), host_port3 a :6379 (slot 3, RESP), host_port4 a
        # :5030 (slot 4, dAVE) y host_port5 a :8080 (slot 5, HTTP). Los slots 3 y 4 son señuelos y
        # desde v1.3 tienen dirección propia (L_DECOY3_IP y L_DECOY4_IP de layout.h): a ellos se
        # llega por esa dirección.
        self.host_port = self.host_port1 = self.host_port2 = self.host_port3 = self.host_port4 = self.host_port5 = None
        self.host_port6 = None                  # :8081 (slot 6, el servicio HTTP de Windows; v1.4)
        self.host_port_web = None               # :9090 (sotWeb, el panel del operador; v1.5)
        self.host_port_web_decoy = None         # el mismo puerto en la dirección de un señuelo: ahí no hay nadie
        if net:
            self.host_port, self.host_port1, self.host_port2, self.host_port3, self.host_port4, self.host_port5, self.host_port6 = (
                free_port() for _ in range(7))
            self.host_port_web, self.host_port_web_decoy = free_port(), free_port()
            args += ['-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:%d-:502,hostfwd=tcp:127.0.0.1:%d-:5020,'
                                'hostfwd=tcp:127.0.0.1:%d-:20000,hostfwd=tcp:127.0.0.1:%d-10.0.2.16:6379,'
                                'hostfwd=tcp:127.0.0.1:%d-10.0.2.17:5030,hostfwd=tcp:127.0.0.1:%d-:8080,hostfwd=tcp:127.0.0.1:%d-:8081,'
                                'hostfwd=tcp:127.0.0.1:%d-:9090,hostfwd=tcp:127.0.0.1:%d-10.0.2.16:9090' % (
                                    self.host_port, self.host_port1, self.host_port2, self.host_port3, self.host_port4,
                                    self.host_port5, self.host_port6, self.host_port_web, self.host_port_web_decoy),
                     '-device', 'virtio-net-device,netdev=n0,bus=' + board.bus('NET')]
        self.disk_path = disk or blank_disk(os.path.join(self.dir, 'sotfs.img'))
        args += ['-drive', 'file=%s,if=none,format=raw,id=sotfs0' % self.disk_path,
                 '-device', 'virtio-blk-device,drive=sotfs0,bus=' + board.bus('BLK')]
        args += extra or []
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while not os.path.exists(self.qmp_path):
            if self.proc.poll() is not None:
                raise RuntimeError('qemu murió: ' + self.proc.stderr.read().decode())
            if time.time() > deadline:
                raise RuntimeError('qemu no abrió QMP')
            time.sleep(0.05)
        # El archivo del socket aparece cuando QEMU lo crea, un instante antes de que empiece a
        # atenderlo: conectarse justo ahí da "rechazada". Se reintenta, mientras QEMU siga vivo.
        while True:
            self.sock = socket.socket(socket.AF_UNIX)
            try:
                self.sock.connect(self.qmp_path)
                break
            except (ConnectionRefusedError, FileNotFoundError):
                self.sock.close()
                if self.proc.poll() is not None:
                    raise RuntimeError('qemu murió: ' + self.proc.stderr.read().decode())
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        self.f = self.sock.makefile('rw')
        json.loads(self.f.readline())
        self.cmd('qmp_capabilities')

    def cmd(self, name, **args):
        self.f.write(json.dumps({'execute': name, 'arguments': args}) + '\n')
        self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if 'return' in r:
                return r['return']
            if 'error' in r:
                raise RuntimeError('%s: %s' % (name, r['error']))

    def serial(self):
        try:
            with open(self.serial_path, 'rb') as f:
                return f.read().decode('utf-8', 'replace')
        except FileNotFoundError:
            return ''

    def wait_serial(self, text, timeout=30, start=0, split_ok=False):
        """Espera `text` en el serie de depuración.

        El serie lo comparten todos los PDs y cada uno escribe de a un carácter: si a uno se
        le acaba el presupuesto a mitad de una línea, la de otro queda intercalada. Con
        `split_ok` se acepta el texto partido en dos (split_pattern). Es para esperar que un PD
        haya arrancado, no para afirmar nada sobre lo que dijo."""
        pattern = split_pattern(text) if split_ok else None
        deadline = time.time() + timeout * SLOW
        while time.time() < deadline:
            s = self.serial()
            i = s.find(text, start)
            if i < 0 and pattern:
                m = pattern.search(s, start)
                i = m.start() if m else -1
            if i >= 0:
                return i
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        raise TimeoutError('no apareció %r en el serie; cola:\n%s' % (text, self.serial()[-1500:]))

    def key(self, *keys, hold=40):
        self.cmd('send-key', keys=[{'type': 'qcode', 'data': k} for k in keys], **{'hold-time': hold})
        time.sleep(hold / 1000.0 + 0.06)

    def type(self, text):
        for ch in text:
            if ch in KEYMAP:
                self.key(KEYMAP[ch])
            elif ch in SHIFTED:
                self.key('shift', SHIFTED[ch])
            elif ch.isupper():
                self.key('shift', ch.lower())
            else:
                self.key(ch)

    # ---- puntero: eventos absolutos en el dispositivo virtio-tablet ----
    SCREEN = (1280, 800)
    ABS_MAX = 0x7fff

    def _abs(self, pixel, extent):
        # Redondeo hacia arriba: el compositor trunca al volver a píxeles.
        return -(-pixel * self.ABS_MAX // (extent - 1))

    def pointer(self, x, y, settle=0.08):
        """Lleva el puntero al píxel (x, y) de la pantalla."""
        self.cmd('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': self._abs(x, self.SCREEN[0])}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': self._abs(y, self.SCREEN[1])}}])
        time.sleep(settle)

    def button(self, down, button='left', settle=0.08):
        self.cmd('input-send-event', events=[{'type': 'btn', 'data': {'down': down, 'button': button}}])
        time.sleep(settle)

    def click(self, x, y, button='left'):
        self.pointer(x, y)
        self.button(True, button)
        self.button(False, button)

    def drag(self, x0, y0, x1, y1, steps=8):
        """Aprieta en (x0, y0), se mueve en línea recta hasta (x1, y1) y suelta."""
        self.pointer(x0, y0)
        self.button(True)
        for i in range(1, steps + 1):
            self.pointer(x0 + (x1 - x0) * i // steps, y0 + (y1 - y0) * i // steps, settle=0.04)
        self.button(False)

    def screenshot(self, path):
        self.cmd('screendump', filename=path, format='png')
        return path

    def kill(self):
        """Corta a QEMU en seco (SIGKILL): lo que el invitado tenía a medio escribir queda como esté."""
        self.proc.kill()
        self.proc.wait(timeout=5)
        self.sock.close()               # no queda con quién hablar: close() no tiene nada que pedirle
        self.killed = True

    def close(self):
        if getattr(self, 'killed', False):
            return
        try:
            self.cmd('quit')
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


if __name__ == '__main__':
    q = Qemu(net=False)
    try:
        time.sleep(float(sys.argv[1]) if len(sys.argv) > 1 else 4)
        for k in sys.argv[3:]:
            q.key(*k.split('+'))
        time.sleep(0.5)
        if len(sys.argv) > 2:
            q.screenshot(sys.argv[2])
        print(q.serial())
    finally:
        q.close()
