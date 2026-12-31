#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Arnés de QEMU para las pruebas de Clementina.

Arranca build/loader.img sin ventana, con el serie a un archivo y QMP en un
socket Unix. Permite esperar texto en el serie, inyectar teclas por el
dispositivo virtio-keyboard real (QMP `send-key`, no por el serie), mover y
apretar el puntero por el dispositivo virtio-tablet real (QMP
`input-send-event`) y capturar la pantalla (QMP `screendump`). Solo biblioteca
estándar.
"""
import json, os, re, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KEYMAP = {' ': 'spc', '\n': 'ret', '-': 'minus', '=': 'equal', '.': 'dot', ',': 'comma', '/': 'slash',
          ';': 'semicolon', "'": 'apostrophe', '[': 'bracket_left', ']': 'bracket_right',
          '\\': 'backslash', '`': 'grave_accent', '\t': 'tab'}
SHIFTED = {'_': 'minus', '+': 'equal', '>': 'dot', '<': 'comma', '?': 'slash', ':': 'semicolon',
           '"': 'apostrophe', '{': 'bracket_left', '}': 'bracket_right', '|': 'backslash', '~': 'grave_accent',
           '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0'}


def free_port():
    """Un puerto TCP libre del host (se suelta antes de que QEMU lo tome)."""
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


DISK_BYTES = 16 * 1024 * 1024


def blank_disk(path, size=DISK_BYTES):
    """Crea (o deja en blanco) una imagen cruda de disco para sotFS y devuelve su ruta."""
    with open(path, 'wb') as f:
        f.truncate(size)
    return path


class Qemu:
    def __init__(self, image=None, extra=None, net=True, memory='2G', disk=None):
        """`disk`: imagen cruda del disco de sotFS. Sin ella se usa una nueva, en blanco, que
        se pierde con el directorio temporal; con ella, lo persistido queda en ese archivo."""
        self.dir = tempfile.mkdtemp(prefix='clementina-qemu-')
        self.serial_path = os.path.join(self.dir, 'serial.log')
        self.qmp_path = os.path.join(self.dir, 'qmp.sock')
        image = image or os.path.join(ROOT, 'build', 'loader.img')
        args = ['qemu-system-aarch64', '-machine', 'virt,virtualization=on', '-cpu', 'cortex-a53',
                '-m', 'size=' + memory, '-display', 'none',
                '-global', 'virtio-mmio.force-legacy=false',
                '-device', 'loader,file=%s,addr=0x70000000,cpu-num=0' % image,
                '-device', 'virtio-gpu-device,bus=virtio-mmio-bus.31,edid=off,blob=off,max_outputs=1,'
                           'indirect_desc=off,event_idx=off',
                '-device', 'virtio-keyboard-device,bus=virtio-mmio-bus.0',
                '-device', 'virtio-tablet-device,bus=virtio-mmio-bus.1',
                '-serial', 'file:' + self.serial_path,
                '-qmp', 'unix:%s,server=on,wait=off' % self.qmp_path]
        # Un puerto del host por slot: host_port llega a :502 (slot 0), host_port1 a :5020 (slot 1)
        # y host_port2 a :20000 (slot 2, DNP3).
        self.host_port = self.host_port1 = self.host_port2 = None
        if net:
            self.host_port, self.host_port1, self.host_port2 = free_port(), free_port(), free_port()
            args += ['-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:%d-:502,hostfwd=tcp:127.0.0.1:%d-:5020,'
                                'hostfwd=tcp:127.0.0.1:%d-:20000' % (self.host_port, self.host_port1, self.host_port2),
                     '-device', 'virtio-net-device,netdev=n0,bus=virtio-mmio-bus.8']
        self.disk_path = disk or blank_disk(os.path.join(self.dir, 'sotfs.img'))
        args += ['-drive', 'file=%s,if=none,format=raw,id=sotfs0' % self.disk_path,
                 '-device', 'virtio-blk-device,drive=sotfs0,bus=virtio-mmio-bus.16']
        args += extra or []
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while not os.path.exists(self.qmp_path):
            if self.proc.poll() is not None:
                raise RuntimeError('qemu murió: ' + self.proc.stderr.read().decode())
            if time.time() > deadline:
                raise RuntimeError('qemu no abrió QMP')
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.qmp_path)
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
        `split_ok` se acepta el texto partido en dos por hasta 300 caracteres ajenos. Es para
        esperar que un PD haya arrancado, no para afirmar nada sobre lo que dijo."""
        pattern = None
        if split_ok:
            pattern = re.compile('|'.join(re.escape(text[:k]) + r'[\s\S]{0,300}?' + re.escape(text[k:])
                                          for k in range(1, len(text))))
        deadline = time.time() + timeout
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

    def close(self):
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
