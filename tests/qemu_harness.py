#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Arnés de QEMU para las pruebas de Clementina.

Arranca build/loader.img sin ventana, con el serie a un archivo y QMP en un
socket Unix. Permite esperar texto en el serie, inyectar teclas por el
dispositivo virtio-keyboard real (QMP `send-key`, no por el serie) y capturar
la pantalla (QMP `screendump`). Solo biblioteca estándar.
"""
import json, os, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KEYMAP = {' ': 'spc', '\n': 'ret', '-': 'minus', '=': 'equal', '.': 'dot', ',': 'comma', '/': 'slash',
          ';': 'semicolon', "'": 'apostrophe', '[': 'bracket_left', ']': 'bracket_right',
          '\\': 'backslash', '`': 'grave_accent', '\t': 'tab'}
SHIFTED = {'_': 'minus', '+': 'equal', '>': 'dot', '<': 'comma', '?': 'slash', ':': 'semicolon',
           '"': 'apostrophe', '{': 'bracket_left', '}': 'bracket_right', '|': 'backslash', '~': 'grave_accent',
           '!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0'}


class Qemu:
    def __init__(self, image=None, extra=None, net=True, memory='2G'):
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
                '-serial', 'file:' + self.serial_path,
                '-qmp', 'unix:%s,server=on,wait=off' % self.qmp_path]
        self.host_port = None
        if net:
            s = socket.socket(); s.bind(('127.0.0.1', 0)); self.host_port = s.getsockname()[1]; s.close()
            args += ['-netdev', 'user,id=n0,hostfwd=tcp:127.0.0.1:%d-:502' % self.host_port,
                     '-device', 'virtio-net-device,netdev=n0,bus=virtio-mmio-bus.8']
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

    def wait_serial(self, text, timeout=30, start=0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            s = self.serial()
            i = s.find(text, start)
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
