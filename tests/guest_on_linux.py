#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El programa del sotBox es un ejecutable Linux común: se lo corre bajo la
emulación de usuario de QEMU para su arquitectura (tests/board.py; ABI de Linux
real, sin seL4 ni LucAs) y se le
hace el mismo intercambio Modbus que en el sotBox. Las respuestas esperadas son
las mismas que exige tests/smoke_qemu.py: si LucAs se apartara de Linux, las dos
pruebas dejarían de coincidir.
"""
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

if not board.qemu_user():
    print('guest_on_linux: FALLA, no hay %s en este host' % board.get('QEMU_USER'))
    sys.exit(1)
s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()
p = subprocess.Popen([board.qemu_user(), os.path.join(board.BUILD, 'guest', 'modbus_server.elf'), str(port)],
                     stdout=subprocess.PIPE)
expected = [('000100000006010300000002', '00010000000701030400000001'),
            ('000200000006010600640abc', '000200000006010600640abc'),
            ('000300000006010300640001', '0003000000050103020abc')]
ok = True
try:
    time.sleep(0.8)
    c = socket.create_connection(('127.0.0.1', port), timeout=3)
    for req, want in expected:
        c.sendall(bytes.fromhex(req))
        got = c.recv(100).hex()
        good = got == want
        ok &= good
        print(('  ok   ' if good else '  FALLA ') + req + ' -> ' + got)
    c.close()
finally:
    p.kill()
print('guest_on_linux: ' + ('ok' if ok else 'FALLA'))
sys.exit(0 if ok else 1)
