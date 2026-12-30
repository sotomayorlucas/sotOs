#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prueba de humo de sotHyper: la nanoVM Linux arranca hasta su prompt de login.

Usa build/nanovm/loader.img (perfil system/profiles/nanovm.system). Solo prueba
que el VMM de espacio de usuario arranca un Linux sin modificar sobre seL4 sin
modificar. No prueba confinamiento de red ni gráficos: ese perfil no los tiene.
"""
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
image = os.path.join(ROOT, 'build', 'nanovm', 'loader.img')
log = os.path.join(tempfile.mkdtemp(prefix='clementina-nanovm-'), 'serial.log')
p = subprocess.Popen(['qemu-system-aarch64', '-machine', 'virt,virtualization=on', '-cpu', 'cortex-a53', '-m', 'size=2G',
                      '-display', 'none', '-serial', 'file:' + log,
                      '-device', 'loader,file=%s,addr=0x70000000,cpu-num=0' % image])
want = ['sotHyper: arrancando la nanoVM', 'Linux version', 'Run /init as init process', 'login:']
deadline = time.time() + 150
text = ''
try:
    while time.time() < deadline and want[-1] not in text:
        time.sleep(1)
        if os.path.exists(log):
            text = open(log, 'rb').read().decode('utf-8', 'replace')
finally:
    p.kill()
missing = [w for w in want if w not in text]
for w in want:
    print(('  ok   ' if w not in missing else '  FALLA ') + 'aparece en el serie: ' + w)
bad = 'MON|ERROR' in text or 'Kernel panic' in text
print('  ok   sin faltas ni panic' if not bad else '  FALLA hubo una falta o un panic')
print('smoke_nanovm: ' + ('ok' if not missing and not bad else 'FALLA'))
sys.exit(1 if missing or bad else 0)
