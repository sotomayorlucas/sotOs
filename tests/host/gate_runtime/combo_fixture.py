#!/usr/bin/env python3
"""Explicit local stand-ins for the combo's VM and SSH peer; no network I/O."""
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

root = Path(os.environ['FIXTURE_ROOT'])
mode = os.environ.get('FIXTURE_MODE', 'pass')
name = Path(sys.argv[0]).name
if sys.argv[1:] == ['host-child']:
    name = 'vm'


def record(role):
    with (root / 'processes.jsonl').open('a') as stream:
        stream.write(json.dumps({'role': role, 'pid': os.getpid(), 'pgid': os.getpgrp(),
                                 'sid': os.getsid(0), 'argv': sys.argv[1:]}) + '\n')


def block():
    while True:
        time.sleep(1)


if name == 'ps':
    sys.exit(0 if os.environ.get('FIXTURE_QEMU_BUSY') else 1)
elif name == 'git':
    assert sys.argv[1:] == ['rev-parse', '--show-toplevel']
    print(root)
elif name == 'ss':
    print('LISTEN 0 128 127.0.0.1:18022')
elif name == 'sleep':
    time.sleep(0.01)  # Only the recon pacing; supervisor deadlines stay real.
elif name == 'just':
    record('host')
    with (root / 'tmp/integration-build.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            (root / 'lock-observed').touch()
        else:
            raise AssertionError('combo must own the shared build lock before launching its host')
    child = subprocess.Popen([sys.executable, __file__, 'host-child'])
    sys.exit(child.wait())
elif name == 'vm':
    if mode == 'boot-block':
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    record('vm')
    sys.stdout.buffer.write(b'raw\x00\xff\r\n')
    sys.stdout.flush()
    if mode in {'boot-block', 'no-prompt'}:
        block()
    print('sotos:/> ', end='', flush=True)
    command = sys.stdin.readline()
    (root / 'operator-input').write_text(command)
    if mode == 'no-watch':
        block()
    assert command == 'watch\n'
    print('\nsotOs DECEPTION MONITOR')
    if mode != 'no-chain':
        print('[synth-srv] SSH cred conn=1 user=root pass=hunter2')
        print('[orch] ssh-shell: procd set_session slot=6 sess=1 comm=busybox rc=0')
        print('[isolated] pid=2 tier=2 sess=1 · sotfs create /etc/cron.d/persist → session upper (tagged, base intact)')
    conn = 2 if mode == 'wrong-session' else 1
    print(f'[sottrace] tsc=123 pid=0 conn={conn} ACCEPT from 10.0.2.2:34300 -> :22')
    if mode == 'fault':
        print('CapFault')
    sys.stdout.flush()
    block()
elif name == 'ssh':
    if mode == 'attack-block':
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    record('ssh')
    print('alpine:~# ', flush=True)
    if mode == 'attack-block':
        block()
    print('uid=0(root) gid=0(root)\nroot:x:0:0:root:/root:/bin/ash', flush=True)
    for command in sys.stdin:
        if '/etc/cron.d/persist' in command:
            nonce = re.search(r"'([a-f0-9]+)_OK'", command)[1]
            print(f'SOTOS_DEMO_WRITE_{nonce}_OK\nSOTOS_DEMO_DONE_{nonce}_OK', flush=True)
        if command.strip() == 'exit':
            break
    if mode == 'client-tell':
        print('Permission denied')
elif name == 'checker':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    record('checker')
    print('partial checker output', flush=True)
    block()
else:
    raise AssertionError((name, sys.argv))
