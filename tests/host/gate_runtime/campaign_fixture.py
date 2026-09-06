#!/usr/bin/env python3
"""Host fixtures for campaign_tests.py; privileged commands are recorded only."""

import fcntl
import json
import os
from pathlib import Path
import signal
import sys
import time

root = Path(os.environ['FIXTURE_ROOT'])
name = Path(sys.argv[0]).name
args = sys.argv[1:]


def record(filename, data):
    with (root / filename).open('a') as stream:
        stream.write(json.dumps(data) + '\n')


def main():
    if name == 'sudo':
        record('sudo.jsonl', {'argv': args, 'sid': os.getsid(0), 'pgid': os.getpgrp()})
        return 0  # Never invoke a privileged command from a host test.
    if name == 'git':
        if args == ['rev-parse', '--show-toplevel']: print(root)
        elif args[:1] != ['diff']: print('fixture')
        return 0
    if name == 'ps': return 1
    if name == 'id':
        print('1000' if args == ['-u'] else 'tester')
        return 0
    if name == 'getent':
        print('tester:x:1000:1000:fixture:/tmp:/bin/bash')
        return 0
    if name == 'grep' and '/proc/version' in args:
        return 1 if os.environ.get('FIXTURE_NATIVE') else 0
    if name == 'cat' and args == ['/proc/cmdline']:
        print('isolcpus=' + os.environ['PIN_CORES'] + ' nohz_full=' + os.environ['PIN_CORES'])
        return 0
    if name == 'cat' and args and args[0].startswith('/sys/'):
        print('1' if args[0].endswith('/smt/active') else 'fixture')
        return 0
    if name == 'date' and args == ['+%s'] and os.environ.get('FIXTURE_CHURN_CLOCK'):
        # Give the campaign a fixed start and deadline. Expire that deadline
        # only after the client exists, so this test measures teardown rather
        # than a race between a one-second timeout and subprocess startup.
        if not (root / 'qemu.jsonl').exists():
            print(1000)
            return 0
        try:
            (root / 'churn-deadline-clock').touch(exist_ok=False)
        except FileExistsError:
            clients = root / 'clients.jsonl'
            deadline = time.monotonic() + 10
            while not clients.exists() or clients.stat().st_size == 0:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Churn client did not start before fixture deadline')
                time.sleep(0.02)
            print(1002)
        else:
            print(1000)
        return 0
    if name == 'date' and args == ['+%s'] and os.environ.get('FIXTURE_BOOT_CLOCK'):
        # Advance only when a VM starts. Relaunch coverage must not depend on
        # how fast the pinned CPU can launch the parser's host processes.
        invocations = root / 'qemu.jsonl'
        count = len(invocations.read_text().splitlines()) if invocations.exists() else 0
        print(1000 + count)
        return 0
    if name in {'cat', 'grep', 'date'}:
        executable = json.loads((root / 'host-tools.json').read_text())[name]
        os.execv(executable, [name, *args])
    if name == 'systemd-detect-virt': print('none'); return 0
    if name == 'modinfo': print('version: fixture'); return 0
    if name == 'gcc': print('fixture'); return 0
    if name == 'just':
        record('builds.jsonl', {'scenario': os.environ.get('SOTOS_DEMO_SCENARIO')})
        for source in (root / 'assets').iterdir():
            (root / 'build/images' / source.name).write_bytes(source.read_bytes())
        (root / 'build/images/DEMO.json').write_text(json.dumps({'scenario': os.environ.get('SOTOS_DEMO_SCENARIO')}))
        return 0
    if name in {'openssl', 'ssh'}:
        time.sleep(float(os.environ.get('FIXTURE_CLIENT_DELAY', '0')))
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        record('clients.jsonl', {'pid': os.getpid(), 'pgid': os.getpgrp(),
                                'sid': os.getsid(0), 'name': name, 'argv': args})
        time.sleep(60)
        return 0
    if name == 'podman':
        print('@FP-uname\nfixture\n@FP-END')
        return 0
    if name == 'qemu-system-x86_64':
        if args == ['--version']: print('QEMU fixture'); return 0
        record('qemu.jsonl', {'argv': args, 'pid': os.getpid(), 'affinity': sorted(os.sched_getaffinity(0))})
        with (root / 'tmp/integration-build.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = False
            except BlockingIOError:
                locked = True
        record('lock-probes.jsonl', {'locked': locked})
        print('N2 inbound LISTEN', flush=True)
        if os.environ.get('FIXTURE_QEMU') == 'blocked': time.sleep(60)
        print('@FP-uname\nfixture\n@FP-END\n[ubench] fixture=1')
        print('suite=0xc02f')
        for index in range(12):
            print(f'[stats] iter={index * 25} free_arenas=2/512 live_sotbox=2 root_pages=100')
        print('[soak] 300/300 survived', flush=True)
        return 0
    raise RuntimeError('Unexpected fixture invocation: ' + repr((name, args)))


if __name__ == '__main__':
    raise SystemExit(main())
