#!/usr/bin/env python3
"""Exercise the real POSIX supervisors with processes and isolated gate trees."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
RUNTIME = ROOT / 'tools/run'
LEGACY = json.loads(Path(__file__).with_name('legacy-runtime.json').read_text())['gates']


def alive(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1][0] != 'Z'
    except FileNotFoundError:
        return False


def wait_for(predicate, limit=10):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError('condition not reached before deadline')


def executable(path, text):
    path.write_text(text, encoding='utf-8')
    path.chmod(0o755)


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sotos-gate-tests-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'repo with spaces'
        (self.root / 'tools').mkdir(parents=True)
        shutil.copytree(RUNTIME, self.root / 'tools/run', ignore=shutil.ignore_patterns('__pycache__'))
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.out = self.root / 'evidence/run'
        self.env = dict(os.environ, SOTOS_GATE_OUT=str(self.out),
                        PATH=str(self.bin) + os.pathsep + os.environ['PATH'])
        self.env.pop('SOTOS_GATE_ACTIVE', None)
        self.env.pop('SOTOS_GATE_DIR', None)
        self.env.pop('SOTOS_GATE_RUNTIME', None)

    def qemu(self, code, timeout=10, record='qemu.json', **kwargs):
        return subprocess.Popen([sys.executable, str(RUNTIME / 'qemu.py'),
            '--timeout', str(timeout), '--record', str(self.root / record),
            '--', sys.executable, '-c', code], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, **kwargs)

    def gate(self):
        return subprocess.Popen([sys.executable, str(self.root / 'tools/run/gate.py'), 'bbsh'],
                                cwd=self.root, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def body(self, source):
        (self.root / 'tools/bbsh-gate.sh').write_text(source, encoding='utf-8')

    def images(self):
        directory = self.root / 'build/images'
        directory.mkdir(parents=True)
        for name in ('kernel-x86_64-pc99', 'sotOs-root-image-x86_64-pc99', 'sotfs.img'):
            (directory / name).write_bytes(name.encode())

    def test_qemu_preserves_raw_bytes_and_exit_code(self):
        process = self.qemu("import os; os.write(1,b'raw\\x00\\r\\n\\xff'); raise SystemExit(7)")
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual((process.returncode, stdout, stderr), (7, b'raw\x00\r\n\xff', b''))
        record = json.loads((self.root / 'qemu.json').read_text())
        self.assertEqual((record['status'], record['child_returncode']), ('exited', 7))
        self.assertNotIn('verdict', record)

    def test_deadline_kills_owned_descendants_and_keeps_unrelated_process(self):
        pids = self.root / 'pids.json'
        code = ("import os,signal,subprocess,sys,time,json; "
                "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "child=subprocess.Popen([sys.executable,'-c',"
                "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)']); "
                f"open({str(pids)!r},'w').write(json.dumps([os.getpid(),child.pid])); time.sleep(60)")
        unrelated = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
        try:
            process = self.qemu(code, timeout=0.5)
            process.communicate(timeout=12)
            self.assertEqual(process.returncode, 124)
            self.assertEqual(json.loads((self.root / 'qemu.json').read_text())['status'], 'timed-out')
            self.assertTrue(all(not alive(pid) for pid in json.loads(pids.read_text())))
            self.assertIsNone(unrelated.poll())
        finally:
            unrelated.terminate()
            unrelated.wait()

    def test_signal_stops_qemu_and_retains_record(self):
        process = self.qemu('import time; print("ready",flush=True); time.sleep(60)')
        self.assertEqual(process.stdout.readline(), b'ready\n')
        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=8)
        self.assertEqual(process.returncode, 143, (stdout, stderr))
        record = json.loads((self.root / 'qemu.json').read_text())
        self.assertEqual(record['status'], 'interrupted')
        self.assertFalse(alive(record['pid']))

    def test_start_failure_and_existing_record_do_not_become_success(self):
        record = self.root / 'qemu.json'
        args = [sys.executable, str(RUNTIME / 'qemu.py'), '--timeout', '1', '--record', str(record),
                '--', str(self.root / 'absent-executable')]
        first = subprocess.run(args, capture_output=True)
        self.assertEqual(first.returncode, 2)
        self.assertEqual(json.loads(record.read_text())['status'], 'error')
        before = record.read_bytes()
        second = subprocess.run(args, capture_output=True)
        self.assertEqual(second.returncode, 2)
        self.assertEqual(record.read_bytes(), before)

    def test_gate_retains_status_and_complete_binary_output(self):
        for code in (0, 1, 2, 3):
            with self.subTest(exit_code=code):
                self.env['SOTOS_GATE_OUT'] = str(self.out.with_name('run-' + str(code)))
                self.body("python3 -c 'import os; os.write(1,b\"x\"*100000+b\"\\x00\\r\\n\\xff\")'\n"
                          f'exit {code}\n')
                process = self.gate()
                stdout, stderr = process.communicate(timeout=15)
                self.assertEqual(process.returncode, code, stderr)
                directory = Path(self.env['SOTOS_GATE_OUT'])
                raw = (directory / 'run.log').read_bytes()
                self.assertEqual(raw, b'x' * 100000 + b'\x00\r\n\xff')
                self.assertTrue(stdout.endswith(raw))
                record = json.loads((directory / 'run.json').read_text())
                self.assertEqual(record['exit_code'], code)
                self.assertEqual(record['sha256']['run.log'], hashlib.sha256(raw).hexdigest())
                self.assertNotIn('verdict', record)

    def test_existing_directory_is_untouched(self):
        self.out.mkdir(parents=True)
        (self.out / 'keep').write_bytes(b'old evidence')
        self.body('echo must-not-run\n')
        process = self.gate()
        process.communicate(timeout=5)
        self.assertEqual(process.returncode, 2)
        self.assertEqual(list(self.out.iterdir()), [self.out / 'keep'])
        self.assertEqual((self.out / 'keep').read_bytes(), b'old evidence')

    def test_lock_blocks_second_gate_and_releases_after_interruption(self):
        self.body('echo started\nsleep 60\n')
        first = self.gate()
        wait_for(lambda: (self.out / 'run.log').exists() and b'started' in (self.out / 'run.log').read_bytes())
        try:
            self.env['SOTOS_GATE_OUT'] = str(self.out.with_name('second'))
            second = self.gate()
            stdout, stderr = second.communicate(timeout=5)
            self.assertEqual(second.returncode, 3, (stdout, stderr))
            record = json.loads((self.out.with_name('second') / 'run.json').read_text())
            self.assertEqual((record['status'], record['exit_code']), ('blocked', 3))
            self.assertIsNone(first.poll())
        finally:
            first.terminate()
            first.communicate(timeout=15)
        self.assertEqual(first.returncode, 143)
        self.body('exit 0\n')
        self.env['SOTOS_GATE_OUT'] = str(self.out.with_name('third'))
        third = self.gate()
        third.communicate(timeout=5)
        self.assertEqual(third.returncode, 0)

    def test_nested_qemu_cleanup_fifo_and_input(self):
        self.images()
        # Model an evidence mount that rejects FIFOs (WSL DrvFS). The
        # production runner must place IPC on /tmp, not beside retained logs.
        executable(self.bin / 'mkfifo', '#!/bin/sh\n'
                   'case "$1" in "$SOTOS_GATE_OUT"/*) exit 90;; esac\n'
                   'exec ' + shlex.quote(shutil.which('mkfifo')) + ' "$@"\n')
        executable(self.bin / 'qemu-system-x86_64', '#!/usr/bin/env python3\n'
                   'import signal,sys,time\nsignal.signal(signal.SIGTERM,signal.SIG_IGN)\n'
                   'print("read:"+sys.stdin.readline().strip(),flush=True)\ntime.sleep(60)\n')
        self.body('source tools/run/gate-runtime.sh\n'
                  'mkfifo "$GATE_RUNTIME/input.fifo" || exit 2\nexec 3<>"$GATE_RUNTIME/input.fifo"\n'
                  'gate_start_qemu 60 <&3 >"$GATE_DIR/serial.log" 2>&1\n'
                  'printf "typed command\\n" >&3\ngate_wait_qemu\n')
        process = self.gate()
        wait_for(lambda: (self.out / 'serial.log').exists() and b'read:typed command' in (self.out / 'serial.log').read_bytes())
        record = json.loads((self.out / 'qemu.json').read_text())
        process.terminate()
        stdout, stderr = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 143, (stdout, stderr))
        self.assertFalse(alive(record['pid']))
        runtime = Path(json.loads((self.out / 'run.json').read_text())['runtime_directory'])
        self.assertFalse(runtime.exists())
        self.assertIn(b'read:typed command', (self.out / 'serial.log').read_bytes())
        self.assertEqual(json.loads((self.out / 'qemu.json').read_text())['status'], 'interrupted')

    def test_public_gate_build_failure_retains_previous_disk_and_logs(self):
        self.images()
        shutil.copyfile(ROOT / 'tools/bbsh-gate.sh', self.root / 'tools/bbsh-gate.sh')
        executable(self.bin / 'git', '#!/bin/sh\nprintf "%s\\n" "$PWD"\n')
        executable(self.bin / 'ps', '#!/bin/sh\nexit 1\n')
        executable(self.bin / 'just', '#!/bin/sh\necho build-failed\nexit 2\n')
        process = subprocess.Popen(['bash', 'tools/bbsh-gate.sh'], cwd=self.root, env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 2, (stdout, stderr))
        self.assertEqual((self.out / 'previous-sotfs.img').read_bytes(), b'sotfs.img')
        self.assertIn(b'build-failed', (self.out / 'build.log').read_bytes())
        self.assertFalse((self.out / 'qemu.json').exists())

    def test_all_public_gates_block_before_touching_an_operators_disk(self):
        self.images()
        executable(self.bin / 'git', '#!/bin/sh\nprintf "%s\\n" "$PWD"\n')
        executable(self.bin / 'ps', '#!/bin/sh\nexit 0\n')
        for index, name in enumerate(LEGACY):
            with self.subTest(gate=name):
                shutil.copyfile(ROOT / name, self.root / name)
                self.env['SOTOS_GATE_OUT'] = str(self.out.with_name('blocked-' + str(index)))
                result = subprocess.run(['bash', name], cwd=self.root, env=self.env, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertEqual((self.root / 'build/images/sotfs.img').read_bytes(), b'sotfs.img')
                self.assertFalse((Path(self.env['SOTOS_GATE_OUT']) / 'qemu.json').exists())

    def test_migration_preserves_assertions_arguments_and_deadlines(self):
        for name, expected in LEGACY.items():
            with self.subTest(gate=name):
                text = (ROOT / name).read_text()
                start = text.index('# --- assertions') if 'bbsh-gate.sh' in name else text.index('\necho\necho "===')
                end = text.rindex('\necho "(')
                self.assertEqual(hashlib.sha256(text[start:end].encode()).hexdigest(), expected['assertions_sha256'])
                block = re.search(r'gate_start_qemu (140|480|"\$TIMEOUT") \\\n(.*?)-device virtio-net-pci,[^\n]+', text, re.S).group(0)
                tokens = shlex.split(block.replace('\\\n', '').rstrip().removesuffix('\\'))
                self.assertEqual(tokens[1], expected['timeout'])
                self.assertEqual([arg.replace('${SLOG}', '<serial>') for arg in tokens[2:]], expected['qemu_argv'])
                self.assertNotIn('timeout "$TIMEOUT" qemu', text)
                self.assertNotIn('rm -f build/images/sotfs.img', text)


if __name__ == '__main__':
    unittest.main(verbosity=2)
