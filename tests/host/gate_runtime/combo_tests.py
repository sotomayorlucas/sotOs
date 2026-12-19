#!/usr/bin/env python3
"""Exercise the public combo and real evidence checkers with isolated host peers."""
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import unittest

import run_tests as support

ROOT = support.ROOT
SCRIPT = 'tools/demo-combo-gate.py'


class ComboTest(unittest.TestCase):
    setUpRuntime = support.RuntimeTest.setUp
    images = support.RuntimeTest.images

    def setUp(self):
        self.setUpRuntime()
        self.images()
        self.live = self.root / 'live logs'
        self.env['FIXTURE_ROOT'] = str(self.root)
        # bbsh-gate.sh: gate.py resolves the script before taking the lock (571c990e), so the
        # lock test needs it present to reach the lock at all.
        for name in (SCRIPT, 'tools/demo-ssh.sh', 'tools/demo-ssh-evidence.py', 'tools/serial-absent.py',
                     'tools/bbsh-gate.sh'):
            shutil.copyfile(ROOT / name, self.root / name)
        (self.root / 'build/images/PROVENANCE').write_bytes(b'fixture provenance\n')
        (self.root / 'build/images/DEMO.json').write_text('{"scenario":"default","profile":"LEAN"}\n')
        shutil.copyfile(Path(__file__).with_name('combo_fixture.py'), self.bin / 'fixture')
        (self.bin / 'fixture').chmod(0o755)
        for name in ('just', 'ssh', 'ss', 'sleep', 'ps', 'checker', 'git'):
            (self.bin / name).symlink_to('fixture')

    def start(self, *arguments):
        return subprocess.Popen([sys.executable, SCRIPT, '--live-dir', str(self.live), *arguments],
                                cwd=self.root, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def rows(self):
        path = self.root / 'processes.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def finish(self, process, expected):
        stdout, stderr = process.communicate(timeout=45)
        self.assertEqual(process.returncode, expected, stdout + stderr)
        report = json.loads((self.out / 'report.json').read_text())
        run = json.loads((self.out / 'run.json').read_text())
        self.assertFalse(Path(run['runtime_directory']).exists())
        support.wait_for(lambda: all(not support.alive(row['pid']) for row in self.rows()), limit=2)
        for name, digest in run['sha256'].items():
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), digest)
        with (self.root / 'tmp/integration-build.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return report, run, stdout

    def test_public_combo_preserves_raw_evidence_and_commands(self):
        report, run, stdout = self.finish(self.start('--hold-seconds', '1'), 0)
        self.assertEqual(report['verdict'], 'PASS')
        self.assertIn(b'LIVE_PATHS ', stdout)
        self.assertEqual((self.root / 'operator-input').read_bytes(), b'watch\n')
        self.assertTrue((self.root / 'lock-observed').exists())
        self.assertEqual(report['processes']['host']['argv'], ['just', 'run-demo'])
        self.assertEqual(report['processes']['attack']['argv'], ['bash', 'tools/demo-ssh.sh', 'attack'])
        self.assertEqual((self.live / 'operator.log').read_bytes(), (self.out / 'operator.log').read_bytes())
        self.assertIn(b'raw\x00\xff\r\n', (self.out / 'operator.log').read_bytes())
        self.assertEqual((self.out / 'PROVENANCE').read_bytes(), b'fixture provenance\n')
        inputs = json.loads((self.out / 'inputs.json').read_text())
        self.assertEqual(inputs['sotfs.img']['sha256'], hashlib.sha256(b'sotfs.img').hexdigest())
        ssh = next(row for row in self.rows() if row['role'] == 'ssh')
        self.assertEqual(ssh['sid'], ssh['pgid'], 'timeout must keep SSH in the owned group')

    def test_failure_and_inconclusive_remain_distinct(self):
        for mode, status, verdict in [('client-tell', 1, 'FAIL'), ('fault', 1, 'FAIL'),
                                      ('no-chain', 2, 'INCONCLUSIVE'), ('wrong-session', 2, 'INCONCLUSIVE')]:
            with self.subTest(mode=mode):
                self.live = self.root / ('live-' + mode)
                self.out = self.root / ('out-' + mode)
                self.env.update(FIXTURE_MODE=mode, SOTOS_GATE_OUT=str(self.out))
                report, _, _ = self.finish(self.start(), status)
                self.assertEqual(report['verdict'], verdict)

    def test_missing_prompt_deadline_preserves_partial_log(self):
        self.env['FIXTURE_MODE'] = 'no-prompt'
        report, _, _ = self.finish(self.start('--boot-timeout', '1'), 2)
        self.assertFalse(report['operator_prompt'])
        self.assertIn('deadline', report['failure'])
        self.assertIn(b'raw\x00\xff', (self.out / 'operator.log').read_bytes())

    def test_signal_during_boot_attack_checker_and_hold_cleans_owned_children(self):
        for mode, role, signum in [('boot-block', 'vm', signal.SIGINT),
                                   ('attack-block', 'ssh', signal.SIGTERM),
                                   ('checker-block', 'checker', signal.SIGTERM),
                                   ('hold', 'hold', signal.SIGTERM)]:
            with self.subTest(mode=mode):
                self.live = self.root / ('live-' + mode)
                self.out = self.root / ('out-' + mode)
                self.env.update(FIXTURE_MODE=mode, SOTOS_GATE_OUT=str(self.out))
                if mode == 'checker-block':
                    (self.root / 'tools/serial-absent.py').write_text(
                        'import os\nos.execvp("checker", ["checker"])\n')
                else:
                    shutil.copyfile(ROOT / 'tools/serial-absent.py', self.root / 'tools/serial-absent.py')
                previous = {row['pid'] for row in self.rows()}
                process = self.start('--hold-seconds', '30')
                try:
                    if role == 'hold':
                        support.wait_for(lambda: (self.live / 'live-check.log').exists()
                                         and (self.live / 'live-check.log').stat().st_size > 0)
                    else:
                        support.wait_for(lambda: any(row['role'] == role and row['pid'] not in previous
                                                     for row in self.rows()))
                    process.send_signal(signum)
                    report, run, _ = self.finish(process, 128 + signum)
                    self.assertEqual(run['status'], 'interrupted')
                    self.assertEqual(report['verdict'], 'INCONCLUSIVE')
                    if role == 'checker':
                        self.assertIn(b'partial checker output', (self.out / 'faults-check.log').read_bytes())
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.communicate(timeout=40)

    def test_existing_directories_and_foreign_qemu_are_preserved(self):
        self.out.mkdir(parents=True)
        (self.out / 'report.json').write_bytes(b'old evidence')
        result = self.start()
        result.communicate(timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual((self.out / 'report.json').read_bytes(), b'old evidence')
        self.assertEqual(self.rows(), [])
        self.out = self.root / 'blocked'
        self.env.update(SOTOS_GATE_OUT=str(self.out), FIXTURE_QEMU_BUSY='1')
        result = self.start()
        stdout, stderr = result.communicate(timeout=10)
        self.assertNotEqual(result.returncode, 0, stdout + stderr)
        self.assertEqual(self.rows(), [])
        self.assertEqual((self.root / 'build/images/sotfs.img').read_bytes(), b'sotfs.img')
        self.env.pop('FIXTURE_QEMU_BUSY')
        self.out = self.root / 'live-collision'
        self.env['SOTOS_GATE_OUT'] = str(self.out)
        self.live.mkdir()
        (self.live / 'report.json').write_bytes(b'old live evidence')
        result = self.start()
        result.communicate(timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual((self.live / 'report.json').read_bytes(), b'old live evidence')

    def test_combo_lock_blocks_a_bash_gate(self):
        self.env['FIXTURE_MODE'] = 'no-prompt'
        first = self.start()
        try:
            support.wait_for(lambda: (self.root / 'lock-observed').exists())
            env = dict(self.env, SOTOS_GATE_OUT=str(self.root / 'second'))
            second = subprocess.run([sys.executable, 'tools/run/gate.py', 'bbsh'], cwd=self.root,
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(second.returncode, 3, second.stdout + second.stderr)
            first.terminate()
            self.finish(first, 143)
        finally:
            if first.poll() is None:
                first.terminate()
                first.communicate(timeout=40)

    def test_explicit_output_overrides_environment_and_default_is_unique(self):
        explicit = self.root / 'explicit output'
        process = self.start('--out', str(explicit))
        self.out = explicit
        self.finish(process, 0)
        self.env.pop('SOTOS_GATE_OUT')
        self.live = self.root / 'default-live'
        process = self.start()
        stdout, stderr = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 0, stdout + stderr)
        runs = list((self.root / 'evidence/gates').glob('combo-*'))
        self.assertEqual(len(runs), 1)
        self.assertTrue((runs[0] / 'report.json').exists())

    def test_verdicts_live_correlation_and_attack_driver_match_committed_baseline(self):
        baseline = json.loads(Path(__file__).with_name('legacy-combo.json').read_text())
        source = (ROOT / SCRIPT).read_text()
        found = {}
        for node in ast.walk(ast.parse(source)):
            segment = ast.get_source_segment(source, node) or ''
            if isinstance(node, ast.FunctionDef) and node.name == 'session_live_evidence':
                found['session_live_evidence'] = hashlib.sha256(segment.encode()).hexdigest()
            elif isinstance(node, ast.Assign) and segment.startswith('passed ='):
                found['passed'] = hashlib.sha256(ast.get_source_segment(source, node.value).encode()).hexdigest()
            elif isinstance(node, ast.Assign) and segment.startswith('report["verdict"] ='):
                found['verdict'] = hashlib.sha256(ast.get_source_segment(source, node.value).encode()).hexdigest()
            elif isinstance(node, ast.Return) and segment.startswith('return 0 if passed'):
                found['return'] = hashlib.sha256(ast.get_source_segment(source, node.value).encode()).hexdigest()
        self.assertEqual(set(found), {'session_live_evidence', 'passed', 'verdict', 'return'})
        for key, value in found.items():
            self.assertEqual(value, baseline[key], key)
        driver = (ROOT / 'tools/demo-ssh.sh').read_text().replace('timeout --foreground 90', 'timeout 90')
        self.assertEqual(hashlib.sha256(driver.encode()).hexdigest(), baseline['attack_driver_sha256'])
        self.assertIn('default=' + str(baseline['boot_timeout']), source)
        for call in ('host.process, 25, watch_offset', 'attack.process, 125, requested',
                     'checker.process, 30, requested'):
            self.assertIn(call, source)


if __name__ == '__main__':
    unittest.main(verbosity=2)
