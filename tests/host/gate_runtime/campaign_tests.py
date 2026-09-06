#!/usr/bin/env python3
"""Run the production campaigns in isolated trees with explicit host fixtures.

No real sudo, sysfs writes, containers or network clients run in these tests.
The real taskset, Bash scripts, supervisors, parsers and cleanup paths do run.
"""

import gzip
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import time
import unittest

import run_tests as support

ROOT = support.ROOT
GATES = ('scripts/v1.5-endurance-run.sh', 'tools/fidelity/fidelity-diff.sh',
         'tools/eval/baremetal-rerun.sh')


class CampaignTest(unittest.TestCase):
    setUpRuntime = support.RuntimeTest.setUp
    images = support.RuntimeTest.images

    def setUp(self):
        self.setUpRuntime()
        self.images()
        for name in (*GATES, 'scripts/soak.sh', 'tools/serial-absent.py',
                     'tools/build/demo_scenario.py', 'src/sotshell/demo-scenarios.json'):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        shutil.copytree(self.root / 'build/images', self.root / 'assets')
        # The fixture requires actual inherited affinity, not a fake taskset.
        self.cpu = min(os.sched_getaffinity(0))
        self.env.update(FIXTURE_ROOT=str(self.root), PIN_CORES=str(self.cpu),
                        DURATION='8', SOAK_DURATION='8', BOOT_TIMEOUT='10', NET_CHURN='0')
        # The production preflight still requires KVM. These tests replace the
        # VM and host knobs, so its device check must also be an explicit fixture
        # (CI has no /dev/kvm). All other Bash tests keep their real behavior.
        shell_env = self.root / 'host-preflight.sh'
        shell_env.write_text('function [ {\n'
            '  if [[ $# == 4 && $1 == ! && $2 == -w && $3 == /dev/kvm && $4 == "]" ]]; then\n'
            '    printf "%s\\n" "$2" >> "$FIXTURE_ROOT/kvm-checks.txt"\n'
            '    return 1\n'
            '  fi\n'
            '  if [[ $# == 3 && $2 == /dev/kvm && $3 == "]" && ( $1 == -w || $1 == -e ) ]]; then\n'
            '    printf "%s\\n" "$1" >> "$FIXTURE_ROOT/kvm-checks.txt"\n'
            '    return 0\n'
            '  fi\n'
            '  builtin [ "$@"\n'
            '}\n')
        self.env['BASH_ENV'] = str(shell_env)
        (self.root / 'host-tools.json').write_text(json.dumps({name: shutil.which(name)
            for name in ('cat', 'grep', 'date')}))
        shutil.copyfile(Path(__file__).with_name('campaign_fixture.py'), self.bin / 'fixture')
        (self.bin / 'fixture').chmod(0o755)
        for name in ('git', 'ps', 'id', 'getent', 'cat', 'grep', 'date', 'sudo', 'systemd-detect-virt',
                     'modinfo', 'qemu-system-x86_64', 'just', 'gcc', 'podman', 'openssl', 'ssh'):
            (self.bin / name).symlink_to('fixture')

    def run_campaign(self, script, *args, timeout=60):
        return subprocess.run(['bash', script, *args], cwd=self.root, env=self.env,
                              capture_output=True, timeout=timeout)

    def rows(self, filename):
        path = self.root / filename
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_endurance_restarts_and_hashes_nested_artifacts(self):
        self.env.update(SKIP_BUILD='1', FIXTURE_BOOT_CLOCK='1', DURATION='2')
        result = self.run_campaign(GATES[0])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertGreaterEqual(summary['boots_launched'], 2)
        record = json.loads((self.out / 'run.json').read_text())
        for serial in sorted((self.out / 'serial').glob('*.gz')):
            self.assertIn(b'[soak] 300/300 survived', gzip.decompress(serial.read_bytes()))
            self.assertEqual(record['sha256'][serial.relative_to(self.out).as_posix()],
                             hashlib.sha256(serial.read_bytes()).hexdigest())
        boots = sorted((self.out / 'qemu').glob('boot-*.json'))
        self.assertEqual(len(boots), summary['boots_launched'])
        self.assertTrue(all(json.loads(path.read_text())['grace_s'] == 15 for path in boots))
        reports = sorted((self.out / 'soak').glob('boot-*.txt'))
        self.assertEqual(len(reports), len(boots))
        self.assertTrue(all('SOAK PASS' in path.read_text() for path in reports))
        self.assertFalse((self.root / 'scripts/soak-report.txt').exists())
        self.assertEqual(self.rows('builds.jsonl'), [])
        self.assertIn('-w', (self.root / 'kvm-checks.txt').read_text().splitlines())

    def test_endurance_incomplete_boot_fails_and_stops_churn_descendants(self):
        self.env.update(SKIP_BUILD='1', DURATION='1', BOOT_TIMEOUT='1', NET_CHURN='1',
                        FIXTURE_QEMU='blocked', FIXTURE_CHURN_CLOCK='1',
                        FIXTURE_CLIENT_DELAY='2')
        result = self.run_campaign(GATES[0], timeout=35)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        summary = json.loads((self.out / 'summary.json').read_text())
        self.assertEqual(summary['verdict'], 'FAIL')
        self.assertEqual(summary['boots_completed_soak'], 0)
        clients = self.rows('clients.jsonl')
        self.assertTrue(clients, 'The optional churn must actually launch a client')
        deadline = time.monotonic() + 1
        while any(support.alive(row['pid']) for row in clients) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(all(row['pgid'] == row['sid'] for row in clients))
        self.assertTrue(all(not support.alive(row['pid']) for row in clients))
        self.assertTrue((self.out / 'qemu/boot-0001-churn.json').exists())

    def test_fidelity_retains_reference_cache_and_raw_serial(self):
        cache = self.root / 'build/fp-ref.txt'
        cache.write_bytes(b'previous reference\n')
        result = self.run_campaign(GATES[1], 'all')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.out / 'fp-ref.previous.txt').read_bytes(), b'previous reference\n')
        self.assertEqual(cache.read_bytes(), (self.out / 'fp-ref.txt').read_bytes())
        self.assertIn(b'@FP-uname', (self.out / 'fp-sot.txt.raw').read_bytes())
        self.assertEqual((self.out / 'previous-sotfs.img').read_bytes(), b'sotfs.img')
        record = json.loads((self.out / 'qemu.json').read_text())
        self.assertEqual(record['timeout_s'], 600)
        self.assertEqual(self.rows('builds.jsonl')[0]['scenario'], 'fidelity')

    def test_baremetal_wsl_guard_runs_before_credentials_or_knobs(self):
        result = self.run_campaign(GATES[2], '--guest')
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(b'REFUSING: WSL2', result.stderr)
        self.assertEqual(self.rows('sudo.jsonl'), [])
        self.assertEqual(self.rows('builds.jsonl'), [])

    def test_baremetal_guest_and_nested_soak_keep_affinity_and_one_lock(self):
        self.env.update(FIXTURE_NATIVE='1', SKIP_BUILD='0', FIXTURE_BOOT_CLOCK='1', SOAK_DURATION='2')
        result = self.run_campaign(GATES[2], '--guest', '--soak')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = self.rows('qemu.jsonl')
        self.assertGreaterEqual(len(invocations), 3)
        self.assertTrue(all(row['affinity'] == [self.cpu] for row in invocations))
        self.assertEqual([row['scenario'] for row in self.rows('builds.jsonl')], ['ubench', 'soak'])
        summary = json.loads((self.out / 'soak/summary.json').read_text())
        self.assertGreaterEqual(summary['boots_launched'], 2)
        record = json.loads((self.out / 'run.json').read_text())
        self.assertIn('soak/qemu/boot-0001.json', record['sha256'])
        self.assertNotIn(b'another migrated gate', (self.out / 'soak.log').read_bytes())
        self.assertTrue(self.rows('lock-probes.jsonl'))
        self.assertTrue(all(row['locked'] for row in self.rows('lock-probes.jsonl')))
        sudo = self.rows('sudo.jsonl')
        self.assertIn(['-v'], [row['argv'] for row in sudo])
        self.assertTrue(all(row['sid'] == os.getsid(0) for row in sudo))
        self.assertNotEqual(sudo[0]['pgid'], sudo[-1]['pgid'])
        self.assertTrue(any('echo on >' in ' '.join(row['argv']) for row in sudo), 'SMT cleanup was not invoked')
        self.assertFalse(Path(record['runtime_directory']).exists())
        self.assertIn('-e', (self.root / 'kvm-checks.txt').read_text().splitlines())

    def test_baremetal_interruption_stops_nested_guest_and_restores_smt(self):
        self.env.update(FIXTURE_NATIVE='1', FIXTURE_QEMU='blocked', NET_CHURN='1')
        process = subprocess.Popen(['bash', GATES[2], '--soak'], cwd=self.root,
                                   env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            support.wait_for(lambda: bool(self.rows('clients.jsonl')), limit=15)
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=35)
            self.assertEqual(process.returncode, 143, stdout + stderr)
            for row in self.rows('clients.jsonl') + self.rows('qemu.jsonl'):
                self.assertFalse(support.alive(row['pid']), row)
            sudo = self.rows('sudo.jsonl')
            self.assertTrue(any('echo on >' in ' '.join(row['argv']) for row in sudo))
            record = json.loads((self.out / 'run.json').read_text())
            self.assertEqual(record['status'], 'interrupted')
            self.assertFalse(Path(record['runtime_directory']).exists())
            self.assertIn('soak/qemu/boot-0001-churn.json', record['sha256'])
        finally:
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=35)

    def test_endurance_custom_parent_keeps_watcher_glob(self):
        self.env.pop('SOTOS_GATE_OUT')
        parent = self.root / 'custom evidence'
        self.env.update(EVID_ROOT=str(parent), SKIP_BUILD='1', DURATION='0')
        result = self.run_campaign(GATES[0])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        runs = list(parent.glob('v1.5-*'))
        self.assertEqual(len(runs), 1)
        self.assertTrue((runs[0] / 'summary.json').exists())

    def test_recursive_hashes_exclude_symlinks(self):
        (self.root / 'tools/bbsh-gate.sh').write_text('mkdir "$SOTOS_GATE_DIR/nested"\n'
            'printf retained > "$SOTOS_GATE_DIR/nested/data"\n'
            'ln -s /etc "$SOTOS_GATE_DIR/elsewhere"\n'
            'ln -s /etc/passwd "$SOTOS_GATE_DIR/nested/link"\n')
        result = subprocess.run([support.sys.executable, str(self.root / 'tools/run/gate.py'), 'bbsh'],
                                cwd=self.root, env=self.env, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        hashes = json.loads((self.out / 'run.json').read_text())['sha256']
        self.assertEqual(set(hashes), {'nested/data', 'run.log'})

    def test_campaign_policy_and_vm_arguments_match_snapshot(self):
        baseline = json.loads(Path(__file__).with_name('legacy-campaigns.json').read_text())
        for name, expected in baseline.items():
            text = (ROOT / name).read_text()
            with self.subTest(script=name):
                for section in expected['sections']:
                    start = text.index(section['start'])
                    end = text.index(section['end'], start) if section['end'] else len(text)
                    policy = text[start:end]
                    # Only the per-boot report destination moved; the drift
                    # parser and verdict policy remain the captured originals.
                    policy = policy.replace('SOAK_REPORT="$EVID/soak/boot-$bn.txt" ', '')
                    self.assertEqual(hashlib.sha256(policy.encode()).hexdigest(), section['sha256'])
                marker = ('gate_start_qemu caller' if 'endurance' in name else
                          'gate_start_qemu 600' if 'fidelity' in name else '    qemu-system-x86_64 -m')
                start = text.index(marker)
                block = text[start:text.index(' <', start)]
                tokens = shlex.split(block.replace('\\\n', '').rstrip())
                offset = 2 if 'baremetal' not in name else 1
                self.assertEqual(tokens[offset:], expected['qemu_argv'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
