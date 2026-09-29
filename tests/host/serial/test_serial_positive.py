#!/usr/bin/env python3
"""Host regressions: reconstructed or absent evidence cannot turn a gate green.

Run on a POSIX host: python3 tests/host/serial/test_serial_positive.py. No build or QEMU.
"""
import importlib.util
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[3] / "tools"
ROOT = HERE.parent
spec = importlib.util.spec_from_file_location('serial_normalize', HERE / 'serial-normalize.py')
serial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(serial)


class SerialPositiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raw = Path(self.tmp.name) / 'raw.log'
        self.norm = Path(self.tmp.name) / 'raw.log.norm'

    def check_log(self, lines, pattern, pre='', diagnostic=None):
        self.raw.write_bytes(('\n'.join(lines) + '\n').encode('utf-8', 'surrogateescape'))
        if diagnostic is None:
            fixed, _ = serial.repair_displaced_heads(lines)
            diagnostic = serial.normalize(fixed)[0]
        self.norm.write_bytes(('\n'.join(diagnostic) + '\n').encode('utf-8', 'surrogateescape'))
        return subprocess.run(['bash', str(HERE / 'serial-positive.sh'),
                               str(self.raw), str(self.norm), pattern, pre],
                              capture_output=True, text=True, check=False)

    def test_raw_marker_passes(self):
        self.assertEqual(self.check_log(['[root] bootstrap OK'],
                                       r'\[root\] bootstrap OK').returncode, 0)

    def test_raw_matching_does_not_claim_writer_authentication(self):
        # The guest can emit an operator-looking marker and a command echo can
        # quote it. This channel cannot distinguish those from a real event.
        for line in ('|guest:1| [root] bootstrap OK',
                     "sotos> echo '[root] bootstrap OK'"):
            got = self.check_log([line], r'\[root\] bootstrap OK')
            self.assertEqual(got.returncode, 0)
            self.assertIn('emitter attribution unverified', got.stderr)

    def test_precondition_and_result_must_both_exist_in_raw(self):
        self.assertEqual(self.check_log(['[test] started', '[test] ALL PASS'],
                                       'ALL PASS', 'started').returncode, 0)
        self.assertEqual(self.check_log(['[test] ALL PASS'],
                                       'ALL PASS', 'started').returncode, 2)

    def test_wrong_join_cannot_fabricate_pass(self):
        # The normalizer cannot know that the third line belongs to a different
        # writer. Content-byte conservation still allows the invented marker.
        raw = ['[test] started', '[test] ALL P[net] listener up', 'ASS unrelated output']
        got = self.check_log(raw, r'\[test\] ALL PASS', 'started')
        self.assertIn('[test] ALL PASS', self.norm.read_text())
        self.assertNotIn('[test] ALL PASS', self.raw.read_text())
        self.assertEqual(got.returncode, 2)
        self.assertIn('heuristic', got.stderr)

    def test_reconstructed_precondition_is_also_inconclusive(self):
        got = self.check_log(['[test] sta[net] ready', 'rted', '[test] ALL PASS'],
                             'ALL PASS', r'\[test\] started')
        self.assertIn('[test] started', self.norm.read_text())
        self.assertEqual(got.returncode, 2)

    def test_untagged_intruder_cannot_make_coverage_benign(self):
        got = self.check_log(['[test] sta=0x1', 'rted', '[test] ALL PASS'],
                             'ALL PASS', r'\[test\] started')
        self.assertEqual(self.raw.read_bytes(), self.norm.read_bytes())
        self.assertEqual(got.returncode, 2)

    def test_missing_result_with_observed_precondition_is_failure(self):
        self.assertEqual(self.check_log(['[test] started'],
                                       'ALL PASS', 'started').returncode, 1)

    def test_diagnostic_cannot_manufacture_any_positive(self):
        for marker in ('ALL PASS', '[root] bootstrap OK', 'exited code=0'):
            with self.subTest(marker=marker):
                self.assertEqual(self.check_log(['[test] started'],
                                               marker.replace('[', r'\[').replace(']', r'\]'),
                                               'started', diagnostic=[marker]).returncode, 2)

    def test_invalid_ere_is_inconclusive(self):
        self.assertEqual(self.check_log(['hello'], '[').returncode, 2)
        self.assertEqual(self.check_log(['hello'], 'hello', '[').returncode, 2)

    def test_binary_serial_and_unreadable_evidence(self):
        self.assertEqual(self.check_log(['noise\udcff', '[test] ALL PASS'],
                                       'ALL PASS').returncode, 0)
        self.raw.unlink()
        got = subprocess.run(['bash', str(HERE / 'serial-positive.sh'),
                              str(self.raw), str(self.norm), 'ALL PASS'],
                             capture_output=True)
        self.assertEqual(got.returncode, 2)

    def run_smoke_tail(self, checks, raw):
        """Exercise the real summary/exit policy with small known checkpoints."""
        self.raw.write_text(raw)
        script = (ROOT / 'scripts/smoke-l1-l8.sh').read_text()
        tail = script[script.index('# COMO SE ELIGE UN ANCLA'):]
        # Pass data as environment/NUL-separated argv, not interpolated shell.
        command = ('ROOT="$1"; LOG="$2"; shift 2; CHECKS=("$@"); '
                   'source /dev/stdin')
        return subprocess.run(['bash', '-c', command, 'test-smoke', str(ROOT),
                               str(self.raw), *checks], input=tail,
                              capture_output=True, text=True)

    def test_real_smoke_summary_requires_complete_raw_evidence(self):
        for raw, expected in (('[test] started\n[test] ALL PASS\n', 0),
                              ('[test] ALL PASS\n', 2),
                              ('[test] started\n', 1),
                              ('[test] started\n[test] ALL P[net] up\nASS\n', 2)):
            with self.subTest(raw=raw):
                got = self.run_smoke_tail([r'test:\[test\] ALL PASS@@started'], raw)
                self.assertEqual(got.returncode, expected, got.stdout + got.stderr)
                self.assertNotIn('NO EJERCITADO', got.stdout)
                self.assertEqual('regression PASS' in got.stdout, expected == 0)

    def test_replay_preserves_raw_and_needs_no_build_or_qemu(self):
        original = b'[root] replay deliberately incomplete\n'
        self.raw.write_bytes(original)
        env = dict(os.environ, SMOKE_REPLAY_LOG=str(self.raw))
        got = subprocess.run(['bash', str(ROOT / 'scripts/smoke-l1-l8.sh')],
                             env=env, capture_output=True, timeout=30)
        self.assertEqual(got.returncode, 1)
        self.assertEqual(self.raw.read_bytes(), original)
        self.assertNotIn(b'Booting sotOs in QEMU', got.stdout)
        self.assertIn(b'inconclusive', got.stdout)

    def test_empty_replay_never_falls_back_to_live_boot(self):
        got = subprocess.run(['bash', str(ROOT / 'scripts/smoke-l1-l8.sh')],
                             env=dict(os.environ, SMOKE_REPLAY_LOG=''),
                             capture_output=True, timeout=10)
        self.assertEqual(got.returncode, 2)
        self.assertNotIn(b'Booting sotOs in QEMU', got.stdout)
        self.assertIn(b'refusing live boot', got.stderr)


if __name__ == '__main__':
    unittest.main()
