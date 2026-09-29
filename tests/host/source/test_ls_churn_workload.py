#!/usr/bin/env python3
"""The actual gate command must run 50 ls calls before emitting completion."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

GATE = Path(__file__).resolve().parents[3] / 'tools/ls-churn-oom-gate.sh'


class ChurnWorkloadTest(unittest.TestCase):
    def test_address_window_detects_drift_with_constant_frame_count(self):
        source = GATE.read_text(encoding='utf-8')
        check = source[source.index('# (f) virtual'):source.index('# (d) light-arena')]
        for windows, expected in (([14] * 50, 0), ([14 + 12 * i for i in range(50)], 1),
                                  ([14], 1)):
            with self.subTest(windows=windows), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / 'serial.log'
                log.write_text(''.join(f'[fork] region MMAP: 4 pages copied (ventana {n} pag)\n'
                                       for n in windows))
                result = subprocess.run(['bash', '-c', 'fail=0\n' + check + '\nexit "$fail"'],
                                        env=dict(os.environ, SLOG=str(log)), capture_output=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_reap_gate_checks_each_identity(self):
        source = GATE.read_text()
        check = source[source.index('created=$(LC_ALL=C'):source.index('\necho "=== $( [ $fail')]
        created = ('[fork] parent pid=1 -> child pid=2 child_display_pid=1001\n'
                   '[fork] parent pid=1 -> child pid=2 child_display_pid=1002\n')
        wake = '[orch] WAKEUP child_display=1001\n'
        reap = '[lucas] wait4(pid=-1): reaped pid=2 (immediate) reaped_display=1002\n'
        for deliveries, expected in ((wake + reap, 0), (wake + reap + reap, 1),
                                     (wake, 1), (wake + reap.replace('1002', '9999'), 1),
                                     (wake + reap + '[orch] WAKEUP legacy, no identity\n', 1)):
            with self.subTest(deliveries=deliveries), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / 'serial.log'
                log.write_text(created + deliveries)
                result = subprocess.run(['bash', '-c', 'fail=0\n' + check + '\nexit "$fail"'],
                                        env=dict(os.environ, SLOG=str(log)), capture_output=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_echo_cannot_satisfy_completion(self):
        writers = [line for line in GATE.read_text().splitlines()
                   if line.startswith('printf ') and 'n=0;' in line]
        self.assertEqual(len(writers), 1)
        # Run the real host-side printf, redirecting its serial fd to stdout.
        sent = subprocess.check_output(['bash', '-c', 'exec 3>&1\n' + writers[0]],
                                       text=True)
        self.assertNotIn('LS_CHURN_DONE', sent,
                         'the input echo must not satisfy waitfor')
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / 'calls'
            env = dict(os.environ, TEST_CALLS=str(calls))
            result = subprocess.run(
                ['bash', '-c', 'ls() { printf "call\\n" >> "$TEST_CALLS"; }\n' + sent],
                env=env, capture_output=True, text=True, check=True)
            self.assertEqual(calls.read_text().splitlines(), ['call'] * 50)
            self.assertEqual(result.stdout, 'LS_CHURN_DONE\n')


if __name__ == '__main__':
    unittest.main()
