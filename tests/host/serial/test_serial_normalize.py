#!/usr/bin/env python3
"""Regression cases for serial evidence reconstruction, including byte loss."""
import collections
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[3] / 'tools/serial-normalize.py'
spec = importlib.util.spec_from_file_location('serial_normalize', SCRIPT)
serial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(serial)


def read(lines):
    fixed, _ = serial.repair_displaced_heads(lines)
    return serial.normalize(fixed)[0]


class SerialNormalizeTest(unittest.TestCase):
    def assert_conserved(self, before, after):
        self.assertEqual(collections.Counter(''.join(before)),
                         collections.Counter(''.join(after)))

    def test_tagged_intruder_and_delayed_tail(self):
        raw = ['[orch] boot[net] listener up', '[timer] tick', 'strap OK']
        got = read(raw)
        self.assertIn('[orch] bootstrap OK', got)
        self.assertIn('[net] listener up', got)
        self.assert_conserved(raw, got)

    def test_untagged_prompt_intruder(self):
        raw = ['[orch] Dsotos> dns list', '[dns] ready', 'ONE']
        got = read(raw)
        self.assertIn('[orch] DONE', got)
        self.assertIn('sotos> dns list', got)
        self.assert_conserved(raw, got)

    def test_real_greek_tags_are_records(self):
        raw = ['[orch] bo[sotfs-θ] RANSOMWARE candidate',
               '[sotnet-β] pid=2 sendto(fd=4)', 'ot']
        got = read(raw)
        self.assertIn('[sotfs-θ] RANSOMWARE candidate', got)
        self.assertIn('[sotnet-β] pid=2 sendto(fd=4)', got)
        self.assertIn('[orch] boot', got)
        self.assert_conserved(raw, got)

    def test_untagged_guest_framing(self):
        raw = ['[orch] boot|guest:2| hello', 'strap OK']
        got = read(raw)
        self.assertIn('|guest:2| hello', got)
        self.assertIn('[orch] bootstrap OK', got)
        self.assert_conserved(raw, got)

    def test_healthy_guest_tag_is_not_split(self):
        raw = ['|guest:1| [ransom] alive', 'sotos> validate', '[root] bootstrap OK']
        self.assertEqual(read(raw), raw)

    def test_displaced_bracket_both_orders(self):
        raw = ['[virtio-blk] read sector[ 0 OK', 'root] bootstrap OK']
        for lines in (raw, raw[::-1]):
            got = read(lines)
            self.assertIn('[virtio-blk] read sector 0 OK', got)
            self.assertIn('[root] bootstrap OK', got)
            self.assert_conserved(lines, got)

    def test_missing_bracket_is_not_invented_or_swallowed(self):
        raw = ['[orch] bo[net] up', 'root] bootstrap OK', 'ot']
        got = read(raw)
        self.assertIn('root] bootstrap OK', got)
        self.assertNotIn('[root] bootstrap OK', got)
        self.assert_conserved(raw, got)

    def test_ambiguous_pairings_are_untouched(self):
        for raw in (
            ['[blk] sector[ 0 OK', 'root] bootstrap OK', 'net] ready'],
            ['[blk] sector[ 0 OK', '[blk] sector[ 1 OK', 'root] bootstrap OK'],
        ):
            self.assertEqual(read(raw), raw)

    def test_legitimate_brackets_and_distant_tails(self):
        for text in ('[orch] array[0', '[orch] literal [ text', '|guest:1| sector[ 0'):
            raw = [text, 'root] bootstrap OK']
            self.assertEqual(read(raw), raw)
        raw = ['[blk] sector[ 0 OK'] + ['[timer] tick'] * 8 + ['root] bootstrap OK']
        self.assertEqual(read(raw), raw)

    def test_arbitrary_untagged_intrusion_stays_unresolved(self):
        raw = ['[virtio-blk] read sector 57345 OK · first 16 bytes=0x1',
               ': 6f 2e 31 00']
        self.assertEqual(read(raw), raw)

    def test_cli_destinations_and_invalid_utf8(self):
        raw = b'[orch] before\xffsotos> validate\nafter\n'
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'raw.log'
            src.write_bytes(raw)
            default = subprocess.run([sys.executable, str(SCRIPT), str(src)],
                                     capture_output=True, check=True)
            self.assertEqual(default.stdout, b'')
            want = Path(str(src) + '.norm').read_bytes()
            explicit = Path(tmp) / 'explicit.log'
            subprocess.run([sys.executable, str(SCRIPT), str(src), str(explicit)],
                           capture_output=True, check=True)
            stdout = subprocess.run([sys.executable, str(SCRIPT), str(src), '-'],
                                    capture_output=True, check=True)
            self.assertEqual(explicit.read_bytes(), want)
            self.assertEqual(stdout.stdout, want)
            self.assertEqual(src.read_bytes(), raw)
            self.assertEqual(collections.Counter(raw.replace(b'\n', b'')),
                             collections.Counter(want.replace(b'\n', b'')))


if __name__ == '__main__':
    unittest.main()
