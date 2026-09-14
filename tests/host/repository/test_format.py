#!/usr/bin/env python3
"""Protect formatter scope and make tool-version failures read-only."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/repo"))
from format import format_files, select_paths, POLICY


class FormatTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.policy = json.loads(POLICY.read_text(encoding="utf-8"))
        self.name = "src/sotshell/history.c"
        self.source = self.root / self.name
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"int x;\n")

    def test_explicit_scope_rejects_other_code_and_imports(self):
        self.assertEqual(select_paths(self.root, self.name, [], self.policy), [self.source])
        for name in ("src/orch/main.c", "../outside.c", "src/bearssl/x.c"):
            with self.assertRaises(ValueError):
                select_paths(self.root, self.name, [name], self.policy)
        with self.assertRaises(ValueError):
            select_paths(self.root, "src/bearssl/x.c", [], self.policy)
        with self.assertRaises(ValueError):
            select_paths(self.root, self.name + "\n" + self.name, [], self.policy)

    def test_missing_source_and_redirected_parent_are_rejected(self):
        self.source.unlink()
        with self.assertRaises(ValueError):
            select_paths(self.root, self.name, [], self.policy)
        self.source.parent.rmdir()
        foreign = self.root / "foreign"
        foreign.mkdir()
        (foreign / "history.c").write_bytes(b"do not format\n")
        try:
            self.source.parent.symlink_to(foreign, target_is_directory=True)
        except OSError as error:
            self.skipTest("symlink unavailable: " + str(error))
        with self.assertRaises(ValueError):
            select_paths(self.root, self.name, [], self.policy)

    def test_wrong_version_and_late_tool_error_leave_sources_untouched(self):
        original = self.source.read_bytes()
        with patch("format.subprocess.check_output", return_value="clang-format version 19.1.0\n"):
            with self.assertRaises(ValueError):
                format_files([self.source], self.root, "formatter", True)
        second = self.source.with_name("demo.c")
        second.write_bytes(original)
        with patch("format.subprocess.check_output", side_effect=[
                "clang-format version 18.1.8\n", b"changed\n", OSError("tool failed")]):
            with self.assertRaises(OSError):
                format_files([self.source, second], self.root, "formatter", True)
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(second.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
