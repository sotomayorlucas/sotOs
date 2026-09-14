#!/usr/bin/env python3
"""Regression checks for non-destructive repository classification."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/repo"))
from inventory import build_inventory, classify, documentation_paths, path_problems, POLICY


class InventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = json.loads(POLICY.read_text(encoding="utf-8"))

    def test_imports_take_precedence_over_component_rules(self):
        for name in ("src/bearssl/src/hash/sha2big.c", "src/net-synth/sntrup761/sntrup761.c"):
            self.assertEqual(classify(name, self.policy)[0], "imported-source")
        self.assertEqual(classify("src/net-synth/ssh_transport.c", self.policy)[0], "component")

    def test_guest_sources_ports_and_host_tests_stay_distinct(self):
        expected = {"src/test/clock_unit/clock_unit.c": "host-test",
                    "src/test/sotOs-wal-unit/main.c": "guest-source",
                    "src/test/sotOs-wayland-gtk/gtkspike.c": "guest-source",
                    "src/test/sotOs-wayland-gtk/lib/libgtk-3.so.0": "guest-payload",
                    "src/test/musl-x86_64/include/stdio.h": "port-payload",
                    "src/test/musl-x86_64/VENDOR.md": "port-recipe",
                    "src/test/lucas_hello/hello.bin": "guest-payload"}
        for name, category in expected.items():
            self.assertEqual(classify(name, self.policy)[0], category)

    def test_evidence_and_publications_are_not_disposable_build_outputs(self):
        for name, category in (("evidence/run/raw.log", "retained-evidence"),
                               ("docs/evidence/run/REPORT.md", "evidence-report"),
                               ("docs/papers/s1.pdf", "publication-artifact"),
                               ("output/pdf/report.pdf", "deliverable")):
            self.assertEqual(classify(name, self.policy)[0], category)

    def test_new_components_require_classification(self):
        self.assertEqual(classify("src/new-server/main.c", self.policy)[0], "unclassified")
        self.assertEqual(classify("src/bearssl-lookalike/main.c", self.policy)[0], "unclassified")

    def test_unsafe_and_nonportable_paths_are_reported(self):
        for path in ("../secret", "/secret", "x/../../secret", "x\\secret", "x/CON.txt", "x/name. ", "x/a:b"):
            self.assertTrue(path_problems(path), path)
        self.assertEqual(path_problems("docs/papers/s1.tex"), [])

    def test_git_inputs_and_local_roots_without_cache_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "src/orch").mkdir(parents=True)
            (root / "src/orch/main.c").write_text('/* tools/demo-ssh.sh */\n')
            (root / ".gitignore").write_text("external/\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            (root / "docs").mkdir()
            (root / "docs/new.md").write_text("New draft\n")
            (root / "external").mkdir()
            (root / "external/hidden.md").write_text("tools/demo-ssh.sh\n")
            (root / "unexpected-empty").mkdir()
            report = build_inventory(root, self.policy, ["tools/demo-ssh.sh"])
            self.assertEqual(report["tracked"], 2)
            self.assertEqual(report["untracked"], 1)
            self.assertEqual(len(report["references"]["tools/demo-ssh.sh"]), 1)
            self.assertEqual(report["unclassified_local_roots"], [{"path": "unexpected-empty", "kind": "directory"}])
            self.assertTrue((root / "unexpected-empty").is_dir())
            self.assertTrue((root / "external/hidden.md").is_file())
            (root / "output").mkdir()
            (root / "output/copy.md").write_text("generated copy\n")
            (root / "CHANGELOG.md").write_text("history\n")
            docs = list(documentation_paths(root, {"CHANGELOG.md"}))
            self.assertEqual(docs, [root / "docs/new.md"])
            (root / "src/orch/main.c").unlink()
            missing = build_inventory(root, self.policy)
            self.assertTrue(any(i["path"] == "src/orch/main.c" for i in missing["issues"]))

    def test_directory_symlink_never_exposes_foreign_content(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as foreign:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "src/orch").mkdir(parents=True)
            (root / "src/orch/main.c").write_text("original\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            (root / "src/orch/main.c").unlink()
            (root / "src/orch").rmdir()
            (Path(foreign) / "main.c").write_text("PRIVATE-MARKER\n")
            try:
                os.symlink(foreign, root / "src/orch", target_is_directory=True)
            except OSError as error:
                self.skipTest("symlinks unavailable on this host: " + str(error))
            report = build_inventory(root, self.policy, ["PRIVATE-MARKER"])
            self.assertEqual(report["references"]["PRIVATE-MARKER"], [])
            self.assertTrue(any(i["problem"].startswith("symlink ancestor") for i in report["issues"]))


if __name__ == "__main__":
    unittest.main()
