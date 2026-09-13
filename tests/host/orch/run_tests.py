#!/usr/bin/env python3
"""Exercise production orch modules at their IPC and storage boundaries."""

from pathlib import Path
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "src/orch"


def run(argv):
    result = subprocess.run(argv, capture_output=True, timeout=15)
    if result.returncode:
        raise AssertionError(f"{argv!r}: rc={result.returncode}\n"
                             + result.stdout.decode(errors="replace")
                             + result.stderr.decode(errors="replace"))
    return result.stdout


def compile_test(source, binary, fixture="operator_fs_test.c"):
    run(shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        "-I" + str(HERE / "stubs"), "-I" + str(ROOT / "include"),
        "-I" + str(SOURCE), str(source), str(HERE / fixture),
        "-o", str(binary)])


class OperatorFilesystemTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sotos-orch-fs-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.binary = Path(cls.temp.name) / "operator-fs"
        compile_test(SOURCE / "operator_fs.c", cls.binary)
        cls.baseline = json.loads((HERE / "legacy-operator-fs.json").read_text())

    def check_group(self, group):
        cases = [c for c in self.baseline["cases"] if c["group"] == group]
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(args=case["args"]):
                output = run([str(self.binary), *map(str, case["args"])])
                self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])

    def test_listing_and_root_merge(self):
        self.check_group("list")

    def test_cat_routing_fallback_and_traces(self):
        self.check_group("cat")

    def test_install_bounds_and_status(self):
        self.check_group("install")

    def test_write_offsets_lengths_and_status(self):
        self.check_group("write")

    def test_read_offsets_bounds_and_traces(self):
        self.check_group("read")

    def test_mkdir_paths_and_status(self):
        self.check_group("mkdir")

    def test_unlink_paths_and_status(self):
        self.check_group("rm")

    def test_unknown_operations_are_untouched(self):
        self.check_group("unknown")


class ProgramImagesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sotos-program-image-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.binary = Path(cls.temp.name) / "program-image"
        compile_test(SOURCE / "program_image.c", cls.binary, "program_image_test.c")
        cls.baseline = json.loads((HERE / "legacy-program-image.json").read_text())

    def check_group(self, group):
        cases = [c for c in self.baseline["cases"] if c["group"] == group]
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(args=case["args"]):
                output = run([str(self.binary), *map(str, case["args"])])
                self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])

    def test_names_and_graph_paths(self):
        self.check_group("paths")

    def test_store_priority_and_read_failures(self):
        self.check_group("priority")

    def test_buffer_thresholds_and_allocation_failures(self):
        self.check_group("bounds")

    def test_install_source_and_short_reads(self):
        self.check_group("install")

    def test_borrows_and_shared_staging(self):
        self.check_group("borrow")


class DemoCommandsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sotos-orch-demo-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.binary = Path(cls.temp.name) / "demo-commands"
        sources = [*sorted((SOURCE / "demo").glob("*.c")),
                   SOURCE / "launch_pool.c", SOURCE / "launch_env.c"]
        run(shlex.split(os.environ.get("CC", "cc")) + [
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-I" + str(HERE / "stubs"), "-I" + str(ROOT / "include"),
            "-I" + str(SOURCE), *map(str, sources),
            str(HERE / "demo_test.c"), "-o", str(cls.binary)])
        cls.baseline = json.loads((HERE / "legacy-demos.json").read_text())

    def check_groups(self, *groups):
        cases = [c for c in self.baseline["cases"] if c["group"] in groups]
        self.assertTrue(cases)
        for case in cases:
            with self.subTest(args=case["args"]):
                output = run([str(self.binary), *map(str, case["args"])])
                self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])

    def test_all_commands_and_repeat_after_reap(self):
        self.check_groups("normal", "repeat")

    def test_bootstrap_guard_and_unknown_operations(self):
        self.check_groups("unready", "unknown")

    def test_image_failures_and_fallback_order(self):
        self.check_groups("missing", "load")

    def test_spawn_failures_and_sequence_continuation(self):
        self.check_groups("spawn")

    def test_pool_ownership_exhaustion_and_reuse(self):
        self.check_groups("pool", "exhaust")

    def test_nested_dispatch_while_validation_slots_are_busy(self):
        self.check_groups("nested")

    def test_wine_modes_and_shared_python_environments(self):
        self.check_groups("wine", "environments")


class DeferredLaunchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sotos-deferred-launch-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.binary = Path(cls.temp.name) / "deferred-launch"
        sources = [SOURCE / name for name in
                   ("deferred_launch.c", "launch_pool.c", "launch_env.c")]
        run(shlex.split(os.environ.get("CC", "cc")) + [
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-I" + str(HERE / "stubs"), "-I" + str(ROOT / "include"),
            "-I" + str(SOURCE), *map(str, sources),
            str(HERE / "deferred_launch_test.c"), "-o", str(cls.binary)])
        cls.baseline = json.loads((HERE / "legacy-deferred-launch.json").read_text())

    def check_modes(self, *modes):
        cases = [c for c in self.baseline["cases"] if c["args"][1] in modes]
        self.assertEqual(len(cases), 6 * len(modes))
        for case in cases:
            with self.subTest(args=case["args"]):
                output = run([str(self.binary), *map(str, case["args"])])
                self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])

    def test_empty_vectors_policy_and_idle_order(self):
        self.check_modes(0, 1, 21, 22, 23)

    def test_load_spawn_failures_and_borrowed_image_retry(self):
        self.check_modes(2, 3, 4, 5, 9)

    def test_snapshots_latest_request_fifo_and_live_owners(self):
        self.check_modes(6, 7, 8, 24)

    def test_string_pool_capacity_boundaries(self):
        self.check_modes(10, 11, 12, 13, 14, 15)

    def test_vector_slots_and_environment_capacity(self):
        self.check_modes(16, 17, 18, 19, 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
