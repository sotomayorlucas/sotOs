#!/usr/bin/env python3
"""Compile production sotShell modules and verify build-local demo scenarios."""

from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SOURCE = ROOT / "src/sotshell"
spec = importlib.util.spec_from_file_location("demo_scenario", ROOT / "tools/build/demo_scenario.py")
demo_scenario = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo_scenario)
LEGACY = json.loads((HERE / "legacy-prefixes.json").read_text(encoding="utf-8"))


def run(argv, **kwargs):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    if result.returncode:
        raise AssertionError(f"{argv!r} exited {result.returncode}\n"
                             + result.stdout.decode(errors="replace")
                             + result.stderr.decode(errors="replace"))
    return result.stdout


def compile_test(source, test, binary, full=False, scenario="default"):
    header, _ = demo_scenario.render(demo_scenario.load_scenarios(), scenario, "FULL" if full else "LEAN")
    demo_scenario.write_if_changed(binary.parent / "demo-prefix.inc", header)
    compiler = shlex.split(os.environ.get("CC", "cc"))
    run(compiler + ["-std=c11", "-DSOT_HOST_IPC=1", "-DSOT_HOST_HAS_IOPORT=1", "-Wall", "-Wextra", "-Werror",
                   "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                   "-I" + str(SOURCE), "-I" + str(binary.parent)] + (["-DSOTOS_DEMO_FULL=1"] if full else [])
        + [str(source), str(test), "-o", str(binary)])


def compile_native(sources, binary):
    compiler = shlex.split(os.environ.get("CC", "cc"))
    run(compiler + ["-std=c11", "-DSOT_HOST_IPC=1", "-DSOT_HOST_HAS_IOPORT=1", "-Wall", "-Wextra", "-Werror",
                   "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                   "-I" + str(HERE / "stubs"), "-I" + str(ROOT / "include"), "-I" + str(ROOT / "sotkernel" / "include"),
                   "-I" + str(SOURCE)] + list(map(str, sources)) + ["-o", str(binary)])


def decode_catalog(data):
    """Decode the length-prefixed dump; command strings may contain newlines."""
    result = []
    while data:
        if data.startswith(b"-\n"):
            result.append(None)
            data = data[2:]
            continue
        length, data = data.split(b":", 1)
        length = int(length)
        assert data[length:length + 1] == b"\n"
        result.append(data[:length].decode("utf-8"))
        data = data[length + 1:]
    return result


class ShellModulesTest(unittest.TestCase):
    def test_editor_core(self):
        baseline = json.loads((HERE / "legacy-editor.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sotos-editor-") as temp:
            binary = Path(temp) / "editor"
            compile_native([SOURCE / (name + ".c") for name in
                            ("sotnano", "sotnano_buffer", "sotnano_terminal")]
                           + [HERE / "editor_core_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(args=case["args"]):
                    output = run([str(binary), *map(str, case["args"])])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
            for response in ["\x1b[" + "9" * 30 + ";80R", "\x1b[24;" + "9" * 30 + "R"]:
                output = run([str(binary), "probe", "", "0", "", response.encode().hex()])
                self.assertIn(b"@PROBE rows=24 cols=80", output)

    def test_input_modules(self):
        baseline = json.loads((HERE / "legacy-input.json").read_text())
        sources = [SOURCE / (name + ".c") for name in
                   ("parser", "glob", "readline", "history", "completion", "command_catalog")]
        with tempfile.TemporaryDirectory(prefix="sotos-input-") as temp:
            binary = Path(temp) / "input"
            compile_native(sources + [HERE / "input_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(args=case["args"]):
                    output = run([str(binary), *map(str, case["args"])])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
            output = run([str(binary), "glob", "3", "8192", "/tmp/*"]).decode()
            self.assertIn("@GLOB rc=16 matches=16", output)
            paths = [line.removeprefix("@PATH ") for line in output.splitlines()
                     if line.startswith("@PATH ")]
            self.assertEqual(paths, [(b"/tmp/" + b"\xff" * 32).hex()] * 16)
            self.assertIn(b"matcher stress: PASS",
                          run([str(binary), "stress", "0", "0", ""], timeout=5))

    def test_completion(self):
        baseline = json.loads((HERE / "legacy-dispatch.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sotos-completion-") as temp:
            binary = Path(temp) / "completion"
            compile_native([SOURCE / "completion.c", SOURCE / "command_catalog.c",
                            HERE / "completion_test.c"], binary)
            output = run([str(binary)]).decode()
            self.assertIn("completion: PASS", output)
            listed = output.split("-- all --\n", 1)[1].split("-- end all --", 1)[0].split()
            self.assertCountEqual(listed, [name for group in baseline["commands"].values()
                                          for name in group])
            self.assertIn("alpha  directory/", output)
            bounded = output.split("-- bounded names --\n", 1)[1].split("-- end bounded names --", 1)[0]
            self.assertEqual(bounded.split(), ["x" * 32] + ["x" * 32 + "/"] * 15)

    def test_catalog_dispatch(self):
        baseline = json.loads((HERE / "legacy-dispatch.json").read_text())
        sources = [SOURCE / (name + ".c") for name in (
            "command_catalog", "dispatch", "execute", "parser", "glob", "spawn",
            "commands_process", "commands_files", "commands_fixtures", "commands_network",
            "commands_observe", "commands_system", "commands_services")]
        with tempfile.TemporaryDirectory(prefix="sotos-dispatch-") as temp:
            binary = Path(temp) / "dispatch"
            compile_native(sources + [ROOT / "src/sotos/string.c", HERE / "persona_stub.c", HERE / "dispatch_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(line=case["line"], mode=case["mode"], error=case["error"]):
                    output = run([str(binary), str(case["error"]), case["mode"], case["line"]])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
                    self.assertEqual(output.decode().splitlines()[-1], case["result"])
            help_text = run([str(binary), "0", "raw", "help"]).decode()
            names = [name for group in baseline["commands"].values() for name in group]
            listed = [word for line in help_text.splitlines() if line.startswith("  ")
                      for word in line.split()]
            self.assertCountEqual(listed, names)
            for line in ("sleep", "sleep 0", "sleep 3601", "sleep x"):      # nothing to wait for: it says how it is used
                output = run([str(binary), "0", "raw", line])
                self.assertIn(b"usage: sleep <seconds>", output)
                self.assertIn(b"@RESULT status=-1 calls=0", output)
            refused = run([str(binary), "37", "raw", "simreboot"])         # with a box alive orch refuses: not a success
            self.assertIn(b"simreboot \xc2\xb7 NOT done", refused)
            self.assertTrue(all(len(line) <= 78 for line in help_text.splitlines()))
            for name in names:
                with self.subTest(help=name):
                    output = run([str(binary), "0", "raw", "help " + name]).decode()
                    self.assertTrue(output.startswith("usage: " + name + "\n") or
                                    output.startswith("usage: " + name + " "))
                    self.assertIn("@RESULT status=0 calls=0", output)
            self.assertIn(b"unknown command", run([str(binary), "0", "raw", "help python-extra"]))

    def test_system_commands(self):
        baseline = json.loads((HERE / "legacy-system.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sotos-system-") as temp:
            binary = Path(temp) / "system"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_system.c", HERE / "persona_stub.c",
                            HERE / "system_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(command=case["command"], args=case["args"], error=case["error"]):
                    output = run([str(binary), str(case["error"]), case["command"], case["args"]])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
                    self.assertEqual(output.decode().splitlines()[-1], case["result"])

    def test_network_and_observation(self):
        baseline = json.loads((HERE / "legacy-domains.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sotos-domains-") as temp:
            binary = Path(temp) / "domains"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_network.c", SOURCE / "commands_observe.c",
                            ROOT / "src/sotos/string.c", HERE / "domains_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(command=case["command"], args=case["args"], mode=case["mode"]):
                    output = run([str(binary), case["mode"], case["command"], case["args"]])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
                    self.assertEqual(output.decode().splitlines()[-1], case["result"])

    def test_fixture_launches(self):
        baseline = json.loads((HERE / "legacy-fixtures.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sotos-fixtures-") as temp:
            binary = Path(temp) / "fixtures"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_fixtures.c", SOURCE / "spawn.c",
                            ROOT / "src/sotos/string.c", HERE / "fixtures_test.c"], binary)
            for case in baseline["cases"]:
                with self.subTest(command=case["command"], reply_label=case["reply_label"]):
                    output = run([str(binary), case["command"], str(case["reply_label"])])
                    self.assertEqual(hashlib.sha256(output).hexdigest(), case["sha256"])
                    self.assertEqual(output.decode().splitlines()[-1], case["result"])

    def test_process_commands(self):
        with tempfile.TemporaryDirectory(prefix="sotos-process-") as temp:
            binary = Path(temp) / "process"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_process.c", SOURCE / "commands_files.c", SOURCE / "spawn.c",
                            ROOT / "src/sotos/string.c", HERE / "process_test.c"], binary)
            output = run([str(binary)])
            self.assertIn(b"process commands: PASS", output)
            self.assertIn(b"-- unknown --\n-- controls --\n", output)
            self.assertIn(b"pid=5678(slot=7) zombie", output)
            self.assertIn(b"pid=8 tier=2 state=WAIT_TIMER", output)
            self.assertIn(b"sotos> list \xc2\xb7 0 entries", output)
            self.assertIn(b"[python] spawn failed", output)
            self.assertIn(b"[sotshell] command line too long for exec", output)

    def test_file_commands(self):
        with tempfile.TemporaryDirectory(prefix="sotos-files-") as temp:
            binary = Path(temp) / "files"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_files.c", HERE / "files_test.c"], binary)
            output = run([str(binary)])
            self.assertIn(b"file commands: PASS", output)
            self.assertIn(b"-- unknown --\n-- paths --\n", output)
            listing = output.split(b"-- bounded listing --\n", 1)[1].split(b"-- end listing --", 1)[0]
            self.assertEqual(listing.count(b"  entry"), 16)
            self.assertIn(b"17 entries", listing)
            self.assertIn(b"-- short reply --\nsotos> cat /short\n\n", output)
            self.assertIn(b"-- short file --\nsotos> cat /short\n" + b"S" * 511 + b"\n", output)
            self.assertIn(b"-- chunked --\nsotos> cat /large\n" + b"H" * 512
                          + b"M" * 512 + b"ZZZ\n-- partial error --", output)
            self.assertIn(b"-- partial error --\nsotos> cat /large\n" + b"H" * 512
                          + b"\n-- full head eof --", output)
            self.assertIn(b"-- full head eof --\nsotos> cat /large\n" + b"H" * 512
                          + b"\n-- tail --", output)
            self.assertIn(b"-- tail --\nsotos> tail /lines\nthree\nfour\nfive\nsix\nseven\n\n", output)
            self.assertIn(b"-- bounded tail --\nsotos> tail /large\n" + b"H" * 511 + b"\n", output)
            self.assertIn(b"sotos> grep yes relative\nyes first\nyes last\n", output)
            self.assertIn(b"[grep] no matches\n", output)
            self.assertIn(b"sotos> grep  relative\none\ntwo\n", output)
            self.assertIn(b"[grep] error rc=-5\n", output)
            self.assertIn(b"[tail] error rc=-2\n", output)

    def test_service_commands(self):
        with tempfile.TemporaryDirectory(prefix="sotos-services-") as temp:
            binary = Path(temp) / "services"
            compile_native([SOURCE / "command_catalog.c", SOURCE / "commands_services.c", HERE / "services_test.c"], binary)
            output = run([str(binary)])
            self.assertIn(b"service commands: PASS", output)
            self.assertIn(b"next_fire=4294967305", output)
            self.assertIn(b"systemctl status", output)
            unavailable = output.split(b"-- unavailable endpoints --\n", 1)[1]
            self.assertIn(b"systemctl \xc2\xb7 unknown action 'invalid'", unavailable)
            self.assertNotIn(b"cron \xc2\xb7 unknown action", unavailable)
            self.assertIn(b"unknown action 'abcdefghijklmno'", output)

    def test_line_execution(self):
        with tempfile.TemporaryDirectory(prefix="sotos-execute-") as temp:
            binary = Path(temp) / "execute"
            compile_native([SOURCE / "execute.c", SOURCE / "parser.c", SOURCE / "glob.c",
                            HERE / "execute_test.c"], binary)
            output = run([str(binary)])
            self.assertIn(b"line execution: PASS", output)
            self.assertIn(b"pipes not yet supported", output)
            self.assertIn(b"redir source read failed rc=-2", output)

    def test_console_transport(self):
        with tempfile.TemporaryDirectory(prefix="sotos-console-") as temp:
            binary = Path(temp) / "console"
            compile_native([SOURCE / "console.c", HERE / "console_test.c"], binary)
            for scenario in ("normal", "no-data", "no-lsr", "no-endpoint", "no-writer"):
                with self.subTest(scenario=scenario):
                    output = run([str(binary), scenario])
                    self.assertIn(b"console transport: PASS", output)
                    if scenario in ("no-data", "no-lsr"):
                        self.assertIn(b"SKIPPED", output)
                    else:
                        self.assertIn(b"denied=6 allowed=0 of 6 probes", output)

    def test_editor_session(self):
        with tempfile.TemporaryDirectory(prefix="sotos-editor-") as temp:
            binary = Path(temp) / "editor"
            compile_native([SOURCE / "sotnano.c", SOURCE / "sotnano_buffer.c",
                            SOURCE / "sotnano_terminal.c", SOURCE / "sotnano_session.c",
                            HERE / "editor_session_test.c"], binary)
            self.assertIn(b"editor session: PASS", run([str(binary)]))

    def test_history_ring(self):
        with tempfile.TemporaryDirectory(prefix="sotos-history-") as temp:
            binary = Path(temp) / "history"
            compile_test(SOURCE / "history.c", HERE / "history_test.c", binary)
            run([str(binary)])

    def test_demo_profiles_and_scenarios(self):
        with tempfile.TemporaryDirectory(prefix="sotos-demo-catalog-") as temp:
            binary = Path(temp) / "demo"
            for full in (False, True):
                profile = "FULL" if full else "LEAN"
                compile_test(SOURCE / "demo.c", HERE / "demo_test.c", binary, full)
                run([str(binary)])
                data = run([str(binary), "--dump"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), LEGACY["catalog_sha256"][profile])
                catalog = decode_catalog(data)
                for name, entry in LEGACY["tools"].items():
                    with self.subTest(profile=profile, tool=name):
                        script = (ROOT / name).read_text(encoding="utf-8")
                        self.assertIn("SOTOS_DEMO_SCENARIO=" + entry["scenario"] + " just build", script)
                        for old_hook in ("src/sotshell/demo.c", "demo_commands", "GATE-TEMP", "restore_src"):
                            self.assertNotIn(old_hook, script)
                        compile_test(SOURCE / "demo.c", HERE / "demo_test.c", binary, full, entry["scenario"])
                        self.assertEqual(decode_catalog(run([str(binary), "--dump"])), entry["prefix"] + catalog)
                # The reference host and the guest now read one definition.
                fidelity = run(["python3", str(ROOT / "tools/build/demo_scenario.py"), "command", "fidelity"])
                self.assertEqual(fidelity.decode().rstrip("\n"),
                                 LEGACY["tools"]["tools/fidelity/fidelity-diff.sh"]["prefix"][0])

    def test_incremental_build_switches_without_cache_or_source_edits(self):
        source_before = (SOURCE / "demo.c").read_bytes()
        env = dict(os.environ)
        env.pop("SOTOS_DEMO_SCENARIO", None)
        # Ninja and Make handle generated byproducts differently. Both must
        # notice a changed prefix and skip recompilation for identical bytes.
        for generator in ("Ninja", "Unix Makefiles"):
            with self.subTest(generator=generator), tempfile.TemporaryDirectory(prefix="sotos-demo-build-") as temp:
                build = Path(temp)
                # sotKernel includes this module through projects/sotOs -> src.
                # Relative generator paths must resolve from the real source.
                alias = build / "layout/projects/sotOs"
                alias.parent.mkdir(parents=True)
                alias.symlink_to(ROOT / "src", target_is_directory=True)
                run(["cmake", "-S", str(HERE), "-B", str(build), "-G", generator,
                     "-DSOTSHELL_SOURCE=" + str(alias / "sotshell")], env=env)
                command = ["cmake", "--build", str(build), "--target", "sotOs-shell"]
                binary = build / "sotOs-shell"
                prefix_file = build / "demo-prefix.inc"
                metadata = build / "demo-config.json"
                run(command, env=env)
                base = decode_catalog(run([str(binary), "--dump"]))
                for scenario in ("bbsh", "mmap-leak", "default"):
                    selected = dict(env, SOTOS_DEMO_SCENARIO=scenario) if scenario != "default" else env
                    run(command, env=selected)
                    prefix = demo_scenario.load_scenarios()[scenario]["prefix"]
                    self.assertEqual(decode_catalog(run([str(binary), "--dump"])), prefix + base)
                    self.assertEqual(json.loads(metadata.read_text())["scenario"], scenario)
                    before = (prefix_file.stat().st_mtime_ns, binary.stat().st_mtime_ns)
                    run(command, env=selected)
                    self.assertEqual(before, (prefix_file.stat().st_mtime_ns, binary.stat().st_mtime_ns))
                # Bad selection fails before overwriting the last valid config.
                outputs = (prefix_file.read_bytes(), metadata.read_bytes(), binary.read_bytes())
                bad = subprocess.run(command, env=dict(env, SOTOS_DEMO_SCENARIO="typo"), capture_output=True)
                self.assertNotEqual(bad.returncode, 0)
                self.assertEqual(outputs, (prefix_file.read_bytes(), metadata.read_bytes(), binary.read_bytes()))
                run(command, env=env)
                run([str(binary)])
                # Reconfigure the profile while keeping command-local selection.
                run(["cmake", "-S", str(HERE), "-B", str(build), "-DSOTOS_DEMO_FULL=ON"], env=env)
                run(command, env=env)
                run([str(binary)])
                self.assertEqual(json.loads(metadata.read_text())["profile"], "FULL")
                self.assertNotIn("SOTOS_DEMO_SCENARIO:", (build / "CMakeCache.txt").read_text())
        self.assertEqual((SOURCE / "demo.c").read_bytes(), source_before)

    def test_generated_literals_preserve_bytes_and_reject_invalid_selection(self):
        text = 'echo "quoted"; path\\file ??/ Ñ 🎛\nnext\t1'
        with tempfile.TemporaryDirectory(prefix="sotos-demo-escape-") as temp:
            directory = Path(temp)
            # Compile the generator's C initializer as data, including trigraphs
            # and non-BMP UTF-8. No command in this test is executed by a shell.
            header, _ = demo_scenario.render({"test": {"prefix": [text]}}, "test", "LEAN")
            (directory / "prefix.inc").write_bytes(header)
            (directory / "main.c").write_text('#include <stdio.h>\n#include <string.h>\n'
                'static const char *s[] = {\n#include "prefix.inc"\n};\n'
                'int main(void) { fwrite(s[0], 1, strlen(s[0]), stdout); return 0; }\n')
            binary = directory / "escape"
            run(shlex.split(os.environ.get("CC", "cc")) + ["-std=c11", "-DSOT_HOST_IPC=1", "-DSOT_HOST_HAS_IOPORT=1", "-Wall", "-Wextra", "-Werror",
                str(directory / "main.c"), "-o", str(binary)])
            self.assertEqual(run([str(binary)]), text.encode())
            path = directory / "scenarios.json"
            for invalid in (42, {"prefix": ["bad\0command"], "description": "bad"},
                            {"prefix": "not-a-list", "description": "bad"}):
                path.write_text(json.dumps({"version": 1, "scenarios": {"default": invalid}}))
                with self.assertRaises(ValueError):
                    demo_scenario.load_scenarios(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
