#!/usr/bin/env python3
"""Tests of tools/winsym/winsym.py that need no Windows image: the table format is closed (no duplicate keys, no unknown fields,
everything in range), and the C the monitor compiles is what emit-c makes from the JSON in the repository."""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(HERE, "winsym.py")
WS = os.path.join(ROOT, "sotkernel", "root", "winsym")
TABLES = sorted(os.path.join(WS, f) for f in os.listdir(WS) if f.endswith(".json"))

def run(*args):
    return subprocess.run([sys.executable, "-I", TOOL] + list(args), capture_output=True, text=True)

class Format(unittest.TestCase):
    def setUp(self):
        self.good = json.load(open(TABLES[0]))
        self.dir = tempfile.mkdtemp()

    def check(self, text):
        p = os.path.join(self.dir, "t.json")
        open(p, "w").write(text if isinstance(text, str) else json.dumps(text))
        return run("check", p)

    def test_tables_in_the_repository_are_valid(self):
        self.assertTrue(TABLES)
        for t in TABLES:
            self.assertEqual(run("check", t).returncode, 0, t)

    def test_generated_c_is_what_the_json_gives(self):
        out, enum = os.path.join(self.dir, "t.h"), os.path.join(self.dir, "e.h")
        self.assertEqual(run("emit-c", *TABLES, "-o", out, "--enum", enum).returncode, 0)
        self.assertEqual(open(out).read(), open(os.path.join(WS, "winsym_tables.h")).read(), "regenerate winsym_tables.h")
        self.assertEqual(open(enum).read(), open(os.path.join(WS, "winsym_enum.h")).read(), "regenerate winsym_enum.h")

    def test_duplicate_key(self):
        text = open(TABLES[0]).read().replace('"schema": 1', '"schema": 1,\n "schema": 1')
        r = self.check(text)
        self.assertNotEqual(r.returncode, 0); self.assertIn("duplicate key", r.stderr)

    def test_unknown_and_missing_keys(self):
        t = dict(self.good, extra=1); self.assertNotEqual(self.check(t).returncode, 0)
        t = dict(self.good); del t["missing"]; self.assertNotEqual(self.check(t).returncode, 0)
        t = json.loads(json.dumps(self.good)); t["functions"]["NtTotallyMadeUp"] = 4096; self.assertNotEqual(self.check(t).returncode, 0)
        t = json.loads(json.dumps(self.good)); t["fields"]["_EPROCESS.Nope"] = 8; self.assertNotEqual(self.check(t).returncode, 0)
        t = json.loads(json.dumps(self.good)); t["image"]["extra"] = 1; self.assertNotEqual(self.check(t).returncode, 0)

    def test_out_of_range(self):
        size = self.good["image"]["size_of_image"]
        for sect, name, v in (("functions", "IopCreateFile", size), ("functions", "IopCreateFile", 0), ("functions", "IopCreateFile", -4),
                              ("data", "PsActiveProcessHead", size + 8), ("fields", "_EPROCESS.UniqueProcessId", self.good["sizes"]["_EPROCESS"]),
                              ("functions", "IopCreateFile", 4096.5), ("functions", "IopCreateFile", "4096"), ("sizes", "_EPROCESS", 0),
                              ("sizes", "_EPROCESS", 1 << 20)):
            t = json.loads(json.dumps(self.good)); t[sect][name] = v
            self.assertNotEqual(self.check(t).returncode, 0, (sect, name, v))
        for k, v in (("size_of_image", size + 1), ("size_of_image", 0), ("time_date_stamp", 1 << 32), ("checksum", -1)):
            t = json.loads(json.dumps(self.good)); t["image"][k] = v
            self.assertNotEqual(self.check(t).returncode, 0, (k, v))
        t = json.loads(json.dumps(self.good)); t["schema"] = 2; self.assertNotEqual(self.check(t).returncode, 0)
        self.assertNotEqual(self.check("{not json").returncode, 0)
        self.assertNotEqual(self.check("[]").returncode, 0)

    def test_two_tables_for_one_image_are_refused(self):
        r = run("emit-c", TABLES[0], TABLES[0], "-o", os.path.join(self.dir, "x.h"))
        self.assertNotEqual(r.returncode, 0); self.assertIn("same image", r.stderr)

    def test_ident_refuses_what_is_not_an_image(self):
        p = os.path.join(self.dir, "junk"); open(p, "wb").write(b"MZ" + b"\0" * 100)
        self.assertNotEqual(run("ident", p).returncode, 0)
        open(p, "wb").write(b"\x7fELF" + b"\0" * 100)
        self.assertNotEqual(run("ident", p).returncode, 0)

if __name__ == "__main__":
    unittest.main(verbosity=1)
