#!/usr/bin/env python3
"""sotOs · la vista «Casos» del panel cuenta lo que paso en una sesion grabada de verdad.

`summarize` (host/sothostd/web/case.js) recibe los eventos de una conexion y arma el caso.  Se la corre con node sobre
host/siem/fixtures/*.ndjson, que son sesiones contra la VM real, y se compara con lo que se cuenta aca, en Python y por
otro camino.  Y se comprueba que un nombre hostil sale tal cual, como texto: no es quien lo muestra el que lo limpia.
"""
import collections
import json
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
FIX = ROOT / "host/siem/fixtures"
RUN = """
const fs = require('fs');
globalThis.window = globalThis;
globalThis.document = { getElementById: () => null, querySelectorAll: () => [] };
(0, eval)(fs.readFileSync(process.argv[1], 'utf8'));
process.stdout.write(JSON.stringify(SOT_CASE.summarize(JSON.parse(fs.readFileSync(0, 'utf8')))));
"""


def kind(e):
    return e.get("unmapped", {}).get("sot_kind")


def sessions(name):
    out = collections.defaultdict(list)
    for line in (FIX / name).read_text(encoding="utf-8").splitlines():
        if line.strip():
            e = json.loads(line)
            out[e["unmapped"]["conn_id"]].append(e)
    return {c: es for c, es in out.items() if c and any(kind(e) == 16 for e in es)}


class CaseView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = shutil.which("node") or shutil.which("nodejs")
        assert cls.node, "falta node (lo instala bootstrap.sh): sin el no se sabe si el panel cuenta bien"

    def case(self, events):
        r = subprocess.run([self.node, "-e", RUN, str(ROOT / "host/sothostd/web/case.js")], input=json.dumps(events), capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        return json.loads(r.stdout)

    def test_cuenta_lo_que_paso_en_la_sesion_del_atacante(self):
        got = 0
        for conn, es in sessions("atacante.ndjson").items():
            c = self.case(es)
            got += 1
            paths = lambda *k: {e["file"]["path"] for e in es if kind(e) in k}
            self.assertEqual(c["ip"], next(e["src_endpoint"]["ip"] for e in es if kind(e) == 16))
            self.assertEqual(c["baits"], len(paths(12)))
            self.assertEqual(c["writes"], len(paths(18, 24)))
            self.assertEqual(c["persistence"], sum(kind(e) == 23 for e in es))
            self.assertEqual(c["pivots"], sum(kind(e) == 27 for e in es))
            self.assertEqual(c["lines"], sum(kind(e) == 26 for e in es))
            self.assertEqual(c["outbound"], len({(e["dst_endpoint"]["ip"], e["dst_endpoint"]["port"]) for e in es if kind(e) == 4}))
            told = " | ".join(s["text"] for s in c["steps"])
            for p in paths(12):
                self.assertIn("leyó el señuelo " + p, told)
            for p in paths(23):
                self.assertIn("dejó persistencia en " + p, told)
            self.assertEqual([s["at"] for s in c["steps"]], sorted(s["at"] for s in c["steps"]), "los renglones van en orden")
            self.assertEqual(sum(s["n"] for s in c["steps"] if s["text"].startswith("leyó el señuelo")), sum(kind(e) == 12 for e in es), "lo repetido se junta y se cuenta")
        self.assertGreater(got, 0, "la sesion grabada no tiene ninguna conexion entrante")

    def test_una_sesion_benigna_no_parece_un_ataque(self):
        for conn, es in sessions("benigno.ndjson").items():
            c = self.case(es)
            self.assertEqual((c["persistence"], c["pivots"]), (0, 0))

    def test_el_orden_de_llegada_no_cambia_el_caso(self):
        es = next(iter(sessions("atacante.ndjson").values()))
        self.assertEqual(self.case(es), self.case(list(reversed(es))))

    def test_un_nombre_hostil_es_texto(self):
        es = json.loads(json.dumps(next(iter(sessions("atacante.ndjson").values()))))
        evil = "<img src=x onerror=alert(1)>"
        next(e for e in es if kind(e) == 12)["file"]["path"] = evil
        self.assertTrue(any(evil in s["text"] for s in self.case(es)["steps"]))
        js = (ROOT / "host/sothostd/web/case.js").read_text(encoding="utf-8")
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(bad, js)

    def test_sin_eventos_no_se_cae(self):
        c = self.case([])
        self.assertEqual((c["start"], c["steps"]), (None, []))


if __name__ == "__main__":
    unittest.main()
