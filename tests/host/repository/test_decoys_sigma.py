#!/usr/bin/env python3
"""sotOs · Fase 8 · los señuelos que declaran las personas y la regla Sigma «lee credenciales» no se pueden separar.

Hallazgo (docs/management-plane.md §13.5): una sesion de atacante contra una instancia Debian leyo el id_rsa de `deploy` y la regla no salto, porque el sensor solo emitia el evento de lectura de un
señuelo (sot_kind 12) para la persona Alpine en el tier 2.  El arreglo hace que TODA persona lo emita para los señuelos que DECLARA (persona/*.toml, [[decoys]]); esta prueba guarda lo otro: que cada
señuelo declarado este en la regla Sigma y en el oraculo, porque un señuelo que emite un evento que ninguna regla espera es un señuelo mudo con otro nombre.

Pruebas rapidas, sin VM ni compilar.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "host" / "siem"))
import oracle  # noqa: E402


def persona_decoys():
    """Las personas LINUX: el evento 12 sale del camino de lectura de lucas (backends_static.c), y la de Windows no
    pasa por ahi.  daVE todavia no tiene archivos señuelo (S-035 del backlog)."""
    out = {}
    for toml in sorted((ROOT / "persona").glob("*.toml")):
        t = toml.read_text(encoding="utf-8")
        if re.search(r'^os\s*=\s*"windows"', t, re.M):
            continue
        out[toml.name] = [re.search(r'path\s*=\s*"([^"]+)"', blk.split("[[")[0]).group(1) for blk in t.split("[[decoys]]")[1:]]
    return out


def sigma_paths():
    t = (ROOT / "host/siem/rules/sotos-honeytoken-credential-read.yml").read_text(encoding="utf-8")
    body = t.split("file_path:", 1)[1].split("condition:", 1)[0]
    return re.findall(r"^\s*-\s*(/\S+)\s*$", body, re.M)


class DecoysYSigma(unittest.TestCase):
    def test_cada_persona_declara_al_menos_un_senuelo(self):
        d = persona_decoys()
        self.assertGreaterEqual(len(d), 4, d)
        for name, paths in d.items():
            self.assertTrue(paths, f"{name} no declara ningun señuelo: su sesion nunca emitiria sot_kind 12")

    def test_cada_senuelo_declarado_esta_en_la_regla_sigma(self):
        regla = set(sigma_paths())
        for name, paths in persona_decoys().items():
            for p in paths:
                self.assertIn(p, regla, f"{name}: {p} es un señuelo declarado y la regla «lee credenciales» no lo lista")

    def test_cada_senuelo_declarado_esta_en_el_oraculo(self):
        for name, paths in persona_decoys().items():
            for p in paths:
                self.assertIn(p, oracle.CREDENTIAL_PATHS, f"{name}: {p} no esta en host/siem/oracle.py::CREDENTIAL_PATHS")

    def test_la_regla_y_el_oraculo_listan_lo_mismo(self):
        self.assertEqual(set(sigma_paths()), set(oracle.CREDENTIAL_PATHS))

    def test_el_camino_de_lectura_consulta_a_la_persona_y_no_a_una_lista_propia(self):
        c = (ROOT / "src/lucas/backends_static.c").read_text(encoding="utf-8")
        self.assertIn("persona_is_decoy(", c, "el camino de lectura tiene que preguntarle a la persona si el archivo es un señuelo")
        # el gancho es del camino de lectura (primer chunk), no del de apertura: el evento es «lee», como el del canario Alpine
        i = c.index("caller_entries(&ctbl_n) == canary_entries || path_is_declared_decoy(")
        self.assertIn("cursor == 0", c[i - 80:i])


if __name__ == "__main__":
    unittest.main()
