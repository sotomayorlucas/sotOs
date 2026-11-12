#!/usr/bin/env python3
"""sotOs · Fase 4 · el SIEM: las decisiones que NO pueden volver a cambiar en silencio.

Son pruebas rapidas, sin red, sin Docker y sin VM.  Cada una guarda algo que se descubrio MIDIENDO (ver docs/management-plane.md §9) y que, si alguien lo «arregla» sin
saberlo, rompe el SIEM sin avisar:

  * el contrato, el indice de OpenSearch, el pipeline y la tabla de campos de las reglas son la MISMA fuente (tools/sottrace_schema.py);
  * Security Analytics acepta una regla con un modificador numerico (`|gte`) y la convierte en texto libre que nunca coincide: ninguna regla puede llevar modificadores;
  * el shipper usa `create` (con `index`, reenviar un archivo duplica los HALLAZGOS aunque no los documentos);
  * el SIEM solo escucha en loopback, con versiones fijadas (nada de `latest`);
  * `query`, `index` y `monitor_id` son campos reservados de los detectores de Security Analytics: un `query` objeto cuelga la creacion del detector en un bucle de reintentos.
"""
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SIEM = ROOT / "host" / "siem"
sys.path.insert(0, str(ROOT / "tools")); sys.path.insert(0, str(SIEM))
import sottrace_schema as S  # noqa: E402
import oracle                # noqa: E402
import dashboards            # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


class SiemTest(unittest.TestCase):
    def test_los_artefactos_de_opensearch_salen_del_contrato(self):
        for path, want in ((S.OS_TEMPLATE_PATH, S.os_template_text()), (S.RULE_FIELDS_PATH, S.rule_fields_text()), (S.OS_PIPELINE_PATH, S.os_pipeline_text())):
            self.assertEqual(path.read_text(encoding="utf-8"), want, f"{path.name} no es el que sale del contrato: python3 tools/sottrace_schema.py emit")

    def test_ningun_campo_reservado_por_security_analytics_en_el_indice(self):
        props = S.opensearch_mappings()["properties"]
        for k in S.SA_RESERVED_FIELDS:
            self.assertNotIn(k, props, f"`{k}` choca con el indice de consultas de los detectores (bucle de reintentos al crear el detector)")
        self.assertIn("dns_query", props)                                    # OCSF `query` -> renombrado por el pipeline

    def test_la_guarda_de_campos_reservados_se_dispara(self):
        saved = dict(S.OS_RENAMES)
        try:
            S.OS_RENAMES.clear()                                             # sin el renombre, `query` (DNS) llega al indice
            with self.assertRaisesRegex(ValueError, "reservados"):
                S.opensearch_mappings()
        finally:
            S.OS_RENAMES.update(saved)

    def test_el_pipeline_calcula_lo_que_dice_su_espejo(self):
        src = json.loads(S.OS_PIPELINE_PATH.read_text())["processors"]
        painless = [p["script"]["source"] for p in src if "script" in p][0]
        self.assertIn(f">= {S.PROBE_TIMING_MIN_RDTSC}", painless)
        self.assertEqual(oracle.PROBE_TIMING_MIN_RDTSC, S.PROBE_TIMING_MIN_RDTSC, "el oraculo y el pipeline usan umbrales distintos")
        ev = {"unmapped": {"sot_kind": 30, "probe_rdtsc": S.PROBE_TIMING_MIN_RDTSC, "probe_cpuid": 0}}
        self.assertTrue(S.os_view(ev)["unmapped"]["probe_timing"])
        ev["unmapped"]["probe_rdtsc"] = S.PROBE_TIMING_MIN_RDTSC - 1
        self.assertFalse(S.os_view(ev)["unmapped"]["probe_timing"])

    def test_las_reglas_pasan_el_lint_y_tienen_oraculo(self):
        gate = load(ROOT / "tools" / "siem-rules-gate.py", "siem_rules_gate")
        self.assertEqual(gate.lint(SIEM / "rules"), [])
        stems = {f.stem for f in (SIEM / "rules").glob("*.yml")}
        self.assertEqual(stems, set(oracle.RULES), "cada regla necesita su oraculo y cada oraculo su regla")

    def test_el_lint_rechaza_un_modificador_numerico(self):
        gate = load(ROOT / "tools" / "siem-rules-gate.py", "siem_rules_gate")
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "sotos-phantom-fork.yml").write_text(
                "title: x\nid: 7d0b3a52-6a43-4d0e-9b6f-5c1e7a3f0a01\nlevel: high\nlogsource: {product: sotos, category: sottrace}\n"
                "detection:\n  selection:\n    sot_kind: 30\n    probe_rdtsc|gte: 2\n  condition: selection\n")
            bad = gate.lint(Path(d))
            self.assertTrue(bad and "modificador" in bad[0][1][0])

    def test_los_campos_de_las_reglas_existen_en_el_indice(self):
        mp = S.opensearch_mappings()
        for name, path in S.SIGMA_FIELDS.items():
            self.assertTrue(S.mapping_has(mp, path), f"{name} -> {path}")
        for f in (SIEM / "rules").glob("*.yml"):
            used = set(re.findall(r"(?m)^        ([a-z_]+):", f.read_text(encoding="utf-8")))
            self.assertTrue(used <= set(S.SIGMA_FIELDS), f"{f.name} usa campos fuera de SIGMA_FIELDS: {used - set(S.SIGMA_FIELDS)}")

    def test_las_sesiones_grabadas_cumplen_el_contrato_y_el_mapping(self):
        import subprocess
        for f in sorted((SIEM / "fixtures").glob("*.ndjson")):
            r = subprocess.run([sys.executable, str(ROOT / "tools" / "sottrace_schema.py"), "check", str(f), "--view", "host", "--mapped"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f.name}: {r.stdout[-300:]}")

    def test_el_oraculo_separa_positivos_de_casi_aciertos_en_las_sesiones(self):
        sessions = oracle.load_sessions(SIEM / "fixtures", S.os_view)
        for stem, orc in oracle.RULES.items():
            pos = [(n, oracle.seq(e)) for n, evs in sessions.items() for e in evs if orc["match"](e)]
            near = [(n, oracle.seq(e)) for n, evs in sessions.items() for e in evs if orc["near_miss"](e)]
            self.assertTrue(pos, f"{stem}: ninguna sesion tiene un positivo (la regla seria vacua)")
            self.assertTrue(near, f"{stem}: ninguna sesion tiene un casi-acierto (la regla podria disparar con todo)")

    def test_compose_fija_versiones_y_solo_publica_en_loopback(self):
        text = (SIEM / "docker-compose.yml").read_text(encoding="utf-8")
        images = re.findall(r"(?m)^\s+image:\s*(\S+)", text)
        self.assertEqual(len(images), 3)
        for img in images:
            self.assertNotRegex(img, r":latest$|^[^:]+$", f"{img}: version sin fijar")
        for port in re.findall(r'(?m)^\s+- "([^"]+:\d+:\d+)"', text):
            self.assertTrue(port.startswith("127.0.0.1:"), f"puerto publicado fuera de loopback: {port}")

    def test_el_shipper_usa_create_y_un_id_determinista(self):
        yml = (SIEM / "fluent-bit" / "fluent-bit.yaml").read_text(encoding="utf-8")
        self.assertRegex(yml, r"(?m)^\s+write_operation:\s*create\s*$")
        self.assertRegex(yml, r"(?m)^\s+id_key:\s*doc_id\s*$")
        self.assertNotRegex(yml, r"(?m)^\s+write_operation:\s*index")
        self.assertRegex(yml, r"(?m)^\s+- name:\s*sotos_json")                  # sin el parser declarado el registro llega como {"log": ...}
        lua = (SIEM / "fluent-bit" / "sotos_id.lua").read_text(encoding="utf-8")
        self.assertIn('s["instance"]', lua); self.assertIn('s["seq"]', lua)

    def test_el_detector_tiene_un_solo_disparador(self):
        text = (SIEM / "siemctl.py").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r'"name": "sotos-[a-z-]+", "severity"', text)), 1,
                         "con dos disparadores Security Analytics produce cada hallazgo DOS veces")

    def test_el_dashboard_referencia_objetos_que_existen(self):
        objs = dashboards.build_objects(S.opensearch_mappings())
        ids = {(o["type"], o["id"]) for o in objs}
        for o in objs:
            for ref in o["references"]:
                self.assertIn((ref["type"], ref["id"]), ids, f"{o['id']} -> {ref}")
        pat = next(o for o in objs if o["type"] == "index-pattern")
        fields = {f["name"] for f in json.loads(pat["attributes"]["fields"])}
        self.assertTrue({"time", "unmapped.sotos.instance", "device.os.type_id", "unmapped.conn_id"} <= fields)

    def test_las_contrasenas_generadas_cumplen_la_exigencia_de_opensearch(self):
        import siemctl
        for _ in range(50):
            p = siemctl.new_password()
            self.assertGreaterEqual(len(p), 20)
            self.assertTrue(any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p) and any(c in siemctl.PW_SPECIAL for c in p))
            self.assertFalse(set(p) & set("$'\"`\\# "), "un caracter que rompe compose/shell")


if __name__ == "__main__":
    unittest.main()
