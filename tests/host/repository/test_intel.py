#!/usr/bin/env python3
"""sotOs · Fase 5 · la cadena engano -> inteligencia -> deteccion: las decisiones que NO pueden volver a cambiar en silencio.

Pruebas rapidas, sin red, sin Docker, sin VM y sin el entorno aislado (host/intel/env.py): lo que necesita stix2, el validador o PyMISP lo prueba tools/intel-gate.py.
Cada una guarda algo que se DESCUBRIO midiendo (docs/management-plane.md §10):

  * lo que el extractor llama «comportamiento» es EXACTAMENTE lo que detecta cada regla Sigma (el oraculo): si se separan, el SIEM y MISP cuentan historias distintas;
  * un IoC es una IP publica (o de documentacion RFC 5737): el plan de direcciones del propio senuelo no es infraestructura de atacante;
  * las reglas generadas llevan id y TITULO estables: Security Analytics busca por titulo, y un titulo con el conteo de destinos crearia una regla nueva por cada IoC;
  * las versiones de MISP, los datos de ATT&CK y el entorno estan FIJADOS; MISP solo escucha en loopback y sus credenciales viven fuera del repositorio.
"""
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INTEL = ROOT / "host" / "intel"
SIEM = ROOT / "host" / "siem"
sys.path.insert(0, str(ROOT / "tools")); sys.path.insert(0, str(INTEL)); sys.path.insert(0, str(SIEM))
import sottrace_schema as S   # noqa: E402
import oracle                 # noqa: E402
import attack, extract, gh_export, sigmagen   # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def fixtures():
    return {f.stem: [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()] for f in sorted((SIEM / "fixtures").glob("*.ndjson"))}


BEHAVIOR_RULE = {"egress-attempt": "sotos-egress-attempt", "persistence-install": "sotos-persistence-install", "honeytoken-credential-read": "sotos-honeytoken-credential-read",
                 "lateral-pivot": "sotos-lateral-pivot", "env-probe-timing": "sotos-env-probe-timing"}


class IntelTest(unittest.TestCase):
    def test_el_extractor_coincide_con_el_oraculo_de_cada_regla(self):
        raw = fixtures()
        views = {n: [S.os_view(e) for e in evs] for n, evs in raw.items()}
        for beh, stem in BEHAVIOR_RULE.items():
            got = {(n, o.seq) for n, evs in raw.items() for o in extract.observations(evs) if o.behavior == beh}
            want = {(n, oracle.seq(e)) for n, evs in views.items() for e in evs if oracle.RULES[stem]["match"](e)}
            self.assertEqual(got, want, f"{beh}: lo que se EXPORTA no es lo que se DETECTA ({stem})")
            self.assertTrue(want, f"{stem}: ninguna sesion grabada la ejercita (la comparacion seria vacua)")

    def test_la_politica_de_ioc(self):
        for ip in ("10.0.0.1", "10.0.4.12", "127.0.0.1", "172.20.1.1", "192.168.1.5", "169.254.1.1", "224.0.0.1", "100.64.0.1", "no-es-una-ip", "::1"):
            self.assertFalse(extract.is_public_ip(ip), ip)
        for ip in ("203.0.113.50", "198.51.100.7", "192.0.2.1", "8.8.8.8"):                 # las de documentacion SI: son la infraestructura ficticia con la que se prueba
            self.assertTrue(extract.is_public_ip(ip), ip)

    def test_solo_la_sesion_del_atacante_produce_ioc(self):
        raw = fixtures()
        inds = {n: extract.indicators(extract.observations(evs)) for n, evs in raw.items()}
        self.assertEqual([(i.value, i.ports) for i in inds["atacante"]], [("203.0.113.50", [80])])
        self.assertEqual({n for n, v in inds.items() if v}, {"atacante"}, "los resolvedores del senuelo o el pivote a un host privado no son IoC")

    def test_el_dns_no_es_un_intento_de_salida(self):
        raw = fixtures()["atacante"]
        k4 = [e for e in raw if e["unmapped"]["sot_kind"] == 4]
        self.assertTrue(any(e["dst_endpoint"]["port"] == 53 for e in k4), "el escenario debe incluir un resolvedor para que la prueba valga")
        self.assertFalse([o for o in extract.observations(raw) if o.behavior == "egress-attempt" and o.details["port"] == 53])

    def test_el_mapeo_a_attack_tiene_la_forma_esperada(self):
        for tid, (parent, name, tactic) in attack.TECHNIQUES.items():
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            self.assertEqual(parent is None, "." not in tid, f"{tid}: solo las tecnicas sin punto no tienen padre")
            self.assertRegex(tactic, r"^[a-z-]+$")
        for beh, fn in attack.BEHAVIOR_TECHNIQUES.items():
            self.assertIn(beh, BEHAVIOR_RULE)
        self.assertEqual(attack.techniques_persistence("/etc/crontab"), ["T1053.003"])
        self.assertEqual(attack.techniques_persistence("/etc/crontabs/root"), ["T1053.003"])
        self.assertEqual(attack.techniques_persistence("/root/.ssh/authorized_keys"), ["T1098.004"])
        self.assertEqual(attack.techniques_persistence("/home/ana/.bashrc"), ["T1546.004"])
        self.assertEqual(attack.techniques_persistence("/etc/ld.so.preload"), [], "no se inventa una tecnica: queda la tactica sola")
        self.assertEqual((attack.techniques_egress(80), attack.techniques_egress(4444)), (["T1071.001"], ["T1095"]))
        self.assertEqual((attack.techniques_credential("/etc/shadow"), attack.techniques_credential("/root/.aws/credentials"), attack.techniques_credential("/home/deploy/.ssh/id_rsa")),
                         (["T1003.008"], ["T1552.001"], ["T1552.004"]))

    def test_las_tecnicas_se_validan_contra_datos_oficiales_fijados(self):
        lock = json.loads((INTEL / "attack.lock").read_text(encoding="utf-8"))
        self.assertRegex(lock["sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(lock["version"], r"^\d+\.\d+$")
        self.assertTrue(lock["url"].startswith("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"), "los datos son los OFICIALES de MITRE")

    def test_el_entorno_aislado_esta_fijado(self):
        lock = json.loads((INTEL / "requirements.lock").read_text(encoding="utf-8"))
        for pkg in lock["packages"]:
            if not pkg.startswith("pyyaml"):
                self.assertRegex(pkg, r"==\d", f"{pkg}: version sin fijar")
        self.assertRegex(lock["stix_schemas_2_1"]["commit"], r"^[0-9a-f]{40}$")
        self.assertRegex(lock["stix_schemas_2_1"]["tree_sha256"], r"^[0-9a-f]{64}$")

    def test_misp_fija_versiones_y_solo_escucha_en_loopback(self):
        text = (INTEL / "docker-compose.yml").read_text(encoding="utf-8")
        images = re.findall(r"(?m)^\s+image:\s*(\S+)", text)
        self.assertEqual(len(images), 5)
        for img in images:
            self.assertNotRegex(img, r":latest$|^[^:]+$", f"{img}: version sin fijar")
        ports = re.findall(r'(?m)^\s+- "([^"]+)"', text)                       # las unicas entradas de lista entrecomilladas son los puertos publicados
        self.assertTrue(ports)
        for port in ports:
            self.assertTrue(port.startswith("127.0.0.1:"), f"puerto publicado fuera de loopback: {port}")
        self.assertNotRegex(text, r"(?m)^\s+- (MYSQL|REDIS|ADMIN)_[A-Z_]*(PASSWORD|KEY)=[^$\s]", "una credencial escrita en el compose")
        misp = load(INTEL / "mispctl.py", "mispctl_t")
        self.assertFalse(str(misp.STATE.resolve()).startswith(str(ROOT)), "las credenciales de MISP no pueden vivir dentro del repositorio")

    def test_las_reglas_generadas_son_estables_deterministas_y_sin_modificadores(self):
        raw = fixtures()["atacante"]
        obs = extract.observations(raw)
        inds = extract.indicators(obs)
        rules = sigmagen.generate(obs, inds, misp_uuid="426ca789-d914-570e-8226-4b417f7ed899")
        self.assertEqual([(r["name"], r["category"]) for r in rules], [("sotos-gen-ioc-destino", "sotos"), ("sotos-gen-ioc-red", "network")])
        self.assertEqual([r["text"] for r in rules], [r["text"] for r in sigmagen.generate(obs, inds, misp_uuid="426ca789-d914-570e-8226-4b417f7ed899")])
        more = inds + [extract.Indicator("ipv4-dst", "198.51.100.7", [4444], 1, 2, 1, [("lab-01", 1, 3)], ["lab-01-9"])]
        import yaml
        a = [yaml.safe_load(r["text"]) for r in rules]
        b = [yaml.safe_load(r["text"]) for r in sigmagen.generate(obs, more)]
        self.assertEqual([x["id"] for x in a], [x["id"] for x in b], "un IoC nuevo debe ACTUALIZAR la regla, no crear otra")
        self.assertEqual([x["title"] for x in a], [x["title"] for x in b], "Security Analytics busca la regla por titulo: un conteo en el titulo crearia una regla por cada IoC")
        self.assertNotEqual([x["detection"] for x in a], [x["detection"] for x in b])
        self.assertEqual(sigmagen.generate(obs, []), [], "sin IoC no hay reglas")
        gate = load(ROOT / "tools" / "siem-rules-gate.py", "siem_rules_gate_t")
        with tempfile.TemporaryDirectory() as d:
            for r in rules:
                (Path(d) / f"{r['name']}.yml").write_text(r["text"], encoding="utf-8")
            bad = gate.lint(Path(d), oracles={r["name"]: {"match": r["match"]} for r in rules},
                            logsource_ok=lambda ls: (ls or {}).get("product") == "sotos" or (ls or {}).get("category") == "network")
            self.assertEqual(bad, [])

    def test_las_reglas_generadas_dicen_lo_mismo_que_su_oraculo_sobre_la_sesion(self):
        raw = fixtures()
        obs = extract.observations(raw["atacante"])
        rules = {r["name"]: r for r in sigmagen.generate(obs, extract.indicators(obs))}
        views = {n: [S.os_view(e) for e in evs] for n, evs in raw.items()}
        hits = {n: [oracle.seq(e) for e in evs if rules["sotos-gen-ioc-destino"]["match"](e)] for n, evs in views.items()}
        self.assertEqual({n: len(v) for n, v in hits.items() if v}, {"atacante": 1}, "solo el wget al IoC; ni los resolvedores ni las otras sesiones")

    def test_el_export_de_procedencia_es_determinista_y_sin_ruido_de_la_shell(self):
        raw = fixtures()["atacante"]
        a = gh_export.export(raw, conn_id=2)
        self.assertEqual(a, gh_export.export(raw, conn_id=2))
        self.assertTrue(a["generic"] and a["sysmon"])
        for ev in a["generic"]:
            self.assertFalse(str(ev.get("target_file", "")).endswith(("ash_history", "/etc/passwd", "/etc/group", "/etc/resolv.conf")), ev)
        self.assertEqual({e["target_file"] for e in a["generic"] if e.get("action") == "read"}, {"/root/.aws/credentials", "/etc/shadow"})
        self.assertTrue(all(e["EventID"] == 3 for e in a["sysmon"]))
        self.assertIn("203.0.113.50", {e["DestinationIp"] for e in a["sysmon"]})

    def test_el_pid_reutilizado_no_confunde_los_procesos(self):
        raw = fixtures()["atacante"]
        labels = {e["Image"] for e in gh_export.export(raw, conn_id=2)["sysmon"]}
        self.assertTrue(any(l.startswith("/usr/bin/wget[") for l in labels), labels)
        self.assertTrue(all("[" in l for l in labels if l.startswith("/")), "una encarnacion = imagen[pid.generacion]")

    def test_sin_atacante_no_hay_observaciones_de_sesion(self):
        raw = fixtures()                                                              # (el orquestador mismo necesita stix2: lo prueba tools/intel-live-gate.py)
        fondo = raw["fondo"] + raw["benigno"] + raw["sondeo"]
        self.assertEqual([o for o in extract.observations(fondo) if o.conn_id != 0 and o.behavior != "env-probe-timing"], [])

    def test_borrar_un_evento_de_misp_quita_su_bloqueo_automatico_y_solo_ese(self):
        """MISP pone en su lista de bloqueo el uuid de todo evento que se BORRA; el uuid de una sesion es determinista, asi que sin esto la misma sesion no vuelve a importarse
        (403 «Blocked by blocklist»; lo encontro el gate en vivo cuando una sesion nueva cayo en el uuid de una borrada)."""
        misp_t = load(INTEL / "mispctl.py", "mispctl_blk")

        class B:
            def __init__(self, id, uuid, comment): self.id, self.event_uuid, self.comment = id, uuid, comment

        class Fake:
            def __init__(self): self.deleted, self.unblocked = [], []
            def delete_event(self, i): self.deleted.append(i)
            def event_blocklists(self, pythonify=True):
                return [B("1", "AAA", "Automatically blocked by deleting event"), B("2", "BBB", "Automatically blocked by deleting event"), B("3", "AAA", "bloqueado a mano por una persona")]
            def delete_event_blocklist(self, i): self.unblocked.append(i)

        class Ev: id, uuid = 7, "AAA"
        f = Fake()
        misp_t.delete_event(f, Ev())
        self.assertEqual((f.deleted, f.unblocked), ([7], ["1"]), "solo la entrada automatica de ESE uuid; ni la de otro evento ni un bloqueo puesto a mano")


if __name__ == "__main__":
    unittest.main()
