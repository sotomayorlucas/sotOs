#!/usr/bin/env python3
"""Fase 5 · el gate OFFLINE de la cadena engano -> inteligencia -> deteccion.  Sin VM, sin Docker, sin KVM: corre sobre las sesiones grabadas de host/siem/fixtures.

  A. extraccion      lo que extrae host/intel/extract.py coincide, evento por evento, con el oraculo de cada regla Sigma (lo que se DETECTA y lo que se EXPORTA es lo mismo); la politica
                     de IoC (publicas si, el plan de direcciones del senuelo no, las de documentacion RFC 5737 si);
  B. ATT&CK          cada tecnica que se mapea existe, esta vigente, tiene el nombre y la tactica que decimos, contra los datos OFICIALES fijados (v19.2);
  C. STIX 2.1        el paquete valida con el validador OFICIAL de OASIS (esquemas al commit fijado), es determinista, sin advertencias propias imprevistas, con los attack-pattern oficiales;
  D. MISP            la conversion que hace MISP por dentro (misp-stix): el IoC queda como atributo `to_ids` y no se pierde nada (hubo una perdida real por objetos duplicados);
  F. Graph Hunter    el grafo de procedencia de la sesion, exportado, lo ingiere el CLI REAL de Graph Hunter (sus conteos son exactamente los de lo exportado) y sus hipotesis
                     devuelven la cadena del atacante (SKIP sin el repositorio de Graph Hunter o sin cargo);
  E. Sigma generadas el IoC genera reglas estables, deterministas, que pasan el lint y que Zircolite evalua EXACTAMENTE como el oraculo, y los casos de borde.

La demo de punta a punta (VM real + OpenSearch + MISP) es tools/intel-live-gate.sh.
Usage: tools/intel-gate.py
"""
import importlib.util, json, os, pathlib, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
INTEL = ROOT / "host" / "intel"
SIEM = ROOT / "host" / "siem"
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(INTEL)); sys.path.insert(0, str(SIEM))
import env                    # noqa: E402
env.reexec_in_env(__file__, sys.argv[1:])           # corre en el entorno aislado (stix2, validador, misp-stix); SKIP (exit 0) si no se puede construir

import attack, extract, gh_client, gh_export, sigmagen, stix_export   # noqa: E402
import oracle                 # noqa: E402
import sottrace_schema as S   # noqa: E402

_spec = importlib.util.spec_from_file_location("srg", HERE / "siem-rules-gate.py")
srg = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(srg)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


BEHAVIOR_RULE = {"egress-attempt": "sotos-egress-attempt", "persistence-install": "sotos-persistence-install", "honeytoken-credential-read": "sotos-honeytoken-credential-read",
                 "lateral-pivot": "sotos-lateral-pivot", "env-probe-timing": "sotos-env-probe-timing"}


def main():
    raw = {f.stem: [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()] for f in sorted((SIEM / "fixtures").glob("*.ndjson"))}
    views = {n: [S.os_view(e) for e in evs] for n, evs in raw.items()}
    info("sesiones: " + ", ".join(f"{k}={len(v)}" for k, v in raw.items()))

    # ── A · extraccion == oraculo ──
    obs_by = {n: extract.observations(evs) for n, evs in raw.items()}
    for beh, stem in BEHAVIOR_RULE.items():
        got = {(n, o.seq) for n, os_ in obs_by.items() for o in os_ if o.behavior == beh}
        want = {(n, oracle.seq(e)) for n, evs in views.items() for e in evs if oracle.RULES[stem]["match"](e)}
        check(f"extraccion «{beh}» == oraculo de la regla {stem} ({len(want)} eventos)", got == want, f"faltan {sorted(want - got)[:4]} · sobran {sorted(got - want)[:4]}")
    all_obs = [o for os_ in obs_by.values() for o in os_]
    inds = {n: extract.indicators(os_) for n, os_ in obs_by.items()}
    check("los IoC de la sesion del atacante son EXACTAMENTE la IP de la carga util", [i.value for i in inds["atacante"]] == ["203.0.113.50"] and inds["atacante"][0].ports == [80],
          [(i.value, i.ports) for i in inds["atacante"]])
    check("ninguna otra sesion produce IoC (ni los resolvedores del senuelo, ni el pivote a un host privado)", all(not v for n, v in inds.items() if n != "atacante"),
          {n: [i.value for i in v] for n, v in inds.items() if v and n != "atacante"})
    pol = {"10.0.0.1": False, "10.0.4.12": False, "127.0.0.1": False, "172.20.1.1": False, "192.168.1.5": False, "169.254.1.1": False, "224.0.0.1": False,
           "203.0.113.50": True, "198.51.100.7": True, "192.0.2.1": True, "8.8.8.8": True, "no-es-una-ip": False, "::1": False}
    check("politica de IoC: privadas/loopback/multicast no; publicas y de documentacion (RFC 5737) si", all(extract.is_public_ip(k) == v for k, v in pol.items()),
          {k: extract.is_public_ip(k) for k, v in pol.items() if extract.is_public_ip(k) != v})

    # ── B · ATT&CK contra los datos oficiales ──
    try:
        ds = attack.ensure_dataset()
    except attack.Skip as e:
        print(f"SKIP · {e}"); return 0
    bad = attack.validate(ds)
    check(f"cada tecnica mapeada existe, esta vigente y es la que decimos (ATT&CK {attack.lock()['version']} oficial)", not bad, bad)
    check("toda observacion tiene tecnicas, salvo persistencia sin tecnica clara", all(o.techniques or o.behavior == "persistence-install" for o in all_obs),
          [(o.behavior, o.details) for o in all_obs if not o.techniques and o.behavior != "persistence-install"][:3])
    check("la persistencia en /etc/crontab es T1053.003, la de authorized_keys T1098.004, y a la que no esta clara NO se le inventa una",
          attack.techniques_persistence("/etc/crontab") == ["T1053.003"] and attack.techniques_persistence("/root/.ssh/authorized_keys") == ["T1098.004"] and
          attack.techniques_persistence("/etc/ld.so.preload") == [])
    check("T1071.001 para web, T1095 para lo demas; claves privadas T1552.004, shadow T1003.008",
          attack.techniques_egress(80) == ["T1071.001"] and attack.techniques_egress(4444) == ["T1095"] and attack.techniques_credential("/home/deploy/.ssh/id_rsa") == ["T1552.004"]
          and attack.techniques_credential("/etc/shadow") == ["T1003.008"] and attack.techniques_credential("/root/.aws/credentials") == ["T1552.001"])

    # ── C · STIX 2.1 ──
    atk = [o for o in all_obs if o.session[2] != 0 or o.behavior != "env-probe-timing"]
    sess_obs = [o for o in obs_by["atacante"]]
    bundle = stix_export.build(sess_obs, inds["atacante"], ds)
    text = stix_export.to_json(bundle)
    ok, errs, warns = stix_export.validate(text)
    check("el paquete STIX 2.1 valida con el validador OFICIAL de OASIS (0 errores)", ok and not errs, errs[:3])
    check("sin advertencias propias imprevistas (las de UUIDv5 y la del puerto de origen son deliberadas; las x_mitre_ son de MITRE)", not stix_export.own_warnings(warns), stix_export.own_warnings(warns)[:3])
    check("determinista: el mismo contenido produce los mismos bytes", text == stix_export.to_json(stix_export.build(sess_obs, inds["atacante"], ds)))
    objs = json.loads(text)["objects"]
    ids = [o["id"] for o in objs]
    check("cada objeto aparece UNA sola vez (ids repetidos hacen que MISP devuelva «una version alterada»)", len(ids) == len(set(ids)), len(ids) - len(set(ids)))
    by_type = {}
    for o in objs: by_type.setdefault(o["type"], []).append(o)
    want_tech = sorted({t for o in sess_obs for t in o.techniques})
    got_tech = sorted(r["external_id"] for o in by_type["attack-pattern"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
    check("los attack-pattern son los OFICIALES de MITRE (mismos ids que el dataset), uno por tecnica", got_tech == want_tech
          and all(o["id"] == ds[next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")]["id"] for o in by_type["attack-pattern"]), (got_tech, want_tech))
    check("un indicador por IoC con el patron de la IP, TLP:AMBER y confianza media", len(by_type["indicator"]) == 1 and by_type["indicator"][0]["pattern"] == "[ipv4-addr:value = '203.0.113.50']"
          and by_type["indicator"][0]["confidence"] == 60 and by_type["indicator"][0]["object_marking_refs"] == [stix_export.TLP["amber"].id])
    rep = by_type["report"][0]
    check("el informe agrupa la sesion y solo referencia objetos que estan en el paquete", set(rep["object_refs"]) <= set(ids), sorted(set(rep["object_refs"]) - set(ids))[:3])
    check("sin sesiones, sin paquete (no se inventa uno vacio)", _raises(lambda: stix_export.build([], [], ds)))

    # ── D · lo que MISP hace con el paquete (misp-stix, la misma biblioteca que MISP usa por dentro) ──
    import warnings; warnings.filterwarnings("ignore")
    import misp_stix_converter as mc
    p = mc.ExternalSTIX2toMISPParser(); p.load_stix_bundle(bundle); p.parse_stix_bundle()
    ev = p.misp_event
    flat = [(a.type, a.value, bool(a.to_ids)) for o in ev.objects for a in o.attributes] + [(a.type, a.value, bool(a.to_ids)) for a in ev.attributes]
    check("MISP: el IoC queda como atributo ip-dst con to_ids=True (el indicador se FUSIONA con el observable que coincide)", ("ip-dst", "203.0.113.50", True) in flat, flat)
    check("MISP: la conversion no advierte nada (sin objetos duplicados) y trae los objetos del comportamiento", not dict(p.warnings) and {"network-traffic", "file", "directory"} <= {o.name for o in ev.objects},
          (dict(p.warnings), [o.name for o in ev.objects]))
    check("MISP: las credenciales y la persistencia quedan como objetos file (crontab, shadow, credentials)", {"crontab", "shadow", "credentials"} <= {a.value for o in ev.objects if o.name == "file" for a in o.attributes})

    # ── E · reglas Sigma generadas ──
    rules = sigmagen.generate(sess_obs, inds["atacante"], misp_uuid="426ca789-d914-570e-8226-4b417f7ed899")
    check("dos reglas generadas por IoC: una para sotOs y una para la red real", [(r["name"], r["category"]) for r in rules] == [("sotos-gen-ioc-destino", "sotos"), ("sotos-gen-ioc-red", "network")],
          [(r["name"], r["category"]) for r in rules])
    check("sin IoC, sin reglas", sigmagen.generate(sess_obs, []) == [])
    rules2 = sigmagen.generate(sess_obs, inds["atacante"], misp_uuid="426ca789-d914-570e-8226-4b417f7ed899")
    check("deterministas: regenerar sin cambios produce los mismos bytes", [r["text"] for r in rules] == [r["text"] for r in rules2])
    more = list(inds["atacante"]) + [extract.Indicator("ipv4-dst", "198.51.100.7", [4444], 1, 2, 1, [("lab-01", 1, 3)], ["lab-01-9"])]
    grown = sigmagen.generate(sess_obs, more)
    check("ids y TITULOS estables: un IoC nuevo actualiza la misma regla (mismo id, mismo titulo, otra lista) en vez de crear otra",
          [json_id(r) for r in grown] == [json_id(r) for r in rules] and [json_title(r) for r in grown] == [json_title(r) for r in rules] and [r["text"] for r in grown] != [r["text"] for r in rules])

    py, script, lock = srg.ensure_zircolite()
    work = pathlib.Path(tempfile.mkdtemp(prefix="intel-gate."))
    try:
        gdir = work / "rules"; gdir.mkdir()
        for r in rules: (gdir / f"{r['name']}.yml").write_text(r["text"], encoding="utf-8")
        orcs = {r["name"]: {"match": r["match"]} for r in rules}
        bad = srg.lint(gdir, oracles=orcs, logsource_ok=lambda ls: (ls or {}).get("product") == "sotos" or (ls or {}).get("category") == "network")
        check("las reglas generadas pasan el lint (id, nivel, logsource, SIN modificadores, con oraculo)", not bad, bad)
        cfg = srg.zircolite_config(work)
        evdir = work / "events"; evdir.mkdir()
        for n, evs in views.items(): (evdir / f"{n}.jsonl").write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs), encoding="utf-8")
        for r in rules:
            out = work / f"{r['name']}.json"
            pr = srg.zircolite(py, script, work, "--events", str(evdir), "--json-input", "--config", str(cfg), "--ruleset", str(gdir / f"{r['name']}.yml"), "--outfile", str(out), "--timefield", "time")
            check(f"Zircolite evalua «{r['name']}» sin error", pr.returncode == 0, (pr.stdout + pr.stderr)[-300:])
            hits = set()
            if out.exists():
                for det in json.loads(out.read_text()):
                    for m in det["matches"]: hits.add((pathlib.Path(m["OriginalLogfile"]).stem, int(m["seq"])))
            want = {(n, oracle.seq(e)) for n, evs in views.items() for e in evs if r["match"](e)}
            check(f"«{r['name']}»: Zircolite detecta EXACTAMENTE lo que dice el oraculo ({len(want)} eventos, en {sorted({n for n, _ in want})})", hits == want and len(want) >= 1,
                  f"faltan {sorted(want - hits)[:4]} · sobran {sorted(hits - want)[:4]}")
        tests = work / "boundary.json"
        tests.write_text(json.dumps(sigmagen.boundary(rules)), encoding="utf-8")
        pr = srg.zircolite(py, script, work, "--ruleset", str(gdir), "--config", str(cfg), "--test-rules", str(tests))
        check("casos de borde de las generadas (--test-rules): cada destino dispara; otro destino y otro tipo de evento, no", pr.returncode == 0, (pr.stdout + pr.stderr)[-400:])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    # ── F · Graph Hunter ──
    try:
        gh_client.ensure_hunt_built()
    except gh_client.Skip as e:
        print(f"SKIP · Graph Hunter: {e}")
    else:
        work = pathlib.Path(tempfile.mkdtemp(prefix="intel-gh."))
        try:
            files = gh_export.write(raw["atacante"], work, conn_id=2)
            sets = gh_export.export(raw["atacante"], conn_id=2)
            check("el export de procedencia es determinista", gh_export.export(raw["atacante"], conn_id=2) == sets)
            check("el export no lleva ruido de la shell (ni .ash_history ni /etc/passwd) y si las lecturas de credenciales",
                  not any(e.get("target_file", "").endswith(("ash_history", "/etc/passwd", "/etc/group")) for e in sets["generic"])
                  and {e["target_file"] for e in sets["generic"] if e.get("action") == "read"} == {"/root/.aws/credentials", "/etc/shadow"})
            procs = {e[k] for e in sets["generic"] for k in ("parent_process", "source_process") if k in e} | {e["Image"] for e in sets["sysmon"]}
            ips = {e[k] for e in sets["generic"] for k in ("source_ip", "target_ip") if k in e} | {e["DestinationIp"] for e in sets["sysmon"]}
            fl = {e["target_file"] for e in sets["generic"] if "target_file" in e}
            g = gh_client.GraphHunter()
            try:
                g.ingest(files["generic"], "generic"); g.ingest(files["sysmon"], "sysmon")
                st = g.stats()
            finally:
                g.close()
            tc = dict((k, v) for k, v in st["entity_types"])
            check("el CLI REAL de Graph Hunter ingiere el export y sus entidades son EXACTAMENTE las exportadas (procesos, IP, archivos)",
                  (tc.get("Process"), tc.get("IP"), tc.get("File")) == (len(procs), len(ips), len(fl)) and tc.get("User") == 1 and tc.get("Host", 0) >= 1,
                  {"grafo": tc, "esperado": (len(procs), len(ips), len(fl))})
            hr = gh_client.hunt(files, "Process -[Spawn]-> Process -[Connect]-> IP", "User -[Execute]-> Process -[Read]-> File", "Process -[Write]-> File", "User -[Auth]-> IP")
            by = {h["dsl"]: {tuple(p) for p in h.get("paths", [])} for h in hr["hunts"]}
            check("hunting: la shell lanzo wget y wget conecto a la IP del IoC (Spawn -> Connect)", ("pid:2", "/usr/bin/wget[3.6]", "203.0.113.50") in by["Process -[Spawn]-> Process -[Connect]-> IP"],
                  sorted(by["Process -[Spawn]-> Process -[Connect]-> IP"]))
            check("hunting: cat leyo las credenciales del senuelo (Execute -> Read)",
                  {p[2] for p in by["User -[Execute]-> Process -[Read]-> File"]} >= {"/root/.aws/credentials", "/etc/shadow"})
            check("hunting: la shell escribio en /etc/crontab (Write)", ("pid:2", "/etc/crontab") in by["Process -[Write]-> File"])
            check("hunting: el usuario entro desde 10.0.2.2 y pivoteo a 10.0.4.12 (Auth -> IP)", {p[1] for p in by["User -[Auth]-> IP"]} == {"10.0.2.2", "10.0.4.12"})
        finally:
            shutil.rmtree(work, ignore_errors=True)
    print(f"\n=== INTELIGENCIA (offline): {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


def _raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def json_id(r):
    import yaml
    return yaml.safe_load(r["text"])["id"]


def json_title(r):
    import yaml
    return yaml.safe_load(r["text"])["title"]


if __name__ == "__main__":
    sys.exit(main())
