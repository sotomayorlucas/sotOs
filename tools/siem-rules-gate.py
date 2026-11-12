#!/usr/bin/env python3
"""Fase 4 · CI de las reglas Sigma: cada regla se prueba con Zircolite contra SESIONES GRABADAS de la VM real antes de cargarla en el SIEM.

No necesita VM, ni OpenSearch, ni KVM: corre sobre host/siem/fixtures (grabadas con tools/siem-record.py) y es la parte de la Fase 4 que entra en la linea de base.

  1. las sesiones cumplen el contrato Y el mapping estricto del indice (si no, OpenSearch las rechazaria);
  2. LINT de las reglas: id unico, nivel, logsource, y NINGUN modificador `|...` en los campos (Security Analytics convierte los numericos en texto libre que nunca coincide,
     sin avisar: se descubrio al probar `probe_rdtsc|gte: 2`; los umbrales viven en el pipeline de ingesta, ver tools/sottrace_schema.py OS_DERIVED);
  3. Zircolite evalua cada regla sobre todas las sesiones y su resultado tiene que ser IGUAL, evento por evento, al del oraculo independiente (host/siem/oracle.py);
  4. las reglas no son vacuas: hay al menos un positivo y al menos un casi-acierto (mismo tipo de evento que NO debe detectar) en el corpus;
  5. los casos de borde de host/siem/rules/tests/boundary.json, con el `--test-rules` de Zircolite.

Zircolite (LGPL-3.0) es solo una herramienta de CI: se baja la version fijada en host/siem/zircolite.lock, se verifica su sha256 y se instala en un entorno aislado.
"""
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tarfile, tempfile, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SIEM = ROOT / "host" / "siem"
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(SIEM))
import sottrace_schema as S   # noqa: E402
import oracle                 # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def skip(msg):
    print("SKIP · " + msg, flush=True)
    sys.exit(0)


# ── Zircolite: version fijada, hash verificado, entorno aislado ───────────────────────────────────────────────────────────────

def ensure_zircolite():
    lock = json.loads((SIEM / "zircolite.lock").read_text())
    cache = pathlib.Path(os.environ.get("SOTOS_SIEM_CACHE", pathlib.Path.home() / ".cache" / "sotos-siem"))
    base = cache / f"zircolite-{lock['version']}"
    src, venv = base / "src", base / "venv"
    py = venv / "bin" / "python"
    stamp = base / ".ok"
    if stamp.exists() and py.exists() and (src / "zircolite.py").exists():
        return py, src / "zircolite.py", lock
    if shutil.which("uv") is None:
        skip("falta `uv` para instalar Zircolite (https://docs.astral.sh/uv/)")
    base.mkdir(parents=True, exist_ok=True)
    tgz = base / "zircolite.tar.gz"
    info(f"bajando Zircolite {lock['version']} ...")
    try:
        urllib.request.urlretrieve(lock["url"], tgz)
    except OSError as e:                              # sin red (p. ej. el sandbox del barrido paralelo) y sin cache: no es un fallo de las reglas
        skip(f"Zircolite no esta en el cache ({base}) y no se pudo bajar: {e}")
    got = hashlib.sha256(tgz.read_bytes()).hexdigest()
    if got != lock["sha256"]:
        tgz.unlink()
        raise SystemExit(f"FAIL · el sha256 de Zircolite {lock['version']} no es el fijado en zircolite.lock: {got}")
    if src.exists(): shutil.rmtree(src)
    src.mkdir()
    with tarfile.open(tgz) as t:
        for m in t.getmembers():                     # sin rutas absolutas ni `..`: es un archivo de terceros
            parts = m.name.split("/", 1)
            if len(parts) < 2 or parts[1].startswith(("/", "..")) or ".." in parts[1].split("/"):
                continue
            m.name = parts[1]
            t.extract(m, src, filter="data")
    if venv.exists(): shutil.rmtree(venv)
    subprocess.run(["uv", "venv", "--python", lock["python"], str(venv)], check=True, capture_output=True)
    subprocess.run(["uv", "pip", "install", "--python", str(py), *lock["deps"]], check=True, capture_output=True)
    stamp.write_text("ok")
    return py, src / "zircolite.py", lock


def zircolite(py, script, workdir, *args):
    return subprocess.run([str(py), str(script), "-q", *args], cwd=workdir, capture_output=True, text=True, timeout=300)


def zircolite_config(workdir):
    """La configuracion de campos de Zircolite SALE de SIGMA_FIELDS, la misma tabla de la que salen los alias de Security Analytics: una regla significa lo mismo en los dos."""
    maps = {path: name for name, path in S.SIGMA_FIELDS.items() if name != path}
    maps["unmapped.sotos.seq"] = "seq"; maps["metadata.uid"] = "uid"
    import yaml
    cfg = workdir / "zircolite-sotos.yaml"
    cfg.write_text(yaml.safe_dump({"event_filter": {"enabled": False}, "mappings": maps}, sort_keys=False))
    return cfg


# ── lint de reglas ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def lint(rules_dir, oracles=None, logsource_ok=None):
    """`oracles`: {nombre: oraculo} contra el que se exige tener uno (por defecto, el de las reglas escritas a mano); `logsource_ok`: predicado sobre el logsource (por defecto, solo `sotos`)."""
    import yaml
    oracles = oracle.RULES if oracles is None else oracles
    logsource_ok = logsource_ok or (lambda ls: (ls or {}).get("product") == "sotos")
    ids, bad = set(), []
    for f in sorted(rules_dir.glob("*.yml")):
        r = yaml.safe_load(f.read_text(encoding="utf-8"))
        why = []
        if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", str(r.get("id", ""))): why.append("id no es un UUID")
        if r.get("id") in ids: why.append("id repetido")
        ids.add(r.get("id"))
        if r.get("level") not in ("informational", "low", "medium", "high", "critical"): why.append("level invalido")
        if not logsource_ok(r.get("logsource")): why.append("logsource no permitido")
        if f.stem not in oracles: why.append("no tiene oraculo")
        det = r.get("detection") or {}
        if "condition" not in det: why.append("sin condition")
        for name, sel in det.items():
            if name == "condition": continue
            for key in (sel if isinstance(sel, dict) else {}):
                if "|" in key: why.append(f"modificador en `{key}` (Security Analytics no lo soporta de forma fiable: usar un campo derivado)")
                if key.split("|")[0] not in S.SIGMA_FIELDS and key.split("|")[0] not in S.SIGMA_FIELDS.values(): why.append(f"campo desconocido `{key}`")
        if why: bad.append((f.name, why))
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    rules_dir, fixtures = SIEM / "rules", SIEM / "fixtures"

    # 1 · sesiones contra el contrato y el mapping estricto
    for f in sorted(fixtures.glob("*.ndjson")):
        r = subprocess.run([sys.executable, str(HERE / "sottrace_schema.py"), "check", str(f), "--view", "host", "--mapped"], capture_output=True, text=True)
        check(f"la sesion «{f.stem}» cumple el contrato y el mapping estricto del indice", r.returncode == 0, r.stdout.strip()[-300:])
    sessions = oracle.load_sessions(fixtures, S.os_view)
    info("sesiones: " + ", ".join(f"{k}={len(v)}" for k, v in sessions.items()))
    check("hay sesiones grabadas", len(sessions) >= 4, list(sessions))

    # 2 · lint
    bad = lint(rules_dir)
    check("las reglas pasan el lint (id, nivel, logsource, sin modificadores, con oraculo)", not bad, bad)

    py, script, lock = ensure_zircolite()
    info(f"Zircolite {lock['version']} (sha256 verificado)")
    work = pathlib.Path(tempfile.mkdtemp(prefix="siem-rules."))
    try:
        cfg = zircolite_config(work)
        # los eventos que ve Zircolite son los de la vista de OpenSearch (tras el pipeline), uno .jsonl por sesion
        evdir = work / "events"; evdir.mkdir()
        for name, evs in sessions.items():
            (evdir / f"{name}.jsonl").write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs), encoding="utf-8")

        # 3 y 4 · cada regla: Zircolite == oraculo, no vacua
        for rule in sorted(rules_dir.glob("*.yml")):
            stem = rule.stem
            orc = oracle.RULES.get(stem)
            if orc is None: continue
            out = work / f"{stem}.json"
            p = zircolite(py, script, work, "--events", str(evdir), "--json-input", "--config", str(cfg), "--ruleset", str(rule), "--outfile", str(out), "--timefield", "time")
            check(f"Zircolite evalua «{stem}» sin error", p.returncode == 0, (p.stdout + p.stderr)[-300:])
            hits = set()
            if out.exists():
                for det in json.loads(out.read_text()):
                    for m in det["matches"]:
                        hits.add((pathlib.Path(m["OriginalLogfile"]).stem, int(m["seq"])))
            want = {(n, oracle.seq(e)) for n, evs in sessions.items() for e in evs if orc["match"](e)}
            near = {(n, oracle.seq(e)) for n, evs in sessions.items() for e in evs if orc["near_miss"](e)}
            check(f"«{stem}»: Zircolite detecta EXACTAMENTE lo que dice el oraculo ({len(want)} eventos)", hits == want,
                  f"faltan {sorted(want - hits)[:6]} · sobran {sorted(hits - want)[:6]}")
            check(f"«{stem}»: no es vacua (>= 1 positivo)", len(want) >= 1)
            check(f"«{stem}»: hay casi-aciertos que NO debe detectar ({len(near)})", len(near) >= 1 and not (near & hits), f"detecto un casi-acierto: {sorted(near & hits)[:4]}")
            info(f"«{stem}»: positivos en {sorted({n for n, _ in want})} · casi-aciertos en {sorted({n for n, _ in near})}")

        # 5 · casos de borde con el --test-rules de Zircolite
        tests = SIEM / "rules" / "tests" / "boundary.json"
        if tests.exists():
            p = zircolite(py, script, work, "--ruleset", str(rules_dir), "--config", str(cfg), "--test-rules", str(tests))
            check("los casos de borde (--test-rules de Zircolite)", p.returncode == 0, (p.stdout + p.stderr)[-500:])
    finally:
        if not a.keep: shutil.rmtree(work, ignore_errors=True)
    print(f"\n=== REGLAS SIGMA (CI con Zircolite): {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
