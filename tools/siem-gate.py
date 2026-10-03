#!/usr/bin/env python3
"""Fase 4 · el criterio de salida, en vivo: actividad DENTRO del engaño aparece como HALLAZGO en OpenSearch, con la latencia medida.

  sothostd (VM real, KVM) -> export NDJSON -> Fluent Bit -> OpenSearch (plantilla estricta + pipeline) -> detector de Security Analytics -> hallazgo -> Dashboards

Lo que prueba, de punta a punta y contra la VM real (no contra eventos escritos a mano):
  * la actividad del engano (un fork FANTASMA, un sondeo de temporizacion de un PE de daVE) produce un hallazgo por evento, y SOLO esos: los controles negativos (programas
    benignos de las dos personalidades, una sesion SSH con 6 forks reales) no producen ninguno.  La verdad es el oraculo (host/siem/oracle.py), el mismo que usa el CI de Zircolite;
  * cero perdidas y cero duplicados: documentos en OpenSearch = lineas del archivo de exportacion; un hallazgo por (evento, regla);
  * la exportacion es «al menos una vez» pero el SIEM es EFECTIVAMENTE una vez: reenviar todo no agrega documentos NI hallazgos;
  * el pipeline de ingesta (Painless) calcula lo mismo que su espejo en Python;
  * la LATENCIA evento -> hallazgo, por etapas, con el detector a 10 s y a 60 s;
  * el dashboard dibuja los hallazgos en un Chrome real.

Necesita KVM, Docker, las imagenes (`just build`), el daemon compilado y ~5 GB de RAM libres.  Si el stack del SIEM ya esta arriba lo reutiliza (y lo deja arriba).
Usage: tools/siem-gate.py --bin host/sothostd/target/release/sothostd --profile host/profiles/lab.toml [--iterations 8] [--iterations-60s 5]
"""
import argparse, calendar, importlib.util, json, os, pathlib, random, re, shutil, socket, statistics, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SIEM = ROOT / "host" / "siem"
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(SIEM))
from honey_ssh import HoneySession  # noqa: E402
import siemctl, oracle              # noqa: E402
import sottrace_schema as S         # noqa: E402

_spec = importlib.util.spec_from_file_location("shdgate", HERE / "sothostd-gate.py")
shd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(shd)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def info(m): print("INFO · " + m, flush=True)


def ctl(*args, check_rc=True):
    r = subprocess.run([sys.executable, str(SIEM / "siemctl.py"), *args], capture_output=True, text=True, timeout=900)
    if check_rc and r.returncode != 0:
        raise SystemExit(f"FAIL · siemctl {' '.join(args)}: {(r.stdout + r.stderr)[-600:]}")
    return r


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def export_events(export_dir):
    evs = []
    for f in sorted(pathlib.Path(export_dir).glob("events-*.ndjson")):
        evs += [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    evs.sort(key=lambda e: e["unmapped"]["sotos"]["seq"])
    return evs


def findings_by_doc(a):
    """{(doc_id, regla): cuantos hallazgos} de Security Analytics."""
    out = {}
    for x in siemctl.get_findings(a):
        for q in x["queries"]:
            for d in x["related_doc_ids"]:
                out[(d, q["name"])] = out.get((d, q["name"]), 0) + 1
    return out


RULE_TITLES = {"sotos-phantom-fork": "fork fantasma", "sotos-env-probe-timing": "sondeo de temporizacion", "sotos-egress-attempt": "intenta salir",
               "sotos-persistence-install": "instala persistencia", "sotos-lateral-pivot": "pivotea a otro host", "sotos-honeytoken-credential-read": "lee credenciales",
               "sotos-gen-ioc-destino": "infraestructura de atacante"}


def expected(export_dir):
    """{(doc_id, titulo): 1} que DEBE haber segun el oraculo, sobre lo que la VM realmente exporto."""
    want = {}
    for e in export_events(export_dir):
        v = S.os_view(e)
        for stem, orc in oracle.RULES.items():
            if orc["match"](v):
                want[(f"{e['unmapped']['sotos']['instance']}-{e['unmapped']['sotos']['seq']}", stem)] = 1
    return want


def key_stem(title):
    for stem, frag in RULE_TITLES.items():
        if frag in title:
            return stem
    return title


def settle(a, export_dir, quiet=6, timeout=90):
    """Espera a que el archivo exportado deje de crecer Y a que OpenSearch tenga exactamente esas lineas.  Devuelve (lineas, documentos)."""
    end, last, since = time.time() + timeout, -1, time.time()
    n = docs = -1
    while time.time() < end:
        n = len(export_events(export_dir))
        docs = a.call("GET", "/sotos-events/_count")[1].get("count", -1)
        if n != last:
            last, since = n, time.time()
        elif time.time() - since >= quiet and docs == n:
            return n, docs
        time.sleep(1.5)
    return n, docs


def wait_findings(a, want_n, timeout):
    end = time.time() + timeout
    got = {}
    while time.time() < end:
        got = findings_by_doc(a)
        if len({d for d, _ in got}) >= want_n:
            return got
        time.sleep(3)
    return got


def stage_latencies(a, export_dir, idx_name):
    """Por cada hallazgo: recibido por el host -> indexado -> hallazgo, y la hora estimada del suceso -> hallazgo (ms)."""
    f = {}
    for x in siemctl.get_findings(a):
        for d in x["related_doc_ids"]:
            f[d] = min(f.get(d, 1 << 62), x["timestamp"])
    if not f:
        return []
    st, r = a.call("POST", f"/{idx_name}/_mget", {"ids": list(f)})
    rows = []
    for doc in r.get("docs", []):
        if not doc.get("found"):
            continue
        s = doc["_source"]
        t_recv = s["unmapped"]["sotos"]["received_ms"]
        t_ing = calendar.timegm(time.strptime(s["ingested_at"][:19], "%Y-%m-%dT%H:%M:%S")) * 1000 + int(s["ingested_at"][20:23] or 0)
        rows.append({"id": doc["_id"], "recv_to_index": t_ing - t_recv, "index_to_finding": f[doc["_id"]] - t_ing, "recv_to_finding": f[doc["_id"]] - t_recv,
                     "event_to_finding": f[doc["_id"]] - s["time"], "kind": s["unmapped"]["sot_kind"]})
    return rows


def report_latency(label, rows):
    if not rows:
        info(f"{label}: sin muestras"); return
    parts = []
    for k, name in (("recv_to_index", "recibido->indexado"), ("index_to_finding", "indexado->hallazgo"), ("recv_to_finding", "recibido->hallazgo"), ("event_to_finding", "suceso->hallazgo")):
        v = [r[k] / 1000 for r in rows]
        parts.append(f"{name} p50 {statistics.median(v):.1f} s · p95 {pct(v, 95):.1f} s · max {max(v):.1f} s")
    info(f"LATENCIA {label} (n={len(rows)}):\n        " + "\n        ".join(parts))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True); ap.add_argument("--profile", required=True)
    ap.add_argument("--port", type=int, default=18695)
    ap.add_argument("--iterations", type=int, default=8, help="fork-synth con el detector a 10 s")
    ap.add_argument("--iterations-60s", type=int, default=10, help="fork-synth con el detector a 60 s (0 = no medir); cada iteracion es una fase independiente del ciclo")
    ap.add_argument("--no-dashboard", action="store_true")
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.W_OK): print("SKIP · no hay /dev/kvm"); return 0
    if shutil.which("docker") is None: print("SKIP · no hay docker"); return 0
    if subprocess.run(["ps", "-C", "qemu-system-x86", "--no-headers"], capture_output=True, text=True).stdout.strip():
        print("BLOCKED · otro QEMU vivo"); return 3
    siemctl.cmd_init(None)
    mem = int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read()).group(1)) // 1024
    up = siemctl.admin().call("GET", "/_cluster/health")[0] == 200
    if not up and mem < 5500:
        print(f"SKIP · {mem} MB libres: el stack del SIEM (OpenSearch 3 GB + Dashboards) mas la VM no entran"); return 0
    started_stack = False
    if not up:
        info("levantando el stack del SIEM ..."); ctl("up"); started_stack = True
    os_ = siemctl.admin()
    check("OpenSearch responde", os_.call("GET", "/_cluster/health")[0] == 200)
    ctl("ship", "--stop", check_rc=False); subprocess.run(["docker", "volume", "rm", f"{siemctl.cenv().get('SOTOS_SIEM_PROJECT', 'sotos-siem')}_shipper-state"], capture_output=True)
    ctl("reset"); r = ctl("setup", "--recreate-index", "--interval", "10")
    check("setup: plantilla, pipeline, tipo de log, reglas, detector y dashboard", "detector creado" in r.stdout and "dashboard importado" in r.stdout, r.stdout[-300:])

    state = tempfile.mkdtemp(prefix="siem-gate.")
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); ssh_port = s.getsockname()[1]
    text = open(a.profile).read().replace("../../build/images", str(ROOT / "build/images")).replace("input = false", "input = true").replace("host_port = 18022", f"host_port = {ssh_port}")
    prof = os.path.join(state, "p.toml"); open(prof, "w").write(text)
    inst = re.search(r'name = "([a-z0-9-]+)"', text).group(1)
    export_dir = os.path.join(state, inst, "export")
    d = shd.Daemon(a.bin, prof, state, a.port, os.path.join(state, "d.log"))
    con = hs = None

    def op(cmd, wait=3): con.send((cmd + "\r").encode()); time.sleep(wait)
    try:
        api = d.start()
        api.call("POST", "/api/v1/vm/start", {})
        shd.wait_guest(api, 120)
        con = shd.Console(a.port)
        check("la consola llega al login", con.wait_for("Contrasena", 240)); time.sleep(2)
        op(os.environ.get("SOTOS_OP_PW", "sotdeception"), 4)
        for _ in range(6): op("", 2)
        t0 = time.time()
        while not (pathlib.Path(export_dir).is_dir() and list(pathlib.Path(export_dir).glob("events-*.ndjson"))) and time.time() - t0 < 60: time.sleep(1)
        ctl("ship", export_dir)

        # ── controles NEGATIVOS del operador: nada de esto debe producir un hallazgo ──
        # (La sesion SSH de control va AL FINAL: tras una sesion SSH los fixtures del operador fallan con `spawn failed rc=1` -- el hueco primario del invitado no se libera.)
        op("hello-dyn", 6); op("dave banner.exe", 8)

        # ── actividad dentro del engano, a distintas fases del ciclo del detector ──
        n_before = len(export_events(export_dir))
        rnd = random.Random(7)
        spawn_ok0 = con.text().count("[synth-fork] spawn OK")
        for i in range(a.iterations):
            op("fork-synth", 6); time.sleep(rnd.uniform(1, 8))
        ran = con.text().count("[synth-fork] spawn OK") - spawn_ok0
        check(f"los {a.iterations} fork-synth del operador arrancaron", ran == a.iterations, f"arrancaron {ran}; ultima salida: {con.text()[-300:]!r}")
        probe_ok0 = con.text().count("CPUID")
        for _ in range(2):
            op("dave cpuevade.exe", 18); time.sleep(rnd.uniform(1, 6))
        n, docs = settle(os_, export_dir)
        evs = export_events(export_dir)
        check("la VM exporto eventos", len(evs) > n_before > 0, (n_before, len(evs)))
        want = expected(export_dir)
        n_phantom = sum(1 for k in want if k[1] == "sotos-phantom-fork"); n_probe = sum(1 for k in want if k[1] == "sotos-env-probe-timing")
        info(f"el oraculo espera {n_phantom} forks fantasma y {n_probe} sondeos de temporizacion sobre {len(evs)} eventos exportados")
        check("hay actividad del engano que detectar (fantasmas y sondeos)", n_phantom == 3 * a.iterations and n_probe >= 1, (n_phantom, n_probe))

        got = wait_findings(os_, len({k[0] for k in want}), 120)
        time.sleep(25)                                   # tiempo para que aparezca un hallazgo de MAS, si lo hay
        got = findings_by_doc(os_)
        got = {(dd, key_stem(t)): n for (dd, t), n in got.items()}
        check("cada evento del engano produjo un hallazgo y NO hay otros (SIEM = oraculo)", set(got) == set(want),
              f"faltan {sorted(set(want) - set(got))[:5]} · sobran {sorted(set(got) - set(want))[:5]}")
        check("un SOLO hallazgo por (evento, regla): sin duplicados", all(n == 1 for n in got.values()), {k: n for k, n in got.items() if n != 1})

        # cero perdidas y cero duplicados de documentos (sobre una instantanea consistente: la VM esta quieta)
        n, n_docs = settle(os_, export_dir)
        evs = export_events(export_dir)
        check("documentos en OpenSearch = lineas exportadas (ni perdidas ni duplicados)", n_docs == len(evs) == n, (n_docs, len(evs)))
        for f in sorted(pathlib.Path(export_dir).glob("events-*.ndjson")):
            r = subprocess.run([sys.executable, str(HERE / "sottrace_schema.py"), "check", str(f), "--view", "host", "--mapped"], capture_output=True, text=True)
            check(f"el archivo exportado EN VIVO ({f.name}) cumple el contrato y el mapping estricto", r.returncode == 0, r.stdout[-300:])

        # el pipeline real == su espejo en Python
        bad = 0
        for i in range(0, len(evs), 200):
            chunk = evs[i:i + 200]
            st, r = os_.call("POST", "/_ingest/pipeline/sotos-ingest/_simulate", {"docs": [{"_source": e} for e in chunk]})
            for e, doc in zip(chunk, r.get("docs", [])):
                src = doc.get("doc", {}).get("_source")
                if src is None: bad += 1; continue
                src.pop("ingested_at", None)
                if json.loads(json.dumps(src, sort_keys=True)) != json.loads(json.dumps(S.os_view(e), sort_keys=True)): bad += 1
        check(f"el pipeline de ingesta (Painless) calcula lo mismo que su espejo en Python ({len(evs)} eventos)", bad == 0, f"{bad} difieren")

        # latencia con el detector a 10 s
        lat10 = stage_latencies(os_, export_dir, "sotos-events")
        report_latency("detector cada 10 s", lat10)
        check("latencia suceso -> hallazgo con el detector a 10 s: max < 25 s (un ciclo + el tramo del shipper)", bool(lat10) and max(r["event_to_finding"] for r in lat10) / 1000 < 25,
              [round(r["event_to_finding"] / 1000, 1) for r in lat10][:10])

        # EFECTIVAMENTE UNA VEZ: reenviar todo no agrega documentos ni hallazgos
        ctl("ship", "--stop", check_rc=False); subprocess.run(["docker", "volume", "rm", f"{siemctl.cenv().get('SOTOS_SIEM_PROJECT', 'sotos-siem')}_shipper-state"], capture_output=True)
        ctl("ship", export_dir); time.sleep(45)
        n, n_docs2 = settle(os_, export_dir)
        time.sleep(25)
        n_f, n_docs_f = settle(os_, export_dir)         # instantanea consistente: el archivo sigue creciendo en reposo (anclas de reloj), asi que se compara contra SU conteo de ahora
        f2 = {(dd, key_stem(t)): n for (dd, t), n in findings_by_doc(os_).items()}
        check("REENVIO COMPLETO (al menos una vez): sin documentos duplicados (documentos = lineas) y sin hallazgos nuevos", n_docs_f == n_f and f2 == got,
              f"documentos {n_docs_f} · lineas {n_f} · hallazgos antes {len(got)} despues {len(f2)}")
        log = subprocess.run(["docker", "logs", "--tail", "400", f"{siemctl.cenv().get('SOTOS_SIEM_PROJECT', 'sotos-siem')}-shipper-1"], capture_output=True, text=True)
        errs = [l for l in (log.stdout + log.stderr).splitlines() if "[error]" in l]
        check("el shipper no registro errores (ni mappings rechazados)", not errs, errs[:2])

        # detector a 60 s (el minimo documentado de Security Analytics)
        if a.iterations_60s > 0:
            ctl("setup", "--interval", "60")
            seen = set(got)
            n0 = len(export_events(export_dir))
            for i in range(a.iterations_60s):
                op("fork-synth", 6); time.sleep(rnd.uniform(5, 18))
            time.sleep(8)
            want2 = expected(export_dir)
            new = {k for k in want2 if k not in seen}
            got2 = wait_findings(os_, len({k[0] for k in want2}), 200)
            got2 = {(dd, key_stem(t)): n for (dd, t), n in got2.items()}
            check("con el detector a 60 s tambien hay un hallazgo por evento nuevo, sin duplicados", new <= set(got2) and all(n == 1 for n in got2.values()),
                  f"faltan {sorted(new - set(got2))[:4]}")
            lat60 = [r for r in stage_latencies(os_, export_dir, "sotos-events") if r["id"] in {k[0] for k in new}]
            report_latency(f"detector cada 60 s ({a.iterations_60s} fases independientes del ciclo)", lat60)
            check("latencia suceso -> hallazgo con el detector a 60 s: max < 75 s (un ciclo + el tramo del shipper)", bool(lat60) and max(r["event_to_finding"] for r in lat60) / 1000 < 75,
                  [round(r["event_to_finding"] / 1000, 1) for r in lat60][:10])
            ctl("setup", "--interval", "10")

        # control NEGATIVO por SSH (al final, ver arriba): una sesion de atacante con 6+ forks REALES y lecturas del senuelo no produce hallazgos de estas reglas
        hs = HoneySession(ssh_port); check("sesion SSH de control", hs.open())
        for c in ("id", "ls /", "cat /etc/passwd", "cat /etc/shadow", "uname -a", "ls /root"): hs.run(c, timeout=30)
        hs.close(); hs = None
        n, n_docs3 = settle(os_, export_dir)
        time.sleep(25)
        evs = export_events(export_dir)
        n_real = sum(1 for e in evs if e["unmapped"]["sot_kind"] == 31 and e["unmapped"].get("synth") is False)
        want3 = expected(export_dir)
        got3 = {(dd, key_stem(t)): nn for (dd, t), nn in findings_by_doc(os_).items()}
        check(f"la sesion SSH ({n_real} forks reales en total) no produjo hallazgos de mas: SIEM = oraculo sobre TODO lo exportado", set(got3) == set(want3) and all(v == 1 for v in got3.values()),
              f"faltan {sorted(set(want3) - set(got3))[:4]} · sobran {sorted(set(got3) - set(want3))[:4]}")
        check("hubo forks REALES (synth=false) que la regla del fantasma tuvo que ignorar", n_real >= 4, n_real)

        # el dashboard en un Chrome real
        if not a.no_dashboard and (shutil.which("google-chrome") or shutil.which("chromium")):
            r = subprocess.run([sys.executable, str(HERE / "siem-dashboard-check.py"), "--expect-rules", "fork fantasma,sondeo", "--expect-instance", inst],
                               capture_output=True, text=True, timeout=300)
            check("el dashboard dibuja instancias, hallazgos por tipo, personalidad y linea de tiempo (Chrome real)", r.returncode == 0, r.stdout[-500:])
    finally:
        for c in (hs, con):
            try:
                if c: c.close()
            except Exception: pass
        d.stop()
        try: os.kill(int(open(os.path.join(state, inst, "qemu.pid")).read()), 9)
        except Exception: pass
        ctl("ship", "--stop", check_rc=False)
        if started_stack: ctl("down", "--purge", check_rc=False)
        time.sleep(1); shutil.rmtree(state, ignore_errors=True)
    print(f"\n=== SIEM (punta a punta): {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
