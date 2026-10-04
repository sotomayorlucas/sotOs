#!/usr/bin/env python3
"""sotOs · Fase 4 · siemctl: levanta el SIEM del lab (OpenSearch + Dashboards + Security Analytics) y le carga lo de sotOs.

Solo biblioteca estandar.  Las credenciales se GENERAN la primera vez (`init`) en <estado>/siem.env (0600), fuera del repositorio, y nunca se imprimen.

  init      crea el directorio de estado y las credenciales (idempotente)
  up        levanta OpenSearch, endurece los usuarios de demostracion, levanta Dashboards
  setup     carga el pipeline, la plantilla de indice, el tipo de log, las reglas Sigma, los alias de campos, el detector y el dashboard (idempotente)
  reset     borra lo de sotOs en OpenSearch (detectores, reglas, indice): para repetir `setup` desde cero
  findings  los hallazgos del detector (--wait N espera hasta N segundos a que haya alguno)
  ship      levanta el shipper (Fluent Bit) apuntando al directorio de exportacion de una instancia de sothostd
  status    que esta arriba
  down      lo baja (--purge: tambien borra los datos)
  api       una llamada cruda a la API (para explorar): siemctl.py api GET /_cluster/health
"""
import argparse
import base64
import json
import os
import pathlib
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
STATE = pathlib.Path(os.environ.get("SOTOS_SIEM_STATE", pathlib.Path.home() / ".local" / "state" / "sotos-siem"))
ENV_FILE = STATE / "siem.env"
COMPOSE = HERE / "docker-compose.yml"
# Sin comillas ni `$`, `#`, `\`, espacios: el valor viaja por un archivo de entorno de compose, por la entorno de un contenedor y por un healthcheck de shell.
PW_SPECIAL = "-_.!@%^*+"


def say(msg):
    print(msg, flush=True)


def new_password():
    """24 caracteres con las cuatro clases, que es lo que exige el chequeo de fortaleza de OpenSearch para la contraseña inicial de admin."""
    import string
    alphabet = string.ascii_letters + string.digits + PW_SPECIAL
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(24))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p)
                and any(c in PW_SPECIAL for c in p) and p[0].isalpha()):
            return p


def read_env():
    env = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v
    return env


def cmd_init(args):
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    env = read_env()
    want = {"OPENSEARCH_INITIAL_ADMIN_PASSWORD": None, "SOTOS_SIEM_SHIPPER_PASSWORD": None, "SOTOS_SIEM_KIBANASERVER_PASSWORD": None}
    changed = False
    for k in want:
        if k not in env:
            env[k] = new_password()
            changed = True
    for k in ("SOTOS_SIEM_PROJECT", "SOTOS_SIEM_OS_PORT", "SOTOS_SIEM_DASH_PORT"):
        if k in os.environ and env.get(k) != os.environ[k]:
            env[k] = os.environ[k]
            changed = True
    if changed or not ENV_FILE.exists():
        body = "# GENERADO por siemctl.py init -- credenciales del lab; NO se versionan\n" + "".join(f"{k}={v}\n" for k, v in env.items())
        fd = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(body)
        say(f"credenciales en {ENV_FILE} (0600); no se imprimen")
    else:
        say(f"credenciales ya existentes en {ENV_FILE}")
    return 0


def cenv():
    """Entorno para compose: el archivo de estado + lo que el llamador haya fijado."""
    e = dict(os.environ)
    e.update(read_env())
    for k in ("SOTOS_SIEM_PROJECT", "SOTOS_SIEM_OS_PORT", "SOTOS_SIEM_DASH_PORT", "SOTOS_SIEM_EXPORT_DIR"):
        if k in os.environ:
            e[k] = os.environ[k]
    return e


def compose(*a, check=True, capture=False, profiles=()):
    cmd = ["docker", "compose", "-f", str(COMPOSE), "--env-file", str(ENV_FILE)]
    for p in profiles:
        cmd += ["--profile", p]
    cmd += list(a)
    r = subprocess.run(cmd, env=cenv(), check=check, capture_output=capture, text=True)
    return r


def os_port():
    return int(cenv().get("SOTOS_SIEM_OS_PORT", "19200"))


def dash_port():
    return int(cenv().get("SOTOS_SIEM_DASH_PORT", "15601"))


class Http:
    """Cliente minimo.  El certificado es el de demostracion, autofirmado, y SOLO se habla con loopback: la verificacion se desactiva a proposito y se niega
    a hablar con cualquier otro host (un despliegue separado usa la CA propia: Fase 7)."""

    def __init__(self, port, user, password, scheme="https"):
        self.base = f"{scheme}://127.0.0.1:{port}"
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def call(self, method, path, body=None, raw=None, headers=None, timeout=60):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        h = {"Authorization": self.auth, "Content-Type": "application/json", "osd-xsrf": "true"}
        if headers:
            h.update(headers)
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as r:
                txt = r.read().decode("utf-8", "replace")
                st = r.status
        except urllib.error.HTTPError as e:
            txt, st = e.read().decode("utf-8", "replace"), e.code
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            return 0, {"error": str(e)}
        try:
            return st, json.loads(txt)
        except ValueError:
            return st, {"raw": txt}


def admin():
    return Http(os_port(), "admin", read_env()["OPENSEARCH_INITIAL_ADMIN_PASSWORD"])


def wait_for(fn, what, timeout=240, step=3):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 - un arranque lento no es un error todavia
            last = e
        time.sleep(step)
    raise SystemExit(f"FAIL · se agoto la espera de: {what} ({last})")


def cmd_up(args):
    cmd_init(args)
    say("levantando OpenSearch ...")
    compose("up", "-d", "opensearch")
    a = admin()
    wait_for(lambda: a.call("GET", "/_cluster/health")[0] == 200, "OpenSearch responde")
    st, h = a.call("GET", "/_cluster/health")
    say(f"OpenSearch arriba · cluster {h.get('status')}")
    rotated = rotate_kibanaserver(a)
    harden(a)
    if getattr(args, "no_dashboards", False):
        return 0
    say("levantando Dashboards ...")
    compose("up", "-d", *(["--force-recreate"] if rotated else []), "dashboards")      # si la contraseña cambio con Dashboards ya corriendo, hay que recrearlo para que lea la nueva
    dash = Http(dash_port(), "admin", read_env()["OPENSEARCH_INITIAL_ADMIN_PASSWORD"], scheme="http")
    wait_for(lambda: dash.call("GET", "/api/status")[0] == 200, "Dashboards responde", timeout=300)
    say("Dashboards arriba")
    return 0


SECADMIN = ("cd /usr/share/opensearch/plugins/opensearch-security/tools && ./securityadmin.sh -icl -nhnv "
            "-cacert /usr/share/opensearch/config/root-ca.pem -cert /usr/share/opensearch/config/kirk.pem -key /usr/share/opensearch/config/kirk-key.pem")


def container_id():
    r = compose("ps", "-q", "opensearch", capture=True)
    cid = r.stdout.strip()
    if not cid:
        raise SystemExit("FAIL · no encuentro el contenedor de OpenSearch")
    return cid


def rotate_kibanaserver(a):
    """`kibanaserver` (el usuario con el que Dashboards habla con OpenSearch) viene en la configuracion de demostracion con la contraseña `kibanaserver` y como usuario RESERVADO: la API de
    seguridad se niega a cambiarlo (403).  Y como el SIEM escucha en el loopback del host, que el atacante del senuelo alcanza por 10.0.2.2, esa contraseña es una puerta (Fase 7).
    Se cambia por la que SALE de `siem.env` con `securityadmin.sh`, que escribe el indice de seguridad directo (no pasa por la API).  Un `securityadmin -r` (recuperar la configuracion actual)
    devuelve archivos VACIOS en 3.9 (probado), asi que se arma un `internal_users.yml` MINIMO con los dos usuarios que hacen falta, `admin` (su bloque, con su hash, sale del archivo de la
    configuracion del contenedor) y `kibanaserver` (con el hash nuevo), y se carga SOLO `internal_users`.  Efecto buscado: tampoco resucitan los usuarios de demostracion que `harden` borro
    (`harden` corre despues y vuelve a crear al shipper).  La contraseña viaja al contenedor por un archivo de entorno 0600, no por la linea de comandos.
    Idempotente: si el login con la contraseña nueva ya anda, no hace nada.  Devuelve True si la cambio."""
    import re, tempfile
    pw = read_env()["SOTOS_SIEM_KIBANASERVER_PASSWORD"]
    if Http(os_port(), "kibanaserver", pw).call("GET", "/_plugins/_security/authinfo")[0] == 200:
        say("kibanaserver: la contraseña generada ya esta en uso")
        return False
    cid = container_id()
    envf = STATE / "kibanaserver.env"
    fd = os.open(envf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"KPW={pw}\n")
    def dex(script):
        return subprocess.run(["docker", "exec", "--env-file", str(envf), cid, "bash", "-c", script], capture_output=True, text=True)
    try:
        h = dex('cd /usr/share/opensearch/plugins/opensearch-security/tools && ./hash.sh -p "$KPW"')
        hashes = [l.strip() for l in h.stdout.splitlines() if re.fullmatch(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}", l.strip())]
        if h.returncode != 0 or not hashes:
            raise SystemExit(f"FAIL · hash.sh no devolvio un hash bcrypt: {h.stderr[-300:]}")
        cur = subprocess.run(["docker", "exec", cid, "cat", "/usr/share/opensearch/config/opensearch-security/internal_users.yml"], capture_output=True, text=True).stdout
        def block(name):
            m = re.search(rf"(?m)^{name}:\n(?:[ \t]+.*\n)+", cur)
            if not m:
                raise SystemExit(f"FAIL · no encuentro el bloque de {name} en internal_users.yml del contenedor")
            return m.group(0)
        admin_b = block("admin")
        kib_b, n = re.subn(r'(?m)^([ \t]+hash:\s*)"[^"]*"', lambda m: m.group(1) + '"' + hashes[-1] + '"', block("kibanaserver"), count=1)
        if n != 1:
            raise SystemExit("FAIL · el bloque de kibanaserver no tiene `hash:`")
        doc = '_meta:\n  type: "internalusers"\n  config_version: 2\n' + admin_b + kib_b
        with tempfile.TemporaryDirectory() as t:
            fp = pathlib.Path(t) / "internal_users.yml"
            fp.write_text(doc)
            subprocess.run(["docker", "cp", str(fp), f"{cid}:/tmp/internal_users.sotos.yml"], check=True, capture_output=True)
        r = dex(f"{SECADMIN} -f /tmp/internal_users.sotos.yml -t internalusers 2>&1 | tail -6")
        if "Done with success" not in r.stdout and "SUCC" not in r.stdout.upper():
            raise SystemExit(f"FAIL · securityadmin no cargo internal_users: {r.stdout[-600:]}")
    finally:
        try:
            envf.unlink()
        except OSError:
            pass
    wait_for(lambda: Http(os_port(), "kibanaserver", pw).call("GET", "/_plugins/_security/authinfo")[0] == 200, "kibanaserver entra con la contraseña generada", timeout=60)
    st, _ = Http(os_port(), "kibanaserver", "kibanaserver").call("GET", "/_plugins/_security/authinfo")
    if st == 200:
        raise SystemExit("FAIL · la contraseña de demostracion de kibanaserver SIGUE funcionando")
    st, _ = admin().call("GET", "/_cluster/health")
    if st != 200:
        raise SystemExit(f"FAIL · tras la rotacion `admin` ya no entra ({st})")
    say("kibanaserver: contraseña de demostracion reemplazada por la generada (la de demostracion ya no entra; `admin` sigue)")
    return True


DEMO_USERS_TO_DROP = ("logstash", "snapshotrestore", "kibanaro", "readall", "anomalyadmin")


def harden(a):
    """La configuracion de demostracion de OpenSearch trae usuarios con contraseñas CONOCIDAS.  Se borran los que no son reservados y no hacen falta;
    `admin` ya tiene la contraseña generada; `kibanaserver` es reservado (403 por la API) y se rota aparte con securityadmin (`rotate_kibanaserver`, Fase 7).
    Y se crea el usuario del shipper con el MINIMO privilegio: solo escribir en `sotos-events*`."""
    for u in DEMO_USERS_TO_DROP:
        st, r = a.call("DELETE", f"/_plugins/_security/api/internalusers/{u}")
        if st not in (200, 404):
            raise SystemExit(f"FAIL · no pude borrar el usuario de demostracion {u}: {st} {r}")
    st, r = a.call("PUT", "/_plugins/_security/api/roles/sotos_shipper", {
        "cluster_permissions": ["cluster_monitor", "indices:data/write/bulk"],
        "index_permissions": [{"index_patterns": ["sotos-events*"],
                               "allowed_actions": ["indices:data/write/*", "indices:admin/mapping/put", "indices:monitor/*", "create_index"]}]})
    assert st in (200, 201), (st, r)
    st, r = a.call("PUT", "/_plugins/_security/api/internalusers/sotos-shipper", {
        "password": read_env()["SOTOS_SIEM_SHIPPER_PASSWORD"], "description": "shipper de sotOs (Fluent Bit): solo escribe sotos-events*"})
    assert st in (200, 201), (st, r)
    st, r = a.call("PUT", "/_plugins/_security/api/rolesmapping/sotos_shipper", {"users": ["sotos-shipper"]})
    assert st in (200, 201), (st, r)
    say(f"endurecido: borrados los usuarios de demostracion no reservados · creado sotos-shipper (solo escribe sotos-events*)")


# ── setup ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

INDEX = "sotos-events"
LOGTYPE = "sotos"
DETECTOR = "sotos-deception"
RULES_DIR = HERE / "rules"
SA = "/_plugins/_security_analytics"


def load_json(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def ok(st, r, what, accept=(200, 201)):
    if st not in accept:
        raise SystemExit(f"FAIL · {what}: HTTP {st} {json.dumps(r)[:400]}")
    return r


def rule_title(text):
    import re
    m = re.search(r"(?m)^title:\s*(.+?)\s*$", text)
    if not m:
        raise SystemExit("FAIL · una regla sin `title`")
    return m.group(1).strip("'\"")


def rule_category(text):
    """El tipo de log de Security Analytics al que va una regla: `network` si su logsource lo dice, si no el propio (`sotos`)."""
    import re
    return "network" if re.search(r"(?m)^\s+category:\s*network\s*$", text) else LOGTYPE


def upsert_rule(a, text, category, known=None):
    """Crea la regla o, si ya existe una con ese TITULO en el tipo de log propio, la actualiza.  Devuelve (id de Security Analytics, verbo)."""
    title = rule_title(text)
    if known is None:
        st, r = a.call("POST", f"{SA}/rules/_search?pre_packaged=false",
                       {"size": 200, "query": {"nested": {"path": "rule", "query": {"bool": {"must": [{"match": {"rule.category": category}}]}}}}})
        known = {h["_source"]["title"]: h["_id"] for h in r.get("hits", {}).get("hits", [])} if st == 200 else {}
    if title in known:
        ok(*a.call("PUT", f"{SA}/rules/{known[title]}?category={category}&forced=true", raw=text.encode(), headers={"Content-Type": "application/json"}), f"actualizar la regla {title}")
        return known[title], "actualizada"
    r = ok(*a.call("POST", f"{SA}/rules?category={category}", raw=text.encode(), headers={"Content-Type": "application/json"}), f"crear la regla {title}")
    return r["_id"], "creada"


def own_rules(a):
    """Las reglas propias de SA (no las 22 000 empaquetadas) del tipo de log de sotOs: {titulo: id}."""
    st, r = a.call("POST", f"{SA}/rules/_search?pre_packaged=false",
                   {"size": 200, "query": {"nested": {"path": "rule", "query": {"bool": {"must": [{"match": {"rule.category": LOGTYPE}}]}}}}})
    ok(st, r, "buscar las reglas propias")
    return {h["_source"]["title"]: h["_id"] for h in r.get("hits", {}).get("hits", [])}


def find_detectors(a):
    """Todos los detectores de sotOs: [(id, fuente)].  Se filtra en Python: el documento guarda `name` en la raiz y una consulta por `detector.name` no encuentra
    nada (un `setup` que no encuentra su detector crea otro cada vez, y cada detector sobre el mismo indice produce SUS PROPIOS hallazgos: salian multiplicados)."""
    st, r = a.call("POST", f"{SA}/detectors/_search", {"size": 100, "query": {"match_all": {}}})
    if st != 200:
        return []
    return [(h["_id"], h["_source"]) for h in r.get("hits", {}).get("hits", []) if h["_source"].get("name") == DETECTOR]


def find_detector(a):
    found = find_detectors(a)
    return found[0] if found else (None, None)


def cmd_setup(args):
    a = admin()
    wait_for(lambda: a.call("GET", "/_cluster/health")[0] == 200, "OpenSearch responde", timeout=120)
    # 1 · pipeline y plantilla (los dos SALEN del contrato: tools/sottrace_schema.py)
    ok(*a.call("PUT", "/_ingest/pipeline/sotos-ingest", load_json("ingest-pipeline.json")), "pipeline de ingesta")
    tpl = load_json("index-template.json")
    ok(*a.call("PUT", "/_index_template/sotos-events", tpl), "plantilla de indice")
    # 2 · el indice: si no existe nace con la plantilla; si existe se le AGREGAN los campos que le falten (aditivo; un tipo que cambia exige --recreate-index)
    st = a.call("GET", f"/{INDEX}/_mapping")[0]                  # 200 si el indice existe, 404 si no
    if args.recreate_index and st == 200:
        ok(*a.call("DELETE", f"/{INDEX}"), "borrar el indice")
        st = 404
    if st == 404:
        ok(*a.call("PUT", f"/{INDEX}"), "crear el indice")
        say(f"indice {INDEX} creado desde la plantilla")
    else:
        st2, r2 = a.call("PUT", f"/{INDEX}/_mapping", tpl["template"]["mappings"])
        if st2 != 200:
            raise SystemExit(f"FAIL · el mapping del indice existente no admite el de la plantilla ({st2}: {json.dumps(r2)[:300]}); usar `setup --recreate-index`")
        say(f"indice {INDEX} existente: mapping al dia")
    # 3 · el tipo de log propio
    st, r = a.call("POST", f"{SA}/logtype/_search", {"size": 100, "query": {"match_all": {}}})
    ok(st, r, "buscar tipos de log")
    if not any(h["_source"].get("name") == LOGTYPE for h in r["hits"]["hits"]):
        ok(*a.call("POST", f"{SA}/logtype", {"name": LOGTYPE, "description": "sottrace (sotOs): telemetria causal del engaño, OCSF 1.3.0", "source": "Custom"}),
           "crear el tipo de log")
        say(f"tipo de log «{LOGTYPE}» creado")
    # 4 · las reglas Sigma del repositorio (y las extra, p. ej. las GENERADAS por la Fase 5)
    have = own_rules(a)
    ids = []
    sources = [(RULES_DIR, "sotos")]
    if args.extra_rules:
        sources.append((pathlib.Path(args.extra_rules), None))
    wanted_titles = set()
    for d, forced_cat in sources:
        for f in sorted(d.glob("*.yml")):
            text = f.read_text(encoding="utf-8")
            title = rule_title(text)
            cat = forced_cat or rule_category(text)
            wanted_titles.add(title)
            rid, verb = upsert_rule(a, text, cat, have if cat == LOGTYPE else None)
            say(f"regla {verb}: {f.name} ({cat})")
            if cat == LOGTYPE:
                ids.append(rid)
    huerfanas = sorted(set(have) - wanted_titles)
    if huerfanas:
        say(f"AVISO · reglas en OpenSearch que ya no estan en el repositorio (no se borran): {huerfanas}")
    # 5 · el detector (se actualiza SIEMPRE: SA compila cada regla a una consulta al crear/actualizar el detector, asi que una regla cambiada no rige hasta entonces)
    extra = find_detectors(a)[1:]
    for xid, _ in extra:                       # un detector de mas = hallazgos duplicados
        ok(*a.call("DELETE", f"{SA}/detectors/{xid}", timeout=180), "borrar un detector duplicado")
        say(f"detector duplicado borrado ({xid})")
    did, cur = find_detector(a)
    body = {"name": DETECTOR, "detector_type": LOGTYPE, "enabled": True, "type": "detector",
            "schedule": {"period": {"interval": args.interval, "unit": "SECONDS"}},
            "inputs": [{"detector_input": {"description": "reglas propias de sotOs sobre el telemetria de sottrace", "indices": [INDEX],
                                           "custom_rules": [{"id": i} for i in ids], "pre_packaged_rules": []}}],
            # UN SOLO disparador: con dos, Security Analytics produce cada hallazgo DOS veces -- aunque el segundo no coincida con ninguna regla (medido con 4 eventos:
            # 8 hallazgos con dos disparadores, 4 con uno).  La severidad del hallazgo es la `level` de la regla (etiqueta high/medium/...), no la del disparador.
            "triggers": [{"name": "sotos-all", "severity": "1", "types": [LOGTYPE], "ids": [], "sev_levels": ["informational", "low", "medium", "high", "critical"], "tags": [], "actions": []}]}
    if did:
        ok(*a.call("PUT", f"{SA}/detectors/{did}", body, timeout=180), "actualizar el detector")
        say(f"detector actualizado ({did}) · cada {args.interval} s · {len(ids)} reglas")
    else:
        r = ok(*a.call("POST", f"{SA}/detectors", body, timeout=180), "crear el detector")
        say(f"detector creado ({r['_id']}) · cada {args.interval} s · {len(ids)} reglas")
    # 6 · el dashboard (como codigo: dashboards.py)
    if not args.no_dashboard:
        import_dashboards()
    return 0


def import_dashboards():
    sys.path.insert(0, str(HERE))
    import dashboards
    d = Http(dash_port(), "admin", read_env()["OPENSEARCH_INITIAL_ADMIN_PASSWORD"], scheme="http")
    wait_for(lambda: d.call("GET", "/api/status")[0] == 200, "Dashboards responde", timeout=300)
    sys.path.insert(0, str(HERE.parent.parent / "tools"))
    import sottrace_schema
    objects = dashboards.build_objects(sottrace_schema.opensearch_mappings())
    for o in objects:
        st, r = d.call("POST", f"/api/saved_objects/{o['type']}/{o['id']}?overwrite=true", {"attributes": o["attributes"], "references": o["references"]})
        ok(st, r, f"importar {o['type']} {o['id']}")
    say(f"dashboard importado: {len(objects)} objetos · http://127.0.0.1:{dash_port()}/app/dashboards#/view/sotos-dashboard")


def cmd_reset(args):
    a = admin()
    for did, _ in find_detectors(a):
        ok(*a.call("DELETE", f"{SA}/detectors/{did}", timeout=180), "borrar el detector")
        say(f"detector borrado ({did})")
    for title, rid in own_rules(a).items():
        ok(*a.call("DELETE", f"{SA}/rules/{rid}?forced=true"), f"borrar la regla {title}")
        say(f"regla borrada: {title}")
    st, _ = a.call("DELETE", f"/{INDEX}")
    say(f"indice {INDEX} borrado" if st == 200 else f"indice {INDEX}: no estaba")
    # los hallazgos y las alertas de un detector borrado quedan en sus indices del plugin y ensuciarian cualquier vista de «hallazgos por tipo»
    for pat in (f".opensearch-sap-{LOGTYPE}-findings-*", f".opensearch-sap-{LOGTYPE}-alerts-*", f".opensearch-sap-{LOGTYPE}-alerts"):
        st, r = a.call("DELETE", f"/{pat}?expand_wildcards=all")
        if st == 200:
            say(f"purgado {pat}")
    return 0


def get_findings(a):
    st, r = a.call("GET", f"{SA}/findings/_search?detectorType={LOGTYPE}&size=500&sortOrder=asc")
    return r.get("findings", []) if st == 200 else []


def cmd_findings(args):
    a = admin()
    end = time.time() + args.wait
    f = get_findings(a)
    while not f and time.time() < end:
        time.sleep(2)
        f = get_findings(a)
    for x in f:
        q = x["queries"][0]
        print(f"{x['timestamp']}  {', '.join(x['related_doc_ids'])}  {q['name']}  [{', '.join(q['tags'][:1])}]")
    print(f"{len(f)} hallazgos")
    return 0


def cmd_ship(args):
    """Levanta (o baja, con --stop) el shipper apuntando al directorio de exportacion de una instancia de sothostd."""
    cmd_init(args)
    if args.stop:
        compose("rm", "-sf", "shipper", profiles=("ship",))
        say("shipper detenido")
        return 0
    export = pathlib.Path(args.export_dir).resolve()
    if not export.is_dir():
        raise SystemExit(f"FAIL · {export} no es un directorio (es export/ de la instancia: ~/.local/state/sothostd/<instancia>/export)")
    os.environ["SOTOS_SIEM_EXPORT_DIR"] = str(export)
    compose("up", "-d", "--force-recreate", "shipper", profiles=("ship",))
    say(f"shipper leyendo {export}/events-*.ndjson -> {INDEX}")
    return 0


def cmd_down(args):
    cmd_init(args)
    compose("--profile", "ship", "down", *(["-v"] if args.purge else []))
    return 0


def cmd_status(args):
    ENV_FILE.exists() or cmd_init(args)
    r = compose("ps", "--all", check=False, capture=True, profiles=("ship",))
    say(r.stdout.strip() or "(nada arriba)")
    a = admin()
    st, h = a.call("GET", "/_cluster/health")
    say(f"OpenSearch :{os_port()} -> {st} {h.get('status') if st == 200 else h}")
    return 0


def cmd_api(args):
    a = admin()
    body = json.loads(args.body) if args.body else None
    st, out = a.call(args.method.upper(), args.path, body)
    print(st)
    print(json.dumps(out, indent=1, ensure_ascii=False)[: args.max])
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    up = sub.add_parser("up"); up.add_argument("--no-dashboards", action="store_true", help="solo OpenSearch (ahorra ~1,5 GB; los gates que no miran el dashboard)"); up.set_defaults(fn=cmd_up)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    st_ = sub.add_parser("setup"); st_.add_argument("--interval", type=int, default=10, help="cada cuantos segundos corre el detector (el minimo documentado de Security Analytics es 1 minuto; el plugin acepta segundos)")
    st_.add_argument("--recreate-index", action="store_true"); st_.add_argument("--no-dashboard", action="store_true")
    st_.add_argument("--extra-rules", default="", help="directorio con reglas Sigma ADICIONALES (las generadas por host/intel/sigmagen.py); las de logsource `network` se cargan en ese tipo de log")
    st_.set_defaults(fn=cmd_setup)
    sub.add_parser("reset").set_defaults(fn=cmd_reset)
    sh = sub.add_parser("ship"); sh.add_argument("export_dir", nargs="?", default="."); sh.add_argument("--stop", action="store_true"); sh.set_defaults(fn=cmd_ship)
    fi = sub.add_parser("findings"); fi.add_argument("--wait", type=int, default=0); fi.set_defaults(fn=cmd_findings)
    d = sub.add_parser("down"); d.add_argument("--purge", action="store_true"); d.set_defaults(fn=cmd_down)
    p = sub.add_parser("api"); p.add_argument("method"); p.add_argument("path"); p.add_argument("body", nargs="?")
    p.add_argument("--max", type=int, default=6000); p.set_defaults(fn=cmd_api)
    args = ap.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
