#!/usr/bin/env python3
"""sotOs · Fase 5 · mispctl: levanta MISP y le importa lo que sotOs extrae de las sesiones de atacante.

  init      crea el estado (credenciales, clave de API, certificado autofirmado) en ~/.local/state/sotos-intel (0600), fuera del repositorio; nada se imprime
  up        levanta MISP (db, redis, modules, core, nginx) y espera a que la API conteste
  status    que esta arriba y la version de MISP
  import    importa un paquete STIX 2.1 (--file) y devuelve el evento
  events    lista los eventos (con --tag, solo los que lo llevan) y sus atributos
  delete    borra un evento (--uuid) y quita el bloqueo automatico que MISP le pone al uuid: sin eso la misma sesion no se puede volver a importar
  down      lo baja (--purge: tambien borra los datos)

Usa PyMISP del entorno aislado (host/intel/env.py).  El certificado es autofirmado y solo se habla con loopback: la verificacion se desactiva a proposito.
"""
import argparse
import json
import os
import pathlib
import secrets
import ssl
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
STATE = pathlib.Path(os.environ.get("SOTOS_INTEL_STATE", pathlib.Path.home() / ".local" / "state" / "sotos-intel"))
ENV_FILE = STATE / "misp.env"
SSL_DIR = STATE / "ssl"
COMPOSE = HERE / "docker-compose.yml"
PORT = int(os.environ.get("SOTOS_INTEL_PORT", "18443"))
URL = f"https://localhost:{PORT}"


def say(m):
    print(m, flush=True)


def alnum(n):
    a = string.ascii_letters + string.digits
    return "".join(secrets.choice(a) for _ in range(n))


def strong(n=24):
    a = string.ascii_letters + string.digits + "-_.!@%^*+"
    while True:
        p = "".join(secrets.choice(a) for _ in range(n))
        if any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p) and any(c in "-_.!@%^*+" for c in p) and p[0].isalpha():
            return p


def read_env():
    env = {}
    if ENV_FILE.exists():
        for l in ENV_FILE.read_text().splitlines():
            if l.strip() and not l.startswith("#") and "=" in l:
                k, v = l.split("=", 1)
                env[k.strip()] = v
    return env


def cmd_init(args=None):
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    env = read_env()
    gen = {"MYSQL_PASSWORD": lambda: alnum(24), "MYSQL_ROOT_PASSWORD": lambda: alnum(24), "REDIS_PASSWORD": lambda: alnum(24), "MISP_ADMIN_PASSWORD": strong,
           "MISP_ADMIN_KEY": lambda: alnum(40), "MISP_ENCRYPTION_KEY": lambda: alnum(32)}
    changed = False
    for k, f in gen.items():
        if k not in env:
            env[k] = f(); changed = True
    env["MISP_BASE_URL"] = URL
    env["SOTOS_INTEL_SSL_DIR"] = str(SSL_DIR)
    if changed or not ENV_FILE.exists():
        fd = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("# GENERADO por mispctl.py init -- credenciales del lab; NO se versionan\n" + "".join(f"{k}={v}\n" for k, v in env.items()))
        say(f"credenciales en {ENV_FILE} (0600); no se imprimen")
    if not (SSL_DIR / "cert.pem").exists():
        SSL_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-subj", "/CN=localhost", "-nodes", "-newkey", "rsa:2048", "-keyout", str(SSL_DIR / "key.pem"), "-out", str(SSL_DIR / "cert.pem"),
                        "-days", "365", "-addext", "subjectAltName = DNS:localhost, IP:127.0.0.1"], check=True, capture_output=True)
        os.chmod(SSL_DIR / "key.pem", 0o644)           # el contenedor de nginx corre como otro usuario y la lee de un montaje de solo lectura; el directorio es 0700 del usuario
        say(f"certificado autofirmado en {SSL_DIR}")
    return 0


def compose(*a, check=True):
    e = dict(os.environ); e.update(read_env())
    return subprocess.run(["docker", "compose", "-f", str(COMPOSE), "--env-file", str(ENV_FILE), *a], env=e, check=check)


def api(method, path, body=None, raw=None, timeout=60, accept="application/json"):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    req = urllib.request.Request(URL + path, data=data, method=method, headers={"Authorization": read_env()["MISP_ADMIN_KEY"], "Accept": accept, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            txt, st = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        txt, st = e.read().decode("utf-8", "replace"), e.code
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
        return 0, {"error": str(e)}
    try:
        return st, json.loads(txt)
    except ValueError:
        return st, {"raw": txt[:400]}


def cmd_up(args):
    cmd_init()
    say("levantando MISP (la primera vez tarda varios minutos: inicializa la base) ...")
    compose("up", "-d")
    end = time.time() + 900
    last = None
    while time.time() < end:
        st, r = api("GET", "/servers/getVersion")
        last = (st, str(r)[:120])
        if st == 200 and "version" in r:
            say(f"MISP arriba · version {r['version']}")
            return 0
        time.sleep(5)
    raise SystemExit(f"FAIL · MISP no contesto en 15 min: {last}")


def cmd_status(args):
    compose("ps", "--all", check=False)
    st, r = api("GET", "/servers/getVersion")
    say(f"MISP {URL} -> {st} {r.get('version') if st == 200 else r}")
    return 0


def pymisp():
    from pymisp import PyMISP
    import warnings
    warnings.filterwarnings("ignore")
    return PyMISP(URL, read_env()["MISP_ADMIN_KEY"], ssl=False)


def attack_ids(bundle_text):
    """Los ids de tecnica de ATT&CK de los attack-pattern del paquete."""
    ids = []
    for o in json.loads(bundle_text)["objects"]:
        if o.get("type") == "attack-pattern":
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack" and r["external_id"] not in ids:
                    ids.append(r["external_id"])
    return ids


def attack_clusters(misp):
    """{id de tecnica: etiqueta de la galaxia nativa `MITRE ATT&CK Techniques` de MISP}.  Los valores de MISP son «Nombre - T1234.567»."""
    import re
    gal = next(g for g in misp.galaxies(pythonify=True) if g.type == "mitre-attack-pattern")
    full = misp.get_galaxy(gal.id, withCluster=True, pythonify=True)
    out = {}
    for c in full.clusters:
        m = re.search(r" - (T\d+(?:\.\d+)?)$", c.value)
        if m:
            out[m.group(1)] = c.tag_name
    return out


def import_stix(text, publish=False):
    """Importa el paquete, lo etiqueta con las tecnicas de la galaxia NATIVA de ATT&CK y devuelve un resumen: {event_id, uuid, atributos, tecnicas etiquetadas, tecnicas sin cluster}."""
    misp = pymisp()
    r = misp.upload_stix(data=text, version="2")
    body = r.json()
    if "Event" not in body:
        # MISP bloquea SOLO el uuid de todo evento que se BORRA, y el uuid de una sesion es determinista (instancia, arranque, conexion): reimportar la misma sesion despues de
        # borrarla da 403 «Blocked by blocklist».  `mispctl.py delete` borra y quita el bloqueo.
        hint = " · el uuid esta en la lista de bloqueo de MISP (se pone solo al borrar un evento): `mispctl.py delete --uuid ...` o quitarlo de event_blocklists" \
            if "blocklist" in json.dumps(body).lower() else ""
        raise RuntimeError(f"MISP rechazo el paquete: HTTP {r.status_code} {json.dumps(body)[:300]}{hint}")
    ev_id = body["Event"]["id"]
    ev = misp.get_event(ev_id, pythonify=True)
    clusters = attack_clusters(misp)
    tagged, missing = [], []
    for t in attack_ids(text):
        if t in clusters:
            misp.tag(ev.uuid, clusters[t]); tagged.append(t)
        else:
            missing.append(t)
    if publish:
        misp.publish(ev.uuid)
    ev = misp.get_event(ev_id, pythonify=True)
    attrs = [(a.type, a.value, bool(a.to_ids)) for a in ev.attributes]
    for o in ev.objects:
        attrs += [(a.type, a.value, bool(a.to_ids)) for a in o.attributes]
    return {"event_id": ev_id, "uuid": ev.uuid, "info": ev.info, "published": bool(ev.published), "attributes": attrs, "objects": [o.name for o in ev.objects],
            "tags": sorted(t.name for t in ev.tags), "techniques_tagged": tagged, "techniques_without_cluster": missing}


def delete_event(misp, event):
    """Borra un evento de MISP Y la entrada que MISP crea sola en su lista de bloqueo («Automatically blocked by deleting event»): sin esto, la misma sesion (mismo uuid determinista)
    ya no se puede volver a importar.  Solo quita la entrada de ESE uuid y solo si la puso el borrado automatico."""
    uuid = event.uuid
    misp.delete_event(event.id)
    for b in misp.event_blocklists(pythonify=True):
        if b.event_uuid == uuid and "Automatically blocked" in (getattr(b, "comment", "") or ""):
            misp.delete_event_blocklist(b.id)


def cmd_delete(args):
    misp = pymisp()
    ev = misp.get_event(args.uuid, pythonify=True)
    if not hasattr(ev, "uuid"):
        raise SystemExit(f"FAIL · no hay un evento {args.uuid}: {ev}")
    delete_event(misp, ev)
    say(f"evento {ev.id} ({ev.uuid}) borrado; su uuid puede volver a importarse")
    return 0


def cmd_import(args):
    r = import_stix(pathlib.Path(args.file).read_text(encoding="utf-8"), publish=args.publish)
    say(json.dumps(r, indent=1, ensure_ascii=False)[:3000])
    return 0


def cmd_events(args):
    misp = pymisp()
    evs = misp.search(controller="events", tags=args.tag or None, pythonify=True)
    for e in evs:
        say(f"evento {e.id} {e.uuid} · {e.info} · {len(e.attributes)} atributos · tags {[t.name for t in e.tags]}")
        for a in e.attributes:
            say(f"   {a.type:14s} {a.value}  {[t.name for t in getattr(a, 'tags', [])]}")
    say(f"{len(evs)} eventos")
    return 0


def cmd_down(args):
    cmd_init()
    compose("down", *(["-v"] if args.purge else []))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    sub.add_parser("up").set_defaults(fn=cmd_up)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    i = sub.add_parser("import"); i.add_argument("--file", required=True); i.add_argument("--publish", action="store_true"); i.set_defaults(fn=cmd_import)
    e = sub.add_parser("events"); e.add_argument("--tag", default=""); e.set_defaults(fn=cmd_events)
    x = sub.add_parser("delete"); x.add_argument("--uuid", required=True); x.set_defaults(fn=cmd_delete)
    d = sub.add_parser("down"); d.add_argument("--purge", action="store_true"); d.set_defaults(fn=cmd_down)
    a = ap.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("import", "events", "delete"):          # los que usan PyMISP corren en el entorno aislado
        import env
        env.reexec_in_env(__file__, sys.argv[1:])
    main()
