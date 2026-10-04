#!/usr/bin/env python3
"""Fase 7 · la PKI del plano de gestion: una CA propia del laboratorio, el certificado del servidor y los certificados de CLIENTE (mTLS) con su rol.

    sothostd-pki.py init    --dir D [--host NOMBRE[:PUERTO] ...]    CA + certificado del servidor + roster vacio
    sothostd-pki.py issue   --dir D --name N --role viewer|operator|admin [--days 90] [--out DIR] [--legacy-p12]
    sothostd-pki.py revoke  --dir D --name N                         saca a N del roster (el daemon lo nota en la PROXIMA peticion)
    sothostd-pki.py list    --dir D
    sothostd-pki.py check   --dir D                                  permisos, vencimientos, la clave de la CA donde no debe

D es el directorio `auth/` del estado del daemon (por omision `~/.local/state/sothostd/auth`).

QUIEN AUTENTICA Y QUIEN AUTORIZA.  El certificado AUTENTICA (la CA lo firmo, no vencio, es de cliente); el ROSTER autoriza: `roster.toml` mapea la huella SHA-256 del certificado a un
nombre y un rol.  El rol NO viaja en el certificado: un certificado valido que no esta en el roster no entra, y revocar es sacar una linea (sin CRL).  Que la CA sola no alcance es a proposito.

LA CLAVE DE LA CA (`ca/ca.key`) no la lee el daemon nunca: solo sirve para emitir.  Esta en el mismo arbol por comodidad de un laboratorio; en cuanto emitas lo que necesitas, muevela
fuera del host (`check` te lo recuerda).  Las claves de los clientes se escriben en `--out` (0600): entregalas por un canal seguro y borralas.

Necesita `openssl` (3.x) en el PATH.  Sin dependencias de Python fuera de la biblioteca estandar.
"""
import argparse, datetime, os, pathlib, re, secrets, shutil, subprocess, sys, tempfile

try:
    import tomllib
except ImportError:                                  # pragma: no cover
    tomllib = None

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
RESERVED = ("local", "unknown")             # con estos nombres firma el propio daemon la auditoria: nadie puede llamarse asi
ROLES = ("viewer", "operator", "admin")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")


def die(msg, code=1):
    print(f"sothostd-pki: {msg}", file=sys.stderr)
    sys.exit(code)


def openssl(*args, input_=None, env=None):
    if shutil.which("openssl") is None:
        die("falta `openssl` en el PATH", 2)
    r = subprocess.run(["openssl", *args], input=input_, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        die(f"openssl {' '.join(args[:3])}… fallo: {r.stderr.strip()[:300]}")
    return r.stdout


def mode(path, m):
    os.chmod(path, m)


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode(path, 0o700)


def fingerprint(cert):
    out = openssl("x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256")
    m = re.search(r"=([0-9A-Fa-f:]{95})", out)
    if not m:
        die("no se pudo leer la huella")
    return "sha256:" + m.group(1).replace(":", "").lower()


def paths(d):
    d = pathlib.Path(d)
    return dict(dir=d, ca_dir=d / "ca", ca_key=d / "ca" / "ca.key", ca_crt=d / "ca.crt", srv_crt=d / "server.crt", srv_key=d / "server.key", roster=d / "roster.toml", issued=d / "issued")


# ───────────────────────────── roster ─────────────────────────────

def load_roster(p):
    if not p["roster"].exists():
        return []
    if tomllib is None:
        die("hace falta Python 3.11+ (tomllib) para leer el roster")
    with open(p["roster"], "rb") as f:
        return tomllib.load(f).get("user", [])


def save_roster(p, users):
    lines = ["# roster del plano de gestion · quien entra y con que rol.  Lo escribe sothostd-pki.py; el daemon lo relee en CADA peticion.", ""]
    for u in users:
        lines += ["[[user]]", f'name = "{u["name"]}"', f'role = "{u["role"]}"', f'fingerprint = "{u["fingerprint"]}"']
        if u.get("disabled"):
            lines.append("disabled = true")
        if u.get("note"):
            lines.append('note = "' + u["note"].replace('"', "'") + '"')
        lines.append("")
    tmp = p["roster"].with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp, p["roster"])
    mode(p["roster"], 0o600)


# ───────────────────────────── comandos ─────────────────────────────

def san_for(hosts):
    dns, ips = {"localhost"}, {"127.0.0.1", "::1"}
    for h in hosts:
        h = h.split(":")[0]
        (ips if re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", h) and (":" in h or h.count(".") == 3) else dns).add(h)
    return ",".join([f"DNS:{x}" for x in sorted(dns)] + [f"IP:{x}" for x in sorted(ips)])


def cmd_init(a):
    p = paths(a.dir)
    if p["ca_crt"].exists() and not a.force:
        die(f"{p['ca_crt']} ya existe (usa --force para REEMPLAZAR la CA: invalida todos los certificados emitidos)")
    for h in a.host:
        if not HOST_RE.match(h):
            die(f"--host {h!r}: nombre[:puerto]")
    private_dir(p["dir"]); private_dir(p["ca_dir"])
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(p["ca_key"]), "-out", str(p["ca_crt"]), "-days", "3650",
            "-subj", "/CN=sotOs lab management CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    mode(p["ca_key"], 0o600); mode(p["ca_crt"], 0o644)
    issue_server(p, a.host, a.days)
    if not p["roster"].exists():
        save_roster(p, [])
    print(f"OK · CA y certificado del servidor en {p['dir']}")
    print(f"     SAN del servidor: {san_for(a.host)}")
    print("     siguiente: sothostd-pki.py issue --dir", p["dir"], "--name TU_NOMBRE --role admin")


def issue_server(p, hosts, days):
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        ext = t / "ext"
        ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san_for(hosts)}\n")
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(p["srv_key"]), "-out", str(t / "s.csr"), "-subj", "/CN=sothostd")
        openssl("x509", "-req", "-in", str(t / "s.csr"), "-CA", str(p["ca_crt"]), "-CAkey", str(p["ca_key"]), "-CAcreateserial", "-CAserial", str(t / "ca.srl"), "-days", str(days),
                "-extfile", str(ext), "-out", str(p["srv_crt"]))
    mode(p["srv_key"], 0o600); mode(p["srv_crt"], 0o644)


def cmd_rotate_server(a):
    p = paths(a.dir)
    if not p["ca_key"].exists():
        die("no esta la clave de la CA (¿la moviste fuera del host? traela para emitir)")
    issue_server(p, a.host, a.days)
    print("OK · certificado del servidor reemplazado (reinicia el daemon)")


def cmd_issue(a):
    p = paths(a.dir)
    if not NAME_RE.match(a.name) or a.name in RESERVED:
        die(f"--name: [a-z0-9][a-z0-9._-]{{0,31}}, y no {' ni '.join(RESERVED)} (son los actores del propio daemon en la auditoria)")
    if a.role not in ROLES:
        die(f"--role: {'|'.join(ROLES)}")
    if not p["ca_key"].exists():
        die("no esta la clave de la CA (¿la moviste fuera del host? traela para emitir)")
    users = load_roster(p)
    if any(u["name"] == a.name for u in users):
        die(f"{a.name!r} ya esta en el roster (revocalo primero, o usa otro nombre)")
    out = pathlib.Path(a.out) if a.out else p["issued"] / a.name
    private_dir(p["dir"])
    if not a.out:
        private_dir(p["issued"])                       # los padres de `mkdir(parents=True)` nacen con el umask: la carpeta de claves privadas, 0700 explicito
    private_dir(out)
    key, crt, p12 = out / "client.key", out / "client.crt", out / "client.p12"
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        ext = t / "ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out", str(t / "c.csr"), "-subj", f"/CN={a.name}/O=sotOs lab")
        mode(key, 0o600)
        openssl("x509", "-req", "-in", str(t / "c.csr"), "-CA", str(p["ca_crt"]), "-CAkey", str(p["ca_key"]), "-CAcreateserial", "-CAserial", str(t / "ca.srl"), "-days", str(a.days),
                "-extfile", str(ext), "-out", str(crt))
    mode(crt, 0o644)
    pw = secrets.token_urlsafe(12)
    # la contrasena del .p12 por el ENTORNO del proceso hijo, no por la linea de comandos (que cualquier usuario del host ve en `ps` mientras openssl corre)
    args = ["pkcs12", "-export", "-inkey", str(key), "-in", str(crt), "-certfile", str(p["ca_crt"]), "-name", a.name, "-out", str(p12), "-passout", "env:SOTHOSTD_P12_PASS"]
    if a.legacy_p12:
        args.append("-legacy")
    openssl(*args, env={**os.environ, "SOTHOSTD_P12_PASS": pw})
    mode(p12, 0o600)
    fp = fingerprint(crt)
    users.append({"name": a.name, "role": a.role, "fingerprint": fp, "note": f"emitido {datetime.date.today().isoformat()} por {a.days} dias"})
    save_roster(p, users)
    print(f"OK · {a.name} ({a.role}) · {fp}")
    print(f"     {crt}  {key}  (para curl/Python)")
    print(f"     {p12}  contrasena del .p12: {pw}   (para importar en el navegador; se muestra UNA vez)")
    print("     entregalo por un canal seguro y BORRA la clave privada de este host")


def cmd_revoke(a):
    p = paths(a.dir)
    users = load_roster(p)
    keep = [u for u in users if u["name"] != a.name]
    if len(keep) == len(users):
        die(f"{a.name!r} no esta en el roster")
    save_roster(p, keep)
    print(f"OK · {a.name} fuera del roster.  Sus CONEXIONES abiertas dejan de servir en la proxima peticion; el certificado sigue siendo valido ante la CA pero ya no entra.")


def cmd_list(a):
    p = paths(a.dir)
    for u in load_roster(p):
        print(f'{u["name"]:<20} {u["role"]:<9} {u["fingerprint"]}{"  (deshabilitado)" if u.get("disabled") else ""}')


def days_left(cert):
    out = openssl("x509", "-in", str(cert), "-noout", "-enddate")
    end = datetime.datetime.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
    return (end.replace(tzinfo=datetime.timezone.utc) - datetime.datetime.now(datetime.timezone.utc)).days


def cmd_check(a):
    p = paths(a.dir)
    bad = 0

    def warn(m):
        nonlocal bad
        bad += 1
        print("ATENCION · " + m)
    for f, want in ((p["srv_key"], 0o600), (p["roster"], 0o600), (p["ca_key"], 0o600)):
        if f.exists() and (f.stat().st_mode & 0o777) != want:
            warn(f"{f}: permisos {oct(f.stat().st_mode & 0o777)} (deben ser {oct(want)})")
    for d in (p["dir"], p["ca_dir"]):
        if d.exists() and (d.stat().st_mode & 0o077):
            warn(f"{d}: permisos {oct(d.stat().st_mode & 0o777)} (deben ser 0o700)")
    if p["ca_key"].exists():
        warn(f"la clave de la CA ({p['ca_key']}) esta en este host: muevela fuera cuando termines de emitir")
    for c in (p["ca_crt"], p["srv_crt"]):
        if c.exists():
            n = days_left(c)
            if n < 30:
                warn(f"{c.name} vence en {n} dias")
    print("OK · sin observaciones" if not bad else f"{bad} observaciones")
    return 0 if not bad else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name in ("init", "issue", "revoke", "list", "check", "rotate-server"):
        s = sp.add_parser(name)
        s.add_argument("--dir", default=os.path.expanduser("~/.local/state/sothostd/auth"))
        if name in ("init", "rotate-server"):
            s.add_argument("--host", action="append", default=[], help="nombre o IP extra para el SAN del servidor (p. ej. un tunel: --host localhost:9000)")
            s.add_argument("--days", type=int, default=825)
        if name == "init":
            s.add_argument("--force", action="store_true")
        if name == "issue":
            s.add_argument("--name", required=True); s.add_argument("--role", required=True); s.add_argument("--days", type=int, default=90)
            s.add_argument("--out"); s.add_argument("--legacy-p12", action="store_true")
        if name == "revoke":
            s.add_argument("--name", required=True)
    a = ap.parse_args()
    rc = {"init": cmd_init, "issue": cmd_issue, "revoke": cmd_revoke, "list": cmd_list, "check": cmd_check, "rotate-server": cmd_rotate_server}[a.cmd](a)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
