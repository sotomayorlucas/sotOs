#!/usr/bin/env python3
"""Fase 7 · secretos fuera del repositorio.  Escanea lo VERSIONADO y lo por versionar (git ls-files --cached --others --exclude-standard) y los almacenes de secretos locales; falla si aparece un secreto que no este justificado.

    tools/secrets-gate.py [--repo DIR] [--no-local] [--selftest]

QUE BUSCA (cada regla tiene un nombre, y la auto-prueba planta un caso de cada una para comprobar que la cazaria):
  private-key       un bloque `-----BEGIN ... PRIVATE KEY-----`
  token             claves de nube y tokens con formato propio (AWS, GitHub, Slack, Google, JWT)
  assign            `password|secret|api_key|token|credential = "<literal de 8+ caracteres>"` (sin placeholder: `<...>`, `${...}`, `$(...)`, `changeme`, `example`)
  secret-file       un archivo que por su NOMBRE no deberia versionarse (.p12 .pfx .pem .key, .env, id_rsa, ca.key, siem.env, ...)
  known-default     un literal que ya se sabe que es una credencial por omision (`sotdeception`, `kibanaserver`, ...): para que NO SE EXTIENDA a archivos nuevos sin una decision.

Y LOS ALMACENES LOCALES (`~/.local/state/sotos-siem`, `sotos-intel`, `sothostd/auth`): sus archivos 0600 y sus directorios 0700, y NINGUNO dentro de un arbol git.

LA LISTA DE EXCEPCIONES (`tools/secrets-allowlist.txt`) existe para lo que es secreto A PROPOSITO o por omision documentada (credenciales del SENUELO: un honeytoken es un cebo, no un secreto).
Una linea:   REGLA :: regex-de-ruta :: texto-que-debe-aparecer-en-la-linea (o `*`) :: JUSTIFICACION (obligatoria)
Una excepcion sin justificacion, o que ya no coincide con nada (esta vieja), es un error: la lista no puede pudrirse.
"""
import argparse, os, re, stat, subprocess, sys, tempfile, shutil, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
# lo vendorizado de terceros trae sus propias claves de prueba: no es nuestro y no se escanea
SKIP_DIRS = ("external/", "patches/", "sotkernel/vendor/", "vendor/", "host/sothostd/web/vendor/", "host/intel/attack.lock", "host/siem/zircolite.lock")
MAX_BYTES = 2_000_000

PLACEHOLDER = re.compile(r"<[^>]*>|\$\{|\$\(|changeme|example|placeholder|xxxx|\.\.\.|your[-_ ]|ejemplo|TU_|FIXME|dummy", re.I)
DOTTED = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")          # `unmapped.honeytoken`: el nombre de un campo, no un secreto
RULES = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    "token": re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "assign": re.compile(r"""(?i)\b(?:[a-z0-9_]*(?:password|passwd|secret|api[_-]?key|token|credential)[a-z0-9_]*)["']?\s*[:=]\s*["']([^"'\s$`{}<>]{8,})["']"""),
}
# NOMBRE de archivo que no deberia estar versionado
SECRET_FILES = re.compile(r"(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)|ca\.key|server\.key|client\.key|siem\.env|.*\.(p12|pfx|jks|keystore)|.*\.key|.*\.pem)$", re.I)
SECRET_FILE_OK = re.compile(r"\.pub$|\.pem\.pub$", re.I)
# credenciales por omision CONOCIDAS: donde aparezcan tiene que haber una decision escrita
KNOWN_DEFAULTS = [
    ("sotdeception", re.compile(r"sotdeception")),                                         # contrasena del operador del laboratorio por omision (dave/deception/opcred.c)
    ("hunter2", re.compile(r"hunter2")),                                                   # contrasena debil del SSH del senuelo
    ("kibanaserver-password", re.compile(r"(?i)(?:password|passwd)\W{1,4}kibanaserver\b|kibanaserver:kibanaserver")),   # la de demostracion del usuario reservado de OpenSearch Dashboards
]


def git_files(repo):
    # lo versionado Y lo que esta por versionarse (nuevo, no ignorado): un secreto se caza ANTES del commit, no despues
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=repo, capture_output=True).stdout.decode("utf-8", "replace")
    return [f for f in out.split("\0") if f and not f.startswith(SKIP_DIRS)]


def load_allow(path):
    allow, errs = [], []
    if not path.exists():
        return allow, errs
    for n, raw in enumerate(path.read_text().splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = [p.strip() for p in ln.split("::")]
        if len(parts) != 4 or not parts[3]:
            errs.append(f"{path.name}:{n}: la excepcion necesita REGLA :: ruta :: texto :: JUSTIFICACION (la justificacion es obligatoria)")
            continue
        if parts[0] not in list(RULES) + ["secret-file", "known-default"]:
            errs.append(f"{path.name}:{n}: regla desconocida {parts[0]!r}")
            continue
        try:
            allow.append({"rule": parts[0], "path": re.compile(parts[1]), "text": parts[2], "why": parts[3], "n": n, "used": 0})
        except re.error as e:
            errs.append(f"{path.name}:{n}: regex invalida: {e}")
    return allow, errs


def allowed(allow, rule, path, line):
    for a in allow:
        if a["rule"] == rule and a["path"].search(path) and (a["text"] == "*" or a["text"] in line):
            a["used"] += 1
            return True
    return False


def scan_repo(repo, allow):
    findings = []
    for f in git_files(repo):
        p = pathlib.Path(repo) / f
        if SECRET_FILES.search(f) and not SECRET_FILE_OK.search(f) and not allowed(allow, "secret-file", f, ""):
            findings.append(("secret-file", f, 0, "un archivo con este nombre no se versiona"))
        try:
            if not p.is_file() or p.is_symlink() or p.stat().st_size > MAX_BYTES:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue                                         # binario
        for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if len(line) > 4000:
                continue
            for rule, rx in RULES.items():
                m = rx.search(line)
                if not m:
                    continue
                if rule == "assign" and (PLACEHOLDER.search(m.group(1)) or PLACEHOLDER.search(line) or DOTTED.match(m.group(1))):
                    continue
                if not allowed(allow, rule, f, line):
                    findings.append((rule, f, i, line.strip()[:140]))
            for name, rx in KNOWN_DEFAULTS:
                if rx.search(line) and not allowed(allow, "known-default", f, line):
                    findings.append(("known-default", f, i, f"{name}: " + line.strip()[:120]))
    return findings


def reachable_by_others(path):
    """¿Puede otro usuario del host (grupo u otros) llegar al archivo?  Solo si TODOS los directorios del camino le dejan pasar (bit de ejecucion de grupo u otros)."""
    p = pathlib.Path(path).resolve().parent
    while True:
        if p.stat().st_mode & 0o011 == 0:
            return False
        if p == p.parent:
            return True
        p = p.parent


def local_stores(home):
    findings = []
    for d in (".local/state/sotos-siem", ".local/state/sotos-intel", ".local/state/sothostd/auth"):
        base = pathlib.Path(home) / d
        if not base.exists():
            continue
        if base.stat().st_mode & 0o077:
            findings.append(("local-store", str(base), 0, f"directorio con permisos {oct(base.stat().st_mode & 0o777)} (debe ser 0700)"))
        for f in base.rglob("*"):
            if f.is_file() and f.stat().st_mode & 0o077:
                if f.suffix in (".crt", ".pub") or f.name in ("ca.crt",):
                    continue                                 # lo publico (certificados) puede ser legible
                if not reachable_by_others(f):
                    continue                                 # el archivo es legible pero NADIE mas llega hasta el: un directorio del camino no deja pasar (p. ej. la clave de nginx de MISP, que el contenedor lee de un montaje)
                findings.append(("local-store", str(f), 0, f"permisos {oct(f.stat().st_mode & 0o777)} (deben ser 0600)"))
        r = subprocess.run(["git", "-C", str(base), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip() == "true":
            findings.append(("local-store", str(base), 0, "esta DENTRO de un arbol git"))
    return findings


def selftest():
    """Planta un caso de cada regla en un repo git temporal y comprueba que se caza; y que la lista de excepciones funciona y no se pudre."""
    t = pathlib.Path(tempfile.mkdtemp(prefix="secrets-selftest."))
    ok = True
    try:
        def run(*a): subprocess.run(a, cwd=t, check=True, capture_output=True)
        run("git", "init", "-q"); run("git", "config", "user.email", "t@t"); run("git", "config", "user.name", "t")
        planted = {
            "a_key.txt": "x\n-----BEGIN EC PRIVATE KEY-----\nabc\n",
            "b_tok.py": 'k = "AKIAABCDEFGHIJKLMNOP"\n',
            "c_pw.py": 'db_password = "Tr0ub4dor&3xyz"\n',
            "d.p12": "binary-ish",
            "e_default.sh": "pw=sotdeception\n",
            "f_ok.py": 'password = os.environ["X"]\npassword = "<tu clave>"\napi_key = "${KEY}"\n',
            "g.pub": "ssh-ed25519 AAAA\n",
        }
        for n, c in planted.items():
            (t / n).write_text(c)
        run("git", "add", "-A")
        got = {(r, f) for r, f, *_ in scan_repo(t, [])}
        want = {("private-key", "a_key.txt"), ("token", "b_tok.py"), ("assign", "c_pw.py"), ("secret-file", "d.p12"), ("known-default", "e_default.sh")}
        if got != want:
            print(f"FAIL · autoprueba: se esperaba {sorted(want)} y salio {sorted(got)}"); ok = False
        else:
            print("PASS · autoprueba: cada regla caza su caso, y los placeholders, las variables de entorno y los .pub NO dan falsos positivos")
        side = pathlib.Path(tempfile.mkdtemp(prefix="secrets-selftest-allow."))        # FUERA del repo de prueba: el escaner tambien mira lo que esta por versionarse
        al = side / "allow.txt"
        al.write_text("known-default :: ^e_default\\.sh$ :: sotdeception :: contrasena por omision documentada\nassign :: ^c_pw\\.py$ :: * :: honeytoken del senuelo\n")
        allow, errs = load_allow(al)
        left = {(r, f) for r, f, *_ in scan_repo(t, allow)}
        if errs or left != {("private-key", "a_key.txt"), ("token", "b_tok.py"), ("secret-file", "d.p12")}:
            print(f"FAIL · autoprueba: las excepciones no funcionan: {errs} {sorted(left)}"); ok = False
        else:
            print("PASS · autoprueba: una excepcion con justificacion silencia SOLO lo suyo")
        stale = [a for a in allow if a["used"] == 0]
        if stale:
            print("FAIL · autoprueba: una excepcion usada figura como sin usar"); ok = False
        al.write_text("known-default :: ^x$ :: * :: \n")
        _, errs = load_allow(al)
        if not errs:
            print("FAIL · autoprueba: una excepcion SIN justificacion se acepto"); ok = False
        else:
            print("PASS · autoprueba: una excepcion sin justificacion es un error")
        h = t / "home"; (h / ".local/state/sotos-siem").mkdir(parents=True)
        f = h / ".local/state/sotos-siem/siem.env"; f.write_text("X=1"); os.chmod(f, 0o644)
        if not any(r == "local-store" for r, *_ in local_stores(h)):
            print("FAIL · autoprueba: un almacen con permisos 0644 no se cazo"); ok = False
        else:
            print("PASS · autoprueba: un secreto local con permisos de mas se caza")
        os.chmod(h / ".local/state/sotos-siem", 0o700)
        os.chmod(h / ".local" , 0o700)
        os.chmod(h, 0o700)
        shutil.rmtree(h / ".local/state/sotos-siem/x", ignore_errors=True)
        if [r for r, p, *_ in local_stores(h) if p.endswith("siem.env")]:
            print("FAIL · autoprueba: un archivo 0644 dentro de un directorio 0700 se reporto como expuesto"); ok = False
        else:
            print("PASS · autoprueba: un archivo legible pero inalcanzable (el directorio es 0700) no es un hallazgo")
    finally:
        shutil.rmtree(t, ignore_errors=True)
        shutil.rmtree(side, ignore_errors=True) if "side" in dir() else None
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(ROOT)); ap.add_argument("--no-local", action="store_true"); ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--allowlist", default=str(ROOT / "tools" / "secrets-allowlist.txt"))
    a = ap.parse_args()
    if a.selftest:
        return 0 if selftest() else 1
    if not selftest():
        return 1
    allow, errs = load_allow(pathlib.Path(a.allowlist))
    for e in errs:
        print("FAIL · " + e)
    f = scan_repo(a.repo, allow)
    for rule, path, n, what in f:
        print(f"FAIL · [{rule}] {path}:{n}  {what}")
    stale = [x for x in allow if x["used"] == 0]
    for x in stale:
        print(f"FAIL · excepcion vieja (no coincide con nada): linea {x['n']} {x['rule']} {x['path'].pattern}")
    local = [] if a.no_local else local_stores(os.path.expanduser("~"))
    for rule, path, n, what in local:
        print(f"FAIL · [{rule}] {path}  {what}")
    bad = len(errs) + len(f) + len(stale) + len(local)
    n_files = len(git_files(a.repo))
    print(f"\n{'OK' if not bad else 'FALLO'} · {n_files} archivos versionados escaneados · {len(allow)} excepciones justificadas · {bad} problemas")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
