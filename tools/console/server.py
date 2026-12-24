#!/usr/bin/env python3
"""La consola web de sotOs: un servidor local que lee el estado del repositorio y lanza las comprobaciones.

    python3 tools/console/server.py [--port 8765]        (o: just console)

Solo escucha en 127.0.0.1. Cada arranque genera una clave que la página lleva dentro; sin ella no se
lanza ni se detiene nada. Lo que se puede lanzar: las recetas que lista `just --summary`, sin
argumentos, y las acciones fijas de ACTIONS. Una tarea a la vez. No hace commit ni push, y no
arranca Windows: de eso muestra el comando para copiarlo.
Estado propio (preferencias, registros de las tareas): build/console/, fuera de git.
"""
import argparse, json, os, re, secrets, signal, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
STATE = ROOT / "build" / "console"
JOBS = STATE / "jobs"
PREFS = STATE / "prefs.json"
MEDIA = Path(os.environ.get("MEDIA", str(Path.home() / ".local/share/sotos-guest")))
TOKEN = secrets.token_urlsafe(24)
ENV = "set -a; [ -f tools/night/night.env ] && . tools/night/night.env; set +a; "
ACTIONS = {
    "tidy": ("Puerta de orden (tidy)", "bash tools/tidy-gate.sh"),
    "metal-iso": ("Construir la ISO de medida", 'GUEST_BZIMAGE="$LINUX_BZIMAGE" bash sotkernel/tools/make_baremetal_iso.sh "$HOME/.local/share/sotos-guest/sothyper-metal.iso"'),
    "metal-rehearsal": ("Ensayar la ISO bajo UEFI", 'bash sotkernel/tools/baremetal_guest_test.sh "$LINUX_BZIMAGE"'),
    "kernel-novmx": ("Compilar el kernel sin el módulo de VM", "cd sotkernel/tools && bash build_kernel.sh /tmp/sotk-novmx.elf"),
}
DEFAULT_PREFS = {"theme": "dark", "accent": "#F2A33A", "density": "comfortable", "refresh": 10,
                 "pinned": ["test", "test-sotkernel-boot", "sotkernel-loc", "repo-check", "doctor"],
                 "tiles": {"git": True, "budget": True, "jobs": True, "backlog": True}, "backlog_filter": "abiertos"}

lock = threading.Lock()
job = None            # the running job: {"id", "proc", ...}
cache = {}


def sh(args, timeout=20):
    try:
        return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def cached(key, ttl, fn):
    hit = cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    cache[key] = (time.time(), val)
    return val


def recipes():
    return cached("recipes", 300, lambda: sorted(sh(["just", "--summary"]).split()))


def git_state():
    head = sh(["git", "log", "-8", "--format=%h\t%s\t%cr"]).strip().splitlines()
    ab = sh(["git", "rev-list", "--left-right", "--count", "origin/main...HEAD"]).split()
    return {"branch": sh(["git", "branch", "--show-current"]).strip(),
            "dirty": len(sh(["git", "status", "--short"]).splitlines()),
            "behind": int(ab[0]) if len(ab) == 2 else None, "ahead": int(ab[1]) if len(ab) == 2 else None,
            "commits": [dict(zip(("id", "msg", "when"), l.split("\t"))) for l in head if l.count("\t") == 2],
            "night": [b.strip() for b in sh(["git", "branch", "--list", "night/*", "--format=%(refname:short)"]).splitlines()]}


def budget():
    out = sh([sys.executable, "sotkernel/tools/loc.py", "--modules", "--budget", "10000"], 60)
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+) / (\d+)\s+(.*)", line)
        if m:
            rows.append({"used": int(m[1]), "cap": int(m[2]), "name": m[3].strip()})
    return rows


def backlog():
    path = ROOT / "tools/night/backlog.md"
    items, cur = [], None
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"### ([A-Z]+-\d+) · (.*)", line)
        if m:
            cur = {"id": m[1], "title": m[2], "area": "", "estado": "", "riesgo": "", "body": []}
            items.append(cur)
        elif line.startswith("## "):
            cur = None
        elif cur is not None:
            f = re.match(r"- (área|estado|riesgo): (.*)", line)
            if f:
                cur[{"área": "area"}.get(f[1], f[1])] = f[2].strip()
            elif line.strip():
                cur["body"].append(line)
    for it in items:
        it["body"] = "\n".join(it["body"])
    return items


def media():
    files, results = [], []
    if MEDIA.is_dir():
        for p in sorted(MEDIA.iterdir()):
            if p.is_file() and p.suffix in (".img", ".iso"):
                files.append({"name": p.name, "bytes": p.stat().st_size, "disk": p.stat().st_blocks * 512})
        for d in sorted((MEDIA / "results").glob("*")):
            if d.is_dir():
                results.append({"name": d.name, "files": sorted(f.name for f in d.iterdir() if f.is_file())})
    return {"dir": str(MEDIA), "files": files, "results": results}


def night():
    base = ROOT / "build/night"
    days = sorted(d.name for d in base.iterdir() if d.is_dir() and re.match(r"\d{4}-\d\d-\d\d$", d.name)) if base.is_dir() else []
    last = days[-1] if days else None
    report = (base / last / "report.md").read_text(encoding="utf-8", errors="replace")[:20000] if last and (base / last / "report.md").exists() else ""
    timer = {"enabled": "activado", "disabled": "instalado, sin activar"}.get(sh(["systemctl", "--user", "is-enabled", "sotos-night.timer"]).strip(), "no instalado")
    return {"days": days, "last": last, "report": report, "timer": timer}


def job_meta(jid):
    try:
        return json.loads((JOBS / (jid + ".json")).read_text())
    except (OSError, ValueError):
        return None


def finish(j):
    rc = j["proc"].wait()
    text = (JOBS / (j["id"] + ".log")).read_text(errors="replace")
    meta = {k: j[k] for k in ("id", "action", "label", "cmd", "start")}
    meta.update(end=time.time(), rc=rc, ok=len(re.findall(r"^OK\b", text, re.M)), fail=len(re.findall(r"^FAIL\b", text, re.M)),
                skip=len(re.findall(r"^SKIP\b", text, re.M)))
    m = re.search(r"(\d+)/(\d+) passed", text)
    if m:
        meta["passed"] = m[0]
    (JOBS / (j["id"] + ".json")).write_text(json.dumps(meta))
    global job
    with lock:
        if job is j:
            job = None


def start(action):
    global job
    if action in ACTIONS:
        label, cmd = ACTIONS[action]
    elif action in recipes():
        label, cmd = "just " + action, "exec just " + action
    else:
        return 400, {"error": "acción desconocida"}
    with lock:
        if job is not None:
            return 409, {"error": "ya hay una tarea en marcha: " + job["label"]}
        JOBS.mkdir(parents=True, exist_ok=True)
        jid = time.strftime("%Y%m%d-%H%M%S-") + re.sub(r"[^a-z0-9-]", "", action)
        log = open(JOBS / (jid + ".log"), "wb")
        proc = subprocess.Popen(["bash", "-c", ENV + cmd], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        job = {"id": jid, "action": action, "label": label, "cmd": cmd, "start": time.time(), "proc": proc}
        threading.Thread(target=finish, args=(job,), daemon=True).start()
        return 200, {"id": jid}


def jobs_list():
    done = sorted(JOBS.glob("*.json"), reverse=True)[:25] if JOBS.is_dir() else []
    out = [m for m in (job_meta(p.stem) for p in done) if m]
    with lock:
        if job is not None:
            out.insert(0, {k: job[k] for k in ("id", "action", "label", "cmd", "start")} | {"running": True})
    return out


def prefs():
    p = dict(DEFAULT_PREFS)
    try:
        p.update(json.loads(PREFS.read_text()))
    except (OSError, ValueError):
        pass
    return p


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def local(self):      # a page from somewhere else that resolves a name to 127.0.0.1 does not get in
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self.local():
            return self.send(403, {"error": "solo local"})
        path, _, query = self.path.partition("?")
        q = dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv)
        if path == "/":
            return self.send(200, (HERE / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN).encode(), "text/html")
        if self.headers.get("X-Console-Token") != TOKEN:
            return self.send(403, {"error": "falta la clave de la página"})
        if path == "/api/state":
            return self.send(200, {"git": git_state(), "budget": cached("budget", 120, budget), "backlog": backlog(), "jobs": jobs_list(),
                                   "media": media(), "night": cached("night", 30, night), "root": str(ROOT)})
        if path == "/api/recipes":
            return self.send(200, {"recipes": recipes(), "actions": {k: v[0] for k, v in ACTIONS.items()}})
        if path == "/api/prefs":
            return self.send(200, prefs())
        if path == "/api/log":
            jid = re.sub(r"[^A-Za-z0-9-]", "", q.get("id", ""))
            f = JOBS / (jid + ".log")
            if not f.is_file():
                return self.send(404, {"error": "no existe"})
            off = int(q.get("from", "0") or 0)
            with open(f, "rb") as fh:
                fh.seek(off)
                chunk = fh.read(256 * 1024)
            with lock:
                running = job is not None and job["id"] == jid
            return self.send(200, {"text": chunk.decode(errors="replace"), "next": off + len(chunk), "running": running, "meta": job_meta(jid)})
        if path == "/api/result":
            base = (MEDIA / "results").resolve()
            f = (base / q.get("dir", "") / q.get("file", "")).resolve()
            if base not in f.parents or not f.is_file() or f.suffix not in (".txt", ".log"):
                return self.send(404, {"error": "no existe"})
            raw = f.read_bytes()[:400000]
            return self.send(200, {"text": raw.decode("utf-16" if raw[:2] == b"\xff\xfe" else "utf-8", errors="replace")})
        self.send(404, {"error": "no existe"})

    def do_POST(self):
        if not self.local() or self.headers.get("X-Console-Token") != TOKEN:
            return self.send(403, {"error": "falta la clave de la página"})
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 65536)) or b"{}")
        except ValueError:
            return self.send(400, {"error": "JSON inválido"})
        if self.path == "/api/run":
            return self.send(*start(str(body.get("action", ""))))
        if self.path == "/api/stop":
            with lock:
                j = job
            if j is None or j["id"] != body.get("id"):
                return self.send(404, {"error": "esa tarea no está en marcha"})
            os.killpg(j["proc"].pid, signal.SIGTERM)      # only what this server started
            return self.send(200, {"stopped": j["id"]})
        if self.path == "/api/prefs":
            p = prefs()
            p.update({k: v for k, v in body.items() if k in DEFAULT_PREFS and type(v) is type(DEFAULT_PREFS[k])})
            STATE.mkdir(parents=True, exist_ok=True)
            PREFS.write_text(json.dumps(p, indent=1))
            return self.send(200, p)
        self.send(404, {"error": "no existe"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    print(f"consola de sotOs: http://127.0.0.1:{a.port}/   (Ctrl-C para salir)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
