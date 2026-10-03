"""Fase 5 · un cliente minimo del CLI SIN CABEZA de Graph Hunter (apps/cli, protocolo de lineas JSON por stdin/stdout).

Graph Hunter es OTRO proyecto (~/Graph-Hunter): no se modifica ni se vendoriza.  El binario se compila con `cargo build --release --locked` a un directorio PROPIO
(~/.cache/sotos-intel/gh-target), asi que ni siquiera se escribe dentro de su arbol.  El CLI es un proceso de larga vida (las sesiones viven en el): una peticion, una respuesta.
"""
import json
import os
import pathlib
import shutil
import subprocess

GH_REPO = pathlib.Path(os.environ.get("GRAPH_HUNTER_REPO", pathlib.Path.home() / "Graph-Hunter"))
TARGET = pathlib.Path(os.environ.get("SOTOS_INTEL_CACHE", pathlib.Path.home() / ".cache" / "sotos-intel")) / "gh-target"
BIN = TARGET / "release" / "graph_hunter_cli"


class Skip(Exception):
    pass


def ensure_built():
    """Compila el CLI si hace falta.  SKIP si no existe el repositorio de Graph Hunter o no hay cargo."""
    if BIN.exists():
        return BIN
    if not (GH_REPO / "apps" / "cli" / "Cargo.toml").exists():
        raise Skip(f"no hay repositorio de Graph Hunter en {GH_REPO} (GRAPH_HUNTER_REPO)")
    if shutil.which("cargo") is None:
        raise Skip("falta cargo")
    r = subprocess.run(["cargo", "build", "--release", "--locked"], cwd=GH_REPO / "apps" / "cli", env={**os.environ, "CARGO_TARGET_DIR": str(TARGET)}, capture_output=True, text=True)
    if r.returncode != 0 or not BIN.exists():
        raise Skip(f"no compilo el CLI de Graph Hunter: {r.stderr[-300:]}")
    return BIN


HUNT_DIR = TARGET.parent / "gh-hunt"
HUNT_BIN = TARGET / "release" / "gh_hunt"


def ensure_hunt_built():
    """Compila `host/intel/gh_hunt.rs` (el binario de hunting) contra el repositorio de Graph Hunter, en el cache.  Reusa el Cargo.lock del CLI (las versiones que el ya fijo)."""
    src = pathlib.Path(__file__).resolve().parent / "gh_hunt.rs"
    ensure_built()
    stamp = HUNT_DIR / ".src-sha"
    import hashlib
    want = hashlib.sha256(src.read_bytes()).hexdigest()
    if HUNT_BIN.exists() and stamp.exists() and stamp.read_text() == want:
        return HUNT_BIN
    (HUNT_DIR / "src").mkdir(parents=True, exist_ok=True)
    (HUNT_DIR / "Cargo.toml").write_text(
        '[package]\nname = "gh_hunt"\nversion = "0.0.0"\nedition = "2024"\n\n[[bin]]\nname = "gh_hunt"\npath = "src/main.rs"\n\n[dependencies]\n'
        f'graph_hunter_core = {{ path = "{GH_REPO}/core/graph-engine" }}\ngraph_hunter_dsl = {{ path = "{GH_REPO}/platform/dsl" }}\nserde_json = "1"\n')
    shutil.copy(GH_REPO / "apps" / "cli" / "Cargo.lock", HUNT_DIR / "Cargo.lock")
    shutil.copy(src, HUNT_DIR / "src" / "main.rs")
    r = subprocess.run(["cargo", "build", "--release"], cwd=HUNT_DIR, env={**os.environ, "CARGO_TARGET_DIR": str(TARGET)}, capture_output=True, text=True)
    if r.returncode != 0 or not HUNT_BIN.exists():
        raise Skip(f"no compilo el binario de hunting: {r.stderr[-400:]}")
    stamp.write_text(want)
    return HUNT_BIN


def hunt(files, *hypotheses):
    """Ejecuta hipotesis DSL de Graph Hunter sobre uno o varios conjuntos de datos (`{"generic": ruta, "sysmon": ruta}`) en UNA sesion y devuelve el JSON."""
    args = [f"{fmt}:{path}" for fmt, path in files.items()]
    r = subprocess.run([str(ensure_hunt_built()), *args, *hypotheses], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-400:])
    return json.loads(r.stdout)


class GraphHunter:
    def __init__(self):
        self.p = subprocess.Popen([str(ensure_built())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        ready = json.loads(self.p.stdout.readline())
        assert ready.get("type") == "ready", ready
        self.n = 0
        self.session = self.call("create_session", name="sotos")["session_id"]

    def call(self, cmd, **params):
        self.n += 1
        rid = str(self.n)
        self.p.stdin.write(json.dumps({"id": rid, "cmd": cmd, "params": params}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError(f"el CLI de Graph Hunter murio: {self.p.stderr.read()[-300:]}")
            m = json.loads(line)
            if m.get("id") != rid or m.get("type") == "progress":
                continue
            if m["type"] == "error":
                raise RuntimeError(m["error"])
            return m["data"]

    def ingest(self, path, fmt="generic"):
        return self.call("ingest", session_id=self.session, file_path=str(path), format=fmt)

    def stats(self):
        return self.call("get_stats", session_id=self.session)

    def close(self):
        try:
            self.p.stdin.close(); self.p.wait(timeout=5)
        except Exception:
            self.p.kill()
