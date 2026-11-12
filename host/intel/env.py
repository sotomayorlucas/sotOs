"""Fase 5 · el entorno aislado (Python 3.12 gestionado por uv) con stix2, el validador oficial de STIX y PyMISP.

`ensure()` lo crea una vez en ~/.cache/sotos-intel, con las versiones de requirements.lock, y baja los esquemas JSON de STIX 2.1 (que el paquete de PyPI del validador no trae)
verificando el hash del arbol extraido.  Devuelve la ruta del Python del entorno; `intel-gate.py` y `intelctl.py` se re-ejecutan con el.
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
CACHE = pathlib.Path(os.environ.get("SOTOS_INTEL_CACHE", pathlib.Path.home() / ".cache" / "sotos-intel"))


class Skip(Exception):
    pass


def lock():
    return json.loads((HERE / "requirements.lock").read_text(encoding="utf-8"))


def tree_hash(root):
    root = pathlib.Path(root)
    h = hashlib.sha256()
    for p in sorted(x for x in root.rglob("*") if x.is_file() and ".git" not in x.parts):
        h.update(str(p.relative_to(root)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def ensure():
    lk = lock()
    venv = CACHE / "venv"
    py = venv / "bin" / "python"
    stamp = CACHE / ".env-ok"
    want = hashlib.sha256((HERE / "requirements.lock").read_bytes()).hexdigest()
    if stamp.exists() and stamp.read_text() == want and py.exists():
        return py
    if shutil.which("uv") is None:
        raise Skip("falta `uv` (https://docs.astral.sh/uv/)")
    CACHE.mkdir(parents=True, exist_ok=True)
    if venv.exists():
        shutil.rmtree(venv)
    subprocess.run(["uv", "venv", "--python", lk["python"], str(venv)], check=True, capture_output=True)
    try:
        subprocess.run(["uv", "pip", "install", "--python", str(py), *lk["packages"]], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise Skip(f"no se pudieron instalar las dependencias (¿sin red?): {(e.stderr or b'')[-200:]!r}")
    # los esquemas de STIX 2.1 que el validador espera en su propio directorio
    sch = lk["stix_schemas_2_1"]
    site = next((venv / "lib").glob("python*/site-packages")) / "stix2validator" / "schemas-2.1"
    tmp = pathlib.Path(tempfile.mkdtemp())
    try:
        tgz = tmp / "s.tgz"
        try:
            urllib.request.urlretrieve(f"{sch['repo']}/archive/{sch['commit']}.tar.gz", tgz)
        except OSError as e:
            raise Skip(f"no se pudieron bajar los esquemas de STIX 2.1: {e}")
        out = tmp / "x"
        out.mkdir()
        with tarfile.open(tgz) as t:
            for m in t.getmembers():
                parts = m.name.split("/", 1)
                if len(parts) < 2 or not parts[1] or ".." in parts[1].split("/"):
                    continue
                m.name = parts[1]
                t.extract(m, out, filter="data")
        if tree_hash(out) != sch["tree_sha256"]:
            raise SystemExit("FAIL · el arbol de esquemas de STIX 2.1 no es el fijado en requirements.lock")
        if site.exists():
            shutil.rmtree(site)
        shutil.copytree(out, site)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    stamp.write_text(want)
    return py


def reexec_in_env(script_path, argv):
    """Si no estamos en el entorno, se vuelve a ejecutar el script con su Python.  SKIP (exit 0) si no se puede construir."""
    try:
        py = ensure()
    except Skip as e:
        print(f"SKIP · {e}")
        sys.exit(0)
    if pathlib.Path(sys.executable).resolve() != py.resolve() and pathlib.Path(sys.prefix).resolve() != (CACHE / "venv").resolve():
        os.execv(str(py), [str(py), str(script_path), *argv])
