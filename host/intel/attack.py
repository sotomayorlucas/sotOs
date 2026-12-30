"""Fase 5 · el mapeo de lo observado a técnicas de MITRE ATT&CK.

Un comportamiento del atacante (lo que sottrace SÍ ve, ver docs/management-plane.md §10) se mapea a técnicas.  El mapeo depende de la RUTA o del PUERTO, no solo del tipo de
evento: leer `/etc/shadow` no es la misma técnica que leer una clave privada SSH, ni una conexión a :443 la misma que una a :4444.

Nada de esto se confía a la memoria: `validate()` comprueba cada técnica contra los datos OFICIALES de ATT&CK (STIX 2.1, `mitre-attack/attack-stix-data`, versión fijada en
`attack.lock`): que exista, que no esté revocada ni obsoleta, que el nombre coincida y que la táctica sea una de las suyas.  Y el paquete STIX que se exporta lleva los
`attack-pattern` OFICIALES (con su id), así que MISP/OpenCTI los enlazan sin traducir nada.
"""
import hashlib
import json
import os
import pathlib
import re
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent

# id -> (nombre del padre o None, nombre propio, tactica).  Los nombres son los del campo `name` de ATT&CK; el nombre completo de una sub-tecnica es «padre: propio».
TECHNIQUES = {
    "T1053.003": ("Scheduled Task/Job", "Cron", "persistence"),
    "T1543.002": ("Create or Modify System Process", "Systemd Service", "persistence"),
    "T1053.006": ("Scheduled Task/Job", "Systemd Timers", "persistence"),
    "T1037.004": ("Boot or Logon Initialization Scripts", "RC Scripts", "persistence"),
    "T1098.004": ("Account Manipulation", "SSH Authorized Keys", "persistence"),
    "T1546.004": ("Event Triggered Execution", "Unix Shell Configuration Modification", "persistence"),
    "T1552.001": ("Unsecured Credentials", "Credentials In Files", "credential-access"),
    "T1552.004": ("Unsecured Credentials", "Private Keys", "credential-access"),
    "T1003.008": ("OS Credential Dumping", "/etc/passwd and /etc/shadow", "credential-access"),
    "T1021.004": ("Remote Services", "SSH", "lateral-movement"),
    "T1071.001": ("Application Layer Protocol", "Web Protocols", "command-and-control"),
    "T1095": (None, "Non-Application Layer Protocol", "command-and-control"),
    "T1497.003": ("Virtualization/Sandbox Evasion", "Time Based Checks", "discovery"),         # renombrada en ATT&CK 19 (antes «Time Based Evasion»)
}

WEB_PORTS = {80, 443, 8000, 8080, 8443}


def techniques_egress(port):
    """Una conexion saliente que el atacante elige: web (T1071.001) u otra cosa (T1095).  NO se infiere T1105 (transferencia de herramientas): hace falta ver el archivo."""
    return ["T1071.001"] if port in WEB_PORTS else ["T1095"]


def techniques_persistence(path):
    p = path or ""
    if re.search(r"/\.ssh/authorized_keys2?$", p):
        return ["T1098.004"]
    if re.search(r"/\.(bashrc|bash_profile|bash_login|profile|ashrc|zshrc)$", p) or p in ("/etc/profile", "/etc/bashrc", "/etc/bash.bashrc") or p.startswith("/etc/profile.d/"):
        return ["T1546.004"]
    if re.search(r"(^|/)(cron[^/]*|crontab|anacron)(/|$)", p) or p.startswith("/var/spool/cron"):
        return ["T1053.003"]
    if p.endswith(".service") or "/systemd/" in p:
        return ["T1543.002"]
    if p.endswith(".timer"):
        return ["T1053.006"]
    if p.endswith("rc.local") or "/rc.d/" in p or "/init.d/" in p:
        return ["T1037.004"]
    return []                                                              # persistencia sin tecnica clara: la tactica sola, no se inventa una


def techniques_credential(path):
    p = path or ""
    if p.endswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")) or "/.ssh/" in p:
        return ["T1552.004"]
    if p in ("/etc/shadow", "/etc/passwd") or p.endswith("/shadow"):
        return ["T1003.008"]
    return ["T1552.001"]


# comportamiento -> funcion que da las tecnicas a partir de los detalles de la observacion
BEHAVIOR_TECHNIQUES = {
    "egress-attempt": lambda d: techniques_egress(d.get("port")),
    "persistence-install": lambda d: techniques_persistence(d.get("path")),
    "honeytoken-credential-read": lambda d: techniques_credential(d.get("path")),
    "lateral-pivot": lambda d: ["T1021.004"],
    "env-probe-timing": lambda d: ["T1497.003"],
}


def full_name(tid):
    parent, name, _ = TECHNIQUES[tid]
    return f"{parent}: {name}" if parent else name


def tactic(tid):
    return TECHNIQUES[tid][2]


def sigma_tags(tids):
    """Las etiquetas de Sigma de una lista de tecnicas: la tactica y la tecnica (`attack.persistence`, `attack.t1053.003`)."""
    out = []
    for t in tids:
        for tag in (f"attack.{tactic(t).replace('-', '_')}", f"attack.{t.lower()}"):
            if tag not in out:
                out.append(tag)
    return out


# ── validacion contra los datos oficiales ─────────────────────────────────────────────────────────────────────────────────────

def lock():
    return json.loads((HERE / "attack.lock").read_text(encoding="utf-8"))


def load_dataset(path):
    """{id de tecnica: objeto `attack-pattern` de STIX} del archivo oficial (verifica el sha256 fijado)."""
    p = pathlib.Path(path)
    want = lock()["sha256"]
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    if got != want:
        raise ValueError(f"el sha256 de {p.name} ({got}) no es el fijado en attack.lock ({want})")
    out = {}
    for o in json.loads(p.read_text(encoding="utf-8"))["objects"]:
        if o.get("type") == "attack-pattern":
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    out[r["external_id"]] = o
    return out


def validate(dataset):
    """Lista de problemas; vacia = todas las tecnicas existen, vigentes, con el nombre y la tactica que decimos."""
    bad = []
    for tid, (parent, name, tac) in TECHNIQUES.items():
        o = dataset.get(tid)
        if o is None:
            bad.append(f"{tid}: no existe en ATT&CK {lock()['version']}"); continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            bad.append(f"{tid}: revocada u obsoleta")
        if o["name"] != name:
            bad.append(f"{tid}: se llama «{o['name']}», no «{name}»")
        phases = {k["phase_name"] for k in o.get("kill_chain_phases", [])}
        if tac not in phases:
            bad.append(f"{tid}: tacticas {sorted(phases)}, no «{tac}»")
        if parent is not None:
            pid = tid.split(".")[0]
            po = dataset.get(pid)
            if po is None or po["name"] != parent:
                bad.append(f"{tid}: el padre {pid} se llama «{po['name'] if po else None}», no «{parent}»")
        elif "." in tid:
            bad.append(f"{tid}: es sub-tecnica y no declara su padre")
    return bad


class Skip(Exception):
    pass


def ensure_dataset():
    """El dataset oficial fijado, desde ~/.cache/sotos-intel (se baja una vez; SKIP si no hay cache ni red).  Verifica el sha256 de attack.lock."""
    lk = lock()
    cache = pathlib.Path(os.environ.get("SOTOS_INTEL_CACHE", pathlib.Path.home() / ".cache" / "sotos-intel"))
    p = cache / f"enterprise-attack-{lk['version']}.json"
    if not p.exists():
        cache.mkdir(parents=True, exist_ok=True)
        try:
            urllib.request.urlretrieve(lk["url"], p)
        except OSError as e:
            p.unlink(missing_ok=True)
            raise Skip(f"el dataset de ATT&CK {lk['version']} no esta en el cache y no se pudo bajar: {e}")
    return load_dataset(p)
