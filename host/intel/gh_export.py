"""Fase 5 · el grafo de procedencia de una sesion de atacante, como eventos del formato GENERICO de Graph Hunter.

sottrace emite el esqueleto de un grafo de procedencia: quien lanzo a quien (`PROC_SPAWN`), a que destinos de red llego un proceso (`NET_CONNECT`), que archivos escribio o leyo y el pivote lateral.
Este modulo lo reconstruye y lo escribe en un formato que Graph Hunter YA lee (parser generico: `source_user`, `parent_process`, `source_process`, `target_ip`, `target_file`, `action`),
sin tocar su codigo.

Lo que NO esta en el sensor, dicho: la ruta del ejecutable de un proceso.  Se INFIERE: la primera apertura de un archivo bajo /bin, /sbin, /usr/bin o /usr/sbin por esa encarnacion del proceso
(`/usr/bin/wget`).  Si no hay ninguna, el proceso se llama `pid:N` (el shell de la sesion, por ejemplo).  El pid se REUTILIZA (cada comando de la shell nace con el mismo pid), asi que un proceso
es una ENCARNACION: `imagen[pid.generacion]`.  Y se deja afuera el ruido que la shell del senuelo produce en cada comando (el historial, /etc/passwd, /etc/group, /etc/resolv.conf).
"""
import datetime as dt
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "siem"))
import oracle   # noqa: E402

EXEC_DIRS = re.compile(r"^/(usr/)?s?bin/[^/]+$")
NOISE_PATHS = {"/etc/passwd", "/etc/group", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/hosts"}


def iso(ms):
    return dt.datetime.fromtimestamp(ms / 1000, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ms) % 1000:03d}Z"


def noise(path):
    return path in NOISE_PATHS or path.endswith(".ash_history")


class Incarnations:
    """El pid se reutiliza: cada PROC_SPAWN abre una generacion nueva del pid hijo.  `label(pid, seq)` da la encarnacion viva en `seq`."""

    def __init__(self, events):
        self.gen = {}                     # pid -> [(seq_de_nacimiento, generacion)]
        self.image = {}                   # (pid, generacion) -> imagen inferida
        counter = {}
        evs = sorted(events, key=lambda e: e["unmapped"]["sotos"]["seq"])
        for e in evs:
            if e["unmapped"]["sot_kind"] == 31:
                c = e["process"]["pid"]
                counter[c] = counter.get(c, 0) + 1
                self.gen.setdefault(c, []).append((e["unmapped"]["sotos"]["seq"], counter[c]))
        for e in evs:
            if e["unmapped"]["sot_kind"] == 3:
                p = e["file"]["path"]
                if EXEC_DIRS.match(p):
                    key = (e["actor"]["process"]["pid"], self.current(e["actor"]["process"]["pid"], e["unmapped"]["sotos"]["seq"]))
                    self.image.setdefault(key, p)

    def current(self, pid, seq):
        g = 0
        for born, n in self.gen.get(pid, []):
            if born <= seq:
                g = n
        return g

    def label(self, pid, seq):
        g = self.current(pid, seq)
        img = self.image.get((pid, g))
        return f"{img}[{pid}.{g}]" if img else f"pid:{pid}[{pid}.{g}]" if g else f"pid:{pid}"


def export(events, conn_id=None, host=None):
    """Los eventos de Graph Hunter de UNA conexion (la sesion del atacante), en orden temporal.  `events` = la vista del host."""
    evs = sorted(events, key=lambda e: e["unmapped"]["sotos"]["seq"])
    if conn_id is not None:
        evs = [e for e in evs if e["unmapped"]["conn_id"] == conn_id]
    inc = Incarnations(evs)
    host = host or (evs[0]["unmapped"]["sotos"]["instance"] if evs else "host")
    src_ip = next((e["src_endpoint"]["ip"] for e in evs if e["unmapped"]["sot_kind"] == 16), None)
    user = f"attacker@{src_ip}" if src_ip else "attacker"           # el usuario de la sesion lleva de donde viene
    out, net = [], []
    for e in evs:
        u = e["unmapped"]; k = u["sot_kind"]; seq = u["sotos"]["seq"]; t = iso(e["time"])
        pid = e["actor"]["process"]["pid"]
        base = {"timestamp": t, "host": host, "session_id": f"{host}/conn{u['conn_id']}"}
        if k == 16:                                                  # el login del atacante: de donde viene
            src = e.get("src_endpoint", {})
            out.append({"timestamp": t, "session_id": base["session_id"], "source_ip": src.get("ip"), "source_user": user, "action": "logon",
                        "target_port": e.get("dst_endpoint", {}).get("port"), "source_port": src.get("port")})
        elif k == 31:
            out.append({**base, "source_user": user, "parent_process": inc.label(pid, seq), "source_process": inc.label(e["process"]["pid"], seq), "action": "spawn"})
        elif k == 4:
            # las conexiones van en el conjunto SYSMON (EventID 3): el parser generico no produce aristas Proceso -> IP, el de Sysmon si
            d = e["dst_endpoint"]
            net.append({"EventID": 3, "UtcTime": iso(e["time"]).replace("T", " ").rstrip("Z"), "Computer": host, "Image": inc.label(pid, seq), "DestinationIp": d["ip"],
                        "DestinationPort": str(d["port"]), "Protocol": "tcp"})
        elif k == 12 and e["file"]["path"] in oracle.CREDENTIAL_PATHS:
            out.append({**base, "source_user": user, "source_process": inc.label(pid, seq), "target_file": e["file"]["path"], "action": "read"})
        elif k in (18, 23) and not noise(e["file"]["path"]):
            out.append({**base, "source_user": user, "source_process": inc.label(pid, seq), "target_file": e["file"]["path"], "action": "write"})
        elif k == 27:
            tgt = (u.get("target") or "").split("->")
            # el evento de pivote no trae el proceso (pid 0): se atribuye al USUARIO de la sesion (sin `host`: con host el parser genera Host -> IP y no Usuario -> IP)
            out.append({"timestamp": t, "session_id": base["session_id"], "source_user": user, "target_ip": tgt[0] if tgt else None, "action": "auth"})
    uniq, seen = [], set()
    for ev in out:                                                    # una escritura puede llegar como PERSISTENCE_INSTALL y como escritura descartada: un solo evento
        key = tuple(sorted((k, str(v)) for k, v in ev.items() if v is not None))
        if key not in seen:
            seen.add(key)
            uniq.append({k: v for k, v in ev.items() if v is not None})
    return {"generic": uniq, "sysmon": net}


def write(events, outdir, conn_id=None, host=None):
    """Escribe los dos conjuntos en `outdir`: `provenance-generic.json` y `provenance-sysmon.json`.  Devuelve {formato: ruta}."""
    import json
    out = pathlib.Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    sets = export(events, conn_id=conn_id, host=host)
    paths = {}
    for fmt, evs in sets.items():
        path = out / f"provenance-{fmt}.json"
        path.write_text(json.dumps(evs, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        paths[fmt] = path
    return paths
