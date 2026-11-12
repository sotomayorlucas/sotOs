"""Fase 5 · de la telemetria de sottrace a OBSERVACIONES del atacante y a IoC.

Dos cosas distintas, y mezclarlas es el error clasico:

  * un COMPORTAMIENTO OBSERVADO es algo que el atacante hizo dentro de una sesion (salio a una IP, escribio en cron, leyo una credencial, pivoteo): sirve para entender y para
    detectar, y se mapea a ATT&CK, pero NO es un indicador: `/etc/crontab` esta en cualquier Linux.
  * un INDICADOR (IoC) es un dato que identifica la INFRAESTRUCTURA del atacante y que se puede buscar en OTRA red: hoy, las direcciones IP publicas a las que la sesion intento llegar.

Lo que NO se puede extraer, dicho: dominios (el DNS de una shell Linux no pasa por el emisor de DNS_LOOKUP), lineas de comandos y hashes de lo descargado -- sottrace no los emite
(ver docs/management-plane.md §10).  El extractor no inventa lo que el sensor no ve.

Las definiciones tienen que coincidir con las de las reglas Sigma (host/siem/rules): `tools/intel-gate.py` compara lo que extrae este modulo con el oraculo de cada regla.
"""
import ipaddress
import pathlib
import sys
from dataclasses import dataclass, field

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "siem"))
import attack   # noqa: E402
import oracle   # noqa: E402

# Direcciones que NO son infraestructura de un atacante: el plan de direcciones del propio senuelo (resolvedores, el segundo host), loopback, link-local, multicast...  Las de
# DOCUMENTACION (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) SI se aceptan: son la infraestructura ficticia con la que se prueba, y son seguras de publicar.
NOT_IOC_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8", "100.64.0.0/10",
                                                     "240.0.0.0/4")]


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and not any(a in n for n in NOT_IOC_NETS)


@dataclass
class Observation:
    behavior: str                       # egress-attempt | persistence-install | honeytoken-credential-read | lateral-pivot | env-probe-timing
    instance: str
    boot: int
    conn_id: int                        # la sesion del atacante (0 = no es de una sesion de red)
    time_ms: int                        # cuando paso (hora del host, estimada con el TSC)
    seq: int                            # el evento que lo prueba: (instance, seq) es unico
    details: dict = field(default_factory=dict)
    techniques: list = field(default_factory=list)

    @property
    def session(self):
        return (self.instance, self.boot, self.conn_id)

    @property
    def doc_id(self):
        return f"{self.instance}-{self.seq}"


def observations(events):
    """Las observaciones de una lista de eventos de la VISTA DEL HOST (lo que exporta sothostd), en orden de `seq`."""
    out = []
    for e in sorted(events, key=lambda e: e["unmapped"]["sotos"]["seq"]):
        u = e["unmapped"]; s = u["sotos"]; k = u["sot_kind"]
        base = dict(instance=s["instance"], boot=s["boot"], conn_id=u.get("conn_id", 0), time_ms=e["time"], seq=s["seq"])
        if k == 4 and base["conn_id"] != 0 and e.get("dst_endpoint", {}).get("port") != 53:
            d = {"ip": e["dst_endpoint"]["ip"], "port": e["dst_endpoint"]["port"]}
            out.append(Observation("egress-attempt", details=d, techniques=attack.BEHAVIOR_TECHNIQUES["egress-attempt"](d), **base))
        elif k == 23:
            d = {"path": e["file"]["path"]}
            out.append(Observation("persistence-install", details=d, techniques=attack.BEHAVIOR_TECHNIQUES["persistence-install"](d), **base))
        elif k == 12 and e["file"]["path"] in oracle.CREDENTIAL_PATHS:
            d = {"path": e["file"]["path"]}
            out.append(Observation("honeytoken-credential-read", details=d, techniques=attack.BEHAVIOR_TECHNIQUES["honeytoken-credential-read"](d), **base))
        elif k == 27:
            d = {"target": u.get("target"), "landed": bool(u.get("landed"))}
            out.append(Observation("lateral-pivot", details=d, techniques=attack.BEHAVIOR_TECHNIQUES["lateral-pivot"](d), **base))
        elif k == 30 and u.get("probe_rdtsc", 0) >= oracle.PROBE_TIMING_MIN_RDTSC:
            d = {"rdtsc": u["probe_rdtsc"], "cpuid": u["probe_cpuid"]}
            out.append(Observation("env-probe-timing", details=d, techniques=attack.BEHAVIOR_TECHNIQUES["env-probe-timing"](d), **base))
    return out


@dataclass
class Indicator:
    kind: str                           # ipv4-dst
    value: str
    ports: list
    first_ms: int
    last_ms: int
    count: int
    sessions: list
    evidence: list                      # doc_id de los eventos que lo prueban


def indicators(obs):
    """Los IoC: una entrada por direccion IP PUBLICA a la que alguna sesion intento llegar, con los puertos, las sesiones y la evidencia."""
    by_ip = {}
    for o in obs:
        if o.behavior != "egress-attempt" or not is_public_ip(o.details["ip"]):
            continue
        i = by_ip.setdefault(o.details["ip"], Indicator("ipv4-dst", o.details["ip"], [], o.time_ms, o.time_ms, 0, [], []))
        if o.details["port"] not in i.ports:
            i.ports.append(o.details["port"])
        i.first_ms, i.last_ms = min(i.first_ms, o.time_ms), max(i.last_ms, o.time_ms)
        i.count += 1
        if o.session not in i.sessions:
            i.sessions.append(o.session)
        i.evidence.append(o.doc_id)
    return sorted(by_ip.values(), key=lambda i: i.first_ms)
