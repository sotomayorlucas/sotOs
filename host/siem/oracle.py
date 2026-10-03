"""La semantica de cada regla Sigma, escrita APARTE y en Python: el ORACULO.

Zircolite (el CI de reglas) y Security Analytics (el SIEM) evaluan la misma regla con dos motores distintos sobre dos representaciones distintas; cada uno puede
equivocarse por su cuenta (Security Analytics, por ejemplo, convierte `probe_rdtsc|gte: 2` en texto libre que nunca coincide, y no avisa).  Lo que dice que una
regla funciona es que AMBOS motores coincidan, evento por evento, con esta definicion independiente.

`match(ev)`      lo que la regla DEBE detectar.
`near_miss(ev)`  un evento del MISMO tipo que NO debe detectar: sin ellos, una regla que dispara con todo (o con nada del tipo equivocado) pasaria el CI.

Los eventos son los de la vista de OpenSearch (`sottrace_schema.os_view`): la que ve el SIEM tras el pipeline de ingesta.  Las condiciones se escriben contra los HECHOS
del evento (`probe_rdtsc`), no contra los campos derivados, a proposito: asi tambien se comprueba que el derivado (`probe_timing`) sea lo que dice ser.
"""
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
PROBE_TIMING_MIN_RDTSC = 2          # el mismo umbral que el pipeline; si uno cambia y el otro no, el gate lo ve


def _u(e):
    return e.get("unmapped", {})


RULES = {
    "sotos-phantom-fork": {
        "match": lambda e: _u(e).get("sot_kind") == 31 and _u(e).get("synth") is True,
        "near_miss": lambda e: _u(e).get("sot_kind") == 31 and _u(e).get("synth") is False,
    },
    "sotos-env-probe-timing": {
        "match": lambda e: _u(e).get("sot_kind") == 30 and _u(e).get("probe_rdtsc", 0) >= PROBE_TIMING_MIN_RDTSC,
        "near_miss": lambda e: _u(e).get("sot_kind") == 30 and _u(e).get("probe_rdtsc", 0) < PROBE_TIMING_MIN_RDTSC,
    },
}


def seq(e):
    return e["unmapped"]["sotos"]["seq"]


def load_sessions(directory, view):
    """{nombre de la sesion: [eventos]} de los *.ndjson de `directory`, pasados por `view` (os_view)."""
    out = {}
    for f in sorted(pathlib.Path(directory).glob("*.ndjson")):
        out[f.stem] = [view(json.loads(l)) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    return out
