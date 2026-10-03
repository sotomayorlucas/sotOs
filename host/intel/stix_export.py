"""Fase 5 · las observaciones y los IoC de una sesion, como un paquete STIX 2.1.

  * `identity`          el laboratorio (sotOs): quien reporta.
  * `indicator`         una por IP publica a la que una sesion intento salir (patron `[ipv4-addr:value = '...']`).  Es el dato que se puede BUSCAR en otra red.
  * `observed-data`     una por comportamiento con objetos de ciberobservable (la IP destino, el archivo escrito o leido): lo que el atacante HIZO.
  * `attack-pattern`    los objetos OFICIALES de MITRE (con su id y sus referencias externas), no copias nuestras: MISP/OpenCTI los enlazan sin traducir.
  * `relationship`      el indicador `indicates` la tecnica; lo observado `related-to` la tecnica.
  * `report`            una por sesion de atacante, que agrupa todo lo anterior.

Los identificadores son DETERMINISTAS (uuid5 sobre el contenido): exportar dos veces la misma sesion produce el mismo paquete y MISP no duplica nada.  Los marcados son TLP:AMBER
de STIX 2.1 por defecto: son IoC de una sesion, no para publicar tal cual.  Se valida con el validador oficial de OASIS (`stix2-validator`).
"""
import datetime as dt
import json
import uuid

import stix2

NS = uuid.UUID("5a0c6f3e-7f1d-4c2b-9a35-0b1d6c7e9f10")          # espacio de nombres FIJO de sotOs: no cambiarlo, o todos los ids cambian
IDENTITY_NAME = "sotOs deception lab (BASE4)"
TLP = {"white": stix2.TLP_WHITE, "green": stix2.TLP_GREEN, "amber": stix2.TLP_AMBER, "red": stix2.TLP_RED}


def sid(kind, *parts):
    return f"{kind}--{uuid.uuid5(NS, '|'.join(str(p) for p in parts))}"


def evidence(doc_id, desc):
    """El evento de sottrace que prueba una observacion, como referencia externa ESTANDAR (nada de propiedades `x_` propias: STIX recomienda extensiones para esas)."""
    return {"source_name": "sotos-sottrace", "external_id": doc_id, "description": desc}


def ts(ms):
    return dt.datetime.fromtimestamp(ms / 1000, tz=dt.timezone.utc)


def build(obs, inds, dataset, tlp="amber", confidence=60):
    """El paquete STIX 2.1.  `dataset` = {id de tecnica: attack-pattern oficial} (attack.load_dataset)."""
    if not obs:
        raise ValueError("sin observaciones no hay paquete")
    t0 = min(o.time_ms for o in obs)
    marking = TLP[tlp]
    identity = stix2.Identity(id=sid("identity", "sotos-lab"), name=IDENTITY_NAME, identity_class="system", created=ts(0), modified=ts(0),
                              description="Laboratorio de engaño sotOs: sensores sottrace sobre un honeypot (lucAs/daVE).")
    objs = [identity, marking]
    refs = {"identity": identity.id}

    # los attack-pattern OFICIALES y lo que ellos referencian (la identidad de MITRE y sus marcados), una sola vez
    techniques = sorted({t for o in obs for t in o.techniques})
    official = {}
    for t in techniques:
        ap = dataset[t]
        official[t] = stix2.parse(ap, allow_custom=True)
    seen = set()
    for t, ap in official.items():
        objs.append(ap); seen.add(ap.id)
    # (no se incluyen la identidad de MITRE ni sus marcados: el paquete los REFERENCIA, y el consumidor ya los tiene; el validador lo avisa y se declara)

    rels, reports = [], {}
    by_ip = {i.value: i for i in inds}
    for i in inds:
        pat = f"[ipv4-addr:value = '{i.value}']"
        ind = stix2.Indicator(id=sid("indicator", "ipv4", i.value), created_by_ref=identity.id, created=ts(i.first_ms), modified=ts(i.first_ms),
                              name=f"Direccion a la que un atacante intento salir: {i.value}",
                              description=(f"Una sesion de atacante en el senuelo intento conectarse a {i.value} (puertos {', '.join(map(str, sorted(i.ports)))}), "
                                           f"{i.count} vez/veces en {len(i.sessions)} sesion(es). Infraestructura elegida por el atacante: carga util o C2. "
                                           "Origen: telemetria sottrace del senuelo, un solo punto de observacion (confianza media)."),
                              indicator_types=["malicious-activity"], pattern=pat, pattern_type="stix", valid_from=ts(i.first_ms), confidence=confidence,
                              object_marking_refs=[marking.id],
                              external_references=[evidence(d, "evento de sottrace que prueba la observacion") for d in i.evidence])
        objs.append(ind)
        # el indicador indica las tecnicas de los comportamientos que lo produjeron
        for o in obs:
            if o.behavior == "egress-attempt" and o.details["ip"] == i.value:
                for t in o.techniques:
                    rels.append(stix2.Relationship(id=sid("relationship", ind.id, "indicates", t), relationship_type="indicates", source_ref=ind.id, target_ref=official[t].id,
                                                   created_by_ref=identity.id, created=ts(i.first_ms), modified=ts(i.first_ms), object_marking_refs=[marking.id]))

    for o in obs:
        sco = []
        if o.behavior == "egress-attempt":
            ip = stix2.IPv4Address(value=o.details["ip"])
            nt = stix2.NetworkTraffic(dst_ref=ip.id, dst_port=o.details["port"], protocols=["tcp"])
            sco = [ip, nt]
        elif o.behavior in ("persistence-install", "honeytoken-credential-read"):
            path = o.details["path"]
            parent, _, name = path.rpartition("/")
            d = stix2.Directory(path=parent or "/")
            f = stix2.File(name=name, parent_directory_ref=d.id)
            sco = [d, f]
        elif o.behavior == "lateral-pivot":
            tgt = (o.details.get("target") or "").split("->")[0]
            if tgt:
                sco = [stix2.IPv4Address(value=tgt)]
        if not sco:
            continue
        od = stix2.ObservedData(id=sid("observed-data", o.instance, o.boot, o.seq), created_by_ref=identity.id, created=ts(o.time_ms), modified=ts(o.time_ms),
                                first_observed=ts(o.time_ms), last_observed=ts(o.time_ms), number_observed=1, object_refs=[x.id for x in sco], object_marking_refs=[marking.id],
                                external_references=[evidence(o.doc_id, f"comportamiento «{o.behavior}» · sesion {o.instance}/{o.boot}/{o.conn_id}")])
        objs.extend(sco + [od])
        reports.setdefault(o.session, []).extend([od.id] + [x.id for x in sco])
        for t in o.techniques:
            rels.append(stix2.Relationship(id=sid("relationship", od.id, "related-to", t), relationship_type="related-to", source_ref=od.id, target_ref=official[t].id,
                                           created_by_ref=identity.id, created=ts(o.time_ms), modified=ts(o.time_ms), object_marking_refs=[marking.id],
                                           description=f"el comportamiento «{o.behavior}» corresponde a la tecnica {t}"))
    objs.extend(rels)

    # un informe por sesion de atacante: agrupa lo que hizo y sus indicadores
    sessions = {}
    for o in obs:
        sessions.setdefault(o.session, []).append(o)
    for sess, so in sorted(sessions.items()):
        t_first, t_last = min(x.time_ms for x in so), max(x.time_ms for x in so)
        members = set(reports.get(sess, []))
        for i in inds:
            if sess in i.sessions:
                members.add(sid("indicator", "ipv4", i.value))
        members |= {r.id for r in rels if r.source_ref in members}
        members |= {official[t].id for x in so for t in x.techniques}
        beh = sorted({x.behavior for x in so})
        rep = stix2.Report(id=sid("report", *sess), created_by_ref=identity.id, created=ts(t_first), modified=ts(t_last),
                           name=f"Sesion de atacante en el senuelo: {sess[0]} arranque {sess[1]} conexion {sess[2]}",
                           description=f"Comportamientos observados: {', '.join(beh)}. {len(so)} observaciones entre {ts(t_first).isoformat()} y {ts(t_last).isoformat()}.",
                           report_types=["observed-data"], published=ts(t_last), object_refs=sorted(members), object_marking_refs=[marking.id],
                           external_references=[evidence(x.doc_id, f"{x.behavior}") for x in so])
        objs.append(rep)
    # Cada objeto UNA sola vez: dos observaciones del mismo directorio (/etc) producen el mismo SCO determinista, y un paquete con ids repetidos hace que el conversor de MISP
    # devuelva «una version alterada del paquete» (se perdia el indicador).
    uniq, seen_ids = [], set()
    for o in objs:
        if o.id not in seen_ids:
            seen_ids.add(o.id)
            uniq.append(o)
    return stix2.Bundle(id=sid("bundle", *sorted({o.session for o in obs}), t0), objects=uniq, allow_custom=True)


def to_json(bundle):
    return json.dumps(json.loads(bundle.serialize()), indent=1, ensure_ascii=False) + "\n"


# Advertencias del validador que son DELIBERADAS (el resto, en objetos propios, falla el gate):
#   103  los ids son UUIDv5 deterministas y STIX 2.1 recomienda v4: es lo que hace idempotente la importacion en MISP (mismo contenido, mismo id).
#   301  el network-traffic lleva el destino pero no el puerto de ORIGEN: el evento de sottrace no lo trae.
# Las advertencias de los attack-pattern (302, 401) son de los objetos OFICIALES de MITRE (`x_mitre_*`), no nuestras.
ALLOWED_WARNING_CODES = {"103", "301"}


def own_warnings(warns):
    """Las advertencias que SI son nuestras y no estan en la lista de deliberadas."""
    import re
    bad = []
    for w in warns:
        m = re.match(r"(\S+): \{(\d+)\} (.*)", w)
        if m and not m.group(1).startswith("attack-pattern--") and m.group(2) not in ALLOWED_WARNING_CODES:
            bad.append(w)
    return bad


def validate(text):
    """Resultado del validador oficial de OASIS: (es_valido, [errores], [advertencias])."""
    import stix2validator
    r = stix2validator.validate_string(text, stix2validator.ValidationOptions(version="2.1"))
    errs = [str(e) for e in r.errors]
    warns = []
    for x in getattr(r, "warnings", []) or []:
        warns.append(str(x))
    return r.is_valid, errs, warns
