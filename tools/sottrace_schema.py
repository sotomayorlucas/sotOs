#!/usr/bin/env python3
"""sottrace schema v1 · el CONTRATO EJECUTABLE del export NDJSON.

Una tabla (KINDS, abajo) es la fuente de verdad de que clase OCSF, que actividad, que severidad, que cuerpo y que campos
de fabricante lleva cada tipo de evento.  De ella sale el JSON Schema que se publica
(docs/schemas/sottrace-event-v1.schema.json), y contra ella se valida el flujo real.  Tres subcomandos:

  emit    escribe el JSON Schema generado
  sync    falla si el schema commiteado no es el que sale de la tabla, o si la tabla y el enum SG_EV_* de
          include/sotguard/event.h dejaron de coincidir.  Es lo que impide que alguien agregue un tipo de evento al
          kernel y se olvide del contrato.
  check   valida un archivo NDJSON.  --view guest: lo que EMITE el invitado.  --view host: lo que ESCRIBE el daemon del
          host (la linea del invitado + `time` + `unmapped.sotos`).  --strict-stream: ninguna linea que no sea un evento.

POR QUE ES CERRADO (additionalProperties: false por tipo de evento): un campo nuevo en el serializador del invitado sin
tocar esta tabla falla en el test de sottrace_unit, no en produccion.  El precio es que agregar un campo es tocar dos
sitios; es el precio de que el esquema diga la verdad.

LEE BYTES Y DECODIFICA UTF-8 ESTRICTO: los otros chequeos del repo abren el archivo con errors='replace', que esconde
justo el defecto que este contrato existe para atrapar (un byte 0xFF en un nombre de archivo sale como UTF-8 invalido).

Requiere `jsonschema` (Draft 2020-12).
"""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "docs" / "schemas" / "sottrace-event-v1.schema.json"
EVENT_H = ROOT / "include" / "sotguard" / "event.h"
DOC_PATH = ROOT / "docs" / "management-plane.md"
DOC_BEGIN, DOC_END = "<!-- kinds:begin (generado por tools/sottrace_schema.py · no editar) -->", "<!-- kinds:end -->"

SCHEMA_VERSION = "1.2"          # menor: campo/tipo nuevo ADITIVO · mayor: renombrar, quitar, cambiar el tipo o el sentido

CLASS_NAMES = {0: "Base Event", 1001: "File System Activity", 1007: "Process Activity",
               2004: "Detection Finding", 4001: "Network Activity", 4003: "DNS Activity"}
ACTIVITY_NAMES = {(1007, 1): "Launch", (0, 4): "Provenance", (1001, 2): "Read", (1001, 3): "Update", (1001, 14): "Open",
                  (4001, 1): "Open", (4001, 2): "Close", (4001, 6): "Traffic",
                  (4003, 1): "Query", (2004, 1): "Create", (1007, 6): "Other",
                  (0, 1): "Input Line", (0, 2): "Events Lost", (0, 3): "Clock Anchor"}

# (sot_kind, nombre, clase, actividad, severidades posibles, cuerpo, campos de fabricante obligatorios en `unmapped`)
#
# Un tipo SIN cuerpo (None) no es un olvido: el serializador no le pone nada.  Los tres de 4001/Traffic
# (RESPONSE_PROFILE_SERVED, CANARY_SCREENSHOT, INPUT_INJECT) son INDISTINGUIBLES por los campos OCSF y solo se
# distinguen por `unmapped.sot_kind` -- por eso quien escriba reglas (Sigma, Fase 4) tiene que usar ese campo.
KINDS = [
    # sot_kind 0 = «esto no es un evento del invitado, es un AVISO DEL CANAL».  Dos avisos, que se distinguen por la
    # actividad (por eso la rama de abajo discrimina por sot_kind Y activity_id para el kind 0).
    (0,  "LOSS_NOTICE",             0,    2,  [3],     None,       {"lost": "u64", "ring": "ring"}),
    (0,  "CLOCK_ANCHOR",            0,    3,  [1],     None,       {}),
    (1,  "FS_READ",                 1001, 2,  [1],     "file",     {}),
    (2,  "FS_WRITE",                1001, 3,  [1],     "file",     {}),
    (3,  "FS_OPEN",                 1001, 14, [1],     "file",     {}),
    (4,  "NET_CONNECT",             4001, 1,  [2],     "net_out",  {}),
    (5,  "NET_SEND",                4001, 6,  [1],     "net_out",  {}),
    (6,  "NET_RECV",                4001, 6,  [1],     "net_out",  {}),
    (7,  "DNS_LOOKUP",              4003, 1,  [2],     "dns",      {}),
    (8,  "PLEDGE_VIOL",             1007, 6,  [1],     None,       {}),
    (9,  "FAULT_SYSCALL",           1007, 6,  [1],     None,       {}),
    (10, "GRAPH_CURVATURE_RANSOM",  1007, 6,  [1],     None,       {}),
    (11, "GRAPH_CURVATURE_LATERAL", 1007, 6,  [1],     None,       {}),
    (12, "CANARY_READ",             1001, 2,  [4],     "file",     {"honeytoken": "true"}),
    (13, "SYSCALL_ENTER",           1007, 6,  [1],     "sys_enter", {}),
    (14, "SYSCALL_EXIT",            1007, 6,  [1],     "sys_exit", {}),
    (15, "TIER_ASSIGN",             2004, 1,  [2, 4],  "finding:deception-tier",   {"old": "u32", "new": "u32"}),
    (16, "INBOUND_ACCEPT",          4001, 1,  [2],     "net_in",   {}),
    (17, "CONN_CLOSE",              4001, 2,  [1],     "net_close", {}),
    (18, "ISOLATED_WRITE_DROP",     1001, 3,  [3],     "file:denied", {}),
    (19, "RESPONSE_PROFILE_SERVED", 4001, 6,  [1],     None,       {}),
    (20, "CANARY_SCREENSHOT",       4001, 6,  [1],     None,       {}),
    (21, "INPUT_INJECT",            4001, 6,  [1],     None,       {}),
    (22, "FORKBOMB_QUARANTINED",    2004, 1,  [4],     "finding:resource-abuse",   {}),
    (23, "PERSISTENCE_INSTALL",     1001, 3,  [4],     "file",     {"contained": "true"}),
    (24, "PACKAGE_INSTALL",         1001, 3,  [1],     "file",     {}),
    (25, "LIFECYCLE_STATE",         1007, 6,  [1],     None,       {"old": "u32", "new": "u32"}),
    (26, "INPUT_CADENCE",           0,    1,  [1],     "cadence",  {}),
    (27, "LATERAL_PIVOT",           2004, 1,  [4],     "finding:lateral-movement", {"target": "path", "landed": "bool"}),
    (28, "PRIVOP_ATTEMPT",          1007, 6,  [1],     None,       {}),
    (29, "CRED_CHANGE",             1007, 6,  [1],     None,       {}),
    (30, "ENV_PROBE",               2004, 1,  [4],     "finding:sandbox-evasion",
                                                                   {"probe_rdtsc": "u32", "probe_cpuid": "u32"}),
    (31, "PROC_SPAWN",              1007, 1,  [1],     "proc_launch", {"synth": "bool"}),
    (32, "DAVE_PROV",               0,    4,  [1],     None,       {"dseq": "u64", "nt": "u32", "pred": "u32", "objk": "u32", "status": "u32",
                                                                    "object": "u64", "capset": "u64", "extra": "u64", "npid": "u32", "tid": "u32",
                                                                    "plost": "u64"}),
]

# claves de primer nivel que aporta cada cuerpo
BODY_KEYS = {"file": ["file", "count", "action_id", "action"],
             "net_out": ["dst_endpoint", "connection_info", "traffic"],
             "net_in": ["src_endpoint", "dst_endpoint", "connection_info"],
             "net_close": ["traffic"], "dns": ["query", "answers"], "finding": ["finding_info"],
             "sys_enter": ["syscall"], "sys_exit": ["syscall"], "cadence": ["cadence"], "proc_launch": ["process"]}

U64 = {"type": "integer", "minimum": 0, "maximum": 2**64 - 1}
U32 = {"type": "integer", "minimum": 0, "maximum": 2**32 - 1}
# El invitado escribe `path` en un char[64]: hasta 63 caracteres.  Decodificado, no escapado.
PATH = {"type": "string", "maxLength": 63}
IPV4 = {"type": "string", "pattern": r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$"}
PORT = {"type": "integer", "minimum": 0, "maximum": 65535}
UNMAPPED_TYPES = {"u64": U64, "u32": U32, "path": PATH, "bool": {"type": "boolean"}, "true": {"const": True},
                  "ring": {"type": "integer", "minimum": 0, "maximum": 8}}


def defs():
    obj = lambda props, req=None: {"type": "object", "additionalProperties": False,
                                   "required": req if req is not None else list(props), "properties": props}
    return {
        "u64": U64, "u32": U32,
        "metadata": obj({
            "uid": {"type": "integer", "minimum": 1, "maximum": 2**64 - 1,
                    "description": "id propio del evento: global, monotonico, 0 nunca es un id valido"},
            "version": {"const": "1.3.0", "description": "version de OCSF"},
            "product": obj({"name": {"const": "sotOS"}, "vendor_name": {"const": "BASE4"},
                            "feature": obj({"name": {"const": "sottrace"}})})}),
        "actor": obj({"process": obj({"pid": U32})}),
        "process": obj({"pid": U32}),                  # OCSF Process Activity: el proceso LANZADO (el hijo); el padre es `actor.process`
        # La PERSONALIDAD (1.1): el SO que la celda que origino el evento afirma ser, en el campo estandar de OCSF.  Windows = daVE, Linux = lucAs.
        "device": obj({"os": obj({"type_id": {"enum": [100, 200, 300],
                                              "description": "OCSF os_type_id: 100 Windows (daVE) · 200 Linux (lucAs) · 300 macOS"}})}),
        "file": obj({"type_id": {"const": 1}, "path": PATH}),
        "endpoint_ip_port": obj({"ip": IPV4, "port": PORT}),
        "endpoint_port": obj({"port": PORT}),
        "traffic_out": obj({"bytes": U64}),
        "traffic_close": obj({"bytes_in": U64, "bytes_out": U32}),
        "query": obj({"hostname": {"type": "string", "maxLength": 63}}),
        "answers": {"type": "array", "minItems": 1, "maxItems": 1, "items": obj({"rdata": IPV4})},
        "syscall_enter": obj({"nr": U32, "args": {"type": "array", "minItems": 6, "maxItems": 6, "items": U64},
                              "rip": U64}),
        "syscall_exit": obj({"nr": U32, "ret": {"type": "integer", "minimum": -2**63, "maximum": 2**63 - 1},
                             "rip": U64}),
        "cadence": obj({"bytes": U64, "span_ticks": U64, "max_gap_ticks": U64, "idle_ticks": U64,
                        "backspaces": U32, "line_end": {"type": "boolean"},
                        "sample": {"enum": ["arrival", "consumption"]}}),
    }


def conn_info(direction_id, direction):
    return {"type": "object", "additionalProperties": False, "required": ["direction_id", "direction"],
            "properties": {"direction_id": {"const": direction_id}, "direction": {"const": direction}}}


def finding(kind_type):
    return {"type": "object", "additionalProperties": False, "required": ["title", "types"],
            "properties": {"title": {"type": "string", "maxLength": 80},
                           "types": {"type": "array", "minItems": 1, "maxItems": 1, "items": {"const": kind_type}}}}


def kind_branch(kind, name, cls, act, sevs, body, extras):
    ref = lambda n: {"$ref": f"#/$defs/{n}"}
    unmapped_props = {"tsc": ref("u64"), "sot_kind": {"const": kind}, "conn_id": {"type": "integer", "minimum": 0,
                      "maximum": 65535}, "parent_uid": ref("u64")}
    unmapped_props.update({k: UNMAPPED_TYPES[t] for k, t in extras.items()})
    props = {"class_uid": {"const": cls}, "class_name": {"const": CLASS_NAMES[cls]},
             "activity_id": {"const": act}, "activity_name": {"const": ACTIVITY_NAMES[(cls, act)]},
             "category_uid": {"const": cls // 1000}, "type_uid": {"const": cls * 100 + act},
             "severity_id": {"enum": sevs}, "metadata": ref("metadata"), "actor": ref("actor"),
             "unmapped": {"type": "object", "additionalProperties": False,
                          "required": list(unmapped_props), "properties": unmapped_props}}
    base = None
    if body:
        base, _, tag = body.partition(":")
        if base == "file":
            denied = tag == "denied"
            props.update({"file": ref("file"), "count": ref("u64"),
                          "action_id": {"const": 2 if denied else 1},
                          "action": {"const": "Denied" if denied else "Allowed"}})
        elif base == "net_out":
            props.update({"dst_endpoint": ref("endpoint_ip_port"), "connection_info": conn_info(2, "Outbound"),
                          "traffic": ref("traffic_out")})
        elif base == "net_in":
            props.update({"src_endpoint": ref("endpoint_ip_port"), "dst_endpoint": ref("endpoint_port"),
                          "connection_info": conn_info(1, "Inbound")})
        elif base == "net_close":
            props["traffic"] = ref("traffic_close")
        elif base == "dns":
            props.update({"query": ref("query"), "answers": ref("answers")})
        elif base == "finding":
            props["finding_info"] = finding(tag)
        elif base == "sys_enter":
            props["syscall"] = ref("syscall_enter")
        elif base == "sys_exit":
            props["syscall"] = ref("syscall_exit")
        elif base == "cadence":
            props["cadence"] = ref("cadence")
        elif base == "proc_launch":
            props["process"] = ref("process")
    if kind != 0:                                       # los avisos del canal no los origina ninguna celda: no tienen personalidad
        props["device"] = ref("device")
    cond = {"required": ["unmapped"], "properties": {"unmapped": {"required": ["sot_kind"],
                                                                  "properties": {"sot_kind": {"const": kind}}}}}
    if kind == 0:                                       # los avisos comparten sot_kind: los separa la actividad
        cond["required"].append("activity_id")
        cond["properties"]["activity_id"] = {"const": act}
    return {"if": cond,
            "then": {"title": name, "type": "object", "additionalProperties": False,
                     "required": list(props), "properties": props}}


def build_schema():
    host_sotos = {"type": "object", "additionalProperties": False,
                  "required": ["schema", "instance", "boot", "seq", "received_ms", "time_source", "image"],
                  "properties": {
                      "schema": {"const": 1, "description": "version MAYOR del contrato"},
                      "instance": {"type": "string", "minLength": 1,
                                   "description": "que VM: lo sabe el daemon, que es quien la lanzo"},
                      "boot": {"type": "integer", "minimum": 1,
                               "description": "arranque de la VM (1.2): el `metadata.uid` del invitado se reinicia en cada arranque, asi que (instance, boot, uid) identifica un evento"},
                      "seq": {"type": "integer", "minimum": 1,
                              "description": "secuencia de recepcion POR INSTANCIA, a traves de los arranques; un hueco es perdida del lado host (o un duplicado descartado: `unmapped.sotos` no lo distingue, las metricas si)"},
                      "received_ms": {"type": "integer", "minimum": 0,
                                      "description": "reloj del host cuando llego la linea (la verdad autoritativa)"},
                      "time_source": {"enum": ["tsc-fit", "receive"],
                                      "description": "como se calculo `time`: ajuste de anclas TSC o la recepcion"},
                      "image": {"type": "string", "description": "build de la imagen (commit corto de PROVENANCE)"}}}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sotos.invalid/schemas/sottrace-event-v1.schema.json",
        "title": "sottrace event v1",
        "description": ("GENERADO por tools/sottrace_schema.py -- no editar a mano.  `guestLine` es lo que emite el "
                        "invitado por COM2; `hostEnvelope` es lo que agrega el daemon del host para escribir su registro. "
                        f"Version del contrato {SCHEMA_VERSION}: un campo o tipo ADITIVO sube el menor y los consumidores "
                        "DEBEN ignorar lo que no conozcan; renombrar, quitar, cambiar el tipo o el sentido sube el mayor."),
        "$ref": "#/$defs/guestLine",
        "$defs": {**defs(), "hostEnvelope": {
                      "type": "object", "required": ["time", "unmapped"],
                      "properties": {"time": {"type": "integer", "minimum": 0,
                                              "description": "ms desde epoch · lo pone el HOST, nunca el invitado"},
                                     "time_dt": {"type": "string",
                                                 "description": "ISO 8601 de `time`; OCSF lo admite junto a `time`"},
                                     "unmapped": {"type": "object", "required": ["sotos"],
                                                  "properties": {"sotos": host_sotos}}}},
                  "guestLine": {
                      "type": "object", "required": ["unmapped"],
                      "properties": {"time": False,
                                     "unmapped": {"type": "object", "required": ["sot_kind"],
                                                  "properties": {"sot_kind": {"enum": sorted({k[0] for k in KINDS})}}}},
                      "allOf": [kind_branch(*k) for k in KINDS]}},
    }


def schema_text():
    return json.dumps(build_schema(), indent=1, ensure_ascii=False, sort_keys=False) + "\n"


def kinds_markdown():
    """La tabla de mapeo sot_kind -> OCSF para el documento: sale de KINDS, asi que no puede mentir."""
    rows = ["| `sot_kind` | tipo | clase OCSF | actividad | severidad | cuerpo | campos extra en `unmapped` |",
            "|---:|---|---|---|---|---|---|"]
    for kind, name, cls, act, sevs, body, extras in KINDS:
        rows.append("| {} | `{}` | {} {} | {} {} | {} | {} | {} |".format(
            kind, name, cls, CLASS_NAMES[cls], act, ACTIVITY_NAMES[(cls, act)],
            "/".join(map(str, sevs)), (body.replace(":", " · ") if body else "—"),
            ", ".join(f"`{k}`" for k in extras) or "—"))
    return "\n".join(rows)


def doc_with_block(text):
    a, b = text.index(DOC_BEGIN) + len(DOC_BEGIN), text.index(DOC_END)
    return text[:a] + "\n" + kinds_markdown() + "\n" + text[b:]


def event_h_kinds():
    src = EVENT_H.read_text(encoding="utf-8")
    m = re.search(r"typedef enum \{(.*?)\} sotguard_event_type_t;", src, re.S)
    return {int(v): n for n, v in re.findall(r"SG_EV_([A-Z_0-9]+)\s*=\s*(\d+)", m.group(1)) if int(v) != 0}


def cmd_emit(args):
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(schema_text(), encoding="utf-8")
    print(f"escrito {out} ({out.stat().st_size} bytes, {len(KINDS)} tipos)")
    if DOC_PATH.exists() and DOC_BEGIN in DOC_PATH.read_text(encoding="utf-8"):
        DOC_PATH.write_text(doc_with_block(DOC_PATH.read_text(encoding="utf-8")), encoding="utf-8")
        print(f"actualizado el bloque de tipos de {DOC_PATH.relative_to(ROOT)}")
    return 0


def cmd_sync(args):
    bad = 0
    table = {k[0]: k[1] for k in KINDS if k[0] != 0}
    header = event_h_kinds()
    if table != header:
        bad = 1
        for k in sorted(set(table) | set(header)):
            if table.get(k) != header.get(k):
                print(f"DESFASE · sot_kind {k}: tabla={table.get(k)} event.h={header.get(k)}")
        print("FAIL · la tabla del contrato y el enum SG_EV_* de event.h ya no coinciden: "
              "agregar un tipo de evento exige agregarlo ACA y regenerar el schema")
    else:
        print(f"OK · los {len(table)} tipos de la tabla coinciden con el enum de event.h")
    if not SCHEMA_PATH.exists() or SCHEMA_PATH.read_text(encoding="utf-8") != schema_text():
        bad = 1
        print(f"FAIL · {SCHEMA_PATH.relative_to(ROOT)} no es el que sale de la tabla: "
              "corre `python3 tools/sottrace_schema.py emit`")
    else:
        print(f"OK · {SCHEMA_PATH.relative_to(ROOT)} es el que sale de la tabla")
    if DOC_PATH.exists():
        text = DOC_PATH.read_text(encoding="utf-8")
        if DOC_BEGIN not in text or DOC_END not in text:
            bad = 1
            print(f"FAIL · {DOC_PATH.relative_to(ROOT)} perdio los marcadores del bloque de tipos")
        elif doc_with_block(text) != text:
            bad = 1
            print(f"FAIL · la tabla de tipos de {DOC_PATH.relative_to(ROOT)} no es la que sale de la tabla del "
                  "contrato: corre `python3 tools/sottrace_schema.py emit`")
        else:
            print(f"OK · la tabla de tipos de {DOC_PATH.relative_to(ROOT)} es la que sale de la tabla")
    return bad


def load_validators():
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        print("FAIL · falta el paquete `jsonschema`", file=sys.stderr)
        sys.exit(2)
    schema = build_schema()
    return (Draft202012Validator(schema),
            Draft202012Validator({"$ref": "#/$defs/hostEnvelope", "$defs": schema["$defs"]}))


def cmd_check(args):
    guest, envelope = load_validators()
    anchor_re = re.compile(rb"^\[sottrace\] tsc-anchor tsc=[0-9]+$")
    raw = pathlib.Path(args.file).read_bytes()
    seen_kinds, n_events, bad = set(), 0, 0
    for lineno, rawline in enumerate(raw.split(b"\n"), 1):
        rawline = rawline.rstrip(b"\r")
        if not rawline.strip():
            continue
        if not rawline.startswith(b"{"):
            if args.strict_stream and not anchor_re.match(rawline):
                bad += 1
                print(f"linea {lineno}: NO es un evento ni un ancla: {rawline[:80]!r}")
            continue                                    # texto del operador en un flujo compartido: no es de este contrato
        try:
            text = rawline.decode("utf-8")                # ESTRICTO: un byte suelto es un defecto del invitado
        except UnicodeDecodeError as e:
            bad += 1
            print(f"linea {lineno}: UTF-8 INVALIDO · {e}")
            continue
        try:
            ev = json.loads(text)
        except json.JSONDecodeError as e:
            bad += 1
            print(f"linea {lineno}: JSON INVALIDO · {e} · {text[:100]!r}")
            continue
        n_events += 1
        if args.view == "host":
            errs = [e for e in envelope.iter_errors(ev)]
            ev = json.loads(text)
            ev.pop("time", None)
            ev.pop("time_dt", None)
            ev.get("unmapped", {}).pop("sotos", None)
        else:
            errs = []
        errs += sorted(guest.iter_errors(ev), key=lambda e: list(e.path))
        if errs:
            bad += 1
            if bad <= 8:
                e = errs[0]
                print(f"linea {lineno}: CONTRATO ROTO · {'/'.join(map(str, e.absolute_path)) or '(raiz)'}: "
                      f"{e.message[:140]} · sot_kind={ev.get('unmapped', {}).get('sot_kind')}")
            continue
        seen_kinds.add(ev["unmapped"]["sot_kind"])
    if args.require_kinds:
        missing = set(args.require_kinds) - seen_kinds
        if missing:
            bad += 1
            print(f"FALTAN tipos: {sorted(missing)} (vistos {sorted(seen_kinds)})")
    if args.min and n_events < args.min:
        bad += 1
        print(f"FAIL · {n_events} eventos, se esperaban al menos {args.min}")
    verdict = "PASS" if not bad else "FAIL"
    print(f"{verdict} · {n_events} eventos contra el contrato v{SCHEMA_VERSION} (vista {args.view}), "
          f"{bad} violacion(es) · tipos vistos: {sorted(seen_kinds)}")
    return 1 if bad else 0


def cmd_selftest(args):
    """La vista HOST antes de que exista el daemon: se envuelve una linea valida del invitado con el sobre del host y
    se comprueba que (a) pasa, (b) cada campo del sobre es OBLIGATORIO, (c) el invitado no puede escribir `time` ni
    `unmapped.sotos`.  Sin esto el contrato del host seria prosa hasta la Fase 3."""
    import copy
    guest, envelope = load_validators()
    base = {"class_uid": 0, "class_name": "Base Event", "activity_id": 3, "activity_name": "Clock Anchor",
            "category_uid": 0, "type_uid": 3, "severity_id": 1,
            "metadata": {"uid": 7, "version": "1.3.0", "product": {"name": "sotOS", "vendor_name": "BASE4",
                                                                   "feature": {"name": "sottrace"}}},
            "actor": {"process": {"pid": 0}},
            "unmapped": {"tsc": 123, "sot_kind": 0, "conn_id": 0, "parent_uid": 0}}
    host = copy.deepcopy(base)
    host["time"] = 1760000000000
    host["unmapped"]["sotos"] = {"schema": 1, "instance": "lab-01", "boot": 1, "seq": 1, "received_ms": 1760000000123,
                                 "time_source": "receive", "image": "f0a9e860"}
    fails = 0

    def verdict(ev, host_view):
        e = copy.deepcopy(ev)
        errs = list(envelope.iter_errors(e)) if host_view else []
        e.pop("time", None); e.pop("time_dt", None); e.get("unmapped", {}).pop("sotos", None)
        return not errs and not list(guest.iter_errors(e)) if host_view else not list(guest.iter_errors(ev))

    def expect(name, ok, want):
        nonlocal fails
        good = ok == want
        fails += 0 if good else 1
        print(f"{'OK  ' if good else 'FAIL'} · {name}")

    expect("un registro del host bien formado pasa", verdict(host, True), True)
    expect("la linea del invitado SIN sobre pasa como linea de invitado", verdict(base, False), True)
    expect("el invitado NO puede escribir `time` (es del host)", verdict(host, False), False)
    for campo in ("schema", "instance", "boot", "seq", "received_ms", "time_source", "image"):
        h = copy.deepcopy(host); del h["unmapped"]["sotos"][campo]
        expect(f"`unmapped.sotos.{campo}` es obligatorio en el registro del host", verdict(h, True), False)
    h = copy.deepcopy(host); del h["time"]
    expect("`time` es obligatorio en el registro del host", verdict(h, True), False)
    h = copy.deepcopy(host); h["unmapped"]["sotos"]["seq"] = 0
    expect("`seq` empieza en 1 (0 no es una recepcion)", verdict(h, True), False)
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("emit"); e.add_argument("--out", default=str(SCHEMA_PATH)); e.set_defaults(fn=cmd_emit)
    s = sub.add_parser("sync"); s.set_defaults(fn=cmd_sync)
    c = sub.add_parser("check")
    c.add_argument("file"); c.add_argument("--view", choices=["guest", "host"], default="guest")
    c.add_argument("--strict-stream", action="store_true",
                   help="toda linea no vacia debe ser un evento (o un ancla `[sottrace] tsc-anchor`)")
    c.add_argument("--require-kinds", type=lambda s: [int(x) for x in s.split(",")], default=[])
    c.add_argument("--min", type=int, default=0)
    c.set_defaults(fn=cmd_check)
    t = sub.add_parser("selftest"); t.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
