#!/usr/bin/env python3
"""sotOs · Fase 5 · intelctl: de lo que un atacante hizo dentro del engano a inteligencia y deteccion, en un solo paso.

  process   lee el directorio de exportacion de sothostd (events-*.ndjson) y, por cada sesion de atacante (conexion de red con comportamientos observados):
              observaciones + IoC            observations.json
              paquete STIX 2.1 validado      bundle-conn<N>.stix.json
              reglas Sigma GENERADAS         rules/*.yml        (se cargan con `siemctl.py setup --extra-rules <out>/rules`)
              grafo de procedencia           graph/conn<N>/provenance-{generic,sysmon}.json   (para Graph Hunter)
            y, con --misp, importa cada paquete en MISP (idempotente: el evento tiene un uuid determinista).

Lo que NO produce, dicho: dominios, lineas de comandos y hashes (sottrace no los emite).  Ver docs/management-plane.md §10.
Usage: host/intel/intelctl.py process --export <dir> --out <dir> [--misp] [--publish]
"""
import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "siem"))
import env  # noqa: E402

if __name__ == "__main__":
    env.reexec_in_env(__file__, sys.argv[1:])       # stix2, el validador y PyMISP viven en el entorno aislado; SKIP (exit 0) si no se puede construir

import attack, extract, gh_export, sigmagen, stix_export   # noqa: E402


def load_export(export_dir):
    evs = []
    for f in sorted(pathlib.Path(export_dir).glob("events-*.ndjson")):
        evs += [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines() if l.strip()]
    evs.sort(key=lambda e: e["unmapped"]["sotos"]["seq"])
    return evs


def attacker_observations(events):
    """Las observaciones de las sesiones de red (conn_id != 0).  El sondeo de temporizacion es de un programa del operador, no de un atacante: queda afuera."""
    return [o for o in extract.observations(events) if o.conn_id != 0 and o.behavior != "env-probe-timing"]


def process(events, out_dir, misp=False, publish=False):
    """Devuelve un resumen y escribe los archivos en `out_dir`.  Un paquete STIX (y, con `misp`, un evento de MISP) POR SESION de atacante; las reglas Sigma salen de la UNION de los
    IoC de todas las sesiones (una regla estable por tipo de log: cada sesion nueva la actualiza).  MISP correlaciona los eventos entre si por los atributos que comparten (la misma IP)."""
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    obs = attacker_observations(events)
    if not obs:
        return {"observations": 0, "indicators": [], "sessions": []}
    inds = extract.indicators(obs)
    ds = attack.ensure_dataset()
    sessions = sorted({o.session for o in obs})
    summary = {"observations": len(obs), "indicators": [i.value for i in inds], "sessions": sessions, "bundles": {}, "stix_warnings_own": [], "misp": {}, "rules": [], "graphs": {}}
    (out / "observations.json").write_text(json.dumps(
        {"observations": [{"behavior": o.behavior, "session": list(o.session), "doc_id": o.doc_id, "time_ms": o.time_ms, "details": o.details, "techniques": o.techniques} for o in obs],
         "indicators": [{"kind": i.kind, "value": i.value, "ports": i.ports, "first_ms": i.first_ms, "last_ms": i.last_ms, "count": i.count, "sessions": [list(x) for x in i.sessions],
                         "evidence": i.evidence} for i in inds]}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    uuids = []
    for sess in sessions:
        so = [o for o in obs if o.session == sess]
        text = stix_export.to_json(stix_export.build(so, extract.indicators(so), ds))
        ok, errs, warns = stix_export.validate(text)
        if not ok:
            raise SystemExit(f"FAIL · el paquete STIX de la sesion {sess} no valida: {errs[:3]}")
        path = out / f"bundle-conn{sess[2]}.stix.json"
        path.write_text(text, encoding="utf-8")
        summary["bundles"][sess[2]] = str(path)
        summary["stix_warnings_own"] += stix_export.own_warnings(warns)
        if misp:
            import mispctl
            r = mispctl.import_stix(text, publish=publish)
            summary["misp"][sess[2]] = r
            uuids.append(r["uuid"])
        files = gh_export.write(events, out / "graph" / f"conn{sess[2]}", conn_id=sess[2])
        summary["graphs"][sess[2]] = {k: str(v) for k, v in files.items()}
    rules = sigmagen.generate(obs, inds, misp_uuid=uuids[0] if uuids else None)
    if rules:
        (out / "rules").mkdir(exist_ok=True)
        for r in rules:
            (out / "rules" / f"{r['name']}.yml").write_text(r["text"], encoding="utf-8")
            summary["rules"].append({"name": r["name"], "category": r["category"]})
    (out / "summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    return summary


def cmd_process(args):
    events = load_export(args.export)
    if not events:
        print(f"sin eventos en {args.export}"); return 1
    s = process(events, args.out, misp=args.misp, publish=args.publish)
    print(json.dumps(s, indent=1, ensure_ascii=False, default=str))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("process"); p.add_argument("--export", required=True); p.add_argument("--out", required=True)
    p.add_argument("--misp", action="store_true"); p.add_argument("--publish", action="store_true"); p.set_defaults(fn=cmd_process)
    a = ap.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
