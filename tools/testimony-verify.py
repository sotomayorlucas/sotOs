#!/usr/bin/env python3
"""sotOs · comprueba el testimonio desde AFUERA de la maquina (decision 5 del ADR 0013).

    testimony-verify.py CANAL [DETALLE.ndjson] [--arranque N]

CANAL es lo que salio por la UART de procd (include/procd/witness.h) y DETALLE lo que orch exporto por COM2.  El
primero lo escribe procd; el segundo, orch, que es quien miente.  Se comprueba:

  1. las lineas estan enteras (suma de control) y su `n` no salta: un hueco es una linea perdida o sacada;
  2. el tier de cada caja sigue desde donde habia quedado;
  3. con el detalle: cada resumen se rehace con las lineas de orch (include/sottrace/commit.h).  Si no da, orch
     conto despues algo distinto de lo que habia comprometido, o falta una linea.  Un evento que se quedo sin
     resumen mas de --espera ticks (2^33: unos segundos) es un orch que dejo de comprometerse, o un canal atascado;
  4. con el detalle: cada cambio de tier que orch conto habia salido antes por el canal (TSC de la misma maquina).

Un archivo puede traer varios arranques (append=on).  El canal se comprueba en todos; el detalle, contra uno: el
ultimo, o --arranque N.

Salida: 0 PASS · 1 FAIL · 2 INCONCLUSIVE (no hay con que comparar)
"""
import argparse
import bisect
import collections
import hashlib
import json
import re
import sys

LINE = re.compile(rb"(.*) \*([0-9a-f]{8})")
FIELDS = {
    "sotos-testimonio": {"v", "n", "tsc"},
    "nace": {"n", "caja", "pid", "padre", "a", "tsc", "prog"},
    "tier": {"n", "caja", "pid", "padre", "de", "a", "tsc", "prog"},
    "detalle": {"n", "hasta", "eventos", "perdidos", "tsc", "sha256"},
}
NOT_NUMBERS = {"prog", "sha256"}
FLOOD = {13, 14}  # SYSCALL_ENTER / SYSCALL_EXIT: caudal, no se resumen
TIER_ASSIGN = 15


def fnv1a(data):
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def parse(raw):
    """Una linea del canal, o None si no esta entera."""
    m = LINE.fullmatch(raw)
    if not m or fnv1a(m[1]) != int(m[2], 16):
        return None
    kind, *pairs = m[1].decode("ascii", "replace").split(" ")
    row = dict(p.split("=", 1) for p in pairs if "=" in p)
    if kind not in FIELDS or set(row) != FIELDS[kind] or len(pairs) != len(row):
        return None
    try:
        return {"kind": kind, **{k: v if k in NOT_NUMBERS else int(v) for k, v in row.items()}}
    except ValueError:
        return None


def boots(path):
    """[(lineas, rotas)] por arranque.  La ultima linea sin fin de renglon es un envio a medias."""
    out = []
    with open(path, "rb") as f:
        for raw in f.read().split(b"\n"):
            raw = raw.rstrip(b"\r")
            if not raw:
                continue
            row = parse(raw)
            if row and row["kind"] == "sotos-testimonio":
                # el mismo renglon otra vez, sin nada en el medio, es un reintento
                if not out or out[-1][0][-1]["kind"] != "sotos-testimonio":
                    out.append(([], []))
                out[-1][0].append(row)
            elif not out:
                out.append(([{"kind": "sin-cabecera", "n": -1}], [raw]))
            elif row:
                out[-1][0].append(row)
            else:
                out[-1][1].append(raw)
    return out


def check_channel(rows, broken):
    bad, last = [], {}
    if rows[0]["kind"] != "sotos-testimonio":
        bad.append("el canal no empieza por su cabecera")
    for row in rows:
        last[row["n"]] = row  # vale la ultima con cada n
    facts = [last[n] for n in sorted(last)]
    seq = [r["n"] for r in rows]
    if seq != sorted(seq):
        bad.append("las lineas estan fuera de orden")
    missing = sorted(set(range(max(last) + 1)) - set(last))
    if missing:
        bad.append(f"faltan lineas: n={','.join(map(str, missing[:8]))}")
    tier, orphans = {}, 0
    for r in facts:
        if r["kind"] == "nace":
            tier[(r["caja"], r["pid"])] = r["a"]
        elif r["kind"] == "tier":
            key = (r["caja"], r["pid"])
            if key in tier and tier[key] != r["de"]:
                bad.append(f"n={r['n']}: la caja {r['caja']} (pid {r['pid']}) estaba en {tier[key]} y dice salir de {r['de']}")
            elif key not in tier and r["de"] != 0:
                orphans += 1  # hija de una caja contenida: hereda el tier sin linea propia
            tier[key] = r["a"]
    n = {k: sum(r["kind"] == k for r in facts) for k in ("nace", "tier", "detalle")}
    print(f"canal   · {len(facts)} lineas: {n['nace']} nacen contenidas, {n['tier']} cambios de tier, {n['detalle']} resumenes"
          f" · {len(broken)} rotas, {len(rows) - len(facts)} repetidas · {orphans} heredaron su tier")
    return facts, bad


def check_detail(facts, path, patience):
    bad, events = [], {}
    with open(path, "rb") as f:
        for raw in f.read().split(b"\n"):
            raw = raw.rstrip(b"\r")
            try:
                e = json.loads(raw)
                kind, uid = e["unmapped"]["sot_kind"], int(e["metadata"]["uid"])
            except (ValueError, KeyError, TypeError):
                continue
            if kind != 0 and kind not in FLOOD:
                if uid in events and events[uid][0] != raw:
                    bad.append(f"uid={uid}: orch lo conto dos veces, distinto")
                events[uid] = (raw, e)
    commits = [r for r in facts if r["kind"] == "detalle"]
    ids = sorted(events)
    prev, since, proven, at = b"\0" * 32, 0, 0, 0
    for c in commits:
        end = max(at, bisect.bisect_right(ids, c["hasta"]))
        batch, at = [events[u][0] for u in ids[at:end]], end
        h = hashlib.sha256(prev)
        for raw in batch:
            h.update(raw + b"\n")
        if h.hexdigest() == c["sha256"]:
            proven += len(batch)
        else:
            why = "alguna cambio" if len(batch) == c["eventos"] else "no son las que resumio"
            bad.append(f"n={c['n']}: el detalle ({since}, {c['hasta']}] no es el comprometido:"
                       f" {len(batch)} lineas de {c['eventos']} ({why}; perdidas adentro: {c['perdidos']})")
        prev, since = bytes.fromhex(c["sha256"]), c["hasta"]
    late = len(ids) - at
    clock = [events[u][1]["unmapped"]["tsc"] for u in ids]
    stale = sum(max(clock) - t > patience for t in clock[at:])
    if stale:
        bad.append(f"{stale} eventos quedaron sin comprometer: el ultimo resumen llega hasta {since}")

    told = collections.defaultdict(collections.deque)  # (de, a) → los TSC, en orden
    for r in facts:
        if r["kind"] == "tier":
            told[(r["de"], r["a"])].append(r["tsc"])
    moves = 0
    for u in ids:
        e = events[u][1]["unmapped"]
        if e["sot_kind"] != TIER_ASSIGN or e["old"] == e["new"]:
            continue
        moves += 1
        said = told[(e["old"], e["new"])]
        if said and said[0] < e["tsc"]:
            said.popleft()
        else:
            bad.append(f"uid={u}: orch conto {e['old']}→{e['new']} y antes no habia salido por el canal")
    print(f"detalle · {len(events)} lineas: {proven} comprobadas en {len(commits)} resumenes, {late} posteriores al ultimo"
          f" · {moves} cambios de tier contados por orch")
    return commits, bad


def main():
    ap = argparse.ArgumentParser(description="comprueba el testimonio de procd desde afuera")
    ap.add_argument("canal")
    ap.add_argument("detalle", nargs="?")
    ap.add_argument("--arranque", type=int, default=0, help="contra cual comparar el detalle (1 = el primero)")
    ap.add_argument("--espera", type=int, default=1 << 33, help="ticks que un evento puede estar sin resumen")
    a = ap.parse_args()
    runs = boots(a.canal)
    if not runs:
        print("INCONCLUSIVE · el canal esta vacio")
        return 2
    if not 0 <= a.arranque <= len(runs):
        ap.error(f"hay {len(runs)} arranques")
    chosen, bad = (a.arranque or len(runs)) - 1, []
    facts = None
    for i, (rows, broken) in enumerate(runs):
        if len(runs) > 1:
            print(f"arranque {i + 1} de {len(runs)}")
        got, wrong = check_channel(rows, broken)
        bad += wrong
        if i == chosen:
            facts = got
    empty = False
    if a.detalle:
        commits, wrong = check_detail(facts, a.detalle, a.espera)
        bad += wrong
        empty = not commits
    for b in bad:
        print("  ✗", b)
    if bad:
        print("FAIL")
        return 1
    if empty:
        print("INCONCLUSIVE · el canal no trae ningun resumen del detalle")
        return 2
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
