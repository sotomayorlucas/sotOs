#!/usr/bin/env python3
"""witness_unit · un orch o un archivo que cambia el pasado se tiene que notar.  Uso: tamper.py CANAL DETALLE"""
import re
import subprocess
import sys
import tempfile

VERIFY = [sys.executable, "tools/testimony-verify.py", "--espera", "50000000"]
canal, detalle = (open(p, "rb").read().split(b"\n") for p in sys.argv[1:3])


def verdict(c, d):
    with tempfile.NamedTemporaryFile() as fc, tempfile.NamedTemporaryFile() as fd:
        fc.write(b"\n".join(c)), fc.flush()
        fd.write(b"\n".join(d)), fd.flush()
        return subprocess.run([*VERIFY, fc.name, fd.name], capture_output=True, text=True)


def pick(lines, pattern, nth):
    hits = [i for i, l in enumerate(lines) if re.search(pattern, l)]
    return hits[int(len(hits) * nth)]


def mute(lines, start):
    """Desde `start`, orch no entrega mas resumenes.  Lo que sigue saliendo se renumera: no falta ninguna linea."""
    out, n = lines[:start], int(re.search(rb" n=(\d+)", lines[start])[1])
    for l in lines[start:]:
        if re.match(rb"(nace|tier) n=", l):
            body = re.sub(rb" n=\d+", b" n=%d" % n, l[:-10])
            h = 2166136261
            for b in body:
                h = ((h ^ b) * 16777619) & 0xFFFFFFFF
            out.append(body + b" *%08x" % h)
            n += 1
    return out


def without(lines, i):
    return lines[:i] + lines[i + 1:]


def swapped(lines, i, a, b):
    assert a in lines[i], (a, lines[i])
    return lines[:i] + [lines[i].replace(a, b, 1)] + lines[i + 1:]


shadow, tier = rb"/etc/shadow", rb"^tier n="
k = pick(detalle, shadow, 0.5)
t = pick(canal, tier, 0.5)
m = pick(detalle, rb'"sot_kind":15', 0.5)
UID = rb'"uid":(\d+)'
used = {int(re.search(UID, l)[1]) for l in detalle if re.search(UID, l)}
free = next(u for u in range(int(re.search(UID, detalle[k])[1]), max(used)) if u not in used)  # era de caudal
extra = re.sub(UID, b'"uid":%d' % free, detalle[k])
cases = {
    "intacto": (canal, detalle, 0),
    "orch cambia un evento ya comprometido": (canal, swapped(detalle, k, shadow, b"/etc/passwd"), 1),
    "orch calla un evento ya comprometido": (canal, without(detalle, k), 1),
    "orch agrega un evento que no estaba": (canal, detalle[:k] + [extra] + detalle[k:], 1),
    "orch cuenta dos veces el mismo evento": (canal, detalle[:k] + [detalle[k].replace(shadow, b"/etc/passwd")] + detalle[k:], 1),
    "orch cambia un cambio de tier": (canal, swapped(detalle, m, b'"sot_kind":15', b'"sot_kind":25'), 1),
    "falta una linea del canal": (without(canal, t), detalle, 1),
    "falta un resumen del canal": (without(canal, pick(canal, rb"^detalle n=", 0.5)), detalle, 1),
    "una linea del canal cambio": (swapped(canal, t, b" a=", b" a=9"), detalle, 1),
    "orch deja de entregar resumenes": (mute(canal, pick(canal, rb"^detalle n=", 0.5)), detalle, 1),
    "sin resumenes no hay veredicto": (canal[:pick(canal, rb"^detalle n=", 0)], [], 2),
    "el apagado corto la ultima linea": (canal[:-1] + [b"tier n=99999 caja=1 pi"], detalle, 0),
}
bad = 0
for name, (c, d, want) in cases.items():
    r = verdict(c, d)
    ok = r.returncode == want and ("deja de" in name) == ("sin comprometer" in r.stdout)
    bad += not ok
    print(f"[witness-unit] {'OK  ' if ok else 'FAIL'} · {name}: {r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-300:]}")
    if name == "intacto" or not ok:
        print("    " + "\n    ".join(r.stdout.strip().splitlines()[:8]))
sys.exit(bad != 0)
