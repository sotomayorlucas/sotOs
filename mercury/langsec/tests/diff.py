#!/usr/bin/env python3
"""Diferencial de tres implementaciones: interprete de referencia (Python), C generado y Rust
generado. Compara status, err_at, la cinta completa y el resultado de volver a serializar.
Un DRIVER puede llevar argumentos separados por "+", por ejemplo out/comic-rs+eval+G.comic (interprete de comic-rs).
uso: diff.py GRAMATICA.comic DRIVER... [--n N] [--seed S] [--maxlen L]   Sale con 1 si hay alguna diferencia."""
import subprocess, sys
import corpus as k
c = k.c


def main():
    a = sys.argv[1:]
    n = int(a[a.index("--n") + 1]) if "--n" in a else 400
    seed = int(a[a.index("--seed") + 1]) if "--seed" in a else 1
    drivers = [x for i, x in enumerate(a[1:]) if not x.startswith("--") and a[i] not in ("--n", "--seed", "--maxlen")]
    g = c.load(open(a[0], encoding="utf-8").read())
    mx = int(a[a.index("--maxlen") + 1]) if "--maxlen" in a else 1 << 62
    ins = [b for i, b in enumerate(k.inputs(g, seed, n)) if len(b) <= mx or i < 5]
    tps = [t for t in k.tapes(g, seed, max(20, n // 4)) if len(t[0]) <= mx]
    lines = ["P " + k.hx(b) for b in ins] + ["S " + k.hx(s) + "".join(f" {i}:{o}:{l}:{v}" for i, o, l, v in t) for s, t in tps]
    want = [k.expect_p(g, b) for b in ins] + [k.expect_s(g, s, t) for s, t in tps]
    acc = sum(1 for w in want[:len(ins)] if w.startswith("P 0 "))
    # P1 y P2 sobre la referencia: parse -> encode es la identidad, y encode -> parse devuelve la cinta.
    p2 = 0
    bids = set()

    def walk(items):
        for it in items:
            if it[0] == "field" and it[3][0] == "bytes":
                bids.add(it[2])
            elif it[0] == "match":
                for _, b in it[2]:
                    walk(b)
    for body in g.structs.values():
        walk(body)
    for (s, t), w in zip(tps, want[len(ins):]):
        if w.startswith("S 0 "):
            o = bytes.fromhex(w[4:]) if w[4:] != "-" else b""
            st, _, evs = c.parse(g, o)
            assert st == c.OK, "P2: lo serializado no se reconoce"
            assert [(e[0], e[2], e[3]) for e in evs] == [(e[0], e[2], e[3]) for e in t], "P2: cinta distinta"
            assert all(o[e[1]:e[1] + e[2]] == s[x[1]:x[1] + x[2]] for e, x in zip(evs, t) if e[0] in bids), "P2: bytes distintos"
            p2 += 1
    assert all(w.endswith("| 0 1") for w in want[:len(ins)] if w.startswith("P 0 ")), "P1 falla en la referencia"
    bad = 0
    for d in drivers:
        got = subprocess.run(d.split("+"), input="\n".join(lines) + "\n", capture_output=True, text=True).stdout.split("\n")
        diffs = [(i, w, got[i] if i < len(got) else "<sin salida>") for i, w in enumerate(want) if i >= len(got) or got[i].rstrip() != w.rstrip()]
        print(f"{d}: {len(want) - len(diffs)}/{len(want)} iguales")
        for i, w, gv in diffs[:3]:
            print(f"  DIFERENCIA caso {i}: {lines[i][:120]}\n    referencia: {w[:160]}\n    driver:     {gv[:160]}")
        bad += len(diffs)
    hist = {}
    for w in want[:len(ins)]:
        hist[c.NAMES[int(w.split()[1])]] = hist.get(c.NAMES[int(w.split()[1])], 0) + 1
    print(f"{g.module}: {len(ins)} entradas ({acc} aceptadas), {len(tps)} cintas ({p2} serializables); estados: {hist}")
    sys.exit(1 if bad else 0)


main()
