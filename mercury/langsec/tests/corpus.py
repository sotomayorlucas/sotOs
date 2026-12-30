"""Corpus determinista para el diferencial: mensajes validos generados desde la gramatica,
mutaciones puntuales, truncados, colas, bytes al azar y cintas mutadas."""
import random, sys
sys.path.insert(0, __file__.rsplit("/", 2)[0] + "/comic")
import comic as c


def mutate(b, rng):
    b = bytearray(b)
    k = rng.randrange(8)
    if k == 0 and b:
        b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    elif k == 1 and b:
        b[rng.randrange(len(b))] = rng.choice([0, 1, 0x7f, 0x80, 0xff, rng.randrange(256)])
    elif k == 2:
        b = b[:rng.randrange(len(b) + 1)]
    elif k == 3:
        b += rng.randbytes(rng.randrange(1, 5))
    elif k == 4 and len(b) > 1:
        i = rng.randrange(len(b) - 1)
        del b[i:i + rng.randrange(1, 4)]
    elif k == 5 and b:
        i = rng.randrange(len(b))
        b[i:i] = rng.randbytes(rng.randrange(1, 4))
    elif k == 6 and len(b) >= 8:
        i = rng.randrange(len(b) - 7)
        b[i:i + 8] = rng.choice([b"\xff" * 8, bytes(8), (1 << 63).to_bytes(8, "little")])
    else:
        for _ in range(rng.randrange(1, 4)):
            if b:
                b[rng.randrange(len(b))] = rng.randrange(256)
    return bytes(b)


def edges(g, b, rng, limit=12):
    """Vectores de borde guiados por la gramatica: reescribe un campo entero de un mensaje valido
    con los limites de su intervalo (y uno mas alla), con el valor de otro campo, y con +-1."""
    st, _, evs = c.parse(g, b)
    ints = [e for e in evs if e[2] in (1, 2, 4, 8) and e[3] is not None and not _is_bytes(g, e[0])]
    out = []
    for e in ints:
        w = e[2]
        raw = int.from_bytes(b[e[1]:e[1] + w], "little")
        le = raw == e[3]  # con w == 1 da igual
        cands = {e[3] + 1, e[3] - 1, 0, (1 << (8 * w)) - 1} | {x[3] for x in ints} | {x[3] + d for x in ints for d in (-1, 1)}
        cands |= _BOUNDS.get((id(g), e[0]), set())
        for v in cands:
            if 0 <= v < 1 << (8 * w) and v != e[3]:
                out.append(b[:e[1]] + v.to_bytes(w, "little" if le else "big") + b[e[1] + w:])
    rng.shuffle(out)
    return out[:limit]


_BOUNDS, _BYTES = {}, {}


def _index(g):
    if id(g) in _BYTES:
        return
    _BYTES[id(g)] = set()

    def walk(items):
        for it in items:
            if it[0] == "field" and it[3][0] == "bytes":
                _BYTES[id(g)].add(it[2])
            elif it[0] == "field":
                lo, hi = c.interval(g, it[1], it[3], it[4])
                ls = c.lits(it[4], set()) if it[4] else set()
                _BOUNDS[(id(g), it[2])] = {lo, lo - 1, hi, hi + 1} | ls | {x + d for x in ls for d in (-1, 1)}
            elif it[0] == "match":
                for _, body in it[2]:
                    walk(body)
    for body in g.structs.values():
        walk(body)


def _is_bytes(g, fid):
    _index(g)
    return fid in _BYTES[id(g)]


def inputs(g, seed, n):
    rng = random.Random(seed)
    out = [b"", bytes(g.min), bytes(g.max), bytes(g.max + 1), b"\xff" * g.min]
    for i in range(n):
        v = c.gen(g, rng, big=(i % 50 == 49))
        out.append(v)
        if len(v) <= 4096:
            out.extend(edges(g, v, rng))
        for _ in range(4):
            out.append(mutate(v, rng))
        m = mutate(mutate(v, rng), rng)
        out.append(m)
        out.append(rng.randbytes(rng.randrange(0, min(g.max, 300) + 2)))
    return out


def tapes(g, seed, n):
    """(src, cinta) con cintas validas y mutadas."""
    rng = random.Random(seed ^ 0x5EED)
    out = []
    for _ in range(n):
        b = c.gen(g, rng)
        st, _, evs = c.parse(g, b)
        assert st == c.OK
        out.append((b, evs))
        for _ in range(4):
            t = [list(e) for e in evs]
            k = rng.randrange(7)
            if not t:
                continue
            i = rng.randrange(len(t))
            if k == 0:
                t[i][3] = rng.choice([0, 1, 255, 256, 65535, 65536, (1 << 32) - 1, 1 << 32, c.U64, t[i][3] + 1, max(0, t[i][3] - 1)])
            elif k == 1:
                t[i][0] = rng.randrange(len(g.fields) + 1)
            elif k == 2:
                del t[i]
            elif k == 3:
                t.insert(i, list(t[i]))
            elif k == 4:
                t[i][2] = max(0, t[i][2] + rng.choice([-1, 1, 7]))
            elif k == 5:
                t[i][1] = rng.choice([0, len(b), len(b) + 1, (1 << 32) - 1])
            else:
                j = rng.randrange(len(t))
                t[i], t[j] = t[j], t[i]
            out.append((b, [tuple(e) for e in t]))
    return out


def hx(b):
    return b.hex() if b else "-"


def expect_p(g, b):
    st, at, evs = c.parse(g, b, cap=g.ev_max + 8)
    line = f"P {st} {at} {st}"
    if st == c.OK:
        s2, o = c.serialize(g, evs, b, cap=g.max + 64)
        line += "".join(f" {i}:{o_}:{l}:{v}" for i, o_, l, v in evs) + f" | {s2} {int(s2 == 0 and o == b)}"
    return line


def expect_s(g, src, evs):
    st, o = c.serialize(g, evs, src, cap=g.max + 64)
    return f"S {st} " + (hx(o) if st == c.OK else "")
