#!/usr/bin/env python3
"""Corpus de mensajes validos (hasta 2000 bytes) para la medicion VM contra nativo."""
import random
import corpus as k
c = k.c
for n in ("node_descriptor", "mcp1_envelope", "modbus_tcp_request"):
    g = c.load(open(f"grammars/{n}.comic", encoding="utf-8").read())
    r = random.Random(11)
    with open(f"out/{n}.valid", "w") as f:
        for _ in range(2000):
            b = c.gen(g, r)
            if len(b) <= 2000:
                f.write("P " + b.hex() + "\n")
