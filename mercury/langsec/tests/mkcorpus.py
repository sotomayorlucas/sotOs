#!/usr/bin/env python3
"""Imprime el corpus de entradas como lineas "P <hex>". uso: mkcorpus.py GRAMATICA.comic N SEMILLA [MAXLEN]"""
import sys
import corpus as k
g = k.c.load(open(sys.argv[1], encoding="utf-8").read())
mx = int(sys.argv[4]) if len(sys.argv) > 4 else 1 << 62
for b in k.inputs(g, int(sys.argv[3]), int(sys.argv[2])):
    if len(b) <= mx:
        print("P " + k.hx(b))
