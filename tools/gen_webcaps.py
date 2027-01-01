#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Genera el mapa de capacidades que muestra sotWeb, a partir del SDF.

    gen_webcaps.py system/clementina.system build/gen/web_caps.json

Sale del mismo archivo que Microkit usa para repartir las capacidades: lo que el panel dibuja es lo
que el sistema tiene, no una descripción aparte que se pueda desactualizar. Es JSON compacto:

    {"sdf": "clementina.system",
     "pds": [{"n": nombre, "p": prioridad, "vm": 0|1, "de": padre o "", "irq": cuántas,
              "m": [[región, permisos], ...],          lo que mapea
              "c": [[su id, par], ...]}, ...],         sus canales
     "mr": {región: tamaño en bytes, ...}}

Qué regiones comparte un PD con quién, y quién escribe cada una, lo calcula la página a partir de
esto: es un cruce de las listas "m".
"""
import json
import os
import sys
import xml.etree.ElementTree as ET

sdf, out = sys.argv[1], sys.argv[2]
root = ET.parse(sdf).getroot()
pds = []


def walk(node, parent):
    for e in node:
        if e.tag in ('protection_domain', 'virtual_machine'):
            name = e.get('name')
            pds.append({'n': name, 'p': int(e.get('priority', '0')), 'vm': 1 if e.tag == 'virtual_machine' else 0,
                        'de': parent or '', 'irq': len(e.findall('irq')),
                        'm': sorted([m.get('mr'), m.get('perms', 'rw')] for m in e.findall('map')), 'c': []})
            walk(e, name)


walk(root, None)
by_name = {p['n']: p for p in pds}
for ch in root.findall('channel'):
    a, b = ch.findall('end')
    for mine, other in ((a, b), (b, a)):
        by_name[mine.get('pd')]['c'].append([int(mine.get('id')), other.get('pd')])
for p in pds:
    p['c'].sort()
used = {m[0] for p in pds for m in p['m']}
regions = {r.get('name'): int(r.get('size'), 0) for r in root.findall('memory_region') if r.get('name') in used}
doc = {'sdf': os.path.basename(sdf), 'pds': sorted(pds, key=lambda p: (-p['p'], p['n'])), 'mr': regions}
os.makedirs(os.path.dirname(out) or '.', exist_ok=True)
with open(out, 'w') as f:
    json.dump(doc, f, separators=(',', ':'), sort_keys=True)
    f.write('\n')
