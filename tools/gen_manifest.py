#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Genera build/gen/sdf_manifest.h a partir del SDF.

sotsh no "sabe" qué PDs existen ni con quién puede hablar: lo lee de acá, que
sale del mismo archivo que Microkit usa para repartir las capacidades. Así el
listado de `pd` y `caps` no puede divergir de la topología real.
"""
import sys
import xml.etree.ElementTree as ET

sdf, out, me = sys.argv[1], sys.argv[2], sys.argv[3]
root = ET.parse(sdf).getroot()
pds = []


def walk(node, parent, kind_hint=None):
    for e in node:
        if e.tag in ('protection_domain', 'virtual_machine'):
            budget = e.get('budget', '1000')
            pds.append(dict(name=e.get('name'), prio=e.get('priority', '0'), budget=budget,
                            period=e.get('period', budget), parent=parent or '',
                            vm=1 if e.tag == 'virtual_machine' else 0))
            walk(e, e.get('name'))


walk(root, None)
chans = []
for ch in root.findall('channel'):
    ends = ch.findall('end')
    for a, b in ((ends[0], ends[1]), (ends[1], ends[0])):
        if a.get('pd') == me:
            chans.append((int(a.get('id')), b.get('pd')))
chans.sort()
with open(out, 'w') as f:
    f.write('/* Generado por tools/gen_manifest.py desde %s. No editar. */\n#pragma once\n' % sdf)
    f.write('typedef struct { const char *name; int prio, budget, period, vm; const char *parent; } sdf_pd_t;\n')
    f.write('typedef struct { int ch; const char *peer; } sdf_chan_t;\n')
    f.write('static const sdf_pd_t sdf_pds[] = {\n')
    for p in sorted(pds, key=lambda p: -int(p['prio'])):
        f.write('    { "%s", %s, %s, %s, %d, "%s" },\n' % (p['name'], p['prio'], p['budget'], p['period'], p['vm'], p['parent']))
    f.write('};\n#define SDF_NPDS %d\n' % len(pds))
    f.write('static const sdf_chan_t sdf_chans[] = {\n')
    for ch, peer in chans:
        f.write('    { %d, "%s" },\n' % (ch, peer))
    f.write('    { -1, 0 },\n};\n#define SDF_NCHANS %d\n#define SDF_SELF "%s"\n' % (len(chans), me))
