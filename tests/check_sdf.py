#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Invariantes de confinamiento sobre system/clementina.system.

La propiedad central de sotOs ("no hay camino de la red a un sotBox que no pase
por Mercury") no la afirma ningún programa en ejecución: la afirma el grafo de
capacidades que Microkit arma a partir del SDF. Esta prueba lee ese mismo
archivo y comprueba el grafo. Si alguien agrega un canal o un mapeo que abre un
atajo, falla acá, antes de arrancar nada.

Dos PDs están "conectados" si comparten una región de memoria o un canal, sin
mirar permisos ni sentido: es la lectura más conservadora posible.

También comprueba que las constantes de system/include/layout.h que duplican
valores del SDF (direcciones físicas, tamaños) coinciden con él.

uso: tests/check_sdf.py [--mutant N]   (--mutant aplica un defecto que DEBE detectarse)
"""
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDF = ROOT / 'system' / 'clementina.system'
LAYOUT = ROOT / 'system' / 'include' / 'layout.h'

NET_PIPELINE = {'virtio_net_drv', 'net_virt_rx', 'net_virt_tx', 'net_copy', 'net_stack', 'timer_driver'}
SOTBOXES = {'sotbox_0', 'twinbox_0'}


def load(mutant=0):
    root = ET.parse(SDF).getroot()
    if mutant == 1:      # atajo: el slot mapea el flujo crudo de net_stack
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'lucas_slot_0')
        ET.SubElement(pd, 'map', mr='mr_stream_net_gate', vaddr='0x50000000', perms='rw')
    elif mutant == 2:    # canal directo de net_stack al slot
        ch = ET.SubElement(root, 'channel')
        ET.SubElement(ch, 'end', pd='net_stack', id='9')
        ET.SubElement(ch, 'end', pd='lucas_slot_0', id='9')
    elif mutant == 3:    # el compositor puede escribir el buffer de un cliente
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'compositor')
        next(m for m in pd.findall('map') if m.get('mr') == 'mr_wl_slot0_shm').set('perms', 'rw')
    elif mutant == 4:    # el sotBox recibe un canal propio
        ch = ET.SubElement(root, 'channel')
        ET.SubElement(ch, 'end', pd='sotbox_0', id='1')
        ET.SubElement(ch, 'end', pd='compositor', id='30')
    elif mutant == 5:    # un sotBox ve el framebuffer
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'sotbox_0')
        ET.SubElement(pd, 'map', mr='mr_fb_scanout', vaddr='0x70000000', perms='r')
    return root


def model(root):
    maps = defaultdict(dict)          # pd -> {mr: perms}
    for pd in root.iter('protection_domain'):
        for m in pd.findall('map'):
            maps[pd.get('name')][m.get('mr')] = m.get('perms', 'rw')
    chans = [tuple(e.get('pd') for e in ch.findall('end')) for ch in root.findall('channel')]
    regions = {r.get('name'): r for r in root.findall('memory_region')}
    return maps, chans, regions


def neighbours(maps, chans):
    by_mr = defaultdict(set)
    for pd, ms in maps.items():
        for mr in ms:
            by_mr[mr].add(pd)
    adj = defaultdict(set)
    for pds in by_mr.values():
        for a in pds:
            adj[a] |= pds - {a}
    for a, b in chans:
        adj[a].add(b)
        adj[b].add(a)
    return adj


def reachable(adj, start, removed):
    seen, todo = {start}, [start]
    while todo:
        for n in adj[todo.pop()]:
            if n not in seen and n not in removed:
                seen.add(n)
                todo.append(n)
    return seen


def check(root):
    maps, chans, regions = model(root)
    adj = neighbours(maps, chans)
    bad = []

    def expect(cond, msg):
        if not cond:
            bad.append(msg)

    # I1. Un sotBox no tiene canales y solo ve su propia memoria.
    for box in SOTBOXES:
        expect(not any(box in ends for ends in chans), f'I1: {box} tiene un canal')
        expect(len(maps[box]) == 1, f'I1: {box} mapea {sorted(maps[box])}, se esperaba una sola region')

    # I2. Sin mercury_gate, desde la red no se llega al slot ni a su sotBox.
    from_net = reachable(adj, 'virtio_net_drv', removed={'mercury_gate'})
    for target in ('lucas_slot_0', 'sotbox_0'):
        expect(target not in from_net, f'I2: hay un camino de la red a {target} que no pasa por mercury_gate')
    # ... y con mercury_gate sí se llega (si no, I2 pasaría por estar todo desconectado).
    expect('lucas_slot_0' in reachable(adj, 'virtio_net_drv', removed=set()),
           'I2-control: el slot no es alcanzable ni siquiera a traves de mercury_gate')

    # I3. El framebuffer es solo del compositor; las teclas, solo del driver y el compositor.
    expect({pd for pd in maps if 'mr_fb_scanout' in maps[pd]} == {'compositor'}, 'I3: mr_fb_scanout no es exclusivo del compositor')
    expect({pd for pd in maps if 'mr_input_ev_ring' in maps[pd]} == {'virtio_input_drv', 'compositor'},
           'I3: mr_input_ev_ring lo ve alguien mas que el driver y el compositor')

    # I4. El compositor no puede escribir los buffers de sus clientes.
    for mr, perms in maps['compositor'].items():
        if mr.startswith('mr_wl_') and mr.endswith('_shm'):
            expect(perms == 'r', f'I4: el compositor mapea {mr} con {perms}')

    # I5. Los canales de control parten todos de sotsh_orch (o de shadow hacia su gemelo).
    owners = {mr: {pd for pd in maps if mr in maps[pd]} for mr in regions if mr.startswith('mr_ctl_shell_')}
    for mr, pds in owners.items():
        expect('sotsh_orch' in pds and len(pds) == 2, f'I5: {mr} lo comparten {sorted(pds)}')

    # I6. mercury-ui solo mira: todo lo que comparte con Mercury es de solo lectura.
    for mr, perms in maps['mercury_ui'].items():
        if mr.startswith(('mr_merc_', 'mr_shadow_')):
            expect(perms == 'r', f'I6: mercury_ui mapea {mr} con {perms}')

    # I7. Ningun PD fuera del pipeline de red comparte memoria con el driver de red.
    expect(adj['virtio_net_drv'] <= NET_PIPELINE, f"I7: virtio_net_drv esta conectado a {sorted(adj['virtio_net_drv'] - NET_PIPELINE)}")

    # L. layout.h coincide con el SDF.
    defs = dict(re.findall(r'#define\s+(L_\w+)\s+(0x[0-9a-fA-F]+)', LAYOUT.read_text()))

    def same(const, region, attr):
        expect(int(defs[const], 16) == int(regions[region].get(attr), 16), f'L: {const} != {region}.{attr}')

    same('L_INPUT_DMA_PADDR', 'mr_input_dma', 'phys_addr')
    same('L_NETDRV_HWRING_PADDR', 'mr_net_hw_ring', 'phys_addr')
    same('L_NET_RXDMA_PADDR', 'mr_net_rx_dma', 'phys_addr')
    same('L_NET_TXDMA_PADDR', 'mr_net_tx_dma', 'phys_addr')
    same('L_GUEST_SIZE', 'mr_slot0_guest', 'size')
    same('L_TWIN_GUEST_SIZE', 'mr_twin0_guest', 'size')
    same('L_STREAM_SIZE', 'mr_stream_net_gate', 'size')
    same('L_STREAM_SIZE', 'mr_stream_gate_slot0', 'size')
    same('L_TAP_SIZE', 'mr_shadow_tap', 'size')
    same('L_EVENTS_SIZE', 'mr_merc_events', 'size')
    same('L_FB_SIZE', 'mr_fb_scanout', 'size')
    return [b for b in bad if b]


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--mutant':
        bad = check(load(int(sys.argv[2])))
        print('\n'.join(bad) if bad else 'MUTANTE NO DETECTADO')
        return 0 if bad else 1
    bad = check(load())
    for b in bad:
        print('FALLA', b)
    if bad:
        return 1
    # Los cinco defectos plantados tienen que detectarse: si no, la prueba no tiene dientes.
    missed = [n for n in (1, 2, 3, 4, 5) if not check(load(n))]
    if missed:
        print('FALLA: mutantes no detectados:', missed)
        return 1
    print('check_sdf: ok (7 invariantes, 11 constantes de layout, 5 de 5 mutantes detectados)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
