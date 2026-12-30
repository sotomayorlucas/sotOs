#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Invariantes de confinamiento sobre system/clementina.system.

La propiedad central de sotOs ("no hay camino de la red a un sotBox que no pase
por Mercury") no la afirma ningún programa en ejecución: la afirma el grafo de
capacidades que Microkit arma a partir del SDF. Esta prueba lee ese mismo
archivo y comprueba el grafo. Si alguien agrega un canal o un mapeo que abre un
atajo, falla acá, antes de arrancar nada.

Además exige que toda región de un contrato sot tenga a lo sumo un PD con permiso de
escritura (I8), y que el slot gráfico (un cliente Wayland por wayland_bridge) no tenga
ningún camino a la red ni a Mercury (I9).

Dos PDs están "conectados" si comparten una región de memoria o un canal, sin
mirar permisos ni sentido: es la lectura más conservadora posible.

También comprueba que las constantes de system/include/layout.h que duplican
valores del SDF (direcciones físicas, tamaños) coinciden con él.

La segunda mitad hace lo mismo con system/clementina_nanovm.system (perfil de
la nanoVM de sotHyper), con sus propios invariantes y mutantes.

uso: tests/check_sdf.py [--mutant N | --nano-mutant N]   (aplican un defecto que DEBE detectarse)
"""
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDF = ROOT / 'system' / 'clementina.system'
LAYOUT = ROOT / 'system' / 'include' / 'layout.h'

# Prefijos de las regiones que pertenecen a un contrato de core/ipc_contracts (sot/*.h).
# Quedan afuera, a propósito: la memoria de un invitado (la escriben el servidor de ABI y
# el propio invitado), las colas y datos de los componentes de sDDF (su protocolo comparte
# regiones rw y no es nuestro) y los registros y DMA de dispositivos.
SOT_CONTRACT_PREFIXES = ('mr_wl_', 'mr_pty_', 'mr_ctl_', 'mr_stream_', 'mr_shadow_', 'mr_merc_', 'mr_input_ev_ring')

NET_PIPELINE = {'virtio_net_drv', 'net_virt_rx', 'net_virt_tx', 'net_copy', 'net_stack', 'timer_driver'}
SOTBOXES = {'sotbox_0', 'twinbox_0', 'sotbox_1'}
# Lo único con lo que puede compartir algo el servidor del slot gráfico.
GFX_SLOT_PEERS = {'sotbox_1', 'compositor', 'sotsh_orch'}


def load(mutant=0):
    root = ET.parse(SDF).getroot()
    if mutant == 1:      # atajo: el slot mapea el flujo crudo de net_stack
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'lucas_slot_0')
        ET.SubElement(pd, 'map', mr='mr_stream_net_gate_a2b', vaddr='0x50000000', perms='r')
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
    elif mutant == 6:    # doble escritor: el consumidor de un anillo también puede escribir los datos
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'lucas_slot_0')
        next(m for m in pd.findall('map') if m.get('mr') == 'mr_stream_gate_slot0_a2b').set('perms', 'rw')
    elif mutant == 7:    # el slot gráfico recibe un flujo de Mercury: dejaría de ser "sin red"
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'lucas_slot_1')
        ET.SubElement(pd, 'map', mr='mr_stream_gate_slot0_a2b', vaddr='0x40000000', perms='r')
    elif mutant == 8:    # el sotBox gráfico mapea la región de píxeles: se saltea la copia del puente
        pd = next(p for p in root.iter('protection_domain') if p.get('name') == 'sotbox_1')
        ET.SubElement(pd, 'map', mr='mr_wl_slot1_shm', vaddr='0x70000000', perms='rw')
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
    for target in ('lucas_slot_0', 'sotbox_0', 'lucas_slot_1', 'sotbox_1'):
        expect(target not in from_net, f'I2: hay un camino de la red a {target} que no pasa por mercury_gate')
    # ... y con mercury_gate sí se llega (si no, I2 pasaría por estar todo desconectado).
    expect('lucas_slot_0' in reachable(adj, 'virtio_net_drv', removed=set()),
           'I2-control: el slot no es alcanzable ni siquiera a traves de mercury_gate')

    # I3. El framebuffer es solo del compositor; las teclas, solo del driver y el compositor.
    expect({pd for pd in maps if 'mr_fb_scanout' in maps[pd]} == {'compositor'}, 'I3: mr_fb_scanout no es exclusivo del compositor')
    for mr in ('mr_input_ev_ring', 'mr_input_ev_ring_ack'):
        expect({pd for pd in maps if mr in maps[pd]} == {'virtio_input_drv', 'compositor'},
               f'I3: {mr} lo ve alguien mas que el driver y el compositor')
    # ... y el driver de entrada (teclado y puntero) no habla con nadie mas que el compositor.
    expect(adj['virtio_input_drv'] == {'compositor'}, f"I3: virtio_input_drv esta conectado a {sorted(adj['virtio_input_drv'])}")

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

    # I8. Un solo escritor: ninguna región de un contrato sot es escribible desde dos PDs.
    n_contract = 0
    for mr in regions:
        if not mr.startswith(SOT_CONTRACT_PREFIXES):
            continue
        n_contract += 1
        writers = sorted(pd for pd in maps if 'w' in maps[pd].get(mr, ''))
        expect(len(writers) <= 1, f'I8: {mr} tiene {len(writers)} escritores: {writers}')
    expect(n_contract >= 60, f'I8-control: solo {n_contract} regiones de contrato; el filtro de nombres no esta mirando nada')
    # ... y cada anillo tiene exactamente un escritor en sus datos y otro, distinto, en su ack.
    for mr in regions:
        if mr.endswith('_ack') and mr.startswith(SOT_CONTRACT_PREFIXES):
            data = mr[:-4]
            wd = {pd for pd in maps if 'w' in maps[pd].get(data, '')}
            wa = {pd for pd in maps if 'w' in maps[pd].get(mr, '')}
            expect(len(wd) == 1 and len(wa) == 1 and wd != wa, f'I8: anillo {data}: productor {sorted(wd)}, consumidor {sorted(wa)}')

    # I9. El slot gráfico no tiene red: su servidor de ABI solo comparte algo con su sotBox,
    # con el compositor (su ventana) y con sotsh_orch (su control). Y los píxeles de un
    # invitado solo salen por la copia del puente: la región shm de cada slot la mapean
    # exactamente su servidor de ABI (rw) y el compositor (r).
    expect(adj['lucas_slot_1'] == GFX_SLOT_PEERS, f"I9: lucas_slot_1 esta conectado a {sorted(adj['lucas_slot_1'])}")
    for n in ('0', '1'):
        users = {pd: maps[pd][f'mr_wl_slot{n}_shm'] for pd in maps if f'mr_wl_slot{n}_shm' in maps[pd]}
        expect(users == {f'lucas_slot_{n}': 'rw', 'compositor': 'r'}, f'I9: mr_wl_slot{n}_shm: {users}')

    # L. layout.h coincide con el SDF.
    defs = dict(re.findall(r'#define\s+(L_\w+)\s+(0x[0-9a-fA-F]+)', LAYOUT.read_text()))

    def same(const, region, attr):
        expect(int(defs[const], 16) == int(regions[region].get(attr), 16), f'L: {const} != {region}.{attr}')

    same('L_INPUT_DMA_PADDR', 'mr_input_dma', 'phys_addr')
    same('L_INPUT_DMA_TOTAL', 'mr_input_dma', 'size')
    same('L_SLOT1_GUEST_SIZE', 'mr_slot1_guest', 'size')
    same('L_WL_RING', 'mr_wl_slot1_ctrl_b2a', 'size')
    same('L_NETDRV_HWRING_PADDR', 'mr_net_hw_ring', 'phys_addr')
    same('L_NET_RXDMA_PADDR', 'mr_net_rx_dma', 'phys_addr')
    same('L_NET_TXDMA_PADDR', 'mr_net_tx_dma', 'phys_addr')
    same('L_GUEST_SIZE', 'mr_slot0_guest', 'size')
    same('L_TWIN_GUEST_SIZE', 'mr_twin0_guest', 'size')
    same('L_STREAM_RING', 'mr_stream_net_gate_a2b', 'size')
    same('L_STREAM_RING', 'mr_stream_gate_slot0_b2a', 'size')
    same('L_STREAM_RING', 'mr_stream_shadow_twin0_a2b', 'size')
    same('L_CTL_RING', 'mr_ctl_shell_merc_a2b', 'size')
    same('L_WL_RING', 'mr_wl_slot0_ctrl_a2b', 'size')
    same('L_PTY_RING', 'mr_pty_term_shell_a2b', 'size')
    same('L_INPUT_RING', 'mr_input_ev_ring', 'size')
    same('L_TAP_RING', 'mr_shadow_tap', 'size')
    same('L_EVENTS_SIZE', 'mr_merc_events', 'size')
    same('L_FB_SIZE', 'mr_fb_scanout', 'size')
    return [b for b in bad if b]


# ---------------------------------------------------------------------------
# Perfil nanoVM (system/clementina_nanovm.system): un slot sotHyper detrás de Mercury.
# Es otra política, con sus propios invariantes N1..N7. Los del escritorio (arriba)
# no cambian.
# ---------------------------------------------------------------------------
NANO_SDF = ROOT / 'system' / 'clementina_nanovm.system'
VM_LAYOUT = ROOT / 'execution' / 'sothyper' / 'vm_layout.h'
VM_DTS = ROOT / 'execution' / 'sothyper' / 'guest' / 'nanovm.dts'
NANO_VMM = 'sothyper_vmm_0'
NANO_VM = 'sotbox_nanovm_0'
NANO_CONTRACT_PREFIXES = ('mr_pty_', 'mr_ctl_', 'mr_con_', 'mr_stream_', 'mr_shadow_', 'mr_merc_')
# Anillos que en este perfil no tienen consumidor (no hay Shadow Twin): su página de
# ack no la escribe nadie. Se listan para que un anillo nuevo sin consumidor no pase callado.
NANO_UNCONSUMED = {'mr_shadow_tap'}
NANO_MUTANTS = (1, 2, 3, 4, 5, 6, 7)


def nano_load(mutant=0):
    root = ET.parse(NANO_SDF).getroot()

    def pd(name):
        return next(p for p in root.iter() if p.tag in ('protection_domain', 'virtual_machine') and p.get('name') == name)

    def channel(a, b):
        ch = ET.SubElement(root, 'channel')
        ET.SubElement(ch, 'end', pd=a, id='9')
        ET.SubElement(ch, 'end', pd=b, id='9')

    if mutant == 1:      # la VM recibe el UART de la placa, como en v0.1
        ET.SubElement(pd(NANO_VM), 'map', mr='mmio_uart', vaddr='0x09000000', perms='rw')
    elif mutant == 2:    # la VM recibe la NIC física: red sin pasar por Mercury
        ET.SubElement(pd(NANO_VM), 'map', mr='mmio_virtio_net', vaddr='0x0a001000', perms='rw')
    elif mutant == 3:    # el VMM mapea el flujo crudo de net_stack
        ET.SubElement(pd(NANO_VMM), 'map', mr='mr_stream_net_gate_a2b', vaddr='0x31000000', perms='r')
    elif mutant == 4:    # canal directo de net_stack al VMM
        channel('net_stack', NANO_VMM)
    elif mutant == 5:    # el VMM comparte el reloj con net_stack
        channel(NANO_VMM, 'timer_driver')
    elif mutant == 6:    # doble escritor: el VMM puede escribir las cápsulas que le manda el gate
        next(m for m in pd(NANO_VMM).findall('map') if m.get('mr') == 'mr_stream_gate_vmm0_a2b').set('perms', 'rw')
    elif mutant == 7:    # el VMM usa las colas de sDDF del cliente de red (el virtio-net de upstream)
        ET.SubElement(pd(NANO_VMM), 'map', mr='mr_netq_cli_rx_active', vaddr='0x31000000', perms='rw')
    return root


def nano_model(root):
    """Como model(), pero una <virtual_machine> cuenta como un nodo más del grafo."""
    maps = defaultdict(dict)
    for node in root.iter():
        if node.tag in ('protection_domain', 'virtual_machine'):
            for m in node.findall('map'):
                maps[node.get('name')][m.get('mr')] = m.get('perms', 'rw')
    chans = [tuple(e.get('pd') for e in ch.findall('end')) for ch in root.findall('channel')]
    regions = {r.get('name'): r for r in root.findall('memory_region')}
    return maps, chans, regions


def pd_signature(root, name):
    """Todo lo que el SDF le da a un PD: mapeos, IRQs y los extremos de sus canales."""
    node = next(p for p in root.iter('protection_domain') if p.get('name') == name)
    maps = sorted((m.get('mr'), m.get('vaddr'), m.get('perms'), m.get('cached', '')) for m in node.findall('map'))
    irqs = sorted((i.get('irq'), i.get('id'), i.get('trigger', '')) for i in node.findall('irq'))
    ends = sorted((e.get('id'), e.get('pp', '')) for ch in root.findall('channel') for e in ch.findall('end')
                  if e.get('pd') == name)
    regions = {r.get('name'): r for r in root.findall('memory_region')}
    sizes = sorted((mr, regions[mr].get('size'), regions[mr].get('phys_addr', '')) for mr, _, _, _ in maps)
    return maps, irqs, ends, sizes


def nano_check(root):
    maps, chans, regions = nano_model(root)
    adj = neighbours(maps, chans)
    bad = []

    def expect(cond, msg):
        if not cond:
            bad.append(msg)

    slot = {NANO_VMM, NANO_VM}

    # N1. La VM no tiene canales ni dispositivos: solo su RAM y la interfaz de CPU del GIC virtual.
    expect(not any(NANO_VM in ends for ends in chans), f'N1: {NANO_VM} tiene un canal')
    expect(set(maps[NANO_VM]) == {'mr_guest0_ram', 'mmio_gic_vcpu'}, f'N1: {NANO_VM} mapea {sorted(maps[NANO_VM])}')
    for mr in maps[NANO_VM]:
        if regions[mr].get('phys_addr') is not None:
            expect(mr == 'mmio_gic_vcpu', f'N1: {NANO_VM} tiene mapeado el dispositivo fisico {mr}')
    expect({pd for pd in maps if 'mr_guest0_ram' in maps[pd]} == slot, 'N1: la RAM del invitado la ve alguien mas que su VMM')

    # N2. El slot no comparte ninguna región ni canal con el pipeline de red (lo que pide P-09)...
    for member in sorted(slot):
        shared = adj[member] & NET_PIPELINE
        expect(not shared, f'N2: {member} comparte memoria o canal con {sorted(shared)}')
    # ... ni se llega a él desde la red por ningún camino que no pase por mercury_gate.
    from_net = reachable(adj, 'virtio_net_drv', removed={'mercury_gate'})
    for member in sorted(slot):
        expect(member not in from_net, f'N2: hay un camino de la red a {member} que no pasa por mercury_gate')
    expect(NANO_VMM in reachable(adj, 'virtio_net_drv', removed=set()),
           'N2-control: el VMM no es alcanzable ni siquiera a traves de mercury_gate')

    # N3. Los únicos vecinos del VMM son el gate, el operador y su propia VM.
    expect(adj[NANO_VMM] == {'mercury_gate', 'sotsh_orch', NANO_VM}, f'N3: vecinos de {NANO_VMM}: {sorted(adj[NANO_VMM])}')

    # N4. Cada dispositivo físico es de un solo PD; ninguno es del slot.
    owners = {'mmio_uart': {'serial_term'}, 'mmio_virtio_net': {'virtio_net_drv'}, 'mmio_gic_vcpu': {NANO_VM}}
    for mr, r in regions.items():
        if mr.startswith('mmio_'):
            expect({pd for pd in maps if mr in maps[pd]} == owners.get(mr), f'N4: {mr} lo mapea quien no debe')

    # N5. Los canales de control y de consola parten todos de sotsh_orch.
    for mr in regions:
        if mr.startswith(('mr_ctl_shell_', 'mr_con_shell_', 'mr_pty_')):
            pds = {pd for pd in maps if mr in maps[pd]}
            expect('sotsh_orch' in pds and len(pds) == 2, f'N5: {mr} lo comparten {sorted(pds)}')

    # N6. Un solo escritor por región de contrato; cada anillo, un productor y un consumidor distintos.
    n_contract = 0
    for mr in regions:
        if not mr.startswith(NANO_CONTRACT_PREFIXES):
            continue
        n_contract += 1
        writers = sorted(pd for pd in maps if 'w' in maps[pd].get(mr, ''))
        expect(len(writers) <= 1, f'N6: {mr} tiene {len(writers)} escritores: {writers}')
        if mr.endswith('_ack'):
            data = mr[:-4]
            wd = {pd for pd in maps if 'w' in maps[pd].get(data, '')}
            wa = set(writers)
            if data in NANO_UNCONSUMED:
                expect(len(wd) == 1 and not wa, f'N6: {data} figura sin consumidor pero su ack lo escribe {sorted(wa)}')
            else:
                expect(len(wd) == 1 and len(wa) == 1 and wd != wa, f'N6: anillo {data}: productor {sorted(wd)}, consumidor {sorted(wa)}')
    expect(n_contract >= 26, f'N6-control: solo {n_contract} regiones de contrato; el filtro de nombres no esta mirando nada')

    # N7. El lado no confiable es EL MISMO que el del escritorio: mismos mapeos, IRQs y canales.
    #     (Usa los mismos ELF y los mismos blobs de mkcfg; si divergieran, arrancaría mal o distinto.)
    desktop = ET.parse(SDF).getroot()
    for name in sorted(NET_PIPELINE):
        expect(pd_signature(root, name) == pd_signature(desktop, name), f'N7: {name} difiere de clementina.system')

    # L. layout.h y vm_layout.h coinciden con el SDF y con el device tree del invitado.
    defs = dict(re.findall(r'#define\s+(L_\w+)\s+(0x[0-9a-fA-F]+)', LAYOUT.read_text()))
    vm = dict(re.findall(r'#define\s+(VM_\w+)\s+(0x[0-9a-fA-F]+|\d+)', VM_LAYOUT.read_text()))
    vm = {k: int(v, 0) for k, v in vm.items()}
    for const, region in (('L_STREAM_RING', 'mr_stream_net_gate_a2b'), ('L_STREAM_RING', 'mr_stream_gate_vmm0_a2b'),
                          ('L_STREAM_RING', 'mr_stream_gate_vmm0_b2a'), ('L_CTL_RING', 'mr_ctl_shell_vmm0_a2b'),
                          ('L_CTL_RING', 'mr_ctl_shell_merc_a2b'), ('L_CON_RING', 'mr_con_shell_vmm0_a2b'),
                          ('L_CON_RING', 'mr_con_shell_vmm0_b2a'), ('L_PTY_RING', 'mr_pty_term_shell_a2b'),
                          ('L_TAP_RING', 'mr_shadow_tap'), ('L_EVENTS_SIZE', 'mr_merc_events')):
        expect(int(defs[const], 16) == int(regions[region].get('size'), 16), f'L: {const} != {region}.size')
    expect(vm['VM_RAM_SIZE'] == int(regions['mr_guest0_ram'].get('size'), 16), 'L: VM_RAM_SIZE != mr_guest0_ram.size')
    vm_node = next(n for n in root.iter('virtual_machine') if n.get('name') == NANO_VM)
    ram_vaddr = next(m.get('vaddr') for m in vm_node.findall('map') if m.get('mr') == 'mr_guest0_ram')
    expect(vm['VM_RAM_START'] == int(ram_vaddr, 16), 'L: VM_RAM_START != donde la VM ve su RAM')
    dts = VM_DTS.read_text()

    def dts_has(pattern, what):
        expect(re.search(pattern, dts) is not None, f'L: el device tree del invitado no coincide con vm_layout.h ({what})')

    dts_has(r'memory@%x\s*\{\s*reg = <0x00 0x%x 0x00 0x%x>' % (vm['VM_RAM_START'], vm['VM_RAM_START'], vm['VM_RAM_SIZE']), 'RAM')
    dts_has(r'linux,initrd-start = <0x%x>' % vm['VM_INITRD_ADDR'], 'initrd')
    for dev, base, irq in (('virtio-console', vm['VM_CONSOLE_BASE'], vm['VM_CONSOLE_IRQ']), ('virtio-net', vm['VM_NET_BASE'], vm['VM_NET_IRQ'])):
        dts_has(r'%s@%x\s*\{[^}]*reg = <0x00 0x%x 0x00 0x%x>;[^}]*interrupts = <0x00 %d 0x04>' % (dev, base, base, vm['VM_VIRTIO_SIZE'], irq - 32), dev)
    expect('pl011' not in dts and 'uart' not in dts.split('*/', 1)[1].lower(), 'L: el device tree del invitado declara un UART')
    return bad


def nano_main():
    bad = nano_check(nano_load())
    for b in bad:
        print('FALLA', b)
    if bad:
        return 1
    missed = [n for n in NANO_MUTANTS if not nano_check(nano_load(n))]
    if missed:
        print('FALLA: mutantes del perfil nanoVM no detectados:', missed)
        return 1
    print('check_sdf: ok, perfil nanoVM (7 invariantes, layout y device tree, %d de %d mutantes detectados)'
          % (len(NANO_MUTANTS), len(NANO_MUTANTS)))
    return 0


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--nano-mutant':
        bad = nano_check(nano_load(int(sys.argv[2])))
        print('\n'.join(bad) if bad else 'MUTANTE NO DETECTADO')
        return 0 if bad else 1
    if len(sys.argv) == 3 and sys.argv[1] == '--mutant':
        bad = check(load(int(sys.argv[2])))
        print('\n'.join(bad) if bad else 'MUTANTE NO DETECTADO')
        return 0 if bad else 1
    bad = check(load())
    for b in bad:
        print('FALLA', b)
    if bad:
        return 1
    # Los ocho defectos plantados tienen que detectarse: si no, la prueba no tiene dientes.
    missed = [n for n in (1, 2, 3, 4, 5, 6, 7, 8) if not check(load(n))]
    if missed:
        print('FALLA: mutantes no detectados:', missed)
        return 1
    print('check_sdf: ok (9 invariantes, 20 constantes de layout, 8 de 8 mutantes detectados)')
    return nano_main()


if __name__ == '__main__':
    sys.exit(main())
