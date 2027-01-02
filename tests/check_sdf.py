#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Invariantes de confinamiento sobre los SDF.

La propiedad central de sotOs ("no hay camino de la red a un slot que no pase
por Mercury") no la afirma ningún programa en ejecución: la afirma el grafo de
capacidades que Microkit arma a partir del SDF. Esta prueba lee ese mismo
archivo y comprueba el grafo. Si alguien agrega un canal o un mapeo que abre un
atajo, falla acá, antes de arrancar nada.

system/clementina.system es el escritorio unificado: cuatro slots gobernados por
el mismo mercury_gate. lucas_slot_0 (un proceso Linux sobre LucAs, Modbus/TCP),
sothyper_vmm_0 (una nanoVM con un Linux entero), lucas_slot_2 (otro proceso
sobre LucAs, DNP3) y lucas_slot_3 (otro más, RESP, sin ventana). Lo que se
comprueba:

  I1   un sotBox no tiene canales y solo ve su propia memoria
  I2   sin mercury_gate y sin sot_web no hay camino de la red a ningún slot, ni a su invitado
       (desde v1.5 la red también llega a sot_web, el panel del operador: qué alcanza él lo dice I24)
  I3   framebuffer, teclado y puntero son solo del compositor y sus drivers
  I4   el compositor no puede escribir los buffers de sus clientes
  I5   control y consola parten todos de sotsh_orch
  I6   mercury-ui solo mira
  I7   nadie fuera del pipeline de red comparte nada con él, salvo mercury_gate y (v1.5) sot_web
  I8   un solo escritor por región de contrato; cada anillo, productor y consumidor distintos
  I9   los píxeles de un slot solo salen por la copia del puente
  I10  ningún par de slots tiene un camino directo entre sí, y solo los que tienen ventana son
       vecinos del compositor
  I11  ningún slot ni invitado toca el teclado, el puntero ni la pantalla
  I12  la VM no tiene canales ni dispositivos; los vecinos de su VMM son los previstos
  I13  la clase de un cliente del compositor sale de su canal (10..19 operador, 20..29 sotBox)
  I14  el SDF y la tabla de slots de mercury_gate coinciden (canales, anillos, observadores, sotfs)
  I15  el disco es de sotfs y de nadie más: ningún slot, sotBox, invitado, ni la red, ni el
       escritorio tienen camino a virtio_blk_drv si no es a través de sotfs
  I16  sotfs solo habla con virtio_blk_drv, mercury_gate, sotsh_orch, (desde v1.3) sot_trace y (v1.5)
       sot_web, y con cada uno por lo previsto
  I17  ninguna región tiene dos escritores, salvo las del protocolo de sDDF y la memoria de un
       invitado, listadas una por una
  I18  el reloj del watchdog de Shadow Twin es un PD sin memoria ni dispositivo que solo conoce a
       mercury_shadow; timer_driver sigue siendo solo de la red. Por eso la demora de las
       respuestas de un slot señuelo (v1.2) vive en net_stack: la frontera no tiene reloj
  I19  cada slot auditado tiene su gemelo, y un gemelo solo habla con mercury_shadow: no comparte
       nada con su slot real, con otro gemelo, con la red ni con el escritorio
  I20  sotfs espera al disco sin demorar a la frontera: el driver de bloques, mercury_gate y
       net_stack tienen más prioridad que él, su presupuesto es menor que su período, y tiene la
       pila que necesita el motor de sotDB que aloja desde v0.6
  I21  Z Server: la política (z_wm) no ve píxeles, pantalla ni entrada; solo habla con z_core, es
       su hija, con menos prioridad; y el tic de su watchdog no ve nada
  I22  ningún cliente comparte píxeles con otro: cada región de píxeles, de captura y cada página de
       sot/zsurface.h tiene un escritor y un lector, que son su cliente y z_core
  I23  sotTrace solo lee: sot_trace mapea los registros de eventos de sus cuatro fuentes en solo
       lectura y no tiene canal hacia ninguna (lo despierta su tic); cada registro tiene un solo
       escritor, su fuente, y una lista cerrada de lectores (ahí está el tráfico de todos los
       slots); lo único que escribe es su anillo hacia sotfs y su respuesta a sotsh; no ve red,
       píxeles, entrada ni dispositivos, y ningún slot alcanza nada de sotTrace
  I24  sotWeb (v1.5): sot_web mapea exactamente lo que usa y cada región suya tiene un solo
       escritor y los usuarios previstos; LEE el estado de la frontera, los últimos registros de
       sotTrace y lo que sotsh_orch le publica, y lo único que escribe hacia el plano de control
       son pedidos a sotsh_orch; no tiene canal ni memoria con mercury_gate, con ningún slot,
       gemelo o sotBox, ni con el escritorio; ningún PD no confiable alcanza una región de
       sotWeb; no tiene dispositivo, interrupción ni hijos, y tiene menos prioridad que todos
       aquellos con los que habla. Y el aviso de sotsh_orch a z_core para reiniciar z_wm es un
       canal sin memoria en común
  L    layout.h, vm_layout.h y el device tree del invitado coinciden con el SDF; las regiones
       con dirección física fija no se superponen

system/clementina_nanovm.system es el perfil sin escritorio: solo el slot 1,
con los mismos binarios (los slots 0 y 2 figuran en la tabla del gate y quedan
ausentes). Tiene sus invariantes N1..N9.

system/clementina_riscv64.system es el mismo escritorio en la placa RISC-V
(v0.5), sin el slot 1: ahí no hay sotHyper. Se le comprueban los mismos I1..I19
(lo que nombra al slot 1 se comprueba como AUSENCIA) y dos más:

  R1   es el sistema de clementina.system: cada PD tiene los mismos mapeos, canales,
       prioridad y presupuesto, salvo lo que depende de la placa, listado uno por uno
  R2   no hay slot 1 ni slot 4: ni sus PDs, ni la VM, ni una región suya, y la placa lo declara

Y cada escritorio se compara con SU placa (system/board/<placa>/), con el device
tree de esa máquina y con la memoria que administra el kernel del SDK:

  B1   cada dispositivo virtio está donde el device tree pone el transporte que le
       asigna board.mk, con el IRQ y el disparo de ese transporte
  B2   el reloj es el del device tree (su IRQ y, si los tiene, sus registros)
  B3   toda región de DMA con dirección fija es RAM de la máquina que el kernel NO
       administra, y ningún registro de dispositivo cae sobre RAM

El device tree es el que trae sDDF para la placa (third_party, fijado). Si en este
host están el QEMU de la placa y dtc, B1..B3 se repiten contra el device tree que
genera ESE QEMU con las opciones de board.mk; si no están, se dice.

Dos PDs están "conectados" si comparten una región de memoria o un canal, sin
mirar permisos ni sentido: es la lectura más conservadora posible. Una
<virtual_machine> cuenta como un nodo más del grafo.

Cada invariante tiene al menos un defecto plantado que DEBE detectarse: si no,
la prueba no tiene dientes.

uso: tests/check_sdf.py [--mutant N | --nano-mutant N | --riscv-mutant N]
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import board as boards

ROOT = Path(__file__).resolve().parent.parent
SDF = ROOT / 'system' / 'clementina.system'
NANO_SDF = ROOT / 'system' / 'clementina_nanovm.system'
RISCV_SDF = ROOT / 'system' / 'clementina_riscv64.system'
LAYOUT = ROOT / 'system' / 'include' / 'layout.h'
CACHE = ROOT / 'third_party' / '_cache'
VM_LAYOUT = ROOT / 'execution' / 'sothyper' / 'vm_layout.h'
VM_DTS = ROOT / 'execution' / 'sothyper' / 'guest' / 'nanovm.dts'

# Prefijos de las regiones que pertenecen a un contrato de core/ipc_contracts (sot/*.h).
# Quedan afuera, a propósito: la memoria de un invitado (la escriben su anfitrión y el
# propio invitado), las colas y datos de los componentes de sDDF (su protocolo comparte
# regiones rw y no es nuestro) y los registros y DMA de dispositivos.
SOT_CONTRACT_PREFIXES = ('mr_wl_', 'mr_z_', 'mr_pty_', 'mr_ctl_', 'mr_con_', 'mr_stream_', 'mr_shadow_', 'mr_merc_',
                         'mr_fs_', 'mr_trace_', 'mr_input_ev_ring')

NET_PIPELINE = {'virtio_net_drv', 'net_virt_rx', 'net_virt_tx', 'net_copy', 'net_stack', 'timer_driver'}
LUCAS_SLOT = 'lucas_slot_0'
LUCAS_SLOT_2 = 'lucas_slot_2'       # el slot DNP3 (v0.4)
LUCAS_SLOT_3 = 'lucas_slot_3'       # el slot RESP (v0.8), sin ventana
DAVE_SLOT = 'dave_slot_4'           # el slot de un programa de Windows (v0.9): solo donde la placa tiene dAVE
LUCAS_SLOT_5 = 'lucas_slot_5'       # el slot HTTP (v1.3), sin ventana y sin gemelo
DAVE_SLOT_6 = 'dave_slot_6'         # el servicio HTTP de Windows (v1.4), con gemelo: solo donde la placa tiene dAVE
VMM = 'sothyper_vmm_0'
VM = 'sotbox_nanovm_0'
SOTBOXES = {'sotbox_0', 'twinbox_0', 'sotbox_2', 'twinbox_2', 'sotbox_3', 'twinbox_3', 'sotbox_4', 'sotbox_5', 'sotbox_6', 'twinbox_6'}
# Todo lo que corre código no confiable de un slot o lo aloja.
SLOT_SIDE = {LUCAS_SLOT, 'sotbox_0', VMM, VM, LUCAS_SLOT_2, 'sotbox_2', LUCAS_SLOT_3, 'sotbox_3', DAVE_SLOT, 'sotbox_4',
             LUCAS_SLOT_5, 'sotbox_5', DAVE_SLOT_6, 'sotbox_6'}
# Cada slot con lo que tiene adentro: el PD que habla con el gate y su invitado.
SLOT_GROUPS = ((LUCAS_SLOT, 'sotbox_0'), (VMM, VM), (LUCAS_SLOT_2, 'sotbox_2'), (LUCAS_SLOT_3, 'sotbox_3'),
               (DAVE_SLOT, 'sotbox_4'), (LUCAS_SLOT_5, 'sotbox_5'), (DAVE_SLOT_6, 'sotbox_6'))
# Los únicos PDs que pueden estar entre dos slots.
# Z Server (v1.1): el compositor de antes es z-core (el mecanismo); z-wm es la política y z_tick,
# el tic de su watchdog. Los drivers de entrada y de video (z-drv-input y z-drv-video en el diseño)
# son los de sDDF, con el nombre que ya tenían: virtio_input_drv y virtio_gpu_drv.
Z_CORE, Z_WM, Z_TICK = 'z_core', 'z_wm', 'z_tick'
Z_PAGES = {'term': 'sotos_term', 'launcher': 'sot_launcher', 'mercui': 'mercury_ui', 'slot0': LUCAS_SLOT, 'slot2': LUCAS_SLOT_2}
Z_PAGES_SLOT1 = {'slot1': VMM, 'slot1b': VMM, 'slot1c': VMM}
Z_CAPTURE = {'slot0': LUCAS_SLOT, 'slot2': LUCAS_SLOT_2}
MEDIATORS = {'mercury_gate', 'sotsh_orch', Z_CORE}
OPERATOR_CLIENTS = {'sotos_term', 'sot_launcher', 'mercury_ui'}
SOTBOX_CLIENTS = {LUCAS_SLOT, VMM, LUCAS_SLOT_2}
# Lo que mercury/gate/gate.c da por cierto del SDF: canal y símbolo de cada slot.
GATE_SLOTS = {LUCAS_SLOT: ('3', 'slot0_vaddr', 'mr_stream_gate_slot0_a2b'),
              VMM: ('7', 'slot1_vaddr', 'mr_stream_gate_slot1_a2b'),
              LUCAS_SLOT_2: ('9', 'slot2_vaddr', 'mr_stream_gate_slot2_a2b'),
              LUCAS_SLOT_3: ('10', 'slot3_vaddr', 'mr_stream_gate_slot3_a2b'),
              DAVE_SLOT: ('11', 'slot4_vaddr', 'mr_stream_gate_slot4_a2b'),
              LUCAS_SLOT_5: ('12', 'slot5_vaddr', 'mr_stream_gate_slot5_a2b'),
              DAVE_SLOT_6: ('13', 'slot6_vaddr', 'mr_stream_gate_slot6_a2b')}
# Shadow Twin (mercury/shadow_twin/shadow.c): por cada slot auditado, el gemelo (su servidor de
# ABI y su sotBox), y con qué canales y símbolos lo ve mercury_shadow: flujo y control.
TWINS = {LUCAS_SLOT: ('twin_slot_0', 'twinbox_0', ('3', '4'), ('twin_stream_vaddr', 'twin_ctl_vaddr'), 'twin0'),
         LUCAS_SLOT_2: ('twin_slot_2', 'twinbox_2', ('7', '8'), ('twin2_stream_vaddr', 'twin2_ctl_vaddr'), 'twin2'),
         LUCAS_SLOT_3: ('twin_slot_3', 'twinbox_3', ('9', '10'), ('twin3_stream_vaddr', 'twin3_ctl_vaddr'), 'twin3'),
         DAVE_SLOT_6: ('twin_slot_6', 'twinbox_6', ('11', '12'), ('twin6_stream_vaddr', 'twin6_ctl_vaddr'), 'twin6')}
GATE_OBSERVERS = {'mercury_shadow': '2', Z_CORE: '5', 'mercury_ui': '6'}
# Canales del VMM (execution/sothyper/vmm.c).
VMM_CHANNELS = {'mercury_gate': '1', 'sotsh_orch': '2', Z_CORE: '3'}
# Regiones y drivers de pantalla y entrada.
DESKTOP_DEVICES = ('mr_fb_scanout', 'mr_input_', 'mr_gpu_', 'mmio_virtio_input', 'mmio_virtio_gpu')
DESKTOP_DRIVERS = {'virtio_input_drv', 'virtio_gpu_drv'}
# Anillos que en el perfil nanoVM no tienen consumidor (no hay Shadow Twin): su página de
# ack no la escribe nadie. Se listan para que un anillo nuevo sin consumidor no pase callado.
NANO_UNCONSUMED = {'mr_shadow_tap'}

# ---- persistencia (v0.3) ----
BLK_DRV = 'virtio_blk_drv'
SOTFS = 'sotfs'
SOTFS_STACK = 0x10000       # PD_STACK de tests/host/store_test.c: la pila contra la que se mide el camino de sotDB
SOTFS_PEERS = {BLK_DRV, 'mercury_gate', 'sotsh_orch', 'sot_trace', 'sot_web'}
# Quiénes jamás pueden tener camino al driver del disco si no es a través de sotfs: todo lo
# que corre o aloja código no confiable, el lado de la red y el escritorio.
NEVER_NEAR_DISK = SLOT_SIDE | SOTBOXES | {'twin_slot_0', 'twin_slot_2', 'twin_slot_3', 'net_stack', Z_CORE}
# Lo que cada PD mapea del disco, con sus permisos. Nada más puede mapear estas regiones.
DISK_REGIONS = {
    'mmio_virtio_blk': {BLK_DRV: 'rw'},
    'mr_blk_virtq': {BLK_DRV: 'rw'},        # DMA: la virtqueue
    'mr_blk_headers': {BLK_DRV: 'rw'},      # DMA: encabezados de pedido
    'mr_blk_data': {SOTFS: 'rw'},           # DMA: datos. El driver NO la mapea.
    'mr_blkq_info': {BLK_DRV: 'rw', SOTFS: 'r'},
    'mr_blkq_req': {BLK_DRV: 'rw', SOTFS: 'rw'},
    'mr_blkq_resp': {BLK_DRV: 'rw', SOTFS: 'rw'},
}
# Canales tal como los usan core/sotfs/sotfs_pd.c, mercury/gate/gate.c y tools/mkcfg.
SOTFS_CHANNELS = {BLK_DRV: '1', 'mercury_gate': '2', 'sotsh_orch': '3', 'sot_trace': '4', 'sot_web': '5'}
GATE_FS_CHANNEL = '8'
# Las únicas regiones que pueden tener más de un escritor: las colas y datos cuyo protocolo es
# de sDDF (las dos puntas escriben) y la memoria de un invitado (la escriben él y su anfitrión).
# Una región nueva con dos escritores tiene que agregarse acá, a la vista, o es un defecto.
MULTI_WRITER_ALLOWED = {
    'mr_netq_rx_free_drv', 'mr_netq_rx_active_drv', 'mr_netq_tx_free_drv', 'mr_netq_tx_active_drv',
    'mr_netq_rxc_free', 'mr_netq_rxc_active', 'mr_netq_cli_rx_free', 'mr_netq_cli_rx_active',
    'mr_netq_cli_tx_free', 'mr_netq_cli_tx_active', 'mr_net_cli_rx_data',
    'mr_gpu_events', 'mr_gpu_req', 'mr_gpu_resp',
    'mr_blkq_req', 'mr_blkq_resp',
    'mr_slot0_guest', 'mr_twin0_guest', 'mr_slot1_guest_ram', 'mr_slot2_guest', 'mr_twin2_guest',
    'mr_slot3_guest', 'mr_twin3_guest', 'mr_slot4_guest', 'mr_slot5_guest', 'mr_slot6_guest', 'mr_twin6_guest',
}
TICK = 'shadow_tick'
# ---- sotTrace (v1.3) ----
TRACE, TRACE_TICK = 'sot_trace', 'trace_tick'
# El registro de eventos de cada fuente de sotTrace, y quién es el único que lo escribe.
TRACE_SOURCES = {'mr_merc_events': 'mercury_gate', 'mr_shadow_events': 'mercury_shadow',
                 'mr_trace_zcore_events': 'z_core', 'mr_trace_orch_events': 'sotsh_orch'}
# Quiénes pueden LEER cada registro, además de sot_trace. Un registro de eventos lleva los primeros
# bytes de lo que mandó cada cliente de cada slot: quien lo lee ve tráfico ajeno. Lo leen el monitor
# del operador y, el de Shadow Twin, la frontera. Nadie más, y ningún slot.
EVENT_READERS = {'mr_merc_events': {'mercury_ui'}, 'mr_shadow_events': {'mercury_ui', 'mercury_gate'},
                 'mr_trace_zcore_events': set(), 'mr_trace_orch_events': set()}
# sotWeb (v1.5, sot/web.h). Lo que sot_web mapea, y quiénes usan cada región suya y cómo: ni uno más.
WEB = 'sot_web'
WEB_MAPS = {'mr_stream_net_web_a2b': 'r', 'mr_stream_net_web_a2b_ack': 'rw', 'mr_stream_net_web_b2a': 'rw',
            'mr_stream_net_web_b2a_ack': 'r', 'mr_merc_status': 'r', 'mr_trace_tail': 'r', 'mr_web_state': 'r',
            'mr_web_req': 'rw', 'mr_web_req_ack': 'r', 'mr_web_bundle': 'r', 'mr_web_bundle_ack': 'rw'}
WEB_REGIONS = {'mr_stream_net_web_a2b': {'net_stack': 'rw', WEB: 'r'}, 'mr_stream_net_web_a2b_ack': {'net_stack': 'r', WEB: 'rw'},
               'mr_stream_net_web_b2a': {'net_stack': 'r', WEB: 'rw'}, 'mr_stream_net_web_b2a_ack': {'net_stack': 'rw', WEB: 'r'},
               'mr_web_req': {WEB: 'rw', 'sotsh_orch': 'r'}, 'mr_web_req_ack': {WEB: 'r', 'sotsh_orch': 'rw'},
               'mr_web_state': {'sotsh_orch': 'rw', WEB: 'r'},
               'mr_web_bundle': {SOTFS: 'rw', WEB: 'r'}, 'mr_web_bundle_ack': {SOTFS: 'r', WEB: 'rw'},
               'mr_trace_tail': {'sot_trace': 'rw', WEB: 'r'}}
# Los canales de sot_web: con quién, su número de este lado y el del otro (los que usa cada código).
WEB_CHANNELS = {'net_stack': ('1', '4'), 'sotsh_orch': ('2', '14'), SOTFS: ('3', '5')}
WEB_SYMBOLS = {'mr_stream_net_web_a2b': 'net_vaddr', 'mr_merc_status': 'status_vaddr', 'mr_trace_tail': 'tail_vaddr',
               'mr_web_state': 'state_vaddr', 'mr_web_req': 'req_vaddr', 'mr_web_bundle': 'bundle_vaddr'}
TICK_PERIOD_US = 100000         # 100 ms: lo que mercury/shadow_twin/shadow.c cuenta como un tick

# Los defectos plantados del escritorio: 1 a 50 son del grafo (v0.1 a v0.4); 51 a 58, de la
# placa (v0.5: device tree y memoria); 59 a 62, de cómo se planifica sotfs (v0.6: sotDB adentro);
# 63 a 68, del slot 3 y su gemelo (v0.8: un slot sin ventana); 69 a 74, del slot 4 (v0.9: dAVE).
# En la placa sin slot 1 no se pueden plantar los que nombran a su VMM, a su VM o a una región
# suya; ahí valen los demás, y 101 a 104 son propios.
GRAPH_MUTANTS = tuple(range(1, 51))
BOARD_MUTANTS = tuple(range(51, 59))
STORAGE_MUTANTS = tuple(range(59, 63))
SLOT3_MUTANTS = tuple(range(63, 69))
SLOT4_MUTANTS = tuple(range(69, 75))
DISPLAY_MUTANTS = tuple(range(75, 79))
Z_MUTANTS = tuple(range(79, 96))
DECOY_MUTANTS = (96,)       # v1.2: lo que haría falta para mudar el realismo de los señuelos a la frontera
TRACE_MUTANTS = (97, 98, 99, 100, 106, 107, 108, 109, 110)     # v1.3: sotTrace (101 a 105 son los propios de RISC-V)
SLOT5_MUTANTS = tuple(range(111, 118))                          # v1.3: el slot HTTP
WEB_MUTANTS = tuple(range(127, 143))                           # v1.5: sotWeb, el panel del operador
SLOT6_MUTANTS = tuple(range(118, 126))                          # v1.4: el servicio HTTP de Windows y su gemelo (solo donde hay dAVE)
SLOT1_SHM = ('mr_wl_slot1_shm', 'mr_wl_slot1b_shm', 'mr_wl_slot1c_shm')
MUTANTS = (GRAPH_MUTANTS + BOARD_MUTANTS + STORAGE_MUTANTS + SLOT3_MUTANTS + SLOT4_MUTANTS + DISPLAY_MUTANTS + Z_MUTANTS + DECOY_MUTANTS
           + TRACE_MUTANTS + SLOT5_MUTANTS + SLOT6_MUTANTS + WEB_MUTANTS)
NEEDS_SLOT1 = {3, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 22, 35, 95}
RISCV_MUTANTS = tuple(m for m in MUTANTS if m not in NEEDS_SLOT1 and m not in SLOT4_MUTANTS + DISPLAY_MUTANTS + SLOT6_MUTANTS) + tuple(range(101, 106)) + (126,)
NANO_MUTANTS = tuple(range(1, 13))


# ---------------------------------------------------------------------------
# Perfil: un escritorio en una placa
# ---------------------------------------------------------------------------

class Desktop:
    """Lo que cambia entre los dos escritorios: el archivo, la placa y si existe el slot 1.
    Todo lo demás (los invariantes) es común y está en check()."""

    def __init__(self, name, sdf, board_name):
        self.name, self.sdf, self.board_name = name, sdf, board_name
        self.board = boards.read_board(board_name)
        self.board_dir = ROOT / 'system' / 'board' / board_name
        self.has_slot1 = bool(self.board.get('HAS_SOTHYPER'))
        self.has_slot4 = bool(self.board.get('HAS_DAVE'))
        # Lo que esta placa no tiene: la nanoVM, el programa de Windows, o los dos.
        # Los dos slots de Windows (4 y 6) y el gemelo del 6 existen donde hay dAVE.
        self.absent = (set() if self.has_slot1 else {VMM, VM}) | (set() if self.has_slot4 else {DAVE_SLOT, 'sotbox_4', DAVE_SLOT_6, 'sotbox_6', 'twin_slot_6', 'twinbox_6'})
        absent_tags = tuple(tag for tag, there in (('slot1', self.has_slot1), ('slot4', self.has_slot4), ('slot6', self.has_slot4), ('twin6', self.has_slot4)) if not there)
        self.twins = {slot: t for slot, t in TWINS.items() if slot not in self.absent}
        self.slot_side = SLOT_SIDE - self.absent
        self.sotboxes = SOTBOXES - self.absent
        self.slot_groups = tuple(g for g in SLOT_GROUPS if g[0] not in self.absent)
        self.gate_slots = set(GATE_SLOTS) - self.absent
        self.sotbox_clients = SOTBOX_CLIENTS if self.has_slot1 else SOTBOX_CLIENTS - {VMM}
        self.never_near_disk = NEVER_NEAR_DISK - self.absent
        self.multi_writer = {mr for mr in MULTI_WRITER_ALLOWED if not any(tag in mr for tag in absent_tags)}
        # Cuántas regiones de contrato sot tiene que haber por lo menos (el control de I8): 130
        # con los cinco slots; 17 de esas son del slot 1 y 8 del slot 4.
        self.contract_regions = 136 + (33 if self.has_slot1 else 0) + (24 if self.has_slot4 else 0)
        self.layout_pairs = tuple(pair for pair in LAYOUT_PAIRS if not any(tag in pair[1] for tag in absent_tags))

    def layout_defs(self):
        """Las constantes L_* de layout.h y del board_layout.h de esta placa."""
        text = LAYOUT.read_text() + (self.board_dir / 'board_layout.h').read_text()
        return dict(re.findall(r'#define\s+(L_\w+)\s+(0x[0-9a-fA-F]+|\d+)', text))


def desktop_aarch64():
    return Desktop('el escritorio (aarch64)', SDF, 'qemu_virt_aarch64')


def desktop_riscv64():
    return Desktop('el escritorio (riscv64)', RISCV_SDF, 'qemu_virt_riscv64')


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------

def node(root, name):
    return next(p for p in root.iter() if p.tag in ('protection_domain', 'virtual_machine') and p.get('name') == name)


def add_map(root, pd, mr, perms, vaddr='0x7f000000'):
    ET.SubElement(node(root, pd), 'map', mr=mr, vaddr=vaddr, perms=perms)


def add_channel(root, a, b, id_a='9', id_b='9'):
    ch = ET.SubElement(root, 'channel')
    ET.SubElement(ch, 'end', pd=a, id=id_a)
    ET.SubElement(ch, 'end', pd=b, id=id_b)


def set_perms(root, pd, mr, perms):
    next(m for m in node(root, pd).findall('map') if m.get('mr') == mr).set('perms', perms)


def model(root):
    maps = defaultdict(dict)          # pd -> {mr: perms}
    for n in root.iter():
        if n.tag in ('protection_domain', 'virtual_machine'):
            for m in n.findall('map'):
                maps[n.get('name')][m.get('mr')] = m.get('perms', 'rw')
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


def users(maps, mr):
    return {pd: maps[pd][mr] for pd in maps if mr in maps[pd]}


def channel_id(root, pd, peer):
    """El id con que `pd` ve su canal hacia `peer`, o None si no hay."""
    for ch in root.findall('channel'):
        ends = {e.get('pd'): e.get('id') for e in ch.findall('end')}
        if pd in ends and peer in ends:
            return ends[pd]
    return None


def channel_ids(root, pd, peer):
    """Todos los ids con que `pd` ve canales hacia `peer`, ordenados (puede haber más de uno)."""
    found = []
    for ch in root.findall('channel'):
        ends = [(e.get('pd'), e.get('id')) for e in ch.findall('end')]
        if {e[0] for e in ends} == {pd, peer}:
            found += [i for name, i in ends if name == pd]
    return tuple(sorted(found, key=int))


def retarget_channel(root, pd, peer, old_id, new_id):
    """Cambia el id con que `pd` ve su canal `old_id` hacia `peer` (para plantar defectos)."""
    for ch in root.findall('channel'):
        ends = {e.get('pd'): e for e in ch.findall('end')}
        if pd in ends and peer in ends and ends[pd].get('id') == old_id:
            ends[pd].set('id', new_id)


def setvar_of(root, pd, mr):
    return next((m.get('setvar_vaddr') for m in node(root, pd).findall('map') if m.get('mr') == mr), None)


def pd_signature(root, name, skip=()):
    """Todo lo que el SDF le da a un PD: mapeos, IRQs y los extremos de sus canales."""
    n = node(root, name)
    maps = sorted((m.get('mr'), m.get('vaddr'), m.get('perms'), m.get('cached', '')) for m in n.findall('map')
                  if not m.get('mr').startswith(skip))
    irqs = sorted((i.get('irq'), i.get('id'), i.get('trigger', '')) for i in n.findall('irq'))
    ends = sorted((e.get('id'), e.get('pp', ''), other.get('pd')) for ch in root.findall('channel')
                  for e in ch.findall('end') for other in ch.findall('end')
                  if e.get('pd') == name and other is not e and other.get('pd') not in skip)
    regions = {r.get('name'): r for r in root.findall('memory_region')}
    sizes = sorted((mr, regions[mr].get('size'), regions[mr].get('phys_addr', '')) for mr, _, _, _ in maps)
    return maps, irqs, ends, sizes


# ---------------------------------------------------------------------------
# Invariantes compartidos por los dos SDF
# ---------------------------------------------------------------------------

def check_single_writer(expect, tag, maps, regions, minimum, unconsumed=()):
    """Un solo escritor por región de contrato; cada anillo, un productor y un consumidor distintos."""
    n_contract = 0
    for mr in regions:
        if not mr.startswith(SOT_CONTRACT_PREFIXES):
            continue
        n_contract += 1
        writers = sorted(pd for pd in maps if 'w' in maps[pd].get(mr, ''))
        expect(len(writers) <= 1, f'{tag}: {mr} tiene {len(writers)} escritores: {writers}')
        if not mr.endswith('_ack'):
            continue
        data = mr[:-4]
        wd = {pd for pd in maps if 'w' in maps[pd].get(data, '')}
        wa = set(writers)
        if data in unconsumed:
            expect(len(wd) == 1 and not wa, f'{tag}: {data} figura sin consumidor pero su ack lo escribe {sorted(wa)}')
        else:
            expect(len(wd) == 1 and len(wa) == 1 and wd != wa,
                   f'{tag}: anillo {data}: productor {sorted(wd)}, consumidor {sorted(wa)}')
    expect(n_contract >= minimum, f'{tag}-control: solo {n_contract} regiones de contrato; el filtro de nombres no esta mirando nada')


def check_vm(expect, tag, root, maps, chans, regions, adj, vmm_peers):
    """La nanoVM: sin canales, sin dispositivos, y su VMM con los vecinos previstos y nada del lado de la red."""
    expect(not any(VM in ends for ends in chans), f'{tag}: {VM} tiene un canal')
    expect(set(maps[VM]) == {'mr_slot1_guest_ram', 'mmio_gic_vcpu'}, f'{tag}: {VM} mapea {sorted(maps[VM])}')
    for mr in maps[VM]:
        if regions[mr].get('phys_addr') is not None:
            expect(mr == 'mmio_gic_vcpu', f'{tag}: {VM} tiene mapeado el dispositivo fisico {mr}')
    expect(set(users(maps, 'mr_slot1_guest_ram')) == {VMM, VM}, f'{tag}: la RAM del invitado la ve alguien mas que su VMM')
    expect(adj[VMM] == vmm_peers | {VM}, f'{tag}: vecinos de {VMM}: {sorted(adj[VMM])}')
    expect(adj[VM] == {VMM}, f'{tag}: vecinos de {VM}: {sorted(adj[VM])}')
    for peer, wanted in VMM_CHANNELS.items():
        if peer in vmm_peers:
            expect(channel_id(root, VMM, peer) == wanted, f'{tag}: el canal de {VMM} hacia {peer} no es el {wanted} que usa vmm.c')
    for member in (VMM, VM):
        shared = adj[member] & NET_PIPELINE
        expect(not shared, f'{tag}: {member} comparte memoria o canal con {sorted(shared)}')


def check_gate_storage(expect, tag, root, maps):
    """El gate le manda evidencia a sotfs si, y solo si, sotfs existe; y recibe veredictos de
    Shadow Twin si, y solo si, tiene sus observadores. Así el mismo binario sirve en los dos SDF."""
    has_fs = SOTFS in pd_names(root)
    gate = maps['mercury_gate']
    expect(('mr_fs_gate_log' in gate) == has_fs, f'{tag}: el gate {"no " if has_fs else ""}mapea mr_fs_gate_log y sotfs {"existe" if has_fs else "no existe"}')
    expect(channel_id(root, 'mercury_gate', SOTFS) == (GATE_FS_CHANNEL if has_fs else None),
           f'{tag}: el canal del gate hacia sotfs es {channel_id(root, "mercury_gate", SOTFS)}')
    if has_fs:
        expect(setvar_of(root, 'mercury_gate', 'mr_fs_gate_log') == 'fs_log_vaddr' and gate.get('mr_fs_gate_log') == 'rw',
               f'{tag}: mr_fs_gate_log no esta mapeado en el gate como fs_log_vaddr, con escritura')
        expect(setvar_of(root, SOTFS, 'mr_fs_gate_log') == 'gate_log_vaddr' and maps[SOTFS].get('mr_fs_gate_log') == 'r',
               f'{tag}: sotfs no mapea mr_fs_gate_log como gate_log_vaddr, solo lectura')
    has_log = 'mr_shadow_events' in gate
    expect(('mr_shadow_verdict' in gate) == has_log, f'{tag}: el gate mapea la bitacora de Shadow Twin y sus veredictos por separado')
    if has_log:
        expect(setvar_of(root, 'mercury_gate', 'mr_shadow_verdict') == 'shadow_verdict_vaddr' and gate.get('mr_shadow_verdict') == 'r',
               f'{tag}: mr_shadow_verdict no esta mapeado en el gate como shadow_verdict_vaddr, solo lectura')
        expect(maps['mercury_shadow'].get('mr_shadow_verdict') == 'rw', f'{tag}: mercury_shadow no es quien escribe mr_shadow_verdict')


def pd_names(root):
    return {n.get('name') for n in root.iter() if n.tag in ('protection_domain', 'virtual_machine')}


def check_gate_table(expect, tag, root, maps, slots):
    """El SDF le da a mercury_gate lo que su tabla de slots y su aviso a observadores suponen."""
    for slot, (ch, symbol, ring) in GATE_SLOTS.items():
        if slot not in slots:
            expect(ring not in maps['mercury_gate'] and channel_id(root, 'mercury_gate', slot) is None,
                   f'{tag}: el gate tiene anillos o canal de {slot}, que no existe en este SDF')
            continue
        expect(channel_id(root, 'mercury_gate', slot) == ch, f'{tag}: el canal del gate hacia {slot} no es el {ch} de su tabla')
        expect(setvar_of(root, 'mercury_gate', ring) == symbol, f'{tag}: {ring} no esta mapeado en el gate como {symbol}')
    # Avisa a Shadow Twin y al escritorio si, y solo si, tiene mapeada la bitácora de Shadow Twin.
    has_log = 'mr_shadow_events' in maps['mercury_gate']
    for peer, ch in GATE_OBSERVERS.items():
        got = channel_id(root, 'mercury_gate', peer)
        expect(got == (ch if has_log else None),
               f'{tag}: el gate {"mapea" if has_log else "no mapea"} mr_shadow_events pero su canal hacia {peer} es {got}')


def check_vm_layout(expect, root, regions):
    """layout.h y vm_layout.h coinciden con el SDF y con el device tree del invitado."""
    vm = dict(re.findall(r'#define\s+(VM_\w+)\s+(0x[0-9a-fA-F]+|\d+)', VM_LAYOUT.read_text()))
    vm = {k: int(v, 0) for k, v in vm.items()}
    expect(vm['VM_RAM_SIZE'] == int(regions['mr_slot1_guest_ram'].get('size'), 16), 'L: VM_RAM_SIZE != mr_slot1_guest_ram.size')
    ram_vaddr = next(m.get('vaddr') for m in node(root, VM).findall('map') if m.get('mr') == 'mr_slot1_guest_ram')
    expect(vm['VM_RAM_START'] == int(ram_vaddr, 16), 'L: VM_RAM_START != donde la VM ve su RAM')
    dts = VM_DTS.read_text()

    def dts_has(pattern, what):
        expect(re.search(pattern, dts) is not None, f'L: el device tree del invitado no coincide con vm_layout.h ({what})')

    dts_has(r'memory@%x\s*\{\s*reg = <0x00 0x%x 0x00 0x%x>' % (vm['VM_RAM_START'], vm['VM_RAM_START'], vm['VM_RAM_SIZE']), 'RAM')
    dts_has(r'linux,initrd-start = <0x%x>' % vm['VM_INITRD_ADDR'], 'initrd')
    for dev, base, irq in (('virtio-console', vm['VM_CONSOLE_BASE'], vm['VM_CONSOLE_IRQ']),
                           ('virtio-wl-tunnel', vm['VM_WL_BASE'], vm['VM_WL_IRQ']),
                           ('virtio-wl-tunnel', vm['VM_WL2_BASE'], vm['VM_WL2_IRQ']),
                           ('virtio-wl-tunnel', vm['VM_WL3_BASE'], vm['VM_WL3_IRQ']),
                           ('virtio-net', vm['VM_NET_BASE'], vm['VM_NET_IRQ'])):
        dts_has(r'%s@%x\s*\{[^}]*reg = <0x00 0x%x 0x00 0x%x>;[^}]*interrupts = <0x00 %d 0x04>' % (dev, base, base, vm['VM_VIRTIO_SIZE'], irq - 32), dev)
    expect(dts.find('virtio-console@') < dts.find('virtio-wl-tunnel@'),
           'L: en el device tree el tunel Wayland tiene que ir despues de la consola (hvc0, hvc1)')
    expect('pl011' not in dts and 'uart' not in dts.split('*/', 1)[1].lower(), 'L: el device tree del invitado declara un UART')


def layout_defs():
    """Las constantes de layout.h que no dependen de la placa (las usa el perfil nanoVM)."""
    return dict(re.findall(r'#define\s+(L_\w+)\s+(0x[0-9a-fA-F]+)', LAYOUT.read_text()))


# ---------------------------------------------------------------------------
# El escritorio unificado (system/clementina.system)
# ---------------------------------------------------------------------------

def load(mutant=0, p=None):
    p = p or desktop_aarch64()
    root = ET.parse(p.sdf).getroot()
    regions = {r.get('name'): r for r in root.findall('memory_region')}
    if mutant == 1:      # atajo: el slot 0 mapea el flujo crudo de net_stack
        add_map(root, LUCAS_SLOT, 'mr_stream_net_gate_a2b', 'r')
    elif mutant == 2:    # canal directo de net_stack al slot 0
        add_channel(root, 'net_stack', LUCAS_SLOT)
    elif mutant == 3:    # el compositor puede escribir el buffer de un cliente
        set_perms(root, Z_CORE, 'mr_wl_slot1_shm', 'rw')
    elif mutant == 4:    # el sotBox recibe un canal propio
        add_channel(root, 'sotbox_0', Z_CORE, '1', '30')
    elif mutant == 5:    # un sotBox ve el framebuffer
        add_map(root, 'sotbox_0', 'mr_fb_scanout', 'r')
    elif mutant == 6:    # doble escritor: el consumidor de un anillo también puede escribir los datos
        set_perms(root, LUCAS_SLOT, 'mr_stream_gate_slot0_a2b', 'rw')
    elif mutant == 7:    # canal directo entre los dos slots
        add_channel(root, LUCAS_SLOT, VMM)
    elif mutant == 8:    # el VMM lee las cápsulas del otro slot
        add_map(root, VMM, 'mr_stream_gate_slot0_a2b', 'r', '0x31000000')
    elif mutant == 9:    # la VM mapea la región de píxeles: se saltea el túnel y la copia del puente
        add_map(root, VM, 'mr_wl_slot1_shm', 'rw', '0x70000000')
    elif mutant == 10:   # el VMM mapea el flujo crudo de net_stack
        add_map(root, VMM, 'mr_stream_net_gate_a2b', 'r', '0x31000000')
    elif mutant == 11:   # canal directo de net_stack al VMM
        add_channel(root, 'net_stack', VMM)
    elif mutant == 12:   # el VMM comparte el reloj con net_stack
        add_channel(root, VMM, 'timer_driver')
    elif mutant == 13:   # la VM recibe la NIC física: red sin pasar por Mercury
        add_map(root, VM, 'mmio_virtio_net', 'rw', '0x0a001000')
    elif mutant == 14:   # el VMM lee el anillo de teclado y puntero
        add_map(root, VMM, 'mr_input_ev_ring', 'r', '0x31000000')
    elif mutant == 15:   # la VM ve el framebuffer
        add_map(root, VM, 'mr_fb_scanout', 'r', '0x70000000')
    elif mutant == 16:   # el VMM usa las colas de sDDF del cliente de red (el virtio-net de upstream)
        add_map(root, VMM, 'mr_netq_cli_rx_active', 'rw', '0x31000000')
    elif mutant == 17:   # doble escritor: el VMM puede escribir las cápsulas que le manda el gate
        set_perms(root, VMM, 'mr_stream_gate_slot1_a2b', 'rw')
    elif mutant == 18:   # el VMM llega al compositor por un canal de operador: su ventana tendría marco de operador
        for ch in root.findall('channel'):
            ends = {e.get('pd'): e for e in ch.findall('end')}
            if VMM in ends and Z_CORE in ends:
                ends[Z_CORE].set('id', '13')
    elif mutant == 19:   # el gate pierde el canal hacia mercury-ui pero sigue creyendo que tiene observadores
        for ch in root.findall('channel'):
            if {e.get('pd') for e in ch.findall('end')} == {'mercury_gate', 'mercury_ui'}:
                root.remove(ch)
    elif mutant == 20:   # la VM recibe el teclado físico
        add_map(root, VM, 'mmio_virtio_input', 'rw', '0x0a000000')
    # ---- v0.3: disco, sotfs, veredictos y reloj del watchdog ----
    elif mutant == 21:   # el slot 0 recibe un canal hacia el driver del disco
        add_channel(root, LUCAS_SLOT, BLK_DRV)
    elif mutant == 22:   # el VMM mapea el buffer de datos del disco (DMA)
        add_map(root, VMM, 'mr_blk_data', 'rw', '0x31000000')
    elif mutant == 23:   # net_stack puede encolar pedidos de bloques
        add_map(root, 'net_stack', 'mr_blkq_req', 'rw', '0x44000000')
    elif mutant == 24:   # el compositor mapea los registros del disco
        add_map(root, Z_CORE, 'mmio_virtio_blk', 'rw', '0x47000000')
    elif mutant == 25:   # el gemelo de Shadow Twin recibe un canal hacia sotfs
        add_channel(root, 'twin_slot_0', SOTFS)
    elif mutant == 26:   # mercury_shadow lee el anillo de evidencia: un camino propio hacia sotfs
        add_map(root, 'mercury_shadow', 'mr_fs_gate_log', 'r', '0x40060000')
    elif mutant == 27:   # doble escritor: sotfs puede escribir la evidencia que le manda el gate
        set_perms(root, SOTFS, 'mr_fs_gate_log', 'rw')
    elif mutant == 28:   # doble escritor: el gate puede escribir los veredictos de Shadow Twin
        set_perms(root, 'mercury_gate', 'mr_shadow_verdict', 'rw')
    elif mutant == 29:   # sotfs puede escribir la página donde el driver publica el disco
        set_perms(root, SOTFS, 'mr_blkq_info', 'rw')
    elif mutant == 30:   # el reloj del watchdog con presupuesto igual al período: ya no espera entre ticks
        node(root, TICK).set('budget', str(TICK_PERIOD_US))
    elif mutant == 31:   # Shadow Twin usa el reloj de la red
        add_channel(root, 'mercury_shadow', 'timer_driver')
    elif mutant == 32:   # el driver del disco mapea el buffer de datos
        add_map(root, BLK_DRV, 'mr_blk_data', 'rw', '0x20300000')
    elif mutant == 33:   # el canal del gate hacia sotfs no es el que usa gate.c
        for ch in root.findall('channel'):
            ends = {e.get('pd'): e for e in ch.findall('end')}
            if 'mercury_gate' in ends and SOTFS in ends:
                ends['mercury_gate'].set('id', '9')
    elif mutant == 34:   # el buffer de datos del disco, en la dirección física del anillo de la NIC
        regions['mr_blk_data'].set('phys_addr', regions['mr_net_hw_ring'].get('phys_addr'))
    elif mutant == 35:   # la VM recibe el disco físico
        add_map(root, VM, 'mmio_virtio_blk', 'rw', '0x0a002000')
    elif mutant == 36:   # una región que no es de ningún contrato sot gana un segundo escritor
        set_perms(root, Z_CORE, 'mr_gpu_drv_data', 'rw')
    # ---- v0.4: el slot 2 (DNP3) y el gemelo de cada slot auditado ----
    elif mutant == 37:   # el slot 2 lee las cápsulas del slot 0
        add_map(root, LUCAS_SLOT_2, 'mr_stream_gate_slot0_a2b', 'r', '0x41000000')
    elif mutant == 38:   # canal directo entre los dos slots LucAs
        add_channel(root, LUCAS_SLOT, LUCAS_SLOT_2)
    elif mutant == 39:   # canal directo de net_stack al slot 2
        add_channel(root, 'net_stack', LUCAS_SLOT_2)
    elif mutant == 40:   # el sotBox del slot 2 ve el framebuffer
        add_map(root, 'sotbox_2', 'mr_fb_scanout', 'r')
    elif mutant == 41:   # el gemelo del slot 2 lee las cápsulas del slot real
        add_map(root, 'twin_slot_2', 'mr_stream_gate_slot2_a2b', 'r', '0x41000000')
    elif mutant == 42:   # canal directo entre los dos gemelos
        add_channel(root, 'twin_slot_0', 'twin_slot_2')
    elif mutant == 43:   # el canal del gate hacia el slot 2 no es el de su tabla
        retarget_channel(root, 'mercury_gate', LUCAS_SLOT_2, '9', '10')
    elif mutant == 44:   # los canales de flujo y de control hacia el gemelo del slot 2, cruzados con los del slot 0
        retarget_channel(root, 'mercury_shadow', 'twin_slot_2', '7', '3')
        retarget_channel(root, 'mercury_shadow', 'twin_slot_0', '3', '7')
    elif mutant == 45:   # el slot 2 llega al compositor por un canal de operador
        retarget_channel(root, Z_CORE, LUCAS_SLOT_2, '22', '14')
    elif mutant == 46:   # doble escritor: el slot 2 puede escribir las cápsulas que le manda el gate
        set_perms(root, LUCAS_SLOT_2, 'mr_stream_gate_slot2_a2b', 'rw')
    elif mutant == 47:   # el sotBox del gemelo del slot 2 recibe un canal
        add_channel(root, 'twinbox_2', 'mercury_shadow', '1', '9')
    elif mutant == 48:   # el slot 2 recibe un canal hacia sotfs
        add_channel(root, LUCAS_SLOT_2, SOTFS)
    elif mutant == 49:   # el gemelo del slot 2 comparte la memoria de su invitado con el slot real
        add_map(root, 'twin_slot_2', 'mr_slot2_guest', 'rw', '0x62000000')
    elif mutant == 50:   # el gemelo del slot 2 recibe un canal hacia el compositor: tendría ventana
        add_channel(root, 'twin_slot_2', Z_CORE, '2', '23')
    # ---- v0.5: la placa. Valen para las dos; las direcciones salen del SDF de cada una. ----
    elif mutant == 51:   # el driver de red escucha el IRQ del transporte del disco
        irq_of(root, 'virtio_net_drv').set('irq', irq_of(root, BLK_DRV).get('irq'))
    elif mutant == 52:   # los registros del disco, corridos una página: ahí no está el transporte que le toca
        regions['mmio_virtio_blk'].set('phys_addr', hex(int(regions['mmio_virtio_blk'].get('phys_addr'), 16) + 0x8000))
    elif mutant == 53:   # el IRQ de la red, con el disparo que esta máquina no usa
        irq = irq_of(root, 'virtio_net_drv')
        irq.set('trigger', 'level' if irq.get('trigger') == 'edge' else 'edge')
    elif mutant == 54:   # el anillo de la NIC (DMA), dentro de la RAM que administra el kernel
        regions['mr_net_hw_ring'].set('phys_addr', hex(kernel_memory(p)[0][0] + 0x10000000))
    elif mutant == 55:   # el buffer de datos del disco (DMA), donde la máquina no tiene RAM
        regions['mr_blk_data'].set('phys_addr', hex(machine_ram(p, None)[1] + 0x100000))
    elif mutant == 56:   # el reloj de la red, con el IRQ de un dispositivo virtio
        irq_of(root, 'timer_driver').set('irq', irq_of(root, 'virtio_net_drv').get('irq'))
    elif mutant == 57:   # los registros de la GPU, sobre la RAM que administra el kernel
        regions['mmio_virtio_gpu'].set('phys_addr', hex(kernel_memory(p)[0][0] + 0x20000000))
    elif mutant == 58:   # el teclado y el puntero, en el transporte de la red: dos drivers sobre un dispositivo
        regions['mmio_virtio_input'].set('phys_addr', regions['mmio_virtio_net'].get('phys_addr'))
    # ---- v0.6: sotDB dentro de sotfs, que ahora espera al disco mirando la cola ----
    elif mutant == 59:   # sotfs con más prioridad que la frontera: su espera al disco la demoraría
        node(root, SOTFS).set('priority', str(int(node(root, 'mercury_gate').get('priority')) + 1))
    elif mutant == 60:   # el driver de bloques con menos prioridad que sotfs: no corre mientras sotfs lo espera
        node(root, BLK_DRV).set('priority', str(int(node(root, SOTFS).get('priority')) - 1))
    elif mutant == 61:   # sotfs con presupuesto igual al período: esperando al disco no le deja procesador a nadie de abajo
        node(root, SOTFS).set('budget', node(root, SOTFS).get('period'))
    elif mutant == 62:   # sotfs con la pila por defecto de Microkit: el motor de sotDB no entra
        del node(root, SOTFS).attrib['stack_size']
    # ---- v0.8: el slot 3 (RESP), que no tiene ventana, y su gemelo ----
    elif mutant == 63:   # el slot 3 recibe un canal hacia el compositor: tendría ventana sin que nadie lo haya previsto
        add_channel(root, LUCAS_SLOT_3, Z_CORE, '2', '23')
    elif mutant == 64:   # el slot 3 lee las cápsulas del slot 2
        add_map(root, LUCAS_SLOT_3, 'mr_stream_gate_slot2_a2b', 'r', '0x41000000')
    elif mutant == 65:   # doble escritor: el slot 3 puede escribir las cápsulas que le manda el gate
        set_perms(root, LUCAS_SLOT_3, 'mr_stream_gate_slot3_a2b', 'rw')
    elif mutant == 66:   # canal directo de net_stack al slot 3
        add_channel(root, 'net_stack', LUCAS_SLOT_3)
    elif mutant == 67:   # el flujo y el control hacia el gemelo del slot 3, cruzados
        retarget_channel(root, 'mercury_shadow', 'twin_slot_3', '9', '11')
        retarget_channel(root, 'mercury_shadow', 'twin_slot_3', '10', '9')
    elif mutant == 68:   # el gemelo del slot 3 comparte la memoria de su invitado con el slot real
        add_map(root, 'twin_slot_3', 'mr_slot3_guest', 'rw', '0x62000000')
    # ---- v0.9: el slot 4 (dAVE) ----
    elif mutant == 69:   # canal directo de net_stack al slot 4
        add_channel(root, 'net_stack', DAVE_SLOT)
    elif mutant == 70:   # el programa de Windows recibe un canal: ya no hace falta pasar por dAVE
        add_channel(root, 'sotbox_4', 'mercury_gate', '1', '12')
    elif mutant == 71:   # el slot 4 lee las cápsulas del slot 0, que habla el mismo protocolo
        add_map(root, DAVE_SLOT, 'mr_stream_gate_slot0_a2b', 'r', '0x41000000')
    elif mutant == 72:   # doble escritor: el slot 4 puede escribir las cápsulas que le manda el gate
        set_perms(root, DAVE_SLOT, 'mr_stream_gate_slot4_a2b', 'rw')
    elif mutant == 73:   # el canal del gate hacia el slot 4 no es el de su tabla
        retarget_channel(root, 'mercury_gate', DAVE_SLOT, '11', '12')
    elif mutant == 74:   # el programa de Windows ve la memoria del programa del slot 3
        add_map(root, 'sotbox_4', 'mr_slot3_guest', 'r', '0x41000000')
    # ---- v0.9: los tres clientes Wayland del slot 1 ----
    elif mutant == 75:   # el compositor puede escribir los pixeles del segundo cliente
        set_perms(root, Z_CORE, 'mr_wl_slot1b_shm', 'rw')
    elif mutant == 76:   # la VM mapea los del tercero: se saltea el tunel y la copia del puente
        add_map(root, VM, 'mr_wl_slot1c_shm', 'rw', '0x70000000')
    elif mutant == 77:   # otro slot lee lo que muestra el segundo
        add_map(root, LUCAS_SLOT, 'mr_wl_slot1b_shm', 'r', '0x71000000')
    elif mutant == 78:   # el segundo y el primero escriben la misma region de pixeles
        next(m for m in node(root, VMM).findall('map') if m.get('mr') == 'mr_wl_slot1b_shm').set('mr', 'mr_wl_slot1_shm')
    # ---- v1.1: Z Server ----
    elif mutant == 79:   # la politica ve los pixeles de la terminal del operador
        add_map(root, Z_WM, 'mr_wl_term_shm', 'r', '0x41000000')
    elif mutant == 80:   # la politica ve la pantalla
        add_map(root, Z_WM, 'mr_fb_scanout', 'r', '0x42000000')
    elif mutant == 81:   # la politica ve las teclas
        add_map(root, Z_WM, 'mr_input_ev_ring', 'r', '0x43000000')
    elif mutant == 82:   # la politica habla con el driver de entrada
        add_channel(root, Z_WM, 'virtio_input_drv', '2', '7')
    elif mutant == 83:   # la politica lee la descripcion de superficie de un slot
        add_map(root, Z_WM, 'mr_z_slot0_surf', 'r', '0x44000000')
    elif mutant == 84:   # la politica lee una captura de pantalla
        add_map(root, Z_WM, 'mr_z_slot2_cap', 'r', '0x48000000')
    elif mutant == 85:   # la escena tiene dos escritores: z-core tambien
        set_perms(root, Z_CORE, 'mr_z_wm_scene', 'rw')
    elif mutant == 86:   # los eventos tienen dos escritores: z-wm tambien
        set_perms(root, Z_WM, 'mr_z_wm_events', 'rw')
    elif mutant == 87:   # un slot ve los pixeles de la terminal del operador
        add_map(root, LUCAS_SLOT, 'mr_wl_term_shm', 'r', '0x7e000000')
    elif mutant == 88:   # un slot lee la captura que se le armo a otro
        add_map(root, LUCAS_SLOT_2, 'mr_z_slot0_cap', 'r', '0x7e000000')
    elif mutant == 89:   # un cliente escribe la pagina donde contesta z-core
        set_perms(root, LUCAS_SLOT, 'mr_z_slot0_done', 'rw')
    elif mutant == 90:   # z-core escribe la pagina donde el cliente describe sus superficies
        set_perms(root, Z_CORE, 'mr_z_term_surf', 'rw')
    elif mutant == 91:   # la politica tiene mas prioridad que el mecanismo: si gira, lo frena
        node(root, Z_WM).set('priority', '201')
    elif mutant == 92:   # la politica no es hija de z-core: nadie recibe su falta ni la puede reiniciar
        wm = node(root, Z_WM)
        node(root, Z_CORE).remove(wm)
        del wm.attrib['id']
        root.append(wm)
    elif mutant == 93:   # la politica recibe una interrupcion de un dispositivo
        ET.SubElement(node(root, Z_WM), 'irq', irq='40', id='7')
    elif mutant == 94:   # el tic del watchdog ve la escena
        add_map(root, Z_TICK, 'mr_z_wm_scene', 'r', '0x40000000')
    elif mutant == 96:   # la frontera con reloj: la demora de los señuelos podria mudarse a mercury_gate
        add_channel(root, 'mercury_gate', 'timer_driver')
    elif mutant == 97:   # sot_trace puede escribir el registro de eventos de la frontera
        set_perms(root, TRACE, 'mr_merc_events', 'rw')
    elif mutant == 98:   # sot_trace con un canal hacia la frontera: el gate podria llegar a esperarlo
        add_channel(root, TRACE, 'mercury_gate')
    elif mutant == 99:   # un slot lee lo que sot_trace le manda a guardar a sotfs
        add_map(root, LUCAS_SLOT, 'mr_trace_fs', 'r', '0x7e100000')
    elif mutant == 100:  # la politica de ventanas escribe el registro de eventos de z_core
        add_map(root, Z_WM, 'mr_trace_zcore_events', 'rw', '0x41100000')
    elif mutant == 106:  # sot_trace ve los pixeles de la terminal del operador
        add_map(root, TRACE, 'mr_wl_term_shm', 'r', '0x41000000')
    elif mutant == 107:  # sot_trace con un canal hacia la pila de red
        add_channel(root, TRACE, 'net_stack')
    elif mutant == 108:  # sotfs puede escribir el anillo donde sot_trace deja sus registros
        set_perms(root, SOTFS, 'mr_trace_fs', 'rw')
    elif mutant == 109:  # sot_trace con mas prioridad que la frontera
        node(root, TRACE).set('priority', '230')
    elif mutant == 110:  # el tic de sot_trace con presupuesto igual al periodo: ya no espera entre ticks
        node(root, TRACE_TICK).set('budget', node(root, TRACE_TICK).get('period'))
    # ---- v1.3: el slot 5 (HTTP), sin ventana y sin gemelo ----
    elif mutant == 111:  # el slot 5 recibe un canal hacia el compositor: tendría ventana sin que nadie lo haya previsto
        add_channel(root, LUCAS_SLOT_5, Z_CORE, '2', '24')
    elif mutant == 112:  # el slot 5 lee las cápsulas del slot 3
        add_map(root, LUCAS_SLOT_5, 'mr_stream_gate_slot3_a2b', 'r', '0x41000000')
    elif mutant == 113:  # doble escritor: el slot 5 puede escribir las cápsulas que le manda el gate
        set_perms(root, LUCAS_SLOT_5, 'mr_stream_gate_slot5_a2b', 'rw')
    elif mutant == 114:  # canal directo de net_stack al slot 5
        add_channel(root, 'net_stack', LUCAS_SLOT_5)
    elif mutant == 115:  # el invitado del slot 5 ve la memoria del invitado del slot 3
        add_map(root, 'sotbox_5', 'mr_slot3_guest', 'r', '0x41000000')
    elif mutant == 116:  # el slot 5 lee el registro de eventos de la frontera (lo que mandaron los demás)
        add_map(root, LUCAS_SLOT_5, 'mr_merc_events', 'r', '0x41000000')
    elif mutant == 117:  # el canal del gate hacia el slot 5 con otro número que el que usa gate.c
        retarget_channel(root, 'mercury_gate', LUCAS_SLOT_5, '12', '14')
    # ---- v1.4: el slot 6 (un servicio HTTP de Windows sobre dAVE) y su gemelo ----
    elif mutant == 118:  # canal directo de net_stack al slot 6
        add_channel(root, 'net_stack', DAVE_SLOT_6)
    elif mutant == 119:  # el slot 6 lee las cápsulas del otro slot de Windows
        add_map(root, DAVE_SLOT_6, 'mr_stream_gate_slot4_a2b', 'r', '0x41000000')
    elif mutant == 120:  # los dos programas de Windows comparten memoria
        add_map(root, 'sotbox_6', 'mr_slot4_guest', 'rw', '0x41000000')
    elif mutant == 121:  # el gemelo del slot 6 ve la memoria del slot 6 de verdad
        add_map(root, 'twin_slot_6', 'mr_slot6_guest', 'r', '0x62000000')
    elif mutant == 122:  # el gemelo del slot 6 con un canal hacia la frontera
        add_channel(root, 'twin_slot_6', 'mercury_gate')
    elif mutant == 123:  # el flujo y el control hacia el gemelo del slot 6, cruzados
        retarget_channel(root, 'mercury_shadow', 'twin_slot_6', '11', '14')
    elif mutant == 124:  # doble escritor: el slot 6 puede escribir las cápsulas que le manda el gate
        set_perms(root, DAVE_SLOT_6, 'mr_stream_gate_slot6_a2b', 'rw')
    elif mutant == 125:  # el invitado del gemelo del slot 6 tiene un canal: un sotBox no tiene ninguno
        add_channel(root, 'twinbox_6', 'mercury_shadow', '1', '14')
    # ---- v1.5: sotWeb ----
    elif mutant == 127:  # doble escritor: sot_web puede escribir lo que sotsh_orch le publica (el hash del token)
        set_perms(root, WEB, 'mr_web_state', 'rw')
    elif mutant == 128:  # sot_web lee las cápsulas de un slot
        add_map(root, WEB, 'mr_stream_gate_slot3_a2b', 'r', '0x41000000')
    elif mutant == 129:  # sot_web recibe un canal hacia la frontera
        add_channel(root, WEB, 'mercury_gate', '9', '30')
    elif mutant == 130:  # sot_web recibe un canal hacia un slot
        add_channel(root, WEB, LUCAS_SLOT, '9', '30')
    elif mutant == 131:  # un slot no confiable puede escribir pedidos al operador como si fuera el panel
        add_map(root, LUCAS_SLOT_3, 'mr_web_req', 'rw', '0x41000000')
    elif mutant == 132:  # un slot lee lo que sotsh_orch publica para el panel
        add_map(root, LUCAS_SLOT, 'mr_web_state', 'r', '0x41000000')
    elif mutant == 133:  # sot_web puede escribir la página de estado de la frontera
        set_perms(root, WEB, 'mr_merc_status', 'rw')
    elif mutant == 134:  # sot_web con más prioridad que el operador y que la frontera
        node(root, WEB).set('priority', '250')
    elif mutant == 135:  # sot_web escribe el anillo de control de la frontera: la atenúa sin pasar por sotsh_orch
        add_map(root, WEB, 'mr_ctl_shell_merc_a2b', 'rw', '0x41000000')
    elif mutant == 136:  # net_stack puede escribir lo que sot_web le manda a la red
        set_perms(root, 'net_stack', 'mr_stream_net_web_b2a', 'rw')
    elif mutant == 137:  # sot_web puede escribir el paquete forense que arma sotfs
        set_perms(root, WEB, 'mr_web_bundle', 'rw')
    elif mutant == 138:  # un slot lee los últimos registros de sotTrace: el tráfico de todos
        add_map(root, LUCAS_SLOT_5, 'mr_trace_tail', 'r', '0x41000000')
    elif mutant == 139:  # sotsh_orch y z_core pasan a compartir memoria: el aviso ya no es solo un aviso
        add_map(root, Z_CORE, 'mr_web_state', 'r', '0x7e000000')
    elif mutant == 140:  # el canal de sot_web hacia sotsh_orch con otro número que el que usa su código
        retarget_channel(root, WEB, 'sotsh_orch', '2', '6')
    elif mutant == 141:  # sot_web mapea el framebuffer
        add_map(root, WEB, 'mr_fb_scanout', 'r', '0x50000000')
    elif mutant == 142:  # sot_web puede ocupar todo su periodo
        node(root, WEB).set('budget', node(root, WEB).get('period'))
    elif mutant == 126:  # aparece el servicio de Windows del slot 6 en una placa que no puede tener ninguno
        ET.SubElement(root, 'protection_domain', name=DAVE_SLOT_6, priority='100')
        add_channel(root, 'mercury_gate', DAVE_SLOT_6, '13', '1')
    elif mutant == 95:   # el VMM escribe la pagina donde z-core le contesta a su segundo cliente
        set_perms(root, VMM, 'mr_z_slot1b_done', 'rw')
    # ---- v0.5: la placa sin slot 1 (system/clementina_riscv64.system) ----
    elif mutant == 101:  # el gate mapea los anillos del slot 1, que acá no existe: lo daría por presente
        for suffix in ('a2b', 'a2b_ack', 'b2a', 'b2a_ack'):
            ET.SubElement(root, 'memory_region', name='mr_stream_gate_slot1_' + suffix, size='0x7000')
        ET.SubElement(node(root, 'mercury_gate'), 'map', mr='mr_stream_gate_slot1_a2b', vaddr='0x40070000', perms='rw',
                      setvar_vaddr='slot1_vaddr')
    elif mutant == 102:  # aparece el VMM con su canal hacia el gate, sin que la placa tenga sotHyper
        ET.SubElement(root, 'protection_domain', name=VMM, priority='100')
        add_channel(root, 'mercury_gate', VMM, '7', '1')
    elif mutant == 103:  # mercury_gate con otro presupuesto que en clementina.system: ya no es el mismo sistema
        node(root, 'mercury_gate').set('budget', '9000')
    elif mutant == 104:  # mercury_shadow mapea su bitácora en otra dirección que en clementina.system
        next(m for m in node(root, 'mercury_shadow').findall('map') if m.get('mr') == 'mr_shadow_events').set('vaddr', '0x40110000')
    elif mutant == 105:  # aparece el slot de Windows en una placa que no puede tener ninguno
        ET.SubElement(root, 'protection_domain', name=DAVE_SLOT, priority='100')
        add_channel(root, 'mercury_gate', DAVE_SLOT, '11', '1')
    return root


def irq_of(root, pd):
    return node(root, pd).find('irq')


def check(root, p=None):
    p = p or desktop_aarch64()
    maps, chans, regions = model(root)
    adj = neighbours(maps, chans)
    bad = []

    def expect(cond, msg):
        if not cond:
            bad.append(msg)

    # I1. Un sotBox no tiene canales y solo ve su propia memoria.
    for box in sorted(p.sotboxes):
        expect(not any(box in ends for ends in chans), f'I1: {box} tiene un canal')
        expect(len(maps[box]) == 1, f'I1: {box} mapea {sorted(maps[box])}, se esperaba una sola region')

    # I2. Sin mercury_gate, desde la red no se llega a ningún slot ni a su invitado...
    # Desde v1.5 la red llega también a sot_web, que le pide cosas a sotsh_orch: ese camino existe y
    # no pasa por la frontera. Acá se lo saca para comprobar que es el ÚNICO otro; qué puede sot_web lo acota I24.
    from_net = reachable(adj, 'virtio_net_drv', removed={'mercury_gate', WEB})
    for target in sorted(p.slot_side):
        expect(target not in from_net, f'I2: hay un camino de la red a {target} que no pasa por mercury_gate ni por {WEB}')
    # ... y con mercury_gate sí se llega a los dos (si no, I2 pasaría por estar todo desconectado).
    with_gate = reachable(adj, 'virtio_net_drv', removed=set())
    for slot in sorted(p.gate_slots):
        expect(slot in with_gate, f'I2-control: {slot} no es alcanzable ni siquiera a traves de mercury_gate')

    # I3. El framebuffer es solo del compositor; teclado y puntero, solo del driver y el compositor.
    expect(set(users(maps, 'mr_fb_scanout')) == {Z_CORE}, 'I3: mr_fb_scanout no es exclusivo del compositor')
    for mr in ('mr_input_ev_ring', 'mr_input_ev_ring_ack'):
        expect(set(users(maps, mr)) == {'virtio_input_drv', Z_CORE}, f'I3: {mr} lo ve alguien mas que el driver y el compositor')
    expect(adj['virtio_input_drv'] == {Z_CORE}, f"I3: virtio_input_drv esta conectado a {sorted(adj['virtio_input_drv'])}")

    # I4. El compositor no puede escribir los buffers de sus clientes.
    for mr, perms in maps[Z_CORE].items():
        if mr.startswith('mr_wl_') and mr.endswith('_shm'):
            expect(perms == 'r', f'I4: el compositor mapea {mr} con {perms}')

    # I5. Control y consola parten todos de sotsh_orch (shadow controla a su gemelo por otra región).
    for mr in regions:
        if mr.startswith(('mr_ctl_shell_', 'mr_con_shell_')):
            pds = set(users(maps, mr))
            expect('sotsh_orch' in pds and len(pds) == 2, f'I5: {mr} lo comparten {sorted(pds)}')

    # I6. mercury-ui solo mira: todo lo que comparte con Mercury es de solo lectura.
    for mr, perms in maps['mercury_ui'].items():
        if mr.startswith(('mr_merc_', 'mr_shadow_')):
            expect(perms == 'r', f'I6: mercury_ui mapea {mr} con {perms}')

    # I7. El pipeline de red solo se toca con el resto del sistema en un punto: net_stack con mercury_gate.
    for pd in sorted(NET_PIPELINE):
        outside = adj[pd] - NET_PIPELINE
        allowed = {'mercury_gate', WEB} if pd == 'net_stack' else set()
        expect(outside == allowed, f'I7: {pd} esta conectado a {sorted(outside)} fuera del pipeline de red')

    # I8. Un solo escritor por región de contrato.
    check_single_writer(expect, 'I8', maps, regions, minimum=p.contract_regions)

    # I9. Los píxeles de un slot solo salen por la copia del puente: su región shm la mapean
    # exactamente quien aloja el puente (rw) y el compositor (r). El invitado no.
    expect(users(maps, 'mr_wl_slot0_shm') == {LUCAS_SLOT: 'rw', Z_CORE: 'r'}, f"I9: mr_wl_slot0_shm: {users(maps, 'mr_wl_slot0_shm')}")
    if p.has_slot1:
        for shm in SLOT1_SHM:           # una por cliente Wayland del invitado, y ninguna sirve para dos
            expect(users(maps, shm) == {VMM: 'rw', Z_CORE: 'r'}, f'I9: {shm}: {users(maps, shm)}')
    expect(users(maps, 'mr_wl_slot2_shm') == {LUCAS_SLOT_2: 'rw', Z_CORE: 'r'}, f"I9: mr_wl_slot2_shm: {users(maps, 'mr_wl_slot2_shm')}")

    # I10. Ningún par de slots tiene camino directo: ni región ni canal en común, y todo camino
    # entre ellos pasa por el gate, por el operador o por el compositor.
    for i, (host_a, guest_a) in enumerate(p.slot_groups):
        around = reachable(adj, host_a, removed=MEDIATORS)
        # Sin los mediadores cada slot sigue existiendo con su invitado (si no, I10 pasaría por un grafo vacío).
        expect(guest_a in around, f'I10-control: {host_a} quedo sin su invitado')
        for host_b, guest_b in p.slot_groups[i + 1:]:
            side_a, side_b = {host_a, guest_a}, {host_b, guest_b}
            for member in sorted(side_a):
                expect(not (adj[member] & side_b), f'I10: {member} comparte memoria o canal con {sorted(adj[member] & side_b)}')
            expect(not (around & side_b),
                   f'I10: hay un camino de {host_a} a {sorted(around & side_b)} que no pasa por {sorted(MEDIATORS)}')
            # El compositor es vecino solo de los que tienen ventana.
            both_windowed = {host_a, host_b} <= p.sotbox_clients
            expect(adj[host_a] & adj[host_b] == (MEDIATORS if both_windowed else MEDIATORS - {Z_CORE}),
                   f'I10: vecinos comunes de {host_a} y {host_b}: {sorted(adj[host_a] & adj[host_b])}')

    # I11. Ningún slot ni invitado toca teclado, puntero ni pantalla: ni sus regiones ni sus drivers.
    for pd in sorted(p.slot_side | p.sotboxes):
        touched = sorted(mr for mr in maps[pd] if mr.startswith(DESKTOP_DEVICES))
        expect(not touched, f'I11: {pd} mapea {touched}')
        expect(not (adj[pd] & DESKTOP_DRIVERS), f'I11: {pd} esta conectado a {sorted(adj[pd] & DESKTOP_DRIVERS)}')

    # I12. La nanoVM y su VMM. El VMM no tiene reloj: timer_driver es parte del pipeline de red.
    # Donde no hay slot 1, lo que se comprueba es que no esté (R2, más abajo).
    if p.has_slot1:
        check_vm(expect, 'I12', root, maps, chans, regions, adj, vmm_peers=MEDIATORS)
    # Cada dispositivo físico es de un solo PD. El reloj tiene registros solo en algunas placas.
    owners = {'mmio_virtio_input': {'virtio_input_drv'}, 'mmio_virtio_gpu': {'virtio_gpu_drv'},
              'mmio_virtio_net': {'virtio_net_drv'}, 'mmio_virtio_blk': {'virtio_blk_drv'}, 'mmio_gic_vcpu': {VM},
              'mmio_timer': {'timer_driver'}}
    for mr in regions:
        if mr.startswith('mmio_'):
            expect(set(users(maps, mr)) == owners.get(mr), f'I12: {mr} lo mapea quien no debe: {sorted(users(maps, mr))}')

    # I13. La identidad de un cliente ante el compositor es su canal: operador 10..19, sotBox 20..29.
    for client in sorted(OPERATOR_CLIENTS | p.sotbox_clients):
        got = channel_id(root, Z_CORE, client)
        lo, hi = (10, 19) if client in OPERATOR_CLIENTS else (20, 29)
        expect(got is not None and lo <= int(got) <= hi, f'I13: {client} llega al compositor por el canal {got}, fuera de {lo}..{hi}')
    windows = {pd for pd in maps if any(mr.startswith('mr_wl_') for mr in maps[pd])} - {Z_CORE}
    expect(windows == OPERATOR_CLIENTS | p.sotbox_clients, f'I13: clientes del compositor no previstos: {sorted(windows)}')

    # I14. El SDF coincide con la tabla de slots de mercury_gate, y con lo que supone de sotfs.
    check_gate_table(expect, 'I14', root, maps, slots=p.gate_slots)
    slot_count = re.search(r'#define\s+L_SLOT_COUNT\s+(\d+)', LAYOUT.read_text())
    expect(slot_count and int(slot_count.group(1)) == len(GATE_SLOTS),
           'I14: L_SLOT_COUNT de layout.h no es la cantidad de slots de la tabla del gate')
    check_gate_storage(expect, 'I14', root, maps)

    # I15. El disco. Cada región suya la mapea exactamente quien debe, con esos permisos; el
    # driver no tiene más vecino que sotfs; y sin sotfs no se llega al driver desde ningún lado.
    for mr, wanted in DISK_REGIONS.items():
        expect(users(maps, mr) == wanted, f'I15: {mr} lo mapean {users(maps, mr)}, se esperaba {wanted}')
    expect(adj[BLK_DRV] == {SOTFS}, f'I15: {BLK_DRV} esta conectado a {sorted(adj[BLK_DRV])}')
    around_fs = reachable(adj, BLK_DRV, removed={SOTFS})
    for pd in sorted(p.never_near_disk):
        expect(pd not in adj[BLK_DRV], f'I15: {pd} comparte memoria o canal con {BLK_DRV}')
        expect(pd not in around_fs, f'I15: hay un camino de {pd} a {BLK_DRV} que no pasa por {SOTFS}')
        expect(not [mr for mr in maps[pd] if mr in DISK_REGIONS], f'I15: {pd} mapea una region del disco')
    # ... y a través de sotfs sí se llega (si no, I15 pasaría por un driver desconectado).
    expect('mercury_gate' in reachable(adj, BLK_DRV, removed=set()), 'I15-control: el driver del disco no esta conectado a nada')
    # Qué IRQ le toca al transporte del disco lo dice el device tree de la placa (B1); acá, que
    # el driver lo recibe con el id que usa tools/mkcfg.
    irq_ids = [i.get('id') for i in node(root, BLK_DRV).findall('irq')]
    expect(irq_ids == ['0'], f'I15: los ids de IRQ de {BLK_DRV} son {irq_ids}')
    expect(not node(root, SOTFS).findall('irq'), 'I15: sotfs tiene un IRQ: no es un driver')

    # I16. sotfs solo habla con el driver, el gate, el operador y sot_trace, por los canales que usa su código.
    expect(adj[SOTFS] == SOTFS_PEERS, f'I16: vecinos de {SOTFS}: {sorted(adj[SOTFS])}')
    for peer, wanted in SOTFS_CHANNELS.items():
        expect(channel_id(root, SOTFS, peer) == wanted, f'I16: el canal de {SOTFS} hacia {peer} no es el {wanted}')
    shared_with = {peer: sorted(mr for mr in maps[SOTFS] if mr in maps[peer]) for peer in sorted(SOTFS_PEERS)}
    expect(shared_with == {BLK_DRV: ['mr_blkq_info', 'mr_blkq_req', 'mr_blkq_resp'],
                           'mercury_gate': ['mr_fs_gate_log', 'mr_fs_gate_log_ack'],
                           'sot_trace': ['mr_trace_fs', 'mr_trace_fs_ack'],
                           'sot_web': ['mr_web_bundle', 'mr_web_bundle_ack'],
                           'sotsh_orch': ['mr_ctl_shell_fs_a2b', 'mr_ctl_shell_fs_a2b_ack', 'mr_ctl_shell_fs_b2a',
                                          'mr_ctl_shell_fs_b2a_ack']},
           f'I16: lo que {SOTFS} comparte con cada vecino: {shared_with}')
    expect(not any(mr.startswith('mmio_') for mr in maps[SOTFS]), 'I16: sotfs mapea registros de un dispositivo')

    # I17. Dos escritores, solo donde está listado.
    for mr in sorted(regions):
        writers = sorted(pd for pd in maps if 'w' in maps[pd].get(mr, ''))
        if len(writers) > 1:
            expect(mr in p.multi_writer, f'I17: {mr} tiene {len(writers)} escritores ({writers}) y no esta en la lista')
    stale = sorted(mr for mr in p.multi_writer if mr not in regions)
    expect(not stale, f'I17: la lista nombra regiones que no existen: {stale}')

    # I18. El reloj del watchdog: sin mapeos, sin IRQ, un solo vecino, y con presupuesto menor
    # que el período (si fueran iguales no esperaría entre ticks y no mediría nada).
    tick = node(root, TICK)
    expect(not maps[TICK] and not tick.findall('irq'), f'I18: {TICK} mapea {sorted(maps[TICK])} o tiene un IRQ')
    expect(adj[TICK] == {'mercury_shadow'}, f'I18: vecinos de {TICK}: {sorted(adj[TICK])}')
    expect(channel_id(root, 'mercury_shadow', TICK) == '6' and channel_id(root, TICK, 'mercury_shadow') == '1',
           f'I18: los canales entre {TICK} y mercury_shadow no son los que usan tick.c y shadow.c')
    expect(int(tick.get('period', '0')) == TICK_PERIOD_US and 0 < int(tick.get('budget', '0')) < TICK_PERIOD_US,
           f"I18: {TICK} tiene budget {tick.get('budget')} y period {tick.get('period')}")
    expect(adj['timer_driver'] == {'net_stack'}, f"I18: timer_driver esta conectado a {sorted(adj['timer_driver'])}")

    # I20. sotfs espera al disco sin demorar a la frontera (v0.6). Desde que aloja a sotDB, sotfs
    # espera cada respuesta del driver mirando la cola y cediendo el procesador (sotfs_pd.c,
    # disk_sync). Eso es inocuo solo si el driver tiene más prioridad (corre apenas lo avisan), si
    # la frontera y la red también (un sotfs que espera nunca las demora) y si su presupuesto es
    # menor que su período (no se queda con el procesador de los de abajo). Y el motor necesita
    # la pila contra la que mide tests/host/store_test.c.
    fs = node(root, SOTFS)
    priority = {pd: int(node(root, pd).get('priority')) for pd in (SOTFS, BLK_DRV, 'mercury_gate', 'net_stack')}
    for above in (BLK_DRV, 'mercury_gate', 'net_stack'):
        expect(priority[above] > priority[SOTFS], f'I20: {above} (prioridad {priority[above]}) no esta por encima de {SOTFS} ({priority[SOTFS]})')
    expect(0 < int(fs.get('budget', '0')) < int(fs.get('period', '0')),
           f"I20: {SOTFS} tiene budget {fs.get('budget')} y period {fs.get('period')}")
    expect(int(fs.get('stack_size', '0'), 16) >= SOTFS_STACK, f"I20: la pila de {SOTFS} es {fs.get('stack_size')}, menos de {SOTFS_STACK:#x}")

    # I21. Z Server (v1.1): la política no ve ni un píxel ni una tecla, y el mecanismo no depende
    # de ella. z-wm mapea su anillo de eventos (que lee), su página de consumidor y su escena (que
    # escribe), y nada más; su único vecino es z-core; no tiene interrupciones. Es hijo de z-core
    # (que así recibe sus faltas y lo puede reiniciar), con menos prioridad (aunque gire sin parar
    # no lo frena) y con un presupuesto menor que su período. El tic de su watchdog no ve nada.
    wm, core = node(root, Z_WM), node(root, Z_CORE)
    expect(dict(maps[Z_WM]) == {'mr_z_wm_events': 'r', 'mr_z_wm_events_ack': 'rw', 'mr_z_wm_scene': 'rw'}, f'I21: {Z_WM} mapea {dict(maps[Z_WM])}')
    expect(adj[Z_WM] == {Z_CORE}, f'I21: vecinos de {Z_WM}: {sorted(adj[Z_WM])}')
    expect(not wm.findall('irq'), f'I21: {Z_WM} tiene una interrupcion')
    expect(users(maps, 'mr_z_wm_events') == {Z_CORE: 'rw', Z_WM: 'r'} and users(maps, 'mr_z_wm_scene') == {Z_WM: 'rw', Z_CORE: 'r'},
           f"I21: eventos {users(maps, 'mr_z_wm_events')}, escena {users(maps, 'mr_z_wm_scene')}")
    for mr in regions:          # dicho además región por región: ni píxeles, ni pantalla, ni entrada, ni video
        if mr.endswith(('_shm', '_cap')) or mr.startswith(('mr_fb_', 'mr_input_', 'mr_gpu_', 'mmio_')):
            expect(Z_WM not in users(maps, mr), f'I21: {Z_WM} mapea {mr}')
    expect(any(child is wm for child in core.findall('protection_domain')), f'I21: {Z_WM} no es hijo de {Z_CORE}: nadie lo puede reiniciar')
    expect(int(wm.get('priority')) < int(core.get('priority')), f"I21: {Z_WM} tiene prioridad {wm.get('priority')}, no menos que {Z_CORE}")
    expect(0 < int(wm.get('budget', '0')) < int(wm.get('period', '0')), f"I21: {Z_WM} tiene budget {wm.get('budget')} y period {wm.get('period')}")
    expect((channel_id(root, Z_CORE, Z_WM), channel_id(root, Z_WM, Z_CORE)) == ('5', '1'), 'I21: el canal entre z_core y z_wm no es el que usan')
    expect(not maps.get(Z_TICK) and adj[Z_TICK] == {Z_CORE} and not node(root, Z_TICK).findall('irq')
           and channel_id(root, Z_CORE, Z_TICK) == '6', f'I21: {Z_TICK} mapea {dict(maps.get(Z_TICK, {}))}, vecinos {sorted(adj[Z_TICK])}')

    # I22. Ningún cliente comparte píxeles con otro (v1.1). Cada región de píxeles la escribe su
    # cliente y la lee z-core, y nadie más la mapea; las de captura, al revés; y de las dos páginas
    # de sot/zsurface.h, la del cliente la escribe el cliente y la de z-core, z-core.
    pages = dict(Z_PAGES, **(Z_PAGES_SLOT1 if p.has_slot1 else {}))
    for mr in sorted(regions):
        if mr.startswith('mr_wl_') and mr.endswith('_shm'):
            seen = users(maps, mr)
            writers = [pd for pd, perms in seen.items() if 'w' in perms]
            expect(len(seen) == 2 and seen.get(Z_CORE) == 'r' and len(writers) == 1, f'I22: {mr}: {seen}')
    for tag, client in sorted(pages.items()):
        expect(users(maps, f'mr_z_{tag}_surf') == {client: 'rw', Z_CORE: 'r'}, f"I22: mr_z_{tag}_surf: {users(maps, f'mr_z_{tag}_surf')}")
        expect(users(maps, f'mr_z_{tag}_done') == {Z_CORE: 'rw', client: 'r'}, f"I22: mr_z_{tag}_done: {users(maps, f'mr_z_{tag}_done')}")
        expect(f'mr_wl_{tag}_shm' in maps[client], f'I22-control: {client} no tiene la region de pixeles de {tag}')
    for tag, client in sorted(Z_CAPTURE.items()):
        expect(users(maps, f'mr_z_{tag}_cap') == {Z_CORE: 'rw', client: 'r'}, f"I22: mr_z_{tag}_cap: {users(maps, f'mr_z_{tag}_cap')}")
    known = ({'mr_z_wm_events', 'mr_z_wm_events_ack', 'mr_z_wm_scene'} | {f'mr_z_{t}_cap' for t in Z_CAPTURE}
             | {f'mr_z_{t}_{kind}' for t in pages for kind in ('surf', 'done')})
    expect({mr for mr in regions if mr.startswith('mr_z_')} == known, 'I22: hay regiones de Z Server que nadie previo')

    # I23. sotTrace solo lee (v1.3, sot/trace.h). sot_trace mapea en solo lectura el registro de
    # eventos de cada fuente, y cada registro tiene un solo escritor: su fuente. No tiene canal
    # hacia ninguna (lo despierta su tic): así la frontera no sabe que existe y no puede esperarlo.
    # Lo único que escribe es su anillo hacia sotfs y su respuesta a sotsh. No ve red, píxeles,
    # entrada ni dispositivos. Tiene menos prioridad que la frontera y que sotfs. Y nada de lo que
    # corre o aloja código no confiable alcanza una región de sotTrace.
    trace, tick = node(root, TRACE), node(root, TRACE_TICK)
    twin_pds = {twin for twin, _, _, _, _ in p.twins.values()}
    expect(dict(maps[TRACE]) == {**{mr: 'r' for mr in TRACE_SOURCES}, 'mr_trace_fs': 'rw', 'mr_trace_fs_ack': 'r',
                                 'mr_ctl_shell_trace_a2b': 'r', 'mr_ctl_shell_trace_a2b_ack': 'rw',
                                 'mr_ctl_shell_trace_b2a': 'rw', 'mr_ctl_shell_trace_b2a_ack': 'r', 'mr_trace_tail': 'rw'}, f'I23: {TRACE} mapea {dict(maps[TRACE])}')
    for mr, writer in TRACE_SOURCES.items():
        writers = sorted(pd for pd, perms in users(maps, mr).items() if 'w' in perms)
        expect(writers == [writer], f'I23: {mr} lo escriben {writers}, no solo {writer}')
        readers = {pd for pd, perms in users(maps, mr).items() if 'w' not in perms}
        expect(readers == EVENT_READERS[mr] | {TRACE}, f'I23: {mr} lo leen {sorted(readers)}: ahi esta el trafico de todos los slots')
    expect(users(maps, 'mr_trace_zcore_events') == {Z_CORE: 'rw', TRACE: 'r'}
           and users(maps, 'mr_trace_orch_events') == {'sotsh_orch': 'rw', TRACE: 'r'},
           f"I23: los registros de z_core y de sotsh: {users(maps, 'mr_trace_zcore_events')}, {users(maps, 'mr_trace_orch_events')}")
    expect(users(maps, 'mr_trace_fs') == {TRACE: 'rw', SOTFS: 'r'} and users(maps, 'mr_trace_fs_ack') == {SOTFS: 'rw', TRACE: 'r'},
           f"I23: el anillo hacia sotfs: {users(maps, 'mr_trace_fs')}, {users(maps, 'mr_trace_fs_ack')}")
    by_channel = {b if a == TRACE else a for a, b in chans if TRACE in (a, b)}
    expect(by_channel == {TRACE_TICK, SOTFS, 'sotsh_orch'}, f'I23: {TRACE} tiene canales con {sorted(by_channel)}')
    expect((channel_id(root, TRACE, TRACE_TICK), channel_id(root, TRACE, SOTFS), channel_id(root, TRACE, 'sotsh_orch')) == ('1', '2', '3'),
           f'I23: los canales de {TRACE} no son los que usa trace_pd.c')
    expect(not trace.findall('irq'), f'I23: {TRACE} tiene una interrupcion')
    for mr in regions:
        if mr.endswith(('_shm', '_cap')) or mr.startswith(('mr_fb_', 'mr_input_', 'mr_gpu_', 'mr_blk', 'mr_stream_', 'mmio_')):
            expect(TRACE not in users(maps, mr), f'I23: {TRACE} mapea {mr}')
        if mr.startswith(('mr_trace_', 'mr_ctl_shell_trace_')):
            outsiders = sorted(set(users(maps, mr)) & (p.slot_side | set(p.sotboxes) | NET_PIPELINE | twin_pds))
            expect(not outsiders, f'I23: {mr} lo alcanza {outsiders}')
    expect(int(trace.get('priority')) < int(node(root, 'mercury_gate').get('priority'))
           and int(trace.get('priority')) < int(node(root, SOTFS).get('priority')),
           f"I23: {TRACE} tiene prioridad {trace.get('priority')}: tiene que ser menos que la de mercury_gate y la de {SOTFS}")
    expect(0 < int(trace.get('budget', '0')) < int(trace.get('period', '0')), f'I23: {TRACE} puede ocupar todo su periodo')
    expect(not maps.get(TRACE_TICK) and adj[TRACE_TICK] == {TRACE} and not tick.findall('irq')
           and int(tick.get('priority')) > int(trace.get('priority')) and 0 < int(tick.get('budget', '0')) < int(tick.get('period', '0')),
           f'I23: {TRACE_TICK} mapea {dict(maps.get(TRACE_TICK, {}))}, vecinos {sorted(adj[TRACE_TICK])}')

    # I19. Shadow Twin. Cada slot auditado tiene su gemelo; mercury_shadow lo ve por los canales
    # y símbolos que usa shadow.c; y un gemelo no tiene más mundo que mercury_shadow y su sotBox.
    twin_side = set()
    for slot, (twin, box, channels, symbols, tag) in sorted(p.twins.items()):
        twin_side |= {twin, box}
        expect(adj[twin] == {'mercury_shadow', box}, f'I19: vecinos de {twin}: {sorted(adj[twin])}')
        expect(adj[box] == {twin}, f'I19: vecinos de {box}: {sorted(adj[box])}')
        expect(channel_ids(root, 'mercury_shadow', twin) == channels,
               f'I19: los canales de mercury_shadow hacia {twin} son {channel_ids(root, "mercury_shadow", twin)}, no {channels}')
        expect(channel_ids(root, twin, 'mercury_shadow') == ('1', '3'),
               f'I19: los canales de {twin} hacia mercury_shadow no son los que usa lucas.c (1 flujo, 3 control)')
        got = (setvar_of(root, 'mercury_shadow', f'mr_stream_shadow_{tag}_a2b'), setvar_of(root, 'mercury_shadow', f'mr_ctl_shadow_{tag}_a2b'))
        expect(got == symbols, f'I19: mercury_shadow mapea los anillos de {twin} como {got}, no como {symbols}')
        # Sin mercury_shadow, el gemelo queda solo con su sotBox: no llega al slot que imita ni a nadie.
        alone = reachable(adj, twin, removed={'mercury_shadow'})
        expect(alone == {twin, box}, f'I19: sin mercury_shadow, {twin} todavia alcanza {sorted(alone - {twin, box})}')
        expect(not any(mr.startswith('mr_wl_') for mr in maps[twin]), f'I19: {twin} tiene una ventana')
        expect(slot in p.gate_slots, f'I19: {slot} tiene gemelo pero no es un slot del gate')
    expect(adj['mercury_shadow'] == twin_side - {box for _, box, _, _, _ in p.twins.values()}
           | {'mercury_gate', 'sotsh_orch', 'mercury_ui', TICK, TRACE},        # sot_trace lee su registro de eventos (I23)
           f"I19: vecinos de mercury_shadow: {sorted(adj['mercury_shadow'])}")
    from_net_no_gate = reachable(adj, 'virtio_net_drv', removed={'mercury_gate', WEB})
    expect(not (from_net_no_gate & twin_side), 'I19: hay un camino de la red a un gemelo que no pasa por mercury_gate')

    # I24. sotWeb (v1.5, sot/web.h). sot_web atiende a la red y habla con el plano del operador: es
    # el PD donde un error de diseño costaría más, y por eso acá no se comprueba "qué no puede
    # alcanzar" con el grafo (dos lectores de una misma página figuran como vecinos y no se pueden
    # decir nada), sino, una por una, qué mapea, con qué permisos y quién más usa cada región.
    web = node(root, WEB)
    expect(dict(maps[WEB]) == WEB_MAPS, f'I24: {WEB} mapea {dict(maps[WEB])}')
    for mr, wanted in WEB_REGIONS.items():
        expect(users(maps, mr) == wanted, f'I24: {mr} lo usan {users(maps, mr)}, no {wanted}')
    for mr, symbol in WEB_SYMBOLS.items():
        expect(setvar_of(root, WEB, mr) == symbol, f'I24: {WEB} recibe {mr} en {setvar_of(root, WEB, mr)}, no en {symbol}')
    # La página de estado de la frontera la escribe solo mercury_gate; sot_web es un lector más.
    expect(sorted(pd for pd, perms in users(maps, 'mr_merc_status').items() if 'w' in perms) == ['mercury_gate'],
           f"I24: mr_merc_status lo escriben {users(maps, 'mr_merc_status')}")
    web_peers = {b if a == WEB else a for a, b in chans if WEB in (a, b)}
    expect(web_peers == set(WEB_CHANNELS), f'I24: {WEB} tiene canales con {sorted(web_peers)}')
    for peer, (mine, theirs) in WEB_CHANNELS.items():
        expect(channel_ids(root, WEB, peer) == (mine,) and channel_ids(root, peer, WEB) == (theirs,),
               f'I24: los canales entre {WEB} y {peer} son {channel_ids(root, WEB, peer)} y {channel_ids(root, peer, WEB)}')
    expect(not web.findall('irq') and not any(mr.startswith('mmio_') for mr in maps[WEB]), f'I24: {WEB} tiene un dispositivo')
    expect(not web.findall('protection_domain') and not web.findall('virtual_machine'), f'I24: {WEB} tiene hijos: podria reiniciarlos')
    # Nada en común con la frontera (salvo leer su estado), con Shadow Twin, con el escritorio ni con nada no confiable.
    never = p.slot_side | set(p.sotboxes) | twin_side | {'mercury_shadow', Z_WM}
    for pd in sorted(never | {'mercury_gate', Z_CORE, 'mercury_ui'}):
        shared = {mr for mr in maps[WEB] if mr in maps.get(pd, {})} - ({'mr_merc_status'} if pd not in never else set())
        expect(not shared, f'I24: {WEB} comparte {sorted(shared)} con {pd}')
    # Ningún PD no confiable (un slot, un sotBox, un gemelo) ni el pipeline de red, salvo net_stack por
    # su par de anillos, alcanza una región de sotWeb: ahí están el hash del token y el camino al operador.
    for mr in regions:
        if mr.startswith(('mr_web_', 'mr_stream_net_web_', 'mr_trace_tail')):
            outsiders = sorted(set(users(maps, mr)) - set(WEB_REGIONS.get(mr, {})))
            expect(not outsiders, f'I24: {mr} lo alcanza {outsiders}')
    for peer in ('net_stack', 'sotsh_orch', SOTFS, 'mercury_gate', TRACE):
        expect(int(web.get('priority')) < int(node(root, peer).get('priority')),
               f"I24: {WEB} tiene prioridad {web.get('priority')}: tiene que ser menos que la de {peer}")
    expect(0 < int(web.get('budget', '0')) < int(web.get('period', '0')), f'I24: {WEB} puede ocupar todo su periodo')
    # `zwm restart`: sotsh_orch le avisa a z_core por un canal, y no comparten memoria.
    expect(channel_ids(root, 'sotsh_orch', Z_CORE) == ('15',) and channel_ids(root, Z_CORE, 'sotsh_orch') == ('7',),
           f"I24: el canal de sotsh_orch a z_core: {channel_ids(root, 'sotsh_orch', Z_CORE)}, {channel_ids(root, Z_CORE, 'sotsh_orch')}")
    expect(not set(maps['sotsh_orch']) & set(maps[Z_CORE]), f"I24: sotsh_orch y z_core comparten {sorted(set(maps['sotsh_orch']) & set(maps[Z_CORE]))}")

    # L. layout.h y el board_layout.h de la placa coinciden con el SDF.
    defs = p.layout_defs()

    def same(const, region, attr):
        expect(int(defs[const], 16) == int(regions[region].get(attr), 16), f'L: {const} != {region}.{attr}')

    for const, region, attr in p.layout_pairs:
        same(const, region, attr)
    # Donde el driver del disco ve cada región es lo que tools/mkcfg le escribió en su blob.
    for const, region in (('L_BLKDRV_MMIO_VADDR', 'mmio_virtio_blk'), ('L_BLKDRV_HEADERS_VADDR', 'mr_blk_headers'),
                          ('L_BLKDRV_VIRTQ_VADDR', 'mr_blk_virtq'), ('L_BLKQ_INFO_VADDR', 'mr_blkq_info'),
                          ('L_BLKQ_REQ_VADDR', 'mr_blkq_req'), ('L_BLKQ_RESP_VADDR', 'mr_blkq_resp')):
        vaddr = next((m.get('vaddr') for m in node(root, BLK_DRV).findall('map') if m.get('mr') == region), '0')
        expect(int(defs[const], 16) == int(vaddr, 16), f'L: {const} != donde {BLK_DRV} mapea {region}')
    check_fixed_addresses(expect, regions)
    if p.has_slot1:
        check_vm_layout(expect, root, regions)
    else:
        check_same_system(expect, root, p)
        check_no_slot1(expect, root, maps, regions, p)
    check_board(expect, root, regions, p, device_tree(p))
    return bad


# ---------------------------------------------------------------------------
# R. La placa sin slot 1 es el mismo sistema, menos el slot 1
# ---------------------------------------------------------------------------

def not_here(region):
    """¿La región NO es de un slot que solo tiene el escritorio de referencia (1, sotHyper; 4, dAVE)?"""
    return not any(tag in region for tag in ('slot1', 'slot4', 'slot6', 'twin6'))


def without_slot1(names):
    return {n for n in names if not_here(n)}


def pd_shape(root, name):
    """Todo lo que el SDF le da a un PD y NO depende de la placa: sus atributos, su programa,
    sus mapeos, sus setvar, los ids de sus IRQ y los extremos de sus canales. Queda afuera lo
    de los slots 1 y 4 y las tres cosas que sí son de la placa, que comprueba B1 y B2: el número y el
    disparo de cada IRQ, los registros del reloj, y quién le da `virtio_regs` al driver de GPU."""
    n = node(root, name)
    attrs = tuple(sorted((k, v) for k, v in n.attrib.items()))
    image = n.find('program_image').get('path') if n.find('program_image') is not None else None
    maps = []
    for m in n.findall('map'):
        mr, setvar = m.get('mr'), m.get('setvar_vaddr', '')
        if not not_here(mr) or mr == 'mmio_timer':
            continue
        if (name, mr) == ('virtio_gpu_drv', 'mmio_virtio_gpu'):
            setvar = ''
        maps.append((mr, m.get('vaddr'), m.get('perms', 'rw'), m.get('cached', ''), setvar))
    setvars = sorted((v.get('symbol'), v.get('region_paddr', '')) for v in n.findall('setvar'))
    irq_ids = sorted(i.get('id') for i in n.findall('irq'))
    ends = sorted((e.get('id'), e.get('pp', ''), other.get('pd')) for ch in root.findall('channel')
                  for e in ch.findall('end') for other in ch.findall('end')
                  if e.get('pd') == name and other is not e and other.get('pd') not in (VMM, DAVE_SLOT, DAVE_SLOT_6, 'twin_slot_6'))
    return attrs, image, sorted(maps), setvars, irq_ids, ends


def check_same_system(expect, root, p):
    """R1. El escritorio de esta placa es el de clementina.system: mismos PDs, mismas regiones,
    mismos canales. Solo puede diferir en los slots que la placa no tiene (1 y 4) y en lo de la placa."""
    reference = ET.parse(SDF).getroot()
    expect(pd_names(root) == pd_names(reference) - p.absent,
           f'R1: los PDs no son los de clementina.system menos lo que esta placa no tiene: {sorted(pd_names(root) ^ (pd_names(reference) - p.absent))}')
    for name in sorted(pd_names(root) & pd_names(reference)):
        expect(pd_shape(root, name) == pd_shape(reference, name), f'R1: {name} difiere de clementina.system en algo que no es de la placa')

    def shared_regions(tree):
        """Regiones que no son registros de un dispositivo: nombre, tamaño, página y si su dirección es fija."""
        return {r.get('name'): (r.get('size'), r.get('page_size', ''), r.get('phys_addr') is not None)
                for r in tree.findall('memory_region') if not r.get('name').startswith('mmio_') and not_here(r.get('name'))}

    mine, theirs = shared_regions(root), shared_regions(reference)
    differ = sorted(n for n in set(mine) | set(theirs) if mine.get(n) != theirs.get(n))
    expect(not differ, f'R1: regiones que difieren de clementina.system: {differ}')
    devices = {r.get('name') for r in root.findall('memory_region') if r.get('name').startswith('mmio_')}
    expect(devices == {'mmio_virtio_input', 'mmio_virtio_gpu', 'mmio_virtio_net', 'mmio_virtio_blk', 'mmio_timer'},
           f'R1: dispositivos no previstos en esta placa: {sorted(devices)}')


def check_no_slot1(expect, root, maps, regions, p):
    """R2. No hay slot 1 ni slot 4: ni sus PDs, ni la VM, ni una región suya, ni nada que las mapee. Que
    mercury_gate no tenga sus anillos ni su canal lo comprueba I14 (check_gate_table)."""
    present = sorted(pd_names(root) & p.absent)
    expect(not present, f'R2: {p.board_name} no tiene sotHyper ni dAVE y el SDF declara {present}')
    stale = sorted(set(regions) - without_slot1(regions) | {'mmio_gic_vcpu'} & set(regions))
    expect(not stale, f'R2: regiones de los slots 1 o 4 en un sistema que no lo tiene: {stale}')
    for pd in sorted(maps):
        mapped = sorted(set(maps[pd]) - without_slot1(maps[pd]))
        expect(not mapped, f'R2: {pd} mapea regiones de un slot que no existe: {mapped}')
    # Control: el filtro por nombre mira algo. En el SDF de referencia sí hay regiones del slot 1.
    reference = {r.get('name') for r in ET.parse(SDF).getroot().findall('memory_region')}
    expect(len(reference - without_slot1(reference)) >= 26, 'R2-control: el SDF de referencia no tiene regiones de esos slots: el filtro no mira nada')


# ---------------------------------------------------------------------------
# B. El SDF contra su placa: device tree, board.mk, board_layout.h y la memoria del kernel
# ---------------------------------------------------------------------------

class DeviceTree:
    """Lo que estas comprobaciones leen de un device tree en formato fuente: los transportes
    virtio-mmio, cualquier nodo por su `compatible`, y la RAM. Es un lector por expresiones
    regulares de lo que emiten QEMU y dtc, no un parser de device tree."""

    def __init__(self, label, text, live=False):
        self.label = label
        self.live = live        # lo generó el emulador de este host, con las opciones de board.mk
        # Nodos hoja: nombre[@dirección] { propiedades }. Los que tienen hijos no interesan acá.
        self.nodes = [(m.group(1), m.group(2)) for m in re.finditer(r'([\w,-]+(?:@[0-9a-f]+)?) \{([^{}]*)\};', text)]

    @staticmethod
    def cells(body, prop):
        m = re.search(r'\b%s = <([^>]*)>' % re.escape(prop), body)
        return [int(c, 0) for c in m.group(1).split()] if m else []

    @staticmethod
    def irqs(body):
        """[(número de IRQ para seL4, disparo)] de un nodo. Tres celdas es un GIC (SPI: +32, PPI:
        +16; el tipo en la tercera); una celda es un PLIC, que es por nivel."""
        cells = DeviceTree.cells(body, 'interrupts')
        if len(cells) % 3 == 0 and cells and cells[0] in (0, 1):
            return [((32 if kind == 0 else 16) + number, 'edge' if flags & 0x3 else 'level')
                    for kind, number, flags in zip(cells[0::3], cells[1::3], cells[2::3])]
        return [(number, 'level') for number in cells]

    def transports(self):
        """Los transportes virtio-mmio en orden de dirección: el índice es el N de virtio-mmio-bus.N."""
        found = []
        for name, body in self.nodes:
            if name.startswith('virtio_mmio@'):
                reg = self.cells(body, 'reg')
                found.append((reg[1], reg[3], self.irqs(body)[0]))
        return sorted(found)

    def compatible(self, wanted):
        """(reg, irqs) del primer nodo cuyo `compatible` nombra a alguno de `wanted`, o None."""
        for name, body in self.nodes:
            m = re.search(r'compatible = ([^;]*);', body)
            if m and any('"%s"' % w in m.group(1) for w in wanted):
                return self.cells(body, 'reg'), self.irqs(body)
        return None

    def ram(self):
        """(base, tamaño) del nodo de memoria."""
        for name, body in self.nodes:
            if name.startswith('memory@'):
                reg = self.cells(body, 'reg')
                return (reg[0] << 32 | reg[1]), (reg[2] << 32 | reg[3])
        return None


_live_trees = {}


def live_device_tree(p):
    """El device tree que genera el QEMU de este host con las opciones de board.mk, o el motivo
    por el que no se pudo obtener. Se pide una sola vez por placa."""
    if p.board_name not in _live_trees:
        qemu, dtc = shutil.which(p.board['QEMU']), CACHE / 'dtc' / 'dtc'
        if not qemu or not dtc.exists():
            _live_trees[p.board_name] = 'no hay %s' % (p.board['QEMU'] if not qemu else 'dtc en third_party/_cache')
        else:
            with tempfile.TemporaryDirectory() as tmp:
                blob = Path(tmp) / 'machine.dtb'
                subprocess.run([qemu] + p.board['QEMU_MACHINE'].split() + ['-machine', 'dumpdtb=%s' % blob, '-display', 'none'],
                               capture_output=True, timeout=60)
                source = subprocess.run([str(dtc), '-q', '-I', 'dtb', '-O', 'dts', str(blob)], capture_output=True, text=True)
            ok = source.returncode == 0 and 'virtio_mmio@' in source.stdout
            _live_trees[p.board_name] = (DeviceTree('el device tree del %s de este host' % p.board['QEMU'], source.stdout, live=True)
                                         if ok else '%s no entrego un device tree' % p.board['QEMU'])
    return _live_trees[p.board_name]


def device_tree(p):
    """Los device trees contra los que se compara el SDF: el que sDDF trae para la placa, siempre;
    y el del QEMU de este host, si se pudo obtener."""
    pinned = DeviceTree('el device tree de sDDF', (CACHE / 'sddf' / 'dts' / (p.board_name + '.dts')).read_text())
    live = live_device_tree(p)
    return [pinned] + ([live] if isinstance(live, DeviceTree) else [])


def kernel_memory(p):
    """Los rangos [inicio, fin) de RAM que administra el kernel del SDK para esta placa."""
    sdk = next(CACHE.glob('microkit-sdk-*/board/%s/debug/platform_gen.json' % p.board_name))
    return [(m['start'], m['end']) for m in json.loads(sdk.read_text())['memory']]


def machine_ram(p, tree):
    """[inicio, fin) de la RAM de la máquina. La base es la del device tree; el tamaño, el que
    board.mk le pide a QEMU, que es el que tiene la máquina que arranca. Sin device tree (para
    plantar un defecto) se usa el de sDDF."""
    tree = tree or device_tree(p)[0]
    base = tree.ram()[0]
    size = int(re.search(r'-m size=(\d+)G', p.board['QEMU_MACHINE']).group(1)) << 30
    return base, base + size


def overlaps(a, b):
    return a[0] < b[1] and b[0] < a[1]


# Qué transportes de board.mk tiene que cubrir cada región de registros, y qué PD los atiende.
VIRTIO_DEVICES = {'mmio_virtio_input': ('virtio_input_drv', ('KBD', 'TABLET')), 'mmio_virtio_net': ('virtio_net_drv', ('NET',)),
                  'mmio_virtio_blk': (BLK_DRV, ('BLK',)), 'mmio_virtio_gpu': ('virtio_gpu_drv', ('GPU',))}


def check_board(expect, root, regions, p, trees):
    for tree in trees:
        check_board_against(expect, root, regions, p, tree)


def check_board_against(expect, root, regions, p, tree):
    defs = {k: int(v, 0) for k, v in p.layout_defs().items()}
    where = f'{p.board_name}, {tree.label}'
    transports = tree.transports()

    def span(region):
        start = int(regions[region].get('phys_addr'), 16)
        return start, start + int(regions[region].get('size'), 16)

    # B1. Cada dispositivo virtio, en el transporte que board.mk le pasa a QEMU.
    for region, (driver, kinds) in VIRTIO_DEVICES.items():
        start, end = span(region)
        declared = sorted(node(root, driver).findall('irq'), key=lambda i: int(i.get('id')))
        expect(len(declared) == len(kinds), f'B1 ({where}): {driver} declara {len(declared)} IRQ para {len(kinds)} dispositivos')
        for k, (kind, irq) in enumerate(zip(kinds, declared)):
            index = int(p.board['BUS_' + kind])
            expect(index < len(transports), f'B1 ({where}): BUS_{kind} = {index} y la maquina tiene {len(transports)} transportes')
            if index >= len(transports):
                continue
            addr, size, (number, trigger) = transports[index]
            expect(start <= addr and addr + size <= end,
                   f'B1 ({where}): {region} (0x{start:x}) no cubre el transporte {index} (0x{addr:x}), que es el de BUS_{kind}')
            got = (int(irq.get('irq')), irq.get('trigger', 'level'))
            expect(got == (number, trigger), f'B1 ({where}): el IRQ de {driver} para BUS_{kind} es {got}; el del transporte {index} es {(number, trigger)}')
            # Dónde cae el transporte dentro de la región es lo que tools/mkcfg y los drivers suponen.
            offset = {'KBD': defs['L_INPUT_MMIO_OFF'], 'TABLET': defs['L_INPUT_MMIO_OFF'] + defs['L_INPUT_MMIO_STEP'],
                      'GPU': defs['L_GPU_MMIO_PAGE_OFF']}.get(kind, 0)
            expect(addr - start == offset, f'B1 ({where}): el transporte de BUS_{kind} esta en el offset 0x{addr - start:x} de {region}, no en 0x{offset:x}')
        mine = {int(p.board['BUS_' + kind]) for kind in kinds}
        foreign = sorted(int(p.board['BUS_' + kind]) for other, (_, others) in VIRTIO_DEVICES.items() if other != region
                         for kind in others if int(p.board['BUS_' + kind]) < len(transports)
                         and start <= transports[int(p.board['BUS_' + kind])][0] < end)
        expect(not foreign, f'B1 ({where}): {region} tambien cubre los transportes {foreign}, que son de otro driver (los suyos: {sorted(mine)})')
    # Quién le da `virtio_regs` al driver de GPU: el SDF, o el build donde la placa lo pide.
    gpu_setvar = setvar_of(root, 'virtio_gpu_drv', 'mmio_virtio_gpu')
    from_build = bool(p.board.get('GPU_REGS_FROM_BUILD'))
    expect((gpu_setvar is None) == from_build,
           f'B1 ({where}): virtio_regs lo fija {"el build" if from_build else "el SDF"} segun board.mk, y el SDF {"tambien" if gpu_setvar else "tampoco"} lo fija')

    # B2. El reloj: el nodo del device tree que el driver de sDDF elegido dice atender.
    config = json.loads((CACHE / 'sddf' / 'drivers' / 'timer' / p.board['SDDF_TIMER'] / 'config.json').read_text())
    found = tree.compatible(config['compatible'])
    expect(found is not None, f'B2 ({where}): no hay un nodo compatible con {config["compatible"]}')
    if found:
        reg, irqs = found
        timer_irqs = [(int(i.get('irq')), i.get('trigger', 'level')) for i in node(root, 'timer_driver').findall('irq')]
        wanted = [irqs[r['dt_index']] for r in config['resources']['irqs']]
        expect(timer_irqs == wanted, f'B2 ({where}): los IRQ de timer_driver son {timer_irqs}; los del reloj, {wanted}')
        n_regions = len(config['resources']['regions'])
        expect(defs['L_TIMER_NREGIONS'] == n_regions, f'B2 ({where}): L_TIMER_NREGIONS es {defs["L_TIMER_NREGIONS"]} y el driver pide {n_regions}')
        expect(('mmio_timer' in regions) == (n_regions == 1), f'B2 ({where}): mmio_timer {"sobra" if "mmio_timer" in regions else "falta"}')
        if 'mmio_timer' in regions and n_regions == 1:
            expect(span('mmio_timer') == (reg[1], reg[1] + reg[3]), f'B2 ({where}): mmio_timer no son los registros del reloj (0x{reg[1]:x})')
            vaddr = next((m.get('vaddr') for m in node(root, 'timer_driver').findall('map') if m.get('mr') == 'mmio_timer'), '0')
            expect(int(vaddr, 16) == defs['L_TIMER_MMIO_VADDR'] and reg[3] == defs['L_TIMER_MMIO_SIZE'],
                   f'B2 ({where}): timer_driver no mapea mmio_timer donde dice board_layout.h')

    # B3. DMA: RAM de la máquina que el kernel no administra. Y ningún registro sobre RAM.
    ram, managed = machine_ram(p, tree), kernel_memory(p)
    declared_ram = tree.ram()
    if tree.live:
        expect((declared_ram[0], declared_ram[0] + declared_ram[1]) == ram, f'B3 ({where}): la RAM de la maquina no es la que pide board.mk')
    for name in sorted(regions):
        if regions[name].get('phys_addr') is None:
            continue
        here = span(name)
        if name.startswith('mmio_'):
            expect(not overlaps(here, ram), f'B3 ({where}): los registros {name} (0x{here[0]:x}) caen sobre la RAM de la maquina')
            continue
        expect(ram[0] <= here[0] and here[1] <= ram[1], f'B3 ({where}): {name} (0x{here[0]:x}) no es RAM de la maquina (0x{ram[0]:x}..0x{ram[1]:x})')
        expect(not any(overlaps(here, m) for m in managed), f'B3 ({where}): {name} (0x{here[0]:x}) cae en la RAM que administra el kernel')
    expect(any(r.get('phys_addr') is not None and not n.startswith('mmio_') for n, r in regions.items()),
           f'B3-control ({where}): no hay ninguna region de DMA con direccion fija: no se esta mirando nada')


def check_fixed_addresses(expect, regions):
    """Las regiones con dirección física fija (registros y DMA) no se superponen entre sí."""
    fixed = sorted((int(r.get('phys_addr'), 16), int(r.get('size'), 16), name) for name, r in regions.items()
                   if r.get('phys_addr') is not None)
    for (a, size, name), (b, _, other) in zip(fixed, fixed[1:]):
        expect(a + size <= b, f'L: {name} (0x{a:x}, 0x{size:x} bytes) se superpone con {other} (0x{b:x})')


LAYOUT_PAIRS = (
    ('L_INPUT_DMA_PADDR', 'mr_input_dma', 'phys_addr'), ('L_INPUT_DMA_TOTAL', 'mr_input_dma', 'size'),
    ('L_NETDRV_HWRING_PADDR', 'mr_net_hw_ring', 'phys_addr'), ('L_NET_RXDMA_PADDR', 'mr_net_rx_dma', 'phys_addr'),
    ('L_NET_TXDMA_PADDR', 'mr_net_tx_dma', 'phys_addr'), ('L_GUEST_SIZE', 'mr_slot0_guest', 'size'),
    ('L_TWIN_GUEST_SIZE', 'mr_twin0_guest', 'size'), ('L_STREAM_RING', 'mr_stream_net_gate_a2b', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot0_b2a', 'size'), ('L_STREAM_RING', 'mr_stream_gate_slot1_a2b', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot1_b2a', 'size'), ('L_STREAM_RING', 'mr_stream_shadow_twin0_a2b', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_merc_a2b', 'size'), ('L_CTL_RING', 'mr_ctl_shell_slot1_a2b', 'size'),
    ('L_CON_RING', 'mr_con_shell_slot1_a2b', 'size'), ('L_CON_RING', 'mr_con_shell_slot1_b2a', 'size'),
    ('L_WL_RING', 'mr_wl_slot0_ctrl_a2b', 'size'), ('L_WL_RING', 'mr_wl_slot1_ctrl_a2b', 'size'),
    ('L_WL_RING', 'mr_wl_slot1_ctrl_b2a', 'size'), ('L_WL_SHM_SIZE', 'mr_wl_slot0_shm', 'size'),
    ('L_WL_SHM_SIZE', 'mr_wl_slot1_shm', 'size'), ('L_WL_SHM_SIZE', 'mr_wl_term_shm', 'size'),
    ('L_WL_RING', 'mr_wl_slot1b_ctrl_a2b', 'size'), ('L_WL_RING', 'mr_wl_slot1c_ctrl_b2a', 'size'),
    ('L_WL_SHM_SIZE', 'mr_wl_slot1b_shm', 'size'), ('L_WL_SHM_SIZE', 'mr_wl_slot1c_shm', 'size'),
    ('L_Z_PAGE', 'mr_z_term_surf', 'size'), ('L_Z_PAGE', 'mr_z_slot0_done', 'size'), ('L_Z_PAGE', 'mr_z_wm_scene', 'size'),
    ('L_Z_CAP_SIZE', 'mr_z_slot0_cap', 'size'), ('L_Z_CAP_SIZE', 'mr_z_slot2_cap', 'size'), ('L_Z_WM_RING', 'mr_z_wm_events', 'size'),
    ('L_PTY_RING', 'mr_pty_term_shell_a2b', 'size'), ('L_INPUT_RING', 'mr_input_ev_ring', 'size'),
    ('L_TAP_RING', 'mr_shadow_tap', 'size'), ('L_EVENTS_SIZE', 'mr_merc_events', 'size'),
    ('L_FB_SIZE', 'mr_fb_scanout', 'size'),
    ('L_BLKDRV_HEADERS_PADDR', 'mr_blk_headers', 'phys_addr'), ('L_BLKDRV_HEADERS_SIZE', 'mr_blk_headers', 'size'),
    ('L_BLKDRV_VIRTQ_PADDR', 'mr_blk_virtq', 'phys_addr'), ('L_BLKDRV_VIRTQ_SIZE', 'mr_blk_virtq', 'size'),
    ('L_BLK_DATA_PADDR', 'mr_blk_data', 'phys_addr'), ('L_BLK_DATA_SIZE', 'mr_blk_data', 'size'),
    ('L_BLKQ_REGION_SIZE', 'mr_blkq_info', 'size'), ('L_BLKQ_REGION_SIZE', 'mr_blkq_req', 'size'),
    ('L_BLKQ_REGION_SIZE', 'mr_blkq_resp', 'size'), ('L_FS_LOG_RING', 'mr_fs_gate_log', 'size'),
    ('L_VERDICT_RING', 'mr_shadow_verdict', 'size'), ('L_CTL_RING', 'mr_ctl_shell_fs_a2b', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_fs_b2a', 'size'),
    # v1.4: el slot 6 y su gemelo
    ('L_SLOT6_GUEST_SIZE', 'mr_slot6_guest', 'size'), ('L_SLOT6_GUEST_SIZE', 'mr_twin6_guest', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot6_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_shadow_twin6_a2b', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_slot6_a2b', 'size'), ('L_CTL_RING', 'mr_ctl_shadow_twin6_a2b', 'size'),
    # v1.3: el slot 5
    ('L_SLOT5_GUEST_SIZE', 'mr_slot5_guest', 'size'), ('L_STREAM_RING', 'mr_stream_gate_slot5_a2b', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot5_b2a', 'size'), ('L_CTL_RING', 'mr_ctl_shell_slot5_a2b', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_slot5_b2a', 'size'),
    # v1.3: sotTrace
    ('L_TRACE_RING', 'mr_trace_fs', 'size'), ('L_EVENTS_SIZE', 'mr_trace_zcore_events', 'size'),
    ('L_WEB_BUNDLE_RING', 'mr_web_bundle', 'size'), ('L_WEB_REQ_RING', 'mr_web_req', 'size'),
    ('L_WEB_STATE_SIZE', 'mr_web_state', 'size'), ('L_TRACE_TAIL_SIZE', 'mr_trace_tail', 'size'),
    ('L_STREAM_RING', 'mr_stream_net_web_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_net_web_b2a', 'size'),
    ('L_EVENTS_SIZE', 'mr_trace_orch_events', 'size'), ('L_EVENTS_SIZE', 'mr_shadow_events', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_trace_a2b', 'size'), ('L_CTL_RING', 'mr_ctl_shell_trace_b2a', 'size'),
    # v0.4: el slot 2 y su gemelo
    ('L_GUEST_SIZE', 'mr_slot2_guest', 'size'), ('L_TWIN_GUEST_SIZE', 'mr_twin2_guest', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot2_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_gate_slot2_b2a', 'size'),
    ('L_STREAM_RING', 'mr_stream_shadow_twin2_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_shadow_twin2_b2a', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_slot2_a2b', 'size'), ('L_CTL_RING', 'mr_ctl_shadow_twin2_a2b', 'size'),
    ('L_WL_RING', 'mr_wl_slot2_ctrl_a2b', 'size'), ('L_WL_RING', 'mr_wl_slot2_ctrl_b2a', 'size'),
    ('L_WL_SHM_SIZE', 'mr_wl_slot2_shm', 'size'),
    # v0.8: el slot 3 y su gemelo
    ('L_SLOT3_GUEST_SIZE', 'mr_slot3_guest', 'size'), ('L_SLOT3_GUEST_SIZE', 'mr_twin3_guest', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot3_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_gate_slot3_b2a', 'size'),
    ('L_STREAM_RING', 'mr_stream_shadow_twin3_a2b', 'size'), ('L_STREAM_RING', 'mr_stream_shadow_twin3_b2a', 'size'),
    ('L_CTL_RING', 'mr_ctl_shell_slot3_a2b', 'size'), ('L_CTL_RING', 'mr_ctl_shadow_twin3_a2b', 'size'),
    # v0.9: el slot 4
    ('L_SLOT4_GUEST_SIZE', 'mr_slot4_guest', 'size'), ('L_STREAM_RING', 'mr_stream_gate_slot4_a2b', 'size'),
    ('L_STREAM_RING', 'mr_stream_gate_slot4_b2a', 'size'), ('L_CTL_RING', 'mr_ctl_shell_slot4_a2b', 'size'),
)


# ---------------------------------------------------------------------------
# Perfil nanoVM (system/clementina_nanovm.system): solo el slot 1, sin escritorio.
# Mismos binarios que el escritorio; otra política, con sus invariantes N1..N8.
# ---------------------------------------------------------------------------

def nano_load(mutant=0):
    root = ET.parse(NANO_SDF).getroot()
    if mutant == 1:      # la VM recibe el UART de la placa, como en v0.1
        add_map(root, VM, 'mmio_uart', 'rw', '0x09000000')
    elif mutant == 2:    # la VM recibe la NIC física: red sin pasar por Mercury
        add_map(root, VM, 'mmio_virtio_net', 'rw', '0x0a001000')
    elif mutant == 3:    # el VMM mapea el flujo crudo de net_stack
        add_map(root, VMM, 'mr_stream_net_gate_a2b', 'r', '0x31000000')
    elif mutant == 4:    # canal directo de net_stack al VMM
        add_channel(root, 'net_stack', VMM)
    elif mutant == 5:    # el VMM comparte el reloj con net_stack
        add_channel(root, VMM, 'timer_driver')
    elif mutant == 6:    # doble escritor: el VMM puede escribir las cápsulas que le manda el gate
        set_perms(root, VMM, 'mr_stream_gate_slot1_a2b', 'rw')
    elif mutant == 7:    # el VMM usa las colas de sDDF del cliente de red (el virtio-net de upstream)
        add_map(root, VMM, 'mr_netq_cli_rx_active', 'rw', '0x31000000')
    elif mutant == 8:    # el gate mapea una bitácora de Shadow Twin: avisaría a PDs que acá no existen
        ET.SubElement(root, 'memory_region', name='mr_shadow_events', size='0x8000')
        add_map(root, 'mercury_gate', 'mr_shadow_events', 'r', '0x40060000')
    elif mutant == 9:    # el gate mapea un anillo de evidencia: notificaría a un sotfs que acá no existe
        ET.SubElement(root, 'memory_region', name='mr_fs_gate_log', size='0x7000')
        add_map(root, 'mercury_gate', 'mr_fs_gate_log', 'rw', '0x40080000')
    elif mutant == 10:   # aparece un disco: el VMM mapea los registros de un virtio-blk
        ET.SubElement(root, 'memory_region', name='mmio_virtio_blk', size='0x1000', phys_addr='0x0a002000')
        add_map(root, VMM, 'mmio_virtio_blk', 'rw', '0x31000000')
    elif mutant == 11:   # el gate mapea los anillos del slot 2, que acá no existe: lo daría por presente
        for suffix in ('a2b', 'a2b_ack', 'b2a', 'b2a_ack'):
            ET.SubElement(root, 'memory_region', name='mr_stream_gate_slot2_' + suffix, size='0x7000')
        add_map(root, 'mercury_gate', 'mr_stream_gate_slot2_a2b', 'rw', '0x400a0000')
    elif mutant == 12:   # aparece un slot LucAs con canal del gate pero sin sus anillos
        ET.SubElement(root, 'protection_domain', name=LUCAS_SLOT_2, priority='100')
        add_channel(root, 'mercury_gate', LUCAS_SLOT_2, '9', '1')
    return root


def nano_check(root):
    maps, chans, regions = model(root)
    adj = neighbours(maps, chans)
    bad = []

    def expect(cond, msg):
        if not cond:
            bad.append(msg)

    # N1 a N3. La VM no tiene canales ni dispositivos; ni ella ni su VMM comparten nada con el
    # pipeline de red (lo que pide P-09); los únicos vecinos del VMM son el gate, el operador y su VM.
    check_vm(expect, 'N1-N3', root, maps, chans, regions, adj, vmm_peers={'mercury_gate', 'sotsh_orch'})
    from_net = reachable(adj, 'virtio_net_drv', removed={'mercury_gate'})
    for member in (VMM, VM):
        expect(member not in from_net, f'N2: hay un camino de la red a {member} que no pasa por mercury_gate')
    expect(VMM in reachable(adj, 'virtio_net_drv', removed=set()), 'N2-control: el VMM no es alcanzable ni siquiera a traves de mercury_gate')

    # N4. Cada dispositivo físico es de un solo PD; ninguno es del slot.
    owners = {'mmio_uart': {'serial_term'}, 'mmio_virtio_net': {'virtio_net_drv'}, 'mmio_gic_vcpu': {VM}}
    for mr in regions:
        if mr.startswith('mmio_'):
            expect(set(users(maps, mr)) == owners.get(mr), f'N4: {mr} lo mapea quien no debe')

    # N5. Los canales de control, de consola y de terminal parten todos de sotsh_orch.
    for mr in regions:
        if mr.startswith(('mr_ctl_shell_', 'mr_con_shell_', 'mr_pty_')):
            pds = set(users(maps, mr))
            expect('sotsh_orch' in pds and len(pds) == 2, f'N5: {mr} lo comparten {sorted(pds)}')

    # N6. Un solo escritor por región de contrato.
    check_single_writer(expect, 'N6', maps, regions, minimum=26, unconsumed=NANO_UNCONSUMED)

    # N7. El lado no confiable y el slot son LOS MISMOS que en el escritorio: mismos mapeos, IRQs
    # y canales (usan los mismos ELF y los mismos blobs de mkcfg). Del slot se exceptúa lo que
    # lo une al compositor, que acá no existe. Y de net_stack, su par de anillos con sot_web (v1.5):
    # este perfil no tiene panel, net_stack recibe esa dirección en 0 y no abre el puerto de gestión.
    desktop = ET.parse(SDF).getroot()
    for name in sorted(NET_PIPELINE):
        skip = ('mr_stream_net_web_', WEB)
        expect(pd_signature(root, name, skip) == pd_signature(desktop, name, skip), f'N7: {name} difiere de clementina.system')
    expect(WEB not in pd_names(root) and not any(mr.startswith(('mr_web_', 'mr_stream_net_web_')) for mr in regions),
           'N7: este perfil tiene algo de sotWeb: su net_stack abriria el puerto de gestion')
    for name in (VMM, VM):
        skip = ('mr_wl_', 'mr_z_', Z_CORE)
        expect(pd_signature(root, name, skip) == pd_signature(desktop, name, skip), f'N7: {name} difiere de clementina.system')

    # N8. El gate es el del escritorio con los slots 0 y 2 ausentes y sin observadores: de esas
    # dos filas de su tabla no tiene ni anillos ni canal, así que las da por ausentes.
    check_gate_table(expect, 'N8', root, maps, slots={VMM})
    expect(not (pd_names(root) & (set(GATE_SLOTS) - {VMM})), 'N8: este perfil tiene un slot que no es el 1')

    # N9. Este perfil no persiste nada: no hay disco, ni driver de bloques, ni sotfs, ni reloj de
    # watchdog, y el gate no tiene anillo ni canal hacia sotfs ni veredictos que leer. El mismo
    # mercury_gate.elf lo trata como ausente (lo prueba tests/host/gate_test.c sin-slot1).
    check_gate_storage(expect, 'N9', root, maps)
    absent = sorted(pd_names(root) & {SOTFS, BLK_DRV, TICK, 'mercury_shadow'})
    expect(not absent, f'N9: este perfil tiene {absent}')
    disk = sorted(mr for mr in regions if mr.startswith(('mr_blk', 'mmio_virtio_blk', 'mr_fs_')))
    expect(not disk, f'N9: este perfil declara regiones de disco o de evidencia: {disk}')

    # L. layout.h y vm_layout.h coinciden con el SDF y con el device tree del invitado.
    defs = layout_defs()
    for const, region in (('L_STREAM_RING', 'mr_stream_net_gate_a2b'), ('L_STREAM_RING', 'mr_stream_gate_slot1_a2b'),
                          ('L_STREAM_RING', 'mr_stream_gate_slot1_b2a'), ('L_CTL_RING', 'mr_ctl_shell_slot1_a2b'),
                          ('L_CTL_RING', 'mr_ctl_shell_merc_a2b'), ('L_CON_RING', 'mr_con_shell_slot1_a2b'),
                          ('L_CON_RING', 'mr_con_shell_slot1_b2a'), ('L_PTY_RING', 'mr_pty_term_shell_a2b'),
                          ('L_TAP_RING', 'mr_shadow_tap'), ('L_EVENTS_SIZE', 'mr_merc_events')):
        expect(int(defs[const], 16) == int(regions[region].get('size'), 16), f'L: {const} != {region}.size')
    check_vm_layout(expect, root, regions)
    return bad


# ---------------------------------------------------------------------------

def run(name, checker, loader, mutants, summary):
    bad = checker(loader())
    for b in bad:
        print('FALLA', b)
    if bad:
        return 1
    missed = [n for n in mutants if not checker(loader(n))]
    if missed:
        print('FALLA: mutantes de %s no detectados: %s' % (name, missed))
        return 1
    print(summary % (len(mutants), len(mutants)))
    return 0


def main():
    aarch64, riscv64 = desktop_aarch64(), desktop_riscv64()
    flags = {'--mutant': (check, load, aarch64), '--riscv-mutant': (check, load, riscv64), '--nano-mutant': (nano_check, nano_load, None)}
    if len(sys.argv) == 3 and sys.argv[1] in flags:
        checker, loader, profile = flags[sys.argv[1]]
        number = int(sys.argv[2])
        bad = checker(loader(number, profile), profile) if profile else checker(loader(number))
        print('\n'.join(bad) if bad else 'MUTANTE NO DETECTADO')
        return 0 if bad else 1
    for profile in (aarch64, riscv64):
        live = live_device_tree(profile)
        print('check_sdf: %s: B1..B3 contra el device tree de sDDF%s' % (
            profile.board_name, ' y contra el del %s de este host' % profile.board['QEMU'] if isinstance(live, DeviceTree)
            else '; contra el de QEMU: OMITIDA (%s)' % live))
    failed = run('el escritorio', lambda root: check(root, aarch64), lambda n=0: load(n, aarch64), MUTANTS,
                 'check_sdf: ok, escritorio unificado en qemu_virt_aarch64 (24 invariantes, 3 de placa, %d constantes de layout y '
                 'device tree, ' % len(aarch64.layout_pairs) + '%d de %d mutantes detectados)')
    failed = failed or run('el perfil nanoVM', nano_check, nano_load, NANO_MUTANTS,
                           'check_sdf: ok, perfil nanoVM (9 invariantes, layout y device tree, %d de %d mutantes detectados)')
    return failed or run('el escritorio en RISC-V', lambda root: check(root, riscv64), lambda n=0: load(n, riscv64), RISCV_MUTANTS,
                         'check_sdf: ok, escritorio sin slot 1 en qemu_virt_riscv64 (24 invariantes, R1 y R2, 3 de placa, %d constantes '
                         'de layout y device tree, ' % len(riscv64.layout_pairs) + '%d de %d mutantes detectados)')


if __name__ == '__main__':
    sys.exit(main())
