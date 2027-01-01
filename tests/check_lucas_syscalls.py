#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""LucAs atiende exactamente las 17 llamadas al sistema de v0.1, y el andamio
gráfico de v0.2 ya no existe.

Durante v0.2 hubo un slot gráfico sobre LucAs (lucas_gfx_slot.elf) con nueve
llamadas más y wayland_bridge adentro. Se retiró cuando el puente pasó a correr
sobre sotHyper. Esta prueba comprueba que el retiro es completo y que LucAs no
vuelve a crecer sin que alguien lo decida (docs/ROADMAP.md, principio 1).

Mira tres cosas, en orden de fuerza:

1. Los BINARIOS que arma el build. lucas_slot.elf, twin_slot.elf y, desde
   v0.4, lucas_slot2.elf y twin_slot2.elf (los servidores de ABI de los slots
   LucAs y de sus gemelos: abren cápsulas, están en el TCB de G1) traen la tabla
   `lucas_syscalls`, que es el único camino por el que lucas.c atiende una
   llamada. Se la lee del ELF: tiene que tener 17 entradas y sus números tienen
   que ser, exactamente, los de la lista de abajo. Y ninguno contiene
   un solo símbolo del puente, del módulo gráfico ni del administrador de memfd.
2. El ÁRBOL: los fuentes del andamio no están, y ni el Makefile ni los SDF
   nombran el binario ni el PD.
3. El FUENTE: en execution/lucas/ no queda ninguna de las nueve llamadas.

Como control, el puente tiene que seguir existiendo donde corresponde: en el
VMM de sotHyper. Y la lógica de la comprobación se prueba contra defectos
plantados (una tabla con una llamada de más, con una de menos, un símbolo del
puente): si no los detectara, lo de arriba no diría nada.
"""
import glob
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

ROOT = board.ROOT
NM = board.tool('nm')       # el `nm` del compilador cruzado de la placa bajo prueba

# Las 17 llamadas de Linux que LucAs atiende. Los números son los de la tabla genérica
# (asm-generic/unistd.h), la misma para aarch64 y para riscv64: la lista vale para las dos, y
# esta prueba se corre sobre los binarios de cada una.
EXPECTED = {
    29: 'ioctl', 57: 'close', 64: 'write', 72: 'pselect6', 93: 'exit', 94: 'exit_group', 101: 'nanosleep',
    198: 'socket', 200: 'bind', 201: 'listen', 202: 'accept', 206: 'sendto', 207: 'recvfrom', 208: 'setsockopt',
    210: 'shutdown', 214: 'brk', 242: 'accept4',
}
# Las nueve que tuvo el andamio gráfico.
RETIRED = {25: 'fcntl', 46: 'ftruncate', 73: 'ppoll', 203: 'connect', 211: 'sendmsg', 212: 'recvmsg', 215: 'munmap',
           222: 'mmap', 279: 'memfd_create'}
# Prefijos de los símbolos del puente (wb_), del módulo gráfico (gfx_) y de su memoria (gshm_).
GRAPHICS_PREFIXES = ('wb_', 'gfx_', 'gshm_')
GRAPHICS_NAMES = {'lucas_block', 'lucas_fd_alloc', 'lucas_guest_ptr', 'lucas_fd_get', 'lucas_return'}
RETIRED_FILES = ('execution/lucas/lucas_gfx.c', 'execution/lucas/guest_shm.c', 'execution/lucas/guest_shm.h',
                 'execution/lucas/lucas_priv.h', 'tests/host/guest_shm_test.c',
                 os.path.relpath(os.path.join(board.BUILD, 'lucas_gfx_slot.elf'), ROOT))
ENTRY = struct.Struct('<qQ')        # lucas_syscall_t: long nr; puntero a la función


def symbols(elf):
    """nombre -> (dirección, tamaño) de cada símbolo del ELF."""
    out = subprocess.run([NM, '-S', os.path.join(board.BUILD, elf)], capture_output=True, text=True, check=True).stdout
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4:
            table[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
        elif len(parts) >= 2:
            table.setdefault(parts[-1], (0, 0))
    return table


def read_at(elf, vaddr, size):
    """`size` bytes de la dirección virtual `vaddr`, tomados de los segmentos PT_LOAD del ELF."""
    with open(os.path.join(board.BUILD, elf), 'rb') as f:
        data = f.read()
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    for i in range(phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from('<IIQQQQ', data, phoff + i * phentsize)
        if p_type == 1 and p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
            return data[p_offset + vaddr - p_vaddr:p_offset + vaddr - p_vaddr + size]
    return None


def syscall_table(elf, syms):
    """Los (número, función) de la tabla `lucas_syscalls` del binario, o None si no está."""
    if 'lucas_syscalls' not in syms:
        return None
    addr, size = syms['lucas_syscalls']
    raw = read_at(elf, addr, size)
    if raw is None or size == 0 or size % ENTRY.size:
        return None
    return [ENTRY.unpack_from(raw, off) for off in range(0, size, ENTRY.size)]


def verdict(table, syms):
    """Lista de problemas de un servidor de ABI: vacía si atiende las 17 y no trae nada gráfico."""
    problems = []
    if table is None:
        return ['no tiene la tabla lucas_syscalls']
    numbers = [nr for nr, _ in table]
    if len(numbers) != len(EXPECTED):
        problems.append('la tabla tiene %d entradas, no %d' % (len(numbers), len(EXPECTED)))
    extra = sorted(set(numbers) - set(EXPECTED))
    missing = sorted(set(EXPECTED) - set(numbers))
    if extra:
        problems.append('atiende de mas: ' + ', '.join('%d (%s)' % (n, RETIRED.get(n, '?')) for n in extra))
    if missing:
        problems.append('no atiende: ' + ', '.join('%d (%s)' % (n, EXPECTED[n]) for n in missing))
    if len(set(numbers)) != len(numbers):
        problems.append('la tabla repite un numero')
    if any(function == 0 for _, function in table):
        problems.append('una entrada no tiene funcion')
    leaked = sorted(s for s in syms if s.startswith(GRAPHICS_PREFIXES) or s in GRAPHICS_NAMES)
    if leaked:
        problems.append('contiene simbolos del andamio grafico: ' + ', '.join(leaked[:6]))
    return problems


def source_mentions():
    """Menciones de las nueve llamadas retiradas en el servidor de ABI (no en sus programas invitados)."""
    found = []
    pattern = re.compile(r'LINUX_SYS_(%s)\b' % '|'.join(RETIRED.values()))
    for path in sorted(glob.glob(os.path.join(ROOT, 'execution', 'lucas', '*.[ch]'))):
        with open(path, encoding='utf-8') as f:
            for number, line in enumerate(f, 1):
                if pattern.search(line):
                    found.append('%s:%d' % (os.path.relpath(path, ROOT), number))
    return found


def text_of(*relative):
    with open(os.path.join(ROOT, *relative), encoding='utf-8') as f:
        return f.read()


def main():
    if not NM:
        print('check_lucas_syscalls: FALLA, no encuentro %snm en third_party/_cache' % board.get('CROSS'))
        return 1
    ok = True

    def check(name, cond, detail=''):
        nonlocal ok
        ok &= bool(cond)
        print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail and not cond else ''))

    good_table = None
    # Los cuatro servidores de ABI: el slot 0 y su gemelo (Modbus), el slot 2 y el suyo (DNP3, v0.4).
    for elf in ('lucas_slot.elf', 'twin_slot.elf', 'lucas_slot2.elf', 'twin_slot2.elf', 'lucas_slot3.elf', 'twin_slot3.elf'):
        syms = symbols(elf)
        table = syscall_table(elf, syms)
        problems = verdict(table, syms)
        check('%s atiende exactamente las 17 llamadas de v0.1 y no contiene nada del andamio grafico' % elf,
              not problems, '; '.join(problems))
        good_table = good_table or table
    if good_table:
        print('  info ' + ' '.join(sorted(EXPECTED[nr] for nr, _ in good_table if nr in EXPECTED)))

    present = [f for f in RETIRED_FILES if os.path.exists(os.path.join(ROOT, f))]
    check('los fuentes y el binario del andamio no existen', not present, present)
    makefile = text_of('Makefile')
    named = [w for w in ('lucas_gfx', 'guest_shm', 'SLOT_WINDOW_BRIDGE') if w in makefile]
    check('el Makefile no nombra el slot grafico de LucAs', not named, named)
    sdfs = ''.join(text_of('system', name) for name in sorted(os.listdir(os.path.join(ROOT, 'system'))) if name.endswith('.system'))
    named = [w for w in ('lucas_gfx_slot.elf', 'lucas_slot_1', 'sotbox_1') if w in sdfs]
    check('ningun SDF tiene el PD ni el binario del slot grafico', not named, named)
    check('en execution/lucas/ no queda ninguna de las nueve llamadas retiradas', not source_mentions(), source_mentions())

    if board.has_sothyper():
        vmm = symbols('sothyper_vmm.elf')
        check('control: wayland_bridge sigue existiendo, en el VMM de sotHyper',
              all(s in vmm for s in ('wb_write', 'wb_read', 'wb_connect')) and 'lucas_syscalls' not in vmm)
    else:
        board.omitted('control: wayland_bridge sigue existiendo, en el VMM de sotHyper', 'la placa no tiene sotHyper')

    # Defectos plantados: la misma función `verdict` tiene que rechazarlos.
    if good_table:
        clean = {'init': (0, 0), 'lucas_syscalls': (0, 0)}
        mutants = {
            'una llamada de mas (mmap)': verdict(good_table + [(222, 1)], clean),
            'una llamada cambiada por otra (connect en lugar de bind)': verdict([(203 if nr == 200 else nr, fn) for nr, fn in good_table], clean),
            'una llamada de menos': verdict(good_table[:-1], clean),
            'un simbolo del puente enlazado': verdict(good_table, dict(clean, wb_write=(0, 0))),
            'sin tabla': verdict(None, clean),
        }
        missed = [name for name, problems in mutants.items() if not problems]
        check('la comprobacion detecta sus %d defectos plantados' % len(mutants), not missed, missed)
    print('check_lucas_syscalls: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
