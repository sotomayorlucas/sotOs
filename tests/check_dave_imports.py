#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""dAVE atiende exactamente 27 funciones de Windows, y ninguna más.

Es para dAVE lo que check_lucas_syscalls.py para LucAs: la superficie que
atiende un servidor de ABI es una decisión de alcance (docs/ROADMAP.md,
principio 1), y no puede crecer sin que alguien la tome. Mira, en orden:

1. Los BINARIOS. Cada servidor de la API (el del slot 4, el del slot 6 y el
   gemelo del 6: el mismo dave.c) trae la tabla `dave_calls`, que es el único
   camino por el que atiende una llamada. Se la lee del ELF: tiene que tener las
   27 funciones de la lista de abajo, en su orden (el número de cada una es su
   lugar, y es lo que ponen los trampolines), cada una con su función. Las
   primeras 20 son las de v0.9, sin cambios; v1.4 agregó siete al final.
2. Los PROGRAMAS. Cada ejecutable de Windows que se confina (gauge.exe y, desde
   v1.4, httpd.exe) se lee con un lector de PE escrito acá, en Python, que no
   comparte código con el cargador: es un PE32+ ARM64 de consola y todo lo que
   importa está en la lista.
3. Que LucAs no se enteró: ni sus fuentes ni sus binarios nombran nada de dAVE.
4. La placa. Donde no hay Windows (RISC-V), ni el SDF ni el build tienen el slot.

Y la lógica se prueba contra defectos plantados. Si no los detectara, lo de
arriba no diría nada.
"""
import glob
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from check_lucas_syscalls import read_at, symbols

EXPECTED = ['kernel32!ExitProcess', 'kernel32!GetStdHandle', 'kernel32!WriteFile', 'kernel32!GetLastError',
            'kernel32!GetProcessHeap', 'kernel32!HeapAlloc', 'kernel32!HeapFree', 'kernel32!Sleep', 'kernel32!GetTickCount64',
            'ws2_32!WSAStartup', 'ws2_32!WSACleanup', 'ws2_32!WSAGetLastError', 'ws2_32!socket', 'ws2_32!bind', 'ws2_32!listen',
            'ws2_32!accept', 'ws2_32!recv', 'ws2_32!send', 'ws2_32!closesocket', 'ws2_32!setsockopt',
            # v1.4: argumentos, entorno y lo que un servicio llama de rutina. Al final: los números de antes no cambian.
            'kernel32!GetCommandLineA', 'kernel32!GetEnvironmentVariableA', 'kernel32!GetCurrentProcessId',
            'kernel32!QueryPerformanceCounter', 'kernel32!SetConsoleCtrlHandler', 'ws2_32!shutdown', 'ws2_32!getsockname']
FROZEN_V09 = 20                     # las primeras tantas son las de v0.9, en su orden
ENTRY = struct.Struct('<QQ')        # dave_call_t: puntero al nombre, puntero a la función
GUEST = os.path.join(board.BUILD, 'guest', 'gauge.exe')
GUESTS = ('gauge.exe', 'httpd.exe')
SERVERS = ('dave_slot.elf', 'dave_slot6.elf', 'twin_dave6.elf')


def served(elf, syms):
    """[(nombre, función)] de la tabla `dave_calls` del binario, o None si no está."""
    if 'dave_calls' not in syms:
        return None
    addr, size = syms['dave_calls']
    raw = read_at(elf, addr, size)
    if raw is None or size == 0 or size % ENTRY.size:
        return None
    out = []
    for name_at, function in ENTRY.iter_unpack(raw):
        text = b''
        while len(text) < 64 and (c := read_at(elf, name_at + len(text), 1)) not in (None, b'\0'):
            text += c
        out.append((text.decode('ascii', 'replace'), function))
    return out


def table_problems(table):
    if table is None:
        return ['no tiene la tabla dave_calls']
    names = [n for n, _ in table]
    problems = []
    extra, missing = sorted(set(names) - set(EXPECTED)), sorted(set(EXPECTED) - set(names))
    if extra:
        problems.append('atiende de mas: ' + ', '.join(extra))
    if missing:
        problems.append('no atiende: ' + ', '.join(missing))
    if not problems and names != EXPECTED:
        problems.append('la tabla no esta en el orden de los trampolines, o repite una funcion')
    if any(f == 0 for _, f in table):
        problems.append('una entrada no tiene funcion')
    return problems


def pe_imports(data):
    """(máquina, subsistema, ['biblioteca!función']) de un PE32+. Lanza ValueError si no lo es."""
    pe, = struct.unpack_from('<I', data, 0x3c)
    if data[:2] != b'MZ' or data[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', data, pe + 24)[0] != 0x20b:
        raise ValueError('no es un PE32+')
    machine, nsections = struct.unpack_from('<HH', data, pe + 4)
    opt_size, = struct.unpack_from('<H', data, pe + 20)
    subsystem, = struct.unpack_from('<H', data, pe + 24 + 68)
    sections = [struct.unpack_from('<IIII', data, pe + 24 + opt_size + 40 * i + 8) for i in range(nsections)]

    def at(rva):
        for vsize, vaddr, raw_size, raw in sections:
            if vaddr <= rva < vaddr + max(vsize, raw_size):
                return raw + rva - vaddr
        raise ValueError('la direccion %#x no esta en ninguna seccion' % rva)

    def text(rva):
        start = at(rva)
        return data[start:data.index(b'\0', start)].decode('ascii')

    found = []
    descriptor, _size = struct.unpack_from('<II', data, pe + 24 + 112 + 8)
    while True:
        names, _, _, library, iat = struct.unpack_from('<IIIII', data, at(descriptor))
        if not library:
            return machine, subsystem, found
        entry = names or iat
        while value := struct.unpack_from('<Q', data, at(entry))[0]:
            name = '#%d' % (value & 0xffff) if value >> 63 else text((value & 0x7fffffff) + 2)
            found.append('%s!%s' % (text(library).lower().removesuffix('.dll'), name))
            entry += 8
        descriptor += 20


def import_problems(machine, subsystem, imports):
    problems = []
    if machine != 0xAA64:
        problems.append('no es ARM64 (%#x)' % machine)
    if subsystem != 3:
        problems.append('no es de consola')
    outside = sorted(set(imports) - set(EXPECTED))
    if outside:
        problems.append('importa lo que dAVE no atiende: ' + ', '.join(outside))
    if not imports:
        problems.append('no importa nada: el lector no mira nada')
    return problems


def dave_mentions():
    """Dónde nombra LucAs a dAVE: en ningún lado."""
    found = []
    for path in sorted(glob.glob(os.path.join(board.ROOT, 'execution', 'lucas', '**', '*.[chS]'), recursive=True)):
        with open(path, encoding='utf-8') as f:
            if any(word in f.read() for word in ('dave_', 'DAVE_', 'pe_image')):
                found.append(os.path.relpath(path, board.ROOT))
    return found


def main():
    ok = True

    def check(name, cond, detail=''):
        nonlocal ok
        ok &= bool(cond)
        print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail and not cond else ''))

    with open(GUEST, 'rb') as f:
        exe = f.read()
    machine, subsystem, imports = pe_imports(exe)
    problems = import_problems(machine, subsystem, imports)
    check('el programa de Windows es un PE32+ ARM64 de consola, y sus %d imports estan en la lista' % len(imports), not problems, problems)
    with open(os.path.join(board.BUILD, 'guest', 'httpd.exe'), 'rb') as f:
        m2, s2, imports2 = pe_imports(f.read())
    check('el servicio HTTP de Windows tambien, con sus %d imports; usa las siete funciones nuevas' % len(imports2),
          not import_problems(m2, s2, imports2) and set(EXPECTED[FROZEN_V09:]) <= set(imports2), import_problems(m2, s2, imports2))
    check('y el programa de v0.9 no usa ninguna de las nuevas: sigue dentro de las 20', not set(imports) & set(EXPECTED[FROZEN_V09:]))
    check('las primeras 20 de la lista son las de v0.9', EXPECTED[:3] == ['kernel32!ExitProcess', 'kernel32!GetStdHandle', 'kernel32!WriteFile']
          and EXPECTED[FROZEN_V09 - 1] == 'ws2_32!setsockopt' and len(EXPECTED) == 27)
    check('LucAs no nombra a dAVE', not dave_mentions(), dave_mentions())

    if board.has_dave():
        for server in SERVERS:
            syms = symbols(server)
            table = served(server, syms)
            check('%s atiende exactamente las 27 funciones de la lista congelada, en su orden' % server, not table_problems(table),
                  table_problems(table))
            check('y no trae el servidor de LucAs adentro', 'lucas_syscalls' not in syms)
        good = table or [(n, 1) for n in EXPECTED]
    else:
        with open(board.sdf(), encoding='utf-8') as f:
            check('en esta placa no hay dAVE: ni el SDF ni el build tienen el slot',
                  'dave_slot' not in f.read() and not any(os.path.exists(os.path.join(board.BUILD, e)) for e in SERVERS))
        board.omitted('la tabla de funciones de dave_slot.elf', 'no hay Windows para esta arquitectura')
        good = [(n, 1) for n in EXPECTED]

    planted = [table_problems(good + [('kernel32!CreateFileW', 1)]), table_problems(good[:-1]), table_problems(good[1:] + good[:1]),
               table_problems([(n, 0) if i == 3 else (n, f) for i, (n, f) in enumerate(good)]), table_problems(None),
               import_problems(machine, subsystem, imports + ['kernel32!WinExec']), import_problems(0x8664, subsystem, imports),
               import_problems(machine, 2, imports), import_problems(machine, subsystem, []),
               import_problems(*pe_imports(exe.replace(b'HeapAlloc\0', b'VirtAlloc\0')))]
    check('la comprobacion detecta sus %d defectos plantados' % len(planted), all(planted), [bool(p) for p in planted])
    print('  info ' + ' '.join(n.split('!')[1] for n in EXPECTED))
    print('check_dave_imports: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
