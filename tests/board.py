#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""La placa y la arquitectura bajo prueba, para las pruebas en Python.

Ninguna prueba nombra una arquitectura, un emulador ni un transporte virtio: lo
piden acá. Y este módulo tampoco los sabe: los lee de
system/board/<placa>/board.mk, el mismo archivo que incluye el Makefile.

La arquitectura llega por el entorno (`SOTOS_ARCH`, que pone `make test`, junto
con `SOTOS_BUILD`, el directorio del build); sin ella es aarch64, que es lo que
estas pruebas probaron siempre, y así se puede correr una prueba suelta.

    import board
    board.ARCH            'aarch64' | 'riscv64'
    board.BUILD           directorio del build de esa arquitectura
    board.get('QEMU')     una variable de board.mk
    board.has_sothyper()  ¿esta placa tiene slot 1?
    board.has_dave()      ¿y slot 4?
    board.tool('nm')      una herramienta del compilador cruzado
"""
import glob
import os
import re
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOARDS = {'aarch64': 'qemu_virt_aarch64', 'riscv64': 'qemu_virt_riscv64'}
ARCH = os.environ.get('SOTOS_ARCH', 'aarch64')
if ARCH not in BOARDS:
    raise SystemExit('SOTOS_ARCH=%s: las arquitecturas que hay son %s' % (ARCH, ', '.join(sorted(BOARDS))))
BOARD = BOARDS[ARCH]
BOARD_DIR = os.path.join(ROOT, 'system', 'board', BOARD)
# Dónde están los binarios: lo dice `make` (SOTOS_BUILD). Para una prueba corrida a mano vale
# la misma regla que en el Makefile: la arquitectura por defecto en build/, las demás en
# build/<arquitectura>/.
DEFAULT_ARCH = 'aarch64'
BUILD = os.path.join(ROOT, os.environ.get('SOTOS_BUILD') or ('build' if ARCH == DEFAULT_ARCH else os.path.join('build', ARCH)))


def read_board(name):
    """Las asignaciones `NOMBRE := valor` del board.mk de una placa."""
    with open(os.path.join(ROOT, 'system', 'board', name, 'board.mk'), encoding='utf-8') as f:
        return {m.group(1): m.group(2).strip() for m in re.finditer(r'^(\w+)\s*:=[ \t]*(.*)$', f.read(), re.M)}


_vars = read_board(BOARD)


def get(name):
    return _vars[name]


def has_sothyper():
    return bool(_vars.get('HAS_SOTHYPER'))


def has_dave():
    return bool(_vars.get('HAS_DAVE'))


def sdf():
    return os.path.join(ROOT, get('SDF'))


def tool(name):
    """Ruta de una herramienta del compilador cruzado de esta placa (nm, objdump...), o None."""
    found = glob.glob(os.path.join(ROOT, 'third_party', '_cache', get('TOOLCHAIN'), 'bin', get('CROSS') + name))
    return found[0] if found else None


def qemu_user():
    """El emulador de usuario que corre un invitado de esta arquitectura como proceso Linux, o None."""
    return shutil.which(get('QEMU_USER'))


def qemu_system(image):
    """La línea de QEMU de esta placa hasta entregarle `image`: binario, máquina y cargador."""
    return [get('QEMU')] + get('QEMU_MACHINE').split() + get('QEMU_IMAGE').replace('@IMAGE@', image).split()


def omitted(what, why):
    """Deja dicho que una parte de una prueba no se corrió en esta placa, y por qué.

    Lo imprime y, si tests/run_all.sh está juntando omisiones (SOTOS_OMITTED), lo anota
    ahí: una parte omitida no cuenta como aprobada y tiene que verse en el resumen."""
    line = 'OMITIDA en %s: %s  [%s]' % (BOARD, what, why)
    print('  ' + line)
    log = os.environ.get('SOTOS_OMITTED')
    if log:
        with open(log, 'a', encoding='utf-8') as f:
            f.write(line + '\n')


def bus(device):
    """`virtio-mmio-bus.N` del dispositivo ('KBD', 'TABLET', 'NET', 'BLK', 'GPU')."""
    return 'virtio-mmio-bus.' + get('BUS_' + device)
