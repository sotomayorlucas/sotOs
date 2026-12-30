#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""El LucAs del slot 0 no creció: lo gráfico está solo en el slot gráfico.

Para que el invitado del slot 1 sea un cliente Wayland, LucAs atiende nueve
llamadas más (socket Unix, memfd, mmap) y aloja wayland_bridge. Eso va contra
la idea de un LucAs mínimo (docs/ROADMAP.md, principio 1), así que se dejó
aislado en execution/lucas/lucas_gfx.c y solo se enlaza en lucas_gfx_slot.elf.

Esta prueba lo comprueba sobre los binarios que arma el build, no sobre el
código: el servidor del slot 0 y el del gemelo de Shadow Twin, que abren
cápsulas y por eso están en el TCB de G1, no contienen ni el puente, ni el
administrador de memfd, ni ninguna de las llamadas nuevas. Y, como control, el
del slot gráfico sí.
"""
import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NM = glob.glob(os.path.join(ROOT, 'third_party', '_cache', 'arm-gnu-toolchain-*', 'bin', 'aarch64-none-elf-nm'))
# Símbolos externos del módulo gráfico y de lo que arrastra. Las nueve llamadas nuevas
# (connect, sendmsg, recvmsg, ppoll, fcntl, memfd_create, ftruncate, mmap, munmap) solo
# se alcanzan por gfx_syscall: si no está enlazado, no hay forma de que se atiendan.
GRAPHICS = ['gfx_syscall', 'gfx_init', 'gfx_start', 'wb_write', 'wb_read', 'wb_connect', 'gshm_file_new',
            'gshm_anon_map', 'lucas_block', 'lucas_fd_alloc']


def symbols(elf):
    out = subprocess.run([NM[0], os.path.join(ROOT, 'build', elf)], capture_output=True, text=True, check=True).stdout
    return {line.split()[-1] for line in out.splitlines() if line.strip()}


def main():
    if not NM:
        print('check_lucas_split: FALLA, no encuentro aarch64-none-elf-nm en third_party/_cache')
        return 1
    ok = True

    def check(name, cond, detail=''):
        nonlocal ok
        ok &= bool(cond)
        print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + detail + ']') if detail and not cond else ''))

    for elf in ('lucas_slot.elf', 'twin_slot.elf'):
        have = symbols(elf)
        leaked = sorted(s for s in GRAPHICS if s in have)
        check('%s no contiene el modulo grafico ni sus llamadas' % elf, not leaked, ', '.join(leaked))
    have = symbols('lucas_gfx_slot.elf')
    missing = sorted(s for s in GRAPHICS if s not in have)
    check('control: lucas_gfx_slot.elf si lo contiene', not missing, ', '.join(missing))
    print('check_lucas_split: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
