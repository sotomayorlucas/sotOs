#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Estrés de reinicios de sotHyper: muchos arranques seguidos de la nanoVM del slot 1.

Es lo que smoke_nanovm_mercury.py hace tres veces, muchas más, y midiendo: cada
vuelta escribe un registro en el servidor del invitado, reinicia el slot con el
invitado corriendo, espera a leer el login de ese arranque y exige que conteste por
la red con su estado inicial. Al final, los contadores: el VMM tiene que haber
contado cada arranque, ninguna cápsula puede haber quedado fuera de secuencia, el
gate no puede tener lugares del cupo tomados, y ningún PD puede haber faltado.

Mientras el invitado arranca no le abre conexiones: con conexiones entrando el
reinicio no es confiable, y está escrito como límite en execution/sothyper/README.md.

uso: stress_restarts_qemu.py [reinicios, 12 si no se dice]
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
import smoke_nanovm_mercury as nano
from smoke_nanovm_mercury import READ_100, WRITE_100, check, exchange, guest_console, results, status

INITIAL, WRITTEN = '0003000000050103020064', '0003000000050103020abc'


def main():
    if not board.has_sothyper():
        print('stress_restarts_qemu: %s no tiene sotHyper' % board.BOARD)
        return 77
    times = int(sys.argv[1]) if len(sys.argv) > 1 else 12
    q = nano.NanoQemu()
    took, bad = [], []
    try:
        q.wait_serial('mercury_gate: listo', 90, split_ok=True)
        q.wait_serial('Consola de operador', 60, split_ok=True)
        nano.wait_guest_ready(q, 0, timeout=240)
        for turn in range(1, times + 1):
            wrote = exchange(q, [WRITE_100, READ_100])[1] == WRITTEN
            time.sleep(3)                       # que el invitado termine con esa conexión
            before, start = guest_console(q), time.time()
            q.sotsh('slot 1 start', timeout=60)
            up = nano.wait_guest_up(q, before)
            took.append(time.time() - start)
            fresh = exchange(q, [READ_100])[0] == INITIAL
            if not (wrote and up and fresh):
                bad.append('reinicio %d: escribio %s, arranco %s, estado inicial %s' % (turn, wrote, up, fresh))
        check('%d reinicios seguidos: cada vez guardaba lo escrito, arranco de nuevo y contesto desde su estado inicial' % times, not bad, bad)
        s, text = status(q)
        check('el VMM conto los %d arranques, sin capsulas rechazadas ni faltas sin atender' % (times + 1),
              s.get('arranques') == times + 1 and s.get('rechazadas') == 0 and s.get('faltas atendidas: no manejadas', s.get('no manejadas', 0)) == 0, text)
        merc = q.sotsh('mercury status')
        check('el gate no quedo con lugares del cupo tomados', 'cupo 0/4' in merc.split('slot1 [sotHyper]')[1], merc)
        serial = q.serial()
        faults = [w for w in ('MON|ERROR', 'Failed assertion', 'Kernel panic', 'invalid channel', '|ERROR') if w in serial]
        check('ningun PD falto', not faults, faults)
        print('  info cada arranque llevo entre %.0f y %.0f segundos' % (min(took), max(took)))
    except Exception as e:
        check('la prueba termino sin excepciones', False, repr(e))
        print(q.serial()[-2000:])
    finally:
        q.close()
    good = sum(ok for _, ok in results)
    print('stress_restarts_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
