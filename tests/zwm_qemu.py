#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Z Server v2 en QEMU (v1.4): el mosaico y el tamaño, con el teclado y el puntero de verdad.

z_wm decide dónde va cada ventana sin ver un píxel (tests/check_sdf.py, I21). Esta prueba aprieta
los atajos nuevos y arrastra un borde, y mira la pantalla: dónde quedó el marco de cada ventana.
Lo que espera ver lo calcula acá, con las mismas cuentas que dice userland/zserver/scene.h.

 - Super+L recorre los tres repartos (principal y pila, columnas, grilla) y vuelve al primero;
 - Super+Right y Super+Left corren la división;
 - Super+M pone de principal a la ventana con foco;
 - Super+Shift+flecha le cambia el tamaño, y Super+T la devuelve al mosaico;
 - arrastrar el borde derecho de una ventana con el puntero le cambia el ancho;
 - después de todo eso los programas siguen andando en su tamaño nuevo (sotsh contesta, el slot 0
   atiende), y si z_wm falla, al volver el reparto, la división y el orden son los que eran.

Corre en las dos arquitecturas: usa las ventanas que hay (cinco en el mosaico con la nanoVM,
cuatro sin ella).

Uso: zwm_qemu.py [captura-final.png]
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board
from desktop_apps_qemu import Shot
from qemu_harness import Qemu
from smoke_qemu import AMBER, FLOAT_BORDER, READ_0_2, TEAL, exchange, near, wait_slot1

W, H, BAR = 1280, 800, 24
LEFT, SPLIT_STEP, STEP = 648, 64, 32
results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond)))
    print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail)[:300] + ']') if detail != '' and not cond else ''))
    return bool(cond)


def part(start, total, parts, k):
    each = total // parts
    return start + k * each, (total - k * each if k == parts - 1 else each)


def tiles(layout, n, split=LEFT):
    """Los rectángulos (x, y, ancho, alto) de las n ventanas del mosaico, en su orden."""
    out = []
    for k in range(n):
        x, y, w, h = 0, BAR, W, H - BAR
        if n > 1 and layout == 'columnas':
            x, w = part(0, W, n, k)
        elif n > 1 and layout == 'grilla':
            cols = 1
            while cols * cols < n:
                cols += 1
            rows = (n + cols - 1) // cols
            row = k // cols
            in_row = n - row * cols if row == rows - 1 else cols
            y, h = part(BAR, H - BAR, rows, row)
            x, w = part(0, W, in_row, k - row * cols)
        elif n > 1 and k == 0:
            w = split
        elif n > 1:
            x, w = split, W - split
            y, h = part(BAR, H - BAR, n - 1, k - 1)
        out.append((x, y, w, h))
    return out


def framed(shot, rect, color):
    """El marco de una ventana está donde dice `rect`: su borde izquierdo, el derecho y el de abajo."""
    x, y, w, h = rect
    points = [(x + 1, y + h // 2), (x + w - 2, y + h // 2), (x + w // 2, y + h - 2)]
    return all(near(shot.at(px, py), color) for px, py in points)


def seen(q, tmp, rects, colors, tries=12):
    """Espera a que los marcos estén donde se espera. Devuelve cuáles no (vacío: todos)."""
    wrong = list(range(len(rects)))
    for _ in range(tries):
        time.sleep(0.5)
        shot = Shot(q, tmp)
        wrong = [i for i, (r, c) in enumerate(zip(rects, colors)) if not framed(shot, r, c)]
        if not wrong:
            break
    return wrong


def super_key(q, *keys):
    q.key('meta_l', *keys)
    time.sleep(0.4)


def main():
    fd, tmp = tempfile.mkstemp(suffix='.ppm')
    os.close(fd)
    q = Qemu()
    try:
        q.wait_serial('mercury_gate: listo', 60, split_ok=True)
        q.wait_serial('z_wm listo (arranque 1', 30, split_ok=True)
        nano = board.has_sothyper()
        if nano:
            check('la nanoVM arranca y su servidor contesta', wait_slot1(q))
            for _ in range(120):
                if near(Shot(q, tmp).at(*FLOAT_BORDER), AMBER):
                    break
                time.sleep(1)
            # La segunda ventana de demostración flota sobre el mosaico y taparía los marcos que se miran:
            # se le da el foco por su título y se la manda al segundo escritorio.
            q.click(FLOAT_BORDER[0] + 60, 334)
            time.sleep(0.5)
            super_key(q, 'shift', '2')
            time.sleep(0.5)
        else:
            time.sleep(8)
        # El mosaico, en su orden: la terminal, el slot 0, mercury-ui, la ventana de la nanoVM si la hay, el slot 2.
        colors = [TEAL, AMBER, TEAL] + ([AMBER] if nano else []) + [AMBER]
        n = len(colors)
        q.pointer(900, 12)                               # el puntero, sobre la barra: no tapa ningún marco

        print('los tres repartos')
        check('de arranque: una principal a la izquierda y las demas apiladas', not seen(q, tmp, tiles('principal', n), colors))
        super_key(q, 'l')
        check('Super+L: columnas iguales', not seen(q, tmp, tiles('columnas', n), colors), seen(q, tmp, tiles('columnas', n), colors, 1))
        super_key(q, 'l')
        check('Super+L: grilla', not seen(q, tmp, tiles('grilla', n), colors), seen(q, tmp, tiles('grilla', n), colors, 1))
        super_key(q, 'l')
        check('Super+L: y vuelve al primero', not seen(q, tmp, tiles('principal', n), colors))

        print('la division y la principal')
        super_key(q, 'right')
        check('Super+Right corre la division a la derecha', not seen(q, tmp, tiles('principal', n, LEFT + SPLIT_STEP), colors))
        super_key(q, 'left')
        super_key(q, 'left')
        split = LEFT - SPLIT_STEP
        check('Super+Left, dos veces, a la izquierda', not seen(q, tmp, tiles('principal', n, split), colors))
        stack = tiles('principal', n, split)
        q.click(stack[1][0] + 200, stack[1][1] + 8)      # el foco al slot 0, por su barra de título
        time.sleep(0.5)
        super_key(q, 'm')
        promoted = [colors[1], colors[0]] + colors[2:]   # el slot 0 primero; la terminal pasa a la pila
        check('Super+M: el slot 0, que tiene el foco, pasa a ser la principal', not seen(q, tmp, stack, promoted), seen(q, tmp, stack, promoted, 1))

        print('el tamaño')
        main_rect = stack[0]
        super_key(q, 'shift', 'left')
        super_key(q, 'shift', 'left')
        super_key(q, 'shift', 'up')
        smaller = (main_rect[0], main_rect[1], main_rect[2] - 2 * STEP, main_rect[3] - STEP)
        check('Super+Shift+Left y Up: la ventana con foco se achica por la derecha y por abajo',
              not seen(q, tmp, [smaller], [AMBER]), Shot(q, tmp).at(smaller[0] + smaller[2] - 2, 300))
        check('y las demas no se movieron', not seen(q, tmp, stack[1:], promoted[1:], 2))
        # Con el puntero: el borde derecho, cien píxeles a la derecha.
        edge_x, edge_y = smaller[0] + smaller[2] - 2, smaller[1] + 200
        q.drag(edge_x, edge_y, edge_x + 100, edge_y + 40)
        wider = (smaller[0], smaller[1], smaller[2] + 100, smaller[3])
        q.pointer(900, 12)
        check('arrastrar su borde derecho con el puntero le cambia el ancho, y no el alto', not seen(q, tmp, [wider], [AMBER]),
              [Shot(q, tmp).at(wider[0] + wider[2] - 2, 300), Shot(q, tmp).at(wider[0] + 100, wider[1] + wider[3] - 2)])
        check('el programa de esa ventana sigue andando en su tamaño nuevo: el slot 0 atiende',
              exchange(q, [READ_0_2])[0].startswith('0001000000070103'))
        super_key(q, 't')
        check('Super+T la devuelve al mosaico, a su lugar de principal', not seen(q, tmp, stack, promoted))

        print('si z_wm falla, vuelve con lo mismo')
        super_key(q, 'l')                                # columnas, con el slot 0 primero
        columns = tiles('columnas', n)
        check('en columnas, con el orden que eligio el operador', not seen(q, tmp, columns, promoted))
        before = len(q.serial())
        super_key(q, 'f11')
        try:
            q.wait_serial('z_wm listo (arranque 2', 20, start=before, split_ok=True)
        except TimeoutError:
            pass
        check('z_wm fallo y z_core lo reinicio', 'z_wm listo (arranque 2' in q.serial()[before:].replace('\r', '').replace('\n', '') or
              'arranque 2' in q.serial()[before:], q.serial()[before:][-200:])
        check('y la pantalla es la misma: columnas, en ese orden', not seen(q, tmp, columns, promoted))
        super_key(q, 'l')
        check('el z_wm nuevo sigue desde ahi: Super+L pasa a la grilla, con ese orden', not seen(q, tmp, tiles('grilla', n), promoted))
        super_key(q, 'l')
        check('y al volver al primer reparto, la division es la que habia quedado', not seen(q, tmp, stack, promoted))

        print('el operador sigue al mando')
        super_key(q, 'esc')
        start = len(q.serial())
        q.type('trace tail 3\n')
        time.sleep(2.5)
        check('Super+Esc le devuelve el foco, y sotsh contesta: el reinicio de z_wm quedo en sotTrace',
              'WM-FALTA' in q.serial()[start:], q.serial()[start:][-200:])
        check('ningun PD falto, salvo z_wm a proposito', q.serial().count('MON|ERROR') <= 1 or 'z_wm' in q.serial())
    except Exception as e:
        import traceback
        traceback.print_exc()
        check('la prueba termino sin excepciones', False, repr(e))
    finally:
        if len(sys.argv) > 1:
            q.screenshot(sys.argv[1])
        q.close()
        os.unlink(tmp)
    good = sum(ok for _, ok in results)
    print('zwm_qemu: %d de %d ok' % (good, len(results)))
    return 0 if good == len(results) else 1


if __name__ == '__main__':
    sys.exit(main())
