#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en la lógica de Z Server v2 (v1.4): el mosaico y el tamaño.

tests/host/compositor_test.c y tests/host/zserver_test.c dicen que comprueban los repartos del
mosaico, la división, promover, entrar y salir del mosaico, cambiar el tamaño con el teclado y
con el puntero, y que todo eso sobrevive a un reinicio de z-wm. Esto comprueba que es cierto: a
una copia de scene.c o de wm.c le planta un defecto por vez, arma las dos pruebas con la copia
y exige que al menos una falle. Un defecto que ninguna ve es una falla de las pruebas.

Uso: zwm_mutants.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

SCENE, WM = 'userland/zserver/scene.c', 'userland/zserver/wm.c'

# (archivo, lo que dice, lo que pasa a decir, qué defecto es)
MUTANTS = [
    (SCENE, '    r.w = clamp(r.w, SCENE_MIN_W, max_w);', '    r.w = clamp(r.w, 1, max_w);', 'una ventana se puede achicar por debajo de su ancho minimo'),
    (SCENE, '    r.h = clamp(r.h, SCENE_MIN_H, max_h);', '    r.h = clamp(r.h, SCENE_MIN_H, 100000);', 'una ventana puede medir mas alto que la pantalla'),
    (SCENE, '        r.x = left;\n        r.w = right - left;', '        r.x = left;', 'arrastrar el borde izquierdo mueve la ventana en vez de cambiarle el ancho'),
    (SCENE, '    s->grab_dx = edges & SCENE_EDGE_RIGHT ? x - right : x - o->x;      /* del puntero al borde que lleva */',
     '    s->grab_dx = 0;', 'al empezar a redimensionar el borde salta al puntero'),
    (SCENE, '    s->drag = -1;\n    s->edges = 0;\n}', '    s->drag = -1;\n}', 'despues de redimensionar, arrastrar del titulo sigue cambiando el tamaño'),
    (SCENE, '    *size = k == parts - 1 ? total - k * each : each;', '    *size = each;', 'el reparto deja una franja de la pantalla sin repartir'),
    (SCENE, '        int in_row = row == rows - 1 ? n - row * cols : cols;      /* la última fila puede tener menos: se reparte entre las que hay */',
     '        int in_row = cols;', 'en la grilla, la ultima fila deja huecos'),
    (SCENE, '    int split = clamp(s->split + clamp(delta, -s->screen_w, s->screen_w), SCENE_SPLIT_MIN, s->screen_w - SCENE_SPLIT_MIN);',
     '    int split = clamp(s->split + clamp(delta, -s->screen_w, s->screen_w), 0, s->screen_w);', 'la division puede dejar a un lado sin lugar'),
    (SCENE, '    int split = clamp(s->split + clamp(delta, -s->screen_w, s->screen_w), SCENE_SPLIT_MIN, s->screen_w - SCENE_SPLIT_MIN);',
     '    int split = clamp(s->split + delta, SCENE_SPLIT_MIN, s->screen_w - SCENE_SPLIT_MIN);', 'un corrimiento enorme de la division desborda la suma'),
    (SCENE, '    s->win[id].rank = s->win[tiled[0]].rank - 1;        /* antes que la primera */\n    renumber(s);\n    scene_retile(s);',
     '    s->win[id].rank = s->win[tiled[0]].rank - 1;\n    renumber(s);', 'promover una ventana no vuelve a repartir el mosaico'),
    (SCENE, '    s->win[id].rank = s->win[tiled[0]].rank - 1;        /* antes que la primera */\n    renumber(s);',
     '    s->win[id].rank = s->win[tiled[0]].rank - 1;', 'los numeros de orden del mosaico se salen de su rango al promover'),
    (SCENE, '        if (w->kind != SCENE_TILED || w->moved) return false;\n        w->moved = true;', '        if (w->kind != SCENE_TILED || w->moved) return false;',
     'sacar una ventana del mosaico no la saca'),
    (SCENE, '    w->outer = want;\n    w->moved = true;\n    return true;\n}', '    w->outer = want;\n    return true;\n}',
     'una ventana del mosaico redimensionada vuelve a su tamaño en el proximo reparto'),
    (SCENE, '    if (!valid(s, id) || s->win[id].kind == SCENE_OVERLAY) return false;\n    scene_win_t *w = &s->win[id];\n    /* Cada pedido',
     '    if (!valid(s, id)) return false;\n    scene_win_t *w = &s->win[id];\n    /* Cada pedido', 'al lanzador se le puede cambiar el tamaño'),
    (SCENE, '    want.w += clamp(dw, -s->screen_w, s->screen_w);', '    want.w += dw;', 'un cambio de tamaño enorme desborda la suma'),
    (SCENE, '        while (at > 0 && s->win[out[at - 1]].rank > s->win[id].rank) {', '        while (0) {', 'el mosaico ignora el orden que eligio el operador'),
    (SCENE, '    } else if (p.zone == SCENE_ZONE_BORDER && w->kind != SCENE_OVERLAY) {\n        resize_begin(s, p.win, x, y);\n        p.drag = s->drag == p.win;\n    }',
     '    }', 'apretar el borde de una ventana no hace nada'),
    (SCENE, '    x = clamp(x, -s->screen_w, 2 * s->screen_w);\n', '', 'un puntero absurdo entra sin acotar a las cuentas del arrastre'),
    (WM, '    if (e->a == Z_KEY_LAYOUT) return scene_set_layout(s, (scene_layout_t)((s->layout + 1) % SCENE_LAYOUTS));',
     '    if (e->a == Z_KEY_LAYOUT) return scene_set_layout(s, (scene_layout_t)(s->layout + 1));', 'del ultimo reparto no se vuelve al primero'),
    (WM, 'e->b == Z_DIR_LEFT ? -SCENE_SPLIT_STEP : SCENE_SPLIT_STEP', 'e->b == Z_DIR_LEFT ? SCENE_SPLIT_STEP : -SCENE_SPLIT_STEP', 'la division se corre para el lado contrario'),
    (WM, '    if (e->a == Z_KEY_SPLIT && e->b <= Z_DIR_RIGHT) return', '    if (e->a == Z_KEY_SPLIT) return', 'una direccion que no existe corre la division'),
    (WM, '        return scene_tile(s, id, !in_mosaic);', '        return scene_tile(s, id, true);', 'Super+T no saca una ventana del mosaico'),
    (WM, '        static const int dw[] = { -SCENE_STEP, SCENE_STEP, 0, 0 }, dh[] = { 0, 0, -SCENE_STEP, SCENE_STEP };',
     '        static const int dw[] = { -SCENE_STEP, SCENE_STEP, 0, 0 }, dh[] = { 0, 0, SCENE_STEP, -SCENE_STEP };', 'achicar a lo alto agranda'),
    (WM, '                                .rank = (int)((e->wm_flags >> WM_F_RANK_SHIFT) & WM_F_RANK_MASK) };', '                                .rank = id };',
     'un z-wm reiniciado olvida el orden del mosaico'),
    (WM, '    if (layout < SCENE_LAYOUTS) {\n        s->layout = layout;\n    }', '    (void)layout;', 'un z-wm reiniciado olvida el reparto'),
    (WM, '    if (split >= SCENE_SPLIT_MIN && split <= s->screen_w - SCENE_SPLIT_MIN) {\n        s->split = split;\n    }', '    s->split = split;',
     'un z-wm reiniciado acepta cualquier division'),
    (WM, '                             | (((uint32_t)s->split & WM_F_SPLIT_MASK) << WM_F_SPLIT_SHIFT);', '                             ;', 'la division no se guarda'),
]


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-zwm-')
    arch = [] if board.ARCH == board.DEFAULT_ARCH else ['ARCH=' + board.ARCH]
    missed = []
    try:
        for n, (path, old, new, what) in enumerate(MUTANTS, 1):
            with open(os.path.join(board.ROOT, path), encoding='utf-8') as f:
                source = f.read()
            if source.count(old) != 1:
                print('FALLA: el defecto %d no se puede plantar: su texto aparece %d veces en %s' % (n, source.count(old), path))
                return 1
            copy = os.path.join(tmp, os.path.basename(path))
            with open(copy, 'w', encoding='utf-8') as f:
                f.write(source.replace(old, new))
            tests = [os.path.join(tmp, 'compositor_test_%d' % n), os.path.join(tmp, 'zserver_test_%d' % n)]
            which = ['SCENE_C=' + copy] if path == SCENE else ['WM_C=' + copy]
            build = subprocess.run(['make', '-s', '-C', board.ROOT] + arch + which + ['COMPOSITOR_TEST=' + tests[0], 'ZSERVER_TEST=' + tests[1]] + tests,
                                   capture_output=True, text=True)
            if build.returncode != 0:
                print('FALLA: el defecto %d no compila\n%s' % (n, build.stderr[-600:]))
                return 1
            caught = any(subprocess.run([t], capture_output=True, text=True).returncode != 0 for t in tests)
            print('  %s %2d: %s' % ('ok   ' if caught else 'FALLA', n, what))
            if not caught:
                missed.append(n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('zwm_mutants: %d de %d defectos plantados detectados' % (len(MUTANTS) - len(missed), len(MUTANTS)))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
