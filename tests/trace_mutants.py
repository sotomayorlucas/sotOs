#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en la lógica de sotTrace (v1.3).

tests/host/trace_test.c dice que comprueba que los registros salen numerados, encadenados, por
turno y sin esconder lo que se pierde. Esto comprueba que es cierto: a una copia de
core/sottrace/trace.c le planta un defecto por vez, arma la prueba con la copia y exige que falle.
Un defecto que la prueba no ve es una falla de la prueba.

Uso: trace_mutants.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

SOURCE = 'core/sottrace/trace.c'

# (lo que dice, lo que pasa a decir, qué defecto es)
MUTANTS = [
    ('        input[32 + i] = (uint8_t)(r->seq >> (8 * i));       /* little-endian, fijo: lo recalcula otro programa */',
     '        input[32 + i] = 0;', 'el numero del registro no entra en su hash'),
    ('    input[40] = r->source;', '    input[40] = 0;', 'la fuente del registro no entra en su hash'),
    ('    memcpy(input, previous, 32);', '    memset(input, 0, 32); (void)previous;', 'el hash de un registro no depende del anterior'),
    ('    memcpy(input + 41, &r->ev, sizeof r->ev);', '    memcpy(input + 41, &r->ev, 8);', 'del evento solo entra el principio en el hash'),
    ('    r->seq = ++t->seq;', '    r->seq = t->seq++;', 'la numeracion arranca en cero'),
    ('        if (sot_trace_wanted(out->ev.kind)) return 1;', '        return 1;', 'se guarda todo, tambien lo que el contrato dice que no'),
    ('        if (written - s->cursor > s->cap) {         /* se pisaron eventos sin leer: se dice cuántos */',
     '        if (0 && written - s->cursor > s->cap) {', 'los eventos pisados se pierden sin avisar'),
    ('            uint64_t lost = written - s->cap - s->cursor;', '            uint64_t lost = written - s->cursor;', 'se dice que se perdieron mas de los que fueron'),
    ('        t->turn = (t->turn + 1) % SOT_TRACE_SOURCES;', '        t->turn = t->turn;', 'siempre se atiende a la misma fuente'),
    ('            s->cursor = 0;                          /* la fuente arrancó de nuevo: se la lee desde su principio */',
     '            s->cursor = written;', 'de una fuente que arranca de nuevo se saltea lo primero'),
    ('        if (slot >= 0 && (int)sot_trace_slot(&r->ev) != slot) continue;\n', '', 'pedir los de un slot los da todos'),
    ('(int)sot_trace_slot(&r->ev) != slot) continue;', 'sot_trace_slot(&r->ev) != (uint8_t)slot) continue;', 'un slot de 256 o mas se toma por su resto: el 258 da los del 2'),
    ('    for (unsigned i = 0; i < n / 2; i++) {', '    for (unsigned i = 0; i < 0; i++) {', 'los recientes salen del mas nuevo al mas viejo'),
    ('    t->tail[(r->seq - 1) % TRACE_TAIL] = *r;', '    t->tail[r->seq % TRACE_TAIL] = *r;', 'los recientes se guardan corridos un lugar'),
    ('        if (x->left > 1) {', '        if (x->left > 0) {', 'un renglon que no entra se pasa de su lugar'),
    ('    t->src[source].cap = (uint32_t)((bytes - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t));',
     '    t->src[source].cap = (uint32_t)(bytes / sizeof(sot_mev_t));', 'se cree que en la pagina entra un evento mas'),
]


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-trace-')
    arch = [] if board.ARCH == board.DEFAULT_ARCH else ['ARCH=' + board.ARCH]
    missed = []
    try:
        for n, (old, new, what) in enumerate(MUTANTS, 1):
            with open(os.path.join(board.ROOT, SOURCE), encoding='utf-8') as f:
                source = f.read()
            if source.count(old) != 1:
                print('FALLA: el defecto %d no se puede plantar: su texto aparece %d veces en %s' % (n, source.count(old), SOURCE))
                return 1
            copy = os.path.join(tmp, 'trace.c')
            with open(copy, 'w', encoding='utf-8') as f:
                f.write(source.replace(old, new))
            binary = os.path.join(tmp, 'trace_test_%d' % n)
            build = subprocess.run(['make', '-s', '-C', board.ROOT] + arch + ['TRACE_C=' + copy, 'TRACE_TEST=' + binary, binary], capture_output=True, text=True)
            if build.returncode != 0:
                print('FALLA: el defecto %d no compila\n%s' % (n, build.stderr[-600:]))
                return 1
            caught = subprocess.run([binary], capture_output=True, text=True).returncode != 0
            print('  %s %2d: %s' % ('ok   ' if caught else 'FALLA', n, what))
            if not caught:
                missed.append(n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('trace_mutants: %d de %d defectos plantados detectados' % (len(MUTANTS) - len(missed), len(MUTANTS)))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
