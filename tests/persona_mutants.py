#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en la lógica de los slots señuelo (v1.2).

tests/host/persona_test.c dice que comprueba la huella de red, la demora y las
excepciones del equipo. Esto comprueba que es cierto: a una copia de
drivers/net_stack/persona.c o de mercury/gate/decoy.c le planta un defecto por
vez, arma la prueba con la copia y exige que falle. Un defecto que la prueba no
ve es una falla de la prueba.

Uso: persona_mutants.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

PERSONA, DECOY = 'drivers/net_stack/persona.c', 'mercury/gate/decoy.c'

# (archivo, lo que dice, lo que pasa a decir, qué defecto es)
MUTANTS = [
    (PERSONA, '.name = "linux", .ttl = 64,', '.name = "linux", .ttl = 65,', 'un TTL que no es el del perfil'),
    (PERSONA, "if (id == L_PERSONA_NONE || id >= sizeof personas / sizeof personas[0] || !personas[id].name) return NULL;",
     "if (id >= sizeof personas / sizeof personas[0]) return NULL;", 'un slot de produccion con perfil'),
    (PERSONA, '''        if (with & PERSONA_PEER_SACK) at = put_sack_ok(at);
        if (with & PERSONA_PEER_WSCALE) at = put_wscale(at, p->wscale);
    } else if''', '''        if (with & PERSONA_PEER_WSCALE) at = put_wscale(at, p->wscale);
        if (with & PERSONA_PEER_SACK) at = put_sack_ok(at);
    } else if''', 'las opciones de Linux en el orden de Windows'),
    (PERSONA, 'return p->opts == PERSONA_OPTS_MSS ? 0 : peer & (PERSONA_PEER_WSCALE | PERSONA_PEER_SACK);',
     'return p->opts == PERSONA_OPTS_MSS ? 0 : (PERSONA_PEER_WSCALE | PERSONA_PEER_SACK);', 'contestar opciones que el par no ofrecio'),
    (PERSONA, 'return p->opts == PERSONA_OPTS_MSS ? 0 : peer &', 'return peer &', 'el PLC contestando opciones de una pila grande'),
    (PERSONA, 'return (with & PERSONA_PEER_WSCALE ? 4u : 0u) + (with & PERSONA_PEER_SACK ? 4u : 0u);',
     'return (with & PERSONA_PEER_WSCALE ? 4u : 0u) + (with & PERSONA_PEER_SACK ? 8u : 0u);', 'reservar mas bytes de opciones de los que se escriben'),
    (PERSONA, 'window = window < p->window_cap ? window : p->window_cap;', 'window = p->window_cap;', 'anunciar mas ventana de la que la pila tiene'),
    (PERSONA, 'with & PERSONA_PEER_WSCALE ? (uint16_t)(window >> p->wscale) : window);', 'window);', 'acordar la escala y anunciar sin escalar'),
    (PERSONA, 'be16(mss + 2) > p->mss) {', 'be16(mss + 2) < p->mss) {', 'subir el MSS por encima del de la pila'),
    (PERSONA, '        if (kind == OPT_END) break;\n', '', 'leer opciones despues del final'),
    (PERSONA, 'unsigned shift = options[i + 2] > 14 ? 14 : options[i + 2];', 'unsigned shift = options[i + 2] & 15u;', 'un desplazamiento mayor que 14'),
    (PERSONA, 'return bytes > 65535u ? 65535u : (uint16_t)bytes;', 'return (uint16_t)bytes;', 'la ventana del par dando la vuelta'),
    (PERSONA, 'if (!(answered(p, peer) & PERSONA_PEER_WSCALE)) return field;', '', 'desescalar la ventana del par sin haberlo acordado'),
    (PERSONA, 'hash % (p->delay_span_ms + 1u)', 'hash % (p->delay_span_ms + 2u)', 'una demora mayor que el maximo'),
    (PERSONA, 'return p->delay_min_ms + (p->delay_span_ms ? hash % (p->delay_span_ms + 1u) : 0u);', 'return p->delay_min_ms + (hash & 0u);',
     'una demora constante'),
    (DECOY, 'for (uint32_t i = 0; i < quantity && i < 2000u; i++) {', 'for (uint32_t i = 0; i + 1 < quantity && i < 2000u; i++) {',
     'no mirar el ultimo registro de una lectura'),
    (DECOY, 'if (!t->strict_map || q->fc < 1 || q->fc > 4) return 0;', 'if (q->fc < 1 || q->fc > 4) return 0;',
     'el mapa fijo aplicado a un slot de produccion'),
    (DECOY, 'if (t->functions != 0 && (q->fc >= 32 || !(t->functions & (1u << q->fc)))) return 1;', '', 'contestar funciones que el equipo no tiene'),
]


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-persona-')
    arch = [] if board.ARCH == board.DEFAULT_ARCH else ['ARCH=' + board.ARCH]
    missed = []
    try:
        for n, (path, old, new, what) in enumerate(MUTANTS, 1):
            sources = {p: open(os.path.join(board.ROOT, p), encoding='utf-8').read() for p in (PERSONA, DECOY)}
            if sources[path].count(old) != 1:
                print('FALLA: el defecto %d no se puede plantar: su texto aparece %d veces en %s' % (n, sources[path].count(old), path))
                return 1
            sources[path] = sources[path].replace(old, new)
            copies = {}
            for p, text in sources.items():
                copies[p] = os.path.join(tmp, os.path.basename(p))
                with open(copies[p], 'w', encoding='utf-8') as f:
                    f.write(text)
            binary = os.path.join(tmp, 'persona_test_%d' % n)
            build = subprocess.run(['make', '-s', '-C', board.ROOT] + arch + ['PERSONA_C=' + copies[PERSONA], 'PERSONA_DECOY_C=' + copies[DECOY],
                                    'PERSONA_TEST=' + binary, binary], capture_output=True, text=True)
            if build.returncode != 0:
                print('FALLA: el defecto %d no compila\n%s' % (n, build.stderr[-600:]))
                return 1
            run = subprocess.run([binary], capture_output=True, text=True)
            caught = run.returncode != 0
            print('  %s %2d: %s' % ('ok   ' if caught else 'FALLA', n, what))
            if not caught:
                missed.append(n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('persona_mutants: %d de %d defectos plantados detectados' % (len(MUTANTS) - len(missed), len(MUTANTS)))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
