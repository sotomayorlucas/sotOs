#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en net_stack.c (v1.3).

tests/net_persona_qemu.py dice que comprueba, desde el cable, la huella de red de cada slot, la
demora de los señuelos y que cada señuelo es otro host. Esto comprueba que es cierto: planta un
defecto por vez en una copia del árbol, arma la imagen con esa copia y corre la prueba contra
ella. Tiene que fallar. Un defecto que la prueba no ve es una falla de la prueba.

Cada defecto es un cambio de texto en drivers/net_stack/net_stack.c: si el texto ya no está tal
cual (porque el archivo cambió), se avisa y es una falla, para que la lista no se pudra.

Tarda: un arranque de QEMU por defecto, de a dos a la vez. Por eso corre con `make test-mutants`
y no con `make test`.

Los defectos que solo se notan con el slot 4 (la demora medible es la de su perfil) no se pueden
comprobar en una placa que no lo tiene: ahí salen informados como omitidos, no como detectados.

Uso: net_stack_mutants.py [numero ...]
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

SOURCE = 'drivers/net_stack/net_stack.c'

# (qué defecto es, lo que dice, lo que pasa a decir, hace falta el slot 4 para notarlo)
MUTANTS = [
    ('las respuestas de un señuelo salen sin demora',
     'if (h.type == SOT_STREAM_DATA && c->who) {', 'if (h.type == SOT_STREAM_DATA && c->who && 0) {', True),
    ('toda respuesta de un señuelo se demora lo mismo',
     '    uint32_t delay = persona_delay_ms(c->who, data, len);',
     '    uint32_t delay = c->who->delay_min_ms + c->who->delay_span_ms; (void)persona_delay_ms;', True),
    ('el temporizador de las retenidas no se pide: salen con el tick de lwIP',
     '    if (rearm_from_ns) {\n        rearm(rearm_from_ns);\n        rearm_from_ns = 0;\n    }', '    rearm_from_ns = 0;', True),
    ('retener una respuesta es esperar: net_stack no atiende a nadie mientras tanto',
     '    c->release_ns = now + (uint64_t)delay * NS_IN_MS;\n    held++;',
     '    while (sddf_timer_time_now(timer_config.driver_id) < now + (uint64_t)delay * NS_IN_MS) { }\n'
     '    send_now(c, data, len);\n    c->held_len = 0;\n    return;', True),
    ('la ventana que anuncia el par no se desescala',
     'hdr->wnd = persona_peer_window(who, peer, hdr->wnd);', '(void)peer;', False),
    ('un puerto de produccion con perfil de señuelo',
     '    if (who) {\n        tcp_ext_arg_set_callbacks(l, persona_slot, &decoy_callbacks);\n'
     '        tcp_ext_arg_set(l, persona_slot, (void *)((uintptr_t)service_personas[index] << TAG_PERSONA_SHIFT));',
     '    tcp_ext_arg_set_callbacks(l, persona_slot, &decoy_callbacks);\n'
     '    tcp_ext_arg_set(l, persona_slot, (void *)((uintptr_t)L_PERSONA_LINUX << TAG_PERSONA_SHIFT));\n    if (who) {', False),
    ('un señuelo atiende su puerto en todas las direcciones, no solo en la suya',
     'err_t e = l ? tcp_bind(l, &ip, port) : ERR_MEM;', 'err_t e = l ? tcp_bind(l, IP_ANY_TYPE, port) : ERR_MEM;', False),
    ('lo que sale con la direccion de un señuelo lleva el TTL de la pila, no el de su perfil',
     'if (decoy_who[i] && IPH_TTL(ip) == IP_DEFAULT_TTL && ip4_addr_eq(&ip->src, netif_ip4_addr(&decoy_if[i]))) {',
     'if (0 && decoy_who[i] && IPH_TTL(ip) == IP_DEFAULT_TTL && ip4_addr_eq(&ip->src, netif_ip4_addr(&decoy_if[i]))) {', False),
    ('nadie contesta ARP por la direccion de un señuelo',
     'if (decoy_who[i] && ip4_addr_eq(&asked, netif_ip4_addr(&decoy_if[i]))) return ethernet_input(p, &decoy_if[i]);',
     'if (0 && decoy_who[i] && ip4_addr_eq(&asked, netif_ip4_addr(&decoy_if[i]))) return ethernet_input(p, &decoy_if[i]);', False),
]


def scratch():
    """Dónde copiar el árbol: al lado, para que la copia no ocupe (reflink) donde el disco lo permite."""
    try:
        return tempfile.mkdtemp(prefix='clementina-mut-', dir=os.path.dirname(board.ROOT))
    except OSError:
        return tempfile.mkdtemp(prefix='clementina-mut-')


def one(n):
    """Planta el defecto n. Devuelve 'detectado', 'no detectado', o por qué no se pudo plantar."""
    what, old, new, _ = MUTANTS[n - 1]
    tmp = scratch()
    tree = os.path.join(tmp, 'arbol')
    try:
        subprocess.run(['cp', '-a', '--reflink=auto', board.ROOT, tree], check=True)
        path = os.path.join(tree, SOURCE)
        with open(path, encoding='utf-8') as f:
            source = f.read()
        if source.count(old) != 1:
            return 'no se pudo plantar: su texto aparece %d veces en %s' % (source.count(old), SOURCE)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(source.replace(old, new))
        env = dict(os.environ, SOTOS_ARCH=board.ARCH)
        env.pop('SOTOS_BUILD', None)                 # la imagen es la de la copia
        env.pop('SOTOS_OMITTED', None)               # lo que omita esa corrida no es de esta prueba
        build = subprocess.run(['make', '-s', '-C', tree, 'ARCH=' + board.ARCH, 'all'], capture_output=True, text=True, env=env)
        if build.returncode != 0:
            return 'no compila: ' + build.stderr[-300:]
        run = subprocess.run([sys.executable, os.path.join(tree, 'tests', 'net_persona_qemu.py')], capture_output=True, text=True, env=env, timeout=900)
        return 'detectado' if run.returncode != 0 and '  FALLA ' in run.stdout else 'no detectado'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    chosen = [int(a) for a in sys.argv[1:]] or list(range(1, len(MUTANTS) + 1))
    runnable = [n for n in chosen if board.has_dave() or not MUTANTS[n - 1][3]]
    for n in chosen:
        if n not in runnable:
            board.omitted('defecto %d de net_stack.c: %s' % (n, MUTANTS[n - 1][0]), 'solo se nota con el slot 4, que esta placa no tiene')
    with ThreadPoolExecutor(2) as pool:              # dos maquinas virtuales a la vez, no mas
        results = dict(zip(runnable, pool.map(one, runnable)))
    bad = 0
    for n in runnable:
        ok = results[n] == 'detectado'
        bad += not ok
        print('  %s %2d: %s%s' % ('ok   ' if ok else 'FALLA', n, MUTANTS[n - 1][0], '' if ok else '  [%s]' % results[n]))
    print('net_stack_mutants: %d de %d defectos plantados detectados%s' % (len(runnable) - bad, len(runnable),
          '' if len(runnable) == len(chosen) else ' (%d omitidos en esta placa)' % (len(chosen) - len(runnable))))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
