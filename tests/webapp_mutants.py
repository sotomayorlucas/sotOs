#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en sotWeb (v1.5).

tests/webapp_qemu.py dice que comprueba, por la red, que el panel del operador está cerrado hasta
que se pide el token, que sin token no entrega ni hace nada, que solo hace lo de su lista, que lo
que hace queda anotado y que su cupo es suyo. Esto comprueba que es cierto: planta un defecto por
vez en una copia del árbol, arma la imagen con esa copia y corre la prueba contra ella. Tiene que
fallar. Un defecto que la prueba no ve es una falla de la prueba.

Cada defecto es un cambio de texto en un archivo: si el texto ya no está tal cual (porque el
archivo cambió), se avisa y es una falla, para que la lista no se pudra.

Tarda: dos arranques de QEMU por defecto, de a dos defectos a la vez. Por eso corre con
`make test-mutants` y no con `make test`.

Uso: webapp_mutants.py [numero ...]
"""
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

WEB, SHELL, LANE, FS = 'userland/sotweb/sot_web.c', 'userland/sotsh/main.c', 'drivers/net_stack/web_lane.c', 'core/sotfs/sotfs_pd.c'

# (qué defecto es, en qué archivo, lo que dice, lo que pasa a decir)
MUTANTS = [
    ('cualquier token de 24 letras vale', WEB, '    return diff == 0;', '    (void)diff;\n    return true;'),
    ('el token se compara solo por su comienzo', WEB, '    for (unsigned i = 0; i < sizeof hash; i++) {\n        diff |=',
     '    for (unsigned i = 0; i < 1; i++) {\n        diff |='),
    ('las acciones no piden token', WEB, '        if (!token_ok(q, &st)) {', '        if (q->method == WEB_GET && !token_ok(q, &st)) {'),
    ('el panel se abre solo: la consola pide el token sin que el operador lo haya pedido', SHELL,
     'void notified(microkit_channel ch)\n{\n    if ((int)ch == term_ch) {',
     'void notified(microkit_channel ch)\n{\n    if (have_web && !web_mine.token_ready && !waiting) ask("fs", SOT_CTL_FS_WEBTOKEN, 0, 0);\n    if ((int)ch == term_ch) {'),
    ('el token sale tambien por el serie de depuracion', SHELL, '    mc_sha256(web_token, SOT_WEB_TOKEN_CHARS, web_mine.token_hash);',
     '    mc_sha256(web_token, SOT_WEB_TOKEN_CHARS, web_mine.token_hash);\n    sddf_dprintf("sotsh: token %s\\n", web_token);'),
    ('el token no cambia de un arranque a otro', FS, '    mc_sha256_update(&h, mounts, sizeof mounts);\n    mc_sha256_final(&h, out);\n    for (unsigned i = 0; i < SOT_WEB_TOKEN_CHARS; i++) {',
     '    (void)mounts;\n    mc_sha256_final(&h, out);\n    for (unsigned i = 0; i < SOT_WEB_TOKEN_CHARS; i++) {'),
    ('`web off` no cierra nada', SHELL, '        web_mine.token_ready = 0;\n        web_publish();', '        web_publish();'),
    ('los intentos sin token no se le avisan al operador', WEB, '    if (denied == 1 || denied % DENIED_EVERY == 0) {', '    if (0) {'),
    ('lo que el panel pide no queda en sotTrace', SHELL,
     '        orch_trace_arg(ok ? SOT_MEV_WEB_ACTION : SOT_MEV_WEB_REFUSED, slot, q.action, q.arg);', '        (void)slot;'),
    ('la consola hace lo que el panel pida sobre un slot que no existe', SHELL,
     "    bool has_slot = q->slot < 10 && orch_peer(slot) != NULL;", '    bool has_slot = true;'),
    ('un pedido que la consola rechaza figura como hecho', SHELL,
     '        web_mine.done_status = ok ? SOT_WEB_DONE_OK : SOT_WEB_DONE_REFUSED;', '        web_mine.done_status = SOT_WEB_DONE_OK;'),
    ('atenuar desde el panel abre en vez de cerrar', SHELL,
     '        strcat(cmd, q->arg == SOT_WEB_ATT_RW ? " rw" : q->arg == SOT_WEB_ATT_RO ? " ro" : " none");', '        strcat(cmd, " rw");'),
    ('el puerto del panel atiende en todas las direcciones, tambien en las de los señuelos', LANE,
     '    e = l ? tcp_bind(l, &ip, L_WEB_PORT) : ERR_MEM;', '    e = l ? tcp_bind(l, IP_ANY_TYPE, L_WEB_PORT) : ERR_MEM;'),
    ('una conexion que no pide nada se queda con su lugar para siempre', LANE,
     '        if (c->pcb && ++c->quiet > WEB_QUIET_TICKS) {', '        if (0 && c->pcb && ++c->quiet > WEB_QUIET_TICKS) {'),
    ('los primeros bytes de un mensaje ajeno van al panel como texto, no como hexadecimal', WEB,
     '        put_hex(&o, r->ev.head, r->ev.len < sizeof r->ev.head ? r->ev.len : (uint32_t)sizeof r->ev.head);',
     '        put_n(&o, (const char *)r->ev.head, r->ev.len < sizeof r->ev.head ? r->ev.len : (uint32_t)sizeof r->ev.head);'),
    ('las respuestas salen sin politica de contenido', WEB, '''    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\\r\\n";''', '    "";'),
    ('el paquete forense se corta antes de la firma', WEB, '    bundle_bytes = used - (uint32_t)sizeof end;', '    bundle_bytes = used / 2;'),
    ('el panel muestra siempre rw, este como este el slot', WEB, '    switch (mask & 3u) {', '    switch (3u) {'),
]


def scratch():
    try:
        return tempfile.mkdtemp(prefix='clementina-mut-', dir=os.path.dirname(board.ROOT))
    except OSError:
        return tempfile.mkdtemp(prefix='clementina-mut-')


def one(n):
    """Planta el defecto n. Devuelve 'detectado', 'no detectado', o por qué no se pudo plantar."""
    what, source_path, old, new = MUTANTS[n - 1]
    tmp = scratch()
    tree = os.path.join(tmp, 'arbol')
    try:
        subprocess.run(['cp', '-a', '--reflink=auto', board.ROOT, tree], check=True)
        path = os.path.join(tree, source_path)
        with open(path, encoding='utf-8') as f:
            source = f.read()
        if source.count(old) != 1:
            return 'no se pudo plantar: su texto aparece %d veces en %s' % (source.count(old), source_path)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(source.replace(old, new))
        env = dict(os.environ, SOTOS_ARCH=board.ARCH)
        env.pop('SOTOS_BUILD', None)                 # la imagen es la de la copia
        env.pop('SOTOS_OMITTED', None)
        build = subprocess.run(['make', '-s', '-C', tree, 'ARCH=' + board.ARCH, 'all'], capture_output=True, text=True, env=env)
        if build.returncode != 0:
            return 'no compila: ' + build.stderr[-300:]
        run = subprocess.run([sys.executable, os.path.join(tree, 'tests', 'webapp_qemu.py')], capture_output=True, text=True, env=env, timeout=1200)
        return 'detectado' if run.returncode != 0 and '  FALLA ' in run.stdout else 'no detectado'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    chosen = [int(a) for a in sys.argv[1:]] or list(range(1, len(MUTANTS) + 1))
    with ThreadPoolExecutor(2) as pool:              # dos maquinas virtuales a la vez, no mas
        results = dict(zip(chosen, pool.map(one, chosen)))
    bad = 0
    for n in chosen:
        ok = results[n] == 'detectado'
        bad += not ok
        print('  %s %2d: %s%s' % ('ok   ' if ok else 'FALLA', n, MUTANTS[n - 1][0], '' if ok else '  [%s]' % results[n]))
    print('webapp_mutants: %d de %d defectos plantados detectados' % (len(chosen) - bad, len(chosen)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
