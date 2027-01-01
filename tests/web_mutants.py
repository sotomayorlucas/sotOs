#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en lo que sotWeb acepta de la red (v1.5).

tests/host/web_http_test.c dice que comprueba las reglas de userland/sotweb/web_http.h. Esto
comprueba que es cierto: a una copia de web_http.c le planta un defecto por vez, arma la prueba con
la copia y exige que falle. Un defecto que la prueba no ve es una falla de la prueba.

Uso: web_mutants.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

SOURCE = 'userland/sotweb/web_http.c'

# (lo que dice, lo que pasa a decir, qué defecto es)
MUTANTS = [
    ("        if (b[i] == '\\n') return -2;\n", '', 'un LF solo vale como parte de una linea'),
    ("                if ((line[i] < 0x20 && line[i] != '\\t') || line[i] == 0x7f) return -400;", '                (void)i;',
     'un control en el valor de una cabecera pasa'),
    ("            } else if (name_is(line, colon, \"transfer-encoding\")) {\n                return -400;\n", '',
     'Transfer-Encoding no se rechaza: dos maneras de decir donde termina el pedido'),
    ('                if (body < 0 || ++lengths > 1) return -400;', '                if (body < 0) return -400;', 'Content-Length repetida: vale la ultima'),
    ("    if (n == 0 || n > 9 || (n > 1 && v[0] == '0')) return -1;", '    if (n == 0 || n > 9) return -1;', 'Content-Length con ceros a la izquierda'),
    ('    if (hosts != 1) return -400;', '    if (hosts == 0) return -400;', 'Host repetida se deja pasar'),
    ('                if (++tokens > 1 || v1 == v0) return -400;', '                if (v1 == v0) return -400;', 'dos tokens en un pedido: vale el ultimo'),
    ('        if (lower(name[i]) != (uint8_t)want[i]) return false;', '        if (name[i] != (uint8_t)want[i]) return false;',
     'los nombres de cabecera distinguen mayusculas: TRANSFER-ENCODING pasa'),
    ('    if (body > (int64_t)WEB_BODY_MAX) return -413;', '', 'no hay limite para el cuerpo'),
    ("            if (colon == 0 || colon >= len || line[colon] != ':') return -400;", "            if (colon >= len || line[colon] != ':') return -400;",
     'un nombre de cabecera vacio pasa'),
    ('            if (query >= WEB_QUERY_MAX) return 414;', '            if (query > WEB_QUERY_MAX) return 414;', 'una consulta de un byte mas que el limite'),
    ('        if (c <= 0x20 || c >= 0x7f) return 400;', '        if (c < 0x20) return 400;', 'el destino admite espacios raros y bytes fuera de ASCII'),
    ('            if (path >= WEB_PATH_MAX) return 414;', '            if (path > WEB_PATH_MAX) return 414;', 'una ruta de un byte mas que el limite: escribe fuera de su lugar'),
    ('        if (b[at + 1 + i] != (uint8_t)version[i]) return 505;', '        if (i < 5 && b[at + 1 + i] != (uint8_t)version[i]) return 505;',
     'cualquier version que empiece con HTTP/ pasa'),
    ('    if (body > 0 && req->method == WEB_GET) return -400;', '', 'un GET con cuerpo se acepta'),
    ('        if (end < 0) return n >= WEB_HEAD_MAX ? -431 : 0;', '        if (end < 0) return 0;', 'cabeceras que no terminan nunca: se sigue esperando'),
    ('    if (n - at < (uint32_t)body) return 0;', '', 'se acepta un pedido al que le falta cuerpo'),
    ('            if (found) return -1;\n', '', 'una clave repetida en una accion: vale la ultima'),
    ("            if (!((b[at] >= 'a' && b[at] <= 'z') || (b[at] >= '0' && b[at] <= '9'))) return -1;\n", '',
     'los valores de una accion admiten cualquier byte'),
    ("        if (where[0] < '0' || where[0] > '9' || where[1]) return false;", "        if (where[0] < '0' || where[0] > '9') return false;",
     'el slot 10 se toma por el 1'),
    ('    if (!strcmp(what, "perfil") && !has_slot && has_arg) {', '    if (!strcmp(what, "perfil") && has_arg) {', 'cambiar el perfil acepta un slot que no significa nada'),
    ('        else if (!strcmp(how, "none")) *arg = SOT_WEB_ATT_NONE;\n        else return false;', '        else *arg = SOT_WEB_ATT_RW;',
     'una atenuacion que no se entiende se toma como rw: abre en vez de rechazar'),
    ('        if (at < n && ++at == n) return -1;', '        if (at < n) at++;', 'un & al final de una accion se deja pasar'),
]


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-web-')
    arch = [] if board.ARCH == board.DEFAULT_ARCH else ['ARCH=' + board.ARCH]
    missed = []
    try:
        with open(os.path.join(board.ROOT, SOURCE), encoding='utf-8') as f:
            source = f.read()
        for n, (old, new, what) in enumerate(MUTANTS, 1):
            if source.count(old) != 1:
                print('FALLA: el defecto %d no se puede plantar: su texto aparece %d veces en %s' % (n, source.count(old), SOURCE))
                return 1
            copy = os.path.join(tmp, 'web_http.c')
            with open(copy, 'w', encoding='utf-8') as f:
                f.write(source.replace(old, new))
            binary = os.path.join(tmp, 'web_http_test_%d' % n)
            build = subprocess.run(['make', '-s', '-C', board.ROOT] + arch + ['WEB_HTTP_C=' + copy, 'WEB_HTTP_TEST=' + binary, binary], capture_output=True, text=True)
            if build.returncode != 0:
                print('FALLA: el defecto %d no compila\n%s' % (n, build.stderr[-600:]))
                return 1
            caught = subprocess.run([binary], capture_output=True, text=True).returncode != 0
            print('  %s %2d: %s' % ('ok   ' if caught else 'FALLA', n, what))
            if not caught:
                missed.append(n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('web_mutants: %d de %d defectos plantados detectados' % (len(MUTANTS) - len(missed), len(MUTANTS)))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
