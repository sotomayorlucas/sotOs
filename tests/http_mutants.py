#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados en la etapa escrita a mano de HTTP (v1.3).

tests/host/http_wire_test.c dice que comprueba cada regla del subconjunto de HTTP/1.1 que deja
pasar la frontera. Esto comprueba que es cierto: a una copia de mercury/http/http_wire.c le planta
un defecto por vez (una regla que deja de valer), arma la prueba con la copia y exige que falle.
Un defecto que la prueba no ve es una falla de la prueba.

Cada defecto es un cambio de texto: si el texto ya no está tal cual, se avisa y es una falla, para
que la lista no se pudra.

Uso: http_mutants.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

SOURCE = 'mercury/http/http_wire.c'

# (qué regla deja de valer, lo que dice, lo que pasa a decir)
MUTANTS = [
    ('un mensaje de 293 bytes entra',
     'if (len > HTTP_MSG_MAX) return HTTP_WIRE_E_SIZE;', 'if (len > HTTP_MSG_MAX + 1) return HTTP_WIRE_E_SIZE;'),
    ('la delimitacion entrega un mensaje mas largo que el limite',
     '    if (head_end + body > HTTP_MSG_MAX) return MALFORMED;\n', ''),
    ('la delimitacion no mira Content-Length: el cuerpo queda para el mensaje siguiente',
     '    has_header(b, first + 2, head_end, "content-length", &body);\n', ''),
    ('un metodo que la tabla no conoce pasa por GET',
     '    return HTTP_OP_UNKNOWN;\n}\n\nuint8_t http_peek_method', '    return HTTP_OP_GET;\n}\n\nuint8_t http_peek_method'),
    ('un tabulador vale como separador despues del metodo',
     "if (at == 0 || at == eol || msg[at] != ' ') return HTTP_WIRE_E_LINE;",
     "if (at == 0 || at == eol || (msg[at] != ' ' && msg[at] != '\\t')) return HTTP_WIRE_E_LINE;"),
    ('un destino que no empieza con una barra (forma absoluta, asterisco, autoridad)',
     "if (at == target || msg[target] != '/') return HTTP_WIRE_E_TARGET;", 'if (at == target) return HTTP_WIRE_E_TARGET;'),
    ('un destino con bytes fuera de ASCII o controles',
     '    while (at < eol && is_visible(msg[at])) {\n        at++;\n    }\n    *err_at = target;',
     "    while (at < eol && msg[at] != ' ') {\n        at++;\n    }\n    *err_at = target;"),
    ('cualquier HTTP/1.x vale como version',
     'return is_word(msg + at + 1, eol - at - 1, "HTTP/1.1") ? HTTP_WIRE_OK : HTTP_WIRE_E_VERSION;',
     'return eol - at - 1 == 8 && is_word(msg + at + 1, 7, "HTTP/1.") ? HTTP_WIRE_OK : HTTP_WIRE_E_VERSION;'),
    ('una linea plegada no se distingue de una cabecera mal formada',
     '    if (is_blank(b[at])) return HTTP_WIRE_E_FOLD;\n', ''),
    ('un espacio antes de los dos puntos',
     '        if (!is_token(b[i])) return HTTP_WIRE_E_HEADER;', "        if (!is_token(b[i]) && b[i] != ' ') return HTTP_WIRE_E_HEADER;"),
    ('una cabecera sin nombre',
     'if (!split_header(b, at, eol, &h) || h.colon == at) return HTTP_WIRE_E_HEADER;',
     'if (!split_header(b, at, eol, &h)) return HTTP_WIRE_E_HEADER;'),
    ('controles, CR y LF sueltos en el valor de una cabecera',
     '        if (!is_visible(b[i]) && !is_blank(b[i])) return HTTP_WIRE_E_HEADER;\n', ''),
    ('un nombre de cabecera sin limite de largo',
     '    if (h.colon - at > HTTP_NAME_MAX) return HTTP_WIRE_E_LIMIT;\n', ''),
    ('un valor de cabecera sin limite de largo',
     '    if (h.value_end - h.value_at > HTTP_VALUE_MAX) return HTTP_WIRE_E_LIMIT;\n', ''),
    ('Host repetida',
     'if (head->has_host || h.value_at == h.value_end) return HTTP_WIRE_E_HOST;',
     'if (h.value_at == h.value_end) return HTTP_WIRE_E_HOST;'),
    ('Host vacia',
     'if (head->has_host || h.value_at == h.value_end) return HTTP_WIRE_E_HOST;',
     'if (head->has_host) return HTTP_WIRE_E_HOST;'),
    ('un pedido sin Host',
     '    if (!head.has_host) return HTTP_WIRE_E_HOST;\n', ''),
    ('Transfer-Encoding pasa',
     'is_name(b + at, h.colon - at, "transfer-encoding")', 'is_name(b + at, h.colon - at, "transfer-encodinx")'),
    ('Transfer-Encoding con Content-Length pierde su motivo propio',
     'return other_length ? HTTP_WIRE_E_TE_AND_CL : HTTP_WIRE_E_TRANSFER;', 'return HTTP_WIRE_E_TRANSFER;'),
    ('el motivo de Transfer-Encoding con Content-Length depende del orden de las cabeceras',
     'return other_length ? HTTP_WIRE_E_TE_AND_CL : HTTP_WIRE_E_TRANSFER;',
     'return head->has_length ? HTTP_WIRE_E_TE_AND_CL : HTTP_WIRE_E_TRANSFER;'),
    ('dos Content-Length',
     '        if (head->has_length) return HTTP_WIRE_E_LENGTH;\n', ''),
    ('Content-Length con ceros a la izquierda',
     'read_length(b + h.value_at, h.value_end - h.value_at, true, &head->length)',
     'read_length(b + h.value_at, h.value_end - h.value_at, false, &head->length)'),
    ('Content-Length con algo que no es una cifra',
     "        if (text[i] < '0' || text[i] > '9') return false;\n", "        if (text[i] < '+' || text[i] > '9') return false;\n"),
    ('un cuerpo mas corto que lo que dice Content-Length',
     'if (len - head->end != (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;',
     'if (len - head->end > (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;'),
    ('un cuerpo mas largo que lo que dice Content-Length',
     'if (len - head->end != (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;',
     'if (len - head->end < (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;'),
    ('un cuerpo sin Content-Length',
     'if (len - head->end != (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;',
     'if (head->has_length && len - head->end != head->length) return HTTP_WIRE_E_BODY;'),
    ('las cabeceras no se cuentan: el contrato no puede limitarlas',
     '    head->count++;\n', ''),
    ('una respuesta de otra version',
     'if (eol < 9 || !is_word(msg, 9, "HTTP/1.1 ")) return HTTP_WIRE_E_VERSION;',
     'if (eol < 9 || !is_word(msg, 7, "HTTP/1.")) return HTTP_WIRE_E_VERSION;'),
    ('una respuesta sin espacio despues del codigo',
     "    if (eol == 12 || msg[12] != ' ') return HTTP_WIRE_E_STATUS;\n", ''),
    ('controles en la razon de una respuesta',
     '        if (!is_visible(msg[i]) && !is_blank(msg[i])) return HTTP_WIRE_E_STATUS;\n', ''),
    ('el registro de una respuesta no dice si traia Content-Length',
     'record[HTTP_REC_SIZED] = head.has_length;', 'record[HTTP_REC_SIZED] = 1;'),
]


def main():
    tmp = tempfile.mkdtemp(prefix='clementina-http-')
    arch = [] if board.ARCH == board.DEFAULT_ARCH else ['ARCH=' + board.ARCH]
    corpus = os.path.join(board.BUILD, 'host', 'http_vectors.txt')
    with open(os.path.join(board.ROOT, SOURCE), encoding='utf-8') as f:
        source = f.read()
    missed = []
    try:
        for n, (what, old, new) in enumerate(MUTANTS, 1):
            if source.count(old) != 1:
                print('FALLA: el defecto %d no se puede plantar: su texto aparece %d veces en %s' % (n, source.count(old), SOURCE))
                return 1
            copy = os.path.join(tmp, 'http_wire_%d.c' % n)
            with open(copy, 'w', encoding='utf-8') as f:
                f.write(source.replace(old, new))
            binary = os.path.join(tmp, 'http_wire_test_%d' % n)
            build = subprocess.run(['make', '-s', '-C', board.ROOT] + arch + ['HTTP_WIRE_C=' + copy, 'HTTP_TEST=' + binary, binary],
                                   capture_output=True, text=True)
            if build.returncode != 0:
                print('FALLA: el defecto %d no compila\n%s' % (n, build.stderr[-600:]))
                return 1
            run = subprocess.run([binary, corpus], capture_output=True, text=True)
            caught = run.returncode != 0
            print('  %s %2d: %s' % ('ok   ' if caught else 'FALLA', n, what))
            if not caught:
                missed.append(n)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print('http_mutants: %d de %d defectos plantados detectados' % (len(MUTANTS) - len(missed), len(MUTANTS)))
    return 1 if missed else 0


if __name__ == '__main__':
    sys.exit(main())
