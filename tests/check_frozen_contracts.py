#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Los contratos públicos de sotOs 1.0 no cambian sin que alguien lo decida.

Dos cosas están congeladas desde v1.0 (docs/COMPATIBILITY.md):

1. Los `sot/*.h`: cómo se ven, byte a byte, los registros que cruzan de un PD a
   otro, y cuánto vale cada constante. No se miran los textos de las cabeceras
   sino lo que resulta de compilarlas: de cada estructura, su tamaño y el lugar y
   el tamaño de cada campo; de cada enumeración y cada `#define` numérico, su
   valor. Lo calculan los compiladores de las dos arquitecturas y el del host, y
   los tres tienen que dar lo mismo que core/ipc_contracts/contracts-1.0.txt.

2. El formato en disco de sotDB: la base que escribe el motor con una historia
   fija tiene que ser, byte a byte, la de siempre (core/sotdb/format-1.0.txt).
   Que ese formato se pueda leer sin el motor lo prueba sotdb_image_check.py.

Agregar algo nuevo al final de un contrato está permitido en una versión 1.x, y
se anota con --update, que solo acepta agregados. Cambiar o sacar algo de lo que
hay pide una versión 2, y editar el archivo a mano.

La comprobación se prueba contra cabeceras cambiadas a propósito.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

ROOT = board.ROOT
INCLUDE = os.path.join(ROOT, 'core', 'ipc_contracts', 'include')
GOLDEN = os.path.join(ROOT, 'core', 'ipc_contracts', 'contracts-1.0.txt')
DISK_GOLDEN = os.path.join(ROOT, 'core', 'sotdb', 'format-1.0.txt')
CACHE = os.path.join(ROOT, 'third_party', '_cache')
COMPILERS = (('aarch64', 'aarch64-none-elf-gcc'), ('riscv64', 'riscv-none-elf-gcc'), ('host', 'gcc'))
FLAGS = {'aarch64': [], 'riscv64': ['-march=rv64gc', '-mabi=lp64d', '-mcmodel=medany'], 'host': []}


def compiler(name):
    if name == 'gcc':
        return shutil.which('gcc') or shutil.which('cc')
    for top in sorted(os.listdir(CACHE)):
        path = os.path.join(CACHE, top, 'bin', name)
        if os.path.exists(path):
            return path
    return None


def strip_comments(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*', ' ', text, flags=re.S)


def declared(text):
    """([(estructura, [campos])], [constantes], [textos]) de una cabecera."""
    text = strip_comments(text).replace('\\\n', ' ')
    structs = []
    for body, name in re.findall(r'typedef struct\s*\w*\s*\{([^{}]*)\}\s*(?:__attribute__\(\([^)]*\)+\)\s*)?(\w+)\s*;', text):
        fields = []
        for declaration in body.split(';'):
            for piece in declaration.split(','):
                m = re.search(r'(\w+)\s*(?:\[[^\]]*\]\s*)*$', piece.strip())
                if m:                           # un arreglo sin largo no tiene tamaño: se mira el de un elemento
                    fields.append((m.group(1), '[0]' if re.search(r'\[\s*\]\s*$', piece) else ''))
        structs.append((name, fields))
    numbers = [m for body in re.findall(r'enum\s*\w*\s*\{([^{}]*)\}', text) for m in re.findall(r'(?:^|,)\s*(\w+)', body)]
    texts = []
    for name, value in re.findall(r'^[ \t]*#define[ \t]+(\w+)[ \t]+(\S[^\n]*)$', text, flags=re.M):
        (texts if value.strip().startswith('"') else numbers).append(name)
    return structs, numbers, texts


def program(include):
    """Un .c que, compilado a ensamblador, dice cuánto vale cada cosa declarada en sot/*.h."""
    out, body = [], []
    for header in sorted(os.listdir(os.path.join(include, 'sot'))):
        out.append('#include <sot/%s>' % header)
        with open(os.path.join(include, 'sot', header), encoding='utf-8') as f:
            structs, numbers, texts = declared(f.read())
        say = lambda label, value: body.append('    SAY("%s %s", %s);' % (header, label, value))
        for name, fields in structs:
            say('struct %s size' % name, 'sizeof(%s)' % name)
            for field, element in fields:
                say('struct %s .%s at' % (name, field), 'offsetof(%s, %s)' % (name, field))
                say('struct %s .%s size' % (name, field), 'sizeof(((%s *)0)->%s%s)' % (name, field, element))
        for name in numbers:
            say('const %s' % name, '(unsigned long long)(%s)' % name)
        for name in texts:
            body.append('    SAY("%s text %s size", sizeof %s);' % (header, name, name))
    return ('#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n' + '\n'.join(out)
            + '\n#define SAY(label, value) __asm__ volatile("\\n.ascii \\"@@ " label " %0\\"" : : "i"(value))\nvoid values(void)\n{\n'
            + '\n'.join(body) + '\n}\n')


def values(arch, cc, include):
    """Los renglones 'cabecera qué valor' que da ese compilador, en su orden."""
    with tempfile.TemporaryDirectory() as tmp:
        source = os.path.join(tmp, 'values.c')
        with open(source, 'w', encoding='utf-8') as f:
            f.write(program(include))
        done = subprocess.run([cc, '-std=gnu11', '-O1', '-ffreestanding', '-w', *FLAGS[arch], '-I', include, '-S', '-o', '-', source],
                              capture_output=True, text=True)
    if done.returncode != 0:
        return ['no compila: ' + done.stderr[:300]]
    # Cada ensamblador escribe un inmediato a su manera: 24, #24 o $24.
    return [re.sub(r' [#$]?(-?\d+)$', r' \1', line) for line in re.findall(r'"@@ ([^"]*)"', done.stdout)]


def differences(golden, now):
    """(lo que cambió o falta, lo que es nuevo) de `now` respecto de lo congelado."""
    split = lambda lines: {line.rsplit(' ', 1)[0]: line.rsplit(' ', 1)[1] for line in lines if ' ' in line}
    old, new = split(golden), split(now)
    broken = ['%s: era %s y ahora %s' % (k, v, new.get(k, 'no esta')) for k, v in old.items() if new.get(k) != v]
    return broken, [k for k in new if k not in old]


def disk_format():
    """Lo que identifica el formato en disco: la base con historia que arma store_test."""
    with tempfile.TemporaryDirectory() as tmp:
        zone = os.path.join(tmp, 'zone')
        subprocess.run([os.path.join(board.BUILD, 'host', 'store_test'), '--dump', zone], check=True, capture_output=True)
        with open(zone, 'rb') as f:
            data = f.read()
    return ['bytes %d' % len(data), 'sha256 ' + hashlib.sha256(data).hexdigest()]


def read_golden(path):
    with open(path, encoding='utf-8') as f:
        return [line.rstrip('\n') for line in f if line.strip() and not line.startswith('#')]


def planted(golden, arch, cc):
    """Cabeceras con un cambio cada una: todas se tienen que notar."""
    cases = [('stream.h', 'uint32_t len;', 'uint64_t len;'), ('stream.h', 'uint32_t epoch;', ''), ('ctl.h', 'SOT_CTL_PING = 1', 'SOT_CTL_PING = 21'),
             ('evidence.h', 'uint32_t reply_len;', 'uint32_t reply_size;'), ('image.h', '#define SOT_IMAGE_CHUNK 1024u', '#define SOT_IMAGE_CHUNK 512u'),
             ('export.h', '"sotos/evidence/v1"', '"sotos/evidence/v10"')]
    caught = 0
    for header, old, new in cases:
        with tempfile.TemporaryDirectory() as tmp:
            include = os.path.join(tmp, 'include')
            shutil.copytree(INCLUDE, include)
            path = os.path.join(include, 'sot', header)
            with open(path, encoding='utf-8') as f:
                text = f.read()
            if old not in text:
                print('  FALLA el defecto plantado %r ya no se puede plantar en %s' % (old, header))
                continue
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text.replace(old, new, 1))
            caught += bool(differences(golden, values(arch, cc, include))[0])
    return caught, len(cases)


def main():
    ok = True

    def check(name, cond, detail=''):
        nonlocal ok
        ok &= bool(cond)
        print(('  ok   ' if cond else '  FALLA ') + name + (('  [' + str(detail) + ']') if detail and not cond else ''))

    found = [(arch, compiler(name)) for arch, name in COMPILERS]
    missing = [arch for arch, cc in found if not cc]
    check('estan los compiladores de las dos arquitecturas y el del host', not missing, missing)
    found = [(arch, cc) for arch, cc in found if cc]
    results = {arch: values(arch, cc, INCLUDE) for arch, cc in found}
    if '--update' in sys.argv:
        first = results[found[0][0]]
        if missing or any(lines != first or len(lines) < 300 for lines in results.values()):
            print('check_frozen_contracts: los tres compiladores no dan lo mismo: %s' % [lines[:2] for lines in results.values()])
            return 1
        broken = differences(read_golden(GOLDEN), first)[0] if os.path.exists(GOLDEN) else []
        if broken:
            print('check_frozen_contracts: eso no es un agregado:\n  ' + '\n  '.join(broken))
            return 1
        with open(GOLDEN, 'w', encoding='utf-8') as f:
            f.write('# Los contratos públicos sot/*.h de sotOs 1.0, como los ve un compilador (tests/check_frozen_contracts.py).\n'
                    '# Se agrega con --update. Cambiar un renglón que ya está es romper la compatibilidad de la serie 1.\n' + '\n'.join(first) + '\n')
        if not os.path.exists(DISK_GOLDEN):
            with open(DISK_GOLDEN, 'w', encoding='utf-8') as f:
                f.write('# El formato en disco de sotDB en sotOs 1.0: la zona que resulta de la historia fija de\n'
                        '# `store_test --dump` (tests/check_frozen_contracts.py). Si cambia, cambió el formato.\n' + '\n'.join(disk_format()) + '\n')
        print('check_frozen_contracts: anotado')
        return 0

    golden = read_golden(GOLDEN)
    for arch, lines in results.items():
        broken, extra = differences(golden, lines)
        check('%s: los %d valores congelados de sot/*.h son los de 1.0' % (arch, len(golden)), not broken and len(golden) > 300, broken[:5])
        check('%s: y no hay ninguno sin anotar (--update)' % arch, not extra, extra[:5])
    check('el formato en disco de sotDB es el de 1.0, byte a byte', disk_format() == read_golden(DISK_GOLDEN), disk_format())
    caught, total = planted(golden, *found[0])
    check('la comprobacion detecta sus %d defectos plantados' % total, caught == total, caught)
    print('check_frozen_contracts: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
