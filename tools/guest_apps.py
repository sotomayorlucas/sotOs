#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Saca de los paquetes de Alpine lo que hace falta para correr unos pocos programas en la nanoVM.

El rootfs de referencia de libvmm usa glibc y los programas de Alpine usan musl:
conviven porque cada uno nombra a su propio cargador. Acá se arma /opt/alpine con
el ejecutable y las bibliotecas de cada programa (siguiendo lo que cada ELF dice
que necesita, y nada más), el cargador de musl en /lib y el archivo que le dice
dónde buscar.

No confía en los paquetes para elegir dónde se escribe: de cada uno toma archivos
comunes por su nombre exacto, y los deja en un directorio nuevo con el nombre que
decide este programa. El sha256 de cada paquete ya lo comprobó fetch.sh.

uso: guest_apps.py <directorio-de-salida> <paquete.apk>...
Escribe <salida>/.list con los argumentos para tools/mkinitrd_overlay.py.
"""
import os
import shutil
import struct
import sys
import tarfile

# Dos con ventana desde v0.9 (una terminal y un visor). Desde v1.4, para usar desde esa terminal: un
# editor, diagnóstico y red.
PROGRAMS = ('havoc', 'swayimg', 'nano', 'htop', 'lsof', 'ip', 'ss')
BIN_DIRS = ('usr/bin/', 'bin/', 'sbin/', 'usr/sbin/')
# Lo que nano y htop necesitan saber de la terminal donde corren (havoc se anuncia como xterm).
TERMINFO = ('etc/terminfo/x/xterm', 'etc/terminfo/x/xterm-256color', 'etc/terminfo/l/linux', 'etc/terminfo/v/vt100')
LOADER = 'ld-musl-aarch64.so.1'
LIBC = 'libc.musl-aarch64.so.1'         # el nombre con que las bibliotecas piden la libc: es el cargador
PICTURE = 'usr/share/icons/hicolor/256x256/apps/swayimg.png'
PREFIX = 'opt/alpine/'


def needed(data):
    """Las bibliotecas que un ELF64 pide (DT_NEEDED), en su orden."""
    if data[:4] != b'\x7fELF':
        raise SystemExit('guest_apps: eso no es un ELF')
    phoff, = struct.unpack_from('<Q', data, 32)
    count, = struct.unpack_from('<H', data, 56)
    segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + 56 * i) for i in range(count)]

    def offset(vaddr):
        return next(s[2] + vaddr - s[3] for s in segments if s[0] == 1 and s[3] <= vaddr < s[3] + s[5])

    dynamic = next((s for s in segments if s[0] == 2), None)
    if not dynamic:
        return []
    entries = [struct.unpack_from('<QQ', data, dynamic[2] + 16 * i) for i in range(dynamic[5] // 16)]
    strings = offset(next(v for tag, v in entries if tag == 5))
    return [data[strings + v:data.index(b'\0', strings + v)].decode() for tag, v in entries if tag == 1]


def index(packages):
    """nombre dentro del paquete -> bytes, de los archivos comunes; y los enlaces simbólicos resueltos."""
    files, links = {}, {}
    for path in packages:
        with tarfile.open(path, 'r:gz', ignore_zeros=True) as t:
            for m in t:
                if m.isfile():
                    files[m.name] = t.extractfile(m).read()
                elif m.issym():
                    links[m.name] = os.path.normpath(os.path.join(os.path.dirname(m.name), m.linkname))
    for name, target in links.items():
        if target in files:
            files.setdefault(name, files[target])
    return files


def library(files, name):
    if name == LIBC:
        name = LOADER
    for directory in ('usr/lib/', 'lib/'):
        if directory + name in files:
            return files[directory + name]
    raise SystemExit('guest_apps: ningun paquete trae %s: falta en pins.lock' % name)


def main():
    out, packages = sys.argv[1], sys.argv[2:]
    files = index(packages)
    chosen, pending = {}, []
    for program in PROGRAMS:
        found = next((d + program for d in BIN_DIRS if d + program in files), None)
        if not found:
            raise SystemExit('guest_apps: falta el paquete de %s: correr third_party/fetch.sh' % program)
        chosen[PREFIX + 'bin/' + program] = files[found]
        pending += needed(files[found])
    for entry in TERMINFO:
        if entry not in files:
            raise SystemExit('guest_apps: falta %s (ncurses-terminfo-base): correr third_party/fetch.sh' % entry)
        chosen[entry] = files[entry]
    while pending:
        name = pending.pop()
        if name == LIBC or PREFIX + 'lib/' + name in chosen:
            continue
        chosen[PREFIX + 'lib/' + name] = library(files, name)
        pending += needed(chosen[PREFIX + 'lib/' + name])
    chosen['lib/' + LOADER] = library(files, LOADER)
    chosen[PREFIX + 'lib/' + LIBC] = chosen['lib/' + LOADER]
    chosen['etc/ld-musl-aarch64.path'] = b'/opt/alpine/lib\n'
    chosen[PREFIX + 'share/muestra.png'] = files[PICTURE]
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    arguments = []
    for i, (name, data) in enumerate(sorted(chosen.items())):
        local = os.path.join(out, '%03d' % i)
        with open(local, 'wb') as f:
            f.write(data)
        arguments.append('%s=%s:%s' % (name, local, '644' if name.endswith(('.png', '.path')) or name.startswith('etc/terminfo/') else '755'))
    with open(os.path.join(out, '.list'), 'w', encoding='utf-8') as f:
        f.write(' '.join(arguments) + '\n')
    print('guest_apps: %d archivos, %d KiB' % (len(chosen), sum(map(len, chosen.values())) // 1024))
    return 0


if __name__ == '__main__':
    sys.exit(main())
