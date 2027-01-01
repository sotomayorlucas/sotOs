#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Arma el initramfs de la nanoVM sin tocar el de referencia.

Linux acepta un initramfs formado por varios archivos cpio (comprimidos o no)
uno a continuación del otro, y los desempaqueta en orden. Este programa copia
el rootfs de referencia de libvmm tal cual y le agrega al final un segundo
archivo cpio `newc`, comprimido con gzip, con los archivos propios de sotHyper.
Así no hace falta ser root para recrear los nodos de dispositivo del original,
y el archivo pinneado en third_party/_cache queda intacto.

Los directorios que falten en el de referencia los crea este: el kernel no lo
hace solo. Los que ya están no se nombran, para no cambiarles los permisos.

El resultado es reproducible: dueño 0:0, mtime 0, orden de los argumentos.

uso: mkinitrd_overlay.py <rootfs.cpio.gz> <salida> <ruta-en-invitado>=<archivo>:<modo-octal>...
"""
import gzip
import io
import sys

# El DTB del invitado declara el initrd en [0x4d000000, 0x4f000000): 32 MiB desde v1.4 (eran 16), hasta
# donde está el propio DTB (VM_DTB_ADDR de vm_layout.h).
INITRD_WINDOW = 0x2000000


def entry(ino, name, mode, data):
    name_bytes = name.encode() + b'\0'
    fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0)
    header = b'070701' + b''.join(b'%08X' % f for f in fields)
    out = header + name_bytes
    out += b'\0' * (-len(out) % 4)
    out += data
    out += b'\0' * (-len(out) % 4)
    return out


def directories(base):
    """Los directorios que trae un cpio newc comprimido."""
    found, at = set(), 0
    data = gzip.decompress(base)
    while data[at:at + 6] == b'070701':
        field = [int(data[at + 6 + 8 * i:at + 14 + 8 * i], 16) for i in range(13)]
        mode, size, name_size = field[1], field[6], field[11]
        name = data[at + 110:at + 110 + name_size - 1].decode()
        if name == 'TRAILER!!!':
            break
        if mode & 0o170000 == 0o040000:
            found.add(name.lstrip('./'))
        at = (at + 110 + name_size + 3 & ~3) + size + 3 & ~3
    return found


def parents(path):
    """'a/b/c' -> ['a', 'a/b']"""
    parts = path.split('/')[:-1]
    return ['/'.join(parts[:i + 1]) for i in range(len(parts))]


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    base, out_path = sys.argv[1], sys.argv[2]
    archive, ino = b'', 0
    with open(base, 'rb') as f:
        known = directories(f.read())
    for spec in sys.argv[3:]:
        guest_path, rest = spec.split('=', 1)
        host_path, mode = rest.rsplit(':', 1)
        for directory in parents(guest_path.lstrip('/')):
            if directory not in known:
                known.add(directory)
                ino += 1
                archive += entry(ino, directory, 0o040755, b'')
        ino += 1
        with open(host_path, 'rb') as f:
            archive += entry(ino, guest_path.lstrip('/'), 0o100000 | int(mode, 8), f.read())
    archive += entry(0, 'TRAILER!!!', 0, b'')
    archive += b'\0' * (-len(archive) % 512)
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode='wb', mtime=0) as z:
        z.write(archive)
    with open(base, 'rb') as f:
        image = f.read() + packed.getvalue()
    if len(image) > INITRD_WINDOW:
        print('mkinitrd_overlay: el initramfs (%d bytes) no entra en la ventana del DTB' % len(image))
        return 1
    with open(out_path, 'wb') as f:
        f.write(image)
    return 0


if __name__ == '__main__':
    sys.exit(main())
