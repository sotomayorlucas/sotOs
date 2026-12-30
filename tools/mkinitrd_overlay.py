#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Arma el initramfs de la nanoVM sin tocar el de referencia.

Linux acepta un initramfs formado por varios archivos cpio (comprimidos o no)
uno a continuación del otro, y los desempaqueta en orden. Este programa copia
el rootfs de referencia de libvmm tal cual y le agrega al final un segundo
archivo cpio `newc`, comprimido con gzip, con los archivos propios de sotHyper.
Así no hace falta ser root para recrear los nodos de dispositivo del original,
y el archivo pinneado en third_party/_cache queda intacto.

El resultado es reproducible: dueño 0:0, mtime 0, orden de los argumentos.

uso: mkinitrd_overlay.py <rootfs.cpio.gz> <salida> <ruta-en-invitado>=<archivo>:<modo-octal>...
"""
import gzip
import io
import sys

# El DTB del invitado declara el initrd en [0x4d000000, 0x4e000000).
INITRD_WINDOW = 0x1000000


def entry(ino, name, mode, data):
    name_bytes = name.encode() + b'\0'
    fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0)
    header = b'070701' + b''.join(b'%08X' % f for f in fields)
    out = header + name_bytes
    out += b'\0' * (-len(out) % 4)
    out += data
    out += b'\0' * (-len(out) % 4)
    return out


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    base, out_path = sys.argv[1], sys.argv[2]
    archive = b''
    for ino, spec in enumerate(sys.argv[3:], start=1):
        guest_path, rest = spec.split('=', 1)
        host_path, mode = rest.rsplit(':', 1)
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
