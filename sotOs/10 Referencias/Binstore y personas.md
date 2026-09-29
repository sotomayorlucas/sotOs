---
tipo: referencia
area: referencia
tags: [referencia, binstore, personas]
estado: completo
---

# Binstore y personas

## El binstore

La región `[28 MiB, 116 MiB)` de `sotfs.img` guarda **binarios** (`.exe` de daVE, binarios Linux por persona, `.macho`, blobs como `python312.zip` y `doom1.wad`), con un header de entradas `(nombre, offset, size)`.

- `scripts/build-binstore.sh` lo hornea.
- `backends_binstore.c` (read-only) y `backends_rwbinstore.c` (writable) lo sirven.
- `dave list` / `linux-bins` listan el inventario por sufijo.

## Los binarios de daVE

Los `.exe` del oráculo (`ntdll_virtual.exe`, `ntdll_info.exe`, …) y los hitos (`hello_syscall.exe`, `wow32.exe`, `whoami.exe`, `antivm.exe`, `dotnet64.exe`, `hello.macho`).

## Los binarios Linux por persona

Con prefijo `<os_id>-<nombre>`: `debian-ls`, `fedora-cat`, `opensuse-leap-ss`, etc. Importados de los repos oficiales con su sha256 (procedencia), no inventados.

## Las personas

`src/test/personas/<os_id>.manifest` — el manifiesto de importación (nombre, NVRA, sha256 por archivo). `scripts/gen-persona-packages.sh` genera la lista de paquetes (`rpm -qa`/`dpkg -l`) desde ahí. Ver [[02 Arquitectura/Personas|Personas]].

## Cómo se importa una distro

`tools/persona-import.sh` trae los binarios del repo oficial y escribe el manifiesto. El proceso completo está en `docs/agregar-una-distro.md`.

Ver [[Build y tooling]], [[02 Arquitectura/Personas|Personas]].
