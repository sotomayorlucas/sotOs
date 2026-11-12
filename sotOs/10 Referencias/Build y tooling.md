---
tipo: referencia
area: referencia
tags: [referencia, build]
estado: completo
---

# Build y tooling

sotOs se construye con **just + CMake + Ninja** (no cargo). Es C puro sobre libsot; el build propio vive en `cmake/` (musl y lwIP se compilan desde sus fuentes).

## Comandos

| Comando | Qué hace |
|---|---|
| `just configure` | configura CMake |
| `just build` | compila todo (lean default) |
| `just build-full` | demo completa (doom/gtk/wayland/gnu) |
| `just build-lean` | restaura el default rápido |
| `just run` | boot interactivo en QEMU |
| `just test-dave` | host tests de daVE |
| `just verify` | TLA+ |

## La imagen

`build/images/` — `kernel-x86_64-pc99`, `sotfs.img`, `sotOs-root-image-x86_64-pc99`.

## Los scripts clave

| Script | Qué hace |
|---|---|
| `scripts/build-binstore.sh` | hornea binarios en la región binstore de `sotfs.img` |
| `scripts/build-sysroot.sh` | hornea el sysroot |
| `scripts/gen-persona-packages.sh` | genera la lista de paquetes desde los manifiestos |
| `scripts/gen-persona-blobs.sh` | genera los blobs de persona |
| `tools/dave-build-native.sh` | compila el blob nativo de ntdll (mingw) |
| `tools/dave-gate.sh` | el gate del oráculo |

## El binstore

La región `[28 MiB, 116 MiB)` de `sotfs.img` guarda binarios (`.exe`, binarios Linux, `.macho`, blobs) con un header de entradas (nombre, offset, size). Ver [[Binstore y personas]].

Ver [[09 Validacion/Gates|Gates]], [[02 Arquitectura/Arquitectura general|Arquitectura]].
