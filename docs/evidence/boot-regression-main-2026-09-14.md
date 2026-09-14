# Regresión de arranque en `main` — 2026-09-14

`main` en `5b96959` no arranca en esta máquina: el root task aborta durante el
bootstrap, antes de que exista ninguna consola. El tag `v1.5.0-24h-real-KVM`
(`e7667b5`), que es el primer padre de ese merge, sí arranca. Las dos imágenes
se construyeron con `just build-lean` en la misma máquina, con el mismo
toolchain y con minutos de diferencia.

Esta nota acota el problema a un rango de commits. **No** lo bisecta hasta un
commit ni propone una causa.

## Entorno

WSL2 con Ubuntu, KVM anidado, QEMU 10.2.1, `just` 1.45.0, Python 3.14.4,
WSLg presente. `SOTOS_DEMO_FULL=OFF` en las dos compilaciones. Una sola
máquina; no hay confirmación en otra.

## Qué se observa

El arranque se detiene siempre en el mismo punto, justo después de
`[root] shadow configured`:

```
[root] shadow configured · listen_ep=18418 slot=8
Assertion failed: !"unreachable" (projects/seL4_libs/libsel4utils/src/process.c:
                                  sel4utils_allocated_object: 37)
seL4 root server abort()ed
Debug halt syscall from user thread ... "rootserver"
```

El paso siguiente en `src/root/main.c:509` es `sotos_spawn_orch`, así que el
abort ocurre al lanzar el orquestador.

## Reproducción

Con la receta del propio proyecto, sin herramientas de demo en el medio:

```sh
just run-headless
```

| commit | RAM | serial | resultado |
| --- | --- | --- | --- |
| `5b96959` (main) | 4096 MiB | 75 líneas | aborta |
| `5b96959` (main) | 6144 MiB | 75 líneas | aborta |
| `5b96959` (main) | 8192 MiB | 75 líneas | aborta |
| `e7667b5` (v1.5.0) | 4096 MiB | 1173 líneas | arranca · llega a `[sotcron] polling loop entering` |

Es determinista y no depende de la memoria: las tres corridas de `main` dan el
mismo recuento de líneas y el mismo assert. Descarta que al root task
simplemente le falte pool de untypeds.

## Dónde está el rango

```
5b96959^1 = e7667b5   sotOs v1.5.0-24h-real-KVM      · arranca
5b96959^2 = 49054c9   refactor(orch): isolate ...    · rama del PR #2
git rev-list --count e7667b5..49054c9  →  420
```

El merge de esos 420 commits produce un `main` que no arranca. El siguiente
paso natural es `git bisect start 49054c9 e7667b5`, que no se hizo acá.

## Por qué no lo frenó la CI

`CONTRIBUTING.md` lo dice: la CI compila y ejecuta los tests host, y **no
arranca los gates KVM**. Una regresión que sólo aparece al bootear no tiene
ninguna barrera automática antes de `main`.

## Límites

Una máquina, una configuración de QEMU, build LEAN. No se probó `build-full`,
ni bare metal, ni otra distro. No se bisectó. No se inspeccionó el código del
orquestador ni el dimensionamiento del CNode/vspace con que se lo lanza: el
abort señala el spawn, no una causa.
