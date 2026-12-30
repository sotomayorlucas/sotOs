# system · la topología

| Archivo | Qué es |
|---|---|
| `clementina.system` | el sistema: escritorio, red, Mercury, Shadow Twin y dos slots (0: LucAs, 1: nanoVM de sotHyper) |
| `clementina_nanovm.system` | el slot 1 solo, sin escritorio: red, gate, VMM y `sotsh` por puerto serie. Mismos binarios |
| `include/layout.h` | las direcciones y tamaños del SDF que también necesita el código C, y la tabla de puertos de los slots |

## Perfiles

Hay dos sentidos de "perfil" y conviene no mezclarlos.

- **Perfil de Mercury** (`hardening`, `deception`): es estado en ejecución de
  `mercury_gate`. Se cambia con `mercury profile …` o desde el lanzador. La
  topología es la misma.
- **Perfil de sistema**: otro SDF. Hoy hay uno solo aparte del principal.

## Por qué sigue habiendo un perfil sin escritorio

Desde v0.2 el slot de la nanoVM vive en `clementina.system`. El perfil
`clementina_nanovm.system` se conserva, reducido a lo que cuesta poco:

- **No tiene binarios propios de la frontera.** Usa el mismo `mercury_gate.elf`
  (su tabla de slots tiene el 0 ausente) y el mismo `sothyper_vmm.elf` (sin
  anillos hacia un compositor). Lo único que se compila aparte es `sotsh` con el
  manifiesto de este SDF y la terminal serie.
- **Sirve para lo que el escritorio no puede:** acá `sotsh` habla por el puerto
  serie, así que `tests/smoke_nanovm_mercury.py` puede leer los contadores del
  VMM, del gate y la consola del invitado. En el escritorio esa salida va a una
  ventana y una prueba solo ve la red y los píxeles.
- `tests/check_sdf.py` exige que el lado no confiable y el slot sean idénticos
  en los dos archivos (N7): no pueden divergir sin que falle.

## Los slots y sus puertos

`mercury_gate` gobierna una tabla estática de slots. Lo que define a cada uno
está en tres lugares que `tests/check_sdf.py` mantiene de acuerdo (I14):

| | slot 0 | slot 1 |
|---|---|---|
| PD | `lucas_slot_0` (+ `sotbox_0`) | `sothyper_vmm_0` (+ VM `sotbox_nanovm_0`) |
| Puerto TCP (`layout.h`) | `:502` | `:5020` |
| Anillos del gate | `mr_stream_gate_slot0_*`, `slot0_vaddr` | `mr_stream_gate_slot1_*`, `slot1_vaddr` |
| Canal del gate | 3 | 7 |
| Enlace de cápsulas | `gate_slot0` | `gate_slot1` |
| Canal del compositor | 20 | 21 |
| Shadow Twin | sí (`twin_slot_0`) | no |

## Agregar un slot

1. Copiar el bloque de un slot existente con sus regiones (`mr_stream_gate_slotN_*`,
   `mr_ctl_shell_slotN_*`, `mr_wl_slotN_*` y la memoria de su invitado).
2. Darle un canal a `mercury_gate`, uno al compositor (id 22..29) y uno a `sotsh_orch`.
3. Agregar su fila a `slots[]` en `mercury/gate/gate.c` (con su puerto en
   `layout.h` y su enlace en `LINKS` del `Makefile`), el par en
   `core/orch/orch.c` y el cliente en `userland/compositor/main.c`.
4. `net_stack` escucha en los puertos de `L_SLOT_PORTS`; lwIP tiene que tener
   lugar para un socket de escucha más (`MEMP_NUM_TCP_PCB_LISTEN`).
5. Sumar el slot nuevo a los invariantes de `tests/check_sdf.py` y correrlo.

Los blobs de configuración de los componentes de sDDF los genera
`tools/mkcfg` desde `layout.h`; upstream usa `sdfgen` y un SDF generado. Acá el
SDF se escribe a mano porque es el documento que se lee.
