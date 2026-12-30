# system · la topología

| Archivo | Qué es |
|---|---|
| `clementina.system` | el sistema v0.1: escritorio, red, Mercury, slot LucAs, Shadow Twin |
| `clementina_nanovm.system` | el slot nanoVM (sotHyper) detrás de Mercury, sin escritorio: red, gate, VMM, `sotsh` por puerto serie |
| `include/layout.h` | las direcciones y tamaños del SDF que también necesita el código C |

## Perfiles

Hay dos sentidos de "perfil" y conviene no mezclarlos.

- **Perfil de Mercury** (`hardening`, `deception`): es estado en ejecución de
  `mercury_gate`. Se cambia con `mercury profile …` o desde el lanzador. La
  topología es la misma.
- **Perfil de sistema**: otro SDF. Hoy hay uno solo aparte del principal.

## Agregar un slot

1. Copiar el bloque `lucas_slot_0`/`sotbox_0` con sus cuatro regiones
   (`mr_slotN_guest`, `mr_stream_gate_slotN`, `mr_wl_slotN_*`, `mr_ctl_shell_slotN`).
2. Darle un canal a `mercury_gate`, uno al compositor (id 21..29) y uno a `sotsh_orch`.
3. Agregar el par en `core/orch/orch.c` y el cliente en `userland/compositor/main.c`.
4. `mercury_gate` hoy enruta todo al slot 0: hay que generalizar `gate.c`.
5. Correr `tests/check_sdf.py` y sumar el slot nuevo a sus invariantes.

Los blobs de configuración de los componentes de sDDF los genera
`tools/mkcfg` desde `layout.h`; upstream usa `sdfgen` y un SDF generado. Acá el
SDF se escribe a mano porque es el documento que se lee.
