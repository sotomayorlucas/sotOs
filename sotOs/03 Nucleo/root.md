---
tipo: componente
area: nucleo
tags: [componente, nucleo, root]
estado: completo
---

# root

**root** (`src/root/`) es el **primer proceso** que corre tras el kernel. Prepara la base de todos los demás y reparte capacidades.

## Responsabilidad

- **Bootstrap**: lee la información de arranque del kernel, parte el pool de memoria (una parte propia para sus objetos y quince untypeds para orch: pocas pequeñas, el resto grandes) y arma su tabla de slots con libsot. Ya no hay allocman ni pool estático.
- **Spawn de Path D**: anomaly primero (por presupuesto de untyped), luego orch, procd, sotinit, sotcron, sto.
- **Minting de EPs badgeados** (`BADGE_*` `0xA000-0xA009`) para distinguir sesiones y orígenes.
- **SHM cross-vspace**: mapea la región de procd (1 MiB) y los anillos de bytes en los vspaces de los hijos.

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | bootstrap + spawn de procesos + minting de EPs |
| `bootstrap.c` | partición de memoria, slots y spawn con libsot (`sotos_bootstrap`) |
| `start.c`, `start.S` | entrada propia del root (`_sot_start`) |
| `procd_shm_map.c` | SHM procd↔orch (RW en procd, RO en orch) |
| `bytepipe_shm_map.c` | anillos de bytes cross-vspace (outbound/inbound/SSH) |

## El patrón SHM

frame físico → copia derivada de solo lectura (`COPY` con `SOT_R`) → `MAP` en el vspace de cada hijo. Direcciones fijas `0x800000000`/`0x900000000`.

## El porqué del orden de spawn

> `anomaly` se spawna **primero** por presupuesto de untyped: es el proceso que recibe los eventos de sospecha, y tiene que existir antes de que nadie los emita. Un orden distinto deja una ventana donde los eventos se pierden.

Ver [[orch]], [[procd]], [[Modelo de capacidades]], [[sotKernel y libsot]].

**El código:** la tarea raíz de pruebas del kernel, escenario por escenario, en [[root-root_main.c]]; lo que el kernel le entrega al arrancarla, en [[x86_64-root.c]] · [[Referencia de codigo|referencia de código]].
