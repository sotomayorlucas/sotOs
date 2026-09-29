---
tipo: componente
area: nucleo
tags: [componente, nucleo, root]
estado: completo
---

# root

**root** (`src/root/`) es el **primer proceso** que corre tras el kernel. Prepara la base de todos los demás y reparte capacidades.

## Responsabilidad

- **Bootstrap**: inicializa `boot_info`, `simple`, `allocman`/`vka` y el vspace del root (pool estático de 12 MiB, ajustado a la baja por el BSS que consume untyped).
- **Spawn de Path D**: anomaly primero (por presupuesto de untyped), luego orch, procd, sotinit, sotcron, sto.
- **Minting de EPs badgeados** (`BADGE_*` `0xA000-0xA009`) para distinguir sesiones y orígenes.
- **SHM cross-vspace**: mapea la región de procd (1 MiB) y los anillos de bytes en los vspaces de los hijos.

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | bootstrap + spawn de procesos + minting de EPs |
| `bootstrap.c` | allocman/vka/vspace del root (`sotos_bootstrap`) |
| `procd_shm_map.c` | SHM procd↔orch (RW en procd, RO en orch) |
| `bytepipe_shm_map.c` | anillos de bytes cross-vspace (outbound/inbound/SSH) |

## El patrón SHM

frame físico → cap-copy RO (`vka_cnode_copy` con `seL4_CanRead`) → `sel4utils_map_page` sobre PD caps de los hijos. Direcciones fijas `0x800000000`/`0x900000000`.

## El porqué del orden de spawn

> `anomaly` se spawna **primero** por presupuesto de untyped: es el proceso que recibe los eventos de sospecha, y tiene que existir antes de que nadie los emita. Un orden distinto deja una ventana donde los eventos se pierden.

Ver [[orch]], [[procd]], [[Modelo de capacidades]].
