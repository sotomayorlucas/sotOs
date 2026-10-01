---
tipo: referencia
area: introduccion
tags: [referencia, terminologia]
estado: completo
---

# Terminología

Glosario de los nombres *de runtime* del proyecto. (El documento completo del rename neutral vive en `docs/terminology.md`.)

## Conceptos centrales

| Término | Significado |
|---|---|
| **sotBox** | sandbox aislada que contiene un programa invitado |
| **tier** | qué tan real es la vista del invitado: 0 = real · 1 = escrituras silenciadas · 2 = lecturas falsificadas |
| **LucAs** | supervisor por sotBox que hace que el sistema parezca Linux al invitado |
| **STAR** | motor que voltea un sotBox entre tiers instantánea e invisiblemente |
| **capacidad (cap)** | token de kernel infalsificable para acceder a un recurso — sin token no hay acceso |
| **functor** | comportamiento categórico `F_0`/`F_1`/`F_2`/`F_0e` que se intercambia por puntero |
| **canary** | contenido señuelo (archivo/DNS/screenshot) mostrado al invitado |
| **synth** | respuesta de red sintética (`src/net-synth`) |
| **persona** | identidad de una distro (Alpine/Debian/Fedora/OpenSUSE) curada por sesión |

## Nombres neutrales (rename)

El proyecto pasó por un *rename* de metáforas a nombres técnicos (sin cambio de comportamiento ni de ABI numérico):

| Viejo | Nuevo |
|---|---|
| `phantom` | `synth` |
| `honey` | `canary` |
| `sentinel` | `anomaly` |
| `ghost` (Tier-1) | `silenced` |
| `shadow` (Tier-2) | `isolated` |
| `mirror_drop` | `isolated_write_drop` |
| `ricci` | `graph_curvature` |
| `persona`/`personae` | `response_profile(s)` |
| `fake` | `synthetic` |
| `plant` | `install` |
| `doomed` | `marked_for_teardown` |
| `freeze` (anti-DoS) | `quarantine` |

## Preservados a propósito (NO "arreglar")

- **`LucAs`** y `src/lucas/` — el supervisor L1, por elección del mantenedor.
- **`sotos-phantom`** — el CN del cert TLS horneado (renombrarlo rompe el handshake y los gates de fingerprint JA3S/JA4S).
- **Tells atacante-visibles** (contenido honeypot intencional): rutas `/honey-aws-creds`, `/honey-readme.txt`, salts `$6$honeyroot$`, artefactos `backdoor.service`/`backdoor.timer`.
- **Nombres reales:** musl, sotKernel, BearSSL, SDL2, Wayland, TLS/SSH/DNS/JA3, ELF, DOOM.

Ver [[02 Arquitectura/Tiers y STAR (funtores)|Tiers y STAR]] y [[02 Arquitectura/Personas|Personas]].
