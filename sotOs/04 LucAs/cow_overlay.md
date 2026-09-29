---
tipo: componente
area: lucas
tags: [componente, lucas, cow, tier]
estado: completo
---

# cow_overlay · overlay copy-on-write

**`cow_overlay.c`** es el overlay **copy-on-write-lite** **por sesión** que contiene las escrituras del atacante Tier-2.

## Qué hace

```c
int lucas_cow_write(uint32_t cow_session, const char *path, const void *data, size_t n);
int lucas_cow_read(uint32_t cow_session, const char *path, void *out, size_t cap);
int lucas_cow_has(uint32_t cow_session, const char *path);
int lucas_cow_truncate(uint32_t cow_session, const char *path, size_t n);
void lucas_cow_reap(uint32_t cow_session);
```

- Pool estático de 16 × 64 KiB.
- Las escrituras del invitado van aquí, invisibles al operador, y se **reapean** al desconectar.

## El porqué

> Sin esto, un atacante que escribe un archivo y lo relee vería el contenido **viejo** (la base canary no muta) — un *tell* inmediato. El overlay hace el read-back **coherente dentro de la sesión** sin mutar la base.

## La relación con sotfs

- `sotfs_session.c` — ownership de inodos del upper por `cow_session` (invisibles al operador, reapeables).
- `sotfs_session_route.c` — rutas `/` base-miss → subárbol compartido del grafo (`tier2_routes`), con la misma gate de visibilidad y reap.

Ver [[Tiers y STAR (funtores)]], [[infra]] (sotfs_session), [[backends_sotfs]].
