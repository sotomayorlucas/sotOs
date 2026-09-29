---
tipo: componente
area: lucas
tags: [componente, lucas, backend]
estado: completo
---

# backends_sotfs · el grafo DPO en /tmp

**`backends_sotfs.c`** monta el **sotFS** (grafo DPO) en `/tmp`: un grafo **compartido** por orch — todos los sotBoxes ven el mismo `/tmp`.

## Qué hace

- Cablea las **reescrituras DPO** de sotfs a la interfaz VFS.
- Pools de handles globales.
- `sotfs_mount_make_root`, acceso `backends_sotfs_get_graph`.
- Ownership por sesión (vía `sotfs_session.h`).

## El porqué

> Es el filesystem "real" persistente/grafo detrás de las capas sintéticas: la **verdad** que el operador ve y que el atacante solo toca a través del tier. En Tier-2, sus escrituras van al COW overlay, no al grafo — invisibles al operador y reapeadas al desconectar.

## La relación con `sotfs_session`

`sotfs_session.c` taggea la ownership de inodos del upper por `cow_session`: los inodos creados por una sesión son invisibles al operador y reapeables. Es una *side-table* (no un campo del inodo, que está size-asserted).

Ver [[05 sotfs/sotfs|sotfs]], [[05 sotfs/graph|graph]], [[cow_overlay]], [[infra]] (sotfs_session).
