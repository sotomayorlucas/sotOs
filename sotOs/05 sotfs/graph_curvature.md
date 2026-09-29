---
tipo: componente
area: sotfs
tags: [componente, sotfs, anomaly, seguridad]
estado: completo
---

# graph_curvature · detección por curvatura

**`graph_curvature.c`** es un monitor de **curvatura Ollivier-Ricci** (aproximación de Forman) sobre el grafo del FS, para detectar firmas de malware.

## Las firmas

| Firma | Señal en el grafo |
|---|---|
| **ransomware** | caída de la curvatura media |
| **movimiento lateral** | nueva arista muy negativa |
| **exfiltración** | pico positivo en `/tmp` |

## Cómo encaja

```c
int sotfs_graph_curvature_recompute_all(...);
int sotfs_graph_curvature_recompute_local(...);
int sotfs_graph_curvature_min_edge(...);
int sotfs_graph_curvature_on_commit(...);
```

- Hook débil `sotfs_graph_curvature_anomaly_notify` → eventos al bus de sotguard.
- `sotfs_curvature_exempt` — exime a boxes `apk`/`apt` de falsas alertas.

## El porqué

> La topología del grafo (quién creó/leyó qué) revela patrones que el contenido no muestra. Un ransomware renombra/reescribe en masa; un exfil *staging* junta todo en `/tmp` antes de salir. `g_topo_gen` (del [[graph]]) evita recalcular en cada `write(2)` — solo ante cambios estructurales.

Ver [[sotfs]], [[graph]], [[03 Nucleo/sotguard|sotguard]].
