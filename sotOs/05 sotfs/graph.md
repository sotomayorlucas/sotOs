---
tipo: componente
area: sotfs
tags: [componente, sotfs]
estado: completo
---

# graph · el grafo DPO

**`graph.c`** es la estructura de datos central de sotFS: un **grafo** de *Inodes*, *Edges* y *Blocks*.

## Modelo

| Nodo | Cuántos | Qué representa |
|---|---|---|
| Inode | 64 | un archivo/directorio |
| Edge | 128 | una arista (relación padre→hijo, nombre) |
| Block | 16 | 64 KiB de datos |

## El contador topológico

`g_topo_gen` sube **solo** cuando nace/muere estructura (no contenido), para no recalcular la curvatura en cada `write(2)`.

## Funciones

```c
void sotfs_graph_init(sotfs_graph_t *g);
int  sotfs_alloc_inode(sotfs_graph_t *g);
int  sotfs_alloc_edge(sotfs_graph_t *g);
int  sotfs_alloc_block(sotfs_graph_t *g);
int  sotfs_find_edge(const sotfs_graph_t *g, int parent, const char *name);
int  sotfs_resolve_path(const sotfs_graph_t *g, const char *path, int *inode);
```

## Reescritura DPO (`rewrite.c`)

Las reglas `create_file`, `mkdir`, `link`, `unlink`, `rmdir`, `rename` son **spans L←K→R + NAC** (negative application conditions), todo-o-nada:

- `L` — el patrón que se busca (precondición).
- `K` — la interfaz preservada.
- `R` — el reemplazo (postcondición).
- `NAC` — lo que NO debe estar (si está, la regla no aplica).

Cada regla transforma el grafo y se registra en el WAL.

## API

| Firma | Contrato |
|---|---|
| `void sotfs_graph_init(sotfs_graph_t *g)` | grafo DPO vacío |
| `int sotfs_alloc_inode(g)` / `sotfs_alloc_edge(g)` / `sotfs_alloc_block(g)` | aloca un nodo |
| `int sotfs_find_edge(g, parent, name)` | busca la arista de un hijo |
| `int sotfs_resolve_path(g, path, &inode)` | resuelve un path a inodo |

Ver [[sotfs]], [[wal]], [[graph_curvature]], y la spec formal [[11 Formal/WAL|WAL]].
