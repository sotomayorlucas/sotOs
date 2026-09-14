#ifndef SOTFS_GRAPH_CURVATURE_H
#define SOTFS_GRAPH_CURVATURE_H

#include <sotfs/graph.h>
#include <stdint.h>

/* Compute Forman-Ricci κ(e) for the given edge.  Caller validates id. */
double sotfs_graph_curvature_forman(const sotfs_graph_t *g, int edge_id);

/* Recompute curvature on every edge.  O(E * max_degree).  Use at boot
 * or after large structural changes. */
void sotfs_graph_curvature_recompute_all(sotfs_graph_t *g);

/* Recompute curvature on edges in the 1-neighborhood of a node.
 * Called by the per-rewrite hook · O(degree²). */
void sotfs_graph_curvature_recompute_local(sotfs_graph_t *g, int node_id);

/* Aggregate statistics. */
double sotfs_graph_curvature_mean(const sotfs_graph_t *g);
int    sotfs_graph_curvature_min_edge(const sotfs_graph_t *g, double *out_kappa);

/* anomaly hook called from the eight sotfs commit sites in
 * lucas/backends_sotfs.c (create_file/write/mkdir/unlink/rmdir/rename +
 * init/install).  It is NOT called from sto_local::sto_commit · the comment
 * that said so was stale; `grep -rn curvature_on_commit src/ include/` is the
 * check.
 * CURVATURE-AUTOPROMOTE · pid attributes the commit to the calling sotbox
 * (st->synthetic_pid); use 0 for operator/bootstrap context. */
void sotfs_graph_curvature_on_commit(uint32_t pid, const char *op_name);

/* ---- sotFS-θ · Regla 1 (RANSOMWARE) · detector de DRENAJE -----------------
 *
 * La regla vieja miraba la caida de la MEDIA de κ sobre TODAS las aristas y
 * pedia >= 2.0. Nunca disparo, y no por estar mal calibrada: la cantidad se
 * diluye con el tamano del grafo. Borrar una hoja de un directorio de grado a
 * mueve la media
 *
 *     caida = (2a - m - 2) / (E - 1)          (m = media previa, T = 0)
 *
 * o sea O(1/E). Con E ~ 2048 al final del arranque hace falta a ~ 1024 para
 * llegar a 1.0. Medido sobre un arranque completo: la mayor caida no exenta
 * fue 0.199 contra un umbral de 2.000.
 *
 * El arreglo no es bajar el umbral: es dejar de promediar. La firma es LOCAL,
 * y la κ de la arista que se fue se recupera EXACTO de dos agregados que el
 * hook ya puede calcular, sin tocar la firma del hook ni saber que inodo se
 * toco. Si la arista removida unia vertices de grado a y b:
 *
 *     ΔΣdeg² = (a-1)² - a² + (b-1)² - b² = -2(a + b - 1)
 *     => κ = a + b - tri - 2 = (-ΔΣdeg² / 2) - 1 - tri
 *
 * Sobre un arbol (tri = 0, que es lo que es un FS) la igualdad es exacta; con
 * triangulos el valor recuperado es κ+tri, o sea una cota superior.
 *
 * Y ahi aparece la firma de verdad: vaciar UN directorio hace bajar su grado
 * de a uno, asi que la κ de las aristas que se van forma una cadena
 * k, k-1, k-2, ... Eso distingue "un directorio siendo vaciado" de "borrados
 * sueltos repartidos por el arbol", y es lo que la media no podia ver.
 *
 * La cadena se lleva POR PID: otros sotboxes committean en el medio y eso no
 * la corta (los agregados son por commit, no por pid). Lo que si la corta es
 * que otro pid toque el MISMO directorio · falso negativo, no falso positivo.
 *
 * Los dos umbrales estan puestos contra medicion, no a ojo: el instrumento
 * [sotfs-θ] margen imprime la corrida maxima no exenta de cada arranque.
 *
 * LO QUE ESTA REGLA NO PUEDE VER, Y NO ES CULPA DE LA REGLA. El ransomware
 * que cifra renombrando doc → doc.enc EN EL MISMO DIRECTORIO es invisible a
 * cualquier detector topologico: saca la arista (padre,"doc") y pone la
 * arista (padre,"doc.enc"), mismo padre y mismo inodo hijo, asi que ningun
 * grado cambia, E no cambia, ΔΣdeg² es cero y TODA κ del grafo queda
 * identica. No hay nada que medir. Fijado como test (caso 13).
 *
 * Lo que SI tiene forma es la variante DESTRUCTIVA: borrar, o renombrar
 * sobre un nombre que ya existe --que da la misma aritmetica de grados que
 * un borrado, y por eso entra por el mismo camino--. Un movimiento masivo
 * entre directorios (staging de exfiltracion) tambien es ΔE = 0 y esta
 * regla no lo ve; la topologia en principio si podria (mueve grado de un hub
 * a otro), pero hoy nada lo mide. */
#define SOTFS_DRAIN_MAX_PID 16   /* synthetic_pid · 1..15 */
#define SOTFS_DRAIN_RUN_MIN 3    /* borrados encadenados que hacen falta */
#define SOTFS_DRAIN_HUB_MIN 4    /* κ del PRIMER borrado de la corrida */

typedef struct sotfs_drain_state {
    int  run[SOTFS_DRAIN_MAX_PID];       /* largo de la corrida viva */
    long last_k[SOTFS_DRAIN_MAX_PID];    /* κ del ultimo borrado */
    long first_k[SOTFS_DRAIN_MAX_PID];   /* κ del primero · tamano del directorio */
    int  announced[SOTFS_DRAIN_MAX_PID]; /* la corrida ya disparo */
    long prev_edges, prev_sumdeg2;
    int  have_prev;
} sotfs_drain_state_t;

typedef struct sotfs_drain_obs {
    long delta_edges;   /* E_now - E_prev */
    long kappa_gone;    /* κ+tri de la arista removida · -1 si no aplica */
    long kappa_first;   /* κ del primer borrado de esta corrida */
    int  run;           /* largo de la corrida tras este commit · 0 = no aplica */
    int  fired;         /* 1 SOLO en el commit en que la regla dispara */
} sotfs_drain_obs_t;

/* E = aristas vivas, S = Σ_v deg(v)².  Sobre un arbol, media κ = S/E - 2. */
void sotfs_graph_curvature_aggregates(const sotfs_graph_t *g,
                                      long *out_edges, long *out_sumdeg2);

/* Funcion PURA: un commit adentro, la observacion afuera.  Sin globales y sin
 * grafo, para que la regla entera se pueda ejercitar en host
 * (src/test/curvature_host/test_curvature.c, `just test-curvature-unit`). */
void sotfs_drain_observe(sotfs_drain_state_t *st, uint32_t pid, int exempt,
                         long edges, long sumdeg2, sotfs_drain_obs_t *out);

/* Anomaly-ext notify hook · fired when a curvature rule matches.
 * CURVATURE-AUTOPROMOTE · pid lets anomaly-ext attribute the alert and
 * auto-promote the offending sotbox to Tier-2.  pid=0 means system
 * (no per-sotbox attribution available). */
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity);

#endif /* SOTFS_GRAPH_CURVATURE_H */
