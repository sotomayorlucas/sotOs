#ifndef SOTFS_RICCI_H
#define SOTFS_RICCI_H

#include <sotfs/graph.h>

/* Compute Forman-Ricci κ(e) for the given edge.  Caller validates id. */
double sotfs_ricci_forman(const sotfs_graph_t *g, int edge_id);

/* Recompute curvature on every edge.  O(E * max_degree).  Use at boot
 * or after large structural changes. */
void sotfs_ricci_recompute_all(sotfs_graph_t *g);

/* Recompute curvature on edges in the 1-neighborhood of a node.
 * Called by the per-rewrite hook · O(degree²). */
void sotfs_ricci_recompute_local(sotfs_graph_t *g, int node_id);

/* Aggregate statistics. */
double sotfs_ricci_mean(const sotfs_graph_t *g);
int    sotfs_ricci_min_edge(const sotfs_graph_t *g, double *out_kappa);

/* sentinel hook called from sto_local::sto_commit */
void sotfs_ricci_on_commit(const char *op_name);

#endif /* SOTFS_RICCI_H */
