#ifndef SOTFS_RICCI_H
#define SOTFS_RICCI_H

#include <sotfs/graph.h>
#include <stdint.h>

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

/* sentinel hook called from sto_local::sto_commit.
 * RICCI-AUTOPROMOTE · pid attributes the commit to the calling sotbox
 * (st->fake_pid); use 0 for operator/bootstrap context. */
void sotfs_ricci_on_commit(uint32_t pid, const char *op_name);

/* Sentinel-ext notify hook · fired when a curvature rule matches.
 * RICCI-AUTOPROMOTE · pid lets sentinel-ext attribute the alert and
 * auto-promote the offending sotbox to Tier-2.  pid=0 means system
 * (no per-sotbox attribution available). */
void sotfs_ricci_sentinel_notify(uint32_t pid, int rule_kind, int severity);

#endif /* SOTFS_RICCI_H */
