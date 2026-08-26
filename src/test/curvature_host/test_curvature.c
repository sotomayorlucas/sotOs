/*
 * sotOs · host unit suite · Forman-Ricci curvature.
 *
 * There was no test for this at all, which matters more than usual here: the
 * curvature score is what the ransomware / lateral-movement detector fires on,
 * so a silent change in its values degrades detection without breaking
 * anything visibly.
 *
 * The suite pins the values two ways:
 *   1. Hand-computed κ on graphs small enough to verify on paper.
 *   2. A NAIVE reference implementation of κ, written here independently of
 *      the production one, checked against it on pseudo-random graphs.  This
 *      is what makes optimising graph_curvature.c safe: the reference does not
 *      change when the production algorithm does.
 *
 *   cc -std=c11 -Wall -Wextra -I include \
 *      src/sotfs/graph.c src/sotfs/graph_curvature.c \
 *      src/test/curvature_host/test_curvature.c -o test_curvature
 *
 * graph_curvature.c refers to backends_sotfs_get_graph() for the on_commit
 * hook; that hook is not under test here and the symbol is stubbed below.
 */

#include <sotfs/graph.h>
#include <sotfs/graph_curvature.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int g_pass, g_fail;

static void ok(const char *name, int cond)
{
    if (cond) { printf("  ok   · %s\n", name); g_pass++; }
    else      { printf("  FAIL · %s\n", name); g_fail++; }
}

/* ---- stubs the production TU expects ---------------------------------- */

sotfs_graph_t *backends_sotfs_get_graph(void);
sotfs_graph_t *backends_sotfs_get_graph(void) { return NULL; }

void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity);
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity)
{
    (void)pid; (void)rule_kind; (void)severity;
}

/* ---- naive reference ---------------------------------------------------
 * Deliberately the dumbest correct implementation of
 *   κ_F(x,y) = deg(x) + deg(y) - |{z : z~x and z~y, z != x,y}| - 2
 * so that it stays a fixed oracle while the production version is tuned. */

static int ref_adjacent(const sotfs_graph_t *g, int a, int b)
{
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0) continue;
        if ((e->parent_id == a && e->child_id == b) ||
            (e->parent_id == b && e->child_id == a)) return 1;
    }
    return 0;
}

static int ref_degree(const sotfs_graph_t *g, int n)
{
    int d = 0;
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0) continue;
        if (e->parent_id == n || e->child_id == n) ++d;
    }
    return d;
}

static double ref_forman(const sotfs_graph_t *g, int edge_id)
{
    if (edge_id < 1 || edge_id > SOTFS_MAX_EDGES) return 0.0;
    const sotfs_edge_t *e = &g->edges[edge_id - 1];
    if (e->id == 0) return 0.0;
    int x = e->parent_id, y = e->child_id;
    int tri = 0;
    for (int z = 1; z <= SOTFS_MAX_INODES; ++z) {
        if (z == x || z == y) continue;
        if (g->inodes[z - 1].id == 0) continue;
        if (ref_adjacent(g, x, z) && ref_adjacent(g, y, z)) ++tri;
    }
    return (double)(ref_degree(g, x) + ref_degree(g, y) - tri) - 2.0;
}

/* ---- helpers ----------------------------------------------------------- */

static sotfs_graph_t g_graph;

static int mknode(sotfs_graph_t *g)
{
    return sotfs_alloc_inode(g, SOTFS_KIND_DIR, 0755);
}

static int mkedge(sotfs_graph_t *g, int p, int c, const char *nm)
{
    return sotfs_alloc_edge(g, p, c, nm);
}

/* Deterministic PRNG so a failure is reproducible without a seed argument. */
static uint32_t rng_state = 0x1234567u;
static uint32_t rnd(uint32_t n)
{
    rng_state = rng_state * 1103515245u + 12345u;
    return (rng_state >> 16) % (n ? n : 1);
}

int main(void)
{
    printf("Forman-Ricci curvature · production vs independent reference\n");
    printf("------------------------------------------------------------\n");

    /* --- 1. a single tree edge: deg 1 + deg 1 - 0 tri - 2 = 0 ---------- */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int a = mknode(g), b = mknode(g);
        int e = mkedge(g, a, b, "child");
        ok("tree edge (deg1,deg1,tri0) → κ = 0",
           sotfs_graph_curvature_forman(g, e) == 0.0);
        ok("reference agrees on the tree edge",
           ref_forman(g, e) == sotfs_graph_curvature_forman(g, e));
    }

    /* --- 2. a star: centre degree 3, leaf degree 1 → κ = 3+1-0-2 = 2 --- */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int c = mknode(g);
        int l1 = mknode(g), l2 = mknode(g), l3 = mknode(g);
        int e1 = mkedge(g, c, l1, "a");
        (void)mkedge(g, c, l2, "b");
        (void)mkedge(g, c, l3, "c");
        ok("star spoke (deg3,deg1,tri0) → κ = 2",
           sotfs_graph_curvature_forman(g, e1) == 2.0);
    }

    /* --- 3. a triangle: each vertex degree 2, one shared neighbour ------
     * κ = 2 + 2 - 1 - 2 = 1 */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int a = mknode(g), b = mknode(g), c = mknode(g);
        int ab = mkedge(g, a, b, "ab");
        (void)mkedge(g, b, c, "bc");
        (void)mkedge(g, c, a, "ca");
        ok("triangle edge (deg2,deg2,tri1) → κ = 1",
           sotfs_graph_curvature_forman(g, ab) == 1.0);
        ok("reference agrees on the triangle",
           ref_forman(g, ab) == sotfs_graph_curvature_forman(g, ab));
    }

    /* --- 4. invalid ids ------------------------------------------------ */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        ok("edge id 0 → 0.0",  sotfs_graph_curvature_forman(g, 0) == 0.0);
        ok("edge id -1 → 0.0", sotfs_graph_curvature_forman(g, -1) == 0.0);
        ok("edge id past the table → 0.0",
           sotfs_graph_curvature_forman(g, SOTFS_MAX_EDGES + 1) == 0.0);
    }

    /* --- 5. randomised graphs vs the reference -------------------------
     * This is the oracle that lets graph_curvature.c be rewritten. */
    {
        int mismatches = 0, checked = 0;
        for (int trial = 0; trial < 12; ++trial) {
            sotfs_graph_t *g = &g_graph;
            sotfs_graph_init(g);

            int nodes[40];
            int n = 12 + (int)rnd(20);
            for (int i = 0; i < n; ++i) nodes[i] = mknode(g);

            /* A spanning tree so the graph is connected, then extra chords to
             * create triangles (the case the triangle term actually exercises). */
            for (int i = 1; i < n; ++i)
                (void)mkedge(g, nodes[(int)rnd((uint32_t)i)], nodes[i], "e");
            int chords = (int)rnd(14);
            for (int i = 0; i < chords; ++i) {
                int a = (int)rnd((uint32_t)n), b = (int)rnd((uint32_t)n);
                if (a != b) (void)mkedge(g, nodes[a], nodes[b], "chord");
            }

            for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
                if (g->edges[i].id == 0) continue;
                double prod = sotfs_graph_curvature_forman(g, g->edges[i].id);
                double refv = ref_forman(g, g->edges[i].id);
                ++checked;
                if (prod != refv) {
                    if (mismatches < 3)
                        printf("       edge %d: production %.1f vs reference %.1f\n",
                               g->edges[i].id, prod, refv);
                    ++mismatches;
                }
            }
        }
        printf("  (%d edges compared across 12 random graphs)\n", checked);
        ok("production matches the reference on every random edge",
           mismatches == 0);
        ok("the comparison was not vacuous (edges were actually built)",
           checked > 200);
    }

    /* --- 6. recompute_all caches what forman computes ------------------- */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int nodes[16];
        for (int i = 0; i < 16; ++i) nodes[i] = mknode(g);
        for (int i = 1; i < 16; ++i) (void)mkedge(g, nodes[i - 1], nodes[i], "e");
        (void)mkedge(g, nodes[0], nodes[5], "chord");

        sotfs_graph_curvature_recompute_all(g);
        int agree = 1, seen = 0;
        for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
            if (g->edges[i].id == 0) continue;
            ++seen;
            if (g->edges[i].curvature != ref_forman(g, g->edges[i].id)) agree = 0;
        }
        ok("recompute_all() stores the reference value on every edge",
           agree && seen == 16);
    }

    /* --- 8. kappa NUNCA es negativa, y eso mata a la Regla 2 --------------- */
    {
        /* sotFS-θ Rule 2 dispara con min_κ < -1.0 y NUNCA disparo. La
         * documentacion decia "nunca se midio". No es eso: es imposible.
         *
         * Con kappa = dx + dy - tri - 2, donde degree() cuenta la propia arista
         * xy y cada vecino comun z aporta la arista xz a dx y la yz a dy:
         *   dx >= 1 + tri   y   dy >= 1 + tri
         *   => kappa >= (1+tri) + (1+tri) - tri - 2 = tri >= 0
         * Igualdad solo cuando tri = 0 y ambos extremos tienen grado 1.
         *
         * O sea que el comentario de graph_curvature.c que decia "a bridge
         * between clusters yields kappa < 0" describia una propiedad que la
         * formula no tiene. Esta asercion lo fija: si alguien cambia la
         * formula para que Rule 2 pueda disparar, este test falla y avisa que
         * la regla dejo de ser codigo muerto. Y si nadie la cambia, deja
         * constancia de que sigue muerta.
         *
         * Corre en host con cc, sin seL4 y sin QEMU: `just test-curvature-unit`. */
        sotfs_graph_t *g = &g_graph;
        int worst_seen = 1, edges_seen = 0;
        double min_all = 1e9;
        unsigned seed = 20260826u;
        for (int round = 0; round < 12; ++round) {
            sotfs_graph_init(g);
            int nodes[14];
            for (int i = 0; i < 14; ++i) nodes[i] = mknode(g);
            for (int i = 1; i < 14; ++i) (void)mkedge(g, nodes[i - 1], nodes[i], "e");
            /* cuerdas pseudo-aleatorias: es lo que crea triangulos y hubs,
             * o sea las dos formas que podrian empujar kappa hacia abajo */
            for (int k = 0; k < 9; ++k) {
                seed = seed * 1103515245u + 12345u;
                int a = (int)((seed >> 16) % 14u);
                seed = seed * 1103515245u + 12345u;
                int b = (int)((seed >> 16) % 14u);
                if (a != b) (void)mkedge(g, nodes[a], nodes[b], "c");
            }
            for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
                if (g->edges[i].id == 0) continue;
                double k = sotfs_graph_curvature_forman(g, g->edges[i].id);
                ++edges_seen;
                if (k < min_all) min_all = k;
                if (k < 0.0) worst_seen = 0;
            }
        }
        printf("  (min kappa = %.1f sobre %d aristas · Rule 2 pide < -1.0)\n",
               min_all, edges_seen);
        ok("kappa nunca es negativa · Rule 2 (min_kappa < -1.0) es inalcanzable",
           worst_seen && edges_seen > 100);
        ok("la muestra no fue vacua", edges_seen > 100);
    }

    /* --- 7. mean over an empty graph must not divide by zero ------------ */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        double m = sotfs_graph_curvature_mean(g);
        ok("mean of an edgeless graph is finite", m == m);   /* NaN != NaN */
    }

    printf("------------------------------------------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) { printf("CURVATURE: PASS\n"); return 0; }
    printf("CURVATURE: FAIL\n");
    return 1;
}
