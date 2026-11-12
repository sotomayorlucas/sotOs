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
static int edge_between(const sotfs_graph_t *g, int a, int b)
{
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0) continue;
        if ((e->parent_id == a && e->child_id == b) ||
            (e->parent_id == b && e->child_id == a)) return e->id;
    }
    return 0;
}
/* Un commit del detector de drenaje: recalcula los agregados del grafo tal
 * como esta y se lo pasa a la regla, igual que hace on_commit. */
static void observe(sotfs_graph_t *g, sotfs_drain_state_t *st,
                    unsigned pid, int exempt, sotfs_drain_obs_t *obs)
{
    long E = 0, S = 0;
    sotfs_graph_curvature_aggregates(g, &E, &S);
    sotfs_drain_observe(st, (uint32_t)pid, exempt, E, S, obs);
}
/* Directorio con `n` hijos hoja colgado de `parent`.  Devuelve su inodo;
 * los hijos quedan en kids[0..n-1]. */
static int mkdir_with(sotfs_graph_t *g, int parent, int n, int *kids)
{
    int d = mknode(g);
    (void)mkedge(g, parent, d, "d");
    for (int i = 0; i < n; ++i) { kids[i] = mknode(g); (void)mkedge(g, d, kids[i], "f"); }
    return d;
}
/* Borra la arista (a,b) del grafo, que es lo que hace un unlink de hoja. */
/* insercion simple · la muestra es de decenas de aristas */
static void cmp_sort(double *v, int n)
{
    for (int i = 1; i < n; ++i) {
        double x = v[i]; int j = i - 1;
        while (j >= 0 && v[j] > x) { v[j + 1] = v[j]; --j; }
        v[j + 1] = x;
    }
}
static void cut(sotfs_graph_t *g, int a, int b)
{
    int id = edge_between(g, a, b);
    if (id) g->edges[id - 1].id = 0;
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
         * Corre en host con cc, sin sotKernel y sin QEMU: `just test-curvature-unit`. */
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

    /* --- 9. la κ de la arista que se fue sale EXACTA de ΔΣdeg² --------- */
    {
        /* Es la identidad sobre la que se apoya la Regla 1 reescrita, asi que
         * conviene que este fijada y no argumentada. Si la arista removida unia
         * vertices de grado a y b:
         *     ΔΣdeg² = (a-1)² - a² + (b-1)² - b² = -2(a + b - 1)
         *     => κ = a + b - tri - 2 = (-ΔΣdeg² / 2) - 1 - tri
         * Sobre un arbol (tri = 0) la igualdad es exacta. Eso es lo que le permite
         * a on_commit recuperar la curvatura LOCAL sin saber que inodo se toco y
         * sin cambiarle la firma al hook. */
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int root = mknode(g);
        int kids[8], other[3];
        int dir = mkdir_with(g, root, 8, kids);
        (void)mkdir_with(g, root, 3, other);   /* algo mas de grafo alrededor */
        int exacto = 1, arista_unica = 1, muestras = 0;
        for (int i = 0; i < 8; ++i) {
            long E0, S0, E1, S1;
            sotfs_graph_curvature_aggregates(g, &E0, &S0);
            int eid = edge_between(g, dir, kids[i]);
            double antes = sotfs_graph_curvature_forman(g, eid);
            cut(g, dir, kids[i]);
            sotfs_graph_curvature_aggregates(g, &E1, &S1);
            if (E1 - E0 != -1) arista_unica = 0;
            if ((double)(((S0 - S1) / 2) - 1) != antes) exacto = 0;
            ++muestras;
        }
        printf("  (κ recuperada de ΔΣdeg² en %d borrados de hoja)\n", muestras);
        ok("un unlink de hoja mueve exactamente una arista", arista_unica);
        ok("κ removida == (-ΔΣdeg²/2) - 1 sobre un arbol", exacto && muestras == 8);
    }

    /* --- 10. Regla 1 · dispara en el drenaje de UN directorio ------------- */
    {
        /* La firma no es "muchos borrados": es muchos borrados EN EL MISMO
         * directorio. Vaciarlo baja su grado de a uno, asi que las κ de las
         * aristas que se van forman la cadena k, k-1, k-2, ... Eso es lo que la
         * media sobre todas las aristas no podia ver, y lo que este caso fija. */
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int root = mknode(g);
        int kids[12], ruido[6];
        int dir = mkdir_with(g, root, 12, kids);
        (void)mkdir_with(g, root, 6, ruido);
        sotfs_drain_state_t st; memset(&st, 0, sizeof(st));
        sotfs_drain_obs_t o;
        observe(g, &st, 5, 0, &o);            /* commit de cebado (sin previo) */
        int disparos = 0, paso_del_disparo = 0, k0 = -1, corrida_final = 0;
        for (int i = 0; i < 5; ++i) {         /* cinco: el presupuesto real */
            cut(g, dir, kids[i]);
            observe(g, &st, 5, 0, &o);
            corrida_final = o.run;
            if (o.fired) { ++disparos; paso_del_disparo = i + 1; k0 = (int)o.kappa_first; }
        }
        printf("  (dispara en el borrado %d · κ0=%d · corrida final %d · %d alerta(s))\n",
               paso_del_disparo, k0, corrida_final, disparos);
        ok("drenaje de un directorio de 12 entradas dispara RANSOMWARE", disparos == 1);
        ok("dispara al alcanzar RUN_MIN, no antes ni despues",
           paso_del_disparo == SOTFS_DRAIN_RUN_MIN);
        ok("κ0 informa el tamano del directorio al empezar el drenaje", k0 == 12);
        ok("una sola alerta por corrida, aunque el drenaje siga", corrida_final == 5);
    }

    /* --- 11. Regla 1 · lo que NO tiene que disparar ---------------------- */
    {
        sotfs_graph_t *g = &g_graph;
        sotfs_drain_obs_t o;

        /* (a) borrados sueltos repartidos: mismo numero de unlinks, sin cadena. */
        sotfs_graph_init(g);
        int root = mknode(g);
        int ka[12], kb[8], kc[5], kd[10];
        int da = mkdir_with(g, root, 12, ka);
        int db = mkdir_with(g, root,  8, kb);
        int dc = mkdir_with(g, root,  5, kc);
        int dd = mkdir_with(g, root, 10, kd);
        sotfs_drain_state_t st; memset(&st, 0, sizeof(st));
        observe(g, &st, 5, 0, &o);
        int sueltos = 0;
        cut(g, da, ka[0]); observe(g, &st, 5, 0, &o); sueltos += o.fired;
        cut(g, db, kb[0]); observe(g, &st, 5, 0, &o); sueltos += o.fired;
        cut(g, dc, kc[0]); observe(g, &st, 5, 0, &o); sueltos += o.fired;
        cut(g, dd, kd[0]); observe(g, &st, 5, 0, &o); sueltos += o.fired;
        ok("cuatro borrados en cuatro directorios distintos NO disparan", sueltos == 0);

        /* (b) vaciar un directorio CHICO: hay cadena, pero κ0 no llega al piso.
         *     `rm` de tres archivos de un directorio de tres no es ransomware. */
        sotfs_graph_init(g);
        root = mknode(g);
        int chico[3];
        int dch = mkdir_with(g, root, 3, chico);
        memset(&st, 0, sizeof(st));
        observe(g, &st, 5, 0, &o);
        int chicos = 0, corrida_chica = 0;
        for (int i = 0; i < 3; ++i) {
            cut(g, dch, chico[i]); observe(g, &st, 5, 0, &o);
            chicos += o.fired; corrida_chica = o.run;
        }
        ok("vaciar un directorio de 3 entradas NO dispara (" "κ0 bajo el piso)", chicos == 0);
        ok("...y no es porque no se haya visto la cadena", corrida_chica == 3);

        /* (c) la misma corrida, con pid exento (package manager / pid 0). */
        sotfs_graph_init(g);
        root = mknode(g);
        int ke[12];
        int de = mkdir_with(g, root, 12, ke);
        memset(&st, 0, sizeof(st));
        observe(g, &st, 5, 1, &o);
        int exentos = 0, corrida_exenta = 0;
        for (int i = 0; i < 5; ++i) {
            cut(g, de, ke[i]); observe(g, &st, 5, 1, &o);
            exentos += o.fired; corrida_exenta = o.run;
        }
        ok("un pid exento drena sin levantar alerta", exentos == 0);
        /* La exencion suprime el DISPARO, no la medicion: el drenaje de un
         * package manager tiene que seguir en el log, etiquetado. Sin esto,
         * la distribucion benigna --lo unico contra lo que se puede defender
         * un umbral-- desaparece de la evidencia. */
        ok("...pero la corrida se sigue midiendo igual", corrida_exenta == 5);
    }

    /* --- 12. Regla 1 · otro sotbox committeando en el medio no corta la cadena -- */
    {
        /* En el sistema real hay varios sotboxes committeando contra el mismo
         * grafo. Los agregados son por commit (globales), pero la cadena se lleva
         * por pid: si eso estuviera mal, el detector se apagaria solo apenas la
         * maquina tiene mas de un inquilino. */
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int root = mknode(g);
        int kids[12], ajeno[4];
        int dir = mkdir_with(g, root, 12, kids);
        int dj  = mkdir_with(g, root, 4, ajeno);
        sotfs_drain_state_t st; memset(&st, 0, sizeof(st));
        sotfs_drain_obs_t o;
        observe(g, &st, 5, 0, &o);
        int disparos = 0, paso = 0;
        for (int i = 0; i < 5; ++i) {
            /* pid 9 crea un archivo en otro directorio, entre medio */
            int nuevo = mknode(g); (void)mkedge(g, dj, nuevo, "x");
            observe(g, &st, 9, 0, &o);
            cut(g, dir, kids[i]);
            observe(g, &st, 5, 0, &o);
            if (o.fired) { ++disparos; paso = i + 1; }
        }
        ok("la cadena del pid 5 sobrevive a commits de otro pid",
           disparos == 1 && paso == SOTFS_DRAIN_RUN_MIN);
    }

    /* --- 13. el ransomware que RENOMBRA es invisible, y es un teorema ------ */
    {
        /* Este caso no prueba que el detector ande: prueba que hay una variante
         * que NINGUN detector topologico puede ver, para que nadie la busque
         * mejorando esta regla.
         *
         * El ransomware clasico renombra doc -> doc.enc en el mismo directorio.
         * En el grafo eso es: sacar la arista (padre, "doc"), poner la arista
         * (padre, "doc.enc"). Mismo padre, mismo inodo hijo. Ningun grado
         * cambia, E no cambia, ΔΣdeg² es cero y TODA κ del grafo queda
         * identica. No es que la regla sea gruesa: no hay nada que medir.
         *
         * Lo que SI tiene forma es la variante destructiva --borrar, o renombrar
         * sobre un nombre que ya existe, que da la misma aritmetica de grados que
         * un borrado. */
        sotfs_graph_t *g = &g_graph;
        sotfs_graph_init(g);
        int root = mknode(g);
        int kids[9], otros[4];
        int dir = mkdir_with(g, root, 9, kids);
        (void)mkdir_with(g, root, 4, otros);
        long E0, S0, E1, S1;
        sotfs_graph_curvature_aggregates(g, &E0, &S0);
        sotfs_graph_curvature_recompute_all(g);
        /* Por MULTICONJUNTO, no por ranura: los renames reciclan slots de arista
         * distintos, asi que comparar edges[i] contra edges[i] compara aristas
         * que no son la misma. Lo que el teorema afirma es que el conjunto de
         * curvaturas del grafo no cambia. */
        double antes[SOTFS_MAX_EDGES]; int n_antes = 0;
        for (int i = 0; i < SOTFS_MAX_EDGES; ++i)
            if (g->edges[i].id) antes[n_antes++] = g->edges[i].curvature;
        cmp_sort(antes, n_antes);
        /* renombrar los 9 en el lugar: misma arista, otro nombre */
        for (int i = 0; i < 9; ++i) {
            int eid = edge_between(g, dir, kids[i]);
            int nuevo = mkedge(g, dir, kids[i], "doc.enc");
            g->edges[eid - 1].id = 0;
            (void)nuevo;
        }
        sotfs_graph_curvature_aggregates(g, &E1, &S1);
        sotfs_graph_curvature_recompute_all(g);
        double desp[SOTFS_MAX_EDGES]; int n_desp = 0;
        for (int i = 0; i < SOTFS_MAX_EDGES; ++i)
            if (g->edges[i].id) desp[n_desp++] = g->edges[i].curvature;
        cmp_sort(desp, n_desp);
        int igual = (n_antes == n_desp);
        double peor = 0.0;
        for (int i = 0; i < n_antes && i < n_desp; ++i) {
            double d = desp[i] - antes[i];
            if (d < 0) d = -d;
            if (d > peor) peor = d;
        }
        if (E1 != E0 || S1 != S0) igual = 0;
        sotfs_drain_state_t st; memset(&st, 0, sizeof(st));
        sotfs_drain_obs_t o;
        sotfs_drain_observe(&st, 5, 0, E0, S0, &o);
        sotfs_drain_observe(&st, 5, 0, E1, S1, &o);
        printf("  (9 renames en el lugar · ΔE=%ld ΔΣdeg²=%ld · mayor cambio de κ = %.3f)\n",
               E1 - E0, S1 - S0, peor);
        ok("renombrar en el lugar no mueve NI UNA κ", igual && peor == 0.0);
        ok("...y por lo tanto la regla no lo ve, ni puede", o.fired == 0 && o.run == 0);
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
