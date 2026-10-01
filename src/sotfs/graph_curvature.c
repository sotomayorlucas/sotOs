/*
 * sotOs · sotFS- · Ollivier-Ricci curvature monitor (Forman approx).
 *
 * For an unweighted undirected graph the Forman-Ricci  on edge e=xy is:
 *
 *   _F(xy) = deg(x) + deg(y) - |triangles through xy| - 2
 *
 * QUE MIDE ESTO, Y QUE NO. Sobre un ARBOL (que es lo que es un FS: sin
 * triangulos) la formula colapsa a κ(xy) = deg(x) + deg(y) - 2, asi que la
 * curvatura NO agrega informacion sobre los grados · es un monitor de
 * distribucion de grados con otro nombre. Conviene decirlo de entrada porque
 * las tres lecturas que este comentario daba antes eran falsas:
 *
 *   "κ < 0 · puente entre subgrafos"  →  κ nunca es negativa. Demostrado
 *       en sotfs_graph_curvature_forman() abajo y fijado como test de host
 *       (test_curvature.c caso 8). De ahi que la Regla 2 (LATERAL, κ < -1.0)
 *       fuera codigo muerto demostrable: se retiro.
 *   "Ransomware → la media de κ se desploma"  →  la media se diluye con
 *       1/E y con E ~ 2048 no se desploma nunca. Medido: la mayor caida no
 *       exenta de un arranque entero fue 0.199 contra un umbral de 2.000.
 *       La Regla 1 se reescribio como una regla LOCAL (ver
 *       sotfs_drain_observe en el header).
 *   "Exfil staging → pico de κ positiva en /tmp"  →  no hay ninguna regla
 *       implementada para esto. Era una linea de spec, no de codigo.
 */
#include <sotfs/graph_curvature.h>
#include <sotfs/op_log.h>
#include <string.h>   /* memset · the neighbour-mark scratch below */
#include <stdio.h>
#include <stdint.h>

/* sotFS- · anomaly notify hook · implemented in lucas/backends_sotfs.c
 * (which has full sotKernel includes).  Declared here as a weak symbol so
 * sotos-sotfs compiles without autoconf/sotKernel headers.
 *
 * CURVATURE-AUTOPROMOTE · pid is the calling sotbox synthetic_pid (0 = system). */
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity) __attribute__((weak));
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity)
{
    (void)pid; (void)rule_kind; (void)severity; /* default no-op stub */
}

/* True when `pid` is exempt from the RANSOMWARE/LATERAL curvature alert — a
 * package-manager box (apk/apt) whose install legitimately does mass file ops.
 * Weak default 0 (host unit test); orch overrides it via the sotbox table. */
int sotfs_curvature_exempt(uint32_t pid) __attribute__((weak));
int sotfs_curvature_exempt(uint32_t pid) { (void)pid; return 0; }

extern sotfs_graph_t *backends_sotfs_get_graph(void);  /* exposed by backends_sotfs */

/* Scratch shared by the routines below.  This module is only ever entered from
 * orch's single thread (the fault loop), so one set of buffers is safe and
 * keeps ~6 KiB off the stack.  Values are always rebuilt before use. */
static uint8_t s_nx[SOTFS_MAX_INODES + 1];
static uint8_t s_ny[SOTFS_MAX_INODES + 1];
static int     s_deg[SOTFS_MAX_INODES + 1];
static int     s_deg_valid;   /* 1 only while recompute_all owns s_deg */

/* Degree of node n (count of edges where parent_id == n OR child_id == n).
 *
 * Uses the table recompute_all builds when it is valid, so a full pass costs
 * one O(E) degree sweep instead of two O(E) scans per edge.  Outside that
 * window it falls back to the direct scan, so sotfs_graph_curvature_forman()
 * remains correct when called on its own. */
static int degree(const sotfs_graph_t *g, int n)
{
    if (s_deg_valid && n >= 1 && n <= SOTFS_MAX_INODES) return s_deg[n];
    int d = 0;
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        if (g->edges[i].id == 0) continue;
        if (g->edges[i].parent_id == n || g->edges[i].child_id == n) ++d;
    }
    return d;
}

/* Count triangles through edge e (= number of common neighbors of e.parent_id
 * and e.child_id, excluding the two endpoints themselves). */
static int triangles_through(const sotfs_graph_t *g, int edge_id)
{
    if (edge_id < 1 || edge_id > SOTFS_MAX_EDGES) return 0;
    const sotfs_edge_t *e = &g->edges[edge_id - 1];
    if (e->id == 0) return 0;
    int x = e->parent_id, y = e->child_id;

    /* Mark the neighbours of x and of y in ONE pass over the edge table, then
     * intersect.  The previous shape was a nested scan — for each of the N
     * candidate nodes it re-walked all E edges — making this O(N*E) per edge
     * and recompute_all() O(E*N*E): with the current caps (N=1024, E=2048)
     * that is ~4.3e9 inner steps per filesystem mutation, on a path an
     * attacker drives simply by writing files.  Marking is O(E), the
     * intersection is O(N), and the result is identical (verified edge by edge
     * against an independent reference in src/test/curvature_host). */
    memset(s_nx, 0, sizeof(s_nx));
    memset(s_ny, 0, sizeof(s_ny));
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        const sotfs_edge_t *e2 = &g->edges[i];
        if (e2->id == 0) continue;
        int p = e2->parent_id, c = e2->child_id;
        int p_ok = (p >= 1 && p <= SOTFS_MAX_INODES);
        int c_ok = (c >= 1 && c <= SOTFS_MAX_INODES);
        if (p == x && c_ok) s_nx[c] = 1;
        if (c == x && p_ok) s_nx[p] = 1;
        if (p == y && c_ok) s_ny[c] = 1;
        if (c == y && p_ok) s_ny[p] = 1;
    }

    int count = 0;
    for (int z = 1; z <= SOTFS_MAX_INODES; ++z) {
        if (z == x || z == y) continue;
        if (g->inodes[z - 1].id == 0) continue;
        if (s_nx[z] && s_ny[z]) ++count;
    }
    return count;
}

double sotfs_graph_curvature_forman(const sotfs_graph_t *g, int edge_id)
{
    if (edge_id < 1 || edge_id > SOTFS_MAX_EDGES) return 0.0;
    const sotfs_edge_t *e = &g->edges[edge_id - 1];
    if (e->id == 0) return 0.0;
    int dx  = degree(g, e->parent_id);
    int dy  = degree(g, e->child_id);
    int tri = triangles_through(g, edge_id);
    /* κ_F = dx + dy - triangles - 2.  Restar 2 hace que una arista de
     * arbol pura (dx=1, dy=1, tri=0) de κ = 0.
     *
     * LO QUE DECIA ESTE COMENTARIO Y NO ES CIERTO: "un puente entre clusters
     * da κ < 0". Esta formula NUNCA devuelve un valor negativo, y se
     * demuestra en tres lineas: degree() cuenta la propia arista xy, y cada
     * vecino comun z aporta la arista xz a dx y la yz a dy, asi que
     * dx >= 1+tri y dy >= 1+tri, de donde
     *     κ >= (1+tri) + (1+tri) - tri - 2 = tri >= 0.
     * La igualdad solo se da con tri=0 y ambos extremos de grado 1.
     *
     * No es una imprecision de redaccion: sotFS-θ Rule 2 dispara con
     * min_κ < -1.0, o sea que es codigo muerto demostrable, y el comentario
     * era la razon por la que nadie lo noto. Queda fijado como test en
     * src/test/curvature_host/test_curvature.c (caso 8, corre en host con cc):
     * medido, min κ = 1.0 sobre 259 aristas de 12 grafos con cuerdas.
     *
     * Si alguien cambia la formula para que Rule 2 pueda disparar, ese test
     * falla y avisa. */
    return (double)(dx + dy - tri) - 2.0;
}

void sotfs_graph_curvature_recompute_all(sotfs_graph_t *g)
{
    /* Build the degree table once for the whole pass.  Topology does not change
     * inside this loop, so every degree() below is a lookup rather than a scan
     * of the edge table — two of which used to run per edge. */
    memset(s_deg, 0, sizeof(s_deg));
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0) continue;
        if (e->parent_id >= 1 && e->parent_id <= SOTFS_MAX_INODES) ++s_deg[e->parent_id];
        if (e->child_id  >= 1 && e->child_id  <= SOTFS_MAX_INODES) ++s_deg[e->child_id];
    }
    s_deg_valid = 1;

    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        if (g->edges[i].id == 0) {
            g->edges[i].curvature = 0.0;
            continue;
        }
        g->edges[i].curvature = sotfs_graph_curvature_forman(g, g->edges[i].id);
    }

    /* Drop the table so a later standalone forman() call recomputes degrees
     * from the live graph instead of trusting a snapshot. */
    s_deg_valid = 0;
}

void sotfs_graph_curvature_recompute_local(sotfs_graph_t *g, int node_id)
{
    /* Recompute  on every edge touching node_id. */
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0) continue;
        if (e->parent_id == node_id || e->child_id == node_id) {
            e->curvature = sotfs_graph_curvature_forman(g, e->id);
        }
    }
}

double sotfs_graph_curvature_mean(const sotfs_graph_t *g)
{
    double sum = 0.0;
    int    n   = 0;
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        if (g->edges[i].id == 0) continue;
        sum += g->edges[i].curvature;
        ++n;
    }
    if (n == 0) return 0.0;
    return sum / (double)n;
}

int sotfs_graph_curvature_min_edge(const sotfs_graph_t *g, double *out_kappa)
{
    int    found = 0;
    double min_k = 0.0;
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        if (g->edges[i].id == 0) continue;
        if (!found || g->edges[i].curvature < min_k) {
            min_k = g->edges[i].curvature;
            found = g->edges[i].id;
        }
    }
    if (out_kappa) *out_kappa = min_k;
    return found;
}

/* sotFS-θ · baseline de la media. La regla que la usaba se retiro; el numero
 * se sigue calculando SOLO para que el instrumento de margen pueda seguir
 * imprimiendo cuanto le faltaba para disparar. */
static double g_last_mean_k   = 0.0;
static int    g_have_baseline = 0;

/* ---- sotFS-θ · agregados de grado ---------------------------------------- */
static int s_agg_deg[SOTFS_MAX_INODES + 1];

void sotfs_graph_curvature_aggregates(const sotfs_graph_t *g,
                                      long *out_edges, long *out_sumdeg2)
{
    long E = 0, S = 0;
    if (g) {
        memset(s_agg_deg, 0, sizeof(s_agg_deg));
        for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
            const sotfs_edge_t *e = &g->edges[i];
            if (e->id == 0) continue;
            ++E;
            if (e->parent_id >= 1 && e->parent_id <= SOTFS_MAX_INODES)
                ++s_agg_deg[e->parent_id];
            if (e->child_id >= 1 && e->child_id <= SOTFS_MAX_INODES)
                ++s_agg_deg[e->child_id];
        }
        for (int v = 1; v <= SOTFS_MAX_INODES; ++v)
            S += (long)s_agg_deg[v] * (long)s_agg_deg[v];
    }
    if (out_edges)   *out_edges = E;
    if (out_sumdeg2) *out_sumdeg2 = S;
}

/* sotFS-θ · Regla 1 · ver el comentario largo en graph_curvature.h. Pura a
 * proposito: el estado entra por puntero y el grafo no entra · asi la regla se
 * ejercita entera en host sin sotKernel y sin arrancar la maquina. */
void sotfs_drain_observe(sotfs_drain_state_t *st, uint32_t pid, int exempt,
                         long edges, long sumdeg2, sotfs_drain_obs_t *out)
{
    sotfs_drain_obs_t o;
    o.delta_edges = 0; o.kappa_gone = -1; o.kappa_first = -1;
    o.run = 0; o.fired = 0;
    if (!st) { if (out) *out = o; return; }

    if (st->have_prev) {
        long dE = edges   - st->prev_edges;
        long dS = sumdeg2 - st->prev_sumdeg2;
        o.delta_edges = dE;
        /* Exactamente UNA arista removida · ΔΣdeg² = -2(a+b-1), de donde
         * κ = a+b-tri-2 = (-ΔΣdeg²/2) - 1 - tri. El guard dE == -1 es lo que
         * hace segura la inversion: cualquier commit que mueva mas de una
         * arista (o ninguna, como un write) no la intenta. */
        if (dE == -1 && dS < 0 && ((-dS) % 2) == 0)
            o.kappa_gone = ((-dS) / 2) - 1;
    }
    st->prev_edges = edges; st->prev_sumdeg2 = sumdeg2; st->have_prev = 1;

    /* La cadena se sigue SIEMPRE, tambien para los pid exentos y para el pid 0.
     * Suprimir la medicion junto con la alerta seria perder justo la
     * distribucion benigna, que es lo unico que permite defender un umbral:
     * el drenaje de un package manager tiene que quedar en el log, etiquetado,
     * no borrado. Lo que la exencion suprime es el DISPARO, mas abajo. */
    if (o.kappa_gone < 0 || pid >= (uint32_t)SOTFS_DRAIN_MAX_PID) {
        if (out) *out = o;
        return;
    }

    /* La cadena: vaciar un mismo directorio baja su grado de a uno, asi que la
     * κ del proximo borrado es exactamente la anterior menos uno. */
    if (st->run[pid] > 0 && o.kappa_gone == st->last_k[pid] - 1) {
        st->run[pid]++;
    } else {
        st->run[pid]      = 1;
        st->first_k[pid]  = o.kappa_gone;
        st->announced[pid] = 0;
    }
    st->last_k[pid] = o.kappa_gone;
    o.run         = st->run[pid];
    o.kappa_first = st->first_k[pid];

    /* first_k, no kappa_gone: el umbral pregunta por el tamano del directorio
     * AL EMPEZAR el drenaje, y κ baja mientras se vacia. Una sola vez por
     * corrida · el drenaje sigue y no queremos una alerta por borrado. */
    if (!exempt && !st->announced[pid] && o.run >= SOTFS_DRAIN_RUN_MIN &&
        st->first_k[pid] >= SOTFS_DRAIN_HUB_MIN) {
        st->announced[pid] = 1;
        o.fired = 1;
    }
    if (out) *out = o;
}

static sotfs_drain_state_t g_drain;

/* Called from the eight explicit commit sites in lucas/backends_sotfs.c, NOT
 * from sto_local::sto_commit · ese comentario estaba stale y sobrevivio a la
 * revision porque nadie corrio el grep: `grep -rn curvature_on_commit src/
 * include/` da los 8 sitios, la definicion y el header, y sto_commit no esta.
 * CURVATURE-AUTOPROMOTE · pid attributes the commit to the calling sotbox
 * (0 = operator/bootstrap; >0 = sotbox synthetic_pid). */
void sotfs_graph_curvature_on_commit(uint32_t pid, const char *op_name)
{
    sotfs_graph_t *g = backends_sotfs_get_graph();
    if (!g) return;

    /* ── SOLO SI LA ESTRUCTURA CAMBIO ─────────────────────────────────────
     *
     * La curvatura de Forman sale de `degree()` y `triangles_through()`: es
     * TOPOLOGIA pura, no mira el tamaño ni el contenido de ningun archivo.  Un
     * write(2) no puede moverla.  Aun asi se recalculaba en cada commit, con un
     * barrido O(E^2) sobre todas las aristas.
     *
     * Medido en la suite gVisor: el 89% del coste de un write de un byte era
     * esto (36 M de ciclos), y los seis casos de MMapFileTest —que llenan una
     * pagina de a un byte— se llevaban 4.3 de los 7 minutos de la suite.  Ese
     * era el techo que dejaba 73 casos sin llegar a correr.
     *
     * Ademas corrige una atribucion: la regla LATERAL mira el MINIMO global y
     * se disparaba en CADA operacion mientras existiera una arista puente, aun
     * sin cambiar nada — su propio comentario dice «a single NEW edge».  Ahora
     * se evalua cuando la estructura cambia, que es cuando puede haber una
     * arista nueva. */
    {
        extern unsigned long sotfs_graph_topology_gen(void);
        static unsigned long last_gen; static int have_gen;
        unsigned long gen = sotfs_graph_topology_gen();
        if (have_gen && gen == last_gen) return;   /* nada se movio */
        last_gen = gen; have_gen = 1;
    }

    sotfs_graph_curvature_recompute_all(g);  /* solo en cambios de estructura */
    double mean_k       = sotfs_graph_curvature_mean(g);
    double min_k        = 0.0;
    int    min_edge_id  = sotfs_graph_curvature_min_edge(g, &min_k);

    /* Print integer-multiplied curvature to avoid floating-point printf
     * issues in our minimal libc setup (printf %f may not be linked).
     * Values are scaled to milli-units (×1000) and split into integer
     * parts so the sign is always explicit. */
    int mean_raw = (int)(mean_k * 1000.0);
    int min_raw  = (int)(min_k  * 1000.0);

    /* Split into sign + whole + frac for clean formatting. */
    const char *mean_sign = (mean_raw < 0) ? "-" : "";
    const char *min_sign  = (min_raw  < 0) ? "-" : "";
    int mean_abs = mean_raw < 0 ? -mean_raw : mean_raw;
    int min_abs  = min_raw  < 0 ? -min_raw  : min_raw;

    /* C1 · human reading of the mean curvature so the number isn't bare:
     * >0 → tight cluster, ≈0 → tree-like backbone, <0 → fragmenting. */
    const char *interp = (mean_k >  0.5) ? "tight cluster (healthy structure)"
                       : (mean_k < -0.5) ? "fragmenting · bridges forming (watch)"
                       :                   "tree-like backbone (normal)";
    if (sot_burst_ok(SOT_BURST_CURV, sot_burst_ident_str(op_name)))
    printf("[graph-curvature] op=%s mean_k=%s%d.%03d min_edge=%d min_k=%s%d.%03d · %s\n",
           op_name,
           mean_sign, mean_abs / 1000, mean_abs % 1000,
           min_edge_id,
           min_sign, min_abs / 1000, min_abs % 1000,
           interp);

    /* Las dos reglas de sotFS-θ miran una caja ATACANTE (pid > 0). Dos fuentes
     * benignas de operaciones masivas NO tienen que levantar alerta:
     *   · pid == 0 · la actividad del propio honeypot (el sembrado de carnada en
     *     sotfs:init crea medical-records.enc y companhia). Es la decepcion
     *     armandose, no un ataque.
     *   · una caja de package manager viva (apk/apt · pkg_install) desempaquetando:
     *     muchas creaciones y renombres, la misma forma que el ransomware. */
    int curv_exempt = (pid == 0) || sotfs_curvature_exempt(pid);

    /* sotFS-θ · Regla 1 · RANSOMWARE, reescrita como regla LOCAL.
     *
     * La version anterior pedia que la MEDIA de κ sobre todas las aristas cayera
     * 2.0 en un commit. No disparo nunca, y el instrumento de abajo dice por que:
     * sobre un arranque completo (1024 commits) la mayor caida no exenta fue
     * 0.199. No era calibracion: borrar una hoja de un directorio de grado a mueve
     * la media (2a - m - 2)/(E - 1), o sea O(1/E), y E llega a 2048. Para tocar el
     * umbral hacia falta un directorio de ~1024 entradas.
     *
     * Ahora la regla mira la arista que se fue, no el promedio. Su κ sale exacta
     * de los agregados (ver graph_curvature.h), y vaciar un mismo directorio deja
     * una cadena k, k-1, k-2, ... que los borrados sueltos no dejan.
     *
     * PRESUPUESTO, porque acota el umbral y no es negociable: el motor de anomalia
     * puntua cada unlink con 2,4,6,8,10,12 (burst), asi que una caja que arranca en
     * score 0 cruza T2=40 en el SEXTO borrado, y en Tier 2 backends_sotfs.c dropea
     * el unlink ANTES de sto_local_begin · no hay commit y este hook no corre. O
     * sea: el detector tiene cinco borrados para decidir. Por eso RUN_MIN es 3. */
    long E_now = 0, S_now = 0;
    sotfs_graph_curvature_aggregates(g, &E_now, &S_now);
    sotfs_drain_obs_t obs;
    sotfs_drain_observe(&g_drain, pid, curv_exempt, E_now, S_now, &obs);

    /* Toda corrida de 2 o mas queda en el log aunque no dispare: es la unica forma
     * de conocer la distribucion benigna en vez de suponerla. */
    if (obs.run >= 2)
        printf("[sotfs-θ] drenaje · pid=%u corrida=%d κ0=%d κ=%d op=%s%s\n",
               (unsigned int)pid, obs.run, (int)obs.kappa_first,
               (int)obs.kappa_gone, op_name,
               curv_exempt ? " (exento)" : "");

    static unsigned g_alerts;
    if (obs.fired) {
        g_alerts++;
        printf("[sotfs-θ] RANSOMWARE candidate · %d borrados encadenados en un mismo "
               "directorio · κ0=%d κ=%d · op=%s pid=%u\n",
               obs.run, (int)obs.kappa_first, (int)obs.kappa_gone,
               op_name, (unsigned int)pid);
        /* severidad en mili-unidades, igual que la regla vieja, para que
         * anomaly-ext no tenga que distinguir de donde viene. */
        sotfs_graph_curvature_anomaly_notify(pid, 1, (int)(obs.kappa_first * 1000));
    }

    /* EL MARGEN DE LA REGLA, VISIBLE EN CADA ARRANQUE.
     *
     * La regla vieja se volvio inalcanzable en silencio y la suite de humo lo leyo
     * como ruido durante meses. Esta linea existe para que no vuelva a pasar: dice
     * en cada arranque cual fue la corrida de drenaje mas larga que produjo trafico
     * NO exento, contra el umbral que hace falta. Si el numero se queda corto, el
     * detector esta muerto otra vez y el arranque lo dice.
     *
     * La segunda linea es la epitafio de la regla vieja: sigue midiendo su caida
     * de la media para que quede constancia de cuanto le faltaba. */
    {
        static unsigned n_all, n_exempt;
        static int max_elig;
        static int max_run, max_run_k0; static unsigned max_run_pid;
        static int max_run_ex, max_run_ex_k0;
        n_all++;
        if (curv_exempt) n_exempt++;
        if (g_have_baseline && !curv_exempt) {
            int d = (int)((g_last_mean_k - mean_k) * 1000.0);
            if (d > max_elig) max_elig = d;
        }
        if (!curv_exempt && obs.run > max_run) {
            max_run     = obs.run;
            max_run_k0  = (int)obs.kappa_first;
            max_run_pid = (unsigned int)pid;
        }
        if (curv_exempt && obs.run > max_run_ex) {
            max_run_ex    = obs.run;
            max_run_ex_k0 = (int)obs.kappa_first;
        }
        /* 128 y despues cada 512, no "cada 1024": un arranque que se corta
         * por presupuesto de tiempo llega a ~730 commits y con el periodo de
         * 1024 el instrumento no imprimia NUNCA · justo en la corrida donde
         * mas falta hace saber si la regla estaba viva. El numero de commits
         * va en la linea, asi que el lector sabe sobre que muestra habla. */
        if (n_all == 128u || (n_all % 512u) == 0u) {
            /* EL VEREDICTO TIENE TRES ESTADOS, NO DOS, y con dos mentia.
             * Esta linea se imprime a los 128 commits, cuando todavia todo el
             * trafico es el arranque sembrando su propia carnada (exento). Con
             * solo "alcanza / no alcanza" decia LA REGLA NO PUDO DISPARAR, y
             * despues la regla disparaba dos veces en el mismo arranque: la
             * ultima linea que el operador leia contradecia lo que habia
             * pasado. Si no hubo NI UN commit elegible, lo honesto es decir que
             * todavia no se midio nada, no dar un veredicto. Y el conteo de
             * alertas va en la linea para que el instrumento no pueda volver a
             * afirmar que la regla esta muerta mientras esta disparando. */
            int elegibles = (int)(n_all - n_exempt);
            const char *veredicto =
                (elegibles == 0) ? " · sin trafico no exento todavia"
              : (max_run >= SOTFS_DRAIN_RUN_MIN &&
                 max_run_k0 >= SOTFS_DRAIN_HUB_MIN) ? ""
              : " · LA REGLA NO PUDO DISPARAR";
            printf("[sotfs-θ] margen · %u commits, %u exentos · corrida de drenaje "
                   "mas larga no exenta = %d (κ0=%d pid=%u) · umbral corrida>=%d "
                   "κ0>=%d · %u alerta(s)%s\n",
                   n_all, n_exempt, max_run, max_run_k0, max_run_pid,
                   SOTFS_DRAIN_RUN_MIN, SOTFS_DRAIN_HUB_MIN, g_alerts, veredicto);
            /* La corrida exenta mas larga es la que dice cuanto trabajo
             * benigno tiene exactamente la misma forma que un ataque. Sin
             * este numero, "el umbral separa bien" es una creencia. */
            printf("[sotfs-θ] margen · la corrida exenta mas larga fue %d (κ0=%d) · "
                   "trabajo benigno con la MISMA forma que la firma\n",
                   max_run_ex, max_run_ex_k0);
            printf("[sotfs-θ] margen · regla retirada (caida de la MEDIA): mayor caida "
                   "no exenta = %d.%03d contra umbral 2.000 · por eso se retiro\n",
                   max_elig / 1000, (max_elig < 0 ? -max_elig : max_elig) % 1000);
        }
    }

    /* sotFS-θ · Regla 2 (LATERAL, una arista nueva con κ < -1.0) · RETIRADA.
     * No estaba mal calibrada: era inalcanzable. κ = dx + dy - tri - 2 con
     * dx >= 1+tri y dy >= 1+tri da κ >= tri >= 0, asi que ningun grafo la puede
     * disparar. La demostracion esta en sotfs_graph_curvature_forman() y queda
     * fijada como test de host (test_curvature.c caso 8: min κ = 1.0 sobre 259
     * aristas de 12 grafos con cuerdas). Si alguien cambia la formula, ese test
     * falla y avisa que la regla dejo de ser codigo muerto. */

    g_last_mean_k   = mean_k;
    g_have_baseline = 1;
}
