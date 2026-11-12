/* lucAs · la tabla GLOBAL de descripciones de archivo abiertas
 *
 * POSIX: el offset de un archivo vive en la DESCRIPCION (lo que open() crea), no en el descriptor; dup() y fork()
 * comparten la descripcion.  La tabla por caja (ofd_cursor[]) cubria dup, pero fork copia el struct entero y el hijo se
 * llevaba una COPIA del offset: `(echo uno; echo dos) > f` dejaba solo `dos` (cada hijo escribia desde el mismo 0), y
 * cualquier script con redireccion de salida se pisaba a si mismo.  Medido con tools/lucas-abi-probe-gate.py.
 *
 * Ahora cada descripcion tiene UNA entrada aca, nombrada por su id global (lucas_ofd_next_id); la caja guarda el indice
 * (ofd_gidx[]) para que el camino caliente de read/write sea O(1).  Las referencias globales cuentan RANURAS por caja:
 * dup dentro de una caja suma una referencia local, fork suma una global, el ultimo close (o el desmontaje de la caja)
 * la suelta y con ella el lock OFD que tuviera. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "state.h"

#define LUCAS_OFD_GLOBAL 4096

static struct { uint64_t id; int64_t cursor; uint32_t refs; } g_ofd[LUCAS_OFD_GLOBAL];

/* Entrada nueva con una referencia · devuelve el indice 1-based, 0 si no hay lugar */
uint16_t lucas_ofd_global_new(uint64_t id, int64_t initial)
{
    static uint32_t next = 0;
    for (uint32_t k = 0; k < LUCAS_OFD_GLOBAL; ++k) {
        uint32_t i = (next + k) % LUCAS_OFD_GLOBAL;
        if (g_ofd[i].refs == 0) {
            g_ofd[i].id = id; g_ofd[i].cursor = initial; g_ofd[i].refs = 1;
            next = (i + 1) % LUCAS_OFD_GLOBAL;
            return (uint16_t)(i + 1);
        }
    }
    printf("[ofd] tabla global llena (%d) · el offset de esta descripcion queda privado\n", LUCAS_OFD_GLOBAL);
    return 0;
}

int64_t *lucas_ofd_global_cursor(uint16_t gidx1)
{
    if (gidx1 == 0 || gidx1 > LUCAS_OFD_GLOBAL || g_ofd[gidx1 - 1].refs == 0) return NULL;
    return &g_ofd[gidx1 - 1].cursor;
}

uint64_t lucas_ofd_global_id(uint16_t gidx1)
{
    if (gidx1 == 0 || gidx1 > LUCAS_OFD_GLOBAL || g_ofd[gidx1 - 1].refs == 0) return 0;
    return g_ofd[gidx1 - 1].id;
}

void lucas_ofd_global_addref(uint16_t gidx1)
{
    if (gidx1 == 0 || gidx1 > LUCAS_OFD_GLOBAL || g_ofd[gidx1 - 1].refs == 0) return;
    g_ofd[gidx1 - 1].refs++;
}

/* La ultima referencia suelta el lock OFD (vive lo que vive la descripcion) */
void lucas_ofd_global_release(uint16_t gidx1)
{
    if (gidx1 == 0 || gidx1 > LUCAS_OFD_GLOBAL || g_ofd[gidx1 - 1].refs == 0) return;
    if (--g_ofd[gidx1 - 1].refs == 0) {
        extern void lucas_reclock_release_ofd(uint64_t ofd_id);
        lucas_reclock_release_ofd(g_ofd[gidx1 - 1].id);
        memset(&g_ofd[gidx1 - 1], 0, sizeof(g_ofd[0]));
    }
}

/* fork(2): el hijo nombra las mismas descripciones que el padre · una referencia mas por ranura usada */
void lucas_ofd_box_forked(lucas_state_t *child)
{
    for (int i = 0; i < LUCAS_MAX_FDS; ++i)
        if (child->ofd_refs[i] > 0) lucas_ofd_global_addref(child->ofd_gidx[i]);
}

/* desmontaje de la caja: suelta todas sus ranuras (close no corrio para ellas) */
void lucas_ofd_box_teardown(lucas_state_t *st)
{
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->ofd_refs[i] > 0) lucas_ofd_global_release(st->ofd_gidx[i]);
        st->ofd_refs[i] = 0; st->ofd_gidx[i] = 0; st->ofd_id[i] = 0;
    }
}
