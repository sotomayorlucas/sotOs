/*
 * sotOs · invariantes ejecutables del ciclo de vida de reply caps.
 * Espejo de formal/tla/CSpaceLifecycle.tla · ver include/orch/cap_invariants.h.
 */

#include <orch/cap_invariants.h>
#include <orch/sotbox.h>
#include <stdio.h>
#include <string.h>

#ifdef SOTOS_CAP_INVARIANTS_FATAL
#include <assert.h>
#endif

/* Espejo de `pool` + `live` del modelo, pero por sotBox: una sotBox no puede
 * liberar el cslot de otra, asi que la contabilidad es por caja. */
#define CAPINV_MAX_CAPS 64

static seL4_CPtr g_live[SOTBOX_MAX_SLOTS][CAPINV_MAX_CAPS];

/* Contadores de ACTIVIDAD.  Sin esto, "cero violaciones" es indistinguible de
 * "el instrumento nunca corrio" — que es como un chequeo correcto colgado de
 * una syscall que glibc no emite se hace pasar por un chequeo que pasa. */
static uint64_t g_n_alloc, g_n_release, g_n_check;

static uint64_t g_v_invoke_dead;     /* Teorema 1a */
static uint64_t g_v_double_free;     /* FreeFault */
static uint64_t g_v_orphan;          /* Teorema 1f */

/* Un slot fuera de rango no se puede contabilizar.  No es una violacion:
 * es que este modulo no aplica (sotBoxes efimeras sin slot asignado). */
static int box_of(struct lucas_state *st)
{
    if (!st) return -1;
    int i = ((sotbox_t *)st)->slot_index;
    if (i < 0 || i >= SOTBOX_MAX_SLOTS) return -1;
    return i;
}

static void violation(const char *inv, const char *site, struct lucas_state *st,
                      seL4_CPtr slot, uint64_t *counter)
{
    ++*counter;
    printf("[capinv] VIOLADO %s · site=%s slot=%lu pid=%d\n",
           inv, site, (unsigned long)slot,
           st ? ((sotbox_t *)st)->synthetic_pid : -1);
#ifdef SOTOS_CAP_INVARIANTS_FATAL
    assert(0 && "sotOs cap-lifecycle invariant violated");
#endif
}

void sotos_cap_alloc(struct lucas_state *st, seL4_CPtr slot, const char *site)
{
    int b = box_of(st);
    if (b < 0 || slot == 0) return;
    int freeidx = -1;
    for (int i = 0; i < CAPINV_MAX_CAPS; ++i) {
        if (g_live[b][i] == slot) return;          /* idempotente */
        if (g_live[b][i] == 0 && freeidx < 0) freeidx = i;
    }
    if (freeidx < 0) {
        /* El libro se lleno.  Eso NO es una violacion del invariante, es el
         * instrumento quedandose corto · decirlo en vez de fallar callado. */
        printf("[capinv] libro lleno (box=%d) · site=%s · contabilidad "
               "incompleta desde aca\n", b, site);
        return;
    }
    g_live[b][freeidx] = slot;
    ++g_n_alloc;
}

void sotos_cap_release(struct lucas_state *st, seL4_CPtr slot, const char *site)
{
    int b = box_of(st);
    if (b < 0 || slot == 0) return;
    for (int i = 0; i < CAPINV_MAX_CAPS; ++i) {
        if (g_live[b][i] == slot) { g_live[b][i] = 0; ++g_n_release; return; }
    }
    violation("FreeFault(s)=\"double-free-cslot\"", site, st, slot,
              &g_v_double_free);
}

int sotos_cap_check_live(struct lucas_state *st, seL4_CPtr slot,
                         const char *site)
{
    int b = box_of(st);
    if (b < 0) return 1;                  /* sin contabilidad · no opinamos */
    ++g_n_check;
    if (slot == 0) {
        violation("SendFault(s)=\"invoke-null-cap\"", site, st, slot,
                  &g_v_invoke_dead);
        return 0;
    }
    for (int i = 0; i < CAPINV_MAX_CAPS; ++i)
        if (g_live[b][i] == slot) return 1;
    violation("SendFault(s)=\"invoke-dead-cap\"", site, st, slot,
              &g_v_invoke_dead);
    return 0;
}

void sotos_cap_check_publish(struct lucas_state *st, seL4_CPtr cur,
                             seL4_CPtr next, const char *site)
{
    int b = box_of(st);
    if (b < 0) return;
    if (cur == 0 || cur == next) return;  /* el campo estaba libre */
    for (int i = 0; i < CAPINV_MAX_CAPS; ++i) {
        if (g_live[b][i] != cur) continue;
        /* `cur` sigue viva y el campo esta por dejar de nombrarla: queda
         * huerfana.  Nadie la libera y nadie despierta al hilo que la
         * espera — el deadlock de tar/dpkg documentado en state.h:518. */
        violation("NoOrphanSlot", site, st, cur, &g_v_orphan);
        return;
    }
}

uint64_t sotos_cap_violations(void)
{
    return g_v_invoke_dead + g_v_double_free + g_v_orphan;
}

void sotos_cap_report(void)
{
    printf("[capinv] TOTAL alloc=%lu release=%lu check=%lu · "
           "invoke-dead=%lu double-free=%lu orphan=%lu\n",
           (unsigned long)g_n_alloc,
           (unsigned long)g_n_release,
           (unsigned long)g_n_check,
           (unsigned long)g_v_invoke_dead,
           (unsigned long)g_v_double_free,
           (unsigned long)g_v_orphan);
}
