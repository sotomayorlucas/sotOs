/*
 * sotOs · registro de parks POR HILO.
 *
 * Existe porque `state` y `waiting_reply_cap` son un campo por sotBox y el
 * hecho que registran es por hilo.  El detalle del problema, los dos
 * contraejemplos que lo encontraron y por que el arreglo de pipe quedo a
 * medias estan en src/lucas/state.h, junto a la declaracion de parks[].
 *
 * El modelo formal correspondiente es formal/tla/CSpaceLifecycle.tla · los
 * invariantes ParkedThreadIsWakeable (1e) y NoOrphanSlot (1f).  Si este
 * archivo cambia, ese modelo cambia con el.
 */

#include "state.h"
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */
#include <vka/vka.h>
#include <vka/capops.h>
#include <stdio.h>
#include <string.h>

/* Registra un park.  `tcb` es el hilo que se bloquea, no el principal de la
 * caja: en una caja multihilo no son el mismo, y despertar al principal fue
 * exactamente uno de los bugs.  Devuelve el indice, o -1 si la tabla esta
 * llena (el llamador sigue por el camino compartido de siempre). */
int lucas_park_record(lucas_state_t *st, seL4_CPtr tcb, seL4_CPtr reply_cap,
                      int kind, int owns_cslot)
{
    if (!st || kind == LUCAS_PARK_NONE || reply_cap == 0) return -1;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i) {
        if (st->parks[i].kind != LUCAS_PARK_NONE) continue;
        st->parks[i].tcb        = tcb;
        st->parks[i].reply_cap  = reply_cap;
        st->parks[i].kind       = (uint8_t)kind;
        st->parks[i].owns_cslot = (uint8_t)(owns_cslot ? 1 : 0);
        return i;
    }
    printf("[park] tabla llena (pid=%d kind=%d) · cae al campo compartido\n",
           st->synthetic_pid, kind);
    return -1;
}

/* Primer park de este tipo, o -1.  Reemplaza a `st->state == WAITING_FOR_X`
 * como guarda de los caminos de despertar: el estado compartido lo pisa
 * cualquier hermano, esto no. */
int lucas_park_find(lucas_state_t *st, int kind)
{
    if (!st) return -1;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i)
        if (st->parks[i].kind == (uint8_t)kind) return i;
    return -1;
}

/* Saca la entrada y devuelve su reply cap, liberando el cslot si la entrada
 * era dueña.  El Send lo hace el llamador ANTES de esto: seL4 consume la
 * reply cap al enviar, asi que liberar primero seria invocar una cap muerta
 * — el Teorema 1a del modelo. */
void lucas_park_clear(lucas_state_t *st, int idx)
{
    if (!st || idx < 0 || idx >= LUCAS_PARKS_MAX) return;
    if (st->parks[idx].owns_cslot && st->parks[idx].reply_cap && st->vka) {
        cspacepath_t p;
        vka_cspace_make_path(st->vka, st->parks[idx].reply_cap, &p);
        seL4_CNode_Delete(p.root, p.capPtr, p.capDepth);
        sotos_cap_release(st, st->parks[idx].reply_cap, "park_clear");
        vka_cspace_free(st->vka, st->parks[idx].reply_cap);
    }
    /* Una espera de RECV que se cierra por CUALQUIER camino (dato, EINTR, parada,
     * recvfrom de DNS) deja de ser un read() de TCP estacionado.  Sin esto un
     * EINTR dejaba el flag puesto: el read siguiente no se estacionaba (EAGAIN,
     * el bug que el flag vino a arreglar) y la reanudacion de TCP completaba con
     * EBADF un recvfrom ajeno. */
    if (st->parks[idx].kind == LUCAS_PARK_RECV) st->waiting_recv_tcp = 0;
    /* OBSD- · junk on free · la entrada entera, no solo kind. */
    memset(&st->parks[idx], 0, sizeof(st->parks[idx]));
}

/* Despierta al hilo parkeado en `kind` y cierra su entrada.  El Send va sobre
 * LA CAP DE LA ENTRADA, no sobre el campo compartido: un hermano que parkeo en
 * otra cosa pudo haberlo pisado, y ese es el bug entero.  Devuelve 1 si
 * despertó a alguien, 0 si no habia nadie parkeado en `kind`.
 *
 * Si el libro de caps dice que la cap ya no esta viva, NO la invoca: reporta y
 * cierra la entrada.  Un hilo colgado con el motivo en el log es preferible a
 * "Invocation of invalid cap" en el supervisor — y el Teorema 1a es exactamente
 * la promesa de que esto no deberia pasar. */
int lucas_park_wake(lucas_state_t *st, int kind)
{
    int idx = lucas_park_find(st, kind);
    if (idx < 0) return 0;
    seL4_CPtr rcap = st->parks[idx].reply_cap;
    if (!sotos_cap_check_live(st, rcap, "park_wake/Send")) {
        memset(&st->parks[idx], 0, sizeof(st->parks[idx]));
        return 0;
    }
    seL4_Send(rcap, seL4_MessageInfo_new(0, 0, 0, 0));
    /* El campo compartido deja de nombrarla ANTES de liberar el cslot, para que
     * un sotbox_drop_waiting_reply_cap posterior no la libere de nuevo. */
    if (st->waiting_reply_cap == rcap) st->waiting_reply_cap = 0;
    lucas_park_clear(st, idx);
    return 1;
}

/* Deja de nombrar una cap que YA libero otro camino.
 *
 * Un park guarda su reply cap en la entrada Y en el campo compartido
 * `waiting_reply_cap`.  Cuando el campo compartido se suelta
 * (sotbox_drop_waiting_reply_cap) el cslot se libera, pero la entrada del park
 * seguia nombrandolo — y el siguiente lucas_park_clear lo liberaba OTRA VEZ.
 *
 * El libro de caps lo vio solo: `[capinv] VIOLADO FreeFault(s)=
 * "double-free-cslot" · site=park_clear`, una vez por arranque, en el shell
 * interactivo.  Es el mismo defecto de siempre — una cap con dos registros —
 * y es exactamente lo que los invariantes ejecutables existen para atrapar.
 *
 * No libera nada: el que llama ya lo hizo. */
void lucas_parks_forget_cap(lucas_state_t *st, seL4_CPtr cap)
{
    if (!st || cap == 0) return;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i)
        if (st->parks[i].kind != LUCAS_PARK_NONE && st->parks[i].reply_cap == cap)
            memset(&st->parks[i], 0, sizeof(st->parks[i]));
}

/* Teardown · libera TODOS los cslots que los parks todavia tengan.  Sin
 * esto, una caja destruida con hilos parkeados se lleva sus cslots puestos:
 * es la fuga que NoOrphanSlot prohibe, movida del campo compartido a la
 * tabla.  sotbox_drop_waiting_reply_cap sigue cubriendo el campo compartido
 * para los caminos que todavia no migraron. */
void lucas_parks_release_all(lucas_state_t *st)
{
    if (!st) return;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i)
        if (st->parks[i].kind != LUCAS_PARK_NONE) lucas_park_clear(st, i);
}

/* === Parks de lectura sobre un descriptor de eventos ======================
 *
 * timerfd, signalfd e inotify bloquean en read() hasta que haya algo que
 * entregar.  Es UNA sola forma de parkear y de despertar para los tres: el
 * handler guarda a donde copiar (fdevent_wait_*), y quien produce el evento
 * (timers.c, signals.c, inotify.c) copia y despierta con el largo.  Con
 * O_NONBLOCK ninguno llega aca. */
#include <lucas/park.h>
#include <vka/vka.h>
#include <vka/capops.h>
#include <lucas/syscalls.h>
#include <orch/sotbox.h>

int64_t lucas_fdevent_park(lucas_state_t *st, int kind, int fd, uint64_t buf_vaddr, uint64_t count)
{
    seL4_CPtr cslot;
    if (vka_cspace_alloc(st->vka, &cslot) != 0) return -(int64_t)11;   /* -EAGAIN */
    {
        cspacepath_t cpath;
        vka_cspace_make_path(st->vka, cslot, &cpath);
        if (seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth) != 0) {
            vka_cspace_free(st->vka, cslot);
            return -(int64_t)11;
        }
    }
    sotos_cap_alloc(st, cslot, "fdevent/park");
    SOTOS_ASSERT_SHARED_FREE(st, st->waiting_reply_cap, cslot, "fdevent/park publish");
    st->waiting_reply_cap = cslot;
    seL4_CPtr tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    lucas_park_record(st, tcb, cslot, kind, 1);
    st->waiting_parked_tcb     = tcb;
    st->fdevent_wait_tcb       = tcb;
    st->fdevent_wait_fd        = fd;
    st->fdevent_wait_buf_vaddr = buf_vaddr;
    st->fdevent_wait_count     = count;
    { static uint64_t seq = 0; st->fdevent_wait_seq = ++seq; }   /* orden de llegada: dos lectores del mismo objeto, cobra el primero */
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_FDEVENT);
    printf("[park] pid=%d read(fd=%d) bloqueante · kind=%d\n", st->synthetic_pid, fd, kind);
    return LUCAS_WAIT4_DEFERRED;
}

/* Despierta el read() parkeado en `kind` con `rc` (bytes ya copiados, o -errno). */
int lucas_fdevent_resume(lucas_state_t *st, int kind, int64_t rc)
{
    int idx = lucas_park_find(st, kind);
    if (idx < 0) return 0;
    seL4_CPtr rcap = st->parks[idx].reply_cap;
    seL4_CPtr rtcb = st->parks[idx].tcb ? st->parks[idx].tcb : st->client_tcb;
    SOTOS_ASSERT_CAP_LIVE(st, rcap, "fdevent/wake Send");
    lucas_park_resume(rtcb, rcap, rc);
    if (st->waiting_reply_cap == rcap) st->waiting_reply_cap = 0;
    lucas_park_clear(st, idx);
    st->fdevent_wait_buf_vaddr = 0; st->fdevent_wait_count = 0;
    st->fdevent_wait_fd = -1;       st->fdevent_wait_tcb = 0;
    st->waiting_parked_tcb = 0;
    sotbox_set_state(st, SOTBOX_STATE_RUNNING);
    return 1;
}

/* Plazo para el park de `kind` (poll/epoll/select con timeout finito).  Se llama
 * justo despues de parkear; iomux_park_timeout_scan lo vence. */
void lucas_park_set_deadline(lucas_state_t *st, int kind, uint64_t deadline_ms)
{
    int idx = lucas_park_find(st, kind);
    if (idx >= 0) st->parks[idx].deadline_ms = deadline_ms;
}
