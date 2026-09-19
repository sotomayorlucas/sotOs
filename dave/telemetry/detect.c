/*
 * daVE · deteccion sobre el grafo · el porque esta en detect.h.
 */
#include "detect.h"
#include <string.h>
#include <stdio.h>

struct obj_row {
    uint64_t id;
    uint64_t first_read, first_write_after_read;
    int      renamed, deleted;
};

static struct obj_row *row_for(struct obj_row *r, uint32_t *n, uint64_t id,
                               uint32_t *overflow)
{
    for (uint32_t i = 0; i < *n; ++i)
        if (r[i].id == id) return &r[i];
    if (*n >= DAVE_DETECT_MAX_OBJECTS) { (*overflow)++; return NULL; }
    struct obj_row *o = &r[(*n)++];
    memset(o, 0, sizeof(*o));
    o->id = id;
    return o;
}

int dave_detect_mass_encrypt(const dave_prov_t *p, uint64_t window,
                             uint32_t min_objects, dave_detect_t *out)
{
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!p) return 0;

    out->dropped = p->dropped_events;
    out->graph_complete = (p->dropped_events == 0);

    static dave_prov_event_t evs[DAVE_PROV_RING];
    size_t n = dave_prov_drain(p, evs, DAVE_PROV_RING);
    if (n == 0) return 0;

    /* Un sujeto por vez · el patron es de UN proceso sobre muchos objetos, y
     * mezclar sujetos sumaria la actividad de procesos que no tienen nada que
     * ver.  Se recorre por pid distinto y se guarda el peor. */
    uint32_t pids[32]; uint32_t npids = 0;
    for (size_t i = 0; i < n; ++i) {
        int have = 0;
        for (uint32_t k = 0; k < npids; ++k) if (pids[k] == evs[i].subj_pid) have = 1;
        if (!have && npids < 32) pids[npids++] = evs[i].subj_pid;
    }

    for (uint32_t k = 0; k < npids; ++k) {
        struct obj_row rows[DAVE_DETECT_MAX_OBJECTS];
        uint32_t nrows = 0, overflow = 0;
        dave_detect_t d;
        memset(&d, 0, sizeof(d));
        d.pid = pids[k];

        for (size_t i = 0; i < n; ++i) {
            const dave_prov_event_t *e = &evs[i];
            if (e->subj_pid != pids[k]) continue;
            /* Solo objetos con identidad propia · un evento cuyo objeto es un
             * HANDLE no sirve para esto: el mismo archivo abierto dos veces da
             * dos handles, y contar handles inflaria el fanout con lo que es
             * un solo objeto.
             *
             * MEDIDO: hoy ningun emisor produce un READ o un WRITE con
             * objkind HANDLE sobre algo que pudiera confundirse —la consola si
             * emite WRITE con handle, pero nadie LEE de ella, asi que nunca
             * completa el par— y quitar esta linea no tira ninguna
             * comprobacion.  Se deja porque su correccion no depende de que
             * cada emisor futuro se acuerde de usar el tipo correcto, y el
             * modo de fallo seria silencioso: fanout inflado, o sea falsos
             * positivos que nadie sabria explicar. */
            if (e->objkind != DAVE_OBJK_STO || e->object == 0) continue;
            if (e->status != 0 && e->status < 0x80000000u) continue;

            struct obj_row *o = row_for(rows, &nrows, e->object, &overflow);
            if (!o) continue;

            switch (e->pred) {
            case DAVE_PRED_READ:
                if (!o->first_read) o->first_read = e->seq;
                break;
            case DAVE_PRED_WRITE:
                /* SOBREESCRIBIR lo que se leyo · escribir sin haber leido es
                 * crear, no cifrar, y por eso la condicion es el ORDEN. */
                if (o->first_read && !o->first_write_after_read &&
                    e->seq > o->first_read)
                    o->first_write_after_read = e->seq;
                break;
            case DAVE_PRED_DUPLICATE: o->renamed = 1; break;   /* rename */
            case DAVE_PRED_DELETE:    o->deleted = 1; break;
            default: break;
            }
        }

        uint64_t lo = 0, hi = 0;
        for (uint32_t i = 0; i < nrows; ++i) {
            if (rows[i].first_read)  d.n_read++;
            if (rows[i].first_write_after_read) {
                d.n_written++;
                d.n_read_then_written++;
                uint64_t a = rows[i].first_read, b = rows[i].first_write_after_read;
                if (!lo || a < lo) lo = a;
                if (b > hi) hi = b;
            }
            if (rows[i].renamed) d.n_renamed++;
            if (rows[i].deleted) d.n_deleted++;
        }
        d.first_seq = lo; d.last_seq = hi;
        d.overflow = overflow;

        int in_window = (window == 0) || (hi >= lo && hi - lo <= window);
        d.detected = (d.n_read_then_written >= min_objects) && in_window;

        /* Se guarda el PEOR sujeto · quedarse con el ultimo haria que un
         * proceso inocente que corre despues tape al que disparo. */
        if (d.n_read_then_written > out->n_read_then_written || d.detected) {
            uint64_t dropped = out->dropped;
            int complete = out->graph_complete;
            *out = d;
            out->dropped = dropped;
            out->graph_complete = complete;
            if (d.detected) break;
        }
    }
    return out->detected;
}

void dave_detect_render(const dave_detect_t *d, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    if (!d) { out[0] = 0; return; }
    snprintf(out, cap,
             "%s pid=%u · %u objetos leidos-y-sobreescritos (%u renombrados, "
             "%u borrados) en seq %llu..%llu · grafo %s%s",
             d->detected ? "CIFRADO MASIVO ·" : "sin patron ·",
             d->pid, d->n_read_then_written, d->n_renamed, d->n_deleted,
             (unsigned long long)d->first_seq, (unsigned long long)d->last_seq,
             d->graph_complete ? "completo" : "INCOMPLETO",
             d->overflow ? " · cifras son un PISO (tabla llena)" : "");
}
