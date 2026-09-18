/*
 * sotOs · I/O dirigida por señal · el equivalente de fasync_struct + kill_fasync.
 *
 * POR QUE EL REGISTRO NO VIVE EN EL FD
 * ------------------------------------
 * Lo natural seria guardar "este fd quiere SIGIO" en lucas_fd_t, al lado de
 * owner_pid y io_signal, que ya estan ahi.  Es incorrecto, y el test que lo
 * demuestra es FcntlSignalTest.SetSigDupThenCloseOld:
 *
 *     RegisterFD(pipe_read_fd_, SIGUSR1);   // F_SETOWN + F_SETSIG + O_ASYNC
 *     DupReadFD();                          // dup() del fd de lectura
 *     FlushAndCloseFD(pipe_read_fd_);        // cierra el ORIGINAL
 *     GenerateIOEvent();
 *     EXPECT_EQ(sig.info.si_fd, pipe_read_fd_);   // <- el fd YA CERRADO
 *
 * La señal llega con el numero del fd viejo.  Eso solo se puede cumplir si el
 * registro cuelga del ARCHIVO (acá: del pipe) y recuerda el numero de fd que
 * tenia en el momento del F_SETFL O_ASYNC — no si se deriva de la tabla de
 * fds, porque en ese momento esa entrada ya no existe.  Es exactamente como
 * Linux lo hace: fasync_struct vive en la lista del struct file y guarda su
 * fa_fd.  Un dup() no crea registro nuevo, y cerrar UN fd no borra el
 * registro mientras el archivo siga abierto por otro.
 *
 * Un caso oscuro que solo se puede pasar copiando el modelo, no
 * aproximandolo.
 */

#include "state.h"
#include <orch/pipe.h>
#include <orch/sotbox.h>          /* SOTBOX_MAX_SLOTS */
#include <lucas/fasync_table.h>
#include <stdio.h>
#include <string.h>

/* La tabla vive en include/lucas/fasync_table.h, en tipos planos y con test de
 * host (src/test/fasync_unit · `just test-fasync-unit`, corre en un segundo).
 * Esta separada porque la primera version de la CLAVE estaba mal — indexada
 * por descriptor en vez de por archivo — y ese error tardo dos corridas de
 * oraculo de ~50 minutos en aparecer, cuando el test lo encuentra al instante.
 * Lo que queda en este archivo es pegamento: traducir lucas_fd_t a los
 * argumentos de la tabla, buscar la sotBox destinataria y encolar la señal. */
static fasync_table_t g_fasync_tbl;

extern lucas_state_t *sotbox_get_slot(int idx);

#define SIGIO_DEFAULT 29

/* POLL_IN / POLL_OUT y las bandas que Linux reporta para un pipe.
 * EPOLLIN|EPOLLRDNORM = 0x001|0x040 · EPOLLOUT|EPOLLWRNORM = 0x004|0x100 */
#define FASYNC_BAND_IN   (0x001L | 0x040L)
#define FASYNC_BAND_OUT  (0x004L | 0x100L)
#define FASYNC_POLL_IN   1
#define FASYNC_POLL_OUT  2

/* F_SETFL con O_ASYNC pasando de 0 a 1.  Idempotente: registrar dos veces el
 * mismo (archivo, extremo, fd) actualiza en vez de duplicar, que es lo que
 * hace fasync_add_entry. */
void lucas_fasync_register(lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_PIPE_READ && e->kind != LUCAS_FD_PIPE_WRITE) return;
    if (!e->pipe) return;
    int read_end = (e->kind == LUCAS_FD_PIPE_READ);
    int nueva = 0;
    int idx = fasync_table_set(&g_fasync_tbl, e->pipe, read_end, fd,
                               e->owner_set ? e->owner_pid : st->synthetic_pid,
                               e->io_signal, st->slot_index, &nueva);
    if (idx < 0) {
        printf("[fasync] tabla llena · fd=%d pid=%d no queda registrado\n",
               fd, st->synthetic_pid);
        return;
    }
    printf("[fasync] %s fd=%d (fa_fd=%d) pid=%d sig=%d %s\n",
           nueva ? "registrado" : "actualizado", fd, g_fasync_tbl.e[idx].fd,
           g_fasync_tbl.e[idx].owner_pid, g_fasync_tbl.e[idx].signum,
           read_end ? "read-end" : "write-end");
}

/* F_SETFL con O_ASYNC pasando de 1 a 0. */
void lucas_fasync_unregister(lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->pipe) return;
    int read_end = (e->kind == LUCAS_FD_PIPE_READ);
    if (fasync_table_unset(&g_fasync_tbl, e->pipe, read_end))
        printf("[fasync] baja por fd=%d\n", fd);
}

/* F_SETSIG / F_SETOWN DESPUES de haber puesto O_ASYNC.  El test
 * SetSigUnregisterStillGetsSigio hace exactamente eso: registra con SIGUSR1 y
 * despues vuelve a F_SETSIG 0, y espera SIGIO. */
void lucas_fasync_refresh(lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->pipe) return;
    int read_end = (e->kind == LUCAS_FD_PIPE_READ);
    (void)fasync_table_refresh(&g_fasync_tbl, e->pipe, read_end,
                               e->owner_set ? e->owner_pid : st->synthetic_pid,
                               e->io_signal);
}

/* Todas las sotBox dejan de existir · limpiar sus registros.  Sin esto un pipe
 * reciclado del pool hereda los registros del anterior y le manda señales a un
 * pid que ya no existe. */
void lucas_fasync_forget_pipe(struct lucas_pipe *p)
{
    fasync_table_forget_file(&g_fasync_tbl, p);
}

/* kill_fasync() · un evento de I/O ocurrio en `p`.  Notifica a todos los
 * registros del extremo que quedo LISTO.
 *
 * `read_end_ready` = 1 cuando entro data (los lectores tienen algo) y 0 cuando
 * se libero lugar (los escritores pueden escribir). */
void lucas_fasync_notify_pipe(struct lucas_pipe *p, int read_end_ready)
{
    if (!p) return;
    long band = read_end_ready ? FASYNC_BAND_IN : FASYNC_BAND_OUT;
    int  code = read_end_ready ? FASYNC_POLL_IN : FASYNC_POLL_OUT;

    int idx = fasync_table_find(&g_fasync_tbl, p, read_end_ready);
    if (idx < 0) return;
    const fasync_entry_t *fa = &g_fasync_tbl.e[idx];

    /* A quien.  Se busca por synthetic_pid, que es lo que F_SETOWN guarda; el
     * slot es el fallback para cuando el pid no aparece — y aparece seguido,
     * porque el getpid() del guest no es el synthetic_pid de la caja. */
    lucas_state_t *target = NULL;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *cand = sotbox_get_slot(i);
        if (cand && cand->synthetic_pid == fa->owner_pid) { target = cand; break; }
    }
    if (!target) target = sotbox_get_slot(fa->slot);
    if (!target) return;

    extern void lucas_signals_queue_sigio(lucas_state_t *, int, int, int, long);
    extern void lucas_signals_queue_pending(lucas_state_t *, int);

    if (fa->signum > 0) {
        /* F_SETSIG explicito · siginfo COMPLETO, incluso si el numero pedido
         * es SIGIO.  Esa distincion es SetSigWithSigioStillGetsSiginfo:
         * registrar SIGIO a mano no es lo mismo que no registrar nada. */
        lucas_signals_queue_sigio(target, fa->signum, code, fa->fd, band);
    } else {
        /* Sin F_SETSIG · SIGIO y siginfo indefinido, que es literalmente lo
         * que dice esperar SetSigUnregisterStillGetsSigio. */
        lucas_signals_queue_pending(target, SIGIO_DEFAULT);
    }
    printf("[fasync] notify fa_fd=%d pid=%d sig=%d band=0x%lx\n",
           fa->fd, fa->owner_pid,
           fa->signum > 0 ? fa->signum : SIGIO_DEFAULT, (unsigned long)band);
}
