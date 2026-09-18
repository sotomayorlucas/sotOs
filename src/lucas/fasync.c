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
#include <stdio.h>
#include <string.h>

/* Techo global, no por caja: el registro pertenece al archivo y un pipe puede
 * estar abierto por varias sotBox despues de un fork. */
#define LUCAS_FASYNC_MAX 64

typedef struct {
    struct lucas_pipe *pipe;       /* el archivo · NULL = entrada libre */
    uint8_t  read_end;             /* 1 = extremo de lectura · 0 = escritura */
    int32_t  fd;                   /* el fd DEL MOMENTO DEL REGISTRO (fa_fd) */
    int32_t  owner_pid;            /* F_SETOWN · a quien se le manda */
    int32_t  signum;               /* F_SETSIG · 0 = SIGIO sin siginfo */
    int32_t  slot;                 /* sotBox que registro (para el fallback) */
} lucas_fasync_t;

static lucas_fasync_t g_fasync[LUCAS_FASYNC_MAX];

extern lucas_state_t *sotbox_get_slot(int idx);

#define SIGIO_DEFAULT 29

/* POLL_IN / POLL_OUT y las bandas que Linux reporta para un pipe.
 * EPOLLIN|EPOLLRDNORM = 0x001|0x040 · EPOLLOUT|EPOLLWRNORM = 0x004|0x100 */
#define FASYNC_BAND_IN   (0x001L | 0x040L)
#define FASYNC_BAND_OUT  (0x004L | 0x100L)
#define FASYNC_POLL_IN   1
#define FASYNC_POLL_OUT  2

/* UNA entrada por (archivo, extremo) — NO por fd.
 *
 * Esto estaba mal en la primera version: indexaba por (pipe, extremo, fd) y
 * creaba una entrada por descriptor.  Los tests lo rechazan de tres maneras,
 * y la mas clara es SetSigDupBothRegistered:
 *
 *     RegisterFD(pipe_read_fd_,     SIGUSR1);
 *     DupReadFD();
 *     RegisterFD(pipe_read_fd_dup_, SIGUSR2);
 *     ASSERT_EQ(num_signals_received_, 1);      // UNA sola señal
 *     EXPECT_EQ(sig.num,         SIGUSR2);      // la señal NUEVA
 *     EXPECT_EQ(sig.info.si_fd,  pipe_read_fd_); // el fd VIEJO
 *
 * Una señal, con el numero nuevo y el fd viejo.  Eso es exactamente lo que
 * sale de la estructura de Linux: fasync_insert_entry busca la entrada cuyo
 * fa_file == filp y la ACTUALIZA en vez de agregar otra, porque un dup
 * comparte el struct file.  El fa_fd se fijo al crearla y no se toca; el
 * numero de señal y el dueño viven en filp->f_owner, que tambien es
 * compartido, asi que cualquiera de los dos fds los cambia para ambos.
 *
 * Mi version por-fd era la MISMA clase de error que este arbol ya tenia tres
 * veces (un hecho de un nivel guardado en otro), solo que al reves: un hecho
 * POR ARCHIVO guardado POR DESCRIPTOR.  La escribi yo, en el mismo dia en que
 * documente la familia. */
static int fasync_find(struct lucas_pipe *p, int read_end)
{
    for (int i = 0; i < LUCAS_FASYNC_MAX; ++i)
        if (g_fasync[i].pipe == p && g_fasync[i].read_end == (uint8_t)!!read_end)
            return i;
    return -1;
}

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

    int idx = fasync_find(e->pipe, read_end);
    const int nueva = (idx < 0);
    if (nueva) {
        for (int i = 0; i < LUCAS_FASYNC_MAX; ++i)
            if (g_fasync[i].pipe == NULL) { idx = i; break; }
    }
    if (idx < 0) {
        printf("[fasync] tabla llena · fd=%d pid=%d no queda registrado\n",
               fd, st->synthetic_pid);
        return;
    }
    g_fasync[idx].pipe      = e->pipe;
    g_fasync[idx].read_end  = (uint8_t)read_end;
    /* El fa_fd se fija UNA vez, al crear la entrada.  Un segundo O_ASYNC por
     * otro descriptor del mismo archivo actualiza dueño y señal y deja el fd
     * como estaba — es lo que hace que SetSigDupThenCloseOld reciba el numero
     * de un fd que ya se cerro. */
    if (nueva) g_fasync[idx].fd = (int32_t)fd;
    g_fasync[idx].owner_pid = e->owner_set ? e->owner_pid : st->synthetic_pid;
    g_fasync[idx].signum    = e->io_signal;
    g_fasync[idx].slot      = st->slot_index;
    printf("[fasync] %s fd=%d (fa_fd=%d) pid=%d sig=%d %s\n",
           nueva ? "registrado" : "actualizado", fd, g_fasync[idx].fd,
           g_fasync[idx].owner_pid, g_fasync[idx].signum,
           read_end ? "read-end" : "write-end");
}

/* F_SETFL con O_ASYNC pasando de 1 a 0. */
void lucas_fasync_unregister(lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->pipe) return;
    int read_end = (e->kind == LUCAS_FD_PIPE_READ);
    int idx = fasync_find(e->pipe, read_end);
    if (idx < 0) return;
    printf("[fasync] baja fd=%d (fa_fd=%d)\n", fd, g_fasync[idx].fd);
    memset(&g_fasync[idx], 0, sizeof(g_fasync[idx]));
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
    int idx = fasync_find(e->pipe, read_end);
    if (idx < 0) return;
    /* Dueño y señal son del ARCHIVO (filp->f_owner), asi que cualquiera de
     * sus descriptores los cambia para todos.  El fa_fd no se toca. */
    g_fasync[idx].owner_pid = e->owner_set ? e->owner_pid : st->synthetic_pid;
    g_fasync[idx].signum    = e->io_signal;
}

/* Todas las sotBox dejan de existir · limpiar sus registros.  Sin esto un pipe
 * reciclado del pool hereda los registros del anterior y le manda señales a un
 * pid que ya no existe. */
void lucas_fasync_forget_pipe(struct lucas_pipe *p)
{
    if (!p) return;
    for (int i = 0; i < LUCAS_FASYNC_MAX; ++i)
        if (g_fasync[i].pipe == p) memset(&g_fasync[i], 0, sizeof(g_fasync[i]));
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

    for (int i = 0; i < LUCAS_FASYNC_MAX; ++i) {
        if (g_fasync[i].pipe != p) continue;
        if (g_fasync[i].read_end != (uint8_t)!!read_end_ready) continue;

        /* A quien.  Se busca por synthetic_pid, que es lo que F_SETOWN
         * guarda; el slot es el fallback para cuando el pid no aparece (la
         * caja pudo haber cambiado de pid via execve). */
        lucas_state_t *target = NULL;
        for (int s = 0; s < 8 /*SOTBOX_MAX_SLOTS*/; ++s) {
            lucas_state_t *cand = sotbox_get_slot(s);
            if (cand && cand->synthetic_pid == g_fasync[i].owner_pid) {
                target = cand; break;
            }
        }
        if (!target) target = sotbox_get_slot(g_fasync[i].slot);
        if (!target) continue;

        extern void lucas_signals_queue_sigio(lucas_state_t *, int, int, int, long);
        extern void lucas_signals_queue_pending(lucas_state_t *, int);

        if (g_fasync[i].signum > 0) {
            /* F_SETSIG explicito · siginfo COMPLETO, incluso si el numero que
             * pidio es SIGIO.  Esa distincion es el test
             * SetSigWithSigioStillGetsSiginfo: registrar SIGIO a mano no es lo
             * mismo que no registrar nada, aunque la señal sea la misma. */
            lucas_signals_queue_sigio(target, g_fasync[i].signum, code,
                                      g_fasync[i].fd, band);
        } else {
            /* Sin F_SETSIG · SIGIO y siginfo indefinido, que es literalmente
             * lo que el test SetSigUnregisterStillGetsSigio dice esperar. */
            lucas_signals_queue_pending(target, SIGIO_DEFAULT);
        }
        printf("[fasync] notify fd=%d pid=%d sig=%d band=0x%lx\n",
               g_fasync[i].fd, g_fasync[i].owner_pid,
               g_fasync[i].signum > 0 ? g_fasync[i].signum : SIGIO_DEFAULT,
               (unsigned long)band);
    }
}
