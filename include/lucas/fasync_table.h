/*
 * sotOs · la tabla de registros de I/O dirigida por señal, sin nada de sotOs.
 *
 * POR QUE ESTA SEPARADA
 * ---------------------
 * Esto es una tabla con semantica de insertar / buscar / actualizar y una
 * clave.  La primera version la escribi con la clave equivocada — indexada
 * por descriptor en vez de por archivo — y el error tardo dos corridas de
 * oraculo de ~50 minutos en aparecer, cuando se prueba en un segundo con cc
 * en el host.  El arbol ya tenia el precedente: el bug de compactacion del
 * WAL lo encontro un test unitario de host en segundos, sin bootear nada.
 *
 * Asi que la logica vive aca, en tipos planos (el archivo es un void*), y
 * src/lucas/fasync.c queda como pegamento: traducir lucas_fd_t a estos
 * argumentos, buscar la sotBox destinataria y encolar la señal.  El test de
 * host (src/test/fasync_unit/) compila ESTE archivo, no una copia de su
 * logica — una copia probaria la copia.
 *
 * LA SEMANTICA, que es la parte que importa
 * -----------------------------------------
 * Hay UNA entrada por (archivo, extremo), no por descriptor.  En Linux el
 * fasync_struct cuelga del struct file y fasync_insert_entry busca la entrada
 * cuyo fa_file == filp para ACTUALIZARLA; un dup comparte el file, asi que un
 * segundo F_SETFL O_ASYNC por otro descriptor no agrega nada.
 *
 * El fa_fd se fija al CREAR la entrada y no se mueve nunca mas.  El dueño y
 * el numero de señal viven en filp->f_owner, que tambien es del archivo, asi
 * que cualquiera de sus descriptores los cambia para todos.
 *
 * De esas dos reglas salen los tres casos finos de gVisor:
 *   SetSigDupThenCloseOld     · la señal llega con el fd YA CERRADO
 *   SetSigDupBothRegistered   · UNA señal, numero nuevo, fd viejo
 *   SetSigDupUnregisterNew    · F_SETSIG 0 por el dup vuelve a SIGIO
 */

#ifndef SOTOS_LUCAS_FASYNC_TABLE_H
#define SOTOS_LUCAS_FASYNC_TABLE_H

#include <stddef.h>

#define FASYNC_TABLE_MAX 64

typedef struct {
    const void   *file;      /* identidad del archivo · NULL = entrada libre */
    unsigned char read_end;  /* 1 = extremo de lectura · 0 = escritura */
    int           fd;        /* fa_fd · el descriptor del MOMENTO DEL REGISTRO */
    int           owner_pid; /* F_SETOWN */
    int           signum;    /* F_SETSIG · 0 = SIGIO sin siginfo */
    int           slot;      /* quien registro · fallback de destinatario */
} fasync_entry_t;

typedef struct { fasync_entry_t e[FASYNC_TABLE_MAX]; } fasync_table_t;

/* Indice de la entrada de (file, read_end), o -1. */
int fasync_table_find(const fasync_table_t *t, const void *file, int read_end);

/* F_SETFL con O_ASYNC pasando de 0 a 1.
 *
 * Si ya hay entrada para (file, read_end) la ACTUALIZA dejando su fa_fd como
 * estaba.  Si no, crea una con este fd.  Devuelve el indice, o -1 si la tabla
 * esta llena.  `*created` (si no es NULL) dice cual de las dos cosas paso —
 * lo usa el log para no decir "registrado" cuando actualizo. */
int fasync_table_set(fasync_table_t *t, const void *file, int read_end,
                     int fd, int owner_pid, int signum, int slot,
                     int *created);

/* F_SETSIG / F_SETOWN con O_ASYNC ya puesto · toca dueño y señal, NO el fd.
 * Devuelve 1 si habia entrada, 0 si no. */
int fasync_table_refresh(fasync_table_t *t, const void *file, int read_end,
                         int owner_pid, int signum);

/* F_SETFL con O_ASYNC pasando de 1 a 0 · devuelve 1 si borro algo. */
int fasync_table_unset(fasync_table_t *t, const void *file, int read_end);

/* El archivo dejo de existir (el pool lo reciclo) · borra sus dos extremos. */
void fasync_table_forget_file(fasync_table_t *t, const void *file);

#endif /* SOTOS_LUCAS_FASYNC_TABLE_H */
