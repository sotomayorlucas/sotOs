/*
 * sotOs · tabla de locks de registro (fcntl F_SETLK/F_GETLK).
 *
 * POR QUE EXISTE
 * --------------
 * La tabla anterior (handlers_fs.c) guardaba tres cosas por lock: inodo,
 * dueño y pid a mostrar.  No guardaba NI EL TIPO NI EL RANGO, y con eso
 * contestaba dos preguntas que no puede contestar sin ellos:
 *
 *   · "¿choca?"  — respondia "choca con cualquier otro dueño".  Dos locks de
 *     LECTURA sobre el mismo archivo son compatibles: para eso existen.  El
 *     suite lo ve en FcntlLockTest.SetReadLockMultiProc, donde el hijo pide un
 *     F_RDLCK sobre lo que el padre ya tiene en F_RDLCK y recibia EAGAIN.
 *   · "¿que hay puesto?" — F_GETLK contestaba SIEMPRE F_WRLCK cuando habia
 *     otro dueño, fuera cual fuera el tipo real.  Un programa que pregunta
 *     antes de bloquear recibia una respuesta inventada.
 *
 * Y el rango: un lock sobre [0,4096) y otro sobre [4096,∞) no se tocan
 * (SetLockIsRegional).  Ignorar el rango convierte todo lock parcial en un
 * lock de archivo entero, que es mas restrictivo de lo que el programa pidio.
 *
 * ESTA SEPARADA Y EN TIPOS PLANOS por lo mismo que vma_table.h: es logica de
 * rangos con particion y solape.  Un test de host la prueba en un segundo; una
 * corrida del oraculo tarda cincuenta minutos en insinuar que algo anda mal.
 * El test (src/test/reclock_unit/) compila ESTE archivo, no una copia.
 *
 * SEMANTICA
 * ---------
 * Rangos [start, end) por (inodo, dueño).  end = RECLOCK_EOF significa "hasta
 * el final del archivo, crezca lo que crezca" (l_len = 0 en Linux).
 *
 * El DUEÑO es un int64 opaco a proposito.  Para un lock POSIX clasico el dueño
 * es el proceso; para un lock OFD es la descripcion de archivo abierta.  Son
 * dos identidades distintas para el mismo mecanismo, y meter las dos en un
 * campo "pid" seria repetir el defecto que esta tabla viene a arreglar.
 *
 * Poner un lock donde el mismo dueño ya tiene otro REEMPLAZA la parte que se
 * cruza — asi es una promocion de lectura a escritura, y asi es una bajada.
 * Lo que no se cruza queda como estaba, partido si hace falta.
 */

#ifndef SOTOS_LUCAS_RECLOCK_TABLE_H
#define SOTOS_LUCAS_RECLOCK_TABLE_H

#include <stdint.h>

#define RECLOCK_TABLE_MAX 64
#define RECLOCK_EOF       INT64_MAX

typedef struct {
    int      in_use;
    int      inode;        /* inodo de sotfs · la clave entre procesos */
    uint32_t view;         /* la vista donde se puso · otra no se entera (lucas_view_sees) */
    int64_t  owner;        /* pid (POSIX) u ofd (OFD) · ver arriba */
    uint32_t display_pid;  /* lo que F_GETLK devuelve en l_pid */
    int      is_write;     /* 1 = F_WRLCK · 0 = F_RDLCK */
    int64_t  start;        /* inclusive */
    int64_t  end;          /* exclusive · RECLOCK_EOF = sin fin */
} reclock_entry_t;

typedef struct { reclock_entry_t e[RECLOCK_TABLE_MAX]; } reclock_table_t;

/* ¿Hay un lock de OTRO dueño que impida poner este?  Dos lecturas conviven;
 * cualquier escritura en el medio no; y el de otra vista no existe (dos sesiones no se ven, ley 3).  Devuelve 1 y copia el primero que
 * choca en *out (si out != NULL); 0 si el rango esta libre para este dueño. */
int reclock_conflict(const reclock_table_t *t, int inode, uint32_t view, int64_t owner,
                     int is_write, int64_t start, int64_t end,
                     reclock_entry_t *out);

/* Pone [start,end) para (inode,owner) con ese tipo, reemplazando lo que el
 * MISMO dueño tuviera cruzado.  No mira conflictos: eso lo pregunta el
 * llamador antes, porque solo el sabe si toca devolver EAGAIN o dormirse.
 * Devuelve 0, o -1 si la tabla se lleno (el lock NO queda puesto). */
int reclock_set(reclock_table_t *t, int inode, uint32_t view, int64_t owner, uint32_t display,
                int is_write, int64_t start, int64_t end);

/* Saca [start,end) de lo que tenga (inode,owner) · F_UNLCK.  Parte en dos si
 * el rango cae en el medio. */
void reclock_unlock(reclock_table_t *t, int inode, int64_t owner,
                    int64_t start, int64_t end);

/* Suelta todo lo de un dueño (salida del proceso), o todo lo que tenga sobre
 * un inodo (cierre de un fd: POSIX suelta los locks del archivo entero). */
void reclock_release_owner(reclock_table_t *t, int64_t owner);
void reclock_release_owner_inode(reclock_table_t *t, int64_t owner, int inode);

/* Cuantas entradas ocupadas · para tests y para ver si la tabla se llena. */
int reclock_count(const reclock_table_t *t);

#endif /* SOTOS_LUCAS_RECLOCK_TABLE_H */
