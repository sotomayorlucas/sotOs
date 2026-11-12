/*
 * sotOs · que paginas virtuales hay que invalidar cuando cambia un inodo.
 *
 * Existe porque el registro de mapeos de archivo (g_file_maps) YA esta
 * indexado por inodo y YA cruza procesos, pero nadie lo consultaba desde el
 * lado de la escritura.  Un write(2) sobre un fd y un mapeo MAP_SHARED del
 * mismo archivo son, para Linux, DOS VISTAS DE LA MISMA PAGINA; aca eran dos
 * copias que nadie reconciliaba.  El sintoma son los nueve MMapFileTest de
 * coherencia y truncado: el mapeo seguia mostrando lo viejo despues de
 * escribir, y seguia mostrando datos despues de truncar a cero.
 *
 * La DECISION (que paginas, de que proceso) es aritmetica sobre tipos planos y
 * vive aca, con prueba de host.  La EJECUCION (desmapear en el vspace ajeno)
 * vive en handlers_mem.c, porque necesita sotKernel.  Esa division es a proposito:
 * la parte que se puede equivocar en silencio es la aritmetica, y es la que se
 * puede probar en un segundo sin arrancar la maquina.
 */
#ifndef LUCAS_FMAP_INVALIDATE_H
#define LUCAS_FMAP_INVALIDATE_H

#include <stdint.h>

#define FMAP_PAGE_SIZE 4096u

/* Una entrada del registro, en tipos planos · el espejo de lucas_file_map_t
 * sin los punteros de seL4/VFS, que esta aritmetica no mira. */
typedef struct {
    int      in_use;
    int      owner_pid;
    int      inode;        /* -1 = sin inodo · nunca coincide */
    uint64_t vstart, vend; /* [vstart, vend) en el espacio del dueño */
    uint64_t file_off;     /* byte de archivo que corresponde a vstart */
} fmap_ent_t;

/* Un rango a desmapear · [va_start, va_end), alineado a pagina. */
typedef struct {
    int      owner_pid;
    uint64_t va_start, va_end;
} fmap_inval_t;

/* Rangos virtuales que cubren los bytes de archivo [off, off+len) de `inode`,
 * en TODOS los mapeos vivos.  `len == UINT64_MAX` significa "hasta el fin".
 *
 * `skip_pid` (-1 = ninguno) excluye a un proceso: el que escribe puede haberse
 * encargado ya de su propia vista.
 *
 * Devuelve cuantos rangos se escribieron en `out`, o -1 si no entraban todos —
 * nunca un resultado parcial que el llamador confunda con "no hay mas".
 */
int fmap_invalidations(const fmap_ent_t *tab, int n, int inode,
                       uint64_t off, uint64_t len, int skip_pid,
                       fmap_inval_t *out, int max_out);

/* El caso truncado · todo mapeo de `inode` desde el byte `new_size` en
 * adelante deja de nombrar lo que nombraba: mas alla del fin son ceros o
 * SIGBUS, nunca los datos de antes.  Se redondea HACIA ABAJO a pagina porque
 * el ultimo bloque parcial tambien cambia (su cola pasa a leerse como cero) —
 * MMapFileTest.{Read,Write}SharedTruncatePartialPage es exactamente eso. */
int fmap_invalidations_truncate(const fmap_ent_t *tab, int n, int inode,
                                uint64_t new_size, int skip_pid,
                                fmap_inval_t *out, int max_out);

#endif /* LUCAS_FMAP_INVALIDATE_H */
