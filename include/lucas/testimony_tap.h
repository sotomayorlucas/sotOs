/*
 * sotOs · donde el nucleo le cuenta al indice de testimonio lo que contesto.
 *
 * MODO OBSERVACION · nada de esto cambia una respuesta.  Cuenta en que se contradice
 * hoy un tier (experimento 2 del ADR 0013); decidir con eso es el paso siguiente, y
 * es otra decision.
 *
 * Que se sigue: archivos comunes, por la ruta que el invitado ve.  /proc, /sys, /dev y
 * /run no: cambian solos y una relectura distinta no contradice nada.
 */
#ifndef LUCAS_TESTIMONY_TAP_H
#define LUCAS_TESTIMONY_TAP_H

#include <stddef.h>
#include <stdint.h>
#include "lucas/testimony.h"

struct lucas_state;

/* El grupo de cierre (ley 3) de una caja: su sesion, o el arbol de procesos que
 * arranco con ella.  APROXIMACION: dos arboles que se hablan por la red, por un socket
 * o por un archivo son el mismo grupo para el atacante y dos para esto. */
uint32_t lucas_testimony_group(const struct lucas_state *st);

/* Un read que entrego `got` bytes de `want` en `off` (got = 0: fin de archivo). */
void lucas_testify_read(const struct lucas_state *st, const char *path, int64_t off,
                        const void *buf, size_t got, size_t want);
/* Un write que devolvio exito, se haya guardado o no. */
void lucas_testify_write(const struct lucas_state *st, const char *path, int64_t off,
                         const void *buf, size_t n);
void lucas_testify_truncate(const struct lucas_state *st, const char *path, uint64_t len);
/* Un stat que informo `size` para un archivo con este modo. */
void lucas_testify_stat(const struct lucas_state *st, const char *path,
                        uint32_t mode, uint64_t size);
/* Lo mapeo: a partir de aca sabe el contenido y el nucleo no sabe cuanto.  Con
 * `writable_shared` ademas lo puede cambiar sin una sola llamada.  LIMITE: si otro
 * grupo lee ese archivo despues, su relectura puede contarse como contradiccion. */
void lucas_testify_map(const struct lucas_state *st, const char *path, int writable_shared);
/* La ruta cambio por una via que no se sigue byte a byte (copia, rename, unlink). */
void lucas_testify_changed(const char *path);

#endif /* LUCAS_TESTIMONY_TAP_H */
