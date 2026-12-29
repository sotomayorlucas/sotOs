#ifndef LUCAS_COW_OVERLAY_H
#define LUCAS_COW_OVERLAY_H
#include <stdint.h>
#define LUCAS_COW_MAX_ENTRIES 16
#define LUCAS_COW_MAX_PATH    256         /* LUCAS_PATH_MAX · una ruta que no entra se RECHAZA, no se corta */
#define LUCAS_COW_MAX_BYTES   (64*1024)   /* per-entry cap → believable ENOSPC if exceeded */
/* Las vistas sin sesion (lucas/file_view.h) llevan este bit, y no pueden tomar los
 * ultimos LUCAS_COW_RESERVED lugares: un programa suelto que escribe muchos archivos se
 * queda sin espacio el, no las sesiones SSH. */
#define LUCAS_COW_GROUP       0x80000000u
#define LUCAS_COW_RESERVED    8
void lucas_cow_init(void);
int  lucas_cow_has  (uint32_t session, const char *path);                                 /* 1 / 0 */
int  lucas_cow_write(uint32_t session, const char *path, const uint8_t *src, uint32_t n);  /* 0 / -errno */
int  lucas_cow_read (uint32_t session, const char *path, uint8_t *dst, uint32_t max);       /* bytes / -1 */

/* ── ESCRIBIR Y TRUNCAR PARTEN DE LO QUE LA SESION YA VE ──────────────────
 *
 * Ley 1 del ADR 0013: lo que se le contesto a una sesion lo tiene que poder
 * explicar una sola maquina honesta.  Un `write` o un `truncate` que devuelve
 * exito es una respuesta, y la proxima lectura la tiene que confirmar.
 *
 * `base`/`base_len` es el archivo ENTERO como lo ve un read de la sesion sin
 * overlay.  Se usa solo en la primera modificacion; despues manda la entrada.
 * Si el resultado no entra en una entrada se contesta -ENOSPC y no cambia
 * nada: denegar es un testimonio honesto, aceptar y olvidar no lo es.
 *
 * base_len > LUCAS_COW_MAX_BYTES dice «la base no entra» y `base` no se mira. */
int  lucas_cow_splice(uint32_t session, const char *path,
                      const uint8_t *base, uint64_t base_len,
                      uint64_t off, const uint8_t *src, uint32_t n);            /* n / -errno */
int  lucas_cow_truncate(uint32_t session, const char *path,
                        const uint8_t *base, uint64_t base_len, uint64_t newlen); /* 0 / -errno */
void lucas_cow_reap (uint32_t session);                                                     /* free all entries for session */
/* Olvida `path` en TODAS las vistas · la clave paso a nombrar otro archivo. */
void lucas_cow_drop (const char *path);
int  lucas_cow_len  (uint32_t session, const char *path);                                  /* bytes / -1 */
#endif
