/*
 * sotOs · un campo de `struct utsname` · copiar sin pasarse.
 *
 * Cada campo mide 65 con su cero (__NEW_UTS_LEN = 64).  Lo que `uname` copia a ellos viene de
 * tablas con otros limites: el nombre de maquina de una persona admite 95 bytes, la version del
 * kernel de una sesion 79.  `persona_validate` rechaza un nombre de mas de 64, asi que con una
 * persona valida esto no corta nada; esta para que un dato que llegue por otro camino no escriba
 * fuera del campo.  En su propio archivo para poder probarlo en el host
 * (`just test-persona-invariants-unit`).
 */
#ifndef LUCAS_UTS_FIELD_H
#define LUCAS_UTS_FIELD_H

#include <stddef.h>

#define LX_UTS_FIELD 65

static inline void lx_uts_set(char dst[LX_UTS_FIELD], const char *src)
{
    size_t n = 0;
#ifndef MUT_UNAME_FIELD_UNBOUNDED
    while (n < LX_UTS_FIELD - 1 && src[n]) { dst[n] = src[n]; ++n; }
#else
    while (src[n]) { dst[n] = src[n]; ++n; }
#endif
    dst[n] = '\0';
}

#endif
