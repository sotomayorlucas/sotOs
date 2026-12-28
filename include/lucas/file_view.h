/*
 * sotOs · CON QUE VISTA DE LOS ARCHIVOS vive una caja.
 *
 * 0 es la verdad.  Cualquier otro numero es una vista aparte: lo que esa caja escribe,
 * trunca, crea o borra queda ahi, ella lo vuelve a leer y nadie mas lo ve.
 *
 *   · una sesion SSH nace con la suya (`cow_session`);
 *   · una caja sin sesion la recibe al caer a Tier 1 o Tier 2 (`cow_group`), y la recibe
 *     TODO su arbol de procesos en el mismo momento.
 *
 * Lo segundo es la decision 2 del ADR 0013.  Antes se le contestaba «escrito» y no se
 * guardaba: su propia relectura lo desmentia, 15 de 15 veces.  Y va el arbol entero por la
 * ley 3: el padre que quedo en Tier 0 puede leer el archivo que su hijo dice haber escrito.
 *
 * La vista no se devuelve aunque el tier baje: lo que ya se contesto sigue contestado.
 * Dura lo que dura el ultimo proceso del arbol.
 */
#ifndef LUCAS_FILE_VIEW_H
#define LUCAS_FILE_VIEW_H

#include <stdint.h>

struct lucas_state;

/* La vista de esta caja, o 0. */
uint32_t lucas_file_view(const struct lucas_state *st);
/* `st` cae: separa de la verdad a su arbol.  Con vista propia no hace nada. */
void lucas_file_view_split(struct lucas_state *st);
/* Una caja con `cow_group` = `group` dejo su ranura: si era la ultima, la vista se libera. */
void lucas_file_view_left(uint32_t group);

#endif /* LUCAS_FILE_VIEW_H */
