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
#include "lucas/cow_overlay.h"      /* LUCAS_COW_GROUP */

struct lucas_state;

/* ¿Existe para la vista `mine` lo que se hizo en la vista `made`: un puerto que escucha, un archivo
 * tomado?  Es la ley 3, y para las sesiones la D3 de la guia: una sesion se encuentra consigo misma y
 * con nadie mas, tampoco con lo que corre en la verdad.  Un programa sin sesion que cayo sigue viendo
 * lo que la verdad ya le habia mostrado; la verdad no ve lo que nacio despues de una caida. */
static inline int lucas_view_sees(uint32_t mine, uint32_t made)
{
#if defined(MUT_VIEWS_MEET)
    (void)mine; (void)made; return 1;
#elif defined(MUT_SESSION_SEES_TRUTH)
    return made == mine || made == 0;
#else
    return made == mine || (made == 0 && (mine & LUCAS_COW_GROUP));
#endif
}

/* La vista de esta caja, o 0. */
uint32_t lucas_file_view(const struct lucas_state *st);
/* Donde quedan sus cambios.  La misma, salvo la caja de egress del operador, que mira como la
 * sesion y escribe en la verdad. */
uint32_t lucas_file_view_writes(const struct lucas_state *st);
/* ¿`other` queda fuera de lo que `st` puede tocar?  Desde una vista, todo lo que no la comparte: ni
 * señales, ni descriptores, ni lo que se dice por un socket.  Para `st` es como si no existiera.
 * Desde la verdad, nada queda afuera: ahi esta el operador. */
int lucas_beyond_view(const struct lucas_state *st, const struct lucas_state *other);
/* ¿Es una caja sin sesion que cayo de Tier 0? */
int lucas_fell(const struct lucas_state *st);
/* Un socket local de `st`, ¿llega a alguien de afuera?  Una caja caida puede tener conexiones con dos
 * clases de vecino.  Con los de su vista habla: ya cayeron todos juntos, y si no le llega, el
 * que escribe lo descubre leyendo del otro lado.  Con cualquier otro no: lo que dice despues de caer
 * nacio en una mentira y no puede cambiar nada afuera (ley 2 del ADR 0013).
 * Se pregunta por el canal `chan1` y su punta `server_end`, o por quien escucha en `listen1`; los dos
 * son indices desde 1, como en el descriptor, y 0 es «ninguno».  Quien tiene la otra punta se mira en
 * el momento: un extremo se hereda, se duplica y se pasa por SCM_RIGHTS. */
int lucas_says_outside(const struct lucas_state *st, int chan1, int server_end, int listen1);
/* `st` cae: separa de la verdad a su arbol.  Con vista propia no hace nada. */
void lucas_file_view_split(struct lucas_state *st);
/* Una caja con `cow_group` = `group` dejo su ranura: si era la ultima, la vista se libera. */
void lucas_file_view_left(uint32_t group);

#endif /* LUCAS_FILE_VIEW_H */
