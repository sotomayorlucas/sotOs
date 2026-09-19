/*
 * daVE · deteccion de patrones sobre el grafo de procedencia
 *
 * Es la mitad del criterio global del goal que NO es «correr la muestra»: «el
 * grafo de procedencia detecta el patron AUTOMATICAMENTE».  Automaticamente
 * quiere decir sin que nadie le diga que busque, y sin conocer la muestra.
 *
 * QUE MIDE, Y POR QUE ESAS COSAS Y NO OTRAS
 *
 * El patron de un ransomware de mercado no es «escribe mucho»: es
 *
 *     LEER un objeto  →  SOBREESCRIBIR ESE MISMO objeto  →  renombrarlo
 *
 * repetido sobre MUCHOS objetos distintos en poco tiempo.  Cada pieza de esa
 * frase esta ahi por un motivo, y quitar cualquiera produce un detector que
 * marca cosas normales:
 *
 *   · OBJETOS DISTINTOS, no eventos.  Un proceso que escribe mil veces el
 *     mismo archivo es un log.  Contar eventos lo marcaria.
 *   · LEER ANTES DE ESCRIBIR, sobre el mismo objeto.  Un proceso que escribe
 *     archivos que nunca leyo es un instalador.  Cifrar en el sitio obliga a
 *     leer primero, y ese par sobre el mismo id es la firma.
 *   · UNA VENTANA.  La misma actividad repartida en horas es uso normal.  La
 *     ventana se mide en numeros de secuencia del grafo, no en reloj: el
 *     `seq` es monotono y no depende de que haya un reloj fiable, que en una
 *     caja que puede estar mintiendo sobre el tiempo es justo lo que no hay.
 *
 * UN DETECTOR QUE NO DICE QUE NO SABE, MIENTE
 *
 * El anillo de procedencia descarta cuando se llena, y lo cuenta.  Un
 * resultado «no se detecto nada» sobre un grafo INCOMPLETO no significa lo
 * mismo que sobre uno completo, y fundirlos convierte una perdida de
 * telemetria en una afirmacion de inocencia.  Por eso el resultado lleva
 * `graph_complete` y el numero de descartes, y quien lo consuma tiene que
 * mirarlos.
 */
#ifndef DAVE_DETECT_H
#define DAVE_DETECT_H

#include <stdint.h>
#include "prov.h"

#define DAVE_DETECT_MAX_OBJECTS 64

typedef struct {
    uint32_t pid;                 /* el sujeto del patron */
    uint32_t n_read;              /* objetos distintos leidos */
    uint32_t n_written;           /* objetos distintos escritos */
    uint32_t n_read_then_written; /* LA FIRMA · leidos Y despues sobreescritos */
    uint32_t n_renamed, n_deleted;
    uint64_t first_seq, last_seq; /* el tramo del grafo donde ocurrio */

    int      detected;
    /* Un grafo con descartes no puede sostener un «no hay nada» · quien
     * consuma esto tiene que distinguir «no paso» de «no lo vi». */
    int      graph_complete;
    uint64_t dropped;
    /* Objetos que no entraron en la tabla · si esto no es cero, los numeros de
     * arriba son un PISO, no un total. */
    uint32_t overflow;
} dave_detect_t;

/* Recorre el grafo y busca el patron para CADA sujeto, quedandose con el peor.
 *
 * `window` es el tramo maximo de `seq` en el que tienen que caber las
 * coincidencias; 0 = sin limite.  `min_objects` es cuantos objetos
 * leidos-y-sobreescritos hacen falta para declararlo.
 *
 * Devuelve 1 si detecto. */
int dave_detect_mass_encrypt(const dave_prov_t *p, uint64_t window,
                             uint32_t min_objects, dave_detect_t *out);

/* Una linea legible por un operador · `cap` incluye el NUL. */
void dave_detect_render(const dave_detect_t *d, char *out, size_t cap);

#endif /* DAVE_DETECT_H */
