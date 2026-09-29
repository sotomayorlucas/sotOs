/*
 * daVE · el REGISTRO de features de deception · METADATA PURA.
 *
 * POR QUE ESTA SEPARADO DE policy.c
 *
 * policy.c ES la cadena: sus funtores leen y escriben la memoria de la caja
 * (dave/nt/io.c) y viven donde corre el motor NT — el dave box, del lado de
 * orch.  El sotshell (la consola del operador) NO enlaza ese mundo y no debe:
 * arrastrarlo entero para poder DESCRIBIR las features seria pura grasa, y la
 * politica igual no se ejecutaria en su espacio de direcciones.
 *
 * Esta metadata —el nombre, la categoria, que miente cada pieza— es lo unico
 * que la consola necesita para OFRECER el checklist.  Es data, no funtores, y
 * por eso es freestanding: la enlazan tanto el shell como el box, como el
 * catalogo de personas.  El binding real (indice → funtor) se queda en
 * policy.c (dave_policy_add_feature), donde los funtores estan en scope.
 *
 * El ORDEN de este registro es el orden del checklist, y el bit `i` del mask
 * de seleccion es esta fila `i`.  Agregar una pieza es una fila mas: la
 * consola la ofrece sola y policy.c la ata por su `key`.
 */
#ifndef DAVE_FEATURES_H
#define DAVE_FEATURES_H

#include <stdint.h>
#include "../nt_table.h"   /* dave_hook_cat_t · solo el enum, sin deps de link */

typedef struct {
    const char      *key;    /* estable · scripts, auditoria y binding          */
    const char      *title;  /* lo que ve el operador                           */
    const char      *desc;   /* una linea · que MIENTE esta pieza              */
    dave_hook_cat_t  cat;    /* la categoria de Nt* que afecta                  */
    int8_t           group;  /* >=0: excluyente con las de su mismo grupo       */
    uint8_t          reveal; /* 0 = oculta (limpio) · 1 = expone (honey)        */
} dave_feature_meta_t;

int                        dave_feature_count(void);
const dave_feature_meta_t *dave_feature_at(int i);

/* Deriva los valores del PEB de un CONJUNTO de features (bit i = feature i).
 * Mira la seleccion real, no el nombre de una politica: si esta la feature
 * `reveal` de PROCINFO, el PEB dice «me depuran».  Es pura — la usa la consola
 * en el shell y el instalador en el box por igual. */
void dave_feature_peb_from_mask(uint64_t mask,
                                uint8_t *being_debugged, uint32_t *nt_global_flag);

#endif /* DAVE_FEATURES_H */
