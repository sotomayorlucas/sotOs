/*
 * sotOs · invariantes ejecutables del ciclo de vida de reply caps.
 *
 * ESPEJO DIRECTO de formal/tla/CSpaceLifecycle.tla.  Cada funcion de aca
 * corresponde a una accion o a un invariante del modelo, y lleva el nombre
 * del invariante que hace cumplir.  Si el .tla cambia, esto cambia con el;
 * si divergen, la "verificacion formal" pasa a ser decorativa.
 *
 *   modelo                         aca
 *   ------------------------------ ---------------------------------------
 *   pool[s]="alloc" /\ live[s]     sotos_cap_alloc()
 *   Release(s) + live[s]=FALSE     sotos_cap_release()
 *   SendFault(s) = "none"          SOTOS_ASSERT_CAP_LIVE()   · Teorema 1a
 *   NoOrphanSlot                   SOTOS_ASSERT_SHARED_FREE() · Teorema 1f
 *
 * POR QUE NO ABORTA
 * -----------------
 * La version natural de esto es assert().  En un root server, no: un assert
 * en orch se lleva puesto al supervisor y con el a todas las sotBox, que es
 * exactamente el incidente que ya figura en src/test/gvisor-syscalls/SKIP
 * (un cliente agoto su arena, libsotutils asserteo, y un cliente contenido
 * tumbo al supervisor).  Convertir una violacion de contabilidad en una
 * caida global cambia un bug por uno peor.
 *
 * Asi que por defecto REPORTA y sigue, y lleva la cuenta.  El gate consulta
 * sotos_cap_violations() al final de la corrida y exige cero — que es la
 * misma exigencia que un assert, sin el modo de falla del assert.
 * Compilar con -DSOTOS_CAP_INVARIANTS_FATAL para que aborte (util al
 * reproducir un contraejemplo, no en produccion).
 */

#ifndef SOTOS_ORCH_CAP_INVARIANTS_H
#define SOTOS_ORCH_CAP_INVARIANTS_H

#include <stdint.h>
#include <sotapi/sotapi.h>

struct lucas_state;

/* Accion del modelo · un SaveCaller que salio bien dejo una reply cap viva
 * en `slot`.  Idempotente: registrar dos veces el mismo slot no duplica. */
void sotos_cap_alloc(struct lucas_state *st, sot_cap_t slot, const char *site);

/* Accion del modelo · Release(s): el slot volvio al asignador o se le borro
 * la cap.  Reporta "double-free-cslot" si ya estaba liberado. */
void sotos_cap_release(struct lucas_state *st, sot_cap_t slot, const char *site);

/* Teorema 1a · SendFault(s) = "none".  Devuelve 1 si la cap esta viva.
 * Llamar INMEDIATAMENTE antes del sot_Send, sin nada en el medio: el valor
 * de esto es que no haya inferencia entre el chequeo y la invocacion. */
int  sotos_cap_check_live(struct lucas_state *st, sot_cap_t slot,
                          const char *site);

/* Teorema 1f · NoOrphanSlot.  Llamar ANTES de escribir `slot` en un campo
 * de reply cap compartido.  Si el campo ya nombraba otra cap viva, esa cap
 * queda sin dueno: nadie la va a liberar y nadie va a despertar al hilo que
 * la estaba esperando. */
void sotos_cap_check_publish(struct lucas_state *st, sot_cap_t cur,
                             sot_cap_t next, const char *site);

/* Total de violaciones desde el arranque · lo consulta el gate. */
uint64_t sotos_cap_violations(void);

/* Una linea por clase de violacion, para el log de serie al final. */
void sotos_cap_report(void);

#define SOTOS_ASSERT_CAP_LIVE(st, slot, site)  \
    sotos_cap_check_live((st), (slot), (site))

#define SOTOS_ASSERT_SHARED_FREE(st, cur, next, site)  \
    sotos_cap_check_publish((st), (cur), (next), (site))

#endif /* SOTOS_ORCH_CAP_INVARIANTS_H */
