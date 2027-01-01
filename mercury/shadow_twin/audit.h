/* SPDX-License-Identifier: MIT
 * audit · lo que Shadow Twin necesita saber de un protocolo para auditarlo.
 *
 * Es la contracara, en mercury_shadow, del descriptor de mercury_gate
 * (mercury/gate/proto.h). El gemelo es el binario legado sin instrumentar, así
 * que todo lo que se sabe de él sale de lo que contesta; y qué significa una
 * respuesta depende del protocolo. shadow.c no nombra ninguno: cada gemelo de
 * su tabla apunta a un `audit_proto_t`.
 *
 * Todas las funciones son puras. Reciben bytes que vienen del gate (la
 * muestra) o del código legado (la respuesta del gemelo): ninguna de las dos
 * cosas es de confianza para este PD, y cada función valida longitudes antes
 * de leer.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

/* El mensaje más largo de cualquier protocolo auditado (una trama DNP3). */
#define AUDIT_MSG_MAX 292u

typedef struct audit_proto {
    const char *name;
    const uint8_t *request_hash;    /* el contrato que atestiguan las cápsulas hacia el gemelo */
    /* El legado guarda estado entre pedidos (números de secuencia, un pedido repetido, una
     * selección previa a operar). Entonces cada muestra se le da a un gemelo recién
     * arrancado: lo que conteste depende solo de la muestra, no de las anteriores. Sin esto,
     * dos muestras iguales seguidas darían un hallazgo falso. Lo que se pierde es auditar
     * secuencias: eso es estado de sesión (OPEN_PROBLEMS P-13). */
    bool fresh_twin_per_sample;
    /* Lo que el contrato reconoce no siempre es el mensaje del cable: si hay una etapa
     * previa escrita a mano (los CRC de DNP3) el oráculo tiene que pasar por la misma.
     * Deja en `out` la entrada para comic-vm; false si esa etapa rechaza el mensaje. */
    bool (*oracle_input)(const uint8_t *msg, uint32_t len, uint8_t *out, uint32_t cap, uint32_t *out_len);
    /* Si el pedido es de los que el legado contesta. Ante uno que no, callar no es rechazar. */
    bool (*expects_reply)(const uint8_t *msg, uint32_t len);
    /* Qué hizo el legado, según su respuesta: SOT_TWIN_ACCEPTED, SOT_TWIN_SILENT o, si
     * contestó una negativa, su código (1..0xfe). */
    uint16_t (*reply_verdict)(const uint8_t *reply, uint32_t len);
    /* ¿La respuesta muestra que el legado leyó lo mismo que el contrato? Solo mira lo que el
     * protocolo devuelve en eco. */
    bool (*projection_matches)(const uint8_t *msg, uint32_t len, const uint8_t *reply, uint32_t reply_len);
    /* El código de función de un mensaje sin validar, o 0. Solo para la alerta. */
    uint8_t (*peek_function)(const uint8_t *msg, uint32_t len);
} audit_proto_t;

extern const audit_proto_t audit_modbus_tcp;    /* audit_modbus.c */
extern const audit_proto_t audit_dnp3;          /* audit_dnp3.c */
extern const audit_proto_t audit_resp;          /* audit_resp.c */
extern const audit_proto_t audit_http;          /* audit_http.c (v1.4) */
