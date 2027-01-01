/* SPDX-License-Identifier: MIT
 * proto · lo que mercury_gate necesita saber de un protocolo, y nada más.
 *
 * El gate no sabe Modbus ni DNP3. Cada slot de su tabla apunta a un
 * descriptor (`gate_proto_t`): datos y punteros a funciones PURAS que dicen
 * cómo se corta el flujo en mensajes, qué reconocedor generado por comic
 * decide, qué clase de operación es un pedido (para la atenuación), con qué
 * se correlaciona una respuesta y qué contesta el gate cuando contesta él.
 * gate.c hace con eso lo mismo para todos los slots: no tiene un
 * `if (protocolo == ...)`.
 *
 * Agregar un protocolo es escribir un proto_NOMBRE.c con su descriptor y
 * ponerlo en la fila de un slot. Reglas para ese archivo:
 *   - sin estado propio: cada función depende solo de sus argumentos. Lo que un
 *     protocolo tenga que recordar entre mensajes de una conexión, más allá de
 *     "este pedido espera respuesta", lo declara como una máquina de estados
 *     finita en forma de tabla (session.h), y el estado lo guarda el gate;
 *   - el veredicto lo da un reconocedor generado. Lo que comic no puede
 *     expresar (los CRC de DNP3) va en una etapa aparte, pura, declarada en la
 *     documentación como escrita a mano;
 *   - los campos de un mensaje aceptado salen de la cinta del reconocedor.
 *
 * Estados. `request` y `response` devuelven 0 si el mensaje pertenece al
 * contrato. Si no, un estado de comic (COMIC_E_*, 1 a 13) o, cuando lo rechazó
 * una etapa previa al reconocedor, PROTO_E_STAGE más el código de esa etapa. Un
 * mensaje del contrato que no le tocaba a su conexión se rechaza con PROTO_E_SESSION.
 * El offset del rechazo acompaña al estado y solo se interpreta junto con él.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "session.h"

/* El mensaje más largo de cualquier protocolo (una trama DNP3 con LEN = 255). */
#define PROTO_MSG_MAX 292u

/* Estados de rechazo de una etapa anterior al reconocedor generado. */
#define PROTO_E_STAGE 64
/* El mensaje pertenece al contrato pero llegó cuando no correspondía. */
#define PROTO_E_SESSION 96

/* Lo que el gate usa de un pedido aceptado. */
typedef struct proto_request {
    uint8_t function;           /* código de función: para la bitácora */
    uint32_t att_class;         /* SOT_ATT_READ o SOT_ATT_WRITE (sot/ctl.h): qué atenuación lo deja pasar */
    bool expects_response;      /* si el legado va a contestarlo */
    uint64_t correlation;       /* lo que tiene que repetir su respuesta; opaco para el gate */
    session_event_t step;       /* qué es para la máquina de sesión; solo si el protocolo tiene una */
    uint8_t step_key[SESSION_KEY_MAX];      /* donde va la clave de ese evento */
} proto_request_t;

/* Lo que el gate usa de una respuesta aceptada. */
typedef struct proto_response {
    uint8_t function;
    uint64_t correlation;       /* igual al del pedido que contesta */
    session_event_t step;
    uint8_t step_key[SESSION_KEY_MAX];
} proto_response_t;

/* Qué hace el gate cuando contesta él en nombre del slot. */
typedef enum {
    PROTO_ANSWER_NONE = 0,      /* este módulo no sabe contestar eso */
    PROTO_ANSWER_SILENCE = 1,   /* lo que haría el dispositivo es no contestar */
    PROTO_ANSWER_MESSAGE = 2,   /* hay un mensaje en `out`, de `*len` bytes */
    PROTO_ANSWER_LAST = 3,      /* hay un mensaje, y es lo último: después de mandarlo el gate cierra la
                                 * conexión. Solo lo pueden devolver decoy_rejected y decoy_unframed (v1.3) */
} proto_answer_t;

typedef struct gate_proto {
    const char *name;           /* como lo ve el operador en `mercury status` */
    const char *contracts;      /* los contratos comic que lo deciden */
    const uint8_t *request_hash;    /* identidad del contrato de pedidos: va en cápsulas y `.mrepro` */
    uint32_t length_offset;     /* dónde está el campo con que se delimita (para la bitácora) */
    /* La respuesta puede ser la de un pedido que no es el más viejo: los anteriores se dan
     * por no contestados. Para un legado que calla ante lo que no le corresponde. */
    bool skips_unanswered;
    /* La respuesta a un pedido FUERA de contrato (deception) puede llevar una función que el
     * contrato de salida no enumera, y se manda igual. Deuda de Modbus, anterior a v0.4. */
    bool reject_answers_unchecked;
    /* Las respuestas no llevan número: el cliente le asigna cada una al pedido más viejo que tiene sin
     * contestar (HTTP, RESP). Mientras el slot deba una respuesta, el gate no puede contestar nada por
     * su cuenta sin que el cliente se lo asigne a ese pedido anterior: otro pedido en ese momento corta
     * la conexión, en los dos perfiles (v1.3). */
    bool answers_in_order;
    /* La máquina de sesión de cada conexión, o NULL si cada mensaje se juzga solo. */
    const session_machine_t *machine;

    /* Delimitación: longitud del mensaje completo al frente de `b`, 0 si falta, -1 si el
     * flujo no se puede delimitar. Usa un campo sin validar: solo corta. */
    int (*frame)(const uint8_t *b, uint32_t n);
    /* Veredicto del contrato sobre un pedido y sobre una respuesta ya delimitados. */
    int (*request)(const uint8_t *msg, uint32_t len, proto_request_t *out, uint32_t *err_at);
    int (*response)(const uint8_t *msg, uint32_t len, proto_response_t *out, uint32_t *err_at);
    /* El código de función de un mensaje SIN validar, o 0. Solo para la bitácora. */
    uint8_t (*peek_function)(const uint8_t *msg, uint32_t len);
    /* Hardening: la negativa a un pedido bien formado que la atenuación no deja pasar. */
    proto_answer_t (*refuse)(const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap, size_t *out_len);
    /* Deception: el señuelo a ese mismo pedido, de la tabla `decoys` del slot... */
    proto_answer_t (*decoy_attenuated)(const void *decoys, const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap,
                                       size_t *out_len);
    /* ...y a un pedido que el contrato rechazó con `status` en `err_at`. */
    proto_answer_t (*decoy_rejected)(const void *decoys, const uint8_t *msg, uint32_t len, int status, uint32_t err_at,
                                     uint8_t *out, size_t cap, size_t *out_len);
    const char *(*decoys_name)(const void *decoys);
    /* Deception: qué contestar a bytes que no se pudieron delimitar (no entran en un mensaje o no
     * terminan), antes de cortar. NULL: cortar sin contestar, que es lo que hace un protocolo binario.
     * No recibe los bytes: lo que contesta no depende de ellos (v1.3). */
    proto_answer_t (*decoy_unframed)(const void *decoys, uint8_t *out, size_t cap, size_t *out_len);
} gate_proto_t;

extern const gate_proto_t proto_modbus_tcp;     /* proto_modbus.c */
extern const gate_proto_t proto_dnp3;           /* proto_dnp3.c */
extern const gate_proto_t proto_resp;           /* proto_resp.c */
extern const gate_proto_t proto_http;           /* proto_http.c */
