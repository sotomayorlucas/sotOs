/* SPDX-License-Identifier: MIT
 * persona · la huella de red de un slot señuelo (v1.2).
 *
 * Regla de diseño (docs/ARCHITECTURE.md, sección 3.16): un slot de producción
 * no hace nada para parecer otra cosa. Su seguridad no depende de que el
 * atacante no sepa dónde está, y cada línea de "maquillaje" sería una línea
 * más de la que desconfiar. Un slot marcado como SEÑUELO (L_SLOT_PERSONAS,
 * layout.h) sí paga por parecerse a un equipo, para que quien lo sondea siga
 * hablando. Todo ese costo está acá, en net_stack, que es el borde no
 * confiable: nada de esto entra en mercury_gate.
 *
 * Qué hace con los paquetes de un puerto señuelo:
 *  - TTL inicial, ventana del SYN-ACK, MSS y la disposición de las opciones
 *    TCP que una pila de esa clase contesta (y solo las que el par ofreció);
 *  - demora cada respuesta un tiempo acotado que depende de su contenido: el
 *    mismo pedido tarda siempre lo mismo, pedidos distintos tardan distinto.
 * Con los puertos de producción no hace nada: lwIP sale como es.
 *
 * Acordar con el par que las ventanas se escalan obliga a cumplirlo en los dos
 * sentidos, y la pila de abajo se compila sin escala: la que se anuncia sale escalada
 * de acá, y la del par se desescala acá antes de que la pila la lea.
 *
 * Lo que NO imita está en ARCHITECTURE.md, sección 6: marcas de tiempo, el
 * identificador y las banderas de IP, la respuesta a sondas raras, ICMP, y que
 * todos los slots comparten una dirección IP.
 *
 * Los números de cada perfil son los valores típicos de esa clase de pila. NO
 * se midieron contra un equipo real, y el del PLC es un ejemplo.
 *
 * Lógica pura: trabaja sobre los bytes del encabezado TCP. Sin lwIP ni Microkit.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Lo que el par ofreció en su SYN, en un entero: una pila real solo contesta esas opciones. Si
 * ofreció escalar la ventana, además cuánto desplaza la suya. */
#define PERSONA_PEER_WSCALE 1u
#define PERSONA_PEER_SACK 2u
#define PERSONA_PEER_SHIFT(peer) (((peer) >> 4) & 15u)

typedef enum {
    PERSONA_OPTS_MSS = 0,       /* solo MSS: una pila embebida */
    PERSONA_OPTS_LINUX,         /* mss, nop, nop, sackOK, nop, wscale */
    PERSONA_OPTS_WINDOWS,       /* mss, nop, wscale, nop, nop, sackOK */
} persona_opts_t;

typedef struct persona {
    const char *name;
    uint8_t ttl;                /* TTL inicial */
    uint16_t syn_window;        /* ventana que anuncia el SYN-ACK */
    uint16_t window_cap;        /* tope de la ventana de los demás segmentos */
    uint16_t mss;               /* tope del MSS que anuncia */
    uint8_t opts;               /* persona_opts_t */
    uint8_t wscale;             /* desplazamiento que anuncia, si el par ofreció escalar */
    uint16_t delay_min_ms;      /* demora de una respuesta: entre min y min + span */
    uint16_t delay_span_ms;
} persona_t;

/* El perfil de un L_PERSONA_* de layout.h, o NULL para un slot de producción. */
const persona_t *persona_by_id(unsigned id);

/* Bytes de opciones que el SYN-ACK lleva además del MSS (múltiplo de 4). */
unsigned persona_syn_extra(const persona_t *p, unsigned peer);

/* Le da forma a un segmento que lwIP ya armó. `tcp` es su encabezado, en orden de
 * red; `opt_bytes`, las opciones que ya tiene escritas. Cambia la ventana, el MSS
 * de un SYN, y agrega a un SYN las opciones del perfil. Devuelve cuántos bytes de
 * opciones agregó: en un SYN, exactamente persona_syn_extra; si no, 0. */
unsigned persona_shape(const persona_t *p, unsigned peer, uint8_t *tcp, unsigned opt_bytes);

/* Qué ofrece un SYN, por sus opciones: PERSONA_PEER_* y, en PERSONA_PEER_SHIFT, su desplazamiento. */
unsigned persona_peer_offers(const uint8_t *options, unsigned len);

/* La ventana que anuncia el par en un segmento que no es SYN, en bytes y hasta 65535. Si las dos
 * partes acordaron escalar, el par manda su ventana desplazada: la pila de abajo se compila sin escala, y sin
 * esto la leería mucho más chica de lo que es. */
uint16_t persona_peer_window(const persona_t *p, unsigned peer, uint16_t field);

/* Cuánto se demora una respuesta con ese contenido. Siempre lo mismo para lo mismo. */
uint32_t persona_delay_ms(const persona_t *p, const uint8_t *payload, uint32_t len);
