/* SPDX-License-Identifier: MIT
 * Prueba de host de lo que agrega v1.2 para los slots señuelo:
 *
 *  - drivers/net_stack/persona.c: qué forma le da a un segmento TCP cada perfil
 *    (ventana, MSS, opciones y su orden, según lo que ofreció el par), que no
 *    anuncia más ventana ni más MSS de lo que la pila acepta, y la demora de una
 *    respuesta: acotada, y siempre la misma para el mismo contenido.
 *  - mercury/gate/decoy.c: la excepción que contestaría el equipo que aparenta
 *    una tabla, y que las tablas de los slots de producción no cambiaron.
 *
 * Que eso sale así por el cable lo comprueba tests/net_persona_qemu.py.
 */
#include <stdio.h>
#include <string.h>
#include "decoy.h"
#include "layout.h"
#include "persona.h"

static int fails, checks;
#define CHECK(c, msg) do { checks++; if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

/* Un segmento como lo deja lwIP: ventana de 11680 y, si es un SYN-ACK, la opción MSS 1460. */
static unsigned segment(uint8_t *tcp, bool syn)
{
    memset(tcp, 0, 60);
    tcp[13] = syn ? 0x12 : 0x18;
    tcp[14] = 0x2d;
    tcp[15] = 0xa0;
    if (!syn) return 0;
    memcpy(tcp + 20, "\x02\x04\x05\xb4", 4);
    return 4;
}

static unsigned window(const uint8_t *tcp) { return (unsigned)(tcp[14] << 8 | tcp[15]); }

static void test_shape(void)
{
    uint8_t tcp[60];
    const persona_t *linux_host = persona_by_id(L_PERSONA_LINUX), *windows = persona_by_id(L_PERSONA_WINDOWS), *plc = persona_by_id(L_PERSONA_PLC);
    const unsigned both = PERSONA_PEER_WSCALE | PERSONA_PEER_SACK;
    CHECK(!persona_by_id(L_PERSONA_NONE) && !persona_by_id(99) && linux_host && windows && plc, "un slot de produccion no tiene perfil; los señuelos, si");
    CHECK(linux_host->ttl == 64 && windows->ttl == 128 && plc->ttl == 30, "cada perfil con su TTL inicial");

    unsigned have = segment(tcp, true);
    CHECK(persona_shape(linux_host, both, tcp, have) == 8 && persona_syn_extra(linux_host, both) == 8, "Linux agrega 8 bytes de opciones a su SYN-ACK");
    CHECK(window(tcp) == 64240 && !memcmp(tcp + 20, "\x02\x04\x05\xb4" "\x01\x01\x04\x02" "\x01\x03\x03\x07", 12),
          "Linux: ventana 64240 y mss, nop, nop, sackOK, nop, wscale 7");
    have = segment(tcp, true);
    CHECK(persona_shape(windows, both, tcp, have) == 8 && window(tcp) == 65535 && !memcmp(tcp + 20, "\x02\x04\x05\xb4" "\x01\x03\x03\x08" "\x01\x01\x04\x02", 12),
          "Windows: ventana 65535 y mss, nop, wscale 8, nop, nop, sackOK");
    have = segment(tcp, true);
    CHECK(persona_shape(plc, both, tcp, have) == 0 && persona_syn_extra(plc, both) == 0 && window(tcp) == 8192 && tcp[24] == 0,
          "el PLC: ventana 8192 y solo MSS, ofrezca lo que ofrezca el par");

    /* Solo lo que el par ofrecio. */
    have = segment(tcp, true);
    CHECK(persona_shape(linux_host, 0, tcp, have) == 0 && persona_syn_extra(linux_host, 0) == 0 && tcp[24] == 0, "a un par que no ofrecio nada, solo MSS");
    have = segment(tcp, true);
    CHECK(persona_shape(linux_host, PERSONA_PEER_SACK, tcp, have) == 4 && !memcmp(tcp + 24, "\x01\x01\x04\x02", 4) && tcp[28] == 0, "si ofrecio solo SACK, solo sackOK");
    have = segment(tcp, true);
    CHECK(persona_shape(windows, PERSONA_PEER_WSCALE, tcp, have) == 4 && !memcmp(tcp + 24, "\x01\x03\x03\x08", 4) && tcp[28] == 0, "si ofrecio solo escalar, solo wscale");
    for (unsigned peer = 0; peer < 4; peer++) {
        for (unsigned id = L_PERSONA_LINUX; id <= L_PERSONA_PLC; id++) {
            have = segment(tcp, true);
            unsigned extra = persona_shape(persona_by_id(id), peer, tcp, have);
            CHECK(extra == persona_syn_extra(persona_by_id(id), peer) && extra % 4 == 0 && tcp[20 + have + extra] == 0,
                  "lo que se escribe es lo que se reservo, en palabras enteras, y ni un byte mas");
        }
    }

    /* Segmentos que no son SYN: la ventana de verdad, nunca mas. */
    segment(tcp, false);
    CHECK(persona_shape(plc, 0, tcp, 0) == 0 && window(tcp) == 8192, "el PLC nunca anuncia mas de 8192");
    segment(tcp, false);
    tcp[14] = 0x10;
    tcp[15] = 0x00;
    CHECK(persona_shape(plc, 0, tcp, 0) == 0 && window(tcp) == 4096, "y si la ventana de verdad es menor, esa");
    segment(tcp, false);
    CHECK(persona_shape(linux_host, both, tcp, 0) == 0 && window(tcp) == 11680 >> 7 && (window(tcp) << 7) <= 11680, "Linux con escala: lo anunciado, desescalado, no pasa de la ventana real");
    segment(tcp, false);
    CHECK(persona_shape(linux_host, PERSONA_PEER_SACK, tcp, 0) == 0 && window(tcp) == 11680, "sin escala acordada, la ventana va sin escalar");

    /* El MSS se puede achicar, no agrandar. */
    persona_t small = *plc;
    small.mss = 536;
    have = segment(tcp, true);
    persona_shape(&small, 0, tcp, have);
    CHECK(tcp[22] == 0x02 && tcp[23] == 0x18, "un perfil con MSS menor lo anuncia");
    small.mss = 9000;
    have = segment(tcp, true);
    persona_shape(&small, 0, tcp, have);
    CHECK(tcp[22] == 0x05 && tcp[23] == 0xb4, "y uno con MSS mayor que el de la pila no lo puede subir");

    CHECK((persona_peer_offers((const uint8_t *)"\x02\x04\x05\xb4\x04\x02\x08\x0a\x00\x00\x00\x01\x00\x00\x00\x00\x01\x03\x03\x07", 20) & 3u) == both,
          "del SYN de un Linux se lee que ofrece SACK y escala");
    CHECK(PERSONA_PEER_SHIFT(persona_peer_offers((const uint8_t *)"\x01\x03\x03\x07", 4)) == 7
              && PERSONA_PEER_SHIFT(persona_peer_offers((const uint8_t *)"\x01\x03\x03\x63", 4)) == 14
              && PERSONA_PEER_SHIFT(persona_peer_offers((const uint8_t *)"\x02\x04\x05\xb4", 4)) == 0,
          "y cuanto desplaza su ventana: lo que dice, hasta 14");
    {
        unsigned linux_peer = persona_peer_offers((const uint8_t *)"\x04\x02\x01\x03\x03\x07", 6);
        CHECK(persona_peer_window(linux_host, linux_peer, 502) == 64256 && persona_peer_window(linux_host, linux_peer, 1) == 128
                  && persona_peer_window(linux_host, linux_peer, 4000) == 65535,
              "con escala acordada, la ventana del par se lee desescalada, y hasta 65535");
        CHECK(persona_peer_window(plc, linux_peer, 502) == 502 && persona_peer_window(linux_host, PERSONA_PEER_SACK, 502) == 502,
              "sin escala acordada (el perfil no escala, o el par no lo ofrecio), tal cual");
    }
    CHECK(persona_peer_offers((const uint8_t *)"\x02\x04\x05\xb4", 4) == 0 && persona_peer_offers((const uint8_t *)"\x03\x09\x03\x07", 4) == 0
              && persona_peer_offers((const uint8_t *)"\x04", 1) == 0 && persona_peer_offers((const uint8_t *)"\x00\x02\x03\x03\x07", 5) == 0,
          "y de opciones mal formadas o despues del final, nada");
}

static void test_delay(void)
{
    const persona_t *plc = persona_by_id(L_PERSONA_PLC), *linux_host = persona_by_id(L_PERSONA_LINUX);
    unsigned seen[64] = { 0 }, distinct = 0, out = 0;
    uint8_t payload[16];
    for (unsigned i = 0; i < 2000; i++) {
        memset(payload, 0, sizeof payload);
        payload[0] = (uint8_t)i;
        payload[1] = (uint8_t)(i >> 8);
        uint32_t d = persona_delay_ms(plc, payload, sizeof payload);
        out += d < plc->delay_min_ms || d > (uint32_t)plc->delay_min_ms + plc->delay_span_ms || d != persona_delay_ms(plc, payload, sizeof payload);
        distinct += d < 64 && !seen[d]++;
    }
    CHECK(out == 0, "la demora queda entre el minimo y el maximo del perfil, y es la misma para el mismo contenido");
    CHECK(distinct == plc->delay_span_ms + 1u, "y no es constante: en 2000 respuestas aparecen todos los valores del rango");
    CHECK(persona_delay_ms(linux_host, payload, 4) <= 3 && persona_delay_ms(plc, payload, 0) >= 8, "cada perfil con su rango");
}

static void test_device(void)
{
    decoy_request_t q = { .tid = 7, .unit = 1, .fc = 3, .addr = 0, .quantity_or_value = 2 };
    uint8_t out[DECOY_ADU_MAX];
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 0 && decoy_answer(&decoy_table_slot4, &q, out, sizeof out) > 0, "el tanque lee sus registros");
    q.addr = 15;
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 2, "leer un registro que no tiene es la excepcion 02, como un equipo con mapa fijo");
    q.addr = 500;
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 2, "y lejos de su mapa, tambien");
    q = (decoy_request_t){ .fc = 5, .addr = 0, .quantity_or_value = 0xff00 };
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 1, "no tiene bobinas: escribir una es la excepcion 01");
    q.fc = 16;
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 1, "ni escrituras multiples");
    q = (decoy_request_t){ .fc = 6, .addr = 900, .quantity_or_value = 1 };
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 0, "escribir un registro, si");
    q = (decoy_request_t){ .fc = 4, .addr = 14, .quantity_or_value = 2 };
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 0, "leer justo hasta el final de un tramo, si");
    q.quantity_or_value = 3;
    CHECK(decoy_device_exception(&decoy_table_slot4, &q) == 2, "y un registro mas alla, no");

    /* Los slots de produccion: nada de esto. */
    unsigned changed = 0;
    for (unsigned fc = 1; fc <= 16; fc++) {
        for (unsigned addr = 0; addr < 70000; addr += 997) {
            q = (decoy_request_t){ .fc = (uint8_t)fc, .addr = (uint16_t)addr, .quantity_or_value = 3 };
            changed += decoy_device_exception(&decoy_table_slot0, &q) != 0 || decoy_device_exception(&decoy_table_slot1, &q) != 0;
        }
    }
    CHECK(changed == 0, "las tablas de los slots de produccion no contestan ninguna excepcion nueva");

    const uint8_t personas[L_SLOT_COUNT] = L_SLOT_PERSONAS;
    CHECK(personas[0] == L_PERSONA_NONE && personas[1] == L_PERSONA_NONE && personas[2] == L_PERSONA_NONE && personas[3] == L_PERSONA_LINUX
              && personas[4] == L_PERSONA_PLC,
          "los slots 0, 1 y 2 son de produccion; el 3 y el 4, señuelos");
}

int main(void)
{
    test_shape();
    test_delay();
    test_device();
    printf("persona_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails != 0;
}
