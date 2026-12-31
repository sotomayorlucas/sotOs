/* SPDX-License-Identifier: MIT
 * Prueba de host de la validación de RESP: la etapa escrita a mano
 * (mercury/resp/resp_wire.c) y, detrás, los dos reconocedores generados por
 * comic-rs (resp_request, resp_reply).
 *
 * Lee de un archivo el corpus de tests/resp_vectors.py, que trae para cada
 * mensaje lo que calcula un modelo independiente en Python: qué tiene que decir
 * la delimitación, qué etapa rechaza, con qué estado y dónde, y qué registro
 * sale. Además, para cada mensaje:
 *   - dado de a un byte, la delimitación nunca devuelve más de lo que hay, dice
 *     "falta" hasta que está entero, y lo que venga detrás no la cambia;
 *   - cada llamada recibe el mensaje y el registro en memoria del tamaño justo,
 *     para que un acceso de más lo vea un sanitizador.
 *
 * Qué no prueba: nada sobre el flujo TCP ni la sesión (eso es del gate,
 * tests/host/gate_test.c).
 *
 * uso: resp_wire_test CORPUS
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "resp_reply.h"
#include "resp_request.h"
#include "resp_wire.h"

static unsigned checks, failures;
#define CHECK(cond, line, what) do { checks++; if (!(cond)) { failures++; printf("FALLA linea %u: %s\n", line, what); } } while (0)

static size_t from_hex(const char *hex, uint8_t *out)
{
    size_t n = 0;
    unsigned byte;
    for (; hex[0] && hex[0] != '-' && sscanf(hex, "%2x", &byte) == 1; hex += 2) {
        out[n++] = (uint8_t)byte;
    }
    return n;
}

/* Lo que dicen las dos etapas, con la misma forma que el corpus. */
static void judge(char side, const uint8_t *msg, uint32_t len, char *text)
{
    uint8_t *record = malloc(len ? len : 1);
    uint32_t record_len = 0, err_at = 0;
    size_t at = 0;
    resp_wire_status_t wire = side == 'Q' ? resp_request_record(msg, len, record, len, &record_len, &err_at)
                                          : resp_reply_record(msg, len, record, len, &record_len, &err_at);
    if (wire == RESP_WIRE_E_LENGTH && side == 'R' && len < 10) {        /* un entero corto ocupa más como registro */
        free(record);
        record = malloc(10);
        wire = resp_reply_record(msg, len, record, 10, &record_len, &err_at);
    }
    if (wire != RESP_WIRE_OK) {
        strcpy(text, "WIRE");
        free(record);
        return;
    }
    int st = side == 'Q' ? resp_request_v1_validate(record, record_len, &at) : resp_reply_v1_validate(record, record_len, &at);
    if (st != COMIC_OK) {
        sprintf(text, "COMIC %d %zu", st, at);
    } else {
        text += sprintf(text, "OK ");
        for (uint32_t i = 0; i < record_len; i++) {
            text += sprintf(text, "%02x", record[i]);
        }
    }
    free(record);
}

/* La delimitación con `have` bytes, en memoria de ese tamaño exacto. */
static int frame_of(const uint8_t *msg, uint32_t have)
{
    uint8_t *exact = malloc(have ? have : 1);
    memcpy(exact, msg, have);
    int size = resp_frame_size(exact, have);
    free(exact);
    return size;
}

int main(int argc, char **argv)
{
    static char row[4096], hex[2048], expected[1024], rest[1024], got[1024];
    uint8_t msg[1024];
    unsigned line = 0;
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    if (!f) {
        printf("uso: resp_wire_test CORPUS\n");
        return 2;
    }
    while (fgets(row, sizeof row, f)) {
        char side;
        int size, used = 0;
        line++;
        row[strcspn(row, "\n")] = 0;
        if (sscanf(row, "%c %d %n", &side, &size, &used) != 2) continue;
        char *last = strrchr(row, ' ');
        snprintf(hex, sizeof hex, "%s", last + 1);
        snprintf(expected, sizeof expected, "%.*s", (int)(last - (row + used)), row + used);
        uint32_t len = (uint32_t)from_hex(hex, msg);

        CHECK(frame_of(msg, len) == size, line, "la delimitacion no es la del modelo");
        for (uint32_t have = 0; have < len; have++) {
            int partial = frame_of(msg, have);
            CHECK(partial <= (int)have, line, "la delimitacion dice mas de lo que hay");
            CHECK(size != (int)len || partial == 0, line, "un mensaje a medias no falta");
        }
        if (size == (int)len && len > 0) {
            memcpy(rest, msg, len);
            memset(rest + len, '*', 20);
            CHECK(resp_frame_size((uint8_t *)rest, len + 20) == size, line, "lo que sigue cambia la delimitacion");
            uint8_t *exact = malloc(len);
            memcpy(exact, msg, len);
            judge(side, exact, len, got);
            free(exact);
            CHECK(!strcmp(got, expected), line, "el veredicto o el registro no son los del modelo");
            if (strcmp(got, expected)) printf("   esperado %s\n   salio    %s\n", expected, got);
        }
        if (failures > 20) break;
    }
    fclose(f);
    CHECK(line > 5000, line, "el corpus esta incompleto");
    printf("resp_wire_test: %u mensajes, %u comprobaciones, %u fallas\n", line, checks, failures);
    return failures ? 1 : 0;
}
