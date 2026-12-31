/* SPDX-License-Identifier: MIT
 * Prueba de host de la validación de DNP3 de punta a punta: la etapa de enlace
 * escrita a mano (mercury/dnp3/dnp3_link.c) y, detrás, los dos reconocedores
 * generados por comic-rs (dnp3_request, dnp3_response).
 *
 * Lee de un archivo el corpus de tests/dnp3_vectors.py, que trae para cada trama
 * el veredicto esperado calculado por un modelo independiente en Python, y
 * exige que coincida: qué etapa rechaza, con qué código y en qué offset.
 * Además, para cada trama:
 *   - la delimitación (dnp3_frame_size) tiene que cortar exactamente la trama
 *     cuando la etapa de enlace la acepta, y nunca devolver más de lo que hay;
 *   - si se acepta, volver a armarla (dnp3_enblock) da los mismos bytes;
 *   - el reconocedor sin cinta (validate) coincide con el que la arma (parse).
 * Y aparte: el CRC contra vectores publicados, y que la etapa de enlace no lee
 * ni escribe fuera de sus buffers (los de la prueba miden justo lo necesario,
 * para que un sanitizador lo vea; sin él, hay centinelas alrededor del registro).
 *
 * Qué no prueba: nada sobre el flujo TCP (eso es del gate, tests/host/gate_test.c)
 * ni que el modelo de Python y el contrato entiendan bien la norma: los
 * escribió el mismo autor.
 *
 * uso: dnp3_link_test CORPUS
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dnp3_link.h"
#include "dnp3_request.h"
#include "dnp3_response.h"

static unsigned checks, failures;

#define CHECK(cond, ...)                                                                                              \
    do {                                                                                                              \
        checks++;                                                                                                     \
        if (!(cond)) {                                                                                                \
            failures++;                                                                                               \
            printf("  FALLA: ");                                                                                      \
            printf(__VA_ARGS__);                                                                                      \
            printf("\n");                                                                                             \
        }                                                                                                             \
    } while (0)

/* ------------------------------------------------------------------ */
/* El veredicto del sistema sobre una trama                            */
/* ------------------------------------------------------------------ */

typedef struct verdict {
    char text[32];              /* "OK", "LINK n" o "COMIC estado offset", como en el corpus */
    uint8_t record[DNP3_RECORD_MAX];
    uint32_t record_len;
} verdict_t;

static int recognise(int is_request, const uint8_t *record, uint32_t len, size_t *err_at, int with_tape)
{
    comic_ev tape[16];
    size_t events = 0;
    if (is_request) {
        return with_tape ? dnp3_request_v1_parse(record, len, tape, 16, &events, err_at)
                         : dnp3_request_v1_validate(record, len, err_at);
    }
    return with_tape ? dnp3_response_v1_parse(record, len, tape, 16, &events, err_at)
                     : dnp3_response_v1_validate(record, len, err_at);
}

static void system_verdict(int is_request, const uint8_t *frame, uint32_t len, verdict_t *v)
{
    /* Copia de tamaño exacto y registro entre centinelas: un acceso fuera de lugar se nota. */
    uint8_t *exact = malloc(len ? len : 1);
    uint8_t guarded[DNP3_RECORD_MAX + 16];
    uint32_t link_at = 0;
    size_t comic_at = 0;
    memcpy(exact, frame, len);
    memset(guarded, 0xA5, sizeof guarded);
    dnp3_link_status_t link = dnp3_deblock(exact, len, is_request ? DNP3_REQUEST_FIXED : DNP3_RESPONSE_FIXED,
                                           guarded + 8, DNP3_RECORD_MAX, &v->record_len, &link_at);
    free(exact);
    for (unsigned i = 0; i < 8; i++) {
        CHECK(guarded[i] == 0xA5 && guarded[8 + DNP3_RECORD_MAX + i] == 0xA5, "dnp3_deblock escribio fuera del registro");
    }
    memcpy(v->record, guarded + 8, DNP3_RECORD_MAX);
    if (link != DNP3_LINK_OK) {
        snprintf(v->text, sizeof v->text, "LINK %d", (int)link);
        return;
    }
    int status = recognise(is_request, v->record, v->record_len, &comic_at, 1);
    size_t validate_at = 0;
    CHECK(recognise(is_request, v->record, v->record_len, &validate_at, 0) == status && validate_at == comic_at,
          "parse y validate no coinciden");
    if (status == COMIC_OK) {
        snprintf(v->text, sizeof v->text, "OK");
    } else {
        snprintf(v->text, sizeof v->text, "COMIC %d %u", status, (unsigned)comic_at);
    }
}

/* ------------------------------------------------------------------ */
/* El corpus                                                           */
/* ------------------------------------------------------------------ */

static uint32_t from_hex(const char *hex, uint8_t *out, uint32_t cap)
{
    uint32_t n = 0;
    while (hex[0] && hex[1] && hex[0] != '\n' && n < cap) {
        unsigned byte;
        if (sscanf(hex, "%2x", &byte) != 1) break;
        out[n++] = (uint8_t)byte;
        hex += 2;
    }
    return n;
}

static void check_case(char side, const char *expected, const uint8_t *frame, uint32_t len)
{
    verdict_t v;
    int is_request = side == 'Q';
    system_verdict(is_request, frame, len, &v);
    CHECK(strcmp(v.text, expected) == 0, "%c: se esperaba '%s' y dio '%s' (%u bytes)", side, expected, v.text, len);

    int cut = dnp3_frame_size(frame, len);
    CHECK(cut <= (int)len, "dnp3_frame_size devolvio mas de lo que hay");
    if (strncmp(v.text, "LINK", 4) != 0) {
        CHECK(cut == (int)len, "la delimitacion no corta una trama que el enlace acepta");
        uint8_t again[DNP3_FRAME_MAX];
        uint32_t n = dnp3_enblock(v.record, v.record_len, again, sizeof again);
        CHECK(n == len && memcmp(again, frame, len) == 0, "dnp3_enblock no rehace la trama");
    }
}

static void run_corpus(const char *path)
{
    static char line[1024];
    unsigned cases = 0, accepted = 0, by_link = 0, by_contract = 0;
    FILE *f = fopen(path, "r");
    if (!f) {
        printf("no pude abrir %s\n", path);
        exit(2);
    }
    while (fgets(line, sizeof line, f)) {
        uint8_t frame[2 * DNP3_FRAME_MAX];
        char *last_space = strrchr(line, ' ');
        if (!last_space || line[1] != ' ') continue;
        uint32_t len = from_hex(last_space + 1, frame, sizeof frame);
        *last_space = 0;
        check_case(line[0], line + 2, frame, len);
        cases++;
        accepted += strcmp(line + 2, "OK") == 0;
        by_link += strncmp(line + 2, "LINK", 4) == 0;
        by_contract += strncmp(line + 2, "COMIC", 5) == 0;
    }
    fclose(f);
    CHECK(accepted >= 150 && by_link >= 50 && by_contract >= 100, "el corpus es mas chico de lo esperado");
    printf("corpus: %u tramas (%u aceptadas, %u rechazadas por el enlace, %u por el contrato)\n", cases, accepted,
           by_link, by_contract);
}

/* ------------------------------------------------------------------ */
/* Casos sueltos                                                       */
/* ------------------------------------------------------------------ */

static void test_crc_vectors(void)
{
    /* Cabeceras de tramas de enlace conocidas (RESET_LINK_STATES y su ACK entre 1 y 1024). */
    static const uint8_t reset[] = { 0x05, 0x64, 0x05, 0xC0, 0x01, 0x00, 0x00, 0x04 };
    static const uint8_t check_value[] = "123456789";
    CHECK(dnp3_crc16(reset, sizeof reset) == 0x21E9, "CRC de 05 64 05 C0 01 00 00 04");
    CHECK(dnp3_crc16(check_value, 9) == 0xEA82, "CRC-16/DNP de \"123456789\" (valor de control del catalogo)");
    CHECK(dnp3_crc16(reset, 0) == 0xFFFF, "CRC de nada");
}

static void test_delimiting(void)
{
    static const uint8_t two[] = { 0x05, 0x64 };
    static const uint8_t short_len[] = { 0x05, 0x64, 0x04, 0xC4 };
    static const uint8_t header_only[] = { 0x05, 0x64, 0x05, 0xC0, 0x01, 0x00, 0x00, 0x04, 0xE9, 0x21, 0xFF };
    CHECK(dnp3_frame_size(two, 2) == 0, "con dos bytes todavia no se puede cortar");
    CHECK(dnp3_frame_size(short_len, 4) == -1, "LEN menor que 5 no delimita");
    CHECK(dnp3_frame_size(header_only, 9) == 0, "falta un byte");
    CHECK(dnp3_frame_size(header_only, 11) == 10, "corta la trama del frente y deja lo que sigue");
    CHECK(dnp3_wire_size(0) == 10 && dnp3_wire_size(1) == 13 && dnp3_wire_size(16) == 28 && dnp3_wire_size(17) == 31
          && dnp3_wire_size(DNP3_USER_MAX) == DNP3_FRAME_MAX, "tamanos en el cable");
}

static void test_buffer_limits(void)
{
    uint8_t record[DNP3_RECORD_MAX], frame[DNP3_FRAME_MAX], small[4];
    uint32_t record_len = 0, at = 0;
    memset(record, 0, sizeof record);
    record[DNP3_REC_SYNC] = 0x05;
    record[DNP3_REC_SYNC + 1] = 0x64;
    record[DNP3_REC_LEN] = 255;
    uint32_t n = dnp3_enblock(record, DNP3_RECORD_MAX, frame, sizeof frame);
    CHECK(n == DNP3_FRAME_MAX, "una trama de tamano maximo");
    CHECK(dnp3_enblock(record, DNP3_RECORD_MAX, frame, DNP3_FRAME_MAX - 1) == 0, "no entra: no se escribe");
    CHECK(dnp3_enblock(record, 8, frame, sizeof frame) == 0, "registro mas corto que una cabecera");
    CHECK(dnp3_enblock(record, DNP3_RECORD_MAX + 1, frame, sizeof frame) == 0, "registro mas largo que el maximo");
    CHECK(dnp3_deblock(frame, n, DNP3_REQUEST_FIXED, small, sizeof small, &record_len, &at) == DNP3_LINK_E_CAP,
          "el registro no entra en el buffer del llamador");
    CHECK(dnp3_deblock(frame, 0, DNP3_REQUEST_FIXED, record, sizeof record, &record_len, &at) == DNP3_LINK_E_SIZE,
          "trama vacia");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("uso: dnp3_link_test CORPUS\n");
        return 2;
    }
    test_crc_vectors();
    test_delimiting();
    test_buffer_limits();
    run_corpus(argv[1]);
    printf("dnp3_link_test: %u comprobaciones, %u fallas\n", checks, failures);
    return failures ? 1 : 0;
}
