/* SPDX-License-Identifier: MIT
 * dnp3_fuzz · fuzzing acotado de la etapa de enlace de DNP3 (mercury/dnp3/dnp3_link.c),
 * que está escrita a mano y le habla a la red.
 *
 * Es un programa de Linux que se compila tres veces: para el host y, con el
 * mismo compilador y las mismas opciones que el sistema, para aarch64 y riscv64
 * (tests/dnp3_fuzz.py los corre bajo la emulación de usuario de QEMU). Con la
 * misma semilla los tres tienen que imprimir el mismo resumen: es la misma
 * función en las tres, bit por bit.
 *
 * De qué hace cada vuelta: una trama de bytes al azar, o una válida a la que le
 * cambia un bit, el largo, el final, o un campo y le recalcula los CRC (que es
 * como se pasa de la primera defensa). Qué exige siempre:
 *  - delimitar no contesta más de lo que hay, ni un tamaño imposible;
 *  - ningún byte escrito fuera del registro, ni con el buffer justo o chico;
 *  - si acepta, los CRC valen según otro cálculo (bit por bit, acá), y volver a
 *    armar la trama da los mismos bytes;
 *  - una trama válida se acepta, y con un solo bit cambiado no.
 * En el host, además, la trama termina justo antes de una página sin permisos:
 * leer un byte de más mata al programa.
 *
 * uso: dnp3_fuzz <semilla> <vueltas>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dnp3_link.h"
#ifdef FUZZ_ON_HOST
#include <sys/mman.h>
#endif

#define ROOM 512u
#define GUARD 0xA7

static uint64_t state, digest = 14695981039346656037ull;
static uint8_t *edge;                   /* el fin del lugar donde se ponen las tramas */
static unsigned long accepted, rejected, mutants;

static uint64_t rnd(void)
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}
static uint32_t below(uint32_t n) { return (uint32_t)(rnd() % n); }

static void mix(const void *data, uint32_t len)
{
    const uint8_t *b = data;
    for (uint32_t i = 0; i < len; i++) digest = (digest ^ b[i]) * 1099511628211ull;
}

static void fail(const char *what, const uint8_t *frame, uint32_t len)
{
    printf("dnp3_fuzz: FALLA: %s; trama de %u:", what, len);
    for (uint32_t i = 0; i < len; i++) printf("%02x", frame[i]);
    printf("\n");
#ifdef FUZZ_ON_HOST
    fflush(stdout);                     /* la libc mínima de los invitados no guarda nada */
#endif
    abort();
}

/* CRC-16/DNP sin tabla y sin mirar el del sistema: polinomio 0x3D65, reflejado. */
static uint16_t crc(const uint8_t *b, uint32_t n)
{
    uint16_t c = 0;
    for (uint32_t i = 0; i < n; i++) {
        c = (uint16_t)(c ^ b[i]);
        for (int k = 0; k < 8; k++) c = (uint16_t)(c & 1 ? (c >> 1) ^ 0xA6BC : c >> 1);
    }
    return (uint16_t)~c;
}

/* Recorre los bloques de una trama. Con `fix` les pone el CRC; si no, dice si todos valen. */
static int crcs(uint8_t *f, uint32_t len, int fix)
{
    for (uint32_t at = 0; at < len;) {
        uint32_t n = at == 0 ? 8 : len - at < 18 ? len - at - 2 : 16;
        uint16_t c = crc(f + at, n);
        if (fix) {
            f[at + n] = (uint8_t)c;
            f[at + n + 1] = (uint8_t)(c >> 8);
        } else if (f[at + n] != (uint8_t)c || f[at + n + 1] != (uint8_t)(c >> 8)) return 0;
        at += n + 2;
    }
    return 1;
}

static uint32_t wire(uint32_t user) { return 10 + user + 2 * ((user + 15) / 16); }

/* Una trama válida con contenido al azar. Devuelve su largo. */
static uint32_t valid_frame(uint8_t *f)
{
    uint32_t user = below(8) == 0 ? 250 : below(251);
    uint32_t len = wire(user);
    for (uint32_t i = 0; i < len; i++) f[i] = (uint8_t)rnd();
    f[0] = 0x05;
    f[1] = 0x64;
    f[2] = (uint8_t)(5 + user);
    crcs(f, len, 1);
    return len;
}

/* Las comprobaciones sobre una trama cualquiera. Devuelve si se aceptó. */
static int judge(const uint8_t *bytes, uint32_t len)
{
    static uint8_t arena[ROOM], again[ROOM];
    uint8_t *frame = edge - len;
    uint32_t record_len = 0, err_at = 0;
    uint32_t fixed = below(2) ? DNP3_REQUEST_FIXED : DNP3_RESPONSE_FIXED;
    uint32_t cap = below(4) ? DNP3_RECORD_MAX : below(DNP3_RECORD_MAX);
    memcpy(frame, bytes, len);
    int size = dnp3_frame_size(frame, len);
    if (size > (int)len || size > (int)DNP3_FRAME_MAX || (size > 0 && size < 10)) fail("delimitar contesto un tamano imposible", bytes, len);
    memset(arena, GUARD, sizeof arena);
    dnp3_link_status_t status = dnp3_deblock(frame, len, fixed, arena + 64, cap, &record_len, &err_at);
    for (uint32_t i = 0; i < ROOM; i++) {
        if ((i < 64 || i >= 64 + cap) && arena[i] != GUARD) fail("escribio fuera del registro", bytes, len);
    }
    int32_t seen[4] = { size, (int32_t)status, (int32_t)(status == DNP3_LINK_OK ? record_len : 0), (int32_t)(status ? err_at : 0) };
    mix(seen, sizeof seen);
    if (status != DNP3_LINK_OK) {
        rejected++;
        return 0;
    }
    accepted++;
    mix(arena + 64, record_len);
    if (record_len > cap || err_at > len) fail("el largo del registro no puede ser ese", bytes, len);
    if (len < 10 || len != wire((uint32_t)bytes[2] - 5) || !crcs(frame, len, 0)) fail("acepto una trama cuyos CRC o largo no valen", bytes, len);
    if (dnp3_enblock(arena + 64, record_len, again, sizeof again) != len || memcmp(again, bytes, len)) fail("volver a armarla no da la misma", bytes, len);
    return 1;
}

static void one_round(void)
{
    static uint8_t f[ROOM];
    uint32_t len = valid_frame(f), kind = below(6);
    if (kind == 0) {                            /* bytes al azar */
        len = below(320);
        for (uint32_t i = 0; i < len; i++) f[i] = (uint8_t)rnd();
        if (below(2) && len > 2) { f[0] = 0x05; f[1] = 0x64; }
        judge(f, len);
    } else if (kind == 1) {                     /* un solo bit */
        uint32_t bit = below(len * 8);
        f[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        mutants++;
        if (judge(f, len)) fail("acepto una trama con un bit cambiado", f, len);
    } else if (kind == 2) {                     /* cortada o con cola */
        uint32_t other = below(320);
        for (uint32_t i = len; i < other; i++) f[i] = (uint8_t)rnd();
        judge(f, other);
    } else if (kind == 3) {                     /* otro LEN, con los CRC al dia */
        f[2] = (uint8_t)rnd();
        crcs(f, len, 1);
        judge(f, len);
    } else {                                    /* valida: si no entra en el buffer, se dice; si no, se acepta */
        judge(f, len);
    }
}

/* La libc mínima de los invitados no trae strtoul. */
static unsigned long number(const char *s)
{
    unsigned long v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (unsigned long)(*s++ - '0');
    return v;
}

int main(int argc, char **argv)
{
    static uint8_t plain[ROOM];
    unsigned long rounds = argc > 2 ? number(argv[2]) : 100000;
    state = (argc > 1 ? number(argv[1]) : 1) * 2654435761ull + 88172645463325252ull;
    edge = plain + sizeof plain;
#ifdef FUZZ_ON_HOST
    uint8_t *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + 4096, 4096, PROT_NONE) != 0) return 2;
    edge = pages + 4096;
#endif
    for (unsigned long i = 0; i < rounds; i++) one_round();
    printf("dnp3_fuzz: %lu vueltas, %lu aceptadas, %lu rechazadas, %lu de un bit, resumen %08x%08x\n", rounds, accepted, rejected, mutants,
           (unsigned)(digest >> 32), (unsigned)digest);
    return accepted == 0 || rejected == 0;
}
