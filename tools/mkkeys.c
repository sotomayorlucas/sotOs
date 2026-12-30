/* SPDX-License-Identifier: MIT
 * mkkeys · aprovisiona las claves de firma de las cápsulas, en el build.
 *
 * Un "enlace" es un emisor de cápsulas y su receptor (por ejemplo, de
 * mercury_gate al slot 0). Cada enlace tiene su propio par Ed25519. Este
 * programa escribe DOS cabeceras por enlace:
 *
 *   <enlace>_sk.h   la semilla privada.  La incluye SOLO el PD que firma.
 *   <enlace>_pk.h   la clave pública.    La incluye quien verifica.
 *
 * Como cada PD es un ELF separado, la semilla queda únicamente en la imagen
 * del firmante: comprometer un slot no da con qué falsificar cápsulas.
 *
 * Cada cabecera define sus arreglos con el nombre del enlace
 * (mc_<enlace>_seed, mc_<enlace>_public, MC_<ENLACE>_KEY_IS_EPHEMERAL) y,
 * salvo que quien la incluye defina MC_LINK_NAMED_ONLY, los alias genéricos
 * MC_LINK_SEED, MC_LINK_PUBLIC y MC_LINK_KEY_IS_EPHEMERAL. Los alias son para
 * un PD con un solo enlace; mercury_gate, que firma para un enlace por slot,
 * incluye varias cabeceras y usa solo los nombres propios.
 *
 * De dónde sale la semilla de cada enlace:
 *   1. de <dir-claves>/<enlace>.seed (32 bytes crudos), si existe. Ese
 *      directorio no se versiona (keys/ está en .gitignore).
 *   2. si no, se deriva de un texto público: SHA-512("sotos-clementina clave
 *      efimera de desarrollo/" + enlace). Es reproducible, que es lo que
 *      necesita CI, y por lo mismo NO ES SECRETA: cualquiera puede recalcularla.
 *      La cabecera generada y el arranque del sistema lo dicen.
 *
 * Lo que este esquema no hace: rotar claves en ejecución, ni proteger la
 * semilla dentro de la imagen de quien la lea del disco.
 *
 * uso: mkkeys <dir-salida> <dir-claves> <enlace>...
 */
#include <stdio.h>
#include <string.h>
#include "ed25519.h"

static void write_array(FILE *f, const char *link, const char *what, const unsigned char *bytes, int n)
{
    fprintf(f, "static const uint8_t mc_%s_%s[%d] = {", link, what, n);
    for (int i = 0; i < n; i++) {
        fprintf(f, "%s0x%02x,", i % 12 == 0 ? "\n    " : " ", bytes[i]);
    }
    fprintf(f, "\n};\n");
}

/* El nombre del enlace en mayúsculas, para las macros. */
static void upper_name(const char *link, char *out, size_t cap)
{
    size_t i = 0;
    for (; link[i] && i + 1 < cap; i++) {
        char c = link[i];
        out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
    }
    out[i] = 0;
}

static int load_seed(const char *keydir, const char *link, unsigned char seed[32])
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s.seed", keydir, link);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(seed, 1, 32, f);
    int extra = fgetc(f);
    fclose(f);
    if (n != 32 || extra != EOF) {
        fprintf(stderr, "mkkeys: %s tiene que medir exactamente 32 bytes\n", path);
        return -1;
    }
    return 1;
}

static void derive_public_seed(const char *link, unsigned char seed[32])
{
    static const char prefix[] = "sotos-clementina clave efimera de desarrollo/";
    unsigned char digest[64];
    mc_sha512_t s;
    mc_sha512_init(&s);
    mc_sha512_update(&s, prefix, sizeof prefix - 1);
    mc_sha512_update(&s, link, strlen(link));
    mc_sha512_final(&s, digest);
    memcpy(seed, digest, 32);
}

/* Una de las dos cabeceras del enlace. `seed` es NULL en la pública. */
static int emit_header(const char *path, const char *link, const char *comment, const unsigned char *seed,
                       const unsigned char *pk, int ephemeral)
{
    char upper[64];
    upper_name(link, upper, sizeof upper);
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        return 1;
    }
    fprintf(f, "/* Generado por tools/mkkeys. No editar ni versionar.\n * %s */\n#pragma once\n#include <stdint.h>\n",
            comment);
    if (seed) {
        write_array(f, link, "seed", seed, 32);
    }
    write_array(f, link, "public", pk, 32);
    fprintf(f, "#define MC_%s_KEY_IS_EPHEMERAL %d\n", upper, ephemeral);
    fprintf(f, "#ifndef MC_LINK_NAMED_ONLY\n");
    if (seed) {
        fprintf(f, "#define MC_LINK_SEED mc_%s_seed\n", link);
    }
    fprintf(f, "#define MC_LINK_PUBLIC mc_%s_public\n", link);
    fprintf(f, "#define MC_LINK_KEY_IS_EPHEMERAL MC_%s_KEY_IS_EPHEMERAL\n#endif\n", upper);
    fclose(f);
    return 0;
}

static int emit(const char *outdir, const char *link, const unsigned char *seed, const unsigned char *pk, int ephemeral)
{
    char path[512];
    char comment[256];
    const char *origin = ephemeral ? "EFIMERA Y PUBLICA: derivada de un texto conocido. No protege nada."
                                   : "tomada del directorio de claves local.";
    snprintf(comment, sizeof comment, "Semilla privada del enlace %s; %s\n * Solo la incluye el PD que firma.", link,
             origin);
    snprintf(path, sizeof path, "%s/%s_sk.h", outdir, link);
    if (emit_header(path, link, comment, seed, pk, ephemeral)) return 1;
    snprintf(comment, sizeof comment, "Clave publica del enlace %s.", link);
    snprintf(path, sizeof path, "%s/%s_pk.h", outdir, link);
    return emit_header(path, link, comment, NULL, pk, ephemeral);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "uso: mkkeys <dir-salida> <dir-claves> <enlace>...\n");
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        unsigned char seed[32], pk[32];
        int found = load_seed(argv[2], argv[i], seed);
        if (found < 0) return 1;
        if (!found) derive_public_seed(argv[i], seed);
        mc_ed25519_public_key(seed, pk);
        if (emit(argv[1], argv[i], seed, pk, !found)) return 1;
        printf("mkkeys: %-14s %s\n", argv[i], found ? "clave local" : "clave efimera publica (desarrollo/CI)");
    }
    return 0;
}
