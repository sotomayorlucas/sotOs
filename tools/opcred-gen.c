/*
 * daVE · genera el digest de una contrasena de operador para pegarlo en
 * dave/deception/opcred.c (OPCRED_EXPECT).  El plaintext nunca se guarda:
 * solo su hash salado e iterado.
 *
 *   cc -O2 -Iinclude -o /tmp/opcred-gen tools/opcred-gen.c \
 *      dave/deception/opcred.c src/sotos/sha256.c
 *   /tmp/opcred-gen "mi-contrasena"
 */
#include "../dave/deception/opcred.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "uso: opcred-gen \"<contrasena>\"\n"); return 2; }
    uint8_t md[32];
    dave_opcred_derive(argv[1], (uint32_t)strlen(argv[1]), md);
    printf("static const uint8_t OPCRED_EXPECT[SOTOS_SHA256_DIGEST_SIZE] = {\n");
    for (int i = 0; i < 32; i += 8) {
        printf("    ");
        for (int j = 0; j < 8; ++j) printf("0x%02x, ", md[i + j]);
        printf("\n");
    }
    printf("};\n");
    return 0;
}
