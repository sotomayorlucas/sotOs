/*
 * sotOs · root task entry point
 *
 * Se ejecuta primero después del kernel. Su job:
 *   1. Bootstrap del environment (allocators, simple, vspace).
 *   2. Spawn del STO server con un endpoint nuevo.
 *   3. Spawn del test client con un cap minted del MISMO endpoint del
 *      server pero badged distinto (cada cliente = badge único).
 *   4. Esperar.
 *
 * TODO(lucas): para que sotos_spawn_child encuentre los ELFs por nombre,
 * el rootserver debe llevar un CPIO archive embebido con los binarios de
 * los children. Eso requiere agregar MakeCPIO al CMakeLists del rootserver
 * y un --format=binary linker pass para incluir el .o del archive. Esto
 * está fuera de scope del ciclo deepen-1; queda para el wiring iteration.
 */

#include "bootstrap.h"
#include <stdio.h>
#include <sel4/sel4.h>

#define BADGE_STO_SERVER  0x1000  /* the server's listen endpoint badge */
#define BADGE_HELLO       0xA001  /* test client session badge */

static sotos_env_t env;

int main(void)
{
    printf("\n=================================\n");
    printf("  sotOs · root task starting\n");
    printf("=================================\n");

    if (sotos_bootstrap(&env) != 0) {
        printf("[root] bootstrap failed, halting\n");
        return -1;
    }

    /* TODO(lucas): el CPIO archive con los ELFs de sotOs-sto y
     * sotOs-sto_hello todavía no está embebido en este binario, así que
     * los spawn calls de abajo van a fallar en sel4utils_configure_process
     * con "no such image". Acá dejamos la estructura correcta del wiring;
     * cuando el CPIO esté wire, los spawn pasan. */
    seL4_CPtr server_ep = sotos_spawn_child(&env, "sotOs-sto",
                                             "sto-server", BADGE_STO_SERVER);
    if (server_ep == 0) {
        printf("[root] could not spawn STO server (CPIO missing?) · continuing\n");
    }

    seL4_CPtr hello_ep = sotos_spawn_child(&env, "sotOs-sto_hello",
                                            "test-hello", BADGE_HELLO);
    if (hello_ep == 0) {
        printf("[root] could not spawn hello client · continuing\n");
    }

    printf("[root] entering wait loop\n");
    while (1) {
        seL4_Yield();
    }
    return 0;
}
