/*
 * sotOs · root task entry point
 *
 * Se ejecuta primero después del kernel. Su job:
 *   1. Bootstrap del environment (allocators, simple).
 *   2. Spawn del STO server.
 *   3. Spawn del test client.
 *   4. Esperar.
 */

#include "bootstrap.h"
#include <stdio.h>
#include <sel4/sel4.h>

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

    /* Stub: real spawning happens in next iteration */
    sotos_spawn_child(&env, "sto",        "sto-server", 0);
    sotos_spawn_child(&env, "sto_hello",  "test-hello", 1);

    printf("[root] entering wait loop\n");
    while (1) {
        seL4_Yield();
    }
    return 0;
}
