/*
 * sotOs · STO server entry point
 */

#include "ipc.h"
#include <stdio.h>

int main(void)
{
    printf("[sto] server starting\n");

    /* TODO(lucas): el listen endpoint cap es entregado por el root task vía
     * una convención de slot bien conocido en nuestro CSpace. Hardcodeamos
     * un placeholder por ahora; el wiring real se hace en deepen-1. */
    seL4_CPtr listen_ep = 1;

    sto_serve(listen_ep);
    return 0;
}
