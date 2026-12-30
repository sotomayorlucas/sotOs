#ifndef ORCH_POWEROFF_H
#define ORCH_POWEROFF_H

#include <sot/ipc.h>

/* Guarda el estado, contesta el pedido y apaga la maquina.  No vuelve. */
void orch_poweroff(sot_msg_t *msg);

#endif
