/*
 * sotOs · STO server IPC dispatcher
 */

#ifndef SOTOS_STO_IPC_H
#define SOTOS_STO_IPC_H

#include <sotapi/sotapi.h>

/* Main server loop: blocks on the listening endpoint, dispatches ops by
 * MessageInfo.label, sends replies. Returns only on fatal error. */
void sto_serve(sot_cap_t listen_ep);

#endif /* SOTOS_STO_IPC_H */
