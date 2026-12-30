#ifndef SOTOS_ORCH_OPERATOR_WATCH_H
#define SOTOS_ORCH_OPERATOR_WATCH_H

#include <sot/ipc.h>
#include <sot/types.h>

/* 1 si `op` era de las que miran o contienen, y ya se contesto.  Ver operator_watch.c. */
int orch_operator_watch_dispatch(sot_word_t op, sot_msg_t *msg);

#endif
