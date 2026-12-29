/* Filesystem IPC on the existing native operator console endpoint. */
#ifndef ORCH_OPERATOR_FS_H
#define ORCH_OPERATOR_FS_H

#include <sot/ipc.h>
#include <sot/types.h>

/* The caller has received a request on the operator endpoint and owns its
 * reply capability. Recognized operations consume bounded request words and
 * send exactly one reply; return 1. Unknown operations return 0 without
 * touching message registers, backends, traces, or the reply capability.
 *
 * This dispatcher does not authenticate callers or grant capabilities. Keep
 * it inside the console command window, not the general orchestrator API.
 */
int orch_operator_fs_dispatch(
    sot_word_t op, sot_word_t request_words, const sot_msg_t *in);

#endif
