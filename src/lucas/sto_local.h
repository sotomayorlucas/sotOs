/*
 * sotOs · sotFS-β · STO transaction tracker · IPC with an in-process fallback.
 *
 * WHAT THIS SAYS NOW, AND WHY IT CHANGED.  This header used to describe a
 * placeholder: "the STO server (src/sto/) runs in a separate sotKernel image and its
 * endpoint cap is not currently delegated to the lucas-orchestrator", with the
 * real thing "deferred" and a "future swap to real IPC" described as a one-line
 * change still to come.
 *
 * That swap happened.  orch_get_sto_ep() returns a live badged endpoint and
 * sto_local_begin/commit/abort take the sot_Call path; a headless boot logs
 * 133 transactions, every one of them tagged `(real IPC)`:
 *
 *   [sto] tx=1 BEGIN op=sotfs:install path=/welcome (real IPC)
 *   [sto] tx=1 COMMIT (real IPC)
 *
 * The comment outlived the architecture it described, which matters more here
 * than in most files: this is one of the few places where work actually LEFT
 * the sotOs-lucas-orch ELF, and a header claiming otherwise understates how far
 * the TCB split has already got.
 *
 * The in-process counter remains as a FALLBACK, not a placeholder: it runs when
 * the endpoint is absent or the server returns 0, and prints the same log shape
 * tagged `(local fallback ...)` so an operator can tell the two apart at a
 * glance rather than by inference.
 *
 *   [sto] tx=N BEGIN op=sotfs:<op> ...
 *   [sto] tx=N COMMIT
 *   [sto] tx=N ABORT   (on DPO rewrite error)
 */

#ifndef SOTOS_LUCAS_STO_LOCAL_H
#define SOTOS_LUCAS_STO_LOCAL_H

#include <stdint.h>

typedef uint32_t sto_local_tx_t;   /* opaque tx handle */

/* Begin a new transaction.  Returns a non-zero tx id.
 * op_label: short string like "sotfs:create_file". */
sto_local_tx_t sto_local_begin(const char *op_label, const char *extra);

/* Commit a previously begun transaction. */
void sto_local_commit(sto_local_tx_t tx);

/* Abort a previously begun transaction. */
void sto_local_abort(sto_local_tx_t tx);

#endif /* SOTOS_LUCAS_STO_LOCAL_H */
