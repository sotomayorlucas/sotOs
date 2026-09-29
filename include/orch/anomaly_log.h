#ifndef ORCH_ANOMALY_LOG_H
#define ORCH_ANOMALY_LOG_H

#include <orch/proto.h>

/* Orch-local, single-threaded journal. The last 16 entries overwrite oldest
 * entries; the 16-bit sequence wraps. Producers retain no caller storage.
 * PID values are preserved as supplied; translation happens at read time. */
void orch_anomaly_log_append(
    uint32_t pid, uint16_t kind, uint64_t arg0, uint64_t arg1);

/* Copy oldest-first, up to max entries. Returns zero for NULL or max <= 0.
 * Neither reading nor translating display PIDs consumes the journal. */
int orch_anomaly_log_snapshot(orch_anomaly_log_entry_t *out, int max);

/* Fill the complete wire reply, including zero padding and unused entries.
 * out must point to a writable reply. Transport remains with the caller. */
void orch_anomaly_log_read_reply(orch_anomaly_log_reply_t *out);

#endif
