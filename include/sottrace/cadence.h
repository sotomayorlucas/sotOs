/* sotOs · sottrace · typing cadence of the attacker's input.
 *
 * Hito 1 · the raw signal the human/agent classifier runs on.
 *
 * The SSH canary shell consumes the attacker's decrypted keystrokes ONE BYTE at
 * a time out of the SHELL_IN ring (src/lucas/handlers_fs.c).  That consumption
 * point is where the two populations separate: a person leaves the ring empty
 * between keystrokes, so the inter-byte gaps are real think/type time; an agent
 * writes a whole command in one go, so the shell drains the line with no gaps
 * at all.
 *
 * This aggregates the per-byte stream into ONE event per input line, carrying
 * the SHAPE of how the line was typed, and never the bytes themselves — the
 * content is already captured, separately, by sottrace_capture_append.
 *
 * Durations are raw TSC ticks on purpose.  A ratio of two of them is
 * independent of the TSC frequency, so the host classifier needs no calibration
 * to compute the discriminating features.
 *
 * No allocation, no locks: a fixed slot table, written only on the orch thread.
 */
#ifndef SOTTRACE_CADENCE_H
#define SOTTRACE_CADENCE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SOTTRACE_CADENCE_SLOTS   8     /* concurrent sessions tracked        */
#define SOTTRACE_CADENCE_MAXLINE 256   /* flush a runaway line at this many  */

/* Feed one consumed input byte. `tsc` is when the shell took the byte. */
void sottrace_cadence_byte_at(uint16_t conn_id, uint8_t ch, uint64_t tsc);

/* Same, stamping with rdtsc. The call site is mid-fault, so this must stay
 * allocation-free and non-blocking. */
void sottrace_cadence_byte(uint16_t conn_id, uint8_t ch);

/* ARRIVAL side · one inbound segment of attacker input, stamped on the wire.
 * This is the timing signal: unlike the per-byte consumption above, it does not
 * pass through the canary shell's read scheduler, so it does not inherit that
 * scheduler's floor. `bytes` is the ciphertext length; it is not decrypted. */
void sottrace_cadence_segment_at(uint16_t conn_id, uint32_t bytes, uint64_t tsc);
void sottrace_cadence_segment(uint16_t conn_id, uint32_t bytes);

/* Emit whatever a session had buffered and release its slot (session closed).
 * Safe to call for a conn_id that was never seen. */
void sottrace_cadence_close(uint16_t conn_id, uint64_t tsc);

/* Drop all state (host tests; reused slots). */
void sottrace_cadence_reset_all(void);

#ifdef __cplusplus
}
#endif

#endif /* SOTTRACE_CADENCE_H */
