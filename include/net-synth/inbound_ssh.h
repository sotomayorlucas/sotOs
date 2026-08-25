/* sotOs · net-synth · N2-R Phase B · server-speaks-first SSH response_profile. */
#ifndef NET_SYNTH_INBOUND_SSH_H
#define NET_SYNTH_INBOUND_SSH_H
#include <stdint.h>
#include <stddef.h>
/* Drive the SSH response_profile for one inbound frame on a :22 conn. `req`/`reqlen` is
 * the client's bytes (len==0 = the ESTABLISHED greet). Writes the reply into
 * out[]; returns reply length (0 = nothing to send this frame). */
uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax);

/* Phase B · SSH canary shell glue (called from net-synth/main.c, which owns the
 * SHELL_IN/OUT rings + the in_p2c reply channel). */

/* main.c tells the transport whether the shell rings mapped (R7 · degrade to the
 * Phase A echo when 0).  Set once at startup. */
void ssh_shell_rings_set_ready(int ready);

/* R2 · main.c marks a busybox shell live/dead so a 2nd concurrent shell-request
 * is refused with CHANNEL_FAILURE (one attacker shell at a time for v1). */
/* How many concurrent honey sessions net-synth may still grant.  Was a boolean
 * "busy", which forced a CHANNEL_FAILURE on every second simultaneous shell. */
void ssh_shell_set_free(int n);

/* Returns 1 (and clears the flag) if conn_id has a pending shell-start signal
 * that main.c should turn into a SHELL_START frame on in_p2c; 0 otherwise. */
int ssh_take_shell_start(uint16_t conn_id);

/* Returns 1 (and clears the flag) if conn_id's attacker has gone (CHANNEL_EOF/
 * CLOSE) and main.c should push SHELL_KILL on in_p2c to reap busybox. */
int ssh_take_client_eof(uint16_t conn_id);

/* Pop one conn_id the slot pool could not serve -- refused, or evicted to make
 * room -- so main.c can push BYTEPIPE_PORT_CONN_CLOSE and orch can close the
 * socket.  Returns 1 and writes *out, or 0 when there is nothing queued.
 *
 * NOT keyed on conn_id like the take_*() above: these connections have no
 * traffic left, which is exactly why they need closing. */
int ssh_take_conn_close(uint16_t *out);

/* Release the slot held by a connection orch has told us is gone
 * (BYTEPIPE_PORT_CONN_CLOSED on in_c2p). Returns 1 if a slot was freed, 0 if no
 * slot held that conn_id.
 *
 * Matched on the EXACT conn_id, and a late notification for a recycled id is a
 * no-op by construction: the close rides the same ring as the new connection's
 * greet, so FIFO order puts it first. See the comment on the definition. */
int ssh_slot_release(uint16_t conn_id);

/* Wrap `data` as an encrypted CHANNEL_DATA on conn_id's channel (busybox stdout
 * → wire).  Returns bytes written to out, 0 on overflow / unknown conn. */
uint32_t ssh_emit_channel_data(uint16_t conn_id, const uint8_t *data, uint32_t len,
                               uint8_t *out, uint32_t outmax);

/* Emit exit-status (RFC 4254 §6.10) + CHANNEL_EOF + CHANNEL_CLOSE on conn_id's
 * channel (busybox exited).  exit_code is the command's real exit status, so
 * `ssh host cmd` reports it instead of OpenSSH's no-exit-status fallback (255).
 * Returns bytes written to out, 0 on overflow / unknown conn. */
uint32_t ssh_emit_channel_close(uint16_t conn_id, int32_t exit_code,
                                uint8_t *out, uint32_t outmax);
#endif
