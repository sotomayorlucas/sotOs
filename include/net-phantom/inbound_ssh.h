/* sotOs · net-phantom · N2-R Phase B · server-speaks-first SSH persona. */
#ifndef NET_PHANTOM_INBOUND_SSH_H
#define NET_PHANTOM_INBOUND_SSH_H
#include <stdint.h>
#include <stddef.h>
/* Drive the SSH persona for one inbound frame on a :22 conn. `req`/`reqlen` is
 * the client's bytes (len==0 = the ESTABLISHED greet). Writes the reply into
 * out[]; returns reply length (0 = nothing to send this frame). */
uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax);
#endif
