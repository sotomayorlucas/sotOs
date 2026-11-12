/* sotOs · net-synth · entropy for the TLS and SSH engines.
 *
 * This used to be an RDTSC fold, described in this header as "HONEYPOT
 * entropy · NOT a security boundary".  That was too generous to itself: the
 * function is the sole source of the TLS 1.3 and SSH ephemeral X25519
 * scalars, the SSH KEXINIT cookie, SSH packet padding, and the sntrup761
 * hybrid-KEM randombytes.  A timestamp counter has no min-entropy that can be
 * argued for, and a low-entropy key stream is itself a fingerprint of sotOs —
 * which defeats the deception the rest of this directory exists to build.
 *
 * The responder now draws from a ChaCha20 CSPRNG (sotos_arc4random) seeded
 * over IPC from orch's entropy service, which owns the TPM.  net-synth is a
 * separate ELF with no device caps, so it cannot reach the TPM itself.
 *
 * FAIL CLOSED: if orch cannot supply hardware-backed seed material, the
 * responder does not serve :22/:443 at all.  No honeypot is better than a
 * fingerprintable one.
 */
#ifndef NET_SYNTH_TLS_RNG_H
#define NET_SYNTH_TLS_RNG_H
#include <stddef.h>
#include <stdint.h>

/* Seed the CSPRNG from orch's entropy service.  `orch_ep` is the badged orch
 * callback endpoint (sot_cap_t, taken as unsigned long so this header stays
 * free of the sotKernel headers — the two are the same width on x86_64).
 *
 * Returns 0 on success, -1 if orch refused (no hardware-backed pool), the
 * endpoint is absent, or the reply was malformed.  Idempotent. */
int  tls_rng_seed_from_orch(unsigned long orch_ep);

/* 1 once seeding has succeeded.  PURE — never performs IPC, so it is safe to
 * call from anywhere, including between a sot_Recv() and the sot_GetMR()
 * reads that decode the received message.  Entry points that key a session
 * MUST consult this and refuse service when it returns 0. */
int  tls_rng_ready(void);

/* Seed directly from bytes orch PUSHED to us (ORCH_OP_ENTROPY_PUSH).  PURE —
 * no IPC — so it is safe to call while handling the message that carried them.
 * This is the path that actually works on a cold boot; the startup pull above
 * is a best-effort optimisation that is normally refused.
 * Returns 0 on success, -1 on bad arguments.  Idempotent. */
int  tls_rng_seed_from_bytes(const uint8_t *seed, size_t len);

/* Fill `buf[0..len)` with CSPRNG output.  The signature is fixed: this is
 * passed as a function pointer into the TLS 1.3 handshake code. */
void tls_rng_fill(uint8_t *buf, size_t len);
#endif /* NET_SYNTH_TLS_RNG_H */
