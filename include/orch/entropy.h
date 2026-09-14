/*
 * sotOs · orch · entropy service.
 *
 * Single source of seed material for everything in the system that needs
 * unpredictable bytes: the orch-local arc4random pool (ASLR jitter, guest
 * getrandom/AT_RANDOM) and — over IPC — net-synth's TLS/SSH session keys.
 *
 * WHY THIS EXISTS
 * ---------------
 * Before this service, orch seeded arc4random from RDTSC plus the low byte of
 * each delegated untyped's physical address, and net-synth's tls_rng_fill()
 * was a bare RDTSC fold that fed the TLS 1.3 and SSH ephemeral X25519
 * scalars, the SSH KEXINIT cookie and packet padding.  RDTSC is a counter and
 * the untyped layout is a boot-time constant, so neither is an entropy source
 * whose min-entropy can be argued for.  A honeypot does not need to protect
 * business secrets, but it does need its sessions to be unpredictable —
 * a low-entropy key stream is itself a fingerprint of sotOs.
 *
 * POLICY
 * ------
 *  * The TPM's hardware RNG (TPM2_GetRandom) is the primary source, RDRAND
 *    the secondary.  Both are mixed through SHA-256 with domain separation.
 *  * RDTSC and untyped physical addresses are still stirred in, but they do
 *    NOT count toward "is this seed hardware-backed".  Defence in depth, not
 *    a source.
 *  * FAIL CLOSED.  If no hardware source produced bytes, orch_entropy_is_hw()
 *    reports 0 and orch_entropy_fill() REFUSES to hand out bytes.  Callers
 *    that key a session must then refuse to serve rather than fall back to a
 *    predictable stream.  The orch-local arc4random pool is still seeded from
 *    the degraded pool so that non-cryptographic consumers (ASLR jitter) keep
 *    working — that distinction is deliberate and is the only place a
 *    degraded seed is tolerated.
 */

#ifndef SOTOS_ORCH_ENTROPY_H
#define SOTOS_ORCH_ENTROPY_H

#include <stdint.h>
#include <stddef.h>

/* Gather entropy, seed the orch-local arc4random pool, and record whether the
 * seed was hardware-backed.  Call once, after allocman_make_vka() (the TPM
 * driver needs the vka to map its MMIO frame) and before anything consumes
 * randomness.  Idempotent.
 *
 * `ut_paddr`/`ut_count` are the delegated untyped physical addresses, stirred
 * in as additional (non-counted) material; pass NULL/0 if unavailable.
 *
 * Returns 0 if the seed is hardware-backed, -1 if it is degraded.  Boot
 * continues either way — inspect orch_entropy_is_hw() to decide whether to
 * serve cryptographic material. */
int orch_entropy_init(const uint64_t *ut_paddr, uint32_t ut_count);

/* 1 if the pool was seeded from the TPM and/or RDRAND, 0 if degraded. */
int orch_entropy_is_hw(void);

/* Fill `out` with `len` bytes of cryptographic-quality material derived from
 * the pool.  Returns 0 on success, -1 if the pool is not hardware-backed or
 * the arguments are invalid — on failure `out` is left untouched and the
 * caller MUST NOT proceed to key anything. */
int orch_entropy_fill(uint8_t *out, size_t len);

#endif /* SOTOS_ORCH_ENTROPY_H */
