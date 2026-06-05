#ifndef NET_PHANTOM_TLS13_SIGN_H
#define NET_PHANTOM_TLS13_SIGN_H
#include <stdint.h>
#include <stddef.h>
/* Sign the TLS 1.3 server CertificateVerify content for transcript hash th[32].
 * Writes the raw RSA signature (256B for RSA-2048) to sig. Returns sig length
 * (256) on success, 0 on error. rng_fill supplies the 32-byte PSS salt. */
size_t tls13_sign_certverify(const uint8_t th[32], uint8_t *sig, size_t sig_cap,
                             void (*rng_fill)(uint8_t*, size_t));
#endif
