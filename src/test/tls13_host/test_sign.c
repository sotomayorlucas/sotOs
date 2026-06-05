/* test_sign.c — RSA-PSS CertificateVerify signing test (Task 5).
 * Emits N, E, CONTENT, SIG as hex to stdout for an INDEPENDENT Python PSS
 * verify (verify_sign.py) — the ζ lesson: do NOT self-verify. */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <net-phantom/tls_cert.h>
#include <net-phantom/tls13_sign.h>

/* deterministic salt for reproducibility */
static void rng_fill_det(uint8_t *p, size_t n) { memset(p, 0x42, n); }

static void put_hex(const char *label, const uint8_t *b, size_t n)
{
    printf("%s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void)
{
    /* arbitrary but fixed transcript hash */
    uint8_t th[32];
    for (int i = 0; i < 32; i++) th[i] = (uint8_t)(i * 7 + 3);

    /* rebuild content exactly as tls13_sign_certverify does, for the verifier */
    static const char LABEL[] = "TLS 1.3, server CertificateVerify";
    uint8_t content[64 + 33 + 1 + 32];
    memset(content, 0x20, 64);
    memcpy(content + 64, LABEL, 33);
    content[64 + 33] = 0x00;
    memcpy(content + 64 + 33 + 1, th, 32);

    uint8_t sig[256];
    size_t sl = tls13_sign_certverify(th, sig, sizeof(sig), rng_fill_det);
    if (sl != 256) {
        fprintf(stderr, "sign FAILED (len=%zu)\n", sl);
        return 1;
    }

    put_hex("N", TA0_RSA_N, sizeof(TA0_RSA_N));
    put_hex("E", TA0_RSA_E, sizeof(TA0_RSA_E));
    put_hex("CONTENT", content, sizeof(content));
    put_hex("SIG", sig, sl);

    /* tampered signature: flip last byte — verifier must REJECT this */
    uint8_t sigbad[256];
    memcpy(sigbad, sig, sl);
    sigbad[sl - 1] ^= 0xff;
    put_hex("SIGBAD", sigbad, sl);

    return 0;
}
