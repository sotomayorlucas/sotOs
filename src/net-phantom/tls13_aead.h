#ifndef NET_PHANTOM_TLS13_AEAD_H
#define NET_PHANTOM_TLS13_AEAD_H
#include <stdint.h>
#include <stddef.h>
/* Seal: writes a full TLS 1.3 record (5B hdr + ciphertext + 16B tag) to out.
 * Returns total record length, or 0 on overflow. inner_type: 0x16 handshake,
 * 0x17 app-data, 0x15 alert. */
size_t tls13_record_seal(const uint8_t key[16], const uint8_t iv[12], uint64_t seq,
                         uint8_t inner_type, const uint8_t *pt, size_t pt_len,
                         uint8_t *out, size_t out_cap);
/* Open: rec points at a full record (hdr+ct+tag), rec_len its length. Decrypts
 * into pt (capacity pt_cap); strips zero padding; sets *inner_type and *pt_len
 * (the content length, excluding the type byte). Returns 0 ok, -1 auth/format fail. */
int tls13_record_open(const uint8_t key[16], const uint8_t iv[12], uint64_t seq,
                      const uint8_t *rec, size_t rec_len,
                      uint8_t *pt, size_t pt_cap, size_t *pt_len, uint8_t *inner_type);
#endif
