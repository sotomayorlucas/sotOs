#ifndef NET_PHANTOM_TLS13_H
#define NET_PHANTOM_TLS13_H
#include <stdint.h>
#include <stddef.h>

/* ε1 scope: suite 0x1301 (AES-128-GCM-SHA256), group X25519 (0x001d). */
#define TLS13_AES_128_GCM_SHA256 0x1301
#define TLS13_GROUP_X25519       0x001d

typedef enum {
    TLS13_ST_START = 0,      /* awaiting ClientHello */
    TLS13_ST_WAIT_FINISHED,  /* sent our flight, awaiting client Finished */
    TLS13_ST_APP,            /* handshake done, app-data flowing */
    TLS13_ST_ERR,
} tls13_state_t;

typedef struct tls13_sess {
    int           used;
    uint16_t      conn_id;
    uint32_t      last_seen;
    tls13_state_t st;

    /* transcript: a running SHA-256 over every handshake message, in order */
    uint8_t       th_buf[16384];
    size_t        th_len;

    /* X25519 */
    uint8_t       srv_x25519_priv[32];
    uint8_t       srv_x25519_pub[32];
    uint8_t       ecdhe_shared[32];

    /* derived keys (AES-128 key=16, iv=12, finished/secrets=32) */
    uint8_t       c_hs_key[16], c_hs_iv[12];
    uint8_t       s_hs_key[16], s_hs_iv[12];
    uint8_t       c_ap_key[16], c_ap_iv[12];
    uint8_t       s_ap_key[16], s_ap_iv[12];
    uint8_t       c_finished_key[32];
    uint8_t       s_finished_key[32];
    uint8_t       c_hs_secret[32], s_hs_secret[32];
    uint8_t       master_secret[32];

    uint64_t      seq_rx;
    uint64_t      seq_tx;
    int           rx_app; /* 0 = handshake key, 1 = app key */
    int           tx_app; /* 0 = handshake key, 1 = app key */

    uint8_t       legacy_session_id[32];
    uint8_t       legacy_session_id_len;
} tls13_sess_t;

typedef uint32_t (*tls13_app_fn)(const uint8_t *req, uint32_t reqlen,
                                 uint8_t *out, uint32_t outcap);
/* Feed one inbound frame of client TLS record bytes (handshake or app-data).
   Appends server records to out (caller segments + pushes as in_p2c frames).
   Returns 0 ok, -1 fatal. app() is called with decrypted request bytes → reply plaintext. */
int tls13_inbound_feed(tls13_sess_t *s, const uint8_t *in, uint32_t inlen,
                       uint8_t *out, uint32_t outcap, uint32_t *outlen,
                       tls13_app_fn app);

/* Peek a raw ClientHello record: 1 if it offers TLS 1.3 (0x0304 in supported_versions),
   0 if not (→ route to mine2g), -1 if not a ClientHello. */
int tls13_clienthello_offers_13(const uint8_t *rec, uint32_t reclen);
#endif
