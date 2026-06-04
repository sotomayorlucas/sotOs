/* sotOs · net-phantom · SSH-2.0 transport state (arc-ζ).
 * ζ1: cleartext KEX (version + KEXINIT + curve25519-sha256 + rsa-sha2-256
 * host-key signature + KEX_ECDH_REPLY + NEWKEYS). ζ2 will extend ssh_conn_t
 * with the derived keys + per-direction seqnums/CTR counters for the
 * encrypted layer. */
#ifndef NET_PHANTOM_SSH_TRANSPORT_H
#define NET_PHANTOM_SSH_TRANSPORT_H
#include <stdint.h>
#include <bearssl.h>          /* br_aes_ct64_ctr_keys for the ζ2 cipher state */

#define SSH_RX_MAX   2560   /* per-conn inbound reassembly buffer */
#define SSH_IC_MAX   2048   /* client KEXINIT payload (I_C) capture */
#define SSH_VC_MAX    256   /* client ID line (V_C), CRLF stripped */
#define SSH_IS_MAX    400   /* server KEXINIT payload (I_S) */
#define SSH_PL_MAX   2560   /* decrypted-payload scratch (ζ2) */

/* SSH transport message numbers (ζ1 + ζ2 userauth) */
#define SSH_MSG_DISCONNECT      1
#define SSH_MSG_SERVICE_REQUEST 5
#define SSH_MSG_SERVICE_ACCEPT  6
#define SSH_MSG_KEXINIT         20
#define SSH_MSG_NEWKEYS         21
#define SSH_MSG_KEX_ECDH_INIT   30
#define SSH_MSG_KEX_ECDH_REPLY  31
#define SSH_MSG_USERAUTH_REQUEST 50
#define SSH_MSG_USERAUTH_FAILURE 51
#define SSH_MSG_USERAUTH_BANNER  53
/* SSH connection protocol (RFC 4254) — Phase A channel layer */
#define SSH_MSG_USERAUTH_SUCCESS       52
#define SSH_MSG_GLOBAL_REQUEST         80
#define SSH_MSG_REQUEST_FAILURE        82
#define SSH_MSG_CHANNEL_OPEN           90
#define SSH_MSG_CHANNEL_OPEN_CONFIRM   91
#define SSH_MSG_CHANNEL_OPEN_FAILURE   92
#define SSH_MSG_CHANNEL_WINDOW_ADJUST  93
#define SSH_MSG_CHANNEL_DATA           94
#define SSH_MSG_CHANNEL_EOF            96
#define SSH_MSG_CHANNEL_CLOSE          97
#define SSH_MSG_CHANNEL_REQUEST        98
#define SSH_MSG_CHANNEL_SUCCESS        99
#define SSH_MSG_CHANNEL_FAILURE        100

enum { SSH_PHASE_FRESH = 0, SSH_PHASE_IDSENT, SSH_PHASE_KEXED, SSH_PHASE_AUTH };

typedef struct {
    uint16_t conn_id;
    uint8_t  used;
    uint8_t  phase;
    uint8_t  id_done;     /* client ID line parsed */
    uint8_t  aborted;     /* fatal protocol/overflow error → stop replying */
    uint32_t rxlen;
    uint32_t vc_len, ic_len, is_len;
    uint8_t  rx[SSH_RX_MAX];
    uint8_t  vc[SSH_VC_MAX];      /* client ID, CRLF stripped (for H) */
    uint8_t  ic[SSH_IC_MAX];      /* client KEXINIT payload I_C (verbatim) */
    uint8_t  is[SSH_IS_MAX];      /* server KEXINIT payload I_S (captured pre-frame) */
    uint8_t  scalar[32];          /* our ephemeral X25519 private scalar */
    uint8_t  qs[32];              /* our ephemeral X25519 public key Q_S */
    uint8_t  session_id[32];      /* = first exchange hash H (= the KDF H/session_id) */
    /* ζ2 encrypted transport */
    uint8_t  k_raw[32];           /* X25519 shared secret (mpint-encoded for the KDF) */
    uint32_t seq_in, seq_out;     /* per-direction packet seqnums (count cleartext pkts too) */
    uint8_t  send_enc, recv_enc;  /* encryption active per direction (post our/their NEWKEYS) */
    br_aes_ct64_ctr_keys cin, cout;   /* AES-128-CTR: decrypt c2s / encrypt s2c */
    uint8_t  iv_in[12], iv_out[12];   /* SSH 16B counter = iv12 || cc(be32), iv12 fixed */
    uint32_t cc_in, cc_out;           /* the 32-bit block counter, threaded via _run's return */
    uint8_t  mac_in[32], mac_out[32]; /* hmac-sha2-256 integrity keys (Int_c2s / Int_s2c) */
    uint32_t pllen;
    uint8_t  pl[SSH_PL_MAX];      /* decrypted-payload scratch for dispatch */
    /* Phase A connection/channel protocol */
    uint8_t  auth_fails;     /* password attempts rejected so far (accept on the 3rd) */
    uint8_t  shell_active;   /* a "shell"/"exec" CHANNEL_REQUEST succeeded */
    uint8_t  shell_start_pending; /* Phase B · signal main.c to push SHELL_START (once) */
    uint8_t  client_eof;     /* Phase B · client sent CHANNEL_EOF/CLOSE → reap busybox */
    uint32_t peer_chan;      /* the client's sender-channel id (recipient for our channel msgs) */
    uint32_t peer_window;    /* client's advertised receive window (we decrement as we send DATA) */
} ssh_conn_t;

#endif /* NET_PHANTOM_SSH_TRANSPORT_H */
