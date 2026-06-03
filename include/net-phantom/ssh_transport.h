/* sotOs · net-phantom · SSH-2.0 transport state (arc-ζ).
 * ζ1: cleartext KEX (version + KEXINIT + curve25519-sha256 + rsa-sha2-256
 * host-key signature + KEX_ECDH_REPLY + NEWKEYS). ζ2 will extend ssh_conn_t
 * with the derived keys + per-direction seqnums/CTR counters for the
 * encrypted layer. */
#ifndef NET_PHANTOM_SSH_TRANSPORT_H
#define NET_PHANTOM_SSH_TRANSPORT_H
#include <stdint.h>

#define SSH_RX_MAX   2560   /* per-conn inbound reassembly buffer */
#define SSH_IC_MAX   2048   /* client KEXINIT payload (I_C) capture */
#define SSH_VC_MAX    256   /* client ID line (V_C), CRLF stripped */
#define SSH_IS_MAX    400   /* server KEXINIT payload (I_S) */

/* SSH transport message numbers used in ζ1 */
#define SSH_MSG_DISCONNECT      1
#define SSH_MSG_KEXINIT         20
#define SSH_MSG_NEWKEYS         21
#define SSH_MSG_KEX_ECDH_INIT   30
#define SSH_MSG_KEX_ECDH_REPLY  31

enum { SSH_PHASE_FRESH = 0, SSH_PHASE_IDSENT, SSH_PHASE_KEXED };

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
    uint8_t  session_id[32];      /* = first exchange hash H (ζ2 KDF input) */
} ssh_conn_t;

#endif /* NET_PHANTOM_SSH_TRANSPORT_H */
