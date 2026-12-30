/* sotOs · net-synth · SSH-2.0 transport state (arc-).
 * 1: cleartext KEX (version + KEXINIT + curve25519-sha256 + rsa-sha2-256
 * host-key signature + KEX_ECDH_REPLY + NEWKEYS). 2 will extend ssh_conn_t
 * with the derived keys + per-direction seqnums/CTR counters for the
 * encrypted layer. */
#ifndef NET_SYNTH_SSH_TRANSPORT_H
#define NET_SYNTH_SSH_TRANSPORT_H
#include <stdint.h>
#include <bearssl.h>          /* br_aes_ct64_ctr_keys for the 2 cipher state */
#include <sotnet/bytepipe.h>  /* SSH_EXEC_CMD_MAX · the SHELL_START channel's command cap */

#define SSH_RX_MAX   34816  /* must hold a whole 32 KiB packet (the max packet size we advertise) + MAC; was 4096.
                             * Also: per-conn inbound reassembly · holds client KEXINIT (~1.7K with
                             * PQ algo lists) + the 1190B sntrup761 KEX_ECDH_INIT coalesced */
#define SSH_IC_MAX   2560   /* client KEXINIT payload (I_C) capture (full OpenSSH 9.7 lists) */
#define SSH_VC_MAX    256   /* client ID line (V_C), CRLF stripped */
#define SSH_IS_MAX   1280   /* server KEXINIT payload (I_S) · full OpenSSH 9.7 algo lists (~1043B) */
#define SSH_PL_MAX   33792  /* decrypted-payload scratch · a 32 KiB packet's plaintext (was 2560) */

/* SSH transport message numbers (1 + 2 userauth) */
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
/* Lo mas que escribe ssh_emit_channel_data con 1024 bytes de datos: el paquete (1088 con HMAC) y, la primera vez, la consulta de
 * cursor adelante (64).  El buffer media 1088: si la primera salida de un shell llegaba de a 1024, no entraban los dos, salia la
 * consulta y los datos se tiraban en silencio (S-055). */
#define SSH_DATA_OUT_MAX 1184u
#define SSH_MSG_CHANNEL_WINDOW_ADJUST  93
#define SSH_EARLY_MAX  32768u   /* one full packet: the client sends stdin right behind the exec request */
#define SSH_OUR_WINDOW                 0x00200000u   /* 2 MiB · what OpenSSH's sshd advertises */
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
    /* Monotonic stamp of the last time this slot was looked up.  Slots are never
     * released (there is no connection-close notification from orch), so when
     * the pool fills the allocator has to choose a victim; without this it had
     * no way to prefer a finished session over a live one. */
    uint32_t last_use;
    uint8_t  phase;
    uint8_t  id_done;     /* client ID line parsed */
    uint8_t  aborted;     /* fatal protocol/overflow error → stop replying */
    /* A DISCONNECT this connection owes the peer, parked until the emitter can
     * flush it. ssh_abort_at has no output buffer -- several of its 48 callers
     * sit in functions that do not have one at all -- so the intent is recorded
     * here and ssh_respond, the single entry point every one of those sites
     * hangs off, does the emitting.
     *
     * disc_reason 0 means SAY NOTHING, and that is the default for a reason:
     * silence is what the code did before, and in 39 of the 48 sites it is also
     * what OpenSSH does. Only the handful that a real sshd would announce carry
     * a non-zero reason.
     *
     * disc_desc goes ON THE WIRE and is NEVER the forensic `why` string. Those
     * say things like "cleartext pktlen <2 or >SSH_RX_MAX-4" or "mpint(K) >
     * k_enc (80B)" -- handing the attacker our buffer names and constants is a
     * worse tell than saying nothing. Always a literal, so its lifetime outlives
     * the connection. */
    uint8_t  disc_pending;
    uint32_t disc_reason;
    const char *disc_desc;
    uint32_t rxlen;
    uint32_t vc_len, ic_len, is_len;
    uint8_t  rx[SSH_RX_MAX];
    uint8_t  vc[SSH_VC_MAX];      /* client ID, CRLF stripped (for H) */
    uint8_t  ic[SSH_IC_MAX];      /* client KEXINIT payload I_C (verbatim) */
    uint8_t  is[SSH_IS_MAX];      /* server KEXINIT payload I_S (captured pre-frame) */
    uint8_t  scalar[32];          /* our ephemeral X25519 private scalar */
    uint8_t  qs[32];              /* our ephemeral X25519 public key Q_S */
    uint8_t  session_id[64];      /* = first exchange hash H (32B SHA256 / 64B SHA512) */
    /* 2 encrypted transport */
    uint8_t  k_raw[32];           /* X25519 shared secret (mpint-encoded for the KDF) */
    /* KEX-hash generalisation (curve25519-sha256 vs sntrup761x25519-sha512) */
    uint8_t  kex_sha512;          /* 0 = SHA256 KEX hash, 1 = SHA512 (hybrid PQ) */
    uint32_t sid_len;             /* exchange-hash length · 32 or 64 */
    uint8_t  k_enc[80];           /* K as it enters the §7.2 KDF: mpint(K) (curve25519) or string(hash) (hybrid) */
    uint32_t k_enc_len;
    uint32_t seq_in, seq_out;     /* per-direction packet seqnums (count cleartext pkts too) */
    uint8_t  send_enc, recv_enc;  /* encryption active per direction (post our/their NEWKEYS) */
    br_aes_ct64_ctr_keys cin, cout;   /* AES-128-CTR: decrypt c2s / encrypt s2c */
    uint8_t  iv_in[12], iv_out[12];   /* SSH 16B counter = iv12 || cc(be32), iv12 fixed */
    uint32_t cc_in, cc_out;           /* the 32-bit block counter, threaded via _run's return */
    uint8_t  mac_in[32], mac_out[32]; /* hmac-sha2-256 integrity keys (Int_c2s / Int_s2c) */
    /* chacha20-poly1305@openssh.com (negotiated cipher · AEAD, encrypted length) */
    uint8_t  cipher_chacha;           /* 1 = chacha20-poly1305, 0 = aes128-ctr+hmac */
    uint8_t  cc20_c2s[64], cc20_s2c[64];  /* per-direction K_2(0..32) || K_1(32..64) */
    /* aes{128,256}-gcm@openssh.com (RFC 5647 · AEAD, CLEARTEXT length, 16B GCM tag) */
    uint8_t  cipher_gcm;              /* 1 = aes-gcm@openssh.com (overrides cipher_chacha) */
    uint8_t  gcm_keylen;             /* 16 = aes128-gcm, 32 = aes256-gcm */
    br_aes_ct64_ctr_keys gcm_bc_in, gcm_bc_out;  /* AES-CTR block ctx backing GCM (c2s / s2c) */
    br_gcm_context gcm_in, gcm_out;              /* GCM AEAD contexts (decrypt c2s / encrypt s2c) */
    uint8_t  giv_in[12], giv_out[12];            /* 12B IV; low 8B = BE64 invocation counter, ++ per packet */
    /* negotiated host-key signature + strict-KEX (OpenSSH 9.7 HASSH match) */
    uint8_t  sig_sha512;              /* 1 = rsa-sha2-512 (sign SHA512(H)), 0 = rsa-sha2-256 */
    uint8_t  strict_kex;              /* 1 = kex-strict-{c,s}-v00 → reset seqnums after NEWKEYS */
    uint32_t pllen;
    uint8_t  pl[SSH_PL_MAX];      /* decrypted-payload scratch for dispatch */
    /* Phase A connection/channel protocol */
    uint8_t  auth_fails;     /* password attempts rejected so far; SOTOS_SSH_MAX_AUTH_TRIES disconnects */
    uint8_t  shell_active;   /* a "shell"/"exec" CHANNEL_REQUEST succeeded */
    uint8_t  shell_start_pending; /* Phase B · signal main.c to push SHELL_START (once) */
    uint8_t  client_eof;     /* Phase B · client sent CHANNEL_EOF/CLOSE → reap busybox */
    uint8_t  is_exec;        /* request was "exec" (`ssh host cmd`): run + close, not interactive */
    uint16_t exec_len;       /* bytes in exec_cmd (0 = interactive shell) */
    char     exec_cmd[SSH_EXEC_CMD_MAX];  /* the exec command line (bounded by the single SSH packet) */
    uint32_t peer_chan;      /* the client's sender-channel id (recipient for our channel msgs) */
    uint8_t  early_in[SSH_EARLY_MAX]; /* input that arrived before the shell ring slot was assigned */
    uint32_t early_len;
    uint8_t  stdin_eof;      /* client sent CHANNEL_EOF: no more input for the command (sticky) */
    uint32_t our_window_left; /* bytes the client may still send us before a WINDOW_ADJUST (we replenish, like sshd) */
    uint32_t peer_window;    /* client's advertised receive window (we decrement as we send DATA) */
    /* LA HUELLA DEL CLIENTE (Hito 1, evasion) · lo que separa a un TERMINAL de un programa que maneja la sesion, sin mirar el tiempo:
     * HASSH (el MD5 de sus algoritmos), el TERM y el tamaño del pty-req, cuantas veces contesto la consulta de cursor (DSR, que solo
     * contesta un emulador de terminal) y cuantas veces cambio el tamaño de la ventana.  Ver ssh_client_fp. */
    uint8_t  fp_hassh[16];
    char     fp_term[16];
    uint16_t fp_cols, fp_rows;
    uint16_t fp_dsr;         /* respuestas ESC [ fila ; col R recibidas */
    uint16_t fp_winch;       /* window-change recibidos */
    uint8_t  fp_flags;       /* SSH_FP_F_* */
    uint8_t  fp_dsr_st;      /* el automata que reconoce la respuesta DSR entre trozos */
    uint16_t fp_dsrq;        /* consultas de cursor (ESC[6n) que SALIERON hacia el cliente: sin consulta, la falta de respuesta no dice nada */
    uint8_t  fp_out_st;      /* el automata que las reconoce en la salida */
    uint8_t  fp_inj;         /* 0 · 1 = se inyecto una consulta y su respuesta todavia no llego (se traga) · 2 = hecho */
    uint8_t  fp_final_sent;  /* la huella de cierre ya salio (hay tres caminos de cierre: no se repite) */
    uint8_t  fp_update;      /* hay una huella intermedia para mandar (al primer dato de entrada tras la consulta, y a la 8.ª consulta) */
    uint8_t  fp_upd_first;   /* la del primer dato de entrada ya se pidio */
} ssh_conn_t;

#define SSH_FP_F_PTY   0x01u   /* pidio pty-req */
#define SSH_FP_F_EXEC  0x02u   /* fue `ssh host cmd` (exec), no shell interactivo */
#define SSH_FP_F_FINAL 0x04u   /* la de cierre: los contadores ya no cambian */
#define SSH_FP_F_SHELL 0x08u   /* pidio shell interactivo */
#define SSH_FP_BYTES   80u     /* = sotguard_event_t.detail.sshcli */
/* La trama de huella para orch (BYTEPIPE_PORT_SSH_CLIENT) · 80 bytes, 0 si no existe la conexion.
 * flags u8, 0, cols u16, rows u16, dsr u16, winch u16, dsr_queries u16 (LE), hassh[16], term[16], version[36]. */
uint32_t ssh_client_fp(uint16_t conn_id, uint8_t out[SSH_FP_BYTES], int final);
/* La huella INTERMEDIA, si hay una pendiente · un cliente que muere de golpe no avisa (el guest no lo ve irse), y sin esto su
 * sesion quedaria sin contadores. */
uint32_t ssh_client_fp_update(uint16_t conn_id, uint8_t out[SSH_FP_BYTES]);

#endif /* NET_SYNTH_SSH_TRANSPORT_H */
