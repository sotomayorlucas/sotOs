/*
 * sotOs · sotNet · TCP connection table API (v0.8 scaffold).
 *
 * Provides the per-connection state struct, state enum, and lookup/alloc API
 * shared by the TCP per-state handlers (T1-T5+T8 workers).
 *
 * Bounded · 16 simultaneous connections.  No malloc.
 * Single-threaded usage from orch's fault loop · no locks needed.
 *
 * Sizing: 3 of the slots are permanent LISTENers (:80 :22 :443), leaving 13 for
 * live connections.  3 (TLS 1.3 suite agility) added a 6th sequential :443
 * probe to tls13-gate.sh; openssl `-ign_eof` holds each conn open (SIGKILL'd by
 * `timeout`, so the slot only frees on the 60000-tick TIME_WAIT timer, which
 * does not elapse within the back-to-back gate window).  8 slots (5 live)
 * exhausted at the 6th probe → SYN drop.  16 gives the gate headroom AND models
 * a more credible honeypot (real recon opens many concurrent connections).
 */

#ifndef SOTNET_TCP_CONN_H
#define SOTNET_TCP_CONN_H

#include <stdint.h>
#include <stddef.h>

#define TCP_CONN_MAX 32   /* headroom vs scans/concurrency; the idle reaper (tcp_timer.c) is the real anti-leak */
#define TCP_TX_BUF_SIZE 256   /* scratch de E/S del INVITADO · no es el segmento del cable */
/* Tamaño maximo del segmento que ponemos EN EL CABLE.
 *
 * Antes el cable usaba TCP_TX_BUF_SIZE (256) y eso era un fingerprint
 * pasivo de manual: en el SYN-ACK anunciamos MSS 1460 (0x02 0x04 0x05 0xb4,
 * tcp.c:54 y tcp_fp.c:68) y despues jamas mandabamos mas de 256 bytes por
 * segmento. Medido en una sesion real: `tx 310 bytes` (256 + cabeceras) de
 * salida mientras aceptabamos 1438 de entrada. Un servidor SSH que fragmenta
 * todo en bloques de 256 se ve sin tocar nada, y contradice lo que el propio
 * handshake anuncia -- justo lo que el README reclama como concordancia
 * TCP/IP con Alpine.
 *
 * 1448 y no 1460 porque emitimos la opcion de timestamps RFC 7323 (12 bytes):
 * 1460 - 12 = 1448, que es exactamente el MSS efectivo de un Linux con TS
 * activo. Asi el frame entra en el MTU con y sin opciones:
 *     con TS:  14 + 20 + 20 + 12 + 1448 = 1514  (frame ethernet completo)
 *     sin TS:  14 + 20 + 20 +  0 + 1448 = 1502
 *
 * Cuesta 1448 x 32 conns = 46 KB de tx_buf (era 8 KB) porque tx_buf es la
 * copia para retransmision (tcp.c:343, tcp_timer.c:204). */
#define TCP_SEG_MAX 1448
/* Unacknowledged-bytes window: everything sent and not yet ACKed is kept here so a lost
 * segment can be resent from snd_una (tx_buf only ever held the LAST segment). */
#define TCP_RT_WINDOW 8192
/* δ-2 · the rx buffer ACCUMULATES in-order segments (append, not overwrite) so a
 * multi-segment response (HTTP body, TLS record flight) isn't truncated.  16 KiB
 * holds a typical HTTP response + a TLS handshake flight; the advertised receive
 * window tracks the free space (tcp_send_segment) so the peer never overruns it.
 * (Was 256 with an overwrite + full-data_len ACK → multi-segment data was ACK'd-
 * but-lost → corrupted headers.)  16 KiB × 16 conns = 256 KiB static. */
#define TCP_RX_BUF_SIZE 16384

typedef enum {
    TCP_STATE_CLOSED       = 0,
    TCP_STATE_LISTEN       = 1,
    TCP_STATE_SYN_SENT     = 2,
    TCP_STATE_SYN_RCVD     = 3,
    TCP_STATE_ESTABLISHED  = 4,
    TCP_STATE_FIN_WAIT_1   = 5,
    TCP_STATE_FIN_WAIT_2   = 6,
    TCP_STATE_CLOSE_WAIT   = 7,
    TCP_STATE_CLOSING      = 8,
    TCP_STATE_LAST_ACK     = 9,
    TCP_STATE_TIME_WAIT    = 10,
} tcp_state_t;

struct tcp_conn {
    int          in_use;
    /* Cuantos descriptores (de cualquier caja) nombran esta conexion: dup/dup2, fork y
     * pidfd_getfd suman, close resta y solo el ULTIMO cierra de verdad (handlers_net.c).
     * 0 vale como 1: la conexion recien ligada a su primer fd no pasa por addref. */
    int          fd_refs;
    uint16_t     conn_id;     /* v1 · monotonic per-connection id for sottrace session correlation */
    tcp_state_t  state;

    /* 4-tuple.  All BE (network order). */
    uint32_t     remote_ip_be;
    uint16_t     remote_port_be;
    uint16_t     local_port_be;

    /* Outbound seq cursors (host order). */
    uint32_t     snd_nxt;
    uint32_t     snd_una;
    /* Expected next inbound seq (host order). */
    uint32_t     rcv_nxt;

    /*  · peer's window-scale shift (0..14) parsed from its SYN/SYN-ACK; and the
     * peer's most-recently-advertised window, already scaled. PARSE-ONLY — NOT
     * read by send logic (replies are <=256B; forward-compat for >256B replies). */
    uint8_t      peer_wscale;
    /*  · which TCP options the peer's active-open SYN advertised (SOTFP_OPT_*).
     * The SYN-ACK mirrors the peer's SACK/WS/TS like real Linux; read by
     * tcp_send_segment when building a passive-open SYN-ACK option block. */
    uint8_t      peer_opt_mask;
    /* RFC 7323 timestamps · set when the peer offered TS (then we echo it on the
     * SYN-ACK + every data segment, like Linux).  peer_tsval = the latest TSval
     * received from the peer (our TSecr). */
    uint8_t      ts_ok;
    uint32_t     peer_tsval;
    uint32_t     snd_wnd;

    /* Last-tx tick (monotonic counter from tcp_timer.c). */
    uint32_t     last_tx_ms;
    /* TIME_WAIT entry tick. */
    uint32_t     time_wait_tick;

    /* Outbound retx buffer (data we sent but haven't yet ACKed). */
    /* Retransmit cache · the FIRST unACKed segment and the sequence it
     * belongs at.  Not the newest segment: the retransmit timer resends from
     * snd_una, so caching the newest put the tail's bytes at the head's
     * sequence. */
#ifdef SOTOS_TCP_DROP_ACK_NTH
    /* TEST ONLY · tcp_now_ms deadline until which this connection's advancing
     * ACKs are dropped.  Per CONNECTION and by DURATION: a global packet count
     * spends the window on whichever conn is chattiest, and a count gated on
     * "has a cached segment" switches itself off the moment one ACK slips
     * through.  Both were tried; neither reached the retransmit timer, which
     * measures a full second of silence. */
    uint32_t     test_deaf_until;
#endif
    uint32_t     tx_seq;
    /* Non-zero ONLY for the duration of a retransmit call · see tcp.c. */
    uint32_t     tx_retx_seq;
    uint8_t      tx_buf[TCP_SEG_MAX];
    size_t       tx_len;
    uint8_t      tx_flags;       /* flags used for last segment (for retx) */
    uint8_t      rt_buf[TCP_RT_WINDOW];   /* bytes [rt_seq, rt_seq+rt_len) sent, un-ACKed */
    uint32_t     rt_seq;
    uint32_t     rt_len;
    uint8_t      dup_acks;       /* consecutive duplicate ACKs at snd_una (fast retransmit at 3) */
    uint16_t     retx_count;     /* consecutive retransmits w/o ACK · capped (see tcp_timer.c) */

    /* Inbound buffer (data received and waiting for app). */
    uint8_t      rx_buf[TCP_RX_BUF_SIZE];
    size_t       rx_len;
    uint64_t     rx_bytes;    /* v1 · cumulative inbound bytes (on-wire, pre-truncation) */
    uint64_t     tx_bytes;    /* v1 · cumulative outbound bytes */
    uint8_t      told;        /* 1 = su apertura ya salio a la telemetria · 2 = y su cierre: uno solo, muera como muera */

    /* For accept queue · -1 if not on queue, else the LISTEN slot index. */
    int          listen_slot;

    /* -2 · set when a GUEST sotbox accept()s this inbound conn and binds it to
     * an fd (handlers_net.c) → its payload is drained from rx_buf by the guest's
     * read().  When 0 on a bridged inbound port (:22/:80/:443), the segment is
     * consumed ONLY by the net-synth responder (orch_inbound_push → in_c2p), so
     * rx_buf must NOT accumulate (it is never drained → the advertised window
     * collapses → the interactive SSH session, and anything running under it like
     * `apk update`, stalls).  See tcp_data_on_segment. */
    uint8_t      app_owned;

    /* -2 · originating sotbox synthetic_pid for anomaly TCP_OPEN attribution.
     * 0 = system / passive-open / unattributed. */
    uint32_t     origin_pid;
};

/* ------------------------------------------------------------------ */
/* Connection table API (provided by scaffold src/sotnet/tcp.c).      */
/* ------------------------------------------------------------------ */

void              tcp_conn_init_table(void);
struct tcp_conn *tcp_conn_alloc(void);
void              tcp_conn_free(struct tcp_conn *conn);
/* El evento de cierre, una sola vez.  tcp_conn_free lo da si nadie lo dio antes. */
void              tcp_conn_tell_close(struct tcp_conn *conn);
/* Called by tcp_conn_free with the conn_id still valid, exactly once per
 * connection that ever had one, whatever killed it: our FIN completing, an
 * inbound RST, the idle reaper, the retransmit cap, a stuck-close, TIME_WAIT
 * expiry, or guest teardown. Weak no-op here; orch implements it strongly and
 * turns it into BYTEPIPE_PORT_CONN_CLOSED on in_c2p so net-synth can free
 * everything it keys on that id.
 *
 * NOT total, and the exception is worth naming: tcp_conn_alloc evicts the
 * oldest SYN_RCVD slot with a direct memset and never reaches tcp_conn_free.
 * Harmless today — a conn in SYN_RCVD has not been greeted (that fires at
 * ESTABLISHED) so it owns no responder state — but anyone who starts claiming
 * this hook sees every death has to close that one first. */
void              tcp_conn_closed_notify(uint16_t conn_id);
/* Look up an EXACT 4-tuple match (excludes LISTEN slots). */
struct tcp_conn *tcp_conn_lookup(uint32_t remote_ip_be, uint16_t remote_port_be,
                                  uint16_t local_port_be);
/* Find a LISTEN-state conn for the given local port. */
struct tcp_conn *tcp_conn_find_listen(uint16_t local_port_be);
/* Find an in-use, non-LISTEN conn by its monotonic conn_id (0 = invalid). */
struct tcp_conn *tcp_conn_by_id(uint16_t conn_id);
/* Iterate · returns slot 0..TCP_CONN_MAX-1, NULL when done.  Caller may pass
 * iter_state = -1 to start. */
struct tcp_conn *tcp_conn_iter(int *iter_state);

/* ------------------------------------------------------------------ */
/* Frame send helper.                                                 */
/* ------------------------------------------------------------------ */

/* Builds Eth + IPv4 + TCP frame, computes checksums, transmits.
 * flags = combination of TCP_FLAG_* from include/sotnet/tcp.h.
 * data may be NULL for pure-control segments.
 * Returns 0 on success, -1 on validation failure. */
/* Same as tcp_send_segment but with an explicit sequence number (retransmission). */
int tcp_send_segment_at(struct tcp_conn *conn, uint8_t flags, uint32_t seq,
                        const uint8_t *data, size_t data_len);
/* Resend the oldest unacknowledged segment, from snd_una. */
void tcp_retransmit_from_una(struct tcp_conn *conn);
int tcp_send_segment(struct tcp_conn *conn, uint8_t flags,
                     const uint8_t *data, size_t data_len);

/* ------------------------------------------------------------------ */
/* Main packet entry · called from sotnet_poll IPv4 branch.           */
/* ------------------------------------------------------------------ */

void tcp_handle_packet(const uint8_t *frame, size_t len);

/* ------------------------------------------------------------------ */
/* Per-state handlers · workers provide STRONG overrides.             */
/* Scaffold provides WEAK no-op defaults so build links even if a unit*/
/* hasn't landed.                                                     */
/* ------------------------------------------------------------------ */

/* T1 · server side */
void tcp_server_on_syn(const uint8_t *frame, size_t len);
void tcp_server_on_ack(struct tcp_conn *conn, const uint8_t *frame, size_t len);
struct tcp_conn *tcp_passive_open(uint16_t local_port_be);
struct tcp_conn *tcp_accept_dequeue(uint16_t local_port_be);

/* T2 · client side */
struct tcp_conn *tcp_active_open(uint32_t dst_ip_be, uint16_t dst_port_be,
                                  uint32_t pid);
void tcp_client_on_synack(struct tcp_conn *conn, const uint8_t *frame, size_t len);

/* T3 · data path */
int  tcp_send_data(struct tcp_conn *conn, const uint8_t *buf, size_t len);
void tcp_data_on_segment(struct tcp_conn *conn, const uint8_t *frame, size_t len);

/* T4 · close path */
void sotnet_tcp_close(struct tcp_conn *conn);
void tcp_close_on_fin(struct tcp_conn *conn, const uint8_t *frame, size_t len);
void tcp_close_on_finack(struct tcp_conn *conn, const uint8_t *frame, size_t len);

/* T5 · retransmission timer */
void tcp_timer_tick(void);
/* Monotonic counter source · workers may read for timestamps. */
uint32_t tcp_now_ms(void);
/* Advance the counter · scaffold owns the storage.  T5's strong override of
 * tcp_timer_tick() MUST call this once per tick so other code's last_tx_ms
 * comparisons remain meaningful. */
void tcp_tick_advance(void);
/* Set the TCP clock directly, in elapsed milliseconds.  For the strong timer
 * only; everything else reads tcp_now_ms(). */
void tcp_tick_set(uint32_t ms);

/* T8 · anomaly audit hook */
void tcp_audit_open(struct tcp_conn *conn);

/* v2.9 · monotonic count of inbound conns that reached ESTABLISHED · the
 * headless boot reads this (via orch ORCH_OP_QUERY_NET) to stay alive while
 * being probed and power off only once the network is idle. */
uint32_t tcp_inbound_total(void);

#endif /* SOTNET_TCP_CONN_H */
