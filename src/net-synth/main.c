/*
 * sotOs · sotOs-net-synth · Synth Internet server.
 *
 * Phase 3-A scaffold: sits in Recv loop on its event EP.  When a
 * Tier 2 sotbox's sendto fires synth_record_redirect() in
 * src/sotnet/synth.c, that helper sends a SYNTH_REDIRECT IPC
 * here.  Phase 3-A just logs · Phase 3-B serves scripted HTTP/TLS
 * responses via response_profile_dispatch().
 *
 * Phase 3-C: after response_profile_dispatch logs, packs the response_profile body
 * into MRs and sot_Calls orch's callback EP with
 * ORCH_OP_SYNTH_RESPONSE so orch can queue it for the originating
 * sotbox's next recvfrom() (Phase 3-D).
 *
 * argv convention (mirroring anomaly):
 *   argv[0] = "sotOs-net-synth"
 *   argv[1] = event EP slot (unbadged · synth sot_Recvs here)
 *   argv[2] = orch callback EP slot (badged · synth sot_Calls here)
 *             Optional: 0 or absent → callback disabled (Phase 3-A/B mode).
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sot/types.h>
#include <sot/ipc.h>
#include <orch/proto.h>
#include <net-synth/response_profiles.h>
#include <net-synth/inbound_http.h>
#include <net-synth/inbound_ssh.h>
#include <net-synth/ssh_transport.h>   /* ssh_client_fp · la huella del cliente */
#include <net-synth/tls13.h>
#include <sotnet/bytepipe.h>
#include <sotnet/bytepipe_frame.h>
#include "tls_selftest.h"

/* La huella de CIERRE del cliente SSH (respuestas DSR, window-change finales) · una sola vez, salga por donde salga la conexion. */
static void synth_fp_final(void *in_p2c, uint16_t conn_id)
{
    uint8_t fp[SSH_FP_BYTES];
    if (ssh_client_fp(conn_id, fp, 1))
        bytepipe_push_frame((bytepipe_ring_t *)in_p2c, conn_id, BYTEPIPE_PORT_SSH_CLIENT, fp, SSH_FP_BYTES);
}

/* SOTUTILS_INITIAL_EP_SLOT = 1 in the standard sotutils layout.
 * The convention: root copies the child's receive EP into slot 1 of
 * the child's CSpace before resuming it. */
#define SOTUTILS_INITIAL_EP_SLOT 1

/* Phase 3-C: orch callback EP.  Set from argv[2] at startup.
 * 0 means callback is disabled (Phase 3-A/B compatibility). */
static sot_cap_t g_orch_callback_ep = 0;

/* sotNet -3--1 · byte channel.  The responder is the CONSUMER of c2p (it
 * drains the bytes a redirected sendto carried) and the PRODUCER of p2c (it
 * pushes its reply).  g_c2p_rd is the responder's private read cursor. */
static int      g_bytepipe_ready = 0;
static uint32_t g_c2p_rd         = 0;
/* N2-T · inbound framed transport · synth is the in_c2p consumer + in_p2c producer.
 * File-scope so the responder loop branch (later task) can read them. */
static int      g_bytepipe2_ready = 0;
static uint32_t g_in_c2p_rd       = 0;   /* synth is the in_c2p consumer */
/* SSH canary shell (Phase B) · synth is the SHELL_IN producer (decrypted
 * keystrokes -> busybox) and the SHELL_OUT consumer (busybox stdout -> wire).
 * g_shell_out_rd is synth's private read cursor into SHELL_OUT.  At most one
 * concurrent SSH shell (R2): g_ssh_shell_conn is the live shell's conn_id (0 = none). */
static int      g_bytepipe3_ready = 0;
/* One entry per concurrent honey session · see BYTEPIPE_SHELL_SLOTS.  These were
 * single globals, which is why a second simultaneous shell was refused: the
 * shell stream is untagged bytes, so one ring pair serves one session and there
 * was exactly one pair.  net-synth OWNS the slot assignment and sends it to orch
 * as the first SHELL_START payload byte — one allocator, not two. */
static uint32_t g_shell_out_rd  [BYTEPIPE_SHELL_SLOTS];

/* SONDA · reparto de tamanos de pull del SHELL_OUT.
 * Mide que tan grande es el trozo que el pump encuentra listo en el ring.
 * El pump pide hasta 1024 bytes por pull, asi que un pull que devuelve 1
 * PRUEBA que el ring solo tenia 1 byte: el productor emite por caracter y
 * nosotros le ganamos la carrera. Sirve para separar esa causa de un stack
 * en stop-and-wait, que daria pulls grandes y paquetes chicos igual. */
static uint32_t g_so_pulls  [BYTEPIPE_SHELL_SLOTS];
static uint32_t g_so_pulls1 [BYTEPIPE_SHELL_SLOTS];   /* pulls que devolvieron 1 byte */
static uint32_t g_so_bytes  [BYTEPIPE_SHELL_SLOTS];
static uint32_t g_so_max    [BYTEPIPE_SHELL_SLOTS];
static uint16_t g_ssh_shell_conn[BYTEPIPE_SHELL_SLOTS];   /* conn_id, 0 = slot free */

/* Does this connection own a live honey shell?  ssh_transport's slot allocator
 * asks before it evicts: a session with a running busybox behind it is the one
 * thing that must never lose its crypto state to make room for a newcomer.
 * Non-static on purpose -- it is the only thing ssh_transport needs from here,
 * and a whole header for one predicate is worse than this comment. */
int synth_conn_has_live_shell(uint16_t conn_id)
{
    if (conn_id == 0) return 0;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == conn_id) return 1;
    return 0;
}

static int synth_shell_slot_alloc(void)
{
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == 0) return (int)i;
    return -1;
}
int synth_shell_slot_of(uint16_t conn_id)   /* not static: ssh_transport.c must route CHANNEL_DATA per session */
{
    if (conn_id == 0) return -1;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == conn_id) return (int)i;
    return -1;
}
static int synth_shell_slots_free(void)
{
    int n = 0;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i) if (g_ssh_shell_conn[i] == 0) n++;
    return n;
}
static int synth_shell_any_live(void)
{
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i) if (g_ssh_shell_conn[i] != 0) return 1;
    return 0;
}

/* sotNet -3--2b · per-connection TLS server sessions, keyed by (pid,dst).
 * A real redirected client's handshake spans several redirect doorbells; the
 * br_ssl_server_context persists across them in a small LRU table. */
#include <bearssl.h>
#include "tls_rng.h"
#include <net-synth/tls_cert.h>

#define TLS_SESS_MAX 4
typedef struct {
    int      used;
    int      announced;            /* logged "handshake complete" once */
    int      app_replied;          /* -3--2c · sent the response_profile reply once */
    uint32_t pid, dst_ip_be;
    uint16_t dst_port_be;
    uint16_t conn_id;              /* N2-R · inbound HTTPS session key */
    uint32_t last_seen;            /* LRU tick */
    br_ssl_server_context sc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
} tls_sess_t;
static tls_sess_t g_tls_sess[TLS_SESS_MAX];
static uint32_t   g_tls_clock;

/* N2-R · the shared TLS-server engine init (mine2g · ECDHE-RSA PFS · cert ·
 * entropy injected BEFORE reset — the seed also feeds the ECDHE ephemeral key).
 * Used by both the outbound (pid,dst) session and the inbound (conn_id) session
 * so the cert/seed/suite logic lives in one place. JA3S/JA4S parity: ECDHE-RSA
 * AES-256-GCM-SHA384 (0xc030) preferred with AES-128-GCM-SHA256 (0xc02f) fallback,
 * matching a stock Nginx's TLS-1.2 selection (see ssl_server_mine2g.c). */
static void tls_engine_init(tls_sess_t *s) {
    s->announced = 0; s->app_replied = 0;
    br_ssl_server_init_mine2g(&s->sc, CHAIN, CHAIN_LEN, &SERVER_KEY);
    br_ssl_engine_set_buffer(&s->sc.eng, s->iobuf, sizeof s->iobuf, 1);
    /* Inject 64 bytes (not 32) BEFORE reset — BearSSL's HMAC-DRBG wants at
     * least 48 bytes of seed material for a full reseed.  A short seed leaves
     * the DRBG under-seeded and the Finished MAC fails with err=3. */
    uint8_t seed[64];
    tls_rng_fill(seed, sizeof seed);
    br_ssl_engine_inject_entropy(&s->sc.eng, seed, sizeof seed);
    br_ssl_server_reset(&s->sc);
    /* Top up AFTER reset too — the reset consumes entropy for the ECDHE
     * ephemeral key, so a post-reset injection keeps the DRBG healthy for
     * the handshake flight. */
    tls_rng_fill(seed, sizeof seed);
    br_ssl_engine_inject_entropy(&s->sc.eng, seed, sizeof seed);
}

/* Find the session for (pid,dst) or (re)initialize the LRU/free slot as a
 * fresh TLS server (mine2g · cert · entropy injected BEFORE reset · the 2a
 * edges). */
static tls_sess_t *tls_sess_get(uint32_t pid, uint32_t ip_be, uint16_t port_be) {
    g_tls_clock++;
    tls_sess_t *lru = &g_tls_sess[0];
    for (int i = 0; i < TLS_SESS_MAX; i++) {
        tls_sess_t *s = &g_tls_sess[i];
        if (s->used && s->pid == pid && s->dst_ip_be == ip_be &&
            s->dst_port_be == port_be) {
            s->last_seen = g_tls_clock;
            return s;
        }
        if (!s->used) lru = s;
        else if (lru->used && s->last_seen < lru->last_seen) lru = s;
    }
    tls_sess_t *s = lru;
    s->used = 1;
    s->pid = pid; s->dst_ip_be = ip_be; s->dst_port_be = port_be;
    s->last_seen = g_tls_clock;
    tls_engine_init(s);
    printf("[synth-srv] TLS session open · pid=%u slot=%ld\n",
           pid, (long)(s - g_tls_sess));
    return s;
}

/* N2-R · inbound HTTPS sessions, keyed by conn_id, in their OWN LRU table so
 * inbound and the shipped outbound TLS path never evict each other. */
static tls_sess_t g_tls_in_sess[TLS_SESS_MAX];
static uint32_t   g_tls_in_clock;
static tls_sess_t *tls_sess_get_inbound(uint16_t conn_id) {
    g_tls_in_clock++;
    tls_sess_t *lru = &g_tls_in_sess[0];
    for (int i = 0; i < TLS_SESS_MAX; i++) {
        tls_sess_t *s = &g_tls_in_sess[i];
        if (s->used && s->conn_id == conn_id) { s->last_seen = g_tls_in_clock; return s; }
        if (!s->used) lru = s;
        else if (lru->used && s->last_seen < lru->last_seen) lru = s;
    }
    tls_sess_t *s = lru;
    s->used = 1; s->conn_id = conn_id; s->last_seen = g_tls_in_clock;
    tls_engine_init(s);
    printf("[synth-srv] inbound TLS session open · conn=%u slot=%ld\n",
           conn_id, (long)(s - g_tls_in_sess));
    return s;
}

/* 1 · TLS 1.3 inbound sessions, keyed by conn_id, separate LRU from the 1.2 table. */
#define TLS13_IN_MAX 4
static tls13_sess_t g_tls13_in[TLS13_IN_MAX];
static uint32_t     g_tls13_in_clock;

/* per-conn version decision: 0 = undecided, 1 = TLS1.3, 2 = TLS1.2 (mine2g).
 * last_use is a monotonic tick bumped on every hit and on insert; used for LRU
 * eviction when the table is full (mirrors tls13_in_get / tls_sess_get_inbound). */
static struct { uint16_t conn_id; uint8_t decided; uint32_t last_use; } g_tls_ver[8];
static uint32_t g_tls_ver_clock;

/* Cache-only lookup (no insert): 0 = undecided, 1 = TLS1.3, 2 = TLS1.2. */
static uint8_t tls_ver_peek(uint16_t conn_id) {
    for (int i = 0; i < 8; i++)
        if (g_tls_ver[i].decided && g_tls_ver[i].conn_id == conn_id)
            return g_tls_ver[i].decided;
    return 0;
}

static uint8_t tls_ver_decide(uint16_t conn_id, const uint8_t *firstframe, uint32_t len) {
    g_tls_ver_clock++;
    for (int i = 0; i < 8; i++) {
        if (g_tls_ver[i].decided && g_tls_ver[i].conn_id == conn_id) {
            g_tls_ver[i].last_use = g_tls_ver_clock;
            return g_tls_ver[i].decided;
        }
    }
    int is13 = tls13_clienthello_offers_13(firstframe, len);
    uint8_t d = (is13 == 1) ? 1 : 2;
    /* find a free slot; if full, evict the least-recently-used entry so only a
     * stale/finished conn is displaced (never an active mid-handshake conn). */
    int lru_idx = 0;
    for (int i = 0; i < 8; i++) {
        if (!g_tls_ver[i].decided) { lru_idx = i; break; }
        if (g_tls_ver[i].last_use < g_tls_ver[lru_idx].last_use) lru_idx = i;
    }
    g_tls_ver[lru_idx].conn_id  = conn_id;
    g_tls_ver[lru_idx].decided  = d;
    g_tls_ver[lru_idx].last_use = g_tls_ver_clock;
    return d;
}

/* 1 · LEADING-RECORD REASSEMBLY.  A real `openssl s_client` ClientHello is
 * ~1.4 KiB and arrives as TWO inbound frames (the kernel MSS splits it, e.g.
 * 1460 + 4 bytes — observed live).  The version decision (tls_ver_decide) must
 * see a COMPLETE TLS record: the truncated first frame parses as -1 (record
 * claims more bytes than present) → tls_ver_decide would wrongly default to the
 * 1.2 path → BearSSL gets a 1.3 ClientHello → handshake_failure.
 *
 * So for an UNDECIDED conn we buffer inbound frames here until the leading TLS
 * record (5-byte header + declared fragment) is fully present, then hand the
 * complete record to the dispatcher.  Once the version is decided the cache
 * short-circuits and frames flow straight through (the 1.3 feed / BearSSL pump
 * both reassemble subsequent records internally).
 *
 * Returns 1 with (*out_ptr,*out_len) set to the complete leading record when
 * ready; 0 if more frames are needed (caller must wait).  -1 on overflow. */
#define TLS443_REASM_MAX 4
static struct {
    int      used;
    uint16_t conn_id;
    uint32_t last_use;
    uint32_t len;
    uint8_t  buf[18432];          /* > any single ClientHello record (16 KiB max frag + slack) */
} g_tls443_reasm[TLS443_REASM_MAX];
static uint32_t g_tls443_reasm_clock;

/* Free EVERYTHING keyed on a conn_id orch has told us is gone.
 *
 * Five tables index by conn_id and all five leaked the same way, for the same
 * reason: nothing ever told the responder a connection had ended. The SSH pool
 * is the one that hurt (eight slots became a per-boot LIFETIME limit, so every
 * arrival past the eighth evicted a live session), but the four TLS tables
 * carried finished handshakes for the life of the boot too, and their own LRUs
 * were quietly evicting live sessions to make room.
 *
 * Freeing them all here rather than one at a time is deliberate: the next
 * conn_id-keyed table somebody adds is supposed to be freed in this function,
 * and a single place makes that visible. */
static void synth_conn_closed(uint16_t conn_id)
{
    if (conn_id == 0) return;
    int freed_ssh = ssh_slot_release(conn_id);
    int freed_tls = 0;
    for (int i = 0; i < TLS_SESS_MAX; ++i)
        if (g_tls_in_sess[i].used && g_tls_in_sess[i].conn_id == conn_id) {
            g_tls_in_sess[i].used = 0; g_tls_in_sess[i].conn_id = 0; ++freed_tls; }
    for (int i = 0; i < TLS13_IN_MAX; ++i)
        if (g_tls13_in[i].used && g_tls13_in[i].conn_id == conn_id) {
            g_tls13_in[i].used = 0; g_tls13_in[i].conn_id = 0; ++freed_tls; }
    for (int i = 0; i < 8; ++i)
        if (g_tls_ver[i].conn_id == conn_id) {
            g_tls_ver[i].conn_id = 0; g_tls_ver[i].decided = 0; ++freed_tls; }
    for (int i = 0; i < TLS443_REASM_MAX; ++i)
        if (g_tls443_reasm[i].used && g_tls443_reasm[i].conn_id == conn_id) {
            g_tls443_reasm[i].used = 0; g_tls443_reasm[i].conn_id = 0;
            g_tls443_reasm[i].len = 0; ++freed_tls; }
    if (freed_ssh || freed_tls)
        printf("[synth-srv] conn=%u CLOSED · ssh=%d tls=%d liberado\n",
               (unsigned)conn_id, freed_ssh, freed_tls);
}

static int tls443_reassemble_leading_record(uint16_t conn_id,
                                            const uint8_t *frame, uint32_t len,
                                            const uint8_t **out_ptr, uint32_t *out_len) {
    g_tls443_reasm_clock++;
    int idx = -1;
    for (int i = 0; i < TLS443_REASM_MAX; i++)
        if (g_tls443_reasm[i].used && g_tls443_reasm[i].conn_id == conn_id) { idx = i; break; }
    if (idx < 0) {
        /* Fast path: a single frame already carries a complete leading record →
         * no buffering needed (the common case for small ClientHellos). */
        if (len >= 5) {
            uint32_t reclen = 5u + (((uint32_t)frame[3] << 8) | frame[4]);
            if (len >= reclen) { *out_ptr = frame; *out_len = len; return 1; }
        }
        /* Allocate a reassembly slot (LRU-evict if full). */
        int lru = 0;
        for (int i = 0; i < TLS443_REASM_MAX; i++) {
            if (!g_tls443_reasm[i].used) { lru = i; break; }
            if (g_tls443_reasm[i].last_use < g_tls443_reasm[lru].last_use) lru = i;
        }
        idx = lru;
        g_tls443_reasm[idx].used = 1;
        g_tls443_reasm[idx].conn_id = conn_id;
        g_tls443_reasm[idx].len = 0;
    }
    g_tls443_reasm[idx].last_use = g_tls443_reasm_clock;
    if (g_tls443_reasm[idx].len + len > sizeof g_tls443_reasm[idx].buf) {
        g_tls443_reasm[idx].used = 0;           /* overflow · drop */
        return -1;
    }
    memcpy(g_tls443_reasm[idx].buf + g_tls443_reasm[idx].len, frame, len);
    g_tls443_reasm[idx].len += len;
    /* Complete leading record yet? */
    if (g_tls443_reasm[idx].len >= 5) {
        uint8_t *b = g_tls443_reasm[idx].buf;
        uint32_t reclen = 5u + (((uint32_t)b[3] << 8) | b[4]);
        if (g_tls443_reasm[idx].len >= reclen) {
            *out_ptr = g_tls443_reasm[idx].buf;
            *out_len = g_tls443_reasm[idx].len;  /* hand over everything buffered */
            g_tls443_reasm[idx].used = 0;        /* release; later frames pass through */
            return 1;
        }
    }
    return 0;                                    /* need more frames */
}

static tls13_sess_t *tls13_in_get(uint16_t conn_id) {
    g_tls13_in_clock++;
    tls13_sess_t *lru = &g_tls13_in[0];
    for (int i = 0; i < TLS13_IN_MAX; i++) {
        tls13_sess_t *s = &g_tls13_in[i];
        if (s->used && s->conn_id == conn_id) { s->last_seen = g_tls13_in_clock; return s; }
        if (!s->used) lru = s;
        else if (lru->used && s->last_seen < lru->last_seen) lru = s;
    }
    memset(lru, 0, sizeof *lru);
    lru->used = 1; lru->conn_id = conn_id; lru->last_seen = g_tls13_in_clock;
    printf("[synth-srv] inbound TLS1.3 session open · conn=%u slot=%ld\n",
           conn_id, (long)(lru - g_tls13_in));
    return lru;
}

int main(int argc, char *argv[]) {
    sot_cap_t recv_ep = SOTUTILS_INITIAL_EP_SLOT;

    /* argv[1]: override recv EP slot if provided (normally == 1). */
    if (argc > 1 && argv[1]) {
        sot_cap_t slot = (sot_cap_t)atol(argv[1]);
        if (slot != 0) recv_ep = slot;
    }

    /* argv[2]: orch callback EP for Phase 3-C response loop. */
    if (argc > 2 && argv[2]) {
        sot_cap_t cb = (sot_cap_t)atol(argv[2]);
        if (cb != 0) {
            g_orch_callback_ep = cb;
            printf("[synth-srv] callback EP registered · slot=%lu (Phase 3-C active)\n",
                   (unsigned long)g_orch_callback_ep);
        }
    }

    /* argv[3]: byte-channel readiness (1 = rings mapped by root). */
    if (argc > 3 && argv[3]) {
        g_bytepipe_ready = (atol(argv[3]) != 0) ? 1 : 0;
    }
    if (g_bytepipe_ready) {
        bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_P2C_VADDR);
        /* Liveness: read c2p's magic through our RO view.  orch is the c2p
         * producer and ran bytepipe_producer_init at BOOTSTRAP (before us),
         * so a matching magic proves the cross-vspace mapping is live. */
        bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
        uint32_t m = __atomic_load_n(&c2p->magic, __ATOMIC_ACQUIRE);
        printf("[synth-srv] bytepipe ready · c2p magic=0x%08x %s\n",
               m, (m == BYTEPIPE_MAGIC) ? "(live)" : "(NOT live!)");
    }

    /* argv[4]: N2-T · inbound framed transport · synth produces in_p2c +
     * verifies orch's in_c2p magic is live cross-vspace. */
    if (argc > 4 && argv[4]) g_bytepipe2_ready = (atol(argv[4]) != 0) ? 1 : 0;
    if (g_bytepipe2_ready) {
        bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR);
        bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
        uint32_t m = __atomic_load_n(&in_c2p->magic, __ATOMIC_ACQUIRE);
        printf("[synth-srv] inbound bytepipe ready · in_c2p magic=0x%08x %s\n",
               m, (m == BYTEPIPE_MAGIC) ? "(live)" : "(NOT live!)");
    }

    /* argv[5]: SSH canary shell (Phase B) · synth produces SHELL_IN +
     * consumes SHELL_OUT (orch ran the SHELL_OUT producer_init at BOOTSTRAP). */
    if (argc > 5 && argv[5]) g_bytepipe3_ready = (atol(argv[5]) != 0) ? 1 : 0;
    if (g_bytepipe3_ready) {
        for (unsigned si = 0; si < BYTEPIPE_SHELL_SLOTS; ++si)
            bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(si));
        for (unsigned si = 0; si < BYTEPIPE_SHELL_SLOTS; ++si) {
            bytepipe_ring_t *so = (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(si);
            uint32_t m = __atomic_load_n(&so->magic, __ATOMIC_ACQUIRE);
            printf("[synth-srv] shell bytepipe ready · slot=%u shell_out magic=0x%08x %s\n",
                   si, m, (m == BYTEPIPE_MAGIC) ? "(live)" : "(NOT live!)");
        }
    }
    ssh_shell_rings_set_ready(g_bytepipe3_ready);   /* R7 · transport gates on this */

    printf("[synth-srv] spawned · recv_ep=%lu callback_ep=%lu · waiting for Tier 2 redirects\n",
           (unsigned long)recv_ep, (unsigned long)g_orch_callback_ep);

    /* Seed the CSPRNG before anything can key a session.  orch owns the TPM
     * TIS frame; net-synth has no device caps, so seed material arrives over
     * the badged callback EP (ORCH_OP_ENTROPY_REQUEST).  This must happen
     * before tls_selftest_run(), which performs a real handshake. */
    /* First seeding attempt.  This is an optimisation, not the gate: root
     * spawns net-synth before orch's bootstrap runs orch_entropy_init(), so on
     * a cold boot this request is refused and tls_rng_ready() retries later.
     * Until it succeeds, :22 and :443 are refused and :80 stays up — serving a
     * handshake with predictable ephemeral keys would make sotOs
     * fingerprintable, which is worse than not answering. */
    (void)tls_rng_seed_from_orch((unsigned long)g_orch_callback_ep);

    while (1) {
        /* NO entropy retry here.  Two earlier attempts put one in this loop and
         * both were wrong, in different ways:
         *
         *  1. Inside tls_rng_ready(), called AFTER the Recv — the sot_Call
         *     overwrote the message registers of the message just received and
         *     consumed the reply cap, breaking every inbound op (:80 served 321
         *     bytes before, 0 after).
         *  2. Moved here, before the Recv — correct as to the MRs, but a
         *     BLOCKING sot_Call to orch, and orch is frequently not in its IPC
         *     loop (see the comment just below: it sits inside busybox's nested
         *     fault loop).  net-synth wedged permanently on the first iteration
         *     after serving :80: no further output for the rest of the boot,
         *     and the :443 ClientHello was ACKed by the TCP stack and then
         *     never processed.
         *
         * net-synth must not make a blocking call to orch from here at all.
         * Seeding is attempted once at startup, where orch IS in its IPC loop;
         * when that is refused (root spawns us before orch's bootstrap seeds
         * its pool) TLS/SSH stay refused, :80 keeps serving, and nothing
         * wedges.  The real fix is for orch to PUSH the seed once it has one —
         * it already NBSends to this endpoint — which is a protocol addition,
         * not a patch to this loop. */

        /* SSH canary shell active: do NOT block on the doorbell — busybox stdout
         * (SHELL_OUT) and the attacker's typed commands (in_c2p) flow WITHOUT a
         * coincident SYNTH_INBOUND doorbell while orch is inside busybox's
         * nested fault loop. Busy-poll (NBRecv + Yield) so the in_c2p drain +
         * SHELL_OUT pump run every iteration. Revert to blocking Recv when no
         * shell is live (the normal idle path). */
        int shell_live = (g_bytepipe3_ready && synth_shell_any_live());
        sot_msg_t in = {0};
        if (shell_live) sot_msg_nbrecv(recv_ep, &in);
        else            sot_msg_recv(recv_ep, &in);
        sot_word_t op = (sot_word_t)in.label;

        /* orch pushed seed material.  Reading the words out of a message we
         * just received is safe — no IPC of our own, so no message-register
         * clobber and nothing to block on.  This is the path that actually
         * seeds the CSPRNG on a cold boot; the startup pull is refused because
         * root spawns us before orch's bootstrap has a pool. */
        if (op == ORCH_OP_ENTROPY_PUSH) {
            if (in.len >= ORCH_ENTROPY_WORDS) {
                uint8_t seed[ORCH_ENTROPY_WORDS * sizeof(sot_word_t)];
                for (int i = 0; i < ORCH_ENTROPY_WORDS; ++i) {
                    sot_word_t w = sot_msg_get(&in, i);
                    memcpy(seed + (size_t)i * sizeof(w), &w, sizeof(w));
                }
                int was_ready = tls_rng_ready();
                if (tls_rng_seed_from_bytes(seed, sizeof(seed)) == 0 && !was_ready) {
                    printf("[synth-srv] CSPRNG seeded · running TLS selftest\n");
                    tls_selftest_run();
                }
                memset(seed, 0, sizeof(seed));
            } else {
                printf("[synth-srv] entropy push too short (%lu words) · ignored\n",
                       (unsigned long)in.len);
            }
            continue;   /* no reply expected (NBSend) */
        }

        /* Time base for the HTTP `Date`.  Twin of the entropy push above: orch
         * sends, we read the words out of the message, no IPC of our own. */
        if (op == ORCH_OP_TIME_PUSH) {
            if (in.len >= ORCH_TIME_WORDS) {
                uint64_t wall = (uint64_t)sot_msg_get(&in, 0);
                uint64_t btsc = (uint64_t)sot_msg_get(&in, 1);
                uint64_t hz   = (uint64_t)sot_msg_get(&in, 2);
                http_clock_set_base(wall, btsc, hz);
                /* Logged ONCE.  orch retries the push because NBSend drops it
                 * when we are busy, so this handler runs several times per boot
                 * and a line each would be noise -- and worse, would make "the
                 * base arrived" hard to see among repeats.
                 *
                 * Print the DATE, not the seconds. A clock nobody reads back in
                 * the units it will be shown in is how src/lucas/clock.c
                 * carried a 16% rate error through two releases. */
                static int announced;
                if (!announced) {
                    announced = 1;
                    char db[30];
                    http_date_format(wall, db);
                    printf("[synth-srv] time base installed · %s · tsc_hz=%llu\n",
                           db, (unsigned long long)hz);
                }
            } else {
                printf("[synth-srv] time push too short (%lu words) · ignored\n",
                       (unsigned long)in.len);
            }
            continue;   /* no reply expected (NBSend) */
        }

        if (op == ORCH_OP_SYNTH_REDIRECT) {
            uint32_t pid        = (uint32_t)sot_msg_get(&in, 0);
            uint32_t dst_ip_be  = (uint32_t)sot_msg_get(&in, 1);
            uint16_t dst_port_be = (uint16_t)sot_msg_get(&in, 2);
            uint32_t len        = (uint32_t)sot_msg_get(&in, 3);

            /* -3--1 · drain the exact sent bytes from c2p (the doorbell's
             * `len` is now advisory; the ring cursor is authoritative). */
            static uint8_t c2p_rx[BYTEPIPE_DATA_BYTES];
            uint32_t got = 0;
            if (g_bytepipe_ready) {
                bytepipe_ring_t *c2p = (bytepipe_ring_t *)BYTEPIPE_C2P_VADDR;
                got = bytepipe_pull(c2p, &g_c2p_rd, c2p_rx, sizeof(c2p_rx));
                char head[33];
                uint32_t hn = got < 32 ? got : 32;
                memcpy(head, c2p_rx, hn);
                head[hn] = '\0';
                printf("[synth-srv] c2p rx %u bytes · head='%s'\n", got, head);
            }

            /* Phase 3-B: log response_profile banner + body. */
            response_profile_dispatch(pid, dst_ip_be, dst_port_be, len);

            /* Phase 3-C: send the reply back to orch.  Over the byte channel
             * the body travels in p2c (no 64-byte cap); the doorbell carries
             * only routing + length.  Only fires if root wired argv[2]. */
            if (g_orch_callback_ep != 0) {
                /* -3--1 echo proof: when the drained request carries the boot
                 * probe marker, reply with the EXACT drained bytes so the
                 * round-trip is byte-identical (the deterministic gate).  Over
                 * the byte channel the body travels in p2c (no 64-byte cap) and
                 * the response is a fire-and-forget NBSend wake — orch drains
                 * p2c opportunistically, so the push is observable even if the
                 * wake is dropped (the ring cursor is the source of truth). */
                if (g_bytepipe_ready && got >= 15 &&
                    memcmp(c2p_rx, "BYTEPIPE-PROBE-", 15) == 0) {
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                    bytepipe_set_meta(p2c, pid, dst_ip_be, dst_port_be);
                    uint32_t pushed = bytepipe_push(p2c, c2p_rx, got);
                    printf("[synth-srv] p2c tx · pid=%u pushed=%u bytes (echo · >64 ok) · SOTNET·bytepipe OK\n",
                           pid, pushed);
                    { sot_msg_t r; sot_msg_init(&r, ORCH_OP_SYNTH_RESPONSE); sot_msg_nbsend(g_orch_callback_ep, &r); }
                } else if (g_bytepipe_ready && got > 0 && !tls_rng_ready()) {
                    /* Fail closed · the outbound Tier-2 TLS diversion keys a
                     * real session too.  Without hardware-backed entropy we
                     * drop the flight rather than hand the guest a handshake
                     * built on a predictable ephemeral key. */
                    printf("[synth-srv] DROP outbound TLS · pid=%u · CSPRNG unseeded\n",
                           pid);
                } else if (g_bytepipe_ready && got > 0) {
                    /* -3--2b · real TLS · feed the client's flight into the
                     * per-connection engine, pump, drain the response to p2c.
                     * The session persists across redirect doorbells. */
                    tls_sess_t *s = tls_sess_get(pid, dst_ip_be, dst_port_be);
                    br_ssl_engine_context *eng = &s->sc.eng;
                    uint32_t fed = 0;
                    while (fed < got) {
                        size_t rlen = 0;
                        unsigned char *rbuf = br_ssl_engine_recvrec_buf(eng, &rlen);
                        if (rlen == 0) break;        /* engine must flush output first */
                        size_t n = (got - fed < rlen) ? (size_t)(got - fed) : rlen;
                        memcpy(rbuf, c2p_rx + fed, n);
                        br_ssl_engine_recvrec_ack(eng, n);
                        fed += (uint32_t)n;
                    }
                    /* -3--2c · service the decrypted application stream on top
                     * of the proven record pump. The client's encrypted beacon
                     * record was just fed into recvrec; the engine has decrypted
                     * it, so recvapp now yields the plaintext (deception
                     * evidence). Reply once with the response_profile "tasking", encrypted
                     * via sendapp + flush; the existing sendrec drain below carries
                     * those records to p2c in this same iteration. */
                    {
                        size_t alen = 0;
                        unsigned char *abuf = br_ssl_engine_recvapp_buf(eng, &alen);
                        if (abuf && alen > 0) {
                            char beacon[41];
                            uint32_t bn = alen < 40 ? (uint32_t)alen : 40;
                            memcpy(beacon, abuf, bn);
                            beacon[bn] = '\0';
                            printf("[synth-srv] TLS app-data rx · pid=%u '%s'\n",
                                   pid, beacon);
                            br_ssl_engine_recvapp_ack(eng, alen);

                            if (!s->app_replied) {
                                char banner[128], body[256];
                                if (response_profile_get_payload(dst_ip_be, dst_port_be,
                                                        banner, sizeof banner,
                                                        body,   sizeof body) != 0) {
                                    /* response_profile miss → short fixed body so the
                                     * round-trip still completes (spec error path) */
                                    /* Was "sotos-phantom: ack" — a string that
                                     * names this project, emitted on a
                                     * NON-TLS path where any peer hitting the
                                     * response_profile miss would read it in
                                     * plaintext.  The cert CN was at least
                                     * behind a handshake; this was not. */
                                    strcpy(body, "OK\n");
                                }
                                size_t blen = strlen(body), off = 0;
                                while (off < blen) {
                                    size_t wlen = 0;
                                    unsigned char *wbuf =
                                        br_ssl_engine_sendapp_buf(eng, &wlen);
                                    if (!wbuf || wlen == 0) break; /* not writable yet */
                                    size_t n = (blen - off < wlen)
                                               ? (blen - off) : wlen;
                                    memcpy(wbuf, body + off, n);
                                    br_ssl_engine_sendapp_ack(eng, n);
                                    off += n;
                                }
                                br_ssl_engine_flush(eng, 0);
                                s->app_replied = 1;
                                printf("[synth-srv] TLS app-data tx · pid=%u response_profile %zu B (encrypted)\n",
                                       pid, blen);
                            }
                        }
                    }
                    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                    bytepipe_set_meta(p2c, pid, dst_ip_be, dst_port_be);
                    uint32_t pushed = 0;
                    for (;;) {
                        size_t slen = 0;
                        unsigned char *sbuf = br_ssl_engine_sendrec_buf(eng, &slen);
                        if (slen == 0) break;
                        uint32_t w = bytepipe_push(p2c, sbuf, (uint32_t)slen);
                        br_ssl_engine_sendrec_ack(eng, w);
                        pushed += w;
                        if (w < slen) break;          /* ring full · backpressure */
                    }
                    (void)fed;
                    if (pushed) {
                        printf("[synth-srv] p2c tx · pid=%u pushed=%u bytes (tls)\n",
                               pid, pushed);
                        { sot_msg_t r; sot_msg_init(&r, ORCH_OP_SYNTH_RESPONSE); sot_msg_nbsend(g_orch_callback_ep, &r); }
                    }
                    unsigned stf = br_ssl_engine_current_state(eng);
                    if (!s->announced && (stf & BR_SSL_SENDAPP) &&
                        br_ssl_engine_last_error(eng) == 0) {
                        br_ssl_session_parameters sp;
                        br_ssl_engine_get_session_parameters(eng, &sp);
                        printf("[synth-srv] TLS handshake complete · pid=%u suite=0x%04x\n",
                               pid, (unsigned)sp.cipher_suite);
                        s->announced = 1;
                    }
                    int terr = br_ssl_engine_last_error(eng);
                    if (terr != 0) {
                        printf("[synth-srv] TLS error · pid=%u err=%d\n", pid, terr);
                        s->used = 0;  /* drop the slot */
                    }
                } else {
                    char banner[128], body[256];
                    if (response_profile_get_payload(dst_ip_be, dst_port_be,
                                            banner, sizeof(banner),
                                            body,   sizeof(body)) == 0) {
                        size_t body_len = strlen(body);
                        if (g_bytepipe_ready) {
                            /* Cap-free path: body in p2c, NBSend wake to orch. */
                            bytepipe_ring_t *p2c =
                                (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
                            bytepipe_set_meta(p2c, pid, dst_ip_be, dst_port_be);
                            uint32_t pushed = bytepipe_push(
                                p2c, (const uint8_t *)body, (uint32_t)body_len);
                            printf("[synth-srv] p2c tx · pid=%u pushed=%u bytes (response_profile)\n",
                                   pid, pushed);
                            { sot_msg_t r; sot_msg_init(&r, ORCH_OP_SYNTH_RESPONSE); sot_msg_nbsend(g_orch_callback_ep, &r); }
                        } else {
                            /* Fallback (channel off): pack <=64 B into MRs. */
                            if (body_len > 64) body_len = 64;
                            sot_msg_t r;
                            sot_msg_init(&r, ORCH_OP_SYNTH_RESPONSE);
                            sot_msg_put(&r, (uint64_t)pid);
                            sot_msg_put(&r, (uint64_t)dst_ip_be);
                            sot_msg_put(&r, (uint64_t)dst_port_be);
                            sot_msg_put(&r, (uint64_t)body_len);
                            size_t nwords = (body_len + 7) / 8;
                            for (size_t i = 0; i < nwords; ++i) {
                                sot_word_t w = 0;
                                size_t chunk = (body_len - i * 8 < 8)
                                               ? body_len - i * 8 : 8;
                                memcpy(&w, body + i * 8, chunk);
                                sot_msg_put(&r, (uint64_t)w);
                            }
                            sot_msg_call(g_orch_callback_ep, &r);
                            printf("[synth-srv] Phase 3-C · response IPC sent to orch · pid=%u body_len=%zu\n",
                                   pid, body_len);
                        }
                    }
                }
            }
        } else if (op == ORCH_OP_SYNTH_INBOUND || shell_live) {
            /* (`|| shell_live`: while an SSH shell is up we busy-poll, so this
             *  inbound drain + SHELL_OUT pump must run every iteration even when
             *  NBRecv returned no doorbell — op is then 0.)
             * N2-T/N2-R · drain inbound request frames from in_c2p and answer each
             * on in_p2c (same conn_id).  Port 80 → synthetic-Nginx response_profile via http_route;
             * other ports still echo (SSH/HTTPS response_profiles land in Phases B/C).  orch
             * drains in_p2c by poll, so no callback NBSend is needed here. */
            if (g_bytepipe2_ready) {
                bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
                bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;
                bytepipe_frame_hdr_t fh;
                static uint8_t fbuf[BYTEPIPE_DATA_BYTES];
                static uint8_t respbuf[BYTEPIPE_DATA_BYTES];
                /* Were we lapped since the last pass?  bytepipe_pull_frame
                 * resyncs silently, and it CANNOT record the loss: in_c2p is
                 * mapped read-only here (see bytepipe_shm_map.c), so a reader
                 * that writes the ring header faults.  Detect it on this side
                 * -- g_in_c2p_rd is our own memory -- and report it through
                 * in_p2c, which we own. */
                {
                    uint32_t w_now = __atomic_load_n(&in_c2p->w, __ATOMIC_ACQUIRE);
                    uint32_t behind = w_now - g_in_c2p_rd;
                    if (behind > BYTEPIPE_DATA_BYTES) {
                        uint32_t lost = behind - BYTEPIPE_DATA_BYTES;
                        bytepipe_note_peer_loss(in_p2c, lost);
                        printf("[synth-srv] in_c2p LAPPED · lost %u bytes\n",
                               (unsigned)lost);
                    }
                }
                while (bytepipe_pull_frame(in_c2p, &g_in_c2p_rd, &fh, fbuf, sizeof fbuf)) {
                    if (fh.local_port == BYTEPIPE_PORT_CONN_CLOSED) {
                        /* orch says this connection is gone.  Handled FIRST in
                         * the drain because it is ordering, not priority: the
                         * close and the next connection's len=0 greet share this
                         * ring, and the close is guaranteed to be the earlier
                         * frame, so a recycled conn_id can never have its live
                         * slot freed by a stale close. */
                        synth_fp_final(in_p2c, fh.conn_id);   /* la conexion se cayo sin EOF: igual sale la huella de cierre */
                        synth_conn_closed(fh.conn_id);
                        continue;
                    }
                    if (fh.local_port == BYTEPIPE_PORT_SHELL_EOF) {
                        /* Phase B · R4 · busybox exited (orch pushed SHELL_EOF on
                         * in_c2p) → exit-status + CHANNEL_EOF + CHANNEL_CLOSE on the
                         * wire + clear the live-shell state so a new shell can start.
                         * The SHELL_EOF payload carries the shell's real exit code. */
                        int32_t exit_code = 0;
                        if (fh.len >= sizeof(int32_t)) memcpy(&exit_code, fbuf, sizeof(int32_t));
                        /* DRENAR SHELL_OUT ANTES DE CERRAR.  Orch suelta lo que
                         * el coalescing de SHELL_OUT tenia acumulado justo antes
                         * de mandar este SHELL_EOF, pero son dos anillos
                         * distintos y el bombeo de arriba puede no haber corrido
                         * entre uno y otro: sin esto el CHANNEL_CLOSE sale
                         * primero, g_ssh_shell_conn[] se pone en 0 y esos bytes
                         * (la ultima salida y el ultimo prompt) no se envian
                         * nunca. */
                        { int ds = synth_shell_slot_of(fh.conn_id);
                          if (ds >= 0) {
                              static uint8_t dbuf[1024];
                              static uint8_t dresp[SSH_DATA_OUT_MAX];
                              bytepipe_ring_t *dso =
                                  (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(ds);
                              for (;;) {
                                  if (bytepipe_room_via(in_p2c, in_c2p) < SSH_DATA_OUT_MAX + 16u) break;
                                  uint32_t dn = bytepipe_pull(dso, &g_shell_out_rd[ds],
                                                              dbuf, sizeof dbuf);
                                  if (dn == 0) break;
                                  uint32_t drl = ssh_emit_channel_data(fh.conn_id, dbuf, dn,
                                                                       dresp, sizeof dresp);
                                  if (drl) bytepipe_push_frame(in_p2c, fh.conn_id, 22, dresp, drl);
                                  if (dn < sizeof dbuf) break;
                              }
                          } }
                        synth_fp_final(in_p2c, fh.conn_id);   /* la shell termino (exit): la huella de cierre, con los contadores */
                        uint32_t rlen = ssh_emit_channel_close(fh.conn_id, exit_code, respbuf, sizeof respbuf);
                        if (rlen) bytepipe_push_frame(in_p2c, fh.conn_id, 22, respbuf, rlen);
                        { int es = synth_shell_slot_of(fh.conn_id);
                          if (es >= 0) {
                              printf("[synth-srv] eco slot=%d · pulls=%u de-1-byte=%u"
                                     " bytes=%u max=%u\n",
                                     es, g_so_pulls[es], g_so_pulls1[es],
                                     g_so_bytes[es], g_so_max[es]);
                              g_so_pulls[es] = g_so_pulls1[es] = 0;
                              g_so_bytes[es] = g_so_max[es] = 0;
                              g_ssh_shell_conn[es] = 0;
                          } }
                        ssh_shell_set_free(synth_shell_slots_free());
                        printf("[synth-srv] ssh-shell EOF · conn=%u → CHANNEL_CLOSE %u bytes\n",
                               fh.conn_id, rlen);
                        continue;
                    }
                    /* Fail closed · :22 and :443 key live sessions from the
                     * CSPRNG.  When orch could not supply hardware-backed seed
                     * material we drop those frames instead of completing a
                     * handshake with predictable ephemeral keys.  :80 is
                     * plaintext and keeps serving. */
                    if ((fh.local_port == 22 || fh.local_port == 443)
                        && !tls_rng_ready()) {
                        printf("[synth-srv] DROP conn=%u port=%u · CSPRNG unseeded "
                               "· refusing to serve\n", fh.conn_id, fh.local_port);
                        continue;
                    }
                    if (fh.local_port == 80) {
                        /* N2-R Phase A · serve the synthetic Nginx response_profile in-vspace. */
                        uint32_t rlen = http_route(fbuf, fh.len, respbuf, sizeof respbuf);
                        bytepipe_push_frame(in_p2c, fh.conn_id, fh.local_port, respbuf, rlen);
                        printf("[synth-srv] inbound HTTP · conn=%u port=%u req=%u resp=%u bytes\n",
                               fh.conn_id, fh.local_port, fh.len, rlen);
                    } else if (fh.local_port == 22) {
                        /* N2-R Phase B · server-speaks-first SSH response_profile (stateful by conn). */
                        uint32_t rlen = ssh_respond(fh.conn_id, fbuf, fh.len, respbuf, sizeof respbuf);
                        if (rlen) {
                            bytepipe_push_frame(in_p2c, fh.conn_id, 22, respbuf, rlen);
                            printf("[synth-srv] inbound SSH · conn=%u req=%u resp=%u bytes\n",
                                   fh.conn_id, fh.len, rlen);
                        }
                        /* Phase B · the shell-request handler set a pending flag →
                         * signal orch to spawn busybox (once) on in_p2c, and mark the
                         * shell live (R2 · refuse a 2nd; track the conn for SHELL_OUT). */
                        if (g_bytepipe3_ready && ssh_take_shell_start(fh.conn_id)) {
                            /* Assign the ring pair HERE and tell orch which one:
                             * the stream is untagged, so both sides must agree on
                             * the pair, and one allocator is the only way to be
                             * sure they do.  Slot byte first, then the exec-mode
                             * command (empty for an interactive shell → bash -i). */
                            int slot = synth_shell_slot_alloc();
                            if (slot < 0) {
                                printf("[synth-srv] ssh-shell START · conn=%u REFUSED · all %u slots busy\n",
                                       fh.conn_id, BYTEPIPE_SHELL_SLOTS);
                            } else {
                            {   bytepipe_ring_t *ss = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(slot);
                                __atomic_store_n(&ss->session_start,
                                                 __atomic_load_n(&ss->w, __ATOMIC_ACQUIRE),
                                                 __ATOMIC_RELEASE); }
                            extern uint32_t ssh_take_exec_cmd(uint16_t, uint8_t *, uint32_t);
                            uint8_t excmd[SSH_EXEC_CMD_MAX + 1];
                            excmd[0] = (uint8_t)slot;
                            uint32_t exlen = ssh_take_exec_cmd(fh.conn_id, excmd + 1,
                                                               sizeof excmd - 1);
                            /* TODO LO DE LA RANURA, ANTES DE PEDIR EL SHELL.  Estaba despues: apenas sale el pedido orch puede correr y
                             * el shell escribir, y el cursor se ponia en «lo escrito hasta ahora», o sea que se salteaba ese
                             * principio.  Con la maquina cargada, una sesion perdio el prompt, dos ordenes y media salida (S-055). */
                            g_ssh_shell_conn[slot] = fh.conn_id;
                            /* a recycled slot must not inherit the previous session's EOF */
                            __atomic_store_n(&((bytepipe_ring_t *)
                                BYTEPIPE_SHELL_IN_VADDR_N(slot))->eof, 0u, __ATOMIC_RELEASE);
                            /* Start reading at the ring's CURRENT write position, NOT 0:
                             * a recycled slot still holds the previous session's bytes, and
                             * rewinding to 0 replays them into the new attacker's channel
                             * — a cross-session leak, and the loudest possible tell. */
                            {   bytepipe_ring_t *sr =
                                    (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(slot);
                                g_shell_out_rd[slot] =
                                    __atomic_load_n(&sr->w, __ATOMIC_ACQUIRE); }
                            bytepipe_push_frame(in_p2c, fh.conn_id, BYTEPIPE_PORT_SHELL_START,
                                                excmd, exlen + 1);
                            ssh_shell_set_free(synth_shell_slots_free());
                            printf("[synth-srv] ssh-shell START · conn=%u slot=%d → orch (%d free)\n",
                                   fh.conn_id, slot, synth_shell_slots_free());
                            {   /* la huella del cliente, al abrir la shell (orch la emite como SG_EV_SSH_CLIENT) */
                                uint8_t fp[SSH_FP_BYTES];
                                if (ssh_client_fp(fh.conn_id, fp, 0))
                                    bytepipe_push_frame(in_p2c, fh.conn_id, BYTEPIPE_PORT_SSH_CLIENT, fp, SSH_FP_BYTES);
                            }
                            }
                        }
                        /* stdin that arrived before the slot existed goes in first, then EOF. */
                        {   extern uint32_t ssh_take_early_input(uint16_t, const uint8_t **);
                            int fslot = synth_shell_slot_of(fh.conn_id);
                            const uint8_t *ep = 0;
                            uint32_t en = (fslot >= 0) ? ssh_take_early_input(fh.conn_id, &ep) : 0;
                            if (en) {
                                bytepipe_ring_t *sin2 = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(fslot);
                                uint32_t room = bytepipe_room_via(sin2,
                                    (const bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(fslot));
                                bytepipe_push(sin2, ep, en < room ? en : room);
                            }
                        }
                        /* CHANNEL_EOF → SHELL_IN eof marker (after the data that preceded it). */
                        {   extern int ssh_stdin_eof(uint16_t);
                            int eslot = synth_shell_slot_of(fh.conn_id);
                            if (eslot >= 0 && ssh_stdin_eof(fh.conn_id))
                                __atomic_store_n(&((bytepipe_ring_t *)
                                    BYTEPIPE_SHELL_IN_VADDR_N(eslot))->eof, 1u, __ATOMIC_RELEASE);
                        }
                        /* Phase B · R4 · attacker disconnected (CHANNEL_EOF/CLOSE) →
                         * tell orch to reap busybox (SHELL_KILL on in_p2c). */
                        if (g_bytepipe3_ready && ssh_take_client_eof(fh.conn_id)) {
                            synth_fp_final(in_p2c, fh.conn_id);   /* y al irse, con los contadores finales */
                            bytepipe_push_frame(in_p2c, fh.conn_id, BYTEPIPE_PORT_SHELL_KILL, NULL, 0);
                            printf("[synth-srv] ssh-shell KILL · conn=%u → orch\n", fh.conn_id);
                        }
                    } else if (fh.local_port == 443) {
                        /* 1 · the version decision needs a COMPLETE leading TLS
                         * record (the ClientHello), which a real openssl client
                         * splits across frames.  While undecided, reassemble; once
                         * decided, frames flow straight through (both paths buffer
                         * subsequent records internally). */
                        const uint8_t *dbuf = fbuf;
                        uint32_t       dlen = fh.len;
                        if (tls_ver_peek(fh.conn_id) == 0) {
                            const uint8_t *rec = NULL; uint32_t reclen = 0;
                            int rr = tls443_reassemble_leading_record(fh.conn_id, fbuf, fh.len, &rec, &reclen);
                            if (rr == 0) continue;                 /* need more frames */
                            if (rr < 0) {                          /* overflow · drop conn */
                                printf("[synth-srv] inbound TLS · conn=%u leading-record overflow\n", fh.conn_id);
                                continue;
                            }
                            dbuf = rec; dlen = reclen;
                        }
                        if (tls_ver_decide(fh.conn_id, dbuf, dlen) == 1) {
                            /* 1 · TLS 1.3 path: feed the inbound frame; push any produced records. */
                            tls13_sess_t *t = tls13_in_get(fh.conn_id);
                            /* server flight (SH+EE+Cert+CertVerify+Finished) < 2 KiB; 8192 is ample */
                            static uint8_t t13_out[8192];
                            uint32_t t13_olen = 0;
                            int rc = tls13_inbound_feed(t, dbuf, dlen, t13_out, sizeof t13_out, &t13_olen, http_route);
                            if (rc == 0 && t13_olen) {
                                uint32_t off = 0;
                                const uint32_t lim = BYTEPIPE_DATA_BYTES - BYTEPIPE_FRAME_HDR_SZ;
                                while (off < t13_olen) {
                                    uint32_t k = (t13_olen - off < lim) ? (t13_olen - off) : lim;
                                    bytepipe_push_frame(in_p2c, fh.conn_id, 443, t13_out + off, k);
                                    off += k;
                                }
                            }
                            if (rc != 0) {
                                printf("[synth-srv] inbound TLS1.3 error · conn=%u\n", fh.conn_id);
                                t->used = 0;
                            } else {
                                /* 3: report the SERVER-selected cipher suite (set on
                                 * CH1 by select_suite) — proves the server, not just
                                 * openssl, chose the suite. */
                                printf("[synth-srv] inbound TLS1.3 · conn=%u in=%u out=%u suite=0x%04x\n",
                                       fh.conn_id, dlen, t13_olen,
                                       (unsigned)(t->suite ? t->suite->id : 0));
                            }
                        } else {
                            /* TLS 1.2 mine2g path — UNCHANGED */
                            /* N2-R Phase C · terminate real TLS per conn_id, serve http_route
                             * inside the tunnel.  Reuses the SHIPPED BearSSL record-pump. */
                            tls_sess_t *s = tls_sess_get_inbound(fh.conn_id);
                            br_ssl_engine_context *eng = &s->sc.eng;
                            /* feed the client's record bytes (handshake or app-data) */
                            uint32_t fed = 0;
                            while (fed < dlen) {
                                size_t rl = 0; unsigned char *rb = br_ssl_engine_recvrec_buf(eng, &rl);
                                if (rl == 0) break;
                                size_t k = (dlen - fed < rl) ? (size_t)(dlen - fed) : rl;
                                memcpy(rb, dbuf + fed, k); br_ssl_engine_recvrec_ack(eng, k);
                                fed += (uint32_t)k;
                            }
                            /* Drain ALL decrypted app-data this doorbell (a request may span
                             * multiple TLS records in one frame).  recvapp-once would leave a
                             * leftover chunk → a spurious 2nd response next doorbell. */
                            for (;;) {
                                size_t al = 0; unsigned char *ab = br_ssl_engine_recvapp_buf(eng, &al);
                                if (!ab || al == 0) break;
                                uint32_t rlen = http_route(ab, (uint32_t)al, respbuf, sizeof respbuf);
                                br_ssl_engine_recvapp_ack(eng, al);
                                size_t off = 0;
                                while (off < rlen) {
                                    size_t wl = 0; unsigned char *wb = br_ssl_engine_sendapp_buf(eng, &wl);
                                    if (!wb || wl == 0) break;
                                    size_t k = (rlen - off < wl) ? (rlen - off) : wl;
                                    memcpy(wb, respbuf + off, k); br_ssl_engine_sendapp_ack(eng, k);
                                    off += k;
                                }
                                br_ssl_engine_flush(eng, 0);
                            }
                            /* drain TLS records (handshake and/or encrypted reply) to in_p2c.
                             * No backpressure: cap each record to the frameable size and ALWAYS
                             * ack what BearSSL offered (never under-ack → no infinite re-offer). */
                            uint32_t pushed = 0;
                            const uint32_t push_limit = BYTEPIPE_DATA_BYTES - BYTEPIPE_FRAME_HDR_SZ;
                            for (;;) {
                                size_t sl = 0; unsigned char *sb = br_ssl_engine_sendrec_buf(eng, &sl);
                                if (sl == 0) break;
                                uint32_t k = (uint32_t)(sl > push_limit ? push_limit : sl);
                                (void)bytepipe_push_frame(in_p2c, fh.conn_id, 443, sb, k);
                                br_ssl_engine_sendrec_ack(eng, (size_t)k);
                                pushed += k;
                            }
                            unsigned st = br_ssl_engine_current_state(eng);
                            if (!s->announced && (st & BR_SSL_SENDAPP) && br_ssl_engine_last_error(eng) == 0) {
                                printf("[synth-srv] inbound TLS handshake complete · conn=%u\n", fh.conn_id);
                                s->announced = 1;
                            }
                            int terr = br_ssl_engine_last_error(eng);
                            if (terr != 0) { printf("[synth-srv] inbound TLS error · conn=%u err=%d\n", fh.conn_id, terr); s->used = 0; }
                            if (pushed) printf("[synth-srv] inbound HTTPS · conn=%u pushed=%u bytes\n", fh.conn_id, pushed);
                        } /* end TLS 1.2 mine2g else */
                    } else {
                        /* Unknown ports keep echoing (harmless). */
                        bytepipe_push_frame(in_p2c, fh.conn_id, fh.local_port, fbuf, fh.len);
                        printf("[synth-srv] inbound echo · conn=%u port=%u %u bytes\n",
                               fh.conn_id, fh.local_port, fh.len);
                    }
                }
                /* Tell orch how far we have read, so it can decline rather than
                 * overwrite.  Two stores into a ring we own; orch maps in_p2c
                 * read-only and reads them there. */
                bytepipe_publish_peer_rd(in_p2c, g_in_c2p_rd);

                /* Phase B · R5/R6 · SHELL_OUT pump.  In the SAME single-threaded
                 * main-loop body as the inbound dispatch (sequential, so seq_out/
                 * cc_out stay coherent · R6), drain busybox stdout FULLY each pass
                 * (R5 · cap 1 KB per pull, one encrypted CHANNEL_DATA per chunk →
                 * a >1 KB burst like canary /etc/passwd is never truncated/stranded). */
                if (g_bytepipe3_ready) {
                    /* Drain every live session's own ring into its own channel.
                     * One pair per session is what makes this a loop instead of a
                     * single global cursor pointed at a single global conn. */
                    static uint8_t sbuf[1024];
                    static uint8_t resp[SSH_DATA_OUT_MAX];
                    for (unsigned si = 0; si < BYTEPIPE_SHELL_SLOTS; ++si) {
                        if (g_ssh_shell_conn[si] == 0) continue;
                        bytepipe_ring_t *so =
                            (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(si);
                        uint32_t n;
                        for (;;) {
                            /* ROOM FIRST, THEN PULL · this loop could overflow
                             * in_p2c on its own, and the arithmetic says so
                             * without needing a race to argue about.
                             *
                             * Each 1024-byte plaintext chunk becomes an
                             * encrypted CHANNEL_DATA: payload 1+4+4+1024 = 1033,
                             * sealed to 4+1040+16 = 1060, plus the 8-byte frame
                             * header = 1068 on the wire ring (1084 via the
                             * HMAC-SHA256 path). 65472/1068 = 61.3, so in_p2c
                             * holds at most 61 chunks = 62464 bytes of
                             * plaintext -- while shell_out holds 65472. Draining
                             * a FULL shell_out overflows in_p2c even when in_p2c
                             * starts empty: the cipher's expansion factor is
                             * greater than one and the two rings are the same
                             * size.
                             *
                             * What that cost is a hole in the MIDDLE of the
                             * output, because a lapped ring keeps the NEWEST
                             * bytes: `ls -laR /` with a clean gap, the SSH
                             * stream intact, the client seeing no error at all.
                             * No sshd does that.
                             *
                             * Checking room BEFORE the pull is what makes this
                             * free. g_shell_out_rd[si] is net-synth's own
                             * memory, so leaving the bytes in shell_out costs
                             * nothing: the cursor does not advance and the next
                             * pass of the busy-poll takes them. Zero loss, no
                             * new capacity, no protocol change -- unlike a bare
                             * refusal at the push, which would only move the
                             * silent hole to a silent truncation (every push
                             * site discards the return value, so nobody
                             * retries). */
                            if (bytepipe_room_via(in_p2c, in_c2p) < SSH_DATA_OUT_MAX + 16u) break;
                            n = bytepipe_pull(so, &g_shell_out_rd[si], sbuf, sizeof sbuf);
                            if (n == 0) break;
                            g_so_pulls[si]++; g_so_bytes[si] += n;
                            if (n == 1) g_so_pulls1[si]++;
                            if (n > g_so_max[si]) g_so_max[si] = n;
                            uint32_t rl = ssh_emit_channel_data(g_ssh_shell_conn[si], sbuf, n,
                                                                resp, sizeof resp);
                            if (rl) bytepipe_push_frame(in_p2c, g_ssh_shell_conn[si], 22, resp, rl);
                            {   /* la huella intermedia (2.ª y 8.ª consulta de cursor): un cliente que muere de golpe no avisa */
                                uint8_t fp[SSH_FP_BYTES];
                                if (ssh_client_fp_update(g_ssh_shell_conn[si], fp))
                                    bytepipe_push_frame(in_p2c, g_ssh_shell_conn[si], BYTEPIPE_PORT_SSH_CLIENT, fp, SSH_FP_BYTES);
                            }
                            if (n < sizeof sbuf) break;   /* ring drained */
                        }
                    }
                }

                /* The SSH slot pool said "no" to somebody · close their TCP
                 * connection.  Drained here rather than through a take_*()
                 * helper because those are keyed on an ARRIVING frame, and the
                 * connections that need closing are precisely the ones with no
                 * traffic left: a refused newcomer that will never be answered,
                 * or a victim whose slot was just handed to someone else.
                 * Leaving either accepted-and-silent is what turns an overloaded
                 * pool into a hung client. */
                {
                    uint16_t dead;
                    while (ssh_take_conn_close(&dead)) {
                        bytepipe_push_frame(in_p2c, dead, BYTEPIPE_PORT_CONN_CLOSE, NULL, 0);
                        printf("[synth-srv] ssh pool CLOSE · conn=%u → orch\n", (unsigned)dead);
                    }
                }
            }
        } else if (op == ORCH_OP_SYNTH_INSTALL) {
            uint32_t dst_ip_be   = (uint32_t)sot_msg_get(&in, 0);
            uint16_t dst_port_be = (uint16_t)sot_msg_get(&in, 1);
            response_profile_kind_t kind  = (response_profile_kind_t)sot_msg_get(&in, 2);
            int rc = response_profile_install(dst_ip_be, dst_port_be, kind);
            printf("[synth-srv] install · dst=%u.%u.%u.%u:%u kind=%d rc=%d\n",
                   dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
                   (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
                   ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
                   (int)kind, rc);
        } else {
            printf("[synth-srv] unknown op=%lu\n", (unsigned long)op);
        }
        /* N2-T · ORCH_OP_SYNTH_INBOUND is delivered by orch via sot_NBSend
         * (no reply cap) and its reply travels back over the in_p2c ring, so it
         * needs no IPC reply.  Replying to its absent reply cap is a wasted
         * syscall on every inbound segment — skip it.  (The other ops also
         * arrive via NBSend today, but their shared Reply is the pre-existing
         * harmless pattern; only the new inbound op is guarded here to avoid the
         * per-segment waste.) */
        if (op != ORCH_OP_SYNTH_INBOUND && !shell_live)
            { sot_msg_t r; sot_msg_init(&r, 0); sot_msg_reply(&r); }
        /* SSH shell busy-poll: cooperative yield so we re-drain in_c2p + pump
         * SHELL_OUT promptly without burning the CPU. (NBRecv above won't block.) */
        if (shell_live) sot_yield();
    }
    return 0;
}
