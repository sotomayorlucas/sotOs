/* sotOs · net-synth · SSH-2.0 transport — arc-1 cleartext KEX.
 *
 * Replaces the banner-only :22 response_profile with a REAL SSH key exchange:
 * version exchange + concrete KEXINIT + curve25519-sha256 ECDH + an
 * rsa-sha2-256 host-key signature over the exchange hash + KEX_ECDH_REPLY +
 * NEWKEYS, built on BearSSL primitives (X25519, SHA-256, RSA PKCS#1 sign).
 * The host key reuses the honeypot's existing RSA-2048 credential. 2 will add
 * the AES-CTR/HMAC encrypted layer + userauth. NOT a security boundary — a
 * deception responder; entropy is honeypot-grade (rdtsc).
 *
 * Implements ssh_respond() (declared in inbound_ssh.h) — the :22 dispatch ABI
 * called from main.c; this TU supersedes inbound_ssh.c. */
#include <net-synth/inbound_ssh.h>
#include <net-synth/ssh_transport.h>
#include <net-synth/ssh_wire.h>
#include <net-synth/ssh_weakcreds.h>
#include <net-synth/tls_cert.h>   /* SERVER_KEY (RSA), TA0_RSA_N, TA0_RSA_E */
#include "tls_rng.h"                /* tls_rng_fill (local header in src/net-synth/) */
#include "sntrup761/crypto_api.h"   /* SSH HASSH arc · sntrup761x25519-sha512 hybrid KEX */
#include "poly1305/poly1305.h"      /* chacha20-poly1305@openssh.com raw Poly1305 MAC */
#include <bearssl.h>
#include <string.h>
#include <stdio.h>
#include <sotnet/bytepipe.h>   /* Phase B · SHELL_IN/OUT rings */
#include <sotnet/bytepipe_frame.h> /* Task B2 · SHELL_WINCH control frame on in_p2c */
#include <lucas/tty_session.h>     /* Task B2 · pure pty-req/window-change winsize decoders */

#define SSH_SESS_MAX 8
static ssh_conn_t g_ssh[SSH_SESS_MAX];

/* Phase B · 1 if root mapped the shell rings (set from main.c).  When 0 the
 * CHANNEL_DATA handler keeps the Phase A echo (R7 · graceful fallback). */
static int g_ssh_shell_rings_ready = 0;
void ssh_shell_rings_set_ready(int ready) { g_ssh_shell_rings_ready = ready ? 1 : 0; }

/* Phase B · R2 · 1 while a busybox shell is live (set by main.c when it pushes
 * SHELL_START, cleared on SHELL_EOF/CLOSE).  A 2nd concurrent shell-request is
 * refused with CHANNEL_FAILURE — one attacker shell at a time for v1. */
/* How many session slots net-synth can still hand out.  This was a boolean
 * "a shell is live", which forced the refusal of every second concurrent
 * session; the rings are per-session now, so what matters is capacity. */
static int g_ssh_shell_free = (int)BYTEPIPE_SHELL_SLOTS;
void ssh_shell_set_free(int n) { g_ssh_shell_free = n < 0 ? 0 : n; }

static const char SSH_ID[]   = "SSH-2.0-OpenSSH_9.7\r\n";  /* sent on the wire (with CRLF) · Alpine 3.20 ships openssh 9.7p1 */
static const char SSH_VS[]   = "SSH-2.0-OpenSSH_9.7";       /* V_S for H (CRLF stripped, 19B) */

/* known-gaps §5n · abort a session OUT LOUD.
 *
 * There are 48 places in this file that set c->aborted, and none of them used
 * to say anything. Once it is set, consume() returns 0 for every subsequent
 * frame, so the connection goes permanently mute — an attacker's session just
 * stops, and the operator cannot tell a client disconnect from a crypto
 * mismatch from a malformed packet from a bug in sotOs.
 *
 * That is a forensic hole, not an aesthetic one. A honeypot's whole product is
 * the record of what an attacker did; "the session ended and we do not know
 * why" is a hole in the record. Three separate investigations were lost to
 * exactly this class of blindness in one day.
 *
 * The line number is carried automatically rather than written into each
 * message. 48 hand-maintained location strings would drift from the code the
 * first time anyone edits this file; __LINE__ cannot. The reason string says
 * WHAT went wrong, the line says WHERE, and the two can never disagree.
 *
 * Prints ONCE per connection: the first reason is the true one, and everything
 * after it is a consequence. Serial output is not free here (a paced UART
 * write is a real VM-exit) so this must not become a loop.
 */
static void ssh_abort_at(ssh_conn_t *c, const char *why, int line,
                         uint32_t reason, const char *wire_desc)
{
    if (!c) return;
    if (c->aborted) return;                 /* first reason wins · never spam */
    c->aborted = 1;
    if (reason) {                           /* 0 = say nothing · the default */
        c->disc_pending = 1;
        c->disc_reason  = reason;
        c->disc_desc    = wire_desc;
    }
    printf("[ssh] conn=%u ABORT · %s · ssh_transport.c:%d "
           "(phase=%u recv_enc=%u send_enc=%u rxlen=%u disc=%u)\n",
           (unsigned)c->conn_id, why ? why : "?", line,
           (unsigned)c->phase, (unsigned)c->recv_enc, (unsigned)c->send_enc,
           (unsigned)c->rxlen, (unsigned)reason);
}
/* The two-argument form is UNCHANGED, and every one of the 48 existing sites
 * keeps using it: reason 0 means stay silent, which is both what the code did
 * before and what OpenSSH does at 39 of them. Only a site that a real sshd would
 * announce switches to ssh_abort_disc, and it writes its wire text by hand.
 *
 * That asymmetry is the point. §5n already argued against a 48-entry table
 * maintained by hand -- it drifts from the code the first time anyone edits the
 * file -- so the default costs nothing to maintain and only the exceptions carry
 * hand-written data. */
#define ssh_abort(c, why) ssh_abort_at((c), (why), __LINE__, 0, 0)
/* `why` goes to the OPERATOR console; `wire` goes to the ATTACKER. They are
 * different strings on purpose -- see disc_desc in ssh_transport.h. */
#define ssh_abort_disc(c, why, reason, wire) \
    ssh_abort_at((c), (why), __LINE__, (reason), (wire))

static void ssh_slot_init(ssh_conn_t *c, uint16_t conn_id) {
    memset(c, 0, sizeof *c);
    c->used = 1; c->conn_id = conn_id; c->phase = SSH_PHASE_FRESH;
}

/* Find-or-allocate the slot for conn_id.
 *
 * THE PROBLEM THIS FUNCTION HAS.  Nothing ever frees a slot.  orch owns the TCP
 * connection table and never tells net-synth that a connection closed, so a
 * finished session keeps its slot for the life of the boot.  With SSH_SESS_MAX
 * of 8 that used to mean a hard lifetime limit, not a concurrency limit:
 *
 *     measured -- three sequential rounds of four sessions on one boot
 *     round 1: 4 served · round 2: 4 served · round 3: 0 served
 *
 * The ninth connection onward died at KEX_ECDH_REPLY. Every slot was occupied
 * by a completed session in phase AUTH, which the old eviction ladder could not
 * touch: it evicted `aborted` or `KEXED` slots, then slots still in IDSENT --
 * which are OTHER PEERS MID-HANDSHAKE, so a burst of arrivals cannibalised each
 * other -- and finally clobbered slot 0 unconditionally, so every later
 * connection collided on one slot and none of them could finish.
 *
 * The honest fix is a connection-close notification from orch, which needs a new
 * bytepipe port and an emit on tcp_conn_free; it is still the right thing and it
 * is still not done here. What IS done: choose the victim by least-recent use
 * instead of by phase, and never evict a connection that owns a live honey
 * shell. That makes a finished session the natural victim and a running one
 * safe, which is the property the phase ladder was reaching for and missing.
 * The count of live shells is capped at BYTEPIPE_SHELL_SLOTS (4) and the pool is
 * 8, so a non-protected victim always exists.
 *
 * `fresh_connect` (the len==0 ESTABLISHED greet) means a NEW TCP connection --
 * reset any stale slot for this conn_id so a reused conn_id (the 16-bit counter
 * wraps) starts clean and re-greets. */
extern int synth_conn_has_live_shell(uint16_t conn_id);

static uint32_t g_ssh_use_clock;

/* Connections the pool could not serve, queued for a TCP close.
 *
 * net-synth owns the SSH slot pool; orch owns the sockets.  Every path in the
 * ladder below that says "no" -- a refusal, or an eviction that takes a slot
 * away from a connection still using it -- used to end in silence, leaving the
 * peer with an accepted socket nobody would ever write to again.  That is the
 * whole of the stall: not a lost frame, but an answer that was never going to
 * come.
 *
 * The existing take_*() helpers cannot carry this.  They are keyed on the
 * conn_id of an ARRIVING frame, and the connections that need closing are
 * exactly the ones with no traffic left.  So: a queue, drained unconditionally
 * by main.c on every pass.
 *
 * Bounded and lossy in the same spirit as g_ssh_refused.  If more closes are
 * produced in one pass than fit, the oldest are dropped and those peers keep
 * hanging -- the pre-existing behaviour, not a new failure.  It is counted so
 * a gate can see it rather than infer it. */
#define SSH_CLOSEQ_MAX 16
static uint16_t g_ssh_closeq[SSH_CLOSEQ_MAX];
static unsigned g_ssh_closeq_head, g_ssh_closeq_tail;
static unsigned g_ssh_closeq_dropped;

static void ssh_close_enqueue(uint16_t conn_id) {
    if (conn_id == 0) return;
    if (g_ssh_closeq_tail - g_ssh_closeq_head >= SSH_CLOSEQ_MAX) {
        ++g_ssh_closeq_dropped;
        printf("[synth-srv] close queue FULL · conn=%u seguirá colgada (descartadas=%u)\n",
               (unsigned)conn_id, g_ssh_closeq_dropped);
        return;
    }
    g_ssh_closeq[g_ssh_closeq_tail++ % SSH_CLOSEQ_MAX] = conn_id;
}

/* Pop one conn_id that must have its TCP connection closed.  Returns 1 and
 * writes *out, or 0 when the queue is empty.  Called by main.c, which owns
 * in_p2c and turns each into a BYTEPIPE_PORT_CONN_CLOSE frame. */
int ssh_take_conn_close(uint16_t *out) {
    if (g_ssh_closeq_head == g_ssh_closeq_tail) return 0;
    *out = g_ssh_closeq[g_ssh_closeq_head++ % SSH_CLOSEQ_MAX];
    return 1;
}


/* Connections turned away because the pool was saturated.
 *
 * A refusal has to STICK.  The first version returned NULL and nothing else,
 * and the connection simply asked again on its next frame -- by which time a
 * slot had freed, so it got one, ssh_slot_init reset it to FRESH, and
 * ssh_respond emitted the version banner to a client that had already sent its
 * KEXINIT.  The peer read "SSH-" as a packet length and died exactly the way
 * the eviction bug used to kill it.  Refusing once and forgetting turned one
 * overload into a corrupted stream, which is worse than either.
 *
 * Small and lossy on purpose: the oldest entry is overwritten, so a refused
 * connection is remembered only while the burst that caused it is in flight.
 * Forgetting later is harmless -- by then the client has given up. */
#define SSH_REFUSED_MAX 16
static uint16_t g_ssh_refused[SSH_REFUSED_MAX];
static unsigned g_ssh_refused_next;

static int ssh_refused_is(uint16_t conn_id) {
    for (unsigned i = 0; i < SSH_REFUSED_MAX; ++i)
        if (g_ssh_refused[i] == conn_id) return 1;
    return 0;
}
static void ssh_refused_add(uint16_t conn_id) {
    if (ssh_refused_is(conn_id)) return;
    g_ssh_refused[g_ssh_refused_next++ % SSH_REFUSED_MAX] = conn_id;
}
static void ssh_refused_clear(uint16_t conn_id) {
    for (unsigned i = 0; i < SSH_REFUSED_MAX; ++i)
        if (g_ssh_refused[i] == conn_id) g_ssh_refused[i] = 0;
}
/* Free the slot a dead connection was holding.
 *
 * This is what the pool was missing entirely. orch owns the TCP table and never
 * told us a connection had closed, so a finished session kept its slot for the
 * life of the boot: with eight slots that is a LIFETIME limit, not a
 * concurrency limit, and every arrival past the eighth was served by evicting
 * somebody. A 2400-session run logged 2359 evictions -- essentially all of
 * them avoidable.
 *
 * Matched on the EXACT conn_id. A late CONN_CLOSED for an id that has already
 * been recycled is a no-op BY CONSTRUCTION rather than by luck: the notification
 * rides the same in_c2p ring as the new connection's len=0 greet, and orch is a
 * single-threaded sole producer that pushes the close before it accepts the next
 * SYN, so FIFO order puts the close ahead of the greet. If a slot here holds
 * that id, it is the old tenant. */
int ssh_slot_release(uint16_t conn_id) {
    if (conn_id == 0) return 0;
    ssh_refused_clear(conn_id);
    for (int i = 0; i < SSH_SESS_MAX; ++i) {
        if (!g_ssh[i].used || g_ssh[i].conn_id != conn_id) continue;
        g_ssh[i].used = 0;
        g_ssh[i].conn_id = 0;
        return 1;
    }
    return 0;
}

static ssh_conn_t *ssh_slot(uint16_t conn_id, int fresh_connect) {
    uint32_t now = ++g_ssh_use_clock;

    /* A brand-new TCP connection on a recycled conn_id gets a clean slate; an
     * already-refused one stays refused for the rest of its life, so it can
     * never be handed a fresh slot mid-handshake and re-greeted. */
    if (fresh_connect) ssh_refused_clear(conn_id);
    else if (ssh_refused_is(conn_id)) return 0;

    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].used && g_ssh[i].conn_id == conn_id) {
            if (fresh_connect) ssh_slot_init(&g_ssh[i], conn_id);
            g_ssh[i].last_use = now;
            return &g_ssh[i];
        }
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (!g_ssh[i].used) {
            ssh_slot_init(&g_ssh[i], conn_id);
            g_ssh[i].last_use = now;
            return &g_ssh[i];
        }

    /* Pool full.  Prefer a genuinely TERMINAL slot: aborted, and nothing else.
     *
     * This tier used to also take SSH_PHASE_KEXED, inherited from the older
     * ladder, on the reading that a completed key exchange that never
     * authenticated is finished. It is not: KEXED is what a perfectly healthy
     * connection is DURING its handshake, on its way to AUTH. So the tier below
     * -- least-recently-used, which would have picked a long-dead session --
     * was never reached, because there was always a live handshake to eat
     * instead.
     *
     * A four-hour endurance run found it in forty-one seconds:
     *
     *   SSH slot pool full · reusing slot 0 (was conn=16, phase=2) for conn=18
     *   SSH slot pool full · reusing slot 7 (was conn=17, phase=2) for conn=16
     *   SSH slot pool full · reusing slot 0 (was conn=18, phase=2) for conn=17
     *
     * Three concurrent sessions eating each other's slots in a round. The
     * evicted connection's crypto state is reset, so the server re-greets on a
     * live encrypted session and the client reads the literal bytes "SSH-" as a
     * packet length:
     *
     *   Bad packet length 1397966893      (0x5353482D == "SSH-")
     *   ssh_dispatch_run_fatal: Connection corrupted
     *
     * about one round in eight. */
    int victim = -1;
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].aborted) { victim = i; break; }

    /* Otherwise the least recently used slot that is not backing a live shell
     * AND is not mid-handshake.
     *
     * The phase guard is the one this ladder was missing, and an endurance run
     * of 2400 sessions partitions the evidence exactly:
     *
     *     1868 evictions with an identifiable victim
     *       1863 at phase=AUTH   ->  0 stalled sessions
     *          5 at phase=IDSENT/KEXED  ->  5 stalled sessions, all of them
     *
     * The set of connections evicted mid-handshake and the set of connections
     * that greeted and never reached a shell are THE SAME SET. Evicting a
     * completed handshake is harmless; evicting one in progress kills it, by
     * the mechanism this file already documents above -- the crypto state is
     * reset, the server re-greets on a live encrypted session, and the peer
     * reads "SSH-" as a packet length.
     *
     * Why the SATURATED guard below did not already catch these: it protects by
     * RECENCY, refusing when the least-recently-used slot was touched within the
     * last few lookups. The five fatal victims had idle=49..54. A connection
     * waiting for the client's next flight looks idle, so a SLOW handshake ages
     * out of a recency guard while remaining perfectly alive. Recency is a proxy
     * for liveness and this is where the proxy fails; phase is the real thing.
     *
     * If every slot ends up protected, victim stays -1 and the refusal path
     * below fires -- which is the correct trade: turning away an arrival beats
     * corrupting a session that is halfway to a shell. */
    if (victim < 0)
        for (int i = 0; i < SSH_SESS_MAX; ++i) {
            if (synth_conn_has_live_shell(g_ssh[i].conn_id)) continue;
            /* NO phase guard here, and that is the point of this whole ladder.
             *
             * Two versions of one were built and measured, and both were worse
             * than the bug. Five sockets that send only the identification line
             * and then go quiet, against 24 real sessions:
             *
             *   sin guard              : 5 desalojos en phase=1 · 24/24 servidas
             *   fase, incondicional    : 0 desalojos tempranos  · 12/24 servidas
             *   fase + cota de 128     : 4 desalojos en idle=129 · 13/24 servidas
             *
             * A protected handshake that never advances never ages out, so it
             * holds its slot for the life of the boot; eight of those and the
             * responder stops serving SSH at all, for the price of eight lines
             * of plaintext. Adding an age bound did not rescue it: the holders
             * simply aged past the bound and were evicted anyway, so the DoS
             * was paid for and the eviction happened regardless.
             *
             * The reason no guard here can work: with a fixed pool, choosing WHO
             * gets a slot is a choice between corrupting the old connection and
             * refusing the new one. Both are failures. The question was wrong.
             *
             * What was actually broken is that an eviction was SILENT. The
             * victim kept an accepted socket, the server re-greeted on what the
             * peer believed was an encrypted session, and the peer read "SSH-"
             * as a packet length. So the ladder keeps its plain least-recently-
             * used order -- which serves everyone, as the first row above shows
             * -- and every eviction now closes the victim's connection
             * (ssh_close_enqueue below). The peer gets an EOF, which is an
             * ordinary sshd outcome, instead of a stream it cannot parse, which
             * is not. */
            if (victim < 0 || g_ssh[i].last_use < g_ssh[victim].last_use) victim = i;
        }

    /* Cannot happen while SSH_SESS_MAX > BYTEPIPE_SHELL_SLOTS, but the function
     * must still return a slot rather than dereference -1. */
    /* Every slot backs a live honey shell.  Cannot happen while SSH_SESS_MAX (8)
     * exceeds BYTEPIPE_SHELL_SLOTS (4), but refuse the newcomer rather than
     * clobber an established session if the two ever meet. */
    if (victim < 0) {
        printf("[synth-srv] SSH slot pool fully protected · refusing conn=%u\n",
               (unsigned)conn_id);
        ssh_refused_add(conn_id);
        ssh_close_enqueue(conn_id);      /* refuse == close, never accept-and-hang */
        return 0;
    } else if (g_ssh[victim].phase != SSH_PHASE_FRESH &&
               (now - g_ssh[victim].last_use) <= (uint32_t)SSH_SESS_MAX) {
        /* SATURATED: every slot has been touched within the last few lookups, so
         * the least-recently-used one is still LIVE.  Taking it resets its
         * crypto state, the server re-greets mid-session, and the peer reads
         * "SSH-" as a packet length.  Reproduced on purpose at ten simultaneous
         * connections against this eight-slot pool:
         *
         *   SSH slot pool SATURATED · evicting a RECENT conn=6 (phase=1, idle=1)
         *   Bad packet length 1397966893.
         *
         * REFUSE THE NEWCOMER instead.  Breaking an established session to make
         * room for an arrival is the wrong trade in any server, and here it is
         * also the wrong DECEPTION: a real sshd at its MaxStartups limit refuses
         * new connections and leaves existing ones alone.  Corrupting a live
         * session is behaviour no sshd has, so it was a tell as well as a bug. */
        printf("[synth-srv] SSH slot pool SATURATED · refusing conn=%u (all %u slots live) · MaxStartups\n",
               (unsigned)conn_id, (unsigned)SSH_SESS_MAX);
        ssh_refused_add(conn_id);
        /* A real sshd over MaxStartups CLOSES the newcomer.  Remembering the
         * refusal (above) stopped it from being re-greeted mid-handshake, but
         * left it holding an accepted socket forever -- and a connection that
         * is accepted and then never spoken to is a state no sshd produces. */
        ssh_close_enqueue(conn_id);
        return 0;
    } else {
        printf("[synth-srv] SSH slot pool full · reusing slot %d (was conn=%u, phase=%u, idle=%u) for conn=%u\n",
               victim, (unsigned)g_ssh[victim].conn_id,
               (unsigned)g_ssh[victim].phase,
               (unsigned)(now - g_ssh[victim].last_use), (unsigned)conn_id);
        /* The victim's slot is about to be reinitialised for someone else, so
         * its crypto state dies here.  Close its connection in the same breath:
         * that is the difference between the peer seeing an EOF (ordinary) and
         * the peer seeing a fresh "SSH-" banner inside its cipher stream (the
         * stall this ladder has been chasing).  Enqueue BEFORE ssh_slot_init,
         * which overwrites conn_id.
         *
         * And mark it REFUSED, which NARROWS a race but does not close it.
         * Between the eviction here and orch's FIN there are two hops (our close
         * queue -> in_p2c -> orch's drain), and if the victim's next flight
         * arrives inside that window it finds no slot, is given a fresh one, and
         * gets re-greeted: the exact corruption, just harder to hit.
         *
         * This mark alone is NOT enough, and the measurement says so plainly.
         * The list is a 16-entry ring and a busy boot evicts 21 times, so a
         * slow peer's mark is overwritten before it speaks -- one re-greet in
         * one run of three, on a tree that already had this line. Enlarging the
         * ring would be an arbitrary constant hiding in the wrong file.
         *
         * The authoritative half lives in orch, which owns the socket: once it
         * has sent FIN it stops handing that connection's bytes to us at all
         * (src/sotnet/tcp_data.c). This stays as the cheap first line of
         * defence for the frames already in the ring when the eviction happens. */
        ssh_refused_add(g_ssh[victim].conn_id);
        ssh_close_enqueue(g_ssh[victim].conn_id);
    }
    ssh_slot_init(&g_ssh[victim], conn_id);
    g_ssh[victim].last_use = now;
    return &g_ssh[victim];
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Bounded SSH-wire readers over pl[0..pllen). Each advances *off and returns 0,
 * or -1 if the field would read past pllen (wrap-safe). */
static int ssh_rd_u32(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint32_t *v) {
    uint32_t o = *off;
    if (o > pllen || pllen - o < 4) return -1;       /* o<=pllen first, so pllen-o can't wrap */
    *v = be32(pl + o); *off = o + 4; return 0;
}
static int ssh_rd_byte(const uint8_t *pl, uint32_t pllen, uint32_t *off, uint8_t *v) {
    uint32_t o = *off;
    if (o >= pllen) return -1;
    *v = pl[o]; *off = o + 1; return 0;
}
/* string = u32 len + len bytes. Sets *ptr and *len, advances *off past the body. */
static int ssh_rd_str(const uint8_t *pl, uint32_t pllen, uint32_t *off,
                      const uint8_t **ptr, uint32_t *len) {
    uint32_t o = *off, n;
    if (ssh_rd_u32(pl, pllen, &o, &n) != 0) return -1;
    if (n > pllen - o) return -1;                    /* o<=pllen (rd_u32 advanced ≤pllen) → no wrap */
    *ptr = pl + o; *len = n; *off = o + n; return 0;
}

/* chacha20-poly1305@openssh.com (PROTOCOL.chacha20poly1305).  Two ChaCha20 keys
 * K_2(payload, 0..32) and K_1(length, 32..64).  The original-ChaCha nonce = the
 * 64-bit packet seqnum; mapped onto BearSSL's IETF chacha (12B iv + 32b counter)
 * as iv = 8 zero bytes || seqnr_be(4), cc = block counter (0 = poly key + length,
 * 1 = payload). */
static void cc20_iv(uint32_t seqnr, uint8_t iv[12]) {
    memset(iv, 0, 8);
    iv[8]  = (uint8_t)(seqnr >> 24); iv[9]  = (uint8_t)(seqnr >> 16);
    iv[10] = (uint8_t)(seqnr >> 8);  iv[11] = (uint8_t)seqnr;
}
/* Seal one packet: out = enc_len(4) || enc(padlen||payload||padding) || tag(16).
 * Returns total bytes, or 0 on overflow. */
static uint32_t cc20_seal(const uint8_t *K, uint32_t seqnr, uint8_t *out, uint32_t outmax,
                          const uint8_t *payload, uint32_t plen) {
    const uint8_t *K2 = K, *K1 = K + 32;
    uint32_t pad = (8u - ((plen + 1u) % 8u)) % 8u; if (pad < 4) pad += 8;
    uint32_t pktlen = 1u + plen + pad;
    if (4u + pktlen + 16u > outmax) return 0;
    out[0]=(uint8_t)(pktlen>>24); out[1]=(uint8_t)(pktlen>>16); out[2]=(uint8_t)(pktlen>>8); out[3]=(uint8_t)pktlen;
    out[4]=(uint8_t)pad;
    if (plen) memcpy(out + 5, payload, plen);
    tls_rng_fill(out + 5 + plen, pad);
    uint8_t iv[12]; cc20_iv(seqnr, iv);
    uint8_t poly_key[32]; memset(poly_key, 0, 32);
    (void)br_chacha20_ct_run(K2, iv, 0, poly_key, 32);     /* block 0 → Poly1305 key */
    (void)br_chacha20_ct_run(K1, iv, 0, out, 4);           /* encrypt length */
    (void)br_chacha20_ct_run(K2, iv, 1, out + 4, pktlen);  /* encrypt payload from block 1 */
    poly1305_auth(out + 4 + pktlen, out, 4 + pktlen, poly_key);  /* tag over enc_len || enc_payload */
    return 4u + pktlen + 16u;
}
/* Open one packet from `in`(avail).  Returns consumed bytes (>0, payload in
 * `pl` and `*pllen`), 0 if more bytes are needed, or -1 on a bad length / auth fail. */
static int64_t cc20_open(const uint8_t *K, uint32_t seqnr, const uint8_t *in, uint32_t avail,
                         uint8_t *pl, uint32_t plmax, uint32_t *pllen) {
    if (avail < 4) return 0;
    const uint8_t *K2 = K, *K1 = K + 32;
    uint8_t iv[12]; cc20_iv(seqnr, iv);
    uint8_t lenbuf[4]; memcpy(lenbuf, in, 4);
    (void)br_chacha20_ct_run(K1, iv, 0, lenbuf, 4);
    uint32_t pktlen = be32(lenbuf);
    if (pktlen < 2 || pktlen > plmax + 64) return -1;
    uint32_t total = 4u + pktlen + 16u;
    if (avail < total) return 0;
    uint8_t poly_key[32]; memset(poly_key, 0, 32);
    (void)br_chacha20_ct_run(K2, iv, 0, poly_key, 32);
    uint8_t tag[16]; poly1305_auth(tag, in, 4 + pktlen, poly_key);
    uint8_t diff = 0; for (int i = 0; i < 16; ++i) diff |= tag[i] ^ in[4 + pktlen + i];
    if (diff) return -1;                                   /* auth failure */
    static uint8_t dec[SSH_PL_MAX + 64];   /* >= pktlen bound checked above (plmax + 64) */
    if (pktlen > sizeof dec) return -1;
    memcpy(dec, in + 4, pktlen);
    (void)br_chacha20_ct_run(K2, iv, 1, dec, pktlen);
    uint8_t padlen = dec[0];
    if ((uint32_t)padlen + 1u > pktlen) return -1;
    uint32_t p = pktlen - padlen - 1u;
    if (p > plmax) return -1;
    memcpy(pl, dec + 1, p); *pllen = p;
    return (int64_t)total;
}

/* aes{128,256}-gcm@openssh.com (RFC 5647).  The 4-byte packet_length is sent in
 * the clear and is the GCM AAD; padding_length || payload || padding is the
 * encrypted region (a multiple of 16); the 16-byte GCM tag follows.  The 12-byte
 * IV is the KDF output with its low 8 bytes treated as a BE64 invocation counter,
 * incremented by one after every packet (independent of the SSH seqnum). */
static void gcm_iv_incr(uint8_t iv[12]) {
    for (int i = 11; i >= 4; --i) { if (++iv[i] != 0) break; }
}
/* Seal: out = pktlen(4·clear) || enc(padlen||payload||padding) || tag(16). 0 on overflow. */
static uint32_t gcm_seal(br_gcm_context *g, uint8_t iv[12], uint8_t *out, uint32_t outmax,
                         const uint8_t *payload, uint32_t plen) {
    uint32_t pad = (16u - ((plen + 1u) % 16u)) % 16u; if (pad < 4) pad += 16;
    uint32_t pktlen = 1u + plen + pad;                 /* encrypted region · multiple of 16 */
    if (4u + pktlen + 16u > outmax) return 0;
    out[0]=(uint8_t)(pktlen>>24); out[1]=(uint8_t)(pktlen>>16); out[2]=(uint8_t)(pktlen>>8); out[3]=(uint8_t)pktlen;
    out[4]=(uint8_t)pad;
    if (plen) memcpy(out + 5, payload, plen);
    tls_rng_fill(out + 5 + plen, pad);
    br_gcm_reset(g, iv, 12);
    br_gcm_aad_inject(g, out, 4);                      /* AAD = cleartext packet_length */
    br_gcm_flip(g);
    br_gcm_run(g, 1, out + 4, pktlen);                 /* encrypt in place */
    br_gcm_get_tag(g, out + 4 + pktlen);
    gcm_iv_incr(iv);
    return 4u + pktlen + 16u;
}
/* Open one packet from in(avail).  >0 = consumed (payload in pl and *pllen), 0 = need
 * more bytes, -1 = bad length / GCM tag mismatch. */
static int64_t gcm_open(br_gcm_context *g, uint8_t iv[12], const uint8_t *in, uint32_t avail,
                        uint8_t *pl, uint32_t plmax, uint32_t *pllen) {
    if (avail < 4) return 0;
    uint32_t pktlen = be32(in);
    if ((pktlen & 15u) || pktlen < 16 || pktlen > plmax + 64) return -1;
    uint32_t total = 4u + pktlen + 16u;
    if (avail < total) return 0;
    static uint8_t dec[SSH_PL_MAX + 64];   /* >= pktlen bound checked above (plmax + 64) */
    if (pktlen > sizeof dec) return -1;
    memcpy(dec, in + 4, pktlen);
    br_gcm_reset(g, iv, 12);
    br_gcm_aad_inject(g, in, 4);
    br_gcm_flip(g);
    br_gcm_run(g, 0, dec, pktlen);                     /* decrypt the clone */
    if (!br_gcm_check_tag(g, in + 4 + pktlen)) return -1;   /* GCM auth failure */
    gcm_iv_incr(iv);
    uint8_t padlen = dec[0];
    if ((uint32_t)padlen + 1u > pktlen) return -1;
    uint32_t p = pktlen - padlen - 1u;
    if (p > plmax) return -1;
    memcpy(pl, dec + 1, p); *pllen = p;
    return (int64_t)total;
}

/* Does the comma-separated name-list s[0..sl) contain the exact token tok? */
static int list_has(const uint8_t *s, uint32_t sl, const char *tok) {
    uint32_t tl = (uint32_t)strlen(tok), i = 0;
    while (i < sl) {
        uint32_t j = i; while (j < sl && s[j] != ',') j++;
        if (j - i == tl && memcmp(s + i, tok, tl) == 0) return 1;
        i = j + 1;
    }
    return 0;
}

/* ══ LA HUELLA DEL CLIENTE · lo que separa un TERMINAL de un programa, sin mirar el reloj ══════════════════════════════════════
 *
 * La cadencia de tipeo se evade al 100 % (medido: agent-mimic tipea con jitter humano y sale «human-like»).  Estas señales no son de
 * tiempo:
 *   · HASSH · el MD5 de «kex;enc_c2s;mac_c2s;comp_c2s» del KEXINIT del cliente (la definicion publica de HASSH): identifica la
 *     IMPLEMENTACION (OpenSSH de cierta version, paramiko, asyncssh, Go x/crypto…);
 *   · el TERM y el tamaño del pty-req, y si hubo pty-req;
 *   · las RESPUESTAS a la consulta de cursor (DSR, ESC[6n): las contesta el emulador de terminal, solo y sin que nadie tipee nada —un
 *     programa que lee y escribe por un pipe no las contesta, por mas que tipee como una persona—;
 *   · los window-change (una persona redimensiona la ventana; un pipe no tiene ventana).
 * Viajan a orch como una trama de control (BYTEPIPE_PORT_SSH_CLIENT) al abrir la shell y al cerrar, y salen como SG_EV_SSH_CLIENT. */
static ssh_conn_t *ssh_find(uint16_t conn_id);
typedef struct { uint32_t a, b, c, d; uint64_t n; uint8_t buf[64]; uint32_t bl; } fp_md5_t;
static uint32_t fp_rol(uint32_t x, int s) { return (x << s) | (x >> (32 - s)); }
static void fp_md5_block(fp_md5_t *m, const uint8_t *p)
{
    static const uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
        0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
        0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
        0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
    static const uint8_t S[64] = { 7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22, 5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                                   4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23, 6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };
    uint32_t w[16];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t)p[4*i] | ((uint32_t)p[4*i+1] << 8) | ((uint32_t)p[4*i+2] << 16) | ((uint32_t)p[4*i+3] << 24);
    uint32_t a = m->a, b = m->b, c = m->c, d = m->d;
    for (int i = 0; i < 64; ++i) {
        uint32_t f; int g;
        if (i < 16)      { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d;          g = (3 * i + 5) & 15; }
        else             { f = c ^ (b | ~d);       g = (7 * i) & 15; }
        uint32_t t = d; d = c; c = b;
        b = b + fp_rol(a + f + K[i] + w[g], S[i]); a = t;
    }
    m->a += a; m->b += b; m->c += c; m->d += d;
}
static void fp_md5_put(fp_md5_t *m, const uint8_t *p, uint32_t n)
{
    m->n += n;
    while (n--) { m->buf[m->bl++] = *p++; if (m->bl == 64) { fp_md5_block(m, m->buf); m->bl = 0; } }
}
static void fp_md5_end(fp_md5_t *m, uint8_t out[16])
{
    uint64_t bits = m->n * 8; uint8_t one = 0x80, z = 0;
    fp_md5_put(m, &one, 1);
    while (m->bl != 56) fp_md5_put(m, &z, 1);
    for (int i = 0; i < 8; ++i) { uint8_t b = (uint8_t)(bits >> (8 * i)); fp_md5_put(m, &b, 1); }
    uint32_t v[4] = { m->a, m->b, m->c, m->d };
    for (int i = 0; i < 16; ++i) out[i] = (uint8_t)(v[i / 4] >> (8 * (i % 4)));
}
/* HASSH = md5("kex;enc_c2s;mac_c2s;cmp_c2s") · las name-lists 1, 3, 5 y 7 del KEXINIT (despues del byte 20 y la galleta de 16). */
static void fp_hassh(ssh_conn_t *c)
{
    uint32_t q = 17; const uint8_t *nl[10]; uint32_t ll[10];
    for (int i = 0; i < 10; ++i) if (ssh_rd_str(c->ic, c->ic_len, &q, &nl[i], &ll[i]) != 0) return;
    fp_md5_t m = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0, { 0 }, 0 };
    const int pick[4] = { 0, 2, 4, 6 };
    for (int k = 0; k < 4; ++k) { if (k) fp_md5_put(&m, (const uint8_t *)";", 1); fp_md5_put(&m, nl[pick[k]], ll[pick[k]]); }
    fp_md5_end(&m, c->fp_hassh);
}
/* La respuesta DSR es ESC [ <digitos> ; <digitos> R · un automata que sobrevive a trozos partidos. */
static void fp_scan(ssh_conn_t *c, const uint8_t *d, uint32_t n)
{
    uint8_t st = c->fp_dsr_st;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t b = d[i];
        switch (st) {
        case 0: st = (b == 0x1b) ? 1 : 0; break;
        case 1: st = (b == '[') ? 2 : (b == 0x1b) ? 1 : 0; break;
        case 2: st = (b >= '0' && b <= '9') ? 3 : (b == 0x1b) ? 1 : 0; break;
        case 3: st = (b >= '0' && b <= '9') ? 3 : (b == ';') ? 4 : (b == 0x1b) ? 1 : 0; break;
        case 4: st = (b >= '0' && b <= '9') ? 5 : (b == 0x1b) ? 1 : 0; break;
        case 5: if (b >= '0' && b <= '9') st = 5;
                else { if (b == 'R' && c->fp_dsr < 0xFFFF) c->fp_dsr++; st = (b == 0x1b) ? 1 : 0; }
                break;
        default: st = 0;
        }
    }
    c->fp_dsr_st = st;
}
/* La trama · flags u8, 0, cols u16, rows u16, dsr u16, winch u16 (little endian), hassh[16], term[16], la version del cliente[38]. */
uint32_t ssh_client_fp(uint16_t conn_id, uint8_t out[SSH_FP_BYTES], int final)
{
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || !(c->fp_flags & (SSH_FP_F_SHELL | SSH_FP_F_EXEC))) return 0;   /* sin shell ni exec no hubo sesion que describir */
    if (final) { if (c->fp_final_sent) return 0; c->fp_final_sent = 1; }
    memset(out, 0, SSH_FP_BYTES);
    out[0] = (uint8_t)(c->fp_flags | (final ? SSH_FP_F_FINAL : 0));
    out[2] = (uint8_t)c->fp_cols;  out[3] = (uint8_t)(c->fp_cols >> 8);
    out[4] = (uint8_t)c->fp_rows;  out[5] = (uint8_t)(c->fp_rows >> 8);
    out[6] = (uint8_t)c->fp_dsr;   out[7] = (uint8_t)(c->fp_dsr >> 8);
    out[8] = (uint8_t)c->fp_winch; out[9] = (uint8_t)(c->fp_winch >> 8);
    out[10] = (uint8_t)c->fp_dsrq; out[11] = (uint8_t)(c->fp_dsrq >> 8);
    memcpy(out + 12, c->fp_hassh, 16);
    memcpy(out + 28, c->fp_term, 15);
    uint32_t k = c->vc_len < 35 ? c->vc_len : 35;
    for (uint32_t i = 0; i < k; ++i) out[44 + i] = (c->vc[i] >= 0x20 && c->vc[i] < 0x7f) ? c->vc[i] : '?';
    return SSH_FP_BYTES;
}
uint32_t ssh_client_fp_update(uint16_t conn_id, uint8_t out[SSH_FP_BYTES])
{
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || !c->fp_update || c->fp_final_sent) return 0;
    c->fp_update = 0;
    return ssh_client_fp(conn_id, out, 0);
}
/* Las consultas de cursor que SALEN (ESC [ 6 n) · cuantas se le hicieron al cliente. */
static void fp_scan_out(ssh_conn_t *c, const uint8_t *d, uint32_t n)
{
    uint8_t st = c->fp_out_st;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t b = d[i];
        switch (st) {
        case 0:  st = (b == 0x1b) ? 1 : 0; break;
        case 1:  st = (b == '[') ? 2 : (b == 0x1b) ? 1 : 0; break;
        case 2:  st = (b == '6') ? 3 : (b == 0x1b) ? 1 : 0; break;
        default: if (b == 'n' && c->fp_dsrq < 0xFFFF) { c->fp_dsrq++; if (c->fp_dsrq == 8) c->fp_update = 1; }
                 st = (b == 0x1b) ? 1 : 0; break;
        }
    }
    c->fp_out_st = st;
}
/* LA RESPUESTA A LA CONSULTA QUE INYECTAMOS NO LLEGA A LA SHELL · el emulador la manda solo; si bash recibiera `ESC[24;1R` sin haberla
 * pedido, la persona veria basura en su linea —un delator—.  Se quita la primera respuesta completa que llegue despues de inyectar (en
 * la practica viene en un solo paquete; si llegara partida, pasa: mejor eso que adivinar).  Devuelve el largo nuevo. */
static uint32_t fp_swallow(ssh_conn_t *c, uint8_t *d, uint32_t n)
{
    if (c->fp_inj != 1) return n;
    for (uint32_t i = 0; i + 5 < n + 1; ++i) {
        if (d[i] != 0x1b || i + 1 >= n || d[i + 1] != '[') continue;
        uint32_t j = i + 2, a = 0, b = 0;
        while (j < n && d[j] >= '0' && d[j] <= '9') { ++j; ++a; }
        if (!a || j >= n || d[j] != ';') continue;
        ++j;
        while (j < n && d[j] >= '0' && d[j] <= '9') { ++j; ++b; }
        if (!b || j >= n || d[j] != 'R') continue;
        uint32_t len = j - i + 1;
        memmove(d + i, d + i + len, n - (i + len));
        c->fp_inj = 2;
        return n - len;
    }
    return n;
}

/* Parse the client's KEXINIT (c->ic) and decide, BEFORE do_kex's ssh_kdf (the
 * cipher/sig dictate keying + the host-key hash):
 *   - strict_kex  · client offers kex-strict-c-v00@openssh.com (anti-Terrapin)
 *   - sig_sha512  · client prefers rsa-sha2-512 over rsa-sha2-256 (first mutual)
 *   - cipher_chacha · client's first mutual cipher is chacha20-poly1305 (vs aes128-ctr) */
static void negotiate(ssh_conn_t *c) {
    const uint8_t *pl = c->ic; uint32_t pllen = c->ic_len;
    uint32_t off = 17;                                 /* skip msg(1) + cookie(16) */
    const uint8_t *kex, *hk, *enc; uint32_t kl, hl, el;
    if (ssh_rd_str(pl, pllen, &off, &kex, &kl) != 0) return;   /* kex_algorithms  */
    if (ssh_rd_str(pl, pllen, &off, &hk,  &hl) != 0) return;   /* server_host_key */
    if (ssh_rd_str(pl, pllen, &off, &enc, &el) != 0) return;   /* encryption_c2s  */

    c->strict_kex = list_has(kex, kl, "kex-strict-c-v00@openssh.com");

    /* host-key sig: first of the client's list that we offer (rsa-sha2-512/256) */
    for (uint32_t i = 0; i < hl; ) {
        uint32_t j = i; while (j < hl && hk[j] != ',') j++; uint32_t t = j - i;
        if (t == 12 && memcmp(hk + i, "rsa-sha2-512", 12) == 0) { c->sig_sha512 = 1; break; }
        if (t == 12 && memcmp(hk + i, "rsa-sha2-256", 12) == 0) { c->sig_sha512 = 0; break; }
        i = j + 1;
    }
    /* cipher: the client's first enc_c2s that we IMPLEMENT.  We advertise the full
     * OpenSSH 9.7 list (HASSH byte-match), so the true negotiated cipher is the
     * client's first — but only chacha20-poly1305 + aes{128,256}-gcm + aes128-ctr
     * are wired here (real clients prefer an AEAD cipher first; aes192/256-ctr +
     * the umac/etm MAC matrix are advertised-only · exotic-client residual). */
    int mutual = 0;
    for (uint32_t i = 0; i < el; ) {
        uint32_t j = i; while (j < el && enc[j] != ',') j++; uint32_t t = j - i;
        const uint8_t *tk = enc + i;
        if (t == 29 && memcmp(tk, "chacha20-poly1305@openssh.com", 29) == 0) { c->cipher_chacha = 1; mutual = 1; break; }
        if (t == 22 && memcmp(tk, "aes256-gcm@openssh.com", 22) == 0) { c->cipher_gcm = 1; c->gcm_keylen = 32; mutual = 1; break; }
        if (t == 22 && memcmp(tk, "aes128-gcm@openssh.com", 22) == 0) { c->cipher_gcm = 1; c->gcm_keylen = 16; mutual = 1; break; }
        if (t == 10 && memcmp(tk, "aes128-ctr", 10) == 0) { c->cipher_chacha = 0; mutual = 1; break; }
        i = j + 1;
    }
    if (!mutual) {
        /* NO MUTUAL CIPHER · say so now, in cleartext, before any keying.
         *
         * This loop used to fall through silently and leave the defaults
         * standing, which mean aes128-ctr -- a cipher the client never offered.
         * The KEXINIT above advertises the full OpenSSH 9.7 list for HASSH
         * byte-match, including aes192-ctr and aes256-ctr, and those are NOT
         * wired here (the comment above says so). So a client that offers only
         * aes192-ctr was keyed as aes128-ctr and then aborted several hundred
         * lines later with its crypto already wrong.
         *
         * That is exactly the case where a DISCONNECT cannot be sent: once the
         * keys are wrong, an encrypted message is bytes the peer cannot
         * authenticate, which is worse than silence. Catching it HERE is what
         * makes it sayable -- we are still pre-NEWKEYS, so this goes out in
         * cleartext, which is what a real sshd does for a negotiation failure.
         *
         * Reason 3 is SSH_DISCONNECT_KEY_EXCHANGE_FAILED (RFC 4253 §11.1), the
         * standard code for a negotiation that found no common algorithm. The
         * description is the conservative short form; it was NOT byte-verified
         * against a live sshd, so if someone diffs this against a real one and
         * it differs, the real one wins. */
        ssh_abort_disc(c, "no mutual cipher we implement (advertised != wired)",
                       3, "no matching cipher found");
    }
}

/* Sign the exchange hash H (Hlen bytes) with the negotiated RSA algorithm into
 * the signature blob sb (string algname || string sig).  RSASSA-PKCS1-v1.5 hashes
 * H as a message → the embedded digest is SHA-256(H) or SHA-512(H). */
static uint32_t sign_exchange_hash(ssh_conn_t *c, const uint8_t *H, uint32_t Hlen,
                                   uint8_t *sb, uint32_t sbcap) {
    uint8_t sig[256];
    uint32_t sbo = 0;
    if (c->sig_sha512) {
        uint8_t HH[64];
        br_sha512_context s; br_sha512_init(&s); br_sha512_update(&s, H, Hlen); br_sha512_out(&s, HH);
        if (!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA512, HH, 64, &SERVER_KEY, sig)) { ssh_abort(c, "rsa-sha2-512 host-key sign failed"); return 0; }
        sbo = ssh_put_cstr(sb, sbo, sbcap, "rsa-sha2-512");
    } else {
        uint8_t HH[32];
        br_sha256_context s; br_sha256_init(&s); br_sha256_update(&s, H, Hlen); br_sha256_out(&s, HH);
        if (!br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, HH, 32, &SERVER_KEY, sig)) { ssh_abort(c, "rsa-sha2-256 host-key sign failed"); return 0; }
        sbo = ssh_put_cstr(sb, sbo, sbcap, "rsa-sha2-256");
    }
    sbo = ssh_put_string(sb, sbo, sbcap, sig, 256);
    return sbo;
}

/* Frame + (post-NEWKEYS) encrypt-and-MAC one binary packet; counts seq_out.
 * Returns bytes written to out, or 0 on overflow (caller aborts). */
static uint32_t ssh_emit(ssh_conn_t *c, uint8_t *out, uint32_t outmax,
                         const uint8_t *payload, uint32_t plen) {
    if (!c->send_enc) {
        uint32_t n = ssh_pkt_frame(out, outmax, payload, plen);  /* cleartext, mult-of-8 */
        if (n) c->seq_out++;
        return n;
    }
    if (c->cipher_gcm) {
        uint32_t n = gcm_seal(&c->gcm_out, c->giv_out, out, outmax, payload, plen);
        if (n) c->seq_out++;
        return n;
    }
    if (c->cipher_chacha) {
        uint32_t n = cc20_seal(c->cc20_s2c, c->seq_out, out, outmax, payload, plen);
        if (n) c->seq_out++;
        return n;
    }
    /* encrypted: pad so the whole 4+packet_length region is a multiple of 16
     * (RFC 4253 §6: 4 length + 1 padlen + payload + padding ≡ 0 mod block). */
    uint32_t pad = (16u - ((plen + 5u) % 16u)) % 16u;
    if (pad < 4) pad += 16;
    uint32_t pktlen = 1u + plen + pad;
    uint32_t total = 4u + pktlen;                 /* multiple of 16 */
    if (total + 32u > outmax) return 0;
    out[0] = (uint8_t)(pktlen >> 24); out[1] = (uint8_t)(pktlen >> 16);
    out[2] = (uint8_t)(pktlen >> 8);  out[3] = (uint8_t)pktlen;
    out[4] = (uint8_t)pad;
    if (plen) memcpy(out + 5, payload, plen);
    tls_rng_fill(out + 5 + plen, pad);            /* random padding */
    /* MAC = HMAC-SHA256(Int_s2c, seq_be32 || cleartext_packet), computed BEFORE encrypt. */
    uint8_t seqb[4] = { (uint8_t)(c->seq_out>>24),(uint8_t)(c->seq_out>>16),
                        (uint8_t)(c->seq_out>>8),(uint8_t)c->seq_out };
    br_hmac_key_context kc; br_hmac_key_init(&kc, &br_sha256_vtable, c->mac_out, 32);
    br_hmac_context hc;     br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, seqb, 4); br_hmac_update(&hc, out, total);
    uint8_t mac[32]; br_hmac_out(&hc, mac);
    /* encrypt packet_length..padding in place, then append the MAC in clear. */
    c->cc_out = br_aes_ct64_ctr_run(&c->cout, c->iv_out, c->cc_out, out, total);
    memcpy(out + total, mac, 32);
    c->seq_out++;
    return total + 32;
}

/* RFC 4253 §7.2 key derivation: key = HASH( K_enc || H || 'X' || session_id ).
 * HASH + the K encoding depend on the negotiated KEX: curve25519-sha256 uses
 * SHA-256 with K = mpint(shared); sntrup761x25519-sha512 uses SHA-512 with K =
 * string(SHA512(kem_key || ecdh_shared)).  Both are prepared into c->k_enc +
 * c->session_id (sid_len) by do_kex / do_kex_hybrid. */
static void ssh_kdf_one(ssh_conn_t *c, char label, uint8_t *out, uint32_t outlen) {
    uint8_t lb = (uint8_t)label;
    uint32_t hlen = c->kex_sha512 ? 64 : 32;
    uint32_t got = 0;
    while (got < outlen) {
        uint8_t d[64];
        if (c->kex_sha512) {
            br_sha512_context sh; br_sha512_init(&sh);
            br_sha512_update(&sh, c->k_enc, c->k_enc_len);
            br_sha512_update(&sh, c->session_id, c->sid_len);          /* H */
            if (got == 0) { br_sha512_update(&sh, &lb, 1); br_sha512_update(&sh, c->session_id, c->sid_len); }
            else br_sha512_update(&sh, out, got);                      /* K1..Kn (RFC 4253 §7.2 extend) */
            br_sha512_out(&sh, d);
        } else {
            br_sha256_context sh; br_sha256_init(&sh);
            br_sha256_update(&sh, c->k_enc, c->k_enc_len);
            br_sha256_update(&sh, c->session_id, c->sid_len);
            if (got == 0) { br_sha256_update(&sh, &lb, 1); br_sha256_update(&sh, c->session_id, c->sid_len); }
            else br_sha256_update(&sh, out, got);
            br_sha256_out(&sh, d);
        }
        uint32_t take = (outlen - got < hlen) ? (outlen - got) : hlen;
        memcpy(out + got, d, take);
        got += take;
    }
}

static void ssh_kdf(ssh_conn_t *c) {
    if (c->cipher_gcm) {
        /* aes-gcm@openssh.com · IV_c2s/IV_s2c (A/B, 12B) + Key_c2s/Key_s2c (C/D,
         * gcm_keylen).  No E/F MAC keys — the 16-byte GCM tag is the integrity. */
        uint8_t kc[32], ks[32];
        ssh_kdf_one(c, 'A', c->giv_in,  12);
        ssh_kdf_one(c, 'B', c->giv_out, 12);
        ssh_kdf_one(c, 'C', kc, c->gcm_keylen);
        ssh_kdf_one(c, 'D', ks, c->gcm_keylen);
        br_aes_ct64_ctr_init(&c->gcm_bc_in,  kc, c->gcm_keylen);
        br_aes_ct64_ctr_init(&c->gcm_bc_out, ks, c->gcm_keylen);
        br_gcm_init(&c->gcm_in,  &c->gcm_bc_in.vtable,  &br_ghash_ctmul);
        br_gcm_init(&c->gcm_out, &c->gcm_bc_out.vtable, &br_ghash_ctmul);
        return;
    }
    if (c->cipher_chacha) {
        /* chacha20-poly1305@openssh.com · 512 bits per direction (K_2 || K_1),
         * its nonce derives from the seqnum so no IV; no separate MAC. */
        ssh_kdf_one(c, 'C', c->cc20_c2s, 64);
        ssh_kdf_one(c, 'D', c->cc20_s2c, 64);
        return;
    }
    uint8_t iv[16], enc_c2s[16], enc_s2c[16];
    ssh_kdf_one(c, 'A', iv, 16);      memcpy(c->iv_in,  iv, 12); c->cc_in  = be32(iv + 12);
    ssh_kdf_one(c, 'B', iv, 16);      memcpy(c->iv_out, iv, 12); c->cc_out = be32(iv + 12);
    ssh_kdf_one(c, 'C', enc_c2s, 16); br_aes_ct64_ctr_init(&c->cin,  enc_c2s, 16);
    ssh_kdf_one(c, 'D', enc_s2c, 16); br_aes_ct64_ctr_init(&c->cout, enc_s2c, 16);
    ssh_kdf_one(c, 'E', c->mac_in, 32);
    ssh_kdf_one(c, 'F', c->mac_out, 32);
}

/* Emit our ID line + the server KEXINIT; capture I_S into c->is (pre-frame). */
static uint32_t emit_id_kexinit(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint32_t off = 0;
    uint32_t idl = (uint32_t)(sizeof SSH_ID - 1);   /* 21, includes CRLF */
    if (idl > outmax) { ssh_abort(c, "server ID line (21B) will not fit out"); return 0; }
    memcpy(out, SSH_ID, idl); off = idl;

    /* Build the KEXINIT payload (msg 20 .. reserved) into c->is = I_S. */
    uint8_t cookie[16]; tls_rng_fill(cookie, 16);
    uint32_t p = 0, cap = sizeof c->is;
    p = ssh_put_byte (c->is, p, cap, SSH_MSG_KEXINIT);
    p = ssh_put_bytes(c->is, p, cap, cookie, 16);
    /* EXACT OpenSSH 9.7 (Alpine 3.20) lists → HASSHServer e42184b06d45385a906f0803d04c83da.
     * kex/enc/mac/comp are the HASSH inputs (must match byte-for-byte); server_host_key
     * is NOT a HASSH input, so we advertise only what we can actually sign (rsa-sha2-*). */
    p = ssh_put_cstr (c->is, p, cap, "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com");  /* kex_algorithms */
    p = ssh_put_cstr (c->is, p, cap, "rsa-sha2-512,rsa-sha2-256");   /* server_host_key (not in HASSH) */
    p = ssh_put_cstr (c->is, p, cap, "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com");   /* encryption_c2s */
    p = ssh_put_cstr (c->is, p, cap, "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com");   /* encryption_s2c */
    p = ssh_put_cstr (c->is, p, cap, "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1");   /* mac_c2s */
    p = ssh_put_cstr (c->is, p, cap, "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1");   /* mac_s2c */
    p = ssh_put_cstr (c->is, p, cap, "none,zlib@openssh.com");   /* compression_c2s */
    p = ssh_put_cstr (c->is, p, cap, "none,zlib@openssh.com");   /* compression_s2c */
    p = ssh_put_cstr (c->is, p, cap, "");                    /* languages_c2s         */
    p = ssh_put_cstr (c->is, p, cap, "");                    /* languages_s2c         */
    p = ssh_put_byte (c->is, p, cap, 0);                     /* first_kex_packet_follows */
    p = ssh_put_u32  (c->is, p, cap, 0);                     /* reserved              */
    if (p == SSH_WIRE_ERR) { ssh_abort(c, "server KEXINIT > I_S cap (1280B)"); return off; }
    c->is_len = p;

    uint32_t n = ssh_emit(c, out + off, outmax - off, c->is, p);  /* seq_out = 0 (cleartext) */
    if (!n) { ssh_abort(c, "emit server KEXINIT: out buf full"); return off; }
    off += n;
    c->phase = SSH_PHASE_IDSENT;
    return off;
}

/* curve25519 KEX → KEX_ECDH_REPLY + NEWKEYS. Returns bytes written to out. */
static uint32_t do_kex(ssh_conn_t *c, const uint8_t *qc, uint8_t *out, uint32_t outmax) {
    /* 1. ephemeral X25519 (no byte-swap; BearSSL c25519 wire form == SSH). */
    tls_rng_fill(c->scalar, 32);
    (void)br_ec_c25519_m31.mulgen(c->qs, c->scalar, 32, BR_EC_curve25519);  /* Q_S */
    uint8_t k[32]; memcpy(k, qc, 32);
    uint32_t ok = br_ec_c25519_m31.mul(k, 32, c->scalar, 32, BR_EC_curve25519);
    uint8_t z = 0; for (int i = 0; i < 32; ++i) z |= k[i];
    if (!ok || z == 0) { ssh_abort(c, "x25519 mul failed or K all-zero"); return 0; }   /* all-zero K is the mandatory guard */
    memcpy(c->k_raw, k, 32);                            /* shared secret for the §7.2 KDF (post-guard) */

    /* 2. host-key blob K_S = string"ssh-rsa" || mpint e || mpint n (one buffer, hashed AND sent). */
    uint8_t ks[320]; uint32_t kso = 0;
    kso = ssh_put_cstr (ks, kso, sizeof ks, "ssh-rsa");
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_E, (uint32_t)sizeof TA0_RSA_E);
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_N, (uint32_t)sizeof TA0_RSA_N);
    if (kso == SSH_WIRE_ERR) { ssh_abort(c, "K_S host-key blob > ks (320B)"); return 0; }

    /* 3. exchange hash H = SHA256(str V_C, str V_S, str I_C, str I_S, str K_S, str Q_C, str Q_S, mpint K). */
    static uint8_t hb[8192];   /* static: avoid a large stack frame */
    uint32_t ho = 0;
    ho = ssh_put_string(hb, ho, sizeof hb, c->vc, c->vc_len);
    ho = ssh_put_string(hb, ho, sizeof hb, (const uint8_t *)SSH_VS, (uint32_t)(sizeof SSH_VS - 1));
    ho = ssh_put_string(hb, ho, sizeof hb, c->ic, c->ic_len);
    ho = ssh_put_string(hb, ho, sizeof hb, c->is, c->is_len);
    ho = ssh_put_string(hb, ho, sizeof hb, ks, kso);
    ho = ssh_put_string(hb, ho, sizeof hb, qc, 32);
    ho = ssh_put_string(hb, ho, sizeof hb, c->qs, 32);
    ho = ssh_put_mpint (hb, ho, sizeof hb, k, 32);
    if (ho == SSH_WIRE_ERR) { ssh_abort(c, "exchange hash H > hb (8192B)"); return 0; }
    uint8_t H[32];
    br_sha256_context sh; br_sha256_init(&sh); br_sha256_update(&sh, hb, ho); br_sha256_out(&sh, H);
    memcpy(c->session_id, H, 32);   /* session_id = the exchange hash H (KDF input) */
    /* KDF generalisation · curve25519-sha256: SHA-256, K = mpint(shared). */
    c->kex_sha512 = 0; c->sid_len = 32;
    c->k_enc_len = ssh_put_mpint(c->k_enc, 0, sizeof c->k_enc, c->k_raw, 32);
    if (c->k_enc_len == SSH_WIRE_ERR) { ssh_abort(c, "mpint(K) > k_enc (80B)"); return 0; }

    /* 4. host-key signature over H with the negotiated rsa-sha2-512/256. */
    uint8_t sb[320];
    uint32_t sbo = sign_exchange_hash(c, H, 32, sb, sizeof sb);
    if (c->aborted || sbo == SSH_WIRE_ERR) { ssh_abort(c, "host-key sig blob > sb (320B)"); return 0; }

    /* 5. KEX_ECDH_REPLY = byte 31 || string K_S || string Q_S || string sig_blob. */
    uint8_t rep[800]; uint32_t ro = 0;
    ro = ssh_put_byte  (rep, ro, sizeof rep, SSH_MSG_KEX_ECDH_REPLY);
    ro = ssh_put_string(rep, ro, sizeof rep, ks, kso);
    ro = ssh_put_string(rep, ro, sizeof rep, c->qs, 32);
    ro = ssh_put_string(rep, ro, sizeof rep, sb, sbo);
    if (ro == SSH_WIRE_ERR) { ssh_abort(c, "KEX_ECDH_REPLY > rep (800B)"); return 0; }

    uint32_t off = 0, n;
    n = ssh_emit(c, out + off, outmax - off, rep, ro);     /* seq_out = 1 (cleartext) */
    if (!n) { ssh_abort(c, "emit KEX_ECDH_REPLY: out buf full"); return off; } off += n;
    uint8_t nk = SSH_MSG_NEWKEYS;
    n = ssh_emit(c, out + off, outmax - off, &nk, 1);      /* seq_out = 2 (cleartext) */
    if (!n) { ssh_abort(c, "emit NEWKEYS: out buf full"); return off; } off += n;

    /* Our NEWKEYS is sent in clear; everything we send AFTER it is encrypted. */
    ssh_kdf(c);
    c->send_enc = 1;
    if (c->strict_kex) c->seq_out = 0;   /* strict-KEX (anti-Terrapin) · reset send seqnum after NEWKEYS */
    c->phase = SSH_PHASE_KEXED;
    printf("[synth-srv] inbound SSH KEX complete · conn=%u\n", (unsigned)c->conn_id);
    return off;
}

/* sntrup761x25519-sha512@openssh.com hybrid KEX (the OpenSSH 9.7 default · the
 * SSH analog of the TLS hybrid).  Q_C = sntrup_pub(1158) || x25519_pub(32) [1190].
 * Server: sntrup_enc → (ciphertext 1039, kem_key 32); X25519 → ecdh_shared 32;
 * K = string( SHA512(kem_key || ecdh_shared) ); Q_S = ciphertext || server_x25519
 * [1071]; H = SHA512(V_C,V_S,I_C,I_S,K_S,Q_C,Q_S,K).  Phase B keeps the existing
 * rsa-sha2-256 host-key sig + aes128-ctr/hmac-sha2-256 (forced in the gate). */
static uint32_t do_kex_hybrid(ssh_conn_t *c, const uint8_t *qc, uint8_t *out, uint32_t outmax) {
    const uint8_t *sntrup_pub = qc;                                  /* 1158 */
    const uint8_t *client_c25519 = qc + crypto_kem_sntrup761_PUBLICKEYBYTES; /* 32 */

    /* 1. sntrup761 encapsulate against the client's KEM pubkey + X25519. */
    static uint8_t ct[crypto_kem_sntrup761_CIPHERTEXTBYTES];   /* 1039 (static · large) */
    uint8_t kem_key[crypto_kem_sntrup761_BYTES];               /* 32 */
    crypto_kem_sntrup761_enc(ct, kem_key, sntrup_pub);

    tls_rng_fill(c->scalar, 32);
    (void)br_ec_c25519_m31.mulgen(c->qs, c->scalar, 32, BR_EC_curve25519);   /* server X25519 pub */
    uint8_t ecdh[32]; memcpy(ecdh, client_c25519, 32);
    uint32_t ok = br_ec_c25519_m31.mul(ecdh, 32, c->scalar, 32, BR_EC_curve25519);
    uint8_t z = 0; for (int i = 0; i < 32; ++i) z |= ecdh[i];
    if (!ok || z == 0) { ssh_abort(c, "hybrid: x25519 fail or shared all-0"); return 0; }                          /* all-zero ecdh guard */

    /* 2. shared secret K = string( SHA512(kem_key || ecdh_shared) ). */
    uint8_t cat[64]; memcpy(cat, kem_key, 32); memcpy(cat + 32, ecdh, 32);
    uint8_t hk[64];
    { br_sha512_context s; br_sha512_init(&s); br_sha512_update(&s, cat, 64); br_sha512_out(&s, hk); }
    c->k_enc_len = ssh_put_string(c->k_enc, 0, sizeof c->k_enc, hk, 64);      /* uint32(64)||hash = 68B */
    if (c->k_enc_len == SSH_WIRE_ERR) { ssh_abort(c, "hybrid: string(K) > k_enc (80B)"); return 0; }

    /* 3. host-key blob K_S (same RSA-2048 key as curve25519 path). */
    uint8_t ks[320]; uint32_t kso = 0;
    kso = ssh_put_cstr (ks, kso, sizeof ks, "ssh-rsa");
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_E, (uint32_t)sizeof TA0_RSA_E);
    kso = ssh_put_mpint(ks, kso, sizeof ks, TA0_RSA_N, (uint32_t)sizeof TA0_RSA_N);
    if (kso == SSH_WIRE_ERR) { ssh_abort(c, "hybrid: K_S blob > ks (320B)"); return 0; }

    /* 4. Q_S = ciphertext(1039) || server X25519 pub(32) = 1071. */
    static uint8_t qs_blob[crypto_kem_sntrup761_CIPHERTEXTBYTES + 32];
    memcpy(qs_blob, ct, crypto_kem_sntrup761_CIPHERTEXTBYTES);
    memcpy(qs_blob + crypto_kem_sntrup761_CIPHERTEXTBYTES, c->qs, 32);
    const uint32_t qc_len = crypto_kem_sntrup761_PUBLICKEYBYTES + 32;   /* 1190 */
    const uint32_t qs_len = crypto_kem_sntrup761_CIPHERTEXTBYTES + 32;  /* 1071 */

    /* 5. H = SHA512( str V_C, V_S, I_C, I_S, K_S, Q_C, Q_S, <K already string-encoded> ). */
    static uint8_t hb[8192];
    uint32_t ho = 0;
    ho = ssh_put_string(hb, ho, sizeof hb, c->vc, c->vc_len);
    ho = ssh_put_string(hb, ho, sizeof hb, (const uint8_t *)SSH_VS, (uint32_t)(sizeof SSH_VS - 1));
    ho = ssh_put_string(hb, ho, sizeof hb, c->ic, c->ic_len);
    ho = ssh_put_string(hb, ho, sizeof hb, c->is, c->is_len);
    ho = ssh_put_string(hb, ho, sizeof hb, ks, kso);
    ho = ssh_put_string(hb, ho, sizeof hb, qc, qc_len);
    ho = ssh_put_string(hb, ho, sizeof hb, qs_blob, qs_len);
    ho = ssh_put_bytes (hb, ho, sizeof hb, c->k_enc, c->k_enc_len);   /* K is already string(hash) */
    if (ho == SSH_WIRE_ERR) { ssh_abort(c, "hybrid: exchange hash H > hb (8192B)"); return 0; }
    uint8_t H[64];
    { br_sha512_context s; br_sha512_init(&s); br_sha512_update(&s, hb, ho); br_sha512_out(&s, H); }
    memcpy(c->session_id, H, 64);
    c->kex_sha512 = 1; c->sid_len = 64;

    /* 6. host-key signature over the 64B H with the negotiated rsa-sha2-512/256. */
    uint8_t sb[320];
    uint32_t sbo = sign_exchange_hash(c, H, 64, sb, sizeof sb);
    if (c->aborted || sbo == SSH_WIRE_ERR) { ssh_abort(c, "hybrid: host-key sig blob > sb (320B)"); return 0; }

    /* 7. KEX_ECDH_REPLY = 31 || string K_S(~283) || string Q_S(1075) || string sig(~283). */
    static uint8_t rep[2048];
    uint32_t ro = 0;
    ro = ssh_put_byte  (rep, ro, sizeof rep, SSH_MSG_KEX_ECDH_REPLY);
    ro = ssh_put_string(rep, ro, sizeof rep, ks, kso);
    ro = ssh_put_string(rep, ro, sizeof rep, qs_blob, qs_len);
    ro = ssh_put_string(rep, ro, sizeof rep, sb, sbo);
    if (ro == SSH_WIRE_ERR) { ssh_abort(c, "hybrid: KEX_ECDH_REPLY > rep (2048B)"); return 0; }

    uint32_t off = 0, n;
    n = ssh_emit(c, out + off, outmax - off, rep, ro);
    if (!n) { ssh_abort(c, "hybrid: emit REPLY: out buf full"); return off; } off += n;
    uint8_t nk = SSH_MSG_NEWKEYS;
    n = ssh_emit(c, out + off, outmax - off, &nk, 1);
    if (!n) { ssh_abort(c, "hybrid: emit NEWKEYS: out buf full"); return off; } off += n;

    ssh_kdf(c);
    c->send_enc = 1;
    if (c->strict_kex) c->seq_out = 0;   /* strict-KEX (anti-Terrapin) · reset send seqnum after NEWKEYS */
    c->phase = SSH_PHASE_KEXED;
    printf("[synth-srv] inbound SSH hybrid-KEX (sntrup761x25519) complete · conn=%u\n", (unsigned)c->conn_id);
    return off;
}

/* Pull the next complete binary packet from c->rx into c->pl (decrypting +
 * MAC-verifying when recv_enc). Returns 1 if a packet is ready (rx advanced,
 * seq_in++), 0 if more bytes are needed; sets c->aborted on a protocol error. */
static int ssh_next_packet(ssh_conn_t *c) {
    if (!c->recv_enc) {
        if (c->rxlen < 4) return 0;
        uint32_t pktlen = be32(c->rx);
        if (pktlen < 2 || pktlen > (uint32_t)(SSH_RX_MAX - 4)) { ssh_abort(c, "cleartext pktlen <2 or >SSH_RX_MAX-4"); return 0; }
        uint32_t total = 4 + pktlen;
        if (c->rxlen < total) return 0;
        uint8_t padlen = c->rx[4];
        if ((uint32_t)padlen + 1 > pktlen) { ssh_abort(c, "cleartext padlen+1 > pktlen"); return 0; }
        uint32_t pl = pktlen - padlen - 1;
        if (pl > SSH_PL_MAX) { ssh_abort(c, "cleartext payload > SSH_PL_MAX (2560)"); return 0; }
        memcpy(c->pl, c->rx + 5, pl); c->pllen = pl;
        memmove(c->rx, c->rx + total, c->rxlen - total); c->rxlen -= total;
        c->seq_in++;
        return 1;
    }
    if (c->cipher_gcm) {
        uint32_t pl = 0;
        int64_t consumed = gcm_open(&c->gcm_in, c->giv_in, c->rx, c->rxlen, c->pl, SSH_PL_MAX, &pl);
        if (consumed == 0) return 0;                       /* need more bytes */
        if (consumed < 0) { ssh_abort(c, "aes-gcm open failed (len/tag/pad)"); return 0; }    /* bad length / GCM tag mismatch */
        c->pllen = pl;
        memmove(c->rx, c->rx + consumed, c->rxlen - (uint32_t)consumed); c->rxlen -= (uint32_t)consumed;
        c->seq_in++;
        return 1;
    }
    if (c->cipher_chacha) {
        uint32_t pl = 0;
        int64_t consumed = cc20_open(c->cc20_c2s, c->seq_in, c->rx, c->rxlen, c->pl, SSH_PL_MAX, &pl);
        if (consumed == 0) return 0;                       /* need more bytes */
        if (consumed < 0) { ssh_abort(c, "poly1305 open failed (len/tag/pad)"); return 0; }    /* bad length / Poly1305 auth fail */
        c->pllen = pl;
        memmove(c->rx, c->rx + consumed, c->rxlen - (uint32_t)consumed); c->rxlen -= (uint32_t)consumed;
        c->seq_in++;
        return 1;
    }
    /* encrypted: peek packet_length from a decrypted CLONE of the first block
     * (do NOT advance cc_in), then one contiguous decrypt of the whole packet. */
    if (c->rxlen < 16) return 0;
    uint8_t blk[16]; memcpy(blk, c->rx, 16);
    uint32_t cc_clone = c->cc_in;
    (void)br_aes_ct64_ctr_run(&c->cin, c->iv_in, cc_clone, blk, 16);
    uint32_t pktlen = be32(blk);
    if (pktlen < 12 || pktlen > (uint32_t)(SSH_RX_MAX - 4 - 32) || ((4 + pktlen) & 15)) {
        ssh_abort(c, "aes-ctr pktlen bad or not 16B-aligned"); return 0;
    }
    uint32_t total = 4 + pktlen;
    if (c->rxlen < total + 32) return 0;             /* full packet + MAC not buffered yet */
    uint32_t cc_saved = c->cc_in;                    /* advance the cipher counter only on MAC success */
    c->cc_in = br_aes_ct64_ctr_run(&c->cin, c->iv_in, c->cc_in, c->rx, total);
    uint8_t seqb[4] = { (uint8_t)(c->seq_in>>24),(uint8_t)(c->seq_in>>16),
                        (uint8_t)(c->seq_in>>8),(uint8_t)c->seq_in };
    br_hmac_key_context kc; br_hmac_key_init(&kc, &br_sha256_vtable, c->mac_in, 32);
    br_hmac_context hc;     br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, seqb, 4); br_hmac_update(&hc, c->rx, total);
    uint8_t mac[32]; br_hmac_out(&hc, mac);
    if (memcmp(mac, c->rx + total, 32) != 0) { c->cc_in = cc_saved; ssh_abort(c, "hmac-sha2-256 mismatch on input"); return 0; }  /* Corrupted MAC → keep cipher state clean */
    uint8_t padlen = c->rx[4];
    if ((uint32_t)padlen + 1 > pktlen) { ssh_abort(c, "aes-ctr padlen+1 > pktlen"); return 0; }
    uint32_t pl = pktlen - padlen - 1;
    if (pl > SSH_PL_MAX) { ssh_abort(c, "aes-ctr payload > SSH_PL_MAX (2560)"); return 0; }
    memcpy(c->pl, c->rx + 5, pl); c->pllen = pl;
    memmove(c->rx, c->rx + total + 32, c->rxlen - (total + 32)); c->rxlen -= (total + 32);
    c->seq_in++;
    return 1;
}

/* USERAUTH_FAILURE = byte 51 || name-list "password" || boolean 0 (always fail). */
static uint32_t emit_userauth_failure(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint8_t pl[32]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_USERAUTH_FAILURE);
    p = ssh_put_cstr(pl, p, sizeof pl, "password");
    p = ssh_put_byte(pl, p, sizeof pl, 0);
    if (p == SSH_WIRE_ERR) { ssh_abort(c, "USERAUTH_FAILURE build > pl (32B)"); return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}

/* Does this credential open the box?  The persona is a host with a weak root
 * password, so its own dictionary entry works and everything else does not --
 * see ssh_weakcreds.h for why rejecting matters more than accepting.  Both
 * fields come off the wire, so compare by explicit length and never walk them
 * as C strings. */
static uint32_t cstr_len(const char *t) { uint32_t n = 0; while (t[n]) n++; return n; }

static int creds_accept(const uint8_t *user, uint32_t ulen,
                        const uint8_t *pw, uint32_t pwlen) {
    static const struct { const char *u, *p; } tbl[] = { SOTOS_SSH_WEAK_CREDS };
    if (!user || !pw) return 0;
    for (unsigned i = 0; i < sizeof tbl / sizeof tbl[0]; ++i) {
        uint32_t ul = cstr_len(tbl[i].u), pl = cstr_len(tbl[i].p);
        if (ul == ulen && pl == pwlen &&
            memcmp(user, tbl[i].u, ul) == 0 && memcmp(pw, tbl[i].p, pl) == 0)
            return 1;
    }
    return 0;
}

/* DISCONNECT = byte 1 || uint32 reason || string description || string language.
 * Reason 14 is NO_MORE_AUTH_METHODS_AVAILABLE, what OpenSSH sends when
 * MaxAuthTries runs out; a box that lets you guess forever is its own tell. */
static uint32_t emit_disconnect(ssh_conn_t *c, uint8_t *out, uint32_t outmax,
                                uint32_t reason, const char *desc) {
    uint8_t pl[128]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_DISCONNECT);
    p = ssh_put_u32 (pl, p, sizeof pl, reason);
    p = ssh_put_cstr(pl, p, sizeof pl, desc);
    p = ssh_put_cstr(pl, p, sizeof pl, "");
    if (p == SSH_WIRE_ERR) { ssh_abort(c, "DISCONNECT build > pl (128B)"); return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}

/* Emit a DISCONNECT this connection parked, if it parked one.
 *
 * The 48 abort sites cannot emit: ssh_abort_at has no output buffer, and several
 * of its callers sit in functions that never had one. But every one of them
 * hangs off ssh_respond's call tree, so a single flush point downstream is both
 * possible and sufficient.
 *
 * WHEN IT CAN SPEAK. After NEWKEYS the message must be encrypted, and ssh_emit
 * does that -- which is right when our SEND crypto is intact and the failure is
 * on the receive side (a MAC error on an inbound packet is exactly when a real
 * sshd sends an encrypted DISCONNECT). It is wrong when the send direction
 * itself is broken, because the peer would get bytes it cannot authenticate:
 * worse than silence. Those sites keep reason 0 and stay quiet.
 *
 * The abort flag is deliberately NOT cleared. This connection is finished; the
 * flag is what stops it from being spoken to again, and disc_pending is cleared
 * on its own so a repeat call cannot emit twice. */
static uint32_t ssh_flush_disconnect(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    if (!c || !c->disc_pending) return 0;
    c->disc_pending = 0;
    if (outmax < 64) return 0;              /* no room · the close still happens */
    /* emit_disconnect can itself abort on a build error; aborted is already set,
     * so that is a no-op beyond the console line. */
    return emit_disconnect(c, out, outmax, c->disc_reason,
                           c->disc_desc ? c->disc_desc : "");
}

/* USERAUTH_SUCCESS = byte 52 (no fields). */
static uint32_t emit_userauth_success(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint8_t pl[4]; uint32_t p = 0;
    p = ssh_put_byte(pl, p, sizeof pl, SSH_MSG_USERAUTH_SUCCESS);
    if (p == SSH_WIRE_ERR) { ssh_abort(c, "USERAUTH_SUCCESS build > pl (4B)"); return 0; }
    return ssh_emit(c, out, outmax, pl, p);
}

/* Drain c->rx: client ID line, then each complete binary packet (decrypted
 * after NEWKEYS). Returns bytes written to out. */
static uint32_t consume(ssh_conn_t *c, uint8_t *out, uint32_t outmax) {
    uint32_t off = 0;

    /* (1) client ID line: first '\n'-terminated line beginning "SSH-". */
    while (!c->id_done && c->rxlen > 0) {
        uint32_t nl = 0; int found = 0;
        for (; nl < c->rxlen; ++nl) if (c->rx[nl] == '\n') { found = 1; break; }
        if (!found) { if (c->rxlen >= SSH_VC_MAX) { ssh_abort(c, "no LF in 256B while awaiting ID line"); } return off; }  /* wait / overflow */
        uint32_t linelen = nl;                       /* bytes before '\n' */
        if (linelen > 0 && c->rx[linelen - 1] == '\r') linelen--;  /* strip CR */
        if (linelen >= 4 && memcmp(c->rx, "SSH-", 4) == 0) {
            if (linelen >= SSH_VC_MAX) { ssh_abort(c, "client ID line >= SSH_VC_MAX (256)"); return off; }  /* over-long ID → never hash a truncated V_C */
            memcpy(c->vc, c->rx, linelen); c->vc_len = linelen; c->id_done = 1;
        }
        /* shift the line (incl '\n') out of rx; non-SSH preamble lines are skipped */
        uint32_t adv = nl + 1;
        memmove(c->rx, c->rx + adv, c->rxlen - adv); c->rxlen -= adv;
    }
    if (!c->id_done) return off;

    /* (2) binary packets — ssh_next_packet re-checks recv_enc each iteration, so a
     * coalesced NEWKEYS(cleartext)+SERVICE_REQUEST(encrypted) both drain in one pass. */
    while (ssh_next_packet(c) == 1) {
        uint8_t msg = c->pllen >= 1 ? c->pl[0] : 0;
        if (msg == SSH_MSG_KEXINIT) {
            /* Only the client's initial KEXINIT (during our IDSENT phase) is valid;
             * a later one is an unsupported rekey / a flood that would overwrite I_C. */
            if (c->phase > SSH_PHASE_IDSENT) { ssh_abort(c, "KEXINIT after KEX started (no rekey)"); return off; }
            if (c->pllen > SSH_IC_MAX) { ssh_abort(c, "client KEXINIT > SSH_IC_MAX (2560)"); return off; }  /* never hash a truncated I_C */
            memcpy(c->ic, c->pl, c->pllen); c->ic_len = c->pllen;
            fp_hassh(c);    /* la huella de la implementacion del cliente, de sus algoritmos */
            negotiate(c);   /* cipher + host-key sig + strict-KEX, before the KDF */
        } else if (msg == SSH_MSG_KEX_ECDH_INIT) {
            if (c->phase >= SSH_PHASE_KEXED) { ssh_abort(c, "KEX_ECDH_INIT after KEX (no rekey)"); return off; }  /* no rekey / RSA-amp flood */
            /* The Q_C string length disambiguates the negotiated KEX (the client
             * sends Q_C for whatever it negotiated): 32 = curve25519-sha256,
             * 1190 = sntrup761x25519-sha512 (sntrup_pub 1158 || x25519 32). */
            uint32_t qcl = c->pllen >= 1 + 4 ? be32(c->pl + 1) : 0;
            const uint32_t hyb = crypto_kem_sntrup761_PUBLICKEYBYTES + 32;   /* 1190 */
                    if (qcl == 32 && c->pllen >= 1 + 4 + 32) {
                off += do_kex(c, c->pl + 5, out + off, outmax - off);
            } else if (qcl == hyb && c->pllen >= 1 + 4 + hyb) {
                off += do_kex_hybrid(c, c->pl + 5, out + off, outmax - off);
            } else { ssh_abort(c, "ECDH_INIT Q_C bad len or truncated"); }
        } else if (msg == SSH_MSG_NEWKEYS) {
            c->recv_enc = 1;                          /* the NEXT packet from the client is encrypted */
            if (c->strict_kex) c->seq_in = 0;         /* strict-KEX · reset recv seqnum after NEWKEYS */
        } else if (msg == SSH_MSG_SERVICE_REQUEST && c->recv_enc) {
            /* (must be encrypted — a pre-NEWKEYS SERVICE_REQUEST is a protocol violation)
             * byte 5 || string service-name → SERVICE_ACCEPT echoing the name. */
            uint32_t snlen = c->pllen >= 5 ? be32(c->pl + 1) : 0;
            if (snlen > 40 || (uint32_t)5 + snlen > c->pllen) snlen = 0;
            uint8_t rep[64]; uint32_t r = 0;
            r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_SERVICE_ACCEPT);
            r = ssh_put_string(rep, r, sizeof rep, c->pl + 5, snlen);
            if (r != SSH_WIRE_ERR) {
                uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { ssh_abort(c, "emit SERVICE_ACCEPT: out buf full"); return off; } off += n;
            }
        } else if (msg == SSH_MSG_USERAUTH_REQUEST && c->recv_enc) {
            if (c->phase != SSH_PHASE_AUTH) {
                c->phase = SSH_PHASE_AUTH;
                printf("[synth-srv] inbound SSH userauth · conn=%u\n", (unsigned)c->conn_id);
            }
            /* byte 50 || string user || string service || string method [|| bool || string pw].
             * All reads via the bounded helpers (wrap-safe). */
            uint32_t q = 1;
            const uint8_t *user = NULL, *method = NULL, *pw = NULL;
            uint32_t ulen = 0, svlen = 0, mlen = 0, pwlen = 0; uint8_t pwbool = 0;
            const uint8_t *svc = NULL;
            int is_password = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &user, &ulen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &svc, &svlen) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &method, &mlen) == 0) {
                is_password = (mlen == 8 && memcmp(method, "password", 8) == 0);
                /* honeypot credential capture: bounded user + (password only) cleartext pw. */
                if (is_password &&
                    ssh_rd_byte(c->pl, c->pllen, &q, &pwbool) == 0 &&
                    ssh_rd_str (c->pl, c->pllen, &q, &pw, &pwlen) == 0) {
                    int ul = ulen > 64 ? 64 : (int)ulen;
                    int pl_ = pwlen > 64 ? 64 : (int)pwlen;
                    printf("[synth-srv] SSH cred conn=%u user=%.*s pass=%.*s\n",
                           (unsigned)c->conn_id, ul, user, pl_, pw);
                }
            }
            /* The CREDENTIAL decides, not the attempt count.  Accepting the
             * third password whatever it was answered "is this a honeypot?"
             * for the attacker -- three wrong guesses then welcome, always on
             * the third.  Accepting the first would answer it faster.  A weak
             * box takes the dictionary hit and refuses the rest. */
            if (is_password && creds_accept(user, ulen, pw, pwlen)) {
                printf("[synth-srv] SSH auth ACCEPT conn=%u (weak-credential hit)\n",
                       (unsigned)c->conn_id);
                off += emit_userauth_success(c, out + off, outmax - off);
            } else if (is_password && ++c->auth_fails >= SOTOS_SSH_MAX_AUTH_TRIES) {
                printf("[synth-srv] SSH auth EXHAUSTED conn=%u after %u tries\n",
                       (unsigned)c->conn_id, (unsigned)c->auth_fails);
                off += emit_disconnect(c, out + off, outmax - off, 14,
                                       "Too many authentication failures");
                ssh_abort(c, "MaxAuthTries exhausted, not a fault");
            } else {
                off += emit_userauth_failure(c, out + off, outmax - off);
            }
        } else if (msg == SSH_MSG_GLOBAL_REQUEST && c->recv_enc) {
            /* byte 80 || string request-name || bool want_reply [|| ...] · we want no globals. */
            uint32_t q = 1; const uint8_t *rn; uint32_t rnlen; uint8_t want = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &rn, &rnlen) == 0)
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
            if (want) {
                uint8_t rep[4]; uint32_t r = ssh_put_byte(rep, 0, sizeof rep, SSH_MSG_REQUEST_FAILURE);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { ssh_abort(c, "emit REQUEST_FAILURE: out buf full"); return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_OPEN && c->recv_enc) {
            /* byte 90 || string chan-type || u32 sender-chan || u32 init-window || u32 max-pkt */
            uint32_t q = 1; const uint8_t *ct; uint32_t ctlen, sender = 0, win = 0;
            if (ssh_rd_str(c->pl, c->pllen, &q, &ct, &ctlen) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &sender) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &win) == 0) {
                c->peer_chan = sender; c->peer_window = win;
                c->our_window_left = SSH_OUR_WINDOW;
                /* CONFIRMATION: recipient=peer, sender=0, our window 2 MiB (OpenSSH's CHAN_SES_WINDOW_DEFAULT), max packet 32 KiB */
                uint8_t rep[20]; uint32_t r = 0;
                r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_OPEN_CONFIRM);
                r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                r = ssh_put_u32 (rep, r, sizeof rep, 0);
                r = ssh_put_u32 (rep, r, sizeof rep, SSH_OUR_WINDOW);
                r = ssh_put_u32 (rep, r, sizeof rep, 0x00008000);
                if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                    if (!n) { ssh_abort(c, "emit CHANNEL_OPEN_CONFIRM: out buf full"); return off; } off += n; }
            }
        } else if (msg == SSH_MSG_CHANNEL_REQUEST && c->recv_enc) {
            /* byte 98 || u32 recipient || string req-type || bool want_reply [|| type-specific] */
            uint32_t q = 1, recip = 0; const uint8_t *rtype; uint32_t rtlen; uint8_t want = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &rtype, &rtlen) == 0) {
                (void)ssh_rd_byte(c->pl, c->pllen, &q, &want);
                /* Task B2 · pty-req / window-change carry the terminal size in the
                 * type-specific payload that begins at pl[q] (after recipient,
                 * req-type string, want_reply bool).  q<=pllen is guaranteed by the
                 * bounded readers above, so pl+q / (pllen-q) is an in-bounds view.
                 * Decode (B1 decoders are bounds-safe) and, on success, forward the
                 * dims to orch (where the per-session lucas_state lives) as a
                 * SHELL_WINCH control frame on in_p2c — same conn-routing the
                 * SHELL_START/KILL control frames use (by c->conn_id). */
                if (rtlen == 7 && memcmp(rtype, "pty-req", 7) == 0) {
                    /* el TERM del pty-req: `string TERM` es lo primero despues de want_reply */
                    uint32_t qt = q; const uint8_t *tv = NULL; uint32_t tl = 0;
                    c->fp_flags |= SSH_FP_F_PTY;
                    if (ssh_rd_str(c->pl, c->pllen, &qt, &tv, &tl) == 0) {
                        uint32_t k = tl < sizeof c->fp_term - 1 ? tl : (uint32_t)sizeof c->fp_term - 1;
                        for (uint32_t i = 0; i < k; ++i) c->fp_term[i] = (tv[i] >= 0x20 && tv[i] < 0x7f) ? (char)tv[i] : '?';
                        c->fp_term[k] = 0;
                    }
                }
                if (rtlen == 13 && memcmp(rtype, "window-change", 13) == 0 && c->fp_winch < 0xFFFF) c->fp_winch++;
                if (g_ssh_shell_rings_ready &&
                    ((rtlen == 7 && memcmp(rtype, "pty-req", 7) == 0) ||
                     (rtlen == 13 && memcmp(rtype, "window-change", 13) == 0))) {
                    const uint8_t *winp = c->pl + q;
                    size_t winlen = (size_t)(c->pllen - q);
                    uint16_t cols = 0, rows = 0;
                    int dec = (rtlen == 7)
                        ? lucas_tty_ptyreq_winsize(winp, winlen, &cols, &rows)
                        : lucas_tty_winch_winsize (winp, winlen, &cols, &rows);
                    if (dec == 0 && cols && rows) {
                        c->fp_cols = cols; c->fp_rows = rows;
                        uint8_t wb[4] = { (uint8_t)(cols >> 8), (uint8_t)(cols & 0xff),
                                          (uint8_t)(rows >> 8), (uint8_t)(rows & 0xff) };
                        bytepipe_push_frame((bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR,
                                            c->conn_id, BYTEPIPE_PORT_SHELL_WINCH, wb, 4);
                        printf("[ssh] winch cols=%u rows=%u\n", cols, rows);
                    }
                }
                int is_shell = (rtlen == 5 && memcmp(rtype, "shell", 5) == 0) ||
                               (rtlen == 4 && memcmp(rtype, "exec", 4) == 0);
                /* exec-mode (`ssh host 'cmd'`): the type-specific payload after want_reply
                 * is `string command`.  Capture it so orch runs it non-interactively
                 * (bash -c) and closes the channel — a real sshd does this, and the recon
                 * eval drives the honey this way.  q already points past want_reply. */
                if (rtlen == 4 && memcmp(rtype, "exec", 4) == 0) {
                    uint32_t qe = q; const uint8_t *xc = NULL; uint32_t xl = 0;
                    int xrc = ssh_rd_str(c->pl, c->pllen, &qe, &xc, &xl);
                    if (xrc != 0 || xl == 0)
                        printf("[synth-srv] EXEC-PARSE-MISS conn=%u rc=%d xl=%u q=%u pllen=%u want=%u\n",
                               (unsigned)c->conn_id, xrc, (unsigned)xl,
                               (unsigned)q, (unsigned)c->pllen, (unsigned)want);
                    if (xrc == 0 && xl > 0) {
                        uint32_t n = xl < (sizeof c->exec_cmd - 1) ? xl : (sizeof c->exec_cmd - 1);
                        memcpy(c->exec_cmd, xc, n); c->exec_cmd[n] = '\0';
                        c->exec_len = (uint16_t)n; c->is_exec = 1;
                    }
                }
                /* Refuse a shell only when every session slot is genuinely serving
                 * (rings up): reply CHANNEL_FAILURE, never signal SHELL_START. */
                if (is_shell && g_ssh_shell_rings_ready && g_ssh_shell_free <= 0) {
                    /* Say it.  The refusal was silent on the console, so the one
                     * question worth asking about the four-slot limit -- what
                     * happens to the fifth visitor -- could not be answered from
                     * a serial log at all.  A capacity limit that leaves no trace
                     * is indistinguishable from a hang. */
                    printf("[synth-srv] SSH shell REFUSED conn=%u · all %u session slots busy\n",
                           (unsigned)c->conn_id, (unsigned)BYTEPIPE_SHELL_SLOTS);
                    if (want) {
                        uint8_t rep[8]; uint32_t r = 0;
                        r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_FAILURE);
                        r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                        if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                            if (!n) { ssh_abort(c, "emit CHANNEL_FAILURE: out buf full"); return off; } off += n; }
                    }
                    if (c->aborted) return off;
                    continue;
                }
                if (is_shell) {
                    c->fp_flags |= (rtlen == 4) ? SSH_FP_F_EXEC : SSH_FP_F_SHELL;
                    c->shell_active = 1;
                    /* Phase B · ask main.c to spawn busybox (once) when rings are up. */
                    if (g_ssh_shell_rings_ready) c->shell_start_pending = 1;
                }
                if (want) {  /* pty-req / shell / exec / env / window-change → SUCCESS */
                    uint8_t rep[8]; uint32_t r = 0;
                    r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_SUCCESS);
                    r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
                    if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                        if (!n) { ssh_abort(c, "emit CHANNEL_SUCCESS: out buf full"); return off; } off += n; }
                }
            }
        } else if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST && c->recv_enc) {
            uint32_t q = 1, recip = 0, add = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_u32(c->pl, c->pllen, &q, &add) == 0)
                c->peer_window += add;   /* client granted us more send room */
        } else if (msg == SSH_MSG_CHANNEL_DATA && c->recv_enc) {
            /* byte 94 || u32 recipient || string data.  Phase B: when the busybox
             * shell is live (rings up), write the decrypted keystrokes to SHELL_IN
             * (orch/busybox stdin).  The shell's stdout returns via the SHELL_OUT
             * pump in main.c as a separate CHANNEL_DATA.  Phase A fallback (rings
             * absent · R7): echo `data` back so the attacker still gets feedback. */
            uint32_t q = 1, recip = 0; const uint8_t *data = NULL; uint32_t dlen = 0;
            if (ssh_rd_u32(c->pl, c->pllen, &q, &recip) == 0 &&
                ssh_rd_str(c->pl, c->pllen, &q, &data, &dlen) == 0 &&
                dlen > 0) {
                /* known-gaps §5k · the `dlen <= 1024` that used to guard BOTH
                 * branches was a property of the ECHO buffer below (rep[1024+16]),
                 * not of the ring.  bytepipe_push takes up to BYTEPIPE_DATA_BYTES
                 * (65472) and `data` points into c->pl, so the ring path is
                 * already bounded by SSH_PL_MAX.  Letting an echo-buffer size
                 * silently cap the attacker's keystrokes meant a command over
                 * ~1000 bytes was DROPPED with nothing said — the same
                 * runs-a-different-command failure as the argv pool, one layer
                 * down.  Measured: 600 bytes ran, 1200 vanished without even
                 * spawning python. */
                fp_scan(c, data, dlen);   /* ¿contesto la consulta de cursor? solo un emulador de terminal lo hace */
                /* LA HUELLA INTERMEDIA, al primer dato que llega despues de la consulta: un terminal ya contesto (su respuesta es lo primero
                 * que manda, a los milisegundos); un programa manda su primer comando sin haber contestado nada.  Vale para toda shell. */
                if (c->fp_inj && !c->fp_upd_first) { c->fp_upd_first = 1; c->fp_update = 1; }
                dlen = fp_swallow(c, (uint8_t *)data, dlen);   /* data apunta a c->pl: se puede reescribir */
                if (dlen == 0) continue;
                if (g_ssh_shell_rings_ready && c->shell_active) {
                    /* known-gaps §5l · ROUTE PER SESSION.  This used to push to
                     * BYTEPIPE_SHELL_IN_VADDR, which bytepipe.h:64 defines as
                     * _N(0) — so every session's keystrokes landed in slot 0's
                     * ring no matter who typed them, while orch reads slot N per
                     * sotbox (st->ssh_ring_slot) and main.c initialises all four
                     * with _N(si).
                     *
                     * Measured with two sessions open at once: session A's
                     * client log was EMPTY and session B's carried both sessions'
                     * commands, prompt echo included. One attacker's commands
                     * executed in another's shell and the transcript attributed
                     * them to the wrong session. The concurrency gate could not
                     * see it: it measures that sessions are SERVED, not that
                     * typed input reaches the shell that typed it. */
                    extern int synth_shell_slot_of(uint16_t conn_id);
                    int si = synth_shell_slot_of(c->conn_id);
                    if (si >= 0) {
                        /* Never overwrite input the shell has not read: the ring is 64 KiB and
                         * the client may have up to SSH_OUR_WINDOW (2 MiB) in flight.  orch
                         * publishes its read cursor in the SHELL_OUT header; refuse what does
                         * not fit and say so, instead of silently corrupting older keystrokes. */
                        bytepipe_ring_t *sin  = (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(si);
                        uint32_t room = bytepipe_room_via(sin,
                            (const bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(si));
                        uint32_t take = dlen < room ? dlen : room;
                        if (take) bytepipe_push(sin, data, take);
                        if (take < dlen) {
                            __atomic_fetch_add(&sin->refused, 1u, __ATOMIC_RELAXED);
                            printf("[ssh] conn=%u SHELL_IN full · %u of %u bytes refused\n",
                                   (unsigned)c->conn_id, (unsigned)(dlen - take), (unsigned)dlen);
                        }
                    } else {
                        /* No slot yet: `printf x | ssh host cat` sends stdin in the same burst as
                         * the exec request, before net-synth's main loop has allocated the ring
                         * pair.  Keep it (bounded) and let the loop flush it when the slot exists;
                         * defaulting to slot 0 would be the bug this branch exists to avoid. */
                        if (c->early_len + dlen <= SSH_EARLY_MAX) {
                            memcpy(c->early_in + c->early_len, data, dlen);
                            c->early_len += dlen;
                        } else {
                            printf("[ssh] conn=%u shell active but no ring slot · %u bytes dropped "
                                   "(early buffer full)\n", (unsigned)c->conn_id, (unsigned)dlen);
                        }
                    }
                } else {
                    /* Pre-shell echo fallback: `rep` is small, so echo big inputs
                     * in 1024-byte chunks (dlen is bounded by SSH_PL_MAX) rather
                     * than dropping them. */
                    for (uint32_t done = 0; done < dlen; ) {
                        uint32_t take = dlen - done > 1024 ? 1024 : dlen - done;
                        uint8_t rep[1024 + 16]; uint32_t r = 0;
                        r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_CHANNEL_DATA);
                        r = ssh_put_u32   (rep, r, sizeof rep, c->peer_chan);
                        r = ssh_put_string(rep, r, sizeof rep, data + done, take);
                        if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                            if (!n) { ssh_abort(c, "emit echo CHANNEL_DATA: out buf full"); return off; } off += n; }
                        done += take;
                    }
                }
                /* Flow control: the client may only send what we advertised.  We never
                 * replenished it, so after 1 MiB of input on one channel (an upload, a
                 * long heredoc) the client stalled for good; real sshd sends a
                 * WINDOW_ADJUST once half the window is consumed. */
                c->our_window_left = c->our_window_left > dlen ? c->our_window_left - dlen : 0;
                if (c->our_window_left < SSH_OUR_WINDOW / 2) {
                    uint8_t adj[16]; uint32_t ar = 0;
                    ar = ssh_put_byte(adj, ar, sizeof adj, SSH_MSG_CHANNEL_WINDOW_ADJUST);
                    ar = ssh_put_u32 (adj, ar, sizeof adj, c->peer_chan);
                    ar = ssh_put_u32 (adj, ar, sizeof adj, SSH_OUR_WINDOW - c->our_window_left);
                    if (ar != SSH_WIRE_ERR) {
                        uint32_t n = ssh_emit(c, out + off, outmax - off, adj, ar);
                        if (!n) { c->aborted = 1; return off; }
                        off += n;
                        c->our_window_left = SSH_OUR_WINDOW;
                    }
                }
            }
        } else if (msg == SSH_MSG_CHANNEL_EOF && c->recv_enc) {
            /* stdin of the remote command is closed.  Record it; net-synth's main loop turns
             * it into the SHELL_IN `eof` marker once the bytes that preceded it are in the
             * ring, so `cat f | ssh host wc -c` finishes like it does on a real sshd. */
            c->stdin_eof = 1;
            /* client signalled no-more-INPUT (stdin closed) — the channel is still
             * OPEN and busybox keeps running the already-buffered commands (incl its
             * own `exit`). Do NOT reap on EOF: an automated/heredoc client sends all
             * commands then EOF immediately, and killing here would reap busybox
             * before it runs them. Only CHANNEL_CLOSE / TCP-RST reaps. */
        } else if (msg == SSH_MSG_CHANNEL_CLOSE && c->recv_enc) {
            uint8_t rep[8]; uint32_t r = 0;
            r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_CLOSE);
            r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
            if (r != SSH_WIRE_ERR) {
                uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
                if (!n) { ssh_abort(c, "emit CHANNEL_CLOSE: out buf full"); return off; } off += n;
            }
            /* Phase B · R4 · attacker closed the channel → reap busybox. */
            if (g_ssh_shell_rings_ready && c->shell_active) c->client_eof = 1;
            c->shell_active = 0;
        }
        if (c->aborted) return off;
    }
    return off;
}

/* :22 dispatch entry (called per inbound frame from main.c). */
uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_slot(conn_id, reqlen == 0);   /* len==0 greet = a new TCP connection */
    /* NULL = the pool is saturated with live connections and this one is being
     * refused (see ssh_slot), which has already queued a close for it.
     *
     * This used to justify emitting nothing on the grounds that "connected,
     * then nothing, then a timeout" is what a real sshd over its startup limit
     * looks like. It is not: sshd at MaxStartups CLOSES the newcomer. Accepting
     * a connection and then never speaking to it again is a state no sshd
     * produces, so the silence was a tell as well as a hung client. Emitting
     * nothing is still right here -- there is no slot to build a reply from --
     * but the close is what makes it honest, and it comes from ssh_slot. */
    if (!c) return 0;
    if (c->aborted) return 0;
    uint32_t off = 0;

    if (c->phase == SSH_PHASE_FRESH)
        off += emit_id_kexinit(c, out, outmax);       /* server-speaks-first: ID + KEXINIT */

    if (reqlen > 0 && !c->aborted) {
        /* Non-wrapping form.  `c->rxlen + reqlen > SSH_RX_MAX` is uint32
         * arithmetic and wraps for a large reqlen; today the bytepipe frame
         * cap keeps reqlen small, so this was latent rather than live — but
         * the guard should not depend on a bound enforced two layers away. */
        if (c->rxlen > (uint32_t)SSH_RX_MAX ||
            reqlen > (uint32_t)SSH_RX_MAX - c->rxlen) {
            ssh_abort(c, "rx reassembly > SSH_RX_MAX (4096)");
            return off + ssh_flush_disconnect(c, out + off, outmax - off);
        }
        memcpy(c->rx + c->rxlen, req, reqlen); c->rxlen += reqlen;
        off += consume(c, out + off, outmax - off);
    }
    /* The ONLY flush point, and it has to be in the same call that set
     * aborted=1: the guard at the top of this function returns 0 for an aborted
     * connection, so anything parked and not flushed here never leaves. */
    off += ssh_flush_disconnect(c, out + off, outmax - off);
    return off;
}

/* Phase B · find an EXISTING slot for conn_id (no allocation). NULL if none. */
static ssh_conn_t *ssh_find(uint16_t conn_id) {
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh[i].used && g_ssh[i].conn_id == conn_id) return &g_ssh[i];
    return NULL;
}

int ssh_take_shell_start(uint16_t conn_id) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (c && c->shell_start_pending) { c->shell_start_pending = 0; return 1; }
    return 0;
}

/* exec-mode companion: copy the captured exec command into buf, returning its length
 * (0 for an interactive shell).  Consumes the flag so a re-drain won't re-fire. */
uint32_t ssh_take_exec_cmd(uint16_t conn_id, uint8_t *buf, uint32_t buflen) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || !c->is_exec || c->exec_len == 0 || buflen == 0) {
        printf("[synth-srv] TAKE-EXEC-MISS conn=%u found=%d is_exec=%u len=%u buflen=%u\n",
               (unsigned)conn_id, c ? 1 : 0,
               (unsigned)(c ? c->is_exec : 0), (unsigned)(c ? c->exec_len : 0),
               (unsigned)buflen);
        return 0;
    }
    uint32_t n = c->exec_len < buflen ? c->exec_len : buflen;
    memcpy(buf, c->exec_cmd, n);
    c->is_exec = 0; c->exec_len = 0;   /* consume */
    return n;
}

/* Input buffered before the ring slot existed; returns its length and empties it. */
uint32_t ssh_take_early_input(uint16_t conn_id, const uint8_t **out) {
    ssh_conn_t *c = ssh_slot(conn_id, 0);
    if (!c || c->early_len == 0) return 0;
    uint32_t n = c->early_len; c->early_len = 0;
    *out = c->early_in;
    return n;
}

/* Sticky (not "take"): the marker must survive until the ring slot exists. */
int ssh_stdin_eof(uint16_t conn_id) {
    ssh_conn_t *c = ssh_slot(conn_id, 0);
    return c && c->stdin_eof;
}

int ssh_take_client_eof(uint16_t conn_id) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (c && c->client_eof) { c->client_eof = 0; return 1; }
    return 0;
}

uint32_t ssh_emit_channel_data(uint16_t conn_id, const uint8_t *data, uint32_t len,
                               uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || c->aborted || !c->send_enc) return 0;
    if (len == 0 || len > 1024) return 0;
    uint32_t pre = 0;
    /* UNA CONSULTA DE CURSOR AL ABRIR UNA SHELL INTERACTIVA · no toda shell la hace (el ash de Alpine si, en cada prompt; el bash de
     * Debian no), y sin consulta la falta de respuesta no es evidencia.  Antes de la primera salida de una shell con pty se manda
     * ESC[6n: un emulador de terminal la contesta solo (y esa respuesta se traga, fp_swallow); un programa que lee por un pipe no. */
    if (c->fp_inj == 0 && outmax >= SSH_DATA_OUT_MAX && (c->fp_flags & SSH_FP_F_PTY) && (c->fp_flags & SSH_FP_F_SHELL)) {
        static const uint8_t Q[4] = { 0x1b, '[', '6', 'n' };
        uint8_t qp[32]; uint32_t qr = 0;
        qr = ssh_put_byte  (qp, qr, sizeof qp, SSH_MSG_CHANNEL_DATA);
        qr = ssh_put_u32   (qp, qr, sizeof qp, c->peer_chan);
        qr = ssh_put_string(qp, qr, sizeof qp, Q, 4);
        if (qr != SSH_WIRE_ERR && (pre = ssh_emit(c, out, outmax, qp, qr)) != 0) {
            c->fp_inj = 1;
            if (c->fp_dsrq < 0xFFFF) c->fp_dsrq++;
        }
    }
    fp_scan_out(c, data, len);
    uint8_t rep[1024 + 16]; uint32_t r = 0;
    r = ssh_put_byte  (rep, r, sizeof rep, SSH_MSG_CHANNEL_DATA);
    r = ssh_put_u32   (rep, r, sizeof rep, c->peer_chan);
    r = ssh_put_string(rep, r, sizeof rep, data, len);
    if (r == SSH_WIRE_ERR) return pre;
    uint32_t n = ssh_emit(c, out + pre, outmax - pre, rep, r);
    if (!n) printf("[synth-srv] conn=%u · %u bytes de salida NO entraron en %u: el cliente no los ve\n", conn_id, len, outmax - pre);
    return n ? pre + n : pre;
}

uint32_t ssh_emit_channel_close(uint16_t conn_id, int32_t exit_code,
                                uint8_t *out, uint32_t outmax) {
    ssh_conn_t *c = ssh_find(conn_id);
    if (!c || c->aborted || !c->send_enc) return 0;
    uint32_t off = 0;
    /* RFC 4254 §6.10 · send the command's REAL exit status before EOF/CLOSE so
     * `ssh host cmd` reports it (without this CHANNEL_REQUEST OpenSSH falls back
     * to 255 — a one-line honeypot tell · docs/evidence/t3-shell-recon-divergence.md). */
    { uint8_t rep[32]; uint32_t r = ssh_put_exit_status(rep, 0, sizeof rep,
                                                        c->peer_chan, (uint32_t)exit_code);
      if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
          if (!n) return off;
          off += n; } }
    /* CHANNEL_EOF then CHANNEL_CLOSE on the attacker's channel. */
    { uint8_t rep[8]; uint32_t r = 0;
      r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_EOF);
      r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
      if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
          if (!n) return off;
          off += n; } }
    { uint8_t rep[8]; uint32_t r = 0;
      r = ssh_put_byte(rep, r, sizeof rep, SSH_MSG_CHANNEL_CLOSE);
      r = ssh_put_u32 (rep, r, sizeof rep, c->peer_chan);
      if (r != SSH_WIRE_ERR) { uint32_t n = ssh_emit(c, out + off, outmax - off, rep, r);
          if (!n) return off;
          off += n; } }
    c->shell_active = 0;
    return off;
}
