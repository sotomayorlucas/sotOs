/*
 * sotOs · sotNet -3--1 · cross-vspace byte channel between orch and the
 * internal network responder.  Two SPSC rings:
 *   c2p (orch -> responder): RW in orch, RO in responder.  Producer = orch.
 *   p2c (responder -> orch): RW in responder, RO in orch.  Producer = responder.
 * The producer owns the write cursor in the ring header (published with a
 * release store); each consumer keeps its own read cursor in private memory
 * and drains [read, write).  The cursor is the source of truth, so a lost
 * wake-up (the doorbell IPC is fire-and-forget) never loses bytes: the next
 * wake drains everything up to the current cursor.
 */
#ifndef SOTNET_BYTEPIPE_H
#define SOTNET_BYTEPIPE_H

#include <stdint.h>
#include <string.h>

/* Fixed, 2 MiB-aligned vaddrs, identical in both vspaces (address spaces are
 * independent; the RW/RO distinction is a property of the mapped cap, not the
 * address).  Chosen above procd's 0x800000000/0x900000000 region and far above
 * every ELF image / morecore / mmap area — collision-free by construction. */
#define BYTEPIPE_C2P_VADDR   0xA00000000UL   /* orch writes here, responder reads */
#define BYTEPIPE_P2C_VADDR   0xB00000000UL   /* responder writes here, orch reads */

/* N2-T · inbound framed transport · a SECOND SPSC ring pair (root-mapped,
 * same direction discipline as the outbound pair above).  in_c2p carries the
 * inbound REQUEST (orch -> synth); in_p2c carries the REPLY (synth -> orch). */
#define BYTEPIPE_IN_C2P_VADDR  0xC00000000UL   /* orch writes (inbound request), synth reads */
#define BYTEPIPE_IN_P2C_VADDR  0xD00000000UL   /* synth writes (reply), orch reads */

/* SSH interactive canary shell (Phase B) · a THIRD SPSC ring pair carrying the
 * DECRYPTED shell stream between net-synth (SSH crypto) and orch (busybox).
 * SHELL_IN  (net-synth -> orch/busybox stdin):  RW->net-synth, RO->orch.
 * SHELL_OUT (orch/busybox stdout -> net-synth):  RW->orch, RO->net-synth. */
/* SSH canary shell rings · one PAIR PER CONCURRENT SESSION.
 *
 * These carry raw bytes with no connection tag, so one pair can serve exactly
 * one live shell: net-synth routes whatever it pulls from shell_out to the
 * single connection that owns the ring.  That is why a second concurrent shell
 * used to be refused outright with CHANNEL_FAILURE — a real sshd grants it, so
 * the refusal is a tell, and it shows up under exactly the condition an exposed
 * honeypot meets: two visitors at once.
 *
 * Rather than tag the stream, give each session its own pair.  16 MiB of stride
 * between slots against a 64 KiB region leaves the layout obviously
 * non-overlapping; slot 0 keeps the original addresses so nothing that only
 * knows about one shell has to change. */
/* MEASURED, not assumed.  Raising this to 8 was tried on 2026-08-23 and made
 * concurrency WORSE, which is the opposite of what the number suggests:
 *
 *     4 slots · 5 of 6 simultaneous sessions complete · slots 0,1,2,3 all used
 *     8 slots · 2 of 6 complete · slot 0 reused, sessions serialised
 *
 * Whatever limits simultaneous sessions today, it is not this count -- all four
 * slots are already in play.  (Raising SOTBOX_MAX_SLOTS to 12 alongside it went
 * further wrong: 12/12 arenas reserve fine and the box boots, but net-synth
 * stops answering the SSH banner entirely -- rx=22 tx=0 -- so that is a real
 * ceiling somewhere else, not headroom waiting to be claimed.)
 *
 * Measure before moving it. */
#define BYTEPIPE_SHELL_SLOTS  4u
#define BYTEPIPE_SHELL_IN_VADDR_N(i)  (0xE00000000UL + (unsigned long)(i) * 0x1000000UL)
#define BYTEPIPE_SHELL_OUT_VADDR_N(i) (0xF00000000UL + (unsigned long)(i) * 0x1000000UL)
#define BYTEPIPE_SHELL_IN_VADDR   BYTEPIPE_SHELL_IN_VADDR_N(0)
#define BYTEPIPE_SHELL_OUT_VADDR  BYTEPIPE_SHELL_OUT_VADDR_N(0)

/* Control markers carried as the `local_port` of a 0-or-tiny frame.  Real
 * listen ports are 22/80/443 (< 0xFF00), so the 0xFF00-0xFFFF high range is
 * impossible as a wire port and is used as in-band control signals on the
 * existing inbound rings.  (See include/sotnet/bytepipe_frame.h for the
 * reserved-range note.) */
#define BYTEPIPE_PORT_SHELL_START 0xFF01u  /* net-synth->orch (in_p2c): spawn the SSH busybox */
#define BYTEPIPE_PORT_SHELL_EOF   0xFF02u  /* orch->net-synth (in_c2p): busybox exited → CHANNEL_CLOSE */
#define BYTEPIPE_PORT_SHELL_KILL  0xFF03u  /* net-synth->orch (in_p2c): attacker gone → reap busybox */
#define BYTEPIPE_PORT_SHELL_WINCH 0xFF04u  /* net-synth->orch (in_p2c): pty resize · payload = 4 bytes BE: u16 cols, u16 rows */
#define BYTEPIPE_PORT_SSH_CLIENT  0xFF07u  /* net-synth->orch (in_p2c): la huella del cliente SSH · 80 bytes (ssh_client_fp) → SG_EV_SSH_CLIENT */
/* net-synth->orch (in_p2c): the SSH slot pool has no room for this conn -- close
 * its TCP connection.  net-synth owns the pool but not the sockets, so without
 * this marker every "no" the pool says (a refusal, or an eviction that takes a
 * slot away from a live handshake) leaves the peer holding an ACCEPTED socket
 * that will never be answered again.  A real sshd never does that: at
 * MaxStartups it closes the newcomer, and at LoginGraceTime it closes the
 * handshake that stopped advancing.  Answering neither is both the bug and the
 * tell. */
#define BYTEPIPE_PORT_CONN_CLOSE  0xFF05u
/* orch->net-synth (in_c2p): this conn is gone · free everything keyed on it.
 *
 * The twin of CONN_CLOSE above, and the reason the SSH slot pool stops being a
 * lifetime limit: nothing used to free a slot, so after eight sessions of a boot
 * every arrival was served by evicting a live one (2359 evictions in a
 * 2400-session run).
 *
 * IN BAND, not an NBSend like ENTROPY_PUSH/TIME_PUSH, and the second reason is
 * the load-bearing one:
 *
 *   - loss · NBSend DISCARDS the message when the receiver is not in Recv, and
 *     net-synth busy-polls with NBRecv while a shell is live. That already bit
 *     the time push. A dropped close cannot be retried either -- the connection
 *     is already gone.
 *   - ORDER · a new connection's len=0 greet travels on THIS ring. Sending the
 *     close on the same ring makes the FIFO guarantee that the old conn_id's
 *     close is processed BEFORE the recycled conn_id's greet. An NBSend has no
 *     ordering relation with the ring at all, so a late close could free the
 *     slot of a LIVE session that had just been handed the recycled id -- the
 *     very mid-handshake corruption this pool's whole ladder exists to avoid.
 *     Out of band is not merely fragile here; it is wrong. */
#define BYTEPIPE_PORT_CONN_CLOSED 0xFF06u

/* Max exec command line (`ssh host '<cmd>'`) carried end-to-end: SSH-layer
 * capture (ssh_conn_t.exec_cmd) → SHELL_START frame payload → orch g_ssh_exec_cmd
 * → bash -c.  Single source of truth so all three buffers stay in lock-step.
 * A real sshd accepts a full command line; the old 256 silently truncated any
 * recon one-liner >255 bytes mid-command (a glaring deception tell — e.g. a
 * verbose `ssh host 'uname …; … find / -perm -4000 …'` ran only its first 255
 * bytes, dying mid-find).  2048 covers every realistic recon one-liner with wide
 * margin and stays under SSH_PL_MAX (2560 · the single-packet plaintext ceiling)
 * so it can never over-read the decrypted-payload scratch. */
#define SSH_EXEC_CMD_MAX 2048u

/* DATA MUST BE A POWER OF TWO, and this is a CORRECTNESS requirement rather
 * than a performance one.
 *
 * `w` and the read cursors are uint32_t and count bytes forever, so a position
 * maps to an offset as ((p mod 2^32) % D). That is only the same function on
 * both sides of the 2^32 wrap when D divides 2^32. With the old D = 65472:
 *
 *     2^32 mod 65472 = 4096
 *
 * so the instant `w` crossed 2^32 the mapping shifted by 4096 bytes and the
 * ring silently started reading somewhere else. Measured on the host: 3059
 * corrupted bytes across the wrap. Four GiB through one ring is a long-lived
 * session, not an impossible one, and nothing would have reported it.
 *
 * The layout is now exact rather than leftover: a 4 KiB header page plus 64 KiB
 * of data is 17 pages with nothing wasted, and data[] starts page-aligned --
 * which the two-memcpy copy path prefers anyway. It was 64 bytes of header
 * stealing from a 16-page region, which is where the odd 65472 came from.
 *
 * The performance story is NOT the reason. gcc lowers `% 65472` to a
 * reciprocal-multiply (five uops, no div), so the power of two buys ~1.9x on
 * the copy loop -- and the loop was already replaced by two memcpy, worth ~28x.
 * Anyone reading this later: do not put the size back for speed reasons, and do
 * not keep it for them either. Keep it because the cursor demands it. */
#define BYTEPIPE_REGION_PAGES 17u                                  /* 4 KiB hdr + 64 KiB data */
#define BYTEPIPE_REGION_BYTES (BYTEPIPE_REGION_PAGES * 4096u)      /* 69632        */
#define BYTEPIPE_HDR_BYTES    4096u
#define BYTEPIPE_DATA_BYTES   65536u                               /* 2^16 · divides 2^32 */
#define BYTEPIPE_MAGIC        0x50495045u     /* "PIPE" · set by the producer once */
#define BYTEPIPE_CONSUMER_LIVE 0x434F4E53u    /* "CONS" · the peer cursor is real */

typedef struct {
    volatile uint32_t magic;        /* BYTEPIPE_MAGIC after the producer inits     */
    volatile uint32_t w;            /* producer write cursor (monotonic byte count)*/
    /* p2c only · routing for the current reply, so the consumer (orch) can
     * deliver an opportunistically-drained reply without relying on a doorbell.
     * Written by the producer (responder) before it publishes `w`. */
    volatile uint32_t meta_pid;     /* sotbox the reply is for                     */
    volatile uint32_t meta_src_ip;  /* peer IP   (network byte order)              */
    volatile uint32_t meta_src_port;/* peer port (network byte order)              */
    /* THE BACK-CHANNEL.  These describe how far the consumer of the OPPOSITE
     * ring has read, and they live here because of a capability fact:
     *
     *   in_c2p (orch -> synth): RW -> orch,      RO -> responder
     *   in_p2c (synth -> orch): RW -> responder, RO -> orch
     *
     * Every ring is read-write for its PRODUCER and read-only for its CONSUMER.
     * A consumer therefore cannot publish anything into the ring it reads --
     * the field below carried a comment promising exactly that since F4, and
     * building it faulted net-synth on its first drain and took SSH down with
     * it.  That read-only mapping is the confinement working: net-synth is the
     * less trusted side and must not write orch's memory.
     *
     * So the cursor travels the other way round.  net-synth OWNS in_p2c, so it
     * writes "how far I have read in_c2p" into in_p2c's header, and orch --
     * which maps in_p2c read-only -- reads it there.  No new capability, no
     * weakening of an existing one. */
    volatile uint32_t r_pub;        /* peer-ring read cursor, published by its consumer */
    volatile uint32_t r_pub_live;   /* BYTEPIPE_CONSUMER_LIVE once r_pub is real        */
    volatile uint32_t lost_bytes;   /* bytes the peer consumer was lapped past          */
    volatile uint32_t lost_events;  /* how many times that happened                     */
    volatile uint32_t refused;      /* producer-side: pushes declined for want of room  */
    volatile uint32_t eof;          /* SHELL_IN only: the client closed its stdin (CHANNEL_EOF).  Set by
                                     * the producer AFTER the last data byte; a reader that drains the ring
                                     * and then sees eof gets read()==0.                                   */
    volatile uint32_t session_start;/* SHELL_IN only: ring->w when net-synth allocated this slot to a new session.
                                     * orch starts reading here: sampling ->w at SHELL_START receipt raced with input
                                     * that arrives right behind the exec request (`printf x | ssh host cat`).   */
    uint32_t          _rsvd[1012];  /* pad header to BYTEPIPE_HDR_BYTES (one page)      */
    uint8_t           data[BYTEPIPE_DATA_BYTES];
} bytepipe_ring_t;

_Static_assert(sizeof(bytepipe_ring_t) == BYTEPIPE_HDR_BYTES + BYTEPIPE_DATA_BYTES,
               "bytepipe_ring_t header must stay BYTEPIPE_HDR_BYTES bytes");

/* The struct must FIT the mapping, and nothing checked that before.
 *
 * Raising BYTEPIPE_DATA_BYTES without raising BYTEPIPE_REGION_PAGES would put
 * the tail of data[] outside the mapped frames -- a page fault on the guest's
 * side at the wrap, and completely silent at compile time. That is exactly the
 * mistake this change is one careless edit away from. */
_Static_assert(sizeof(bytepipe_ring_t) <= BYTEPIPE_REGION_BYTES,
               "bytepipe_ring_t overflows the mapped region · raise BYTEPIPE_REGION_PAGES");

/* And the cursor's requirement, stated where someone editing the size will
 * trip over it: a uint32 byte counter only maps positions to offsets
 * consistently across the 2^32 wrap when the data size divides 2^32. */
_Static_assert((BYTEPIPE_DATA_BYTES & (BYTEPIPE_DATA_BYTES - 1u)) == 0u,
               "BYTEPIPE_DATA_BYTES must be a power of two · the uint32 cursor "
               "aliases across the 2^32 wrap otherwise (2^32 %% 65472 = 4096)");

/* Producer: stamp the routing for the reply about to be pushed (p2c). */
static inline void bytepipe_set_meta(bytepipe_ring_t *r, uint32_t pid,
                                     uint32_t src_ip_be, uint32_t src_port_be)
{
    r->meta_pid      = pid;
    r->meta_src_ip   = src_ip_be;
    r->meta_src_port = src_port_be;
}

/* Consumer -> producer, via the ring this consumer OWNS.
 *
 * `own` is the ring the caller produces into (and may write); `rd` is how far
 * it has read on the ring it consumes.  Call after each drain: two stores. */
static inline void bytepipe_publish_peer_rd(bytepipe_ring_t *own, uint32_t rd)
{
    __atomic_store_n(&own->r_pub, rd, __ATOMIC_RELEASE);
    __atomic_store_n(&own->r_pub_live, BYTEPIPE_CONSUMER_LIVE, __ATOMIC_RELEASE);
}

/* Consumer -> producer: record that we were lapped and lost `n` bytes. */
static inline void bytepipe_note_peer_loss(bytepipe_ring_t *own, uint32_t n)
{
    __atomic_fetch_add(&own->lost_bytes, n, __ATOMIC_RELAXED);
    __atomic_fetch_add(&own->lost_events, 1u, __ATOMIC_RELAXED);
}

/* Producer side: how many bytes may still be appended to `ring` without
 * destroying data its consumer has not read, according to the cursor that
 * consumer published in `peer`.  Returns the whole buffer when the consumer
 * has not published -- the pre-existing lossy behaviour, so a ring nobody has
 * wired stays exactly as it was. */
static inline uint32_t bytepipe_room_via(const bytepipe_ring_t *ring,
                                         const bytepipe_ring_t *peer)
{
    if (!peer ||
        __atomic_load_n(&peer->r_pub_live, __ATOMIC_ACQUIRE) != BYTEPIPE_CONSUMER_LIVE)
        return BYTEPIPE_DATA_BYTES;
    uint32_t w      = __atomic_load_n(&ring->w, __ATOMIC_ACQUIRE);
    uint32_t unread = w - __atomic_load_n(&peer->r_pub, __ATOMIC_ACQUIRE);
    return (unread >= BYTEPIPE_DATA_BYTES) ? 0u : (BYTEPIPE_DATA_BYTES - unread);
}

/* Producer init: call once, on the producer side, after the region is mapped. */
static inline void bytepipe_producer_init(bytepipe_ring_t *r)
{
    r->w = 0u;
    r->refused = 0u;
    __atomic_store_n(&r->magic, BYTEPIPE_MAGIC, __ATOMIC_RELEASE);
}

/* Producer push: append n bytes.  Sole producer owns `w`.
 *
 * TWO memcpy, not a byte loop, and the reason is measured rather than assumed.
 *
 * The byte loop's cost was NOT the `%`. BYTEPIPE_DATA_BYTES is a compile-time
 * constant, so gcc -O2 lowers the modulo to a reciprocal-multiply sequence --
 * shr / imul / shr / imul / sub, five uops -- and emits no `div` or `idiv`
 * anywhere. Making the size a power of two would replace those five uops with
 * one, and it does NOT turn the loop into a memcpy: at -O2 and -O3 it stays
 * scalar, one byte per iteration.
 *
 * Measured in cycles per byte (rdtscp, gcc -O2, x86_64):
 *
 *     chunk   65472 loop   65536 loop   65472 two-memcpy
 *         1        11.2         11.4         26.2   <- memcpy LOSES here
 *      1024         3.5          1.9          0.114
 *      4096         3.7          1.7          0.100
 *
 * So the power of two is worth ~1.9x and this is worth ~28x, on the path every
 * byte of shell output takes. The small-n fast path is not a micro-optimisation
 * either: at n=1 the call overhead makes memcpy twice as slow as the loop, and
 * n=1 is a real case -- the guest console writes a byte at a time.
 *
 * The clamp on the first line is now LOAD-BEARING rather than defensive: with
 * n > BYTEPIPE_DATA_BYTES, `n - first` would run off the end of data[]. */
static inline uint32_t bytepipe_push(bytepipe_ring_t *r,
                                     const uint8_t *src, uint32_t n)
{
    if (n > BYTEPIPE_DATA_BYTES) n = BYTEPIPE_DATA_BYTES;
    uint32_t w   = r->w;
    uint32_t off = w % BYTEPIPE_DATA_BYTES;        /* ONE reduction, not one per byte */
    if (n < 16u) {                                  /* measured: memcpy loses below ~16 */
        for (uint32_t i = 0; i < n; ++i) {
            r->data[off] = src[i];
            if (++off == BYTEPIPE_DATA_BYTES) off = 0;
        }
    } else {
        uint32_t first = BYTEPIPE_DATA_BYTES - off;
        if (first > n) first = n;
        memcpy(r->data + off, src, first);
        if (n > first) memcpy(r->data, src + first, n - first);
    }
    __atomic_store_n(&r->w, w + n, __ATOMIC_RELEASE);  /* publish after the bytes */
    return n;
}

/* Consumer pull: drain up to `max` newly-available bytes from *rd (private
 * read cursor) into dst.  Returns the count drained; advances *rd. */
static inline uint32_t bytepipe_pull(bytepipe_ring_t *r, uint32_t *rd,
                                     uint8_t *dst, uint32_t max)
{
    uint32_t w     = __atomic_load_n(&r->w, __ATOMIC_ACQUIRE);
    uint32_t avail = w - *rd;                 /* unsigned wrap-safe */
    if (avail > BYTEPIPE_DATA_BYTES) {        /* producer lapped us · keep newest */
        *rd   = w - BYTEPIPE_DATA_BYTES;
        avail = BYTEPIPE_DATA_BYTES;
    }
    uint32_t n = (avail < max) ? avail : max;
    /* Mirror of the push · see the measurement there. n is already bounded by
     * avail <= BYTEPIPE_DATA_BYTES thanks to the lap handling above, which is
     * what makes the two-memcpy split safe here without its own clamp. This is
     * the path that drains SHELL_OUT in 1 KiB chunks, i.e. the real bulk one. */
    uint32_t off = *rd % BYTEPIPE_DATA_BYTES;
    if (n < 16u) {
        for (uint32_t i = 0; i < n; ++i) {
            dst[i] = r->data[off];
            if (++off == BYTEPIPE_DATA_BYTES) off = 0;
        }
    } else {
        uint32_t first = BYTEPIPE_DATA_BYTES - off;
        if (first > n) first = n;
        memcpy(dst, r->data + off, first);
        if (n > first) memcpy(dst + first, r->data, n - first);
    }
    *rd += n;
    return n;
}

#endif /* SOTNET_BYTEPIPE_H */
