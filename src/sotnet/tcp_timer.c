/*
 * sotOs · sotNet · T5 · TCP retransmission timer.
 *
 * STRONG override of tcp_timer_tick() (declared WEAK in src/sotnet/tcp.c).
 * Driven from the orch poll loop in src/orch/bootstrap.c · fires once per
 * polling iteration.
 *
 * Behavior:
 *   1. Always bump the monotonic tick counter via tcp_tick_advance() · this
 *      preserves the scaffold's weak default (other code reads last_tx_ms
 *      relative to tcp_now_ms() and depends on it advancing).
 *   2. Walk the connection table via tcp_conn_iter():
 *        · SYN_SENT / SYN_RCVD / ESTABLISHED with unACKed data
 *          (snd_una < snd_nxt) and (now - last_tx_ms) > 1000 ticks:
 *            → retransmit the cached segment.
 *        · TIME_WAIT with (now - time_wait_tick) > 60000 ticks:
 *            → free the connection slot.
 *
 * NOTE on units · a tick IS a real millisecond, within the accuracy of the
 * kernel's PIT calibration.  It was not always: the tick was gated on a
 * hardcoded cycle count assuming a 2.4 GHz TSC, so on any other host the
 * thresholds below meant something else -- 0.80 s per "1 s" retransmit on the
 * 2.995 GHz host this was measured on.  The gate now divides the measured rate,
 * so 1000 ticks is a second wherever it runs.  Measured end to end by
 * tools/tcp-retx-gate.sh, which times the retransmits from outside the box.
 *
 * Bounded, no malloc, C11.  Single-threaded use from orch's fault loop.
 */

#include <sotnet/tcp.h>
#include <sotnet/tcp_conn.h>
#include <lucas/clock.h>   /* the calibrated TSC rate · pure header, no sotKernel */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

/* Wall-clock pacing.  The retx/TIME_WAIT timers count poll-loop *iterations*,
 * not real time — so their rate is hostage to how fast the caller spins.  The
 * operator `watch` console polls orch in a TIGHT loop, so a connection's retx
 * budget could burn down in milliseconds and RST a live SSH/TLS session before
 * the real remote peer (over SLIRP) could ACK — exactly why `watch` broke the
 * SSH demo.  Gate the *effective* tick to a fixed slice of real wall-clock (via
 * rdtsc) so the tick rate — and thus the retransmit interval — is independent of
 * the call rate.  Self-contained (sotcron's calibrated clock is a separate
 * image): we don't need ms-exactness, only a spin-rate-independent cap.  At a
 * 2.4 GHz KVM-host-typical TSC TCP_TSC_PER_TICK ≈ 1 ms; across the real 1–5 GHz
 * range that maps the retx interval to 0.4–2 s — fine for the honeypot. */
static inline uint64_t tcp_rdtsc(void) {
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0;   /* non-x86 · pacing disabled, falls back to per-call advance */
#endif
}
/* Cycles per tick.  This was a hardcoded 2400000 -- "~1 ms @ 2.4 GHz" -- with
 * the comment accepting that across a 1-5 GHz range it maps the retransmit
 * interval to anywhere in 0.4-2 s.  That was the only option when it was
 * written: nothing in the image knew the real TSC rate.  Something does now.
 * The sotKernel kernel measures it against the PIT at boot and orch installs it
 * (see src/lucas/clock.c), so a tick can be an actual millisecond instead of a
 * guess that happens to be 20% off on this host -- 2400000 cycles at the
 * measured 2.995 GHz is 0.80 ms, which made TCP_RETX_TICKS=1000 a 0.8 s
 * retransmit interval while every comment here said one second.
 *
 * Read rather than cached: lucas_clock_params is two loads, the caller is
 * already gated to ~1 kHz, and caching would freeze whatever value happened to
 * be current the first time the loop turned -- which is before orch installs
 * the calibration if the ordering ever changes.
 *
 * The fallback stays exactly what it was, for any build where the rate is not
 * installed: same behaviour as before, no new failure mode. */
#define TCP_TSC_PER_TICK_FALLBACK 2400000ull   /* ~1 ms @ 2.4 GHz */

static inline uint64_t tcp_tsc_per_tick(void) {
    uint64_t boot_tsc = 0, hz = 0;
    lucas_clock_params(&boot_tsc, &hz);
    return hz ? hz / 1000ull : TCP_TSC_PER_TICK_FALLBACK;
}

/* Tuning knobs · 1 tick ≈ 1 ms once wall-clock pacing is active (below). */
#define TCP_RETX_TICKS       1000u    /* ~1 s between unACKed retransmits */
#define TCP_TIME_WAIT_TICKS  4000u    /* ~4 s TIME_WAIT before slot reclaim */
/* Cap consecutive unACKed retransmits.  Without it an abandoned/half-open peer
 * (a port scan, a bare TCP probe, an ssh that drops mid-banner) leaves a segment
 * retransmitting FOREVER — flooding the log and wedging the single-threaded
 * honeypot so new connections can't be served.  After the cap we give up: RST the
 * peer + free the slot. */
#define TCP_RETX_MAX         8u
/* Idle reap · an ESTABLISHED conn with NOTHING to retransmit (snd_una==snd_nxt) that
 * has gone silent this long is a stuck/abandoned handshake: a deception HTTP/TLS conn
 * completes in well under a second, a half-open scan never speaks, a starved responder
 * never replies. Without reaping they leak a slot forever → the conn table fills →
 * "SYN drop · conn table full" → the honeypot stops accepting (TLS :443 went dark).
 * ~30 s @ 1 ms/tick — long enough not to drop a human mid-password-entry (a realism
 * tell), short enough to drain scans/abandoned handshakes. Only fires once last_tx_ms is
 * stale, which now requires NO data/SYN/FIN for the window (bare ACKs no longer refresh
 * it — see tcp.c), so a banner-stuck SSH conn finally ages out. The live interactive
 * shell is exempt (tcp_conn_protected). */
#define TCP_IDLE_TICKS       30000u
/* CEILING on the live-shell exemption.  The interactive shell must survive the
 * 30 s window (a real session is idle between keystrokes), but the honeypot
 * serves ONE shell at a time: a session held open and left idle keeps the only
 * slot and the sensor stops serving anyone else — a self-DoS that costs an
 * attacker nothing.  No data at all for this long means the session is over,
 * protected or not. */
#define TCP_PROTECTED_MAX_IDLE_TICKS  600000u   /* 10 min */
/* CLOSE_WAIT completion · the peer FIN'd us and the deception reply already went out, but
 * the honey "app" never calls close — so a couple seconds after the peer's FIN, complete
 * the passive close ourselves (FIN → LAST_ACK).  Without it conns leak in CLOSE_WAIT, where
 * the bulk of rapid sequential recon sessions (T3) piled up → "SYN drop · conn table full". */
#define TCP_CLOSE_WAIT_TICKS 2000u

/* Weak default 0 in tcp.c; orch overrides it to protect the live SSH shell conn (which
 * is legitimately long-lived and idle between keystrokes, so it must NOT be idle-reaped). */
extern int tcp_conn_protected(uint16_t conn_id);

void tcp_timer_tick(void)
{
    /* Step 0/1 · set the clock from REAL ELAPSED TIME, not from a call count.
     *
     * This used to cap the tick rate at ~1000/s and then do g_tcp_now_ms++, so
     * a tick meant "one gated call".  A cap is only an upper bound: it stops a
     * tight operator-`watch` loop from burning the retransmit budget faster
     * than a peer can ACK -- the reason it was added, and still a real one --
     * but it cannot make ticks arrive when the caller is busy.  Measured with a
     * host-timestamped serial log while a session was producing output, the
     * counter advanced 1001 ticks across 7.5 real seconds: ~133/s, not 1000/s.
     * Consecutive retransmits of the same segment came 1.018 s and then 8.423 s
     * apart, from code whose every comment says one second.
     *
     * Dividing the elapsed TSC delta gives a clock that is right at any call
     * rate: too-fast callers see the same millisecond and return, too-slow
     * callers see the jump they actually slept through.  It also subsumes the
     * cap outright -- the retransmit budget is now denominated in real time, so
     * no amount of polling can spend it faster.
     *
     * Monotonic by construction (the TSC delta only grows), and it wraps at
     * 2^32 ms like the counter always did -- ~49 days, and every comparison in
     * the TCP code is an unsigned or int32 difference, which wraps correctly. */
    {
        uint64_t now_tsc = tcp_rdtsc();
        if (now_tsc) {
            static uint64_t base_tsc;
            if (base_tsc == 0) base_tsc = now_tsc;
            uint32_t elapsed_ms = (uint32_t)((now_tsc - base_tsc) / tcp_tsc_per_tick());
            if (elapsed_ms == tcp_now_ms()) return;   /* same millisecond · nothing to do */
            tcp_tick_set(elapsed_ms);
        } else {
            /* No TSC (non-x86): keep the old behaviour exactly -- one tick per
             * call.  Wrong units, but it is what this platform always had, and
             * inventing a different clock for a path nothing runs is worse. */
            tcp_tick_advance();
        }
    }

    /* Step 2 · scan the connection table. */
    uint32_t now = tcp_now_ms();
    int iter_state = -1;
    struct tcp_conn *conn;

    /* tcp_conn_iter(-1) seeds the walk · returns NULL when done. */
    while ((conn = tcp_conn_iter(&iter_state)) != NULL) {
        switch (conn->state) {

        case TCP_STATE_SYN_SENT:
        case TCP_STATE_SYN_RCVD:
        case TCP_STATE_ESTABLISHED:
            /* Retransmit if we have unACKed data and the retx timer expired. */
            /* snd_una < snd_nxt is the whole condition: what is outstanding is
             * described by the retransmit window (rt_buf/rt_seq/rt_len), or is a
             * bare SYN/FIN, both resent at snd_una by tcp_retransmit_from_una.
             * tx_len is the wire-side cache of the FIRST segment only and would
             * wrongly read 0 while later segments are still in flight. */
#ifdef SOTOS_TCP_DROP_ACK_NTH
            /* TEST · why did the retransmit not fire?  Print the three terms of
             * the condition once a second so "it did not run" becomes "this
             * term was false and here is its value". */
            if (conn->snd_una < conn->snd_nxt) {
                static uint32_t s_last;
                if (now - s_last > 1000u) {
                    s_last = now;
                    printf("[tcp-test] retx-cond: unacked=%u tx_len=%u now=%u last_tx=%u delta=%u need>%u\n",
                           (unsigned)(conn->snd_nxt - conn->snd_una),
                           (unsigned)conn->tx_len, (unsigned)now,
                           (unsigned)conn->last_tx_ms,
                           (unsigned)(now - conn->last_tx_ms),
                           (unsigned)TCP_RETX_TICKS);
                }
            }
#endif
            if (conn->snd_una < conn->snd_nxt &&
                (now - conn->last_tx_ms) > TCP_RETX_TICKS) {
                if (conn->retx_count >= TCP_RETX_MAX) {
                    /* Peer is gone · stop the storm: RST + free the slot. */
                    printf("[tcp-timer] conn=%d retx cap (%u) · RST + free\n",
                           iter_state, (unsigned)conn->retx_count);
                    tcp_send_segment(conn, TCP_FLAG_RST, NULL, 0);
                    tcp_conn_free(conn);
                    break;
                }
                conn->retx_count++;
                printf("[tcp-timer] retx conn=%d seq=%u len=%u (try %u/%u)\n",
                       iter_state,
                       (unsigned)conn->snd_una,
                       (unsigned)(conn->rt_len > conn->snd_una - conn->rt_seq
                                   ? conn->rt_len - (conn->snd_una - conn->rt_seq) : 0),
                       (unsigned)conn->retx_count, (unsigned)TCP_RETX_MAX);
                /* tcp_send_segment refreshes conn->last_tx_ms internally, so
                 * we won't busy-loop retransmitting on the next tick. */
                tcp_retransmit_from_una(conn);
            }
            /* IDLE REAP · ESTABLISHED with no unACKed data, silent for too long, and
             * not the protected live shell → a stuck/abandoned conn leaking a slot. */
            /* Una conexion de un fd del invitado no es un handshake abandonado: la
             * cierra el invitado (o su exit).  Antes un SSH a github abierto, un
             * keep-alive o un read() que esperaba mas de 30 s recibian un RST. */
            else if (conn->state == TCP_STATE_ESTABLISHED && !conn->app_owned &&
                     conn->snd_una == conn->snd_nxt &&
                     ((now - conn->last_tx_ms) > TCP_PROTECTED_MAX_IDLE_TICKS ||
                      ((now - conn->last_tx_ms) > TCP_IDLE_TICKS &&
                       !tcp_conn_protected(conn->conn_id)))) {
                printf("[tcp-timer] conn=%d idle %u ticks%s · RST + free\n",
                       iter_state, (unsigned)(now - conn->last_tx_ms),
                       tcp_conn_protected(conn->conn_id)
                           ? " (live shell past the exemption ceiling · freeing the slot)"
                           : " (no progress) · stuck/abandoned");
                tcp_send_segment(conn, TCP_FLAG_RST, NULL, 0);
                tcp_conn_free(conn);
                break;
            }
            break;

        case TCP_STATE_CLOSE_WAIT:
            /* The peer closed; the deception session is over (its reply went out before the
             * peer's FIN), but the app never calls close — so complete the passive close
             * here: send our FIN (→ LAST_ACK).  Otherwise the conn leaks in CLOSE_WAIT,
             * where rapid sequential recon sessions (T3) accumulated.
             *
             * A live shell too.  It used to be exempt, with no ceiling: a client that died without
             * saying goodbye left its shell alive forever, and four of those took every shell the
             * decoy has (S-046).  An SSH client never half-closes; a real sshd ends there. */
            if ((now - conn->last_tx_ms) > TCP_CLOSE_WAIT_TICKS && !conn->app_owned
#ifdef MUT_TCP_SHELL_OUTLIVES_CLIENT
                && !tcp_conn_protected(conn->conn_id)
#endif
               ) {
                extern void sotnet_tcp_close(struct tcp_conn *);
                sotnet_tcp_close(conn);          /* CLOSE_WAIT → LAST_ACK (FIN sent) */
            }
            break;

        case TCP_STATE_FIN_WAIT_1:
        case TCP_STATE_FIN_WAIT_2:
        case TCP_STATE_CLOSING:
        case TCP_STATE_LAST_ACK:
            /* Close handshake stalled (peer gone / not ACKing our FIN).  Reclaim the slot
             * after a grace period rather than leak it; a normal close finishes far sooner
             * via tcp_close.c (LAST_ACK → CLOSED → free) or TIME_WAIT. */
            if ((now - conn->last_tx_ms) > TCP_IDLE_TICKS) {
                printf("[tcp-timer] conn=%d close stalled (state=%d) · free\n",
                       iter_state, (int)conn->state);
                tcp_conn_free(conn);
            }
            break;

        case TCP_STATE_TIME_WAIT:
            if ((now - conn->time_wait_tick) > TCP_TIME_WAIT_TICKS) {
                printf("[tcp-timer] TIME_WAIT done · freed\n");
                tcp_conn_free(conn);
            }
            break;

        default:
            /* CLOSED, LISTEN, FIN_WAIT_*, CLOSE_WAIT, CLOSING, LAST_ACK ·
             * no timer-driven action in this phase. */
            break;
        }
    }
}
