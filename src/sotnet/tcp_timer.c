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
 * NOTE on units · "ticks" are NOT real milliseconds.  They are increments of
 * the poll-loop counter and fire much faster than wall-clock seconds in QEMU.
 * The 1000/60000 thresholds are tuning knobs · δ-1 accepts aggressive retx
 * and fast TIME_WAIT cleanup as a deliberate trade-off.
 *
 * Bounded, no malloc, C11.  Single-threaded use from orch's fault loop.
 */

#include <sotnet/tcp.h>
#include <sotnet/tcp_conn.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

/* Tuning knobs · see header comment for "ticks vs ms" caveat. */
#define TCP_RETX_TICKS       1000u
#define TCP_TIME_WAIT_TICKS  60000u
/* Cap consecutive unACKed retransmits.  Without it an abandoned/half-open peer
 * (a port scan, a bare TCP probe, an ssh that drops mid-banner) leaves a segment
 * retransmitting FOREVER — flooding the log and wedging the single-threaded
 * honeypot so new connections can't be served.  After the cap we give up: RST the
 * peer + free the slot. */
#define TCP_RETX_MAX         8u

void tcp_timer_tick(void)
{
    /* Step 1 · always advance the monotonic counter first.  Scaffold's weak
     * default did this; we MUST preserve it so last_tx_ms comparisons stay
     * meaningful for the rest of the TCP code. */
    tcp_tick_advance();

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
                       (unsigned)conn->tx_len,
                       (unsigned)conn->retx_count, (unsigned)TCP_RETX_MAX);
                /* tcp_send_segment refreshes conn->last_tx_ms internally, so
                 * we won't busy-loop retransmitting on the next tick. */
                tcp_send_segment(conn, conn->tx_flags,
                                 conn->tx_buf, conn->tx_len);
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
