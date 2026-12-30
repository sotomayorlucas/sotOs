/* sotOs · el final de una conexion de la que cuelga un shell.
 *
 * El cliente que se cae sin despedirse deja solo un FIN.  Un sshd termina la sesion ahi; el señuelo la dejaba viva para
 * siempre, y tiene lugar para cuatro (S-046).  Y muera como muera, el cierre sale a la telemetria una vez (S-047). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotnet/tcp_conn.h>
#include <sotnet/tcp.h>

static int fin_sent, rst_sent, hangups, closes;
static uint64_t closed_in;
int virtio_net_tx(const uint8_t *f, size_t len)
{
    (void)len;
    const uint8_t fl = f[14 + 20 + 13];
    fin_sent += fl & 1; rst_sent += (fl >> 2) & 1;
    return 0;
}
void virtio_net_get_mac(uint8_t o[6]) { memset(o, 0x52, 6); }
int sotnet_route_lookup(uint32_t ip, uint8_t m[6]) { (void)ip; (void)m; return -1; }
uint32_t sotnet_get_our_ip(void) { return 0x0a000001; }
int g_orch_quiet = 1;
void orch_inbound_push(uint16_t a, uint16_t b, const uint8_t *p, uint32_t n) { (void)a; (void)b; (void)p; (void)n; }
void sottrace_cadence_segment(uint16_t a, uint32_t n) { (void)a; (void)n; }
void sottrace_capture_append(uint32_t a, int d, const uint8_t *p, uint32_t n) { (void)a; (void)d; (void)p; (void)n; }
void trace_emit_close(int s, uint32_t p, uint16_t c, uint64_t in, uint64_t out) { (void)s; (void)p; (void)c; (void)out; closes++; closed_in = in; }
/* todas las de aca tienen un shell vivo: es el caso que no terminaba nunca */
int tcp_conn_protected(uint16_t id) { (void)id; return 1; }
void tcp_conn_closed_notify(uint16_t id) { (void)id; hangups++; }
/* un reloj rapido: un milisegundo de TCP cada mil ciclos */
void lucas_clock_params(uint64_t *boot, uint64_t *hz) { *boot = 0; *hz = 1000000; }

static int checks, fails;
#define IS(got, want, m) do { checks++; if ((long)(got) != (long)(want)) { printf("FAIL · %s: %ld en vez de %ld\n", m, (long)(got), (long)(want)); fails++; } } while (0)

static void later(uint32_t ms) { const uint32_t t = tcp_now_ms(); while (tcp_now_ms() - t < ms) tcp_timer_tick(); }

static struct tcp_conn *shell(uint16_t id)
{
    struct tcp_conn *c = tcp_conn_alloc();
    c->in_use = 1; c->state = TCP_STATE_ESTABLISHED; c->conn_id = id; c->local_port_be = 22 << 8;
    c->snd_una = c->snd_nxt = 1000; c->rcv_nxt = 5; c->rx_bytes = 2262; c->last_tx_ms = tcp_now_ms(); c->told = 1;
    fin_sent = rst_sent = hangups = closes = 0;
    return c;
}

int main(void)
{
    tcp_timer_tick();
    struct tcp_conn *c = shell(1);
    later(9000);
    IS(c->state, TCP_STATE_ESTABLISHED, "un shell quieto, con el cliente ahi, sigue");
    c->state = TCP_STATE_CLOSE_WAIT; c->last_tx_ms = tcp_now_ms();       /* llego su FIN */
    later(500);
    IS(c->state, TCP_STATE_CLOSE_WAIT, "no se apura: lo que estaba por salir sale");
    later(3000);
    IS(c->state, TCP_STATE_LAST_ACK, "y despues se termina");
    IS(fin_sent, 1, "con un FIN");
    tcp_close_on_finack(c, (const uint8_t *)"", 0);
    IS(hangups, 1, "el shell se entera de que se quedo sin terminal");
    IS(closes, 1, "el cierre sale una vez");
    IS(closed_in, 2262, "con lo que habia recibido");
    IS(c->in_use, 0, "y el lugar queda libre");

    c = shell(2);
    tcp_conn_free(c);                                                    /* un RST, un tope de retransmisiones */
    IS(closes, 1, "una muerte brusca tambien cierra en la telemetria");
    IS(hangups, 1, "y tambien cuelga");

    c = shell(3); c->told = 0;
    tcp_conn_free(c);
    IS(closes, 0, "de una que nunca se anuncio no se anuncia el cierre");

    c = shell(4); c->state = TCP_STATE_CLOSE_WAIT; c->last_tx_ms = tcp_now_ms();
    later(2500);
    later(31000);                                                        /* nadie contesta nuestro FIN */
    IS(c->in_use, 0, "si no contesta ni el FIN, se libera igual");
    IS(closes, 1, "y se cierra una sola vez");
    printf("[tcp-hangup] %d comprobaciones, %d fallan\n", checks, fails);
    return fails != 0;
}
