/*
 * sotOs · sotNet- Phase 2 · orch-side backends for sotnet weak hooks.
 *
 * This file provides STRONG overrides for the weak symbols declared in
 * the src/sotnet .c files · same pattern as src/lucas/backends_sotfs.c overrides
 * src/sotfs/graph_curvature.c's sotfs_graph_curvature_anomaly_notify.
 *
 * Lives in src/orch/ so it can directly use sotKernel IPC headers without
 * polluting the sotnet sources (which compile against a minimal header
 * set so they can be reused outside the orch binary).
 */

#include <sot/types.h>
#include <sot/ipc.h>
#include <sotnet/dns.h>
#include <orch/proto.h>
#include <string.h>
#include <stdint.h>

/* Anomaly EP accessor lives in src/orch/sotbox_table.c. */
extern sot_cap_t orch_get_anomaly_ep(void);

/* ── sotNet- Phase 2 · DNS canary-hit → anomaly-ext correlation ────── */

/* Strong override of the weak stub in src/sotnet/dns.c.
 * Called by dns_lookup() on every canary-domain HIT.
 * Sends ANOMALY_EV_DNS_HIT to anomaly-ext for audit-logging.
 *
 * MR layout (see proto.h for canonical definition):
 *   MR(0)      = pid (DNS-PID-PREWORK · forwarded from dns_lookup caller;
 *                     0 = operator / bootstrap, >0 = future sotbox interceptor)
 *   MR(1)      = ANOMALY_EV_DNS_HIT
 *   MR(2)      = ip_be (synth A record, network byte order)
 *   MR(3..9)   = domain bytes 0..55, packed 8 bytes per word (null-padded)
 *
 * Total = 10 words.  Same weak/strong pattern as sotfs_graph_curvature_anomaly_notify. */
void sotnet_dns_anomaly_notify(uint32_t pid, const char *domain, uint32_t ip_be)
{
    sot_msg_t _m = {0};
    sot_cap_t ep = orch_get_anomaly_ep();
    if (ep == 0) return;
    /* Pack first 56 bytes of domain into MR(3..9) (7 words · 56 bytes). */
    char buf[56];
    memset(buf, 0, sizeof(buf));
    if (domain) {
        size_t n = strnlen(domain, sizeof(buf) - 1);
        memcpy(buf, domain, n);
    }
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)pid));
    sot_msg_set(&_m, 1, (uint64_t)(ANOMALY_EV_DNS_HIT));
    sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)ip_be));
    for (int i = 0; i < 7; ++i) {
        sot_word_t w = 0;
        memcpy(&w, buf + i * 8, 8);
        sot_msg_set(&_m, 3 + i, (uint64_t)(w));
    }
    /* DNS_HIT is audit-only ("auditing only" · best-effort) and is emitted from
     * the data-path UDP:53 interceptor (lucas_sys_sendto).  Use NBSend, NOT Call:
     * a blocking Call deadlocks when the sotbox's DNS query is driven by a
     * captive orch (e.g. the egress-dns demo fault-loop) — the anomaly-ext
     * server's downstream PROMOTE_TIER Call to orch can't be serviced, so it
     * never replies and the data path stalls before the probe's recvfrom.
     * Fire-and-forget keeps the synth DNS reply (already enqueued) flowing. */
    /* CUANTO PIERDE ESTO, medido sobre logs NORMALIZADOS (contar marcadores
     * sobre el serial crudo da numeros falsos · ver docs/known-gaps.md §9i,
     * donde eso me dio 8%, 38.9% y 16.7% antes de contar bien):
     *
     *   envios espaciados                 22 / 23
     *   segundo de un par pegado           0 / 2
     *   el camino de DATOS (interceptor)   6 / 6
     *
     * O sea que NO pierde al azar: pierde cuando lo apuran. Dos avisos
     * seguidos son una entrega y una perdida, porque el receptor sigue
     * procesando el primero y no volvio a su Recv. Un sot_yield() entre los
     * dos alcanza (18 de 18 con el).
     *
     * Eso generaliza: cualquier sitio del arbol que mande DOS NBSend seguidos
     * esta perdiendo el segundo, y nadie los cuenta.
     *
     * NBSend entrega solo si hay alguien BLOQUEADO en el endpoint en ese
     * instante; si el receptor esta atendiendo otra cosa, el mensaje se cae y
     * nadie se entera. El razonamiento de arriba (no usar Call) sigue siendo
     * correcto, pero la conclusion que faltaba es que "best-effort" aca
     * significa que una alerta de canario DNS tiene ~8% de chance de no llegar
     * al motor de anomalia.
     *
     * El arreglo de fondo --que el aviso viaje por una NOTIFICATION, que es
     * level-triggered y no necesita receptor bloqueado-- NO esta justificado
     * por nada medido: agregaria un objeto de notificacion y un frame
     * compartido al grafo de capacidades para un camino que da 6/6 en la pata
     * que importa. Lo que lo justificaria: que la perdida de envios
     * espaciados se sostenga sobre una muestra mas grande, o una caida en el
     * camino de datos. Ninguna de las dos se vio. */
    _m.label = ORCH_OP_ANOMALY_EVENT;
    _m.len = 10;
    sot_msg_nbsend(ep, &_m);
}
