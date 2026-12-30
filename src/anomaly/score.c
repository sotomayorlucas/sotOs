/* sotOs · el contrato esta en include/anomaly/score.h */
#include <anomaly/score.h>
#include <orch/proto.h>
#include <stdio.h>
#include <string.h>

/* El pid es la ranura mas uno: el ultimo es SOTBOX_MAX_SLOTS, no uno menos. */
#ifndef MUT_ANOMALY_LAST_BOX
#define PIDS (SOTBOX_MAX_SLOTS + 1)
#else
#define PIDS SOTBOX_MAX_SLOTS
#endif

static struct box {
    uint32_t score, writes, procd_slot, bytes_out;
    uint32_t unlink_run, since_unlink;      /* borrados seguidos · eventos desde el ultimo */
    uint8_t  tier;                          /* el mas alto que ya se contesto */
    bool     escalated;
} g_box[PIDS];

bool anomaly_tracked(int pid) { return pid >= 1 && pid < PIDS; }
uint32_t anomaly_bytes_out(int pid) { return pid >= 0 && pid < PIDS ? g_box[pid].bytes_out : 0; }

/* Los aportes son CUENTAS DE EVENTOS, nunca bytes.  El recargo por rafaga de borrados sale de
 * anomaly_sync, no de aca. */
uint32_t anomaly_weight(int kind)
{
    switch (kind) {
    case ANOMALY_EV_WRITE:       return 1;
    case ANOMALY_EV_UNLINK:      return 2;
    case ANOMALY_EV_EXEC:        return 8;
    /* Un solo `su` hace tres (setgroups, setgid, setuid) y llega a 24: pasa T1 y no T2.  El invitado ya
     * es root, asi que un setuid es interesante antes que alarmante; insistir si escala. */
    case ANOMALY_EV_CRED_CHANGE: return 8;
    case ANOMALY_EV_CRED_ACCESS: return 15;
    /* El sitio que lo emite esta gateado a Tier 2: cuando dispara, la caja ya esta ahi.  El peso marca
     * la sesion, no finge una promocion. */
    case ANOMALY_EV_PERSISTENCE_INSTALL: return ANOMALY_T1_THRESHOLD;
    case ANOMALY_EV_NET_PRECOMMIT:
    case ANOMALY_EV_CURVATURE:
    case ANOMALY_EV_DNS_HIT:
    case ANOMALY_EV_TCP_OPEN:
    case ANOMALY_EV_MSYSCALL:
    /* Buscar la superficie del nucleo (cargar un modulo, montar, reiniciar) es la señal menos ambigua que
     * recibe el sistema: ninguna carga legitima de un señuelo lo hace. */
    case ANOMALY_EV_PRIVOP_ATTEMPT: return ANOMALY_T2_THRESHOLD;
    default: return 0;
    }
}

static int fold(int pid, int kind, uint32_t bonus)
{
    struct box *b = &g_box[pid];
    b->score += anomaly_weight(kind) + bonus;
    int target = b->score >= ANOMALY_T2_THRESHOLD ? 2 : b->score >= ANOMALY_T1_THRESHOLD ? 1 : 0;
    if (target <= b->tier) return 0;
    b->tier = (uint8_t)target;
    printf("[anomaly-ext] pid=%d score=%u → Tier %d (T1=%u T2=%u)\n",
           pid, b->score, target, ANOMALY_T1_THRESHOLD, ANOMALY_T2_THRESHOLD);
    return target;
}

/* ¿La ranura la tomo OTRA caja?  Dos señales, porque una sola se escapaba: el contador monotonico de
 * escrituras retrocede, pero una caja que crea y borra sin escribir manda siempre 0 y heredaba el
 * puntaje de la anterior.  Medido: el fixture de ransomware tomo el pid de otra que ya estaba en Tier 2,
 * `target > tier` fue falso en los ocho borrados y la caja borro los ocho archivos sin que nada la
 * tocara.  La ranura de procd es unica por arranque de caja y no tiene ese punto ciego; el contador
 * queda por si el aviso a procd fallo y la ranura es 0. */
static bool other_tenant(const struct box *b, uint32_t lucas_count, uint32_t procd_slot)
{
    if (procd_slot && b->procd_slot && procd_slot != b->procd_slot) return true;
    return lucas_count && lucas_count < b->writes;
}

int anomaly_sync(int pid, int kind, bool cred, uint32_t lucas_count, uint32_t procd_slot)
{
    if (!anomaly_tracked(pid)) return 0;
    struct box *b = &g_box[pid];
    if (other_tenant(b, lucas_count, procd_slot)) {
#ifndef MUT_ANOMALY_KEEPS_BYTES
        memset(b, 0, sizeof *b);
#else
        uint32_t kept = b->bytes_out; memset(b, 0, sizeof *b); b->bytes_out = kept;
#endif
    }
    if (procd_slot) b->procd_slot = procd_slot;
    b->writes = lucas_count ? lucas_count : b->writes + 1;

    uint32_t bonus = 0;
    switch (kind) {
    case ANOMALY_EV_UNLINK: {
        /* Una rafaga de borrados (cada uno a menos de K eventos del anterior) crece mas que linealmente;
         * los de una limpieza, espaciados, se quedan en la base. */
        const uint32_t K = 8, BASE = 2, CAP = BASE * 6;
        if (b->since_unlink > K) b->unlink_run = 0;
        b->unlink_run++;
        b->since_unlink = 0;
        uint32_t step = BASE * b->unlink_run;
        bonus = (step > CAP ? CAP : step) - BASE + (cred ? BASE : 0);
        break;
    }
    case ANOMALY_EV_WRITE:
    case ANOMALY_EV_CRED_ACCESS:
    case ANOMALY_EV_EXEC:
    case ANOMALY_EV_PRIVOP_ATTEMPT:
    case ANOMALY_EV_CRED_CHANGE:
    case ANOMALY_EV_PERSISTENCE_INSTALL:
        b->since_unlink++;
        break;
    default:
        return 0;
    }
    return fold(pid, kind, bonus);
}

bool anomaly_escalate_once(int pid, int kind)
{
    if (!anomaly_tracked(pid) || g_box[pid].escalated) return false;
    g_box[pid].escalated = true;
    (void)fold(pid, kind, 0);        /* el puntaje es la unica verdad, tambien cuando sube por otro lado */
    g_box[pid].since_unlink++;
    return true;
}

int anomaly_net(int pid, uint32_t dst_ip_be, uint32_t len, bool can_promote, int *promote, const char **why)
{
    *promote = 0;
    if (pid >= 0 && pid < PIDS) g_box[pid].bytes_out += len;     /* el 0 no se puntua, pero su tope de bytes si vale */
    uint32_t out = anomaly_bytes_out(pid);
    int decision = ANOMALY_NET_COMMIT;
    *why = "allow";
    if ((dst_ip_be & 0xFF) == 10) { *why = "local-subnet-allow"; return decision; }
    if (len > 256)       { decision = ANOMALY_NET_ABORT; *why = "rate-limit-single-send"; }
    else if (out > 4096) { decision = ANOMALY_NET_ABORT; *why = "rate-limit-cumulative"; }
    /* Salida sostenida: ademas de frenarla, la caja pasa al engaño.  El umbral es mas alto que el del
     * tope para que solo cambie lo que insiste. */
    if (out > 16384 && can_promote && anomaly_escalate_once(pid, ANOMALY_EV_NET_PRECOMMIT)) {
        decision = ANOMALY_NET_SYNTH; *why = "sustained-exfil-synth"; *promote = 2;
    }
    return decision;
}
