/*
 * sotOs · sotOs-anomaly · external anomaly process.
 *
 * Receives ORCH_OP_ANOMALY_EVENT IPCs from orch, evaluates rules.
 * Spec B · sync-origin kinds (WRITE/UNLINK/CRED/EXEC) fold into a unified
 * weighted suspicion score (T1=20 → Tier 1, T2=40 → Tier 2) and reply the
 * authoritative target tier in MR(0) for lucas to apply locally — no
 * orch_ep callback (avoids the orch-blocked deadlock).  Async kinds
 * (NET_PRECOMMIT/CURVATURE/DNS_HIT/TCP_OPEN/MSYSCALL) still drive promotion
 * via ORCH_OP_PROMOTE_TIER over the delegated callback EP.
 *
 * argv[0] = "sotOs-anomaly"
 * argv[1] = event EP cap slot (anomaly sot_Recvs on this)
 * argv[2] = callback EP cap slot (anomaly sot_Calls this for PROMOTE_TIER)
 * argv[3] = procd EP cap slot, badge 0xA009 · for OP_REBIND_FUNCTOR, which
 *           nothing sends today.  Tiers are not recorded from here: orch
 *           does it, before it applies the tier this service answers.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <sot/types.h>
#include <sot/ipc.h>
#include <orch/proto.h>
#include <procd/proto.h>
#include <anomaly/score.h>
/*  · PR 4 · anomaly writer · mirror events to the sotfs WAL over the
 * orch listen EP via SOTFS_OP_WAL_LOG.  anomaly is a separate process
 * that does NOT link sotos-sotfs, so the WAL log path is pure IPC. */
#include <sotfs/wal.h>
#include <sotfs/wal_ipc.h>

/* anomaly-side WAL writer state · gated by g_wal_attached, populated
 * at startup from argv[4].  The IPC stub sot_Calls orch's listen EP
 * with SOTFS_OP_WAL_LOG and packs the 24 B anomaly_ev payload into
 * 3 MRs (MR(2..4)).  Mirrors the procd writer in src/procd/main.c. */
int g_wal_attached = 0;
static sot_cap_t g_sotfs_wal_ep = 0;

static void __attribute__((unused))
anomaly_wal_log_ev(const sotfs_wal_payload_anomaly_ev_t *p) {
    sot_msg_t _m = {0};
    if (!g_wal_attached || g_sotfs_wal_ep == 0 || p == NULL) return;
    _Static_assert(sizeof(sotfs_wal_payload_anomaly_ev_t) == 24,
                   "anomaly_ev must remain 24 B for 3-MR packing");
    const uint64_t *src = (const uint64_t *)p;
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)SOTFS_OP_WAL_LOG));
    sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)SOTFS_WAL_KIND_ANOMALY_EV));
    for (int i = 0; i < 3; i++) {
        sot_msg_set(&_m, 2 + i, (uint64_t)((sot_word_t)src[i]));
    }
    _m.label = SOTFS_OP_WAL_LOG;
    _m.len = 5;
    sot_msg_call(g_sotfs_wal_ep, &_m);
}

/* Kind → name, for the operator log.  The event line printed "kind=19" and
 * left whoever was reading it to go look the number up in orch/proto.h; the
 * whole point of an operator timeline is that it reads without a decoder. */
static const char *anomaly_kind_name(int kind) {
    switch (kind) {
        case ANOMALY_EV_WRITE:            return "write";
        case ANOMALY_EV_OPERATOR_PROMOTE: return "operator-promote";
        case ANOMALY_EV_PLEDGE_VIOLATION: return "pledge-violation";
        case ANOMALY_EV_NET_PRECOMMIT:    return "net-precommit";
        case ANOMALY_EV_CURVATURE:        return "curvature";
        case ANOMALY_EV_DNS_HIT:          return "dns-hit";
        case ANOMALY_EV_TCP_OPEN:         return "tcp-open";
        case ANOMALY_EV_MSYSCALL:         return "msyscall";
        case ANOMALY_EV_CRED_ACCESS:      return "cred-access";
        case ANOMALY_EV_UNLINK:           return "unlink";
        case ANOMALY_EV_EXEC:             return "exec";
        case ANOMALY_EV_PRIVOP_ATTEMPT:   return "privop-attempt";
        case ANOMALY_EV_CRED_CHANGE:      return "cred-change";
        case ANOMALY_EV_PERSISTENCE_INSTALL: return "persistence-install";
        default:                          return "?";
    }
}

/* The tier is DECIDED here and RECORDED by whoever applies it: orch asks procd before it changes a
 * box (ADR 0013, decision 4).  This service used to write to procd as well, on its own, and the
 * record was then wrong whenever orch did not follow: an SSH session is born in Tier 2, its score
 * starts at 0, and the first Tier 1 it reached was written over the 2.  One writer. */

int main(int argc, char *argv[]) {
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0;
    sot_cap_t recv_ep    = (argc > 1) ? (sot_cap_t)atol(argv[1]) : 0;
    sot_cap_t orch_ep    = (argc > 2) ? (sot_cap_t)atol(argv[2]) : 0;
    sot_cap_t procd_ep   = (argc > 3) ? (sot_cap_t)atol(argv[3]) : 0;
    /*  · PR 4 · WAL EP slot (orch listen, unbadged copy minted by root).
     * 0 = WAL IPC disabled · g_wal_attached stays 0 and the mirror call
     * inside the dispatch loop becomes a no-op. */
    sot_cap_t wal_ep     = (argc > 4) ? (sot_cap_t)atol(argv[4]) : 0;

    if (recv_ep == 0) {
        printf("[anomaly-ext] FATAL · no event EP in argv[1]\n");
        /* Suspend rather than return so the process stays alive. */
        while (1) sot_yield();
        return 1;
    }

    if (wal_ep != 0) {
        g_sotfs_wal_ep = wal_ep;
        /* PR 4 · DEFER the gate flip · synchronous WAL IPC back into orch
         * would deadlock during anomaly-event handling because orch /
         * lucas invokes anomaly via sot_Call and blocks waiting for
         * anomaly's reply.  A anomaly→orch WAL call inside that window
         * cannot complete.  Coverage parity is achieved by the
         * sotguard_emit hook (in orch's address space, direct call · no
         * IPC) which fires before the anomaly-ext IPC at every emitter
         * site.  PR 5 lands the async SHM-ring transport that lifts the
         * deadlock and flips this gate. */
        g_wal_attached = 0;
        printf("[anomaly-ext] WAL EP captured · wal_ep=%lu (g_wal_attached=0 · IPC deferred to PR 5)\n",
               (unsigned long)wal_ep);
    } else {
        printf("[anomaly-ext] WAL writer disabled · no wal_ep in argv[4]\n");
    }

    printf("[anomaly-ext] spawned · receiving on EP slot=%lu · orch callback EP=%lu · procd EP=%lu · wal EP=%lu\n",
           (unsigned long)recv_ep, (unsigned long)orch_ep,
           (unsigned long)procd_ep, (unsigned long)wal_ep);

    while (1) {
        sot_word_t badge = 0;
        sot_msg_recv(recv_ep, &_m);
        badge = (sot_word_t)_m.badge;
        _lbl_info = _m.label;
        sot_word_t op = _lbl_info;

        /* §5e · the badge came out of sot_Recv and was thrown away. root
         * mints this endpoint into orch carrying BADGE_ORCH_ANOMALY_EVENT, so
         * anything arriving without it is not orch · and this process decides
         * tier promotions, so who is telling it is not a detail. */
        if (badge != BADGE_ORCH_ANOMALY_EVENT) {
            printf("[anomaly-ext] event badge=0x%lx (expected 0x%x) · refused\n",
                   (unsigned long)badge, BADGE_ORCH_ANOMALY_EVENT);
            sot_msg_init(&_m, 0);
            _m.label = 1;
            _m.len = 0;
            sot_msg_reply(&_m);
            continue;
        }

        if (op != ORCH_OP_ANOMALY_EVENT) {
            printf("[anomaly-ext] unknown op=%lu · ignoring\n", (unsigned long)op);
            sot_msg_init(&_m, 0);
            _m.label = 0;
            _m.len = 0;
            sot_msg_reply(&_m);
            continue;
        }

        /* Event payload: MR(0) = pid, MR(1) = event_kind, MR(2) = arg */
        int pid  = (int)sot_msg_get(&_m, 0);
        int kind = (int)sot_msg_get(&_m, 1);
        sot_word_t arg = sot_msg_get(&_m, 2);

        printf("[anomaly-ext] event pid=%d kind=%d(%s) arg=%lu\n",
               pid, kind, anomaly_kind_name(kind), (unsigned long)arg);

        /*  · PR 4 · WAL mirror is INTENTIONALLY NOT performed here.
         * Calling sot_Call(g_sotfs_wal_ep) inside this loop would
         * deadlock because orch is blocked waiting for OUR reply (the
         * ANOMALY_EVENT IPC is a synchronous call from orch / lucas).
         * Orch's listen-EP is not in sot_Recv during that window so a
         * anomaly→orch WAL call would never complete.  The equivalent
         * coverage is achieved by the sotguard_emit hook in
         * src/sotguard/event_bus.c · lucas-side emitters call it
         * BEFORE sot_Call(anomaly_ep), so the WAL append happens in
         * orch's address space (direct sotos-sotfs link) where no IPC
         * is needed.  anomaly-ext's g_wal_attached + g_sotfs_wal_ep
         * stay populated for future post-reply mirror points (e.g.
         * tier-promote decisions) once the IPC ordering can guarantee
         * orch is back in sot_Recv. */

        /* sotNet- Phase 3 · NET_PRECOMMIT must reply with a decision
         * BEFORE the caller can proceed.  Handle it first, then continue
         * to skip the default fire-and-forget reply below. */
        if (kind == ANOMALY_EV_NET_PRECOMMIT) {
            uint32_t dst_ip_be = (uint32_t)sot_msg_get(&_m, 2);
            uint32_t len       = (uint32_t)sot_msg_get(&_m, 3);
            int promote_tier;            /* reply MR(1) · 0 = none · the emitter in orch applies it */
            const char *reason;
            int decision = anomaly_net(pid, dst_ip_be, len, orch_ep != 0, &promote_tier, &reason);
            if (promote_tier)
                printf("[tier2-auto] pid=%d escalated via NET_PRECOMMIT (cumulative %u B)\n",
                       pid, anomaly_bytes_out(pid));

            printf("[anomaly-ext] net pre-commit · pid=%d dst=0x%x len=%u · decision=%s (%s · cum=%u)\n",
                   pid, dst_ip_be, len,
                   decision == 0 ? "COMMIT"
                                 : (decision == 2 ? "SYNTH" : "ABORT"),
                   reason,
                   anomaly_bytes_out(pid));
            sot_msg_init(&_m, 0);
            /* Reply · MR(0) = decision, MR(1) = reply-driven promote tier (0 = none). */
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)decision));
            sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)promote_tier));
            _m.label = 0;
            _m.len = 2;
            sot_msg_reply(&_m);
            continue;  /* skip default reply at end of loop */
        }

        /* sotFS- · CURVATURE event · audit-log rule firings from graph_curvature.c. */
        if (kind == ANOMALY_EV_CURVATURE) {
            /* MR(2) = rule kind (1=RANSOMWARE, 2=LATERAL), MR(3) = severity */
            uint32_t rule_kind = (uint32_t)sot_msg_get(&_m, 2);
            uint32_t severity  = (uint32_t)sot_msg_get(&_m, 3);
            const char *rule_name = (rule_kind == 1) ? "RANSOMWARE"
                                  : (rule_kind == 2) ? "LATERAL"
                                                      : "UNKNOWN";
            printf("[anomaly-ext] curvature alert · pid=%d rule=%s severity=%u\n",
                   pid, rule_name, severity);

            /* CURVATURE-AUTOPROMOTE · if a real RANSOMWARE (1) or LATERAL (2)
             * signature fires AND we can attribute it to a sotbox pid,
             * escalate to Tier-2 so the isolated-write path deception layer
             * engages.  Single-fire per pid via promoted[].  Boot-time
             * curvature events from lazy_init carry pid=0 and remain
             * audit-only · the gate `pid >= 1` keeps the rule dormant
             * until a sotbox is actually attributed. */
            int curv_promote = 0;  /* reply MR(0) · reply-driven tier (no orch_ep callback) */
            if (rule_kind >= 1 && rule_kind <= 2 && orch_ep != 0 && anomaly_escalate_once(pid, kind)) {
                curv_promote = 2;  /* Tier-2 · isolated-write path · applied by the emitter */
                printf("[tier2-auto] pid=%d escalated via CURVATURE (rule=%s)\n",
                       pid, rule_name);
            }
            sot_msg_init(&_m, 0);
            /* Reply · MR(0) = reply-driven promote tier (0 = audit-only, no change). */
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)curv_promote));
            _m.label = 0;
            _m.len = 1;
            sot_msg_reply(&_m);
            continue;  /* skip default reply at end of loop */
        }

        /* sotNet- Phase 2 · DNS_HIT event · audit-log canary-domain lookups.
         * MR(0) = pid (DNS-PID-PREWORK · 0 = operator/bootstrap, >0 = sotbox)
         * MR(2) = ip_be (synth A record, network byte order)
         * MR(3..9) = domain bytes 0..55, packed 8 bytes per word (null-padded). */
        if (kind == ANOMALY_EV_DNS_HIT) {
            uint32_t ip_be = (uint32_t)sot_msg_get(&_m, 2);
            char     domain[57];
            memset(domain, 0, sizeof(domain));
            for (int i = 0; i < 7; ++i) {
                sot_word_t w = sot_msg_get(&_m, 3 + i);
                memcpy(domain + i * 8, &w, 8);
            }
            domain[56] = '\0';
            /* DNS-PID-PREWORK · keep the "operator-lookup canary-domain=" tag
             * (smoke regression depends on it) when pid==0; emit a sotbox-pid
             * tagged variant when the future interceptor passes a real pid. */
            if (pid == 0) {
                printf("[anomaly-ext] DNS HIT · operator-lookup canary-domain=%s ip=%u.%u.%u.%u (auditing only)\n",
                       domain,
                       ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                       (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            } else {
                printf("[anomaly-ext] DNS HIT · pid=%d canary-domain=%s ip=%u.%u.%u.%u (auditing only)\n",
                       pid, domain,
                       ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                       (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            }
            /* DNS-PID-PREWORK · DORMANT Tier-2 auto-promote rule.  When a real
             * sotbox pid arrives via the future lucas_sys_sendto UDP:53
             * interceptor, escalate the offending sotbox to Tier-2 (Mirror
             * Synth).  Today all callers pass pid=0 (operator / bootstrap),
             * so anomaly_tracked() keeps the rule dormant. */
            int dns_promote = 0;  /* reply MR(0) · reply-driven tier (no orch_ep callback) */
            if (orch_ep != 0 && anomaly_escalate_once(pid, kind)) {
                dns_promote = 2;   /* Tier-2 · isolated-write path · applied by the emitter */
                printf("[tier2-auto] pid=%d escalated via DNS_HIT (canary domain)\n",
                       pid);
            }
            sot_msg_init(&_m, 0);
            /* Reply · MR(0) = reply-driven promote tier (0 = audit-only, no change). */
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)dns_promote));
            _m.label = 0;
            _m.len = 1;
            sot_msg_reply(&_m);
            continue;  /* skip default reply at end of loop */
        }

        /* OBSD- MSYSCALL · syscall-site RIP outside ELF text range ·
         * shellcode signature · auto-promote to Tier-2 (isolated-write path).
         * MR(0) = pid, MR(2) = rip, MR(3) = sysno.  Single-fire per pid
         * via promoted[].  Audit-log when pid is unattributed (0). */
        if (kind == ANOMALY_EV_MSYSCALL) {
            uint32_t rip   = (uint32_t)sot_msg_get(&_m, 2);
            uint32_t sysno = (uint32_t)sot_msg_get(&_m, 3);
            printf("[anomaly-ext] MSYSCALL · pid=%d rip=0x%x sysno=%u\n",
                   pid, rip, sysno);
            int msys_promote = 0;  /* reply MR(0) · reply-driven tier (no orch_ep callback) */
            if (orch_ep != 0 && anomaly_escalate_once(pid, kind)) {
                msys_promote = 2;  /* Tier-2 · applied by the emitter */
                printf("[tier2-auto] pid=%u escalated via MSYSCALL (shellcode rip=0x%x)\n",
                       (unsigned int)pid, rip);
            }
            sot_msg_init(&_m, 0);
            /* Reply · MR(0) = reply-driven promote tier (0 = audit-only, no change). */
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)msys_promote));
            _m.label = 0;
            _m.len = 1;
            sot_msg_reply(&_m);
            continue;
        }

        /* Spec B · sync-origin kinds ride a lucas Call and the reply
         * carries the authoritative target tier in MR(0); lucas applies
         * it locally (no orch_ep callback · that avoids the orch-blocked
         * deadlock).  WRITE/CRED/UNLINK are emitted today; EXEC lands in
         * PR 5. */
        /* PRIVOP_ATTEMPT / CRED_CHANGE / PERSISTENCE_INSTALL are emitted with
         * anomaly_forward_sync() too, and lucas reads the target tier from
         * MR(0) of the reply.  They used to be missing from this list, fell
         * through to the zero-length "reply immediately" below, and lucas then
         * read back its OWN request MR(0) -- the synthetic pid -- as the target
         * tier: pid 3 was "promoted" Tier 2 -> 3 by apk's mount(/proc) probe,
         * which silently disabled every `tier == 2` rule for that box. */
        if (kind == ANOMALY_EV_WRITE || kind == ANOMALY_EV_UNLINK ||
            kind == ANOMALY_EV_CRED_ACCESS || kind == ANOMALY_EV_EXEC ||
            kind == ANOMALY_EV_PRIVOP_ATTEMPT || kind == ANOMALY_EV_CRED_CHANGE ||
            kind == ANOMALY_EV_PERSISTENCE_INSTALL) {
            uint32_t lucas_count = (uint32_t)sot_msg_get(&_m, 3);
            uint32_t pd_slot     = (uint32_t)sot_msg_get(&_m, 4);
            int sync_target = anomaly_sync(pid, kind, sot_msg_get(&_m, 2) & 1u, lucas_count, pd_slot);
            sot_msg_init(&_m, 0);
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)sync_target));
            _m.label = 0;
            _m.len = 1;
            sot_msg_reply(&_m);
            continue;
        }

        /* sotNet--2 · TCP open audit + auto-promote on non-local connect.
         *   MR(0) = origin_pid · MR(2) = remote_ip_be (NBO)
         *   MR(3) = (remote_port_be << 16) | local_port_be (both BE, packed)
         * REPLY-DRIVEN: returns the promote tier in MR(0) (NO sot_Call(orch_ep)
         * · that re-entrant Call deadlocks when the connect originates inside
         * orch, e.g. a nested egress fault loop).  The in-orch tcp_audit emitter
         * applies it via orch_anomaly_apply_promote(). */
        if (kind == ANOMALY_EV_TCP_OPEN) {
            uint32_t rip_be     = (uint32_t)sot_msg_get(&_m, 2);
            uint32_t ports_pack = (uint32_t)sot_msg_get(&_m, 3);
            uint16_t rport_be   = (uint16_t)((ports_pack >> 16) & 0xFFFF);
            uint16_t lport_be   = (uint16_t)( ports_pack        & 0xFFFF);
            uint16_t rport_h    = (uint16_t)(((rport_be & 0xFF) << 8) | ((rport_be >> 8) & 0xFF));
            uint16_t lport_h    = (uint16_t)(((lport_be & 0xFF) << 8) | ((lport_be >> 8) & 0xFF));
            printf("[anomaly-ext] TCP open · pid=%d remote=%u.%u.%u.%u:%u local=:%u\n",
                   pid, rip_be & 0xFF, (rip_be >> 8) & 0xFF,
                   (rip_be >> 16) & 0xFF, (rip_be >> 24) & 0xFF, rport_h, lport_h);

            int tcp_promote = 0;  /* reply MR(0) · reply-driven tier */
            /* TCP-OPEN-AUTOPROMOTE · attributed connect to a non-local IP
             * escalates the sotbox to Tier-2.  Local 10.x.x.x = QEMU subnet ·
             * always safe.  Single-fire per pid via promoted[]. */
            if (orch_ep != 0 && (uint8_t)(rip_be & 0xFFu) != 10 && anomaly_escalate_once(pid, kind)) {
                tcp_promote = 2;
                printf("[tier2-auto] pid=%d escalated via TCP_OPEN to non-local IP\n", pid);
            }
            sot_msg_init(&_m, 0);
            /* Reply · MR(0) = reply-driven promote tier (0 = audit-only, no change). */
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)tcp_promote));
            _m.label = 0;
            _m.len = 1;
            sot_msg_reply(&_m);
            continue;
        }

        /* Reply immediately so orch is not blocked (non-precommit events). */
        sot_msg_init(&_m, 0);
        _m.label = 0;
        _m.len = 0;
        sot_msg_reply(&_m);

        if (kind == ANOMALY_EV_OPERATOR_PROMOTE) {
            printf("[anomaly-ext] operator promoted pid=%d to tier=%lu\n",
                   pid, (unsigned long)arg);
        } else if (kind == ANOMALY_EV_PLEDGE_VIOLATION) {
            printf("[anomaly-ext] pid=%d pledge violation · sysno=%lu (tier already promoted by dispatcher)\n",
                   pid, (unsigned long)sot_msg_get(&_m, 2));
        }
    }
    return 0;
}
