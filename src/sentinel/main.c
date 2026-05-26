/*
 * sotOs · sotOs-sentinel · external sentinel process.
 *
 * Receives ORCH_OP_SENTINEL_EVENT IPCs from orch, evaluates rules
 * (currently: write_count > SENTINEL_EXT_WRITE_THRESHOLD → promote Tier 1),
 * sends ORCH_OP_PROMOTE_TIER back to orch via the delegated callback EP.
 *
 * argv[0] = "sotOs-sentinel"
 * argv[1] = event EP cap slot (sentinel seL4_Recvs on this)
 * argv[2] = callback EP cap slot (sentinel seL4_Calls this for PROMOTE_TIER)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

/* S-THRESH · per-pid write threshold for the Tier-0 → Tier-1 auto-promote
 * rule.  Raised 5 → 50 so that the agent_deception demo (inject-script
 * /agent_deception.py) does NOT fire promotion during Python stdlib boot
 * (~20 prints) + Stage 1 (2 prints) + Stage 2 (3 prints).  Promotion now
 * fires inside Stage 3 (7 ransomware writes to /tmp/doc_N.enc) once the
 * cumulative count crosses 50.  In-orch sentinel.c (deadlock guard) keeps
 * forwarding events up to threshold+1 so this rule can actually trip. */
#define SENTINEL_EXT_WRITE_THRESHOLD 20u  /* lowered from 50 · Python stdlib boot + Stages 1-2 emit ~25 writes before Stage 3 starts; threshold at 20 fires Tier-1 promote DURING the ransomware-write stage so the operator sees ghost-rollback events in sequence with the malware's "[*] Encrypted" prints. */

int main(int argc, char *argv[]) {
    seL4_CPtr recv_ep    = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    seL4_CPtr orch_ep    = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;

    if (recv_ep == 0) {
        printf("[sentinel-ext] FATAL · no event EP in argv[1]\n");
        /* Suspend rather than return so the process stays alive. */
        while (1) seL4_Yield();
        return 1;
    }

    printf("[sentinel-ext] spawned · receiving on EP slot=%lu · orch callback EP=%lu\n",
           (unsigned long)recv_ep, (unsigned long)orch_ep);

    /* Per-sotbox write counters · indexed by fake_pid (1-based, max 15). */
    uint32_t write_counts[16];
    memset(write_counts, 0, sizeof(write_counts));
    /* A3-Z · promotion-once flag · prevent repeated seL4_Call(orch_ep) deadlock.
     * Once a pid crosses the threshold and we call orch, mark it promoted.
     * Subsequent writes for the same pid (from later demo re-uses of pid=1) are
     * still counted but do NOT trigger another seL4_Call.  This avoids the
     * sentinel blocking on seL4_Call(orch_ep) while orch is inside a fault loop
     * for a different sotbox, which would deadlock the NET_PRECOMMIT path. */
    bool promoted[16];
    memset(promoted, 0, sizeof(promoted));

    while (1) {
        seL4_Word badge = 0;
        seL4_MessageInfo_t info = seL4_Recv(recv_ep, &badge);
        seL4_Word op = seL4_MessageInfo_get_label(info);

        if (op != ORCH_OP_SENTINEL_EVENT) {
            printf("[sentinel-ext] unknown op=%lu · ignoring\n", (unsigned long)op);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
        }

        /* Event payload: MR(0) = pid, MR(1) = event_kind, MR(2) = arg */
        int pid  = (int)seL4_GetMR(0);
        int kind = (int)seL4_GetMR(1);
        seL4_Word arg = seL4_GetMR(2);

        printf("[sentinel-ext] event pid=%d kind=%d arg=%lu\n",
               pid, kind, (unsigned long)arg);

        /* sotNet-δ Phase 3 · NET_PRECOMMIT must reply with a decision
         * BEFORE the caller can proceed.  Handle it first, then continue
         * to skip the default fire-and-forget reply below. */
        if (kind == SENTINEL_EV_NET_PRECOMMIT) {
            uint32_t dst_ip_be = (uint32_t)seL4_GetMR(2);
            uint32_t len       = (uint32_t)seL4_GetMR(3);
            /* Per-pid byte counter · cumulative per session. */
            static uint32_t pid_bytes_out[16] = {0};
            if (pid >= 0 && pid < 16) {
                pid_bytes_out[pid] += len;
            }

            int decision = 0;  /* 0 = COMMIT (default), 1 = ABORT, 2 = PHANTOM */
            const char *reason = "allow";

            /* Rule A · Local destination · 10.0.0.0/8 → always COMMIT (QEMU subnet). */
            uint8_t first_octet = dst_ip_be & 0xFF;
            if (first_octet == 10) {
                decision = 0;
                reason = "local-subnet-allow";
            }
            /* Rule B · Single-send rate-limit · >256 bytes to non-local → ABORT. */
            else if (len > 256) {
                decision = 1;
                reason = "rate-limit-single-send";
            }
            /* Rule C · Cumulative · pid_bytes > 4 KiB to non-local → ABORT. */
            else if (pid >= 0 && pid < 16 && pid_bytes_out[pid] > 4096) {
                decision = 1;
                reason = "rate-limit-cumulative";
            }
            /* Otherwise default COMMIT (small non-local sends OK for now). */

            /* Rule D · sustained exfil · PHANTOM redirect + auto Tier-2.
             * Higher threshold than Rule C so we only flip to deception when
             * the malware is clearly persistent.  Fires once per pid · guarded
             * by promoted[]. */
            if (pid >= 1 && pid < 16 &&
                first_octet != 10 &&
                pid_bytes_out[pid] > 16384 &&
                !promoted[pid] &&
                orch_ep != 0) {
                promoted[pid] = true;
                decision = 2;  /* PHANTOM */
                reason   = "sustained-exfil-phantom";

                /* Fire PROMOTE_TIER concurrently with the reply.  Note:
                 * seL4_Call here is synchronous · the orch handles
                 * ORCH_OP_PROMOTE_TIER and replies, then we proceed to
                 * reply to sotnet below. */
                seL4_SetMR(0, (seL4_Word)pid);
                seL4_SetMR(1, (seL4_Word)2);  /* Tier-2 */
                seL4_Call(orch_ep,
                          seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                printf("[tier2-auto] pid=%u escalated via NET_PRECOMMIT (cumulative %u B)\n",
                       (unsigned int)pid, (unsigned int)pid_bytes_out[pid]);

                /* Re-set MR(0) for the sotnet reply (the seL4_Call above
                 * may have left MRs in an unknown state). */
                seL4_SetMR(0, (seL4_Word)decision);
            }

            printf("[sentinel-ext] net pre-commit · pid=%d dst=0x%x len=%u · decision=%s (%s · cum=%u)\n",
                   pid, dst_ip_be, len,
                   decision == 0 ? "COMMIT"
                                 : (decision == 2 ? "PHANTOM" : "ABORT"),
                   reason,
                   (pid >= 0 && pid < 16) ? pid_bytes_out[pid] : 0);
            /* Reply with decision in MR(0). */
            seL4_SetMR(0, (seL4_Word)decision);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;  /* skip default reply at end of loop */
        }

        /* sotFS-θ · CURVATURE event · audit-log rule firings from ricci.c. */
        if (kind == SENTINEL_EV_CURVATURE) {
            /* MR(2) = rule kind (1=RANSOMWARE, 2=LATERAL), MR(3) = severity */
            uint32_t rule_kind = (uint32_t)seL4_GetMR(2);
            uint32_t severity  = (uint32_t)seL4_GetMR(3);
            const char *rule_name = (rule_kind == 1) ? "RANSOMWARE"
                                  : (rule_kind == 2) ? "LATERAL"
                                                      : "UNKNOWN";
            printf("[sentinel-ext] curvature alert · pid=%d rule=%s severity=%u\n",
                   pid, rule_name, severity);

            /* RICCI-AUTOPROMOTE · if a real RANSOMWARE (1) or LATERAL (2)
             * signature fires AND we can attribute it to a sotbox pid,
             * escalate to Tier-2 so the Mirror Phantom deception layer
             * engages.  Single-fire per pid via promoted[].  Boot-time
             * curvature events from lazy_init carry pid=0 and remain
             * audit-only · the gate `pid >= 1` keeps the rule dormant
             * until a sotbox is actually attributed. */
            if (pid >= 1 && pid < 16 && rule_kind >= 1 && rule_kind <= 2 &&
                !promoted[pid] && orch_ep != 0) {
                promoted[pid] = true;
                seL4_SetMR(0, (seL4_Word)pid);
                seL4_SetMR(1, (seL4_Word)2);  /* Tier-2 · Mirror Phantom */
                seL4_Call(orch_ep,
                          seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                printf("[tier2-auto] pid=%d escalated via CURVATURE (rule=%s)\n",
                       pid, rule_name);
            }
            /* Default reply · ricci hook doesn't await a decision. */
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;  /* skip default reply at end of loop */
        }

        /* sotNet-ε Phase 2 · DNS_HIT event · audit-log honey-domain lookups.
         * MR(0) = pid (DNS-PID-PREWORK · 0 = operator/bootstrap, >0 = sotbox)
         * MR(2) = ip_be (phantom A record, network byte order)
         * MR(3..9) = domain bytes 0..55, packed 8 bytes per word (null-padded). */
        if (kind == SENTINEL_EV_DNS_HIT) {
            uint32_t ip_be = (uint32_t)seL4_GetMR(2);
            char     domain[57];
            memset(domain, 0, sizeof(domain));
            for (int i = 0; i < 7; ++i) {
                seL4_Word w = seL4_GetMR(3 + i);
                memcpy(domain + i * 8, &w, 8);
            }
            domain[56] = '\0';
            /* DNS-PID-PREWORK · keep the "operator-lookup honey-domain=" tag
             * (smoke regression depends on it) when pid==0; emit a sotbox-pid
             * tagged variant when the future interceptor passes a real pid. */
            if (pid == 0) {
                printf("[sentinel-ext] DNS HIT · operator-lookup honey-domain=%s ip=%u.%u.%u.%u (auditing only)\n",
                       domain,
                       ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                       (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            } else {
                printf("[sentinel-ext] DNS HIT · pid=%d honey-domain=%s ip=%u.%u.%u.%u (auditing only)\n",
                       pid, domain,
                       ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                       (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            }
            /* DNS-PID-PREWORK · DORMANT Tier-2 auto-promote rule.  When a real
             * sotbox pid arrives via the future lucas_sys_sendto UDP:53
             * interceptor, escalate the offending sotbox to Tier-2 (Mirror
             * Phantom).  Today all callers pass pid=0 (operator / bootstrap),
             * so the gate `pid >= 1` keeps the rule dormant.  Existing
             * sentinel state uses a hardcoded 16 for the pid space. */
            if (pid >= 1 && pid < 16 && !promoted[pid] && orch_ep != 0) {
                promoted[pid] = true;
                seL4_SetMR(0, (seL4_Word)pid);
                seL4_SetMR(1, (seL4_Word)2);   /* Tier-2 · Mirror Phantom */
                seL4_Call(orch_ep,
                          seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                printf("[tier2-auto] pid=%d escalated via DNS_HIT (honey domain)\n",
                       pid);
            }
            /* Default reply · DNS hook doesn't await a decision (audit-only). */
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;  /* skip default reply at end of loop */
        }

        /* OBSD-ε MSYSCALL · syscall-site RIP outside ELF text range ·
         * shellcode signature · auto-promote to Tier-2 (Mirror Phantom).
         * MR(0) = pid, MR(2) = rip, MR(3) = sysno.  Single-fire per pid
         * via promoted[].  Audit-log when pid is unattributed (0). */
        if (kind == SENTINEL_EV_MSYSCALL) {
            uint32_t rip   = (uint32_t)seL4_GetMR(2);
            uint32_t sysno = (uint32_t)seL4_GetMR(3);
            printf("[sentinel-ext] MSYSCALL · pid=%d rip=0x%x sysno=%u\n",
                   pid, rip, sysno);
            if (pid >= 1 && pid < 16 && !promoted[pid] && orch_ep != 0) {
                promoted[pid] = true;
                seL4_SetMR(0, (seL4_Word)pid);
                seL4_SetMR(1, (seL4_Word)2);  /* Tier-2 */
                seL4_Call(orch_ep, seL4_MessageInfo_new(
                          ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                printf("[tier2-auto] pid=%u escalated via MSYSCALL (shellcode rip=0x%x)\n",
                       (unsigned int)pid, rip);
            }
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
        }

        /* Reply immediately so orch is not blocked (non-precommit events). */
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));

        if (kind == SENTINEL_EV_OPERATOR_PROMOTE) {
            printf("[sentinel-ext] operator promoted pid=%d to tier=%lu\n",
                   pid, (unsigned long)arg);
        } else if (kind == SENTINEL_EV_PLEDGE_VIOLATION) {
            printf("[sentinel-ext] pid=%d pledge violation · sysno=%lu (tier already promoted by dispatcher)\n",
                   pid, (unsigned long)seL4_GetMR(2));
        } else if (kind == SENTINEL_EV_WRITE) {
            if (pid >= 1 && pid < 16) {
                /* Per-sotbox monotonic count from lucas (MR(3)) is the
                 * authoritative counter · it resets to 0 on each new
                 * sotbox spawn, so the threshold rule never carries stale
                 * counts across respawns of the same fake_pid slot.
                 * Fall back to local counter if MR(3) == 0 (old lucas
                 * builds that don't send it · forward compatibility). */
                uint32_t lucas_count = (uint32_t)seL4_GetMR(3);
                if (lucas_count == 0) {
                    write_counts[pid]++;
                    lucas_count = write_counts[pid];
                } else {
                    /* Fresh sotbox detection: when lucas's per-state
                     * counter drops below our stored count, a new sotbox
                     * has taken the slot · clear residual state (both the
                     * counter and the promoted-once flag) so this fresh
                     * tenant gets a clean slate. */
                    if (lucas_count < write_counts[pid]) {
                        promoted[pid] = false;
                    }
                    write_counts[pid] = lucas_count;
                }
                if (lucas_count > SENTINEL_EXT_WRITE_THRESHOLD &&
                    orch_ep != 0 && !promoted[pid]) {
                    promoted[pid] = true;  /* fire promotion exactly once per pid */
                    printf("[sentinel-ext] promoting pid=%d to Tier 1 (write_count=%u > %u)\n",
                           pid, lucas_count,
                           (unsigned)SENTINEL_EXT_WRITE_THRESHOLD);
                    seL4_SetMR(0, (seL4_Word)pid);
                    seL4_SetMR(1, (seL4_Word)1);  /* tier 1 */
                    seL4_Call(orch_ep,
                              seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                    /* Reset both counters so a subsequent respawn at the
                     * same slot starts clean.  promoted[pid] stays set
                     * (single-fire) until pid_reset (TODO). */
                    write_counts[pid] = 0;
                }
            }
        } else if (kind == SENTINEL_EV_TCP_OPEN) {
            /* sotNet-δ-2 · TCP open audit + auto-promote on non-local connect.
             *   MR(0) = origin_pid (sotbox fake_pid, 0 = system/passive)
             *   MR(2) = remote_ip_be (network byte order)
             *   MR(3) = (remote_port_be << 16) | local_port_be (both BE, packed) */
            uint32_t rip_be     = (uint32_t)seL4_GetMR(2);
            uint32_t ports_pack = (uint32_t)seL4_GetMR(3);
            uint16_t rport_be   = (uint16_t)((ports_pack >> 16) & 0xFFFF);
            uint16_t lport_be   = (uint16_t)( ports_pack        & 0xFFFF);
            uint16_t rport_h    = (uint16_t)(((rport_be & 0xFF) << 8) | ((rport_be >> 8) & 0xFF));
            uint16_t lport_h    = (uint16_t)(((lport_be & 0xFF) << 8) | ((lport_be >> 8) & 0xFF));
            printf("[sentinel-ext] TCP open · pid=%d remote=%u.%u.%u.%u:%u local=:%u\n",
                   pid,
                   rip_be & 0xFF, (rip_be >> 8) & 0xFF,
                   (rip_be >> 16) & 0xFF, (rip_be >> 24) & 0xFF,
                   rport_h, lport_h);

            /* TCP-OPEN-AUTOPROMOTE · attributed connect to a non-local IP
             * escalates the sotbox to Tier-2.  Local 10.x.x.x is the QEMU
             * subnet · always safe.  Single-fire per pid via promoted[]. */
            if (pid >= 1 && pid < 16 && !promoted[pid] && orch_ep != 0) {
                uint8_t first_octet = (uint8_t)(rip_be & 0xFFu);
                if (first_octet != 10) {
                    promoted[pid] = true;
                    printf("[tier2-auto] pid=%d escalated via TCP_OPEN to non-local IP\n",
                           pid);
                    seL4_SetMR(0, (seL4_Word)pid);
                    seL4_SetMR(1, (seL4_Word)2);   /* Tier-2 */
                    seL4_Call(orch_ep,
                              seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                }
            }
        }
    }
    return 0;
}
