/*
 * sotOs · sotNet-ε · DNS deception · synth A record table.
 *
 * Phase 1 minimal: in-memory canary-domain table.  When a Tier 2
 * sotbox does getaddrinfo (eventually · LUCAS-side socket handler
 * needs wiring in Phase 2), the lookup goes here.  Returns an IP
 * we control (the synth server's IP) for known IoC domains.
 *
 * Phase 2 will parse actual DNS packets (UDP port 53 traffic) and
 * synthesize replies.
 */
#include <sotnet/dns.h>
#include <sotguard/event.h>
#include <string.h>
#include <stdio.h>
#include <sottrace/trace.h>

/* SG-NET Phase 2 · per-emit monotonic timestamp for sotGuard event bus.
 * Static, file-local; ticks once per canary-domain HIT.  See
 * include/sotguard/event.h line 17 for timestamp semantics. */
static uint64_t g_sg_dns_ts = 0;

/* sotNet-ε Phase 2 · anomaly notify hook · implemented in orch/backends_sotnet.c
 * (which has full seL4 includes).  Declared here as a weak symbol so dns.c
 * compiles without seL4 headers · same pattern as sotfs_graph_curvature_anomaly_notify.
 * DNS-PID-PREWORK · pid threaded so a future sotbox-side interceptor can pass
 * st->synthetic_pid; today all callers pass 0 (operator / bootstrap). */
void sotnet_dns_anomaly_notify(uint32_t pid, const char *domain, uint32_t ip_be) __attribute__((weak));
void sotnet_dns_anomaly_notify(uint32_t pid, const char *domain, uint32_t ip_be)
{
    (void)pid; (void)domain; (void)ip_be; /* default no-op stub */
}

#define DNS_MAX_CANARY_ENTRIES 16

typedef struct {
    int      in_use;
    char     domain[64];
    uint32_t answer_ip_be;
} dns_canary_entry_t;

static dns_canary_entry_t g_canary_domains[DNS_MAX_CANARY_ENTRIES];
static int g_initialised = 0;

static void dns_seed_canary(void) {
    if (g_initialised) return;
    g_initialised = 1;
    /* Canary domains · operator-installed IoCs.  Anomaly adds these
     * dynamically in Phase 2; Phase 1 seeds a fixed set. */
    struct { const char *d; uint32_t ip; } seeds[] = {
        { "malicious-c2.example.",     0x0F02000A },  /* 10.0.2.15 · synth server (local) */
        { "ransomware-pay.example.",   0x0F02000A },
        { "data-exfil.example.",       0x0F02000A },
        { "credential-stuff.example.", 0x0F02000A },
    };
    for (size_t i = 0; i < sizeof(seeds)/sizeof(seeds[0]); ++i) {
        g_canary_domains[i].in_use = 1;
        strncpy(g_canary_domains[i].domain, seeds[i].d, sizeof(g_canary_domains[i].domain) - 1);
        g_canary_domains[i].answer_ip_be = seeds[i].ip;
    }
    printf("[dns] sotNet-ε · seeded %zu canary domain entries\n",
           sizeof(seeds)/sizeof(seeds[0]));
}

int dns_lookup(uint32_t pid, const char *domain, uint32_t *out_ip_be) {
    dns_seed_canary();
    for (int i = 0; i < DNS_MAX_CANARY_ENTRIES; ++i) {
        if (g_canary_domains[i].in_use && strcmp(g_canary_domains[i].domain, domain) == 0) {
            *out_ip_be = g_canary_domains[i].answer_ip_be;
            printf("[dns] synth A record · %s → %u.%u.%u.%u\n",
                   domain,
                   *out_ip_be & 0xFF, (*out_ip_be >> 8) & 0xFF,
                   (*out_ip_be >> 16) & 0xFF, (*out_ip_be >> 24) & 0xFF);
            /* sotNet-ε Phase 2 · audit-log canary-domain lookup via anomaly-ext.
             * Weak hook · no-op when sotnet is linked without lucas backends.
             * DNS-PID-PREWORK · pid forwarded so the anomaly rule can promote
             * the caller to Tier-2 when a real sotbox pid arrives via the
             * future lucas_sys_sendto UDP:53 interceptor. */
            sotnet_dns_anomaly_notify(pid, domain, *out_ip_be);

            /* SG-NET Phase 2 · ADDITIVE sotGuard event-bus emit.  Feeds the
             * in-orch correlation ring alongside the anomaly-ext IPC above.
             * Best-effort lossy. */
            {
                sotguard_event_t ev;
                memset(&ev, 0, sizeof(ev));
                ev.pid = (uint32_t)pid;
                ev.type = SG_EV_DNS_LOOKUP;
                ev.timestamp = ++g_sg_dns_ts;
                strncpy(ev.detail.dns.domain, domain,
                        sizeof(ev.detail.dns.domain) - 1);
                ev.detail.dns.ip_be = *out_ip_be;
                (void)sotguard_emit(&ev);
            }
            /* sottrace · canary-domain lookup → system ring (no slot context
             * in the poll-loop resolution path). */
            trace_emit_dns(pid, domain, *out_ip_be);
            return 0;
        }
    }
    return -1;  /* not a canary domain · let real DNS handle */
}

int dns_list(dns_list_entry_t *out, int max) {
    dns_seed_canary();
    int n = 0;
    for (int i = 0; i < DNS_MAX_CANARY_ENTRIES && n < max; ++i) {
        if (g_canary_domains[i].in_use) {
            strncpy(out[n].domain, g_canary_domains[i].domain, sizeof(out[n].domain) - 1);
            out[n].domain[sizeof(out[n].domain) - 1] = '\0';
            out[n].ip_be = g_canary_domains[i].answer_ip_be;
            out[n].pad0  = 0;
            n++;
        }
    }
    return n;
}

int dns_install(const char *domain, uint32_t ip_be) {
    dns_seed_canary();
    for (int i = 0; i < DNS_MAX_CANARY_ENTRIES; ++i) {
        if (!g_canary_domains[i].in_use) {
            g_canary_domains[i].in_use = 1;
            strncpy(g_canary_domains[i].domain, domain, sizeof(g_canary_domains[i].domain) - 1);
            g_canary_domains[i].answer_ip_be = ip_be;
            printf("[dns] installed · %s → %u.%u.%u.%u\n",
                   domain,
                   ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                   (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            return 0;
        }
    }
    return -1;
}

/* DNS-SOTBOX-INTERCEPT · RFC 1035 length-prefixed labels → dotted string
 * with trailing dot.  Walks labels starting at `pkt + qname_start`.  For
 * each label-length byte L: rejects compression pointers ((L & 0xC0) != 0)
 * and labels > 63 bytes; copies L bytes followed by '.'; terminates at L=0.
 *
 * Returns total bytes consumed in the packet (including the final 0 byte),
 * or -1 on malformed input / buffer overflow.  out is null-terminated on
 * success.  Caps total qname at 255 bytes (RFC max).
 */
int dns_parse_qname(const uint8_t *pkt, size_t pkt_len, size_t qname_start,
                    char *out, size_t out_size)
{
    if (!pkt || !out || out_size == 0) return -1;
    if (qname_start >= pkt_len) return -1;

    size_t pos      = qname_start;
    size_t out_pos  = 0;
    size_t name_len = 0;  /* total qname bytes consumed (RFC max 255) */

    while (pos < pkt_len) {
        uint8_t L = pkt[pos];

        /* Reject compression pointers and reserved bit patterns · we only
         * accept fully-inline qnames for the simple sotbox query case. */
        if ((L & 0xC0) != 0) return -1;

        /* Move past the length byte itself. */
        pos++;
        name_len++;
        if (name_len > 255) return -1;

        if (L == 0) {
            /* End of name · terminate output and return total bytes consumed. */
            if (out_pos >= out_size) return -1;
            out[out_pos] = '\0';
            return (int)(pos - qname_start);
        }

        if (L > 63) return -1;
        if (pos + L > pkt_len) return -1;
        name_len += L;
        if (name_len > 255) return -1;

        /* +1 for the trailing '.' after this label, +1 reserved for final NUL. */
        if (out_pos + L + 1 >= out_size) return -1;
        for (uint8_t i = 0; i < L; ++i) {
            out[out_pos++] = (char)pkt[pos + i];
        }
        out[out_pos++] = '.';
        pos += L;
    }

    /* Walked past pkt_len without finding the terminating 0 length byte. */
    return -1;
}

/* DNS-SOTBOX-INTERCEPT · build a DNS A-record reply from the original query.
 *
 * Copies the 12-byte query header verbatim, then patches flags to 0x8400
 * (per spec contract · qr=1, opcode=0, aa=1, rcode=0) and ancount to 1.
 * Copies the question section verbatim (everything after the header up to
 * and including QTYPE + QCLASS).  Appends a single A-record answer using
 * DNS compression pointer 0xC00C (offset 12 = start of question name).
 * TTL = 60s.  RDATA = 4 bytes of answer_ip_be (already in network byte
 * order on the wire).
 *
 * Returns total bytes written into `out`, or 0 on error / bounds overflow.
 */
size_t dns_synth_a_response(const uint8_t *query, size_t query_len,
                            uint32_t answer_ip_be,
                            uint8_t *out, size_t out_cap)
{
    if (!query || !out || query_len < 12 || out_cap < 12) return 0;

    /* Locate end of question section: walk qname starting at offset 12,
     * then skip 4 bytes of QTYPE + QCLASS. */
    size_t pos = 12;
    while (pos < query_len) {
        uint8_t L = query[pos];
        if ((L & 0xC0) != 0) return 0;   /* reject compression in query */
        pos++;
        if (L == 0) break;
        if (L > 63) return 0;
        if (pos + L > query_len) return 0;
        pos += L;
    }
    if (pos > query_len) return 0;
    /* pos now points just past the 0-length terminator of the qname. */
    if (pos + 4 > query_len) return 0;   /* need QTYPE + QCLASS */
    size_t question_end = pos + 4;

    /* Answer record is 16 bytes:
     *   2  NAME    = 0xC00C (pointer to offset 12)
     *   2  TYPE    = 0x0001 (A)
     *   2  CLASS   = 0x0001 (IN)
     *   4  TTL     = 60
     *   2  RDLENGTH= 4
     *   4  RDATA   = answer_ip_be (network byte order) */
    if (question_end + 16 > out_cap) return 0;

    /* Copy query header + question section, then patch flags + ancount. */
    memcpy(out, query, question_end);
    out[2] = 0x84;   /* flags hi · qr=1, opcode=0, aa=1, tc=0, rd=0 */
    out[3] = 0x00;   /* flags lo · ra=0, z=0, rcode=0 (NOERROR) */
    /* ancount = 1 (network byte order). */
    out[6] = 0x00;
    out[7] = 0x01;
    /* nscount = arcount = 0 · zero in case the query had non-zero values. */
    out[8]  = 0x00;  out[9]  = 0x00;
    out[10] = 0x00;  out[11] = 0x00;

    size_t w = question_end;
    out[w++] = 0xC0;  out[w++] = 0x0C;            /* NAME · pointer offset 12 */
    out[w++] = 0x00;  out[w++] = 0x01;            /* TYPE = A */
    out[w++] = 0x00;  out[w++] = 0x01;            /* CLASS = IN */
    out[w++] = 0x00;  out[w++] = 0x00;            /* TTL hi */
    out[w++] = 0x00;  out[w++] = 0x3C;            /* TTL lo · 60s */
    out[w++] = 0x00;  out[w++] = 0x04;            /* RDLENGTH = 4 */
    /* RDATA · 4 bytes of answer_ip_be.  In this codebase the convention is
     * that byte 0 of the uint32 in memory holds the first dotted-quad octet
     * (see dns.c seeds: 0x0F02000A == 10.0.2.15 on a LE host).  That is
     * exactly the wire byte order for an A record · copy verbatim. */
    memcpy(out + w, &answer_ip_be, 4);
    w += 4;

    return w;
}
