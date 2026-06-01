#include <net-phantom/inbound_ssh.h>
#include <string.h>

#define SSH_SESS_MAX 8
enum { SSH_PHASE_FRESH = 0, SSH_PHASE_BANNER, SSH_PHASE_DONE };
static struct { uint16_t conn_id; int used; int phase; } g_ssh_sess[SSH_SESS_MAX];

static int ssh_slot(uint16_t conn_id) {
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (g_ssh_sess[i].used && g_ssh_sess[i].conn_id == conn_id) return i;
    for (int i = 0; i < SSH_SESS_MAX; ++i)
        if (!g_ssh_sess[i].used) {
            g_ssh_sess[i].used = 1; g_ssh_sess[i].conn_id = conn_id;
            g_ssh_sess[i].phase = SSH_PHASE_FRESH; return i;
        }
    /* full → reuse slot 0 (a handful of concurrent :22 conns suffices) */
    g_ssh_sess[0].conn_id = conn_id; g_ssh_sess[0].phase = SSH_PHASE_FRESH;
    return 0;
}

/* Frame an SSH binary packet (RFC 4253 §6): uint32 pktlen + byte padlen +
 * payload + padding, total 4+pktlen a multiple of 8. Returns bytes written
 * (0 if it would not fit). */
static uint32_t ssh_pkt(uint8_t *out, uint32_t outmax, const uint8_t *payload, uint32_t plen) {
    uint8_t padlen = (uint8_t)(8 - ((plen + 5) % 8)); if (padlen < 4) padlen += 8;
    uint32_t pktlen = 1 + plen + padlen;   /* padlen byte + payload + padding */
    if (4 + pktlen > outmax) return 0;
    out[0] = (uint8_t)(pktlen >> 24); out[1] = (uint8_t)(pktlen >> 16);
    out[2] = (uint8_t)(pktlen >> 8);  out[3] = (uint8_t)pktlen;
    out[4] = padlen;
    memcpy(out + 5, payload, plen);
    memset(out + 5 + plen, 0, padlen);
    return 4 + pktlen;
}

/* KEXINIT (msg 20): cookie(16) + 10 empty name-list length fields(40) +
 * first_kex_packet_follows(1) + reserved(4). Credible to a scanner; no real kex. */
static uint32_t ssh_kexinit(uint8_t *out, uint32_t outmax) {
    uint8_t payload[1 + 16 + 40 + 1 + 4];
    memset(payload, 0, sizeof payload);
    payload[0] = 20;                       /* SSH_MSG_KEXINIT */
    for (int i = 0; i < 16; ++i) payload[1 + i] = (uint8_t)(0x41 + i); /* cookie */
    return ssh_pkt(out, outmax, payload, (uint32_t)sizeof payload);
}

/* DISCONNECT (msg 1): uint32 reason + string(uint32 len + bytes) + string(lang, empty). */
static uint32_t ssh_disconnect(uint8_t *out, uint32_t outmax) {
    static const char msg[] = "shutting down";
    uint8_t payload[1 + 4 + 4 + sizeof(msg) - 1 + 4];
    uint32_t p = 0;
    payload[p++] = 1;                                  /* SSH_MSG_DISCONNECT */
    payload[p++]=0; payload[p++]=0; payload[p++]=0; payload[p++]=11; /* reason=11 (by application) */
    uint32_t ml = (uint32_t)(sizeof(msg) - 1);
    payload[p++]=(uint8_t)(ml>>24); payload[p++]=(uint8_t)(ml>>16);
    payload[p++]=(uint8_t)(ml>>8);  payload[p++]=(uint8_t)ml;
    memcpy(payload + p, msg, ml); p += ml;
    payload[p++]=0; payload[p++]=0; payload[p++]=0; payload[p++]=0; /* lang string, empty */
    return ssh_pkt(out, outmax, payload, p);
}

uint32_t ssh_respond(uint16_t conn_id, const uint8_t *req, uint32_t reqlen,
                     uint8_t *out, uint32_t outmax) {
    (void)req;
    int s = ssh_slot(conn_id);
    if (g_ssh_sess[s].phase == SSH_PHASE_FRESH) {
        /* greet (len==0) or first data → send the banner */
        const char *banner = "SSH-2.0-OpenSSH_9.6\r\n";
        uint32_t bl = (uint32_t)strlen(banner);
        if (bl > outmax) bl = outmax;
        memcpy(out, banner, bl);
        g_ssh_sess[s].phase = SSH_PHASE_BANNER;
        return bl;
    }
    if (g_ssh_sess[s].phase == SSH_PHASE_BANNER && reqlen > 0) {
        /* client sent its version string → KEXINIT + a clean DISCONNECT, then done.
         * Both packets concatenated into out (spec: banner → KEXINIT → disconnect). */
        uint32_t kl = ssh_kexinit(out, outmax);
        uint32_t dl = ssh_disconnect(out + kl, outmax - kl);
        g_ssh_sess[s].phase = SSH_PHASE_DONE;
        return kl + dl;
    }
    return 0;  /* DONE / nothing to send */
}
