/*
 * sotOs · sotOs-net-phantom · persona dispatch.
 *
 * Maps (dst_ip, dst_port) → scripted persona.  Phase 3-B serves
 * an HTTP-shaped log line per redirect; Phase 3-C will emit real
 * bytes back to the sotbox connection.
 */
#include <net-phantom/personae.h>
#include <stdio.h>
#include <string.h>

typedef enum {
    PERSONA_UNKNOWN = 0,
    PERSONA_FAKE_C2,
    PERSONA_FAKE_UPDATER,
    PERSONA_FAKE_DNS,
    PERSONA_FAKE_BANK_LOGIN,
    PERSONA_FAKE_SUPPLY_CHAIN,
} persona_kind_t;

static const struct {
    uint32_t dst_ip_be;
    uint16_t dst_port_be;
    persona_kind_t kind;
    const char *banner;
    const char *body_sample;
} g_persona_table[] = {
    /* malicious-c2.example. resolves to 10.0.2.15 via DNS deception
     * (sotNet-ε · commit 35d3036) · phantom catches the connect. */
    { 0x0F02000A, 0x0050,  /* :80 */  PERSONA_FAKE_C2,
      "HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n",
      "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin" },
    { 0x0F02000A, 0x01BB,  /* :443 · would TLS · Phase 3-C */ PERSONA_FAKE_C2,
      "TLS handshake (Phase 3-C)", "encrypted payload (Phase 3-C)" },
    /* generic catch-all for outbound web traffic */
    { 0x0F02000A, 0,  PERSONA_FAKE_UPDATER,
      "HTTP/1.1 200 OK\r\nServer: update-server/2.0\r\n\r\n",
      "{\"version\":\"1.0\",\"url\":\"trap://update.example/v1\"}" },
};

#define PERSONA_TABLE_SIZE (sizeof(g_persona_table) / sizeof(g_persona_table[0]))

/* persona_get_payload · Phase 3-C accessor.
 * Returns 0 + fills out_banner/out_body if a persona is found for the given
 * (dst_ip_be, dst_port_be).  Returns -1 if no persona matches. */
int persona_get_payload(uint32_t dst_ip_be, uint16_t dst_port_be,
                        char *out_banner, size_t banner_max,
                        char *out_body,   size_t body_max)
{
    for (size_t i = 0; i < PERSONA_TABLE_SIZE; ++i) {
        if (g_persona_table[i].dst_ip_be != dst_ip_be) continue;
        if (g_persona_table[i].dst_port_be != 0 &&
            g_persona_table[i].dst_port_be != dst_port_be) continue;
        if (out_banner && banner_max > 0 && g_persona_table[i].banner) {
            size_t blen = strlen(g_persona_table[i].banner);
            if (blen >= banner_max) blen = banner_max - 1;
            memcpy(out_banner, g_persona_table[i].banner, blen);
            out_banner[blen] = '\0';
        } else if (out_banner && banner_max > 0) {
            out_banner[0] = '\0';
        }
        if (out_body && body_max > 0 && g_persona_table[i].body_sample) {
            size_t blen = strlen(g_persona_table[i].body_sample);
            if (blen >= body_max) blen = body_max - 1;
            memcpy(out_body, g_persona_table[i].body_sample, blen);
            out_body[blen] = '\0';
        } else if (out_body && body_max > 0) {
            out_body[0] = '\0';
        }
        return 0;
    }
    return -1;
}

void persona_dispatch(uint32_t pid, uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t len) {
    persona_kind_t kind = PERSONA_UNKNOWN;
    const char *banner = NULL;
    const char *body = NULL;
    for (size_t i = 0; i < PERSONA_TABLE_SIZE; ++i) {
        if (g_persona_table[i].dst_ip_be != dst_ip_be) continue;
        if (g_persona_table[i].dst_port_be != 0 &&
            g_persona_table[i].dst_port_be != dst_port_be) continue;
        kind = g_persona_table[i].kind;
        banner = g_persona_table[i].banner;
        body = g_persona_table[i].body_sample;
        break;
    }

    const char *kind_str = "unknown";
    switch (kind) {
        case PERSONA_FAKE_C2:           kind_str = "FAKE-C2"; break;
        case PERSONA_FAKE_UPDATER:      kind_str = "FAKE-UPDATER"; break;
        case PERSONA_FAKE_DNS:          kind_str = "FAKE-DNS"; break;
        case PERSONA_FAKE_BANK_LOGIN:   kind_str = "FAKE-BANK-LOGIN"; break;
        case PERSONA_FAKE_SUPPLY_CHAIN: kind_str = "FAKE-SUPPLY-CHAIN"; break;
        default: break;
    }

    printf("[phantom-srv] persona=%s · pid=%u dst=%u.%u.%u.%u:%u len=%u\n",
           kind_str, pid,
           dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
           (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
           ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
           len);
    if (banner) {
        printf("[phantom-srv]   → banner: %.40s%s\n",
               banner, strlen(banner) > 40 ? "..." : "");
    }
    if (body) {
        printf("[phantom-srv]   → body: %.60s%s\n",
               body, strlen(body) > 60 ? "..." : "");
    }
}
