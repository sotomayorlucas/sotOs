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

void persona_template(persona_kind_t kind,
                      const char **out_banner, const char **out_body) {
    const char *banner = "", *body = "";
    switch (kind) {
        case PERSONA_FAKE_C2:
            banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n";
            body   = "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin";
            break;
        case PERSONA_FAKE_UPDATER:
            banner = "HTTP/1.1 200 OK\r\nServer: update-server/2.0\r\n\r\n";
            body   = "{\"version\":\"1.0\",\"url\":\"trap://update.example/v1\"}";
            break;
        case PERSONA_FAKE_DNS:
            banner = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
            body   = "fake-doh-answer";
            break;
        case PERSONA_FAKE_BANK_LOGIN:
            banner = "HTTP/1.1 200 OK\r\nServer: apache\r\n\r\n";
            body   = "<html><form>fake bank login</form></html>";
            break;
        case PERSONA_FAKE_SUPPLY_CHAIN:
            banner = "HTTP/1.1 200 OK\r\nServer: registry/1.0\r\n\r\n";
            body   = "{\"dist\":{\"tarball\":\"trap://registry.example/p.tgz\"}}";
            break;
        default: break;
    }
    if (out_banner) *out_banner = banner;
    if (out_body)   *out_body   = body;
}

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
    /* γ-3-γ-2c-fix · the sotOs-tls-probe fixture connects here (dst_ip_be
     * 0x077100CB = 203.0.113.7 · non-local → Tier-2 redirect). Serve the
     * fake-C2 persona so the responder's encrypted TLS app-data reply IS that
     * persona body. Port 0 = any port on this IP (sidesteps the static table's
     * port byte-order subtlety). Safe now that persona_dispatch is flattened
     * (Change 1 · constant 1-line cost · no handshake-time starvation). */
    { 0x077100CB, 0, PERSONA_FAKE_C2,
      "HTTP/1.1 200 OK\r\nServer: nginx/1.18\r\n\r\n",
      "ACK 7d9a · NEXT-STAGE-PAYLOAD-URL: hxxp://shell.example/x.bin" },
};

#define PERSONA_TABLE_SIZE (sizeof(g_persona_table) / sizeof(g_persona_table[0]))

/* γ-3-ε · operator-planted personae · consulted BEFORE the static table.
 * Long-lived (the phantom process never exits), so plants persist across
 * operator commands.  In-memory only · not durable across reboot. */
#define RUNTIME_PERSONA_MAX 16
static struct {
    uint32_t       dst_ip_be;
    uint16_t       dst_port_be;
    persona_kind_t kind;
    int            used;
} g_runtime_personae[RUNTIME_PERSONA_MAX];

int persona_plant(uint32_t dst_ip_be, uint16_t dst_port_be, persona_kind_t kind) {
    if (kind == PERSONA_UNKNOWN) return -1;
    /* Replace an existing entry for the same (ip,port). */
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (g_runtime_personae[i].used &&
            g_runtime_personae[i].dst_ip_be == dst_ip_be &&
            g_runtime_personae[i].dst_port_be == dst_port_be) {
            g_runtime_personae[i].kind = kind;
            return 0;
        }
    }
    /* Else take the first free slot. */
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (!g_runtime_personae[i].used) {
            g_runtime_personae[i].dst_ip_be  = dst_ip_be;
            g_runtime_personae[i].dst_port_be = dst_port_be;
            g_runtime_personae[i].kind       = kind;
            g_runtime_personae[i].used       = 1;
            return 0;
        }
    }
    return -1;   /* table full */
}

/* Runtime lookup · returns the planted kind for (ip,port), or PERSONA_UNKNOWN.
 * Port 0 in a plant entry is a catch-all for any port on that IP. */
static persona_kind_t runtime_persona_lookup(uint32_t dst_ip_be, uint16_t dst_port_be) {
    for (int i = 0; i < RUNTIME_PERSONA_MAX; ++i) {
        if (!g_runtime_personae[i].used) continue;
        if (g_runtime_personae[i].dst_ip_be != dst_ip_be) continue;
        if (g_runtime_personae[i].dst_port_be != 0 &&
            g_runtime_personae[i].dst_port_be != dst_port_be) continue;
        return g_runtime_personae[i].kind;
    }
    return PERSONA_UNKNOWN;
}

/* persona_get_payload · Phase 3-C accessor.
 * Returns 0 + fills out_banner/out_body if a persona is found for the given
 * (dst_ip_be, dst_port_be).  Returns -1 if no persona matches. */
int persona_get_payload(uint32_t dst_ip_be, uint16_t dst_port_be,
                        char *out_banner, size_t banner_max,
                        char *out_body,   size_t body_max)
{
    persona_kind_t rk = runtime_persona_lookup(dst_ip_be, dst_port_be);
    if (rk != PERSONA_UNKNOWN) {
        const char *banner = NULL, *body = NULL;
        persona_template(rk, &banner, &body);
        if (out_banner && banner_max > 0) {
            size_t blen = banner ? strlen(banner) : 0;
            if (blen >= banner_max) blen = banner_max - 1;
            if (banner) memcpy(out_banner, banner, blen);
            out_banner[blen] = '\0';
        }
        if (out_body && body_max > 0) {
            size_t blen = body ? strlen(body) : 0;
            if (blen >= body_max) blen = body_max - 1;
            if (body) memcpy(out_body, body, blen);
            out_body[blen] = '\0';
        }
        return 0;
    }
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
    /* γ-3-γ-2c-fix · constant 1-line dispatch.  Called on EVERY redirect
     * doorbell (incl. every handshake record), so the per-redirect serial
     * cost must be identical on persona MATCH and MISS: a 1→3-line delta
     * starves the equal-priority responder within the client's bounded
     * spin-yield recv window and EOFs the TLS handshake.  We resolve only the
     * persona kind for the label; the full banner/body stay observable
     * post-handshake via main.c's app-data tx/rx lines + persona_get_payload. */
    persona_kind_t kind = runtime_persona_lookup(dst_ip_be, dst_port_be);
    if (kind == PERSONA_UNKNOWN) {
        for (size_t i = 0; i < PERSONA_TABLE_SIZE; ++i) {
            if (g_persona_table[i].dst_ip_be != dst_ip_be) continue;
            if (g_persona_table[i].dst_port_be != 0 &&
                g_persona_table[i].dst_port_be != dst_port_be) continue;
            kind = g_persona_table[i].kind;
            break;
        }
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
}
