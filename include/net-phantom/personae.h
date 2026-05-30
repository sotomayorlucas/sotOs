#ifndef NET_PHANTOM_PERSONAE_H
#define NET_PHANTOM_PERSONAE_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Persona kinds · shared between the phantom (writer of responses) and
 * sotShell (which maps an operator name → a kind before planting). */
typedef enum {
    PERSONA_UNKNOWN = 0,
    PERSONA_FAKE_C2,
    PERSONA_FAKE_UPDATER,
    PERSONA_FAKE_DNS,
    PERSONA_FAKE_BANK_LOGIN,
    PERSONA_FAKE_SUPPLY_CHAIN,
} persona_kind_t;

/* Operator persona name → kind.  Inline so sotShell gets it via the header
 * without linking the phantom's personae.c.  Unknown name → PERSONA_UNKNOWN. */
static inline persona_kind_t persona_name_to_kind(const char *name) {
    if (!name) return PERSONA_UNKNOWN;
    if (strcmp(name, "c2-ack") == 0)  return PERSONA_FAKE_C2;
    if (strcmp(name, "updater") == 0) return PERSONA_FAKE_UPDATER;
    if (strcmp(name, "dns") == 0)     return PERSONA_FAKE_DNS;
    if (strcmp(name, "bank") == 0)    return PERSONA_FAKE_BANK_LOGIN;
    if (strcmp(name, "supply") == 0)  return PERSONA_FAKE_SUPPLY_CHAIN;
    return PERSONA_UNKNOWN;
}

void persona_dispatch(uint32_t pid, uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t len);

/* Phase 3-C: returns 0+fills buffers if persona found, -1 otherwise. */
int persona_get_payload(uint32_t dst_ip_be, uint16_t dst_port_be,
                        char *out_banner, size_t banner_max,
                        char *out_body,   size_t body_max);

/* γ-3-ε · plant/override the runtime persona for a destination.
 * Returns 0 on success, -1 if the runtime table is full or kind is unknown. */
int persona_plant(uint32_t dst_ip_be, uint16_t dst_port_be, persona_kind_t kind);

/* Canonical banner+body templates per kind (used by the runtime table). */
void persona_template(persona_kind_t kind,
                      const char **out_banner, const char **out_body);

#endif
