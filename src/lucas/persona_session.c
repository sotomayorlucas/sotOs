/* Per-session persona context (M3) — the g_profile→per-session seam.
 *
 * A side-table mapping cow_session → persona identity (profile/tier/name/host).
 * The SSH spawn stamps each new session's persona here; truth-core renders the
 * operator view from it and the attacker read path migrates onto it over time.
 *
 * Like sotfs_session.c / cow_overlay.c this is a freestanding static-pool module
 * (no malloc, no seL4/vfs deps) so it host-unit-tests with plain `cc`.
 */
#include "lucas/persona_session.h"

typedef struct {
    uint32_t        session;
    uint8_t         used;
    lucas_persona_t p;
} persona_slot_t;

static persona_slot_t g_tab[LUCAS_PERSONA_SESS_MAX];

static int slot_find(uint32_t session)
{
    for (int i = 0; i < LUCAS_PERSONA_SESS_MAX; i++)
        if (g_tab[i].used && g_tab[i].session == session) return i;
    return -1;
}

void lucas_persona_session_init(void)
{
    for (int i = 0; i < LUCAS_PERSONA_SESS_MAX; i++) g_tab[i].used = 0;
}

int lucas_persona_session_set(uint32_t session, const lucas_persona_t *p)
{
    if (session == 0 || !p) return 0;          /* session 0 = operator · no ctx */
    int i = slot_find(session);
    if (i < 0) {
        for (int k = 0; k < LUCAS_PERSONA_SESS_MAX; k++)
            if (!g_tab[k].used) { i = k; g_tab[k].used = 1; g_tab[k].session = session; break; }
        if (i < 0) return -28;                 /* -ENOSPC · table full (anti-DoS) */
    }
    g_tab[i].p = *p;
    return 0;
}

int lucas_persona_session_get(uint32_t session, lucas_persona_t *out)
{
    int i = slot_find(session);
    if (i < 0) return 0;
    if (out) *out = g_tab[i].p;
    return 1;
}

void lucas_persona_session_clear(uint32_t session)
{
    if (session == 0) return;
    int i = slot_find(session);
    if (i >= 0) g_tab[i].used = 0;
}

/* ── EL CATALOGO DE DISTROS ───────────────────────────────────────────────
 *
 * Una fila por distro, y la fila ES la distro.  Antes esto era un `if
 * (profile == DEBIAN) … else …` aqui y OTRO igual en `handlers_proc.c` con
 * las cadenas del kernel escritas inline: dos sitios que tenian que estar de
 * acuerdo sin que nada los obligara.
 *
 * Los valores no se inventan.  Salen de la maquina de verdad —
 * `tools/fidelity/fidelity-diff.sh` los compara contra el contenedor real de
 * cada distro— y por eso estan escritos completos, con el punto y la revision:
 * `3.20.10` y no `3.20`, `6.6.30-0-lts` y no `6.6`.  Una version redondeada es
 * una huella: ningun Alpine dice `3.20` a secas en `/etc/alpine-release`.
 *
 * AGREGAR UNA DISTRO ES AGREGAR UNA FILA.  Lo que hace falta ademas es su
 * tabla de archivos en `backends_static.c` —que es contenido, no identidad— y
 * los binarios de su userland; pero QUIEN ES no se toca en ningun otro sitio.
 */
static const lucas_persona_t g_distros[] = {
    { LUCAS_PERSONA_ALPINE, 2, "alpine-edge", "prod-db-01",
      "alpine", "Alpine Linux", "3.20.10",
      "6.6.30-0-lts",
      "#1-Alpine SMP PREEMPT_DYNAMIC 2024-05-22 10:00:00",
      "musl", "apk" },

    { LUCAS_PERSONA_DEBIAN, 2, "debian-trixie", "debian-app-01",
      "debian", "Debian GNU/Linux", "13",
      "6.12.43+deb13-amd64",
      "#1 SMP PREEMPT_DYNAMIC Debian 6.12.43-1 (2025-08-21)",
      "glibc", "apt" },
};

int lucas_persona_count(void)
{ return (int)(sizeof(g_distros) / sizeof(g_distros[0])); }

const lucas_persona_t *lucas_persona_at(int i)
{ return (i >= 0 && i < lucas_persona_count()) ? &g_distros[i] : 0; }

void lucas_persona_for_profile(uint8_t profile, lucas_persona_t *out)
{
    if (!out) return;
    for (int i = 0; i < lucas_persona_count(); ++i) {
        if (g_distros[i].profile != profile) continue;
        *out = g_distros[i];
        return;
    }
    /* UN PERFIL QUE NO EXISTE CAE EN LA PRIMERA, y eso es deliberado: la
     * alternativa —devolver una persona vacia— haria que la sesion conteste
     * un `uname` sin nodename y un `/etc/os-release` sin ID, que es una
     * huella mucho mas grande que llevar la identidad equivocada. */
    *out = g_distros[0];
}

void lucas_persona_default(lucas_persona_t *out)
{
    lucas_persona_for_profile(LUCAS_PERSONA_ALPINE, out);
}
