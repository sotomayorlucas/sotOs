/*
 * daVE · consola de armado de sesion · la maquina de estados pura.
 *
 * Ver console.h para el porque del corte.  Aca no hay serial, ni ANSI de
 * verdad mas alla del texto que se emite, ni verificacion de secreto.
 */
#include "console.h"
#include <lucas/persona_session.h>
#include <string.h>

/* ── helpers internos ──────────────────────────────────────────────────────*/

static void emit(void (*out)(void *, const char *), void *u, const char *s)
{
    if (out && s) out(u, s);
}

static int feat_n(void) { return dave_feature_count(); }

/* Enciende/apaga la feature `i`, respetando la exclusion por grupo: si `i`
 * tiene group>=0, prender `i` apaga a cualquier hermana de su grupo. */
static void feat_toggle(dsetup_t *c, int i)
{
    if (i < 0 || i >= feat_n() || i >= 64) return;
    uint64_t bit = 1ull << i;
    if (c->feat_mask & bit) { c->feat_mask &= ~bit; return; }   /* apagar */

    const dave_feature_meta_t *m = dave_feature_at(i);
    if (m && m->group >= 0) {
        for (int j = 0; j < feat_n() && j < 64; ++j) {
            if (j == i) continue;
            const dave_feature_meta_t *mj = dave_feature_at(j);
            if (mj && mj->group == m->group) c->feat_mask &= ~(1ull << j);
        }
    }
    c->feat_mask |= bit;
}

/* Fija el mask por keys de feature · usado por los presets.  Respeta la
 * exclusion aplicando de a una. */
static void set_from_keys(dsetup_t *c, const char *const *keys, int nkeys)
{
    c->feat_mask = 0;
    for (int k = 0; k < nkeys; ++k) {
        for (int i = 0; i < feat_n(); ++i) {
            const dave_feature_meta_t *m = dave_feature_at(i);
            if (m && strcmp(m->key, keys[k]) == 0) { feat_toggle(c, i); break; }
        }
    }
}

/* ── familia · recorrer el catalogo filtrando ──────────────────────────────*/

int dsetup_family_size(uint8_t family)
{
    int n = 0;
    for (int i = 0; i < lucas_persona_count(); ++i) {
        const lucas_persona_t *p = lucas_persona_at(i);
        if (p && p->family == family) ++n;
    }
    return n;
}

int dsetup_family_nth(uint8_t family, int nth)
{
    int seen = 0;
    for (int i = 0; i < lucas_persona_count(); ++i) {
        const lucas_persona_t *p = lucas_persona_at(i);
        if (p && p->family == family) {
            if (seen == nth) return i;
            ++seen;
        }
    }
    return -1;
}

/* ── presets ───────────────────────────────────────────────────────────────*/

void dsetup_preset_clean(dsetup_t *c)
{
    static const char *const keys[] = {
        "no-debugger", "normal-machine", "timing-jitter",
        "timing-coherent", "hide-vm-registry", "hide-vm-files",
    };
    set_from_keys(c, keys, (int)(sizeof keys / sizeof keys[0]));
}

void dsetup_preset_honey(dsetup_t *c)
{
    static const char *const keys[] = { "reveal-debugger", "analyst-machine" };
    set_from_keys(c, keys, (int)(sizeof keys / sizeof keys[0]));
}

void dsetup_preset_none(dsetup_t *c) { c->feat_mask = 0; }

/* ── ciclo de vida ─────────────────────────────────────────────────────────*/

void dsetup_init(dsetup_t *c)
{
    memset(c, 0, sizeof *c);
    c->stage        = DC_STAGE_LOGIN;
    c->tries_left   = DC_LOGIN_TRIES;
    c->family       = LUCAS_PERSONA_FAM_LINUX;
    c->persona_index = -1;
    /* servicios · por omision la sesion es creible y engagement-safe:
     * persona puesta, SSH del honeypot activo, red del atacante en GUARDED. */
    c->svc_persona  = 1;
    c->svc_ssh      = 1;
    c->net_mode     = DC_NET_GUARDED;
    c->svc_cursor   = 0;
}

void dsetup_login_result(dsetup_t *c, int ok)
{
    if (c->stage != DC_STAGE_LOGIN) return;
    /* La contrasena no se guarda un instante mas de lo necesario. */
    memset(c->pw, 0, sizeof c->pw);
    c->pw_len = 0;
    if (ok) {
        c->stage = DC_STAGE_FEATURES;
        c->feat_cursor = 0;
        return;
    }
    if (--c->tries_left <= 0) c->stage = DC_STAGE_ABORT;
}

/* ── teclas ────────────────────────────────────────────────────────────────*/

static dc_action_t key_login(dsetup_t *c, int key)
{
    if (key == DC_KEY_ESC) { c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT; }
    if (key == '\n' || key == DC_KEY_ENTER) {
        if (c->pw_len == 0) return DC_ACT_NONE;
        return DC_ACT_LOGIN_SUBMIT;      /* el glue verifica y llama login_result */
    }
    if (key == DC_KEY_BACKSP || key == 0x08) {
        if (c->pw_len > 0) c->pw[--c->pw_len] = '\0';
        return DC_ACT_REDRAW;
    }
    if (key >= 0x20 && key < 0x7F && c->pw_len < DC_PW_MAX - 1) {
        c->pw[c->pw_len++] = (char)key;
        c->pw[c->pw_len]   = '\0';
        return DC_ACT_REDRAW;
    }
    return DC_ACT_NONE;
}

static dc_action_t key_features(dsetup_t *c, int key)
{
    int n = feat_n();
    switch (key) {
    case DC_KEY_UP:
        c->feat_cursor = (c->feat_cursor - 1 + n) % n; return DC_ACT_REDRAW;
    case DC_KEY_DOWN:
        c->feat_cursor = (c->feat_cursor + 1) % n; return DC_ACT_REDRAW;
    case DC_KEY_SPACE:
        feat_toggle(c, c->feat_cursor); return DC_ACT_REDRAW;
    case 'c': case 'C': dsetup_preset_clean(c); return DC_ACT_REDRAW;
    case 'h': case 'H': dsetup_preset_honey(c); return DC_ACT_REDRAW;
    case 'n': case 'N': dsetup_preset_none(c);  return DC_ACT_REDRAW;
    case DC_KEY_ESC:
        c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT;
    case '\n': case DC_KEY_ENTER: case DC_KEY_RIGHT: case DC_KEY_TAB:
        c->svc_cursor = 0;
        c->stage = DC_STAGE_SERVICES; return DC_ACT_REDRAW;
    default:
        return DC_ACT_NONE;
    }
}

/* Servicios · 3 filas: persona on/off, SSH del honeypot, red del atacante. */
static dc_action_t key_services(dsetup_t *c, int key)
{
    switch (key) {
    case DC_KEY_UP:
        c->svc_cursor = (c->svc_cursor + 2) % 3; return DC_ACT_REDRAW;
    case DC_KEY_DOWN:
        c->svc_cursor = (c->svc_cursor + 1) % 3; return DC_ACT_REDRAW;
    case DC_KEY_SPACE:
        if (c->svc_cursor == 0) c->svc_persona = !c->svc_persona;
        else if (c->svc_cursor == 1) c->svc_ssh = !c->svc_ssh;
        else c->net_mode = (uint8_t)((c->net_mode + 1) % 3);  /* off→on→guarded */
        return DC_ACT_REDRAW;
    case DC_KEY_LEFT: case 'b': case 'B':
        c->stage = DC_STAGE_FEATURES; return DC_ACT_REDRAW;
    case DC_KEY_ESC:
        c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT;
    case '\n': case DC_KEY_ENTER: case DC_KEY_RIGHT: case DC_KEY_TAB:
        /* Con persona activada se elige cual; sin ella, directo a confirmar. */
        if (c->svc_persona) { c->stage = DC_STAGE_FAMILY; }
        else { c->persona_index = -1; c->stage = DC_STAGE_CONFIRM; }
        return DC_ACT_REDRAW;
    default:
        return DC_ACT_NONE;
    }
}

static dc_action_t key_family(dsetup_t *c, int key)
{
    switch (key) {
    case DC_KEY_UP: case DC_KEY_DOWN:
        /* solo dos opciones · alternar */
        c->family = (c->family == LUCAS_PERSONA_FAM_LINUX)
                    ? LUCAS_PERSONA_FAM_WINDOWS : LUCAS_PERSONA_FAM_LINUX;
        return DC_ACT_REDRAW;
    case DC_KEY_LEFT: case 'b': case 'B':
        c->stage = DC_STAGE_SERVICES; return DC_ACT_REDRAW;
    case DC_KEY_ESC:
        c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT;
    case '\n': case DC_KEY_ENTER: case DC_KEY_RIGHT: case DC_KEY_TAB:
        c->persona_cursor = 0;
        c->stage = DC_STAGE_PERSONA; return DC_ACT_REDRAW;
    default:
        return DC_ACT_NONE;
    }
}

static dc_action_t key_persona(dsetup_t *c, int key)
{
    int n = dsetup_family_size(c->family);
    switch (key) {
    case DC_KEY_UP:
        if (n > 0) c->persona_cursor = (c->persona_cursor - 1 + n) % n;
        return DC_ACT_REDRAW;
    case DC_KEY_DOWN:
        if (n > 0) c->persona_cursor = (c->persona_cursor + 1) % n;
        return DC_ACT_REDRAW;
    case DC_KEY_LEFT: case 'b': case 'B':
        c->stage = DC_STAGE_FAMILY; return DC_ACT_REDRAW;
    case DC_KEY_ESC:
        c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT;
    case '\n': case DC_KEY_ENTER: case DC_KEY_RIGHT: case DC_KEY_TAB:
        if (n <= 0) {
            /* Windows en construccion: se puede seguir SIN persona (queda la
             * vigente).  Otra familia vacia no avanza. */
            if (c->family == LUCAS_PERSONA_FAM_WINDOWS) {
                c->persona_index = -1;
                c->stage = DC_STAGE_CONFIRM; return DC_ACT_REDRAW;
            }
            return DC_ACT_NONE;
        }
        c->persona_index = dsetup_family_nth(c->family, c->persona_cursor);
        c->stage = DC_STAGE_CONFIRM; return DC_ACT_REDRAW;
    default:
        return DC_ACT_NONE;
    }
}

static dc_action_t key_confirm(dsetup_t *c, int key)
{
    switch (key) {
    case DC_KEY_LEFT: case 'b': case 'B':
        c->stage = DC_STAGE_SERVICES; return DC_ACT_REDRAW;
    case DC_KEY_ESC:
        c->stage = DC_STAGE_ABORT; return DC_ACT_ABORT;
    case '\n': case DC_KEY_ENTER: case 'y': case 'Y':
        c->stage = DC_STAGE_DONE; return DC_ACT_DONE;
    default:
        return DC_ACT_NONE;
    }
}

dc_action_t dsetup_key(dsetup_t *c, int key)
{
    /* El teclado del framebuffer NO emite flechas (su tabla solo mapea
     * letras/espacio/Enter · ver orch/virtio_input.c).  Asi que j/k navegan en
     * TODAS las etapas menos el login, donde son parte de la contrasena.  Las
     * flechas siguen andando por serial. */
    if (c->stage != DC_STAGE_LOGIN) {
        if (key == 'j' || key == 'J') key = DC_KEY_DOWN;
        else if (key == 'k' || key == 'K') key = DC_KEY_UP;
    }
    switch (c->stage) {
    case DC_STAGE_LOGIN:    return key_login(c, key);
    case DC_STAGE_FEATURES: return key_features(c, key);
    case DC_STAGE_SERVICES: return key_services(c, key);
    case DC_STAGE_FAMILY:   return key_family(c, key);
    case DC_STAGE_PERSONA:  return key_persona(c, key);
    case DC_STAGE_CONFIRM:  return key_confirm(c, key);
    default:                return DC_ACT_NONE;
    }
}

/* ── render ────────────────────────────────────────────────────────────────*/

static const char *family_name(uint8_t f)
{
    switch (f) {
    case LUCAS_PERSONA_FAM_LINUX:   return "Linux";
    case LUCAS_PERSONA_FAM_WINDOWS: return "Windows";
    case LUCAS_PERSONA_FAM_MACOS:   return "macOS";
    default:                        return "?";
    }
}

static void render_login(const dsetup_t *c,
                         void (*out)(void *, const char *), void *u)
{
    emit(out, u, "  Ingreso del operador.\r\n\r\n");
    emit(out, u, "  Contrasena: ");
    for (int i = 0; i < c->pw_len; ++i) emit(out, u, "*");
    emit(out, u, "\r\n\r\n");
    if (c->tries_left < DC_LOGIN_TRIES)
        emit(out, u, "  Contrasena incorrecta.\r\n");
    emit(out, u, "  [Enter] confirmar  ·  [ESC] cancelar\r\n");
}

static void render_features(const dsetup_t *c,
                            void (*out)(void *, const char *), void *u)
{
    emit(out, u, "  Features de deception de ESTA sesion:\r\n");
    emit(out, u, "  (cada una es una mentira que se audita por separado)\r\n\r\n");
    for (int i = 0; i < feat_n(); ++i) {
        const dave_feature_meta_t *m = dave_feature_at(i);
        if (!m) continue;
        emit(out, u, (i == c->feat_cursor) ? "  > " : "    ");
        emit(out, u, (c->feat_mask & (1ull << i)) ? "[x] " : "[ ] ");
        emit(out, u, m->title);
        emit(out, u, "\r\n         ");
        emit(out, u, m->desc);
        emit(out, u, "\r\n");
    }
    emit(out, u, "\r\n  [j/k] mover · [Espacio] marcar  ·  [c] limpio  [h] honey  [n] nada\r\n");
    emit(out, u, "  [Enter] servicios  ·  [ESC] cancelar\r\n");
}

static const char *net_mode_name(uint8_t m)
{
    switch (m) {
    case DC_NET_OFF:     return "OFF (synth-only)";
    case DC_NET_ON:      return "ON (salida real)";
    case DC_NET_GUARDED: return "GUARDED (engagement-safe)";
    default:             return "?";
    }
}

static void render_services(const dsetup_t *c,
                            void (*out)(void *, const char *), void *u)
{
    emit(out, u, "  Servicios de la sesion:\r\n\r\n");

    emit(out, u, (c->svc_cursor == 0) ? "  > " : "    ");
    emit(out, u, c->svc_persona ? "[x] " : "[ ] ");
    emit(out, u, "Persona (proyectar una identidad)\r\n");

    emit(out, u, (c->svc_cursor == 1) ? "  > " : "    ");
    emit(out, u, c->svc_ssh ? "[x] " : "[ ] ");
    emit(out, u, "SSH del honeypot (puerta del atacante)\r\n");

    emit(out, u, (c->svc_cursor == 2) ? "  > " : "    ");
    emit(out, u, "Red del atacante: ");
    emit(out, u, net_mode_name(c->net_mode));
    emit(out, u, "\r\n\r\n");

    emit(out, u, "  [j/k] mover · [Espacio] cambiar  ·  [Enter] persona/confirmar\r\n");
    emit(out, u, "  [b] volver  ·  [ESC] cancelar\r\n");
}

static void render_family(const dsetup_t *c,
                          void (*out)(void *, const char *), void *u)
{
    emit(out, u, "  Familia de la persona:\r\n\r\n");

    emit(out, u, (c->family == LUCAS_PERSONA_FAM_LINUX) ? "  > (o) " : "    ( ) ");
    emit(out, u, "Linux\r\n");
    emit(out, u, (c->family == LUCAS_PERSONA_FAM_WINDOWS) ? "  > (o) " : "    ( ) ");
    emit(out, u, "Windows\r\n\r\n");

    if (dsetup_family_size(c->family) == 0) {
        if (c->family == LUCAS_PERSONA_FAM_WINDOWS)
            emit(out, u, "  Windows: la persona de daVE (persona/win-desk-01.toml) · la ven las cajas Windows.\r\n\r\n");
        else
            emit(out, u, "  (el catalogo no tiene personas de esta familia todavia)\r\n\r\n");
    }
    emit(out, u, "  [j/k] elegir  ·  [Enter] ver personas\r\n");
    emit(out, u, "  [b] volver  ·  [ESC] cancelar\r\n");
}

static void render_persona(const dsetup_t *c,
                           void (*out)(void *, const char *), void *u)
{
    int n = dsetup_family_size(c->family);
    emit(out, u, "  Persona ");
    emit(out, u, family_name(c->family));
    emit(out, u, ":\r\n\r\n");
    if (n == 0) {
        if (c->family == LUCAS_PERSONA_FAM_WINDOWS) {
            /* La persona Windows es UNA y la fija daVE (persona/win-desk-01.toml): no hay fila que elegir en el catalogo de
             * proyecciones Linux.  Lo que si se elige aca son las features, y llegan a las cajas Windows (sotctl policy dave). */
            emit(out, u, "    [*] win-desk-01  ·  (daVE · la usa toda caja Windows)\r\n\r\n");
            emit(out, u, "  La persona Windows es fija: la presentan las cajas daVE.\r\n");
            emit(out, u, "  Las features que elegiste se aplican a esas cajas al largar la sesion;\r\n");
            emit(out, u, "  las sesiones de shell siguen con su persona Linux. [b] para elegir una.\r\n\r\n");
        } else {
            emit(out, u, "  No hay personas de esta familia en el catalogo.\r\n");
            emit(out, u, "  Elegi otra familia con [b].\r\n\r\n");
        }
    } else {
        for (int k = 0; k < n; ++k) {
            int idx = dsetup_family_nth(c->family, k);
            const lucas_persona_t *p = lucas_persona_at(idx);
            if (!p) continue;
            emit(out, u, (k == c->persona_cursor) ? "  > " : "    ");
            emit(out, u, p->name);
            emit(out, u, "  ·  ");
            emit(out, u, p->host);
            emit(out, u, "  ·  ");
            emit(out, u, p->os_name);
            emit(out, u, "\r\n");
        }
        emit(out, u, "\r\n  [j/k] mover · [Enter] elegir esta\r\n");
    }
    emit(out, u, "  [b] volver  ·  [ESC] cancelar\r\n");
}

static void render_confirm(const dsetup_t *c,
                           void (*out)(void *, const char *), void *u)
{
    emit(out, u, "  Resumen de la sesion:\r\n\r\n");
    emit(out, u, "  Features activas:\r\n");
    int any = 0;
    for (int i = 0; i < feat_n(); ++i) {
        if (!(c->feat_mask & (1ull << i))) continue;
        const dave_feature_meta_t *m = dave_feature_at(i);
        if (!m) continue;
        emit(out, u, "    - ");
        emit(out, u, m->title);
        emit(out, u, "\r\n");
        any = 1;
    }
    if (!any) emit(out, u, "    (ninguna · sesion transparente)\r\n");

    emit(out, u, "\r  Servicios:\r\n");
    emit(out, u, "    - SSH del honeypot: ");
    emit(out, u, c->svc_ssh ? "activo\r\n" : "APAGADO\r\n");
    emit(out, u, "    - Red del atacante: ");
    emit(out, u, net_mode_name(c->net_mode));
    emit(out, u, "\r\n");

    emit(out, u, "    - Persona: ");
    if (!c->svc_persona) {
        emit(out, u, "desactivada (transparente)");
    } else if (c->persona_index >= 0) {
        const lucas_persona_t *p = lucas_persona_at(c->persona_index);
        if (p) {
            emit(out, u, family_name(p->family));
            emit(out, u, " · ");
            emit(out, u, p->name);
            emit(out, u, " (");
            emit(out, u, p->host);
            emit(out, u, ")");
        }
    } else if (c->family == LUCAS_PERSONA_FAM_WINDOWS) {
        emit(out, u, "Windows (daVE · win-desk-01) · politica para las cajas Windows");
    } else {
        emit(out, u, "(sin cambios)");
    }
    emit(out, u, "\r\n\r\n  [Enter] largar la sesion  ·  [b] volver  ·  [ESC] cancelar\r\n");
}

void dsetup_render(const dsetup_t *c,
                         void (*out)(void *, const char *), void *u)
{
    /* Limpia pantalla + cursor arriba · el unico ANSI que el modulo asume. */
    emit(out, u, "\x1b[2J\x1b[H");
    emit(out, u, "  === daVE · armado de sesion de deception ===\r\n\r\n");
    switch (c->stage) {
    case DC_STAGE_LOGIN:    render_login(c, out, u);    break;
    case DC_STAGE_FEATURES: render_features(c, out, u); break;
    case DC_STAGE_SERVICES: render_services(c, out, u); break;
    case DC_STAGE_FAMILY:   render_family(c, out, u);   break;
    case DC_STAGE_PERSONA:  render_persona(c, out, u);  break;
    case DC_STAGE_CONFIRM:  render_confirm(c, out, u);  break;
    case DC_STAGE_DONE:     emit(out, u, "  Sesion armada.\r\n"); break;
    case DC_STAGE_ABORT:    emit(out, u, "  Cancelado.\r\n");     break;
    }
}

/* ── compilar la seleccion ─────────────────────────────────────────────────*/

int dsetup_compile(const dsetup_t *c,
                         uint64_t *out_feat_mask,
                         int *out_persona_index,
                         uint8_t *out_being_debugged,
                         uint32_t *out_nt_global_flag)
{
    if (!c || c->stage != DC_STAGE_DONE) return -1;

    if (out_feat_mask)     *out_feat_mask     = c->feat_mask;
    if (out_persona_index) *out_persona_index = c->persona_index;
    dave_feature_peb_from_mask(c->feat_mask, out_being_debugged, out_nt_global_flag);
    return 0;
}
