/*
 * daVE · prueba de host de la consola de armado de sesion + la credencial.
 *
 * El flujo entero —login, checklist modular, familia, persona, confirmar—
 * corre aca sin UART y sin sotKernel: se empujan teclas y se mira el estado.
 *
 * Lo que se ataca:
 *   - la puerta descuenta intentos y aborta al tercero;
 *   - el verificador endurecido acepta la contrasena por omision y rechaza
 *     una cambiada, y su derive es determinista;
 *   - una feature con grupo APAGA a su hermana;
 *   - la familia filtra el catalogo; Windows aparece como STUB en construccion
 *     y deja seguir SIN persona;
 *   - compilar da un MASK; from_mask con mask 0 es la identidad exacta (F_0);
 *   - el preset honey enciende el PEB «me depuran», el limpio no.
 */
#include "../../../dave/deception/console.h"
#include "../../../dave/deception/features.h"
#include "../../../dave/deception/policy.h"
#include "../../../dave/deception/opcred.h"
#include <lucas/persona_session.h>
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

static char RBUF[8192];
static void rcat(void *u, const char *s)
{ (void)u; strncat(RBUF, s, sizeof RBUF - strlen(RBUF) - 1); }
static void render_into(const dsetup_t *c)
{ RBUF[0] = '\0'; dsetup_render(c, rcat, NULL); }
static int rhas(const char *needle) { return strstr(RBUF, needle) != NULL; }

static int feat_idx(const char *key)
{
    for (int i = 0; i < dave_feature_count(); ++i) {
        const dave_feature_meta_t *m = dave_feature_at(i);
        if (m && strcmp(m->key, key) == 0) return i;
    }
    return -1;
}

int main(void)
{
    printf("dave_console_unit\n");
    lucas_persona_session_init();

    dsetup_t c;

    /* ── la puerta ──────────────────────────────────────────────────────── */
    grp("login · intentos y veredicto");
    dsetup_init(&c);
    chk(c.stage == DC_STAGE_LOGIN, "arranca en login");
    chk(c.tries_left == DC_LOGIN_TRIES, "intentos llenos");

    dsetup_key(&c, 'x'); dsetup_key(&c, 'y');
    chk(c.pw_len == 2, "junta la contrasena");
    chk(dsetup_key(&c, '\r') == DC_ACT_LOGIN_SUBMIT, "Enter pide verificar");
    dsetup_login_result(&c, 0);
    chk(c.stage == DC_STAGE_LOGIN, "mal → sigue en login");
    chk(c.tries_left == DC_LOGIN_TRIES - 1, "descuenta un intento");
    chk(c.pw_len == 0, "borra la contrasena tras el intento");
    chk(dsetup_key(&c, '\r') == DC_ACT_NONE, "Enter vacio es no-op");

    dsetup_key(&c, 'o'); dsetup_key(&c, 'k');
    dsetup_key(&c, '\r');
    dsetup_login_result(&c, 1);
    chk(c.stage == DC_STAGE_FEATURES, "bien → pasa al checklist");

    dsetup_t d; dsetup_init(&d);
    for (int t = 0; t < DC_LOGIN_TRIES; ++t) {
        dsetup_key(&d, 'z'); dsetup_key(&d, '\r');
        dsetup_login_result(&d, 0);
    }
    chk(d.stage == DC_STAGE_ABORT, "tres fallos abortan");

    /* ── la credencial endurecida ───────────────────────────────────────── */
    grp("opcred · digest salado, sin plaintext");
    chk(dave_opcred_verify("sotdeception", 12) == 1, "acepta la contrasena por omision");
    chk(dave_opcred_verify("sotdecepcion", 12) == 0, "rechaza una parecida");
    chk(dave_opcred_verify("", 0) == 0, "rechaza vacia");
    {
        uint8_t a[32], b[32];
        dave_opcred_derive("hola", 4, a);
        dave_opcred_derive("hola", 4, b);
        chk(memcmp(a, b, 32) == 0, "derive es determinista");
        dave_opcred_derive("holA", 4, b);
        chk(memcmp(a, b, 32) != 0, "un bit distinto → digest distinto");
    }

    /* ── el checklist modular ───────────────────────────────────────────── */
    grp("features · exclusion por grupo");
    int i_no  = feat_idx("no-debugger");
    int i_yes = feat_idx("reveal-debugger");
    chk(i_no >= 0 && i_yes >= 0, "las dos features de PROCINFO existen");

    dsetup_preset_none(&c);
    c.feat_cursor = i_no;  dsetup_key(&c, ' ');
    chk(c.feat_mask & (1ull << i_no), "ocultar-depurador queda encendida");
    c.feat_cursor = i_yes; dsetup_key(&c, ' ');
    chk(c.feat_mask & (1ull << i_yes), "mostrar-depurador queda encendida");
    chk(!(c.feat_mask & (1ull << i_no)), "ocultar-depurador se apago sola");

    grp("features · presets");
    dsetup_preset_clean(&c);
    chk((c.feat_mask & (1ull << feat_idx("no-debugger"))) &&
        (c.feat_mask & (1ull << feat_idx("hide-vm-files"))) &&
        !(c.feat_mask & (1ull << feat_idx("reveal-debugger"))),
        "preset limpio: oculta, no expone");
    dsetup_preset_honey(&c);
    chk((c.feat_mask & (1ull << feat_idx("reveal-debugger"))) &&
        !(c.feat_mask & (1ull << feat_idx("no-debugger"))),
        "preset honey: expone, no oculta");

    render_into(&c);
    chk(rhas("Ocultar depurador") && rhas("Mostrar depurador"),
        "el checklist dibuja las features");

    /* el teclado del framebuffer no manda flechas · j/k tienen que navegar */
    grp("navegacion · j/k (el fb no manda flechas)");
    c.feat_cursor = 0;
    dsetup_key(&c, 'j');
    chk(c.feat_cursor == 1, "j baja el cursor");
    dsetup_key(&c, 'k');
    chk(c.feat_cursor == 0, "k sube el cursor");

    /* ── servicios ──────────────────────────────────────────────────────── */
    grp("servicios · persona on/off, ssh, red del atacante");
    dsetup_key(&c, '\r');                 /* FEATURES → SERVICES */
    chk(c.stage == DC_STAGE_SERVICES, "checklist → servicios");
    chk(c.svc_persona == 1 && c.svc_ssh == 1 && c.net_mode == DC_NET_GUARDED,
        "defaults creibles (persona+ssh on, red guarded)");
    dsetup_key(&c, DC_KEY_DOWN); dsetup_key(&c, DC_KEY_DOWN);  /* cursor → red */
    dsetup_key(&c, ' ');
    chk(c.net_mode == DC_NET_OFF, "red cicla guarded→off");
    dsetup_key(&c, DC_KEY_UP);            /* cursor → ssh */
    dsetup_key(&c, ' ');
    chk(c.svc_ssh == 0, "ssh se apaga");
    dsetup_key(&c, DC_KEY_UP);            /* cursor → persona */
    dsetup_key(&c, ' ');
    chk(c.svc_persona == 0, "persona desactivada");
    dsetup_key(&c, '\r');                 /* SERVICES → CONFIRM (persona off salta familia) */
    chk(c.stage == DC_STAGE_CONFIRM, "sin persona, servicios saltan a confirmar");
    chk(c.persona_index == -1, "persona off → sin indice");
    render_into(&c);
    chk(rhas("transparente"), "confirmar dibuja persona desactivada");
    dsetup_key(&c, 'b');                  /* CONFIRM → SERVICES */
    chk(c.stage == DC_STAGE_SERVICES, "b vuelve a servicios");
    dsetup_key(&c, ' ');                  /* cursor sigue en persona → reactivar */
    chk(c.svc_persona == 1, "persona reactivada");

    /* ── familia y persona ──────────────────────────────────────────────── */
    grp("familia · filtra el catalogo");
    chk(dsetup_family_size(LUCAS_PERSONA_FAM_LINUX) == lucas_persona_count(),
        "hoy todo el catalogo es Linux");
    chk(dsetup_family_size(LUCAS_PERSONA_FAM_WINDOWS) == 0,
        "no hay personas Windows todavia");

    dsetup_key(&c, '\r');                 /* SERVICES → FAMILY */
    chk(c.stage == DC_STAGE_FAMILY, "servicios → familia");
    dsetup_key(&c, DC_KEY_DOWN);          /* Linux → Windows */
    chk(c.family == LUCAS_PERSONA_FAM_WINDOWS, "elige Windows");
    dsetup_key(&c, '\r');                 /* FAMILY → PERSONA */
    render_into(&c);
    chk(rhas("win-desk-01"), "Windows muestra la persona de daVE");

    grp("Windows · stub deja seguir SIN persona");
    dsetup_key(&c, '\r');                 /* PERSONA(stub) → CONFIRM */
    chk(c.stage == DC_STAGE_CONFIRM, "el stub Windows avanza a confirmar");
    chk(c.persona_index == -1, "sin persona aplicada (Windows WIP)");
    render_into(&c);
    chk(rhas("cajas Windows"), "confirmar dice que la politica va a las cajas Windows");

    grp("familia · Linux elige una persona");
    dsetup_key(&c, 'b');                  /* CONFIRM → SERVICES */
    chk(c.stage == DC_STAGE_SERVICES, "b vuelve a servicios");
    dsetup_key(&c, '\r');                 /* SERVICES → FAMILY (persona sigue on) */
    chk(c.stage == DC_STAGE_FAMILY, "servicios → familia otra vez");
    chk(c.family == LUCAS_PERSONA_FAM_WINDOWS, "la familia se recuerda");
    dsetup_key(&c, DC_KEY_UP);            /* Windows → Linux */
    chk(c.family == LUCAS_PERSONA_FAM_LINUX, "vuelve a Linux");
    dsetup_key(&c, '\r');                 /* → PERSONA */
    render_into(&c);
    {
        const lucas_persona_t *first = lucas_persona_at(dsetup_family_nth(LUCAS_PERSONA_FAM_LINUX, 0));
        chk(first && rhas(first->host), "la lista de personas dibuja el host");
    }
    dsetup_key(&c, DC_KEY_DOWN);          /* segunda persona */
    dsetup_key(&c, '\r');                 /* PERSONA → CONFIRM */
    chk(c.stage == DC_STAGE_CONFIRM, "elige persona → confirmar");
    chk(c.persona_index == dsetup_family_nth(LUCAS_PERSONA_FAM_LINUX, 1),
        "el indice absoluto es la 2da Linux");

    /* ── compilar ───────────────────────────────────────────────────────── */
    grp("compilar · honey enciende el PEB");
    dsetup_key(&c, '\r');                 /* CONFIRM → DONE */
    chk(c.stage == DC_STAGE_DONE, "confirma");
    {
        uint64_t mask = 0; int pidx = -99; uint8_t bd = 9; uint32_t ngf = 9;
        int rc = dsetup_compile(&c, &mask, &pidx, &bd, &ngf);
        chk(rc == 0, "compila en DONE");
        chk(pidx == c.persona_index, "devuelve la persona elegida");
        chk(bd == 1 && ngf == 0x70, "honey: BeingDebugged=1, NtGlobalFlag=0x70");
        /* el box arma la politica desde el mask */
        dave_policy_t pol; dave_policy_from_mask(&pol, mask);
        chk(pol.n[DAVE_HOOK_PROCINFO] == 1 && pol.n[DAVE_HOOK_SYSINFO] == 1,
            "honey → 2 funtores (PROCINFO + SYSINFO)");
    }

    grp("compilar · F_0 · mask 0 es identidad");
    {
        dsetup_t z; memset(&z, 0, sizeof z);
        z.stage = DC_STAGE_DONE; z.feat_mask = 0; z.persona_index = -1;
        uint64_t mask = 99; uint8_t bd = 9; uint32_t ngf = 9; int pidx = 0;
        chk(dsetup_compile(&z, &mask, &pidx, &bd, &ngf) == 0, "compila vacio");
        chk(mask == 0, "mask vacio");
        chk(bd == 0 && ngf == 0, "sin honey el PEB es normal");
        dave_policy_t pol; dave_policy_from_mask(&pol, mask);
        for (int cat = 0; cat < DAVE_HOOK_MAX; ++cat)
            chk(pol.n[cat] == 0, "politica vacia · sin funtores");
        dave_deception_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        ctx.cat = DAVE_HOOK_TIMING;
        uint64_t out = 0xABCDu;
        uint32_t st = dave_policy_apply(&pol, &ctx, 0x1234u, &out);
        chk(st == 0x1234u && out == 0xABCDu, "F_0 no cambia status ni out");
    }

    {
        dsetup_t e; dsetup_init(&e);
        uint64_t mask;
        chk(dsetup_compile(&e, &mask, NULL, NULL, NULL) < 0,
            "sin confirmar no compila");
    }

    printf("%s · %d grupos, %d fallas\n", fails ? "FALLO" : "OK", groups, fails);
    return fails ? 1 : 0;
}
