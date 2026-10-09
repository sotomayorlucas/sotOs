/* `deception` · interactive session assembly (login + modular checklist + persona).
 *
 * The state machine is pure and lives in dave/deception/console.c; this file is
 * only the glue: raw serial/keyboard -> normalised keys, text -> printf (which
 * orch forwards to the operator framebuffer), and applying a confirmed
 * selection.  Local operator console only, never reachable over SSH. */
#include <sot/ipc.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sot/types.h>
#include <lucas/persona_session.h>
#include "../../dave/deception/console.h"  /* `deception` · armado de sesion (TUI) */
#include "../../dave/deception/opcred.h"   /* la puerta · verificador endurecido   */
#include "commands_deception.h"
#include "commands_system.h"
#include "console.h"

/* ── `deception` · el armado interactivo de una sesion ──────────────────────
 *
 * Un administrador entra por una puerta, arma pieza por pieza QUE va a falsear
 * la sesion (el checklist modular) y elige CON QUE persona (linux/windows) se
 * presenta la caja.  La maquina de estados es pura y vive en dave/deception/
 * console.c; esto es SOLO el glue: serial crudo → teclas normalizadas, texto →
 * printf (que orch reenvia al framebuffer), y al confirmar compila e instala.
 *
 * SOLO LOCAL · JAMAS POR SSH.  Esta consola es de la sesion PRINCIPAL: la
 * consola del operador, guiada por el teclado local (g_use_getkey==1, que solo
 * enciende cmd_console_kbd).  Un atacante remoto NO llega aca — su SSH termina
 * en el busybox canary, otro proceso, que ni siquiera pasa por run_command.
 * El gate de abajo lo hace explicito: si no es la consola local del operador,
 * `deception` se niega.  Es defensa en profundidad, no la unica barrera.
 *
 * LA PUERTA NO ES EL LIMITE.  Corre en el lado de confianza (la vista de la
 * verdad, con la deception apagada).  El login no defiende la caja de un
 * atacante —para eso estan los tiers y el contenimiento—; evita que se largue
 * una sesion por accidente, deja un acto deliberado en el registro, y no
 * guarda la contrasena en claro: la verifica dave_opcred_verify contra un
 * digest salado e iterado (ver dave/deception/opcred.c). */

/* La consola arma una SELECCION (mask de features + persona + PEB), no una
 * dave_policy_t: la cadena de deception corre en el dave box, no en el shell,
 * asi que quien la instala es el box a partir de este mask (dave_policy_from_
 * mask).  Se guarda aca para el telemetry y para el IPC de install del box. */
static uint64_t g_session_feat_mask;
static int      g_session_persona_index = -1;
static uint8_t  g_session_being_debugged;
static uint32_t g_session_nt_global_flag;

/* Emisor del render · orch reenvia stdout al framebuffer del operador. */
static void deception_emit(void *u, const char *s) { (void)u; printf("%s", s); }

/* Una tecla, bloqueando, con F12 como salida (devuelve -1). */
static int deception_getch_block(void)
{
    for (;;) {
        if (sotshell_console_f12_pending()) return -1;
        int c = sotshell_console_getchar();
        if (sotshell_console_f12_pending()) return -1;
        if (c != 0) return c;
        sot_yield();
    }
}

/* Una tecla si llega dentro de `spins` giros · 0 si no (para distinguir un ESC
 * pelado de un ESC[ de flecha, sin colgarse esperando el segundo byte). */
static int deception_getch_poll(int spins)
{
    for (int i = 0; i < spins; ++i) {
        int c = sotshell_console_getchar();
        if (c != 0) return c;
        sot_yield();
    }
    return 0;
}

/* Lee UNA tecla ya normalizada al alfabeto de console.h (flechas incluidas). */
static int deception_read_key(void)
{
    int c = deception_getch_block();
    if (c < 0) return -1;                       /* F12 */
    if (c == 0x1B) {                            /* ESC · flecha o cancelar */
        int b1 = deception_getch_poll(64);
        if (b1 == 0) return DC_KEY_ESC;         /* ESC pelado */
        if (b1 == '[' || b1 == 'O') {
            int b2 = deception_getch_poll(64);
            switch (b2) {
            case 'A': return DC_KEY_UP;
            case 'B': return DC_KEY_DOWN;
            case 'C': return DC_KEY_RIGHT;
            case 'D': return DC_KEY_LEFT;
            default:  return DC_KEY_ESC;
            }
        }
        return DC_KEY_ESC;
    }
    if (c == '\n') return '\r';
    return c;
}

/* Aplica una seleccion CONFIRMADA (stage DONE): registra el mask/PEB, anuncia,
 * y fija la persona por el mismo IPC que `persona set`. */
static void deception_apply(const dsetup_t *c, sot_cap_t orch_ep)
{
    uint64_t mask = 0;
    int      pidx = -1;
    uint8_t  bd   = 0;
    uint32_t ngf  = 0;
    dsetup_compile(c, &mask, &pidx, &bd, &ngf);
    g_session_feat_mask      = mask;
    g_session_persona_index  = pidx;
    g_session_being_debugged = bd;
    g_session_nt_global_flag = ngf;

    printf("\n[deception] seleccion de la sesion · features:");
    {
        int any = 0;
        for (int i = 0; i < dave_feature_count() && i < 64; ++i) {
            if (!(mask & (1ull << i))) continue;
            const dave_feature_meta_t *m = dave_feature_at(i);
            if (m) { printf(" %s", m->key); any = 1; }
        }
        if (!any) printf(" (ninguna · sesion transparente)");
        printf("\n");
    }
    printf("[deception] PEB · BeingDebugged=%u NtGlobalFlag=0x%x\n",
           (unsigned)bd, (unsigned)ngf);
    /* El motor de deception vive en el dave box · la mascara viaja a orch por
     * `sotctl policy dave` (SOTABI_OP_POLICY_DAVE) y la toma toda caja Windows
     * nueva sin politica explicita (dave_box.c llama dave_policy_from_mask). */
    {
        char sub[48];
        snprintf(sub, sizeof sub, "policy dave 0x%llx", (unsigned long long)mask);
        sotshell_system_sotctl(orch_ep, sub);
        printf("[deception] mask=0x%llx · instalada para las cajas Windows nuevas\n",
               (unsigned long long)mask);
    }

    /* Servicios · la red del atacante SI se aplica (policy net, real). */
    {
        const char *nm = (c->net_mode == DC_NET_OFF) ? "off"
                       : (c->net_mode == DC_NET_ON)  ? "on" : "guarded";
        char sub[64];
        snprintf(sub, sizeof sub, "policy net %s", nm);
        sotshell_system_sotctl(orch_ep, sub);
        printf("[deception] red del atacante: %s\n", nm);
    }
    /* SSH del honeypot · se aplica (sotctl policy ssh): apagado, el :22 es un puerto cerrado. */
    sotshell_system_sotctl(orch_ep, c->svc_ssh ? "policy ssh on" : "policy ssh off");
    printf("[deception] SSH del honeypot: %s\n", c->svc_ssh ? "activo" : "APAGADO (el :22 contesta como puerto cerrado)");

    /* Persona · respeta el on/off de servicios. */
    if (!c->svc_persona) {
        printf("[deception] persona · desactivada (sesion transparente)\n");
    } else if (pidx >= 0) {
        const lucas_persona_t *p = lucas_persona_at(pidx);
        if (p) {
            char sub[96];
            snprintf(sub, sizeof sub, "persona set %s", p->os_id);
            sotshell_system_sotctl(orch_ep, sub);
            printf("[deception] persona de sesiones nuevas: %s · %s · %s\n",
                   p->name, p->host, p->os_name);
        }
    } else if (c->family == LUCAS_PERSONA_FAM_WINDOWS) {
        printf("[deception] persona Windows · la de daVE (persona/win-desk-01.toml) · "
               "la politica de deception quedo instalada\n");
    } else {
        printf("[deception] persona · sin cambios\n");
    }
    fflush(stdout);
}

/* Corre SOLO la etapa de login.  Devuelve 1 si autentico (stage → FEATURES),
 * 0 si se quedo sin intentos o cancelo, -1 si interrumpio (F12). */
static int deception_login_gate(dsetup_t *c, sot_cap_t orch_ep)
{
    (void)orch_ep;
    while (c->stage == DC_STAGE_LOGIN) {
        dsetup_render(c, deception_emit, NULL);
        fflush(stdout);
        int k = deception_read_key();
        if (k < 0) return -1;
        dc_action_t a = dsetup_key(c, k);
        if (a == DC_ACT_LOGIN_SUBMIT) {
            int ok = dave_opcred_verify(c->pw, (uint32_t)c->pw_len);
            dsetup_login_result(c, ok);   /* borra c->pw pase lo que pase */
        }
    }
    return c->stage == DC_STAGE_FEATURES ? 1 : 0;
}

/* Corre el asistente DESPUES del login (checklist → familia → persona →
 * confirmar).  Devuelve 1 si confirmo (DONE), 0 si cancelo, -1 si interrumpio. */
static int deception_wizard(dsetup_t *c, sot_cap_t orch_ep)
{
    (void)orch_ep;
    while (c->stage != DC_STAGE_DONE && c->stage != DC_STAGE_ABORT) {
        dsetup_render(c, deception_emit, NULL);
        fflush(stdout);
        int k = deception_read_key();
        if (k < 0) return -1;
        dsetup_key(c, k);
    }
    return c->stage == DC_STAGE_DONE ? 1 : 0;
}

/* EL INICIO · la puerta + el armado de la orquestacion de deception.
 *
 * Es lo primero que corre una consola LOCAL del operador (cmd_console_kbd por
 * F12, cmd_interactive por serial).  Sin login no se entra a la consola: esa
 * es la propiedad que pidio el operador.  Con login, se arma la sesion (o se
 * saltea con ESC) y recien ahi aparece el prompt.
 *
 * Devuelve 1 = entrar a la consola · 0 = acceso denegado (no entrar). */
int sotshell_deception_startup(sot_cap_t orch_ep)
{
    dsetup_t c;
    dsetup_init(&c);

    int g = deception_login_gate(&c, orch_ep);
    if (g <= 0) {   /* 0 = sin intentos / cancelo · -1 = interrumpio */
        printf("\n[deception] acceso denegado · la consola del operador queda cerrada\n");
        fflush(stdout);
        return 0;
    }

    int w = deception_wizard(&c, orch_ep);
    if (w == 1) {
        deception_apply(&c, orch_ep);
    } else {
        printf("\n[deception] sesion sin armar · la orquestacion queda transparente\n");
        fflush(stdout);
    }
    return 1;   /* autenticado · se entra a la consola */
}

/* Comando `deception` · re-armar la sesion DESDE una consola ya abierta.  No
 * re-pide login: la puerta ya se paso al entrar a la consola.  Empieza en el
 * checklist. */
int sotshell_deception_rearm(sot_cap_t orch_ep)
{
    dsetup_t c;
    dsetup_init(&c);
    c.stage = DC_STAGE_FEATURES;   /* saltea login · ya autenticado */

    int w = deception_wizard(&c, orch_ep);
    if (w == 1) deception_apply(&c, orch_ep);
    else { printf("\n[deception] cancelado · sin cambios\n"); fflush(stdout); }
    return 0;
}

