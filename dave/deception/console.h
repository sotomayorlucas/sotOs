/*
 * daVE · consola de armado de sesion · EL OPERADOR ELIGE QUE MIENTE.
 *
 * Antes de largar una sesion de deception, un administrador entra por una
 * puerta (login) y arma, pieza por pieza, QUE va a falsear esa sesion y CON
 * QUE identidad se va a presentar la caja.  Esta es la maquina de estados de
 * esa pantalla — y NADA MAS que la maquina de estados.
 *
 * ES PURA A PROPOSITO
 *
 * No lee el teclado, no escribe en la pantalla, no verifica la contrasena y no
 * instala la politica.  Recibe teclas ya normalizadas, emite texto por un
 * callback, y cuando el operador confirma, COMPILA su seleccion a un
 * dave_policy_t y a un indice de persona.  Quien la maneja (el sotshell, o el
 * fixture de prueba) pone el serial, el ANSI, el secreto y el sotKernel.
 *
 * Ese corte es el que deja probar TODO el flujo en el host con `cc`: el test
 * empuja teclas y mira el estado, sin UART y sin microkernel.  Es el mismo
 * corte que ya tienen sotnano (modelo puro + glue de serial) y persona
 * (hechos puros + capa que los proyecta).
 */
#ifndef DAVE_CONSOLE_H
#define DAVE_CONSOLE_H

#include <stdint.h>
#include "features.h"   /* SOLO la metadata pura · la consola no enlaza dave/nt */

/* ── teclas NORMALIZADAS ────────────────────────────────────────────────────
 * El glue traduce las secuencias ESC[..] del serial a estos codigos; la
 * maquina de estados nunca ve un escape crudo.  Los <0x100 son ASCII tal cual
 * (espacio, Enter, Backspace, ESC, digitos, letras). */
#define DC_KEY_ENTER   '\r'      /* el glue tambien manda '\n' · se aceptan ambos */
#define DC_KEY_ESC     0x1B
#define DC_KEY_SPACE   ' '
#define DC_KEY_TAB     '\t'
#define DC_KEY_BACKSP  0x7F      /* 0x08 tambien */
#define DC_KEY_UP      0x100
#define DC_KEY_DOWN    0x101
#define DC_KEY_LEFT    0x102
#define DC_KEY_RIGHT   0x103

#define DC_PW_MAX      64
#define DC_LOGIN_TRIES 3

typedef enum {
    DC_STAGE_LOGIN = 0,   /* la puerta · el operador se identifica            */
    DC_STAGE_FEATURES,    /* el checklist modular de la deception             */
    DC_STAGE_SERVICES,    /* servicios · persona on/off, ssh, red del atacante*/
    DC_STAGE_FAMILY,      /* linux o windows                                  */
    DC_STAGE_PERSONA,     /* que maquina de esa familia                       */
    DC_STAGE_CONFIRM,     /* el resumen antes de largar                       */
    DC_STAGE_DONE,        /* el operador confirmo · listo para compilar       */
    DC_STAGE_ABORT,       /* el operador se fue, o se quedo sin intentos      */
} dc_stage_t;

/* Modo de la red del atacante · coincide con `policy net <...>`. */
#define DC_NET_OFF      0   /* synth-only · sin salida real                   */
#define DC_NET_ON       1   /* salida abierta (dev)                           */
#define DC_NET_GUARDED  2   /* engagement-safe · allowlist + DNS, resto IOC   */

/* Lo que una tecla le pide al glue que haga DESPUES de actualizar el estado. */
typedef enum {
    DC_ACT_NONE = 0,      /* nada · ni redibujar hace falta                   */
    DC_ACT_REDRAW,        /* cambio algo visible · volve a dibujar            */
    DC_ACT_LOGIN_SUBMIT,  /* el operador apreto Enter con una contrasena      */
    DC_ACT_DONE,          /* confirmo · el glue debe compilar e instalar      */
    DC_ACT_ABORT,         /* se cancela la sesion                             */
} dc_action_t;

typedef struct {
    dc_stage_t stage;

    /* login · la contrasena la JUNTA aca, pero NO la verifica (lo hace el glue
     * y devuelve el veredicto por dsetup_login_result). */
    char       pw[DC_PW_MAX];
    int        pw_len;
    int        tries_left;

    /* features · un bit por fila del registro (dave_feature_at).  64 topes de
     * sobra: el registro tiene un puñado. */
    uint64_t   feat_mask;
    int        feat_cursor;

    /* servicios de la sesion · lo que se activa/desactiva aparte de las Nt* */
    uint8_t    svc_persona;      /* 1 = proyectar una persona · 0 = transparente */
    uint8_t    svc_ssh;          /* 1 = honey SSH del atacante activo            */
    uint8_t    net_mode;         /* DC_NET_* · red del atacante                  */
    int        svc_cursor;       /* fila del menu de servicios (0..2)           */

    /* persona · familia elegida y el indice ABSOLUTO en el catalogo (o -1). */
    uint8_t    family;
    int        persona_cursor;   /* posicion DENTRO de la familia filtrada    */
    int        persona_index;    /* indice en lucas_persona_at, -1 = ninguna  */
} dsetup_t;

/* Arranca en la puerta, sin nada elegido, con los intentos llenos. */
void dsetup_init(dsetup_t *c);

/* Procesa UNA tecla normalizada.  Muta el estado y dice que sigue. */
dc_action_t dsetup_key(dsetup_t *c, int key);

/* El glue verifico la contrasena y trae el veredicto.  `ok`!=0 abre el
 * checklist; ==0 descuenta un intento y, si no quedan, aborta. */
void dsetup_login_result(dsetup_t *c, int ok);

/* Dibuja la pantalla actual emitiendo texto por `out`.  El modulo no sabe si
 * eso va a un UART, a un framebuffer o a un buffer de prueba. */
void dsetup_render(const dsetup_t *c,
                         void (*out)(void *user, const char *s), void *user);

/* ── el resultado ──────────────────────────────────────────────────────────
 * Compila la seleccion a un MASK de features (un bit por fila de features.h) +
 * el PEB que le corresponde + la persona elegida.  NO arma la dave_policy_t:
 * eso lo hace el box con dave_policy_from_mask, porque la cadena corre alla.
 * Devuelve 0 si el estado es DONE; <0 si todavia no se confirmo. */
int dsetup_compile(const dsetup_t *c,
                         uint64_t *out_feat_mask,
                         int *out_persona_index,
                         uint8_t *out_being_debugged,
                         uint32_t *out_nt_global_flag);

/* ── helpers de familia · usados por el render y el test ────────────────────
 * Cuantas personas del catalogo son de `family`, y el indice absoluto de la
 * `nth` de ellas (o -1). */
int dsetup_family_size(uint8_t family);
int dsetup_family_nth(uint8_t family, int nth);

/* Presets · atajos que fijan el mask completo (el operador igual puede tocar
 * cada casilla despues).  Coinciden con dave_policy_clean_sandbox / _honey. */
void dsetup_preset_clean(dsetup_t *c);
void dsetup_preset_honey(dsetup_t *c);
void dsetup_preset_none(dsetup_t *c);

#endif /* DAVE_CONSOLE_H */
