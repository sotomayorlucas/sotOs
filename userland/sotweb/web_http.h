/* SPDX-License-Identifier: MIT
 * web_http · lo que sot_web entiende de HTTP/1.1. Lógica pura: sin Microkit, sin libc, sin estado.
 *
 * Es el mismo subconjunto estricto que mercury/http/http_wire.h le aplica a los slots, con límites
 * más grandes (un navegador manda cabeceras largas) y sin nada que sot_web no use:
 *
 *   - Solo `GET` y `POST`, versión exactamente HTTP/1.1, un espacio entre las partes.
 *   - El destino empieza con '/' y es ASCII imprimible sin espacios. La parte después de '?' se
 *     entrega aparte. No se decodifica `%xx`: ninguna ruta del panel lo necesita, y así una ruta
 *     tiene una sola escritura.
 *   - Toda línea termina en CR LF. No hay líneas plegadas. Un nombre de cabecera es un token pegado
 *     a los dos puntos; un valor no tiene controles.
 *   - `Host` va exactamente una vez. `Transfer-Encoding` se rechaza siempre. `Content-Length` va a
 *     lo sumo una vez, en su única escritura; sin ella no hay cuerpo.
 *   - El token del operador va en la cabecera `X-Sot-Token`, a lo sumo una vez. No va en la URL
 *     (quedaría en el historial del navegador) ni en una cookie (el navegador la mandaría sola
 *     desde cualquier otra página, y con una cabecera propia no puede).
 *   - Las cabeceras miden a lo sumo WEB_HEAD_MAX bytes y el cuerpo, WEB_BODY_MAX.
 *
 * Lo que no pasa se contesta con un código y se cierra la conexión; nunca se adivina.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define WEB_HEAD_MAX 4096u      /* línea inicial + cabeceras + línea vacía */
#define WEB_BODY_MAX 256u
#define WEB_PATH_MAX 48u
#define WEB_QUERY_MAX 64u
#define WEB_TOKEN_MAX 64u       /* lo que se guarda del valor de X-Sot-Token; uno más largo no coincide con nada */

enum { WEB_GET = 1, WEB_POST = 2 };

typedef struct web_req {
    uint8_t method;                     /* WEB_GET o WEB_POST */
    char path[WEB_PATH_MAX + 1];        /* hasta '?', terminado en NUL */
    char query[WEB_QUERY_MAX + 1];      /* después de '?', o vacío */
    char token[WEB_TOKEN_MAX + 1];
    uint32_t token_len;                 /* 0: no vino */
    uint32_t body_at, body_len;         /* el cuerpo dentro del mensaje */
} web_req_t;

/* Mira lo que hay al frente de `b`.
 *   > 0   hay un pedido entero y bien formado: mide eso, y *req lo describe
 *     0   todavía falta
 *   < 0   no se acepta: el código HTTP con el que se rechaza, en negativo (-400, -405, -413, -431, -505) */
int web_http_parse(const uint8_t *b, uint32_t n, web_req_t *req);

/* El cuerpo de POST /api/action es `accion=<palabra>[&slot=<dígito>][&arg=<palabra>]`: palabras de
 * letras minúsculas y dígitos, cada clave a lo sumo una vez, sin nada más. De eso sale un pedido de
 * sot/web.h. Las cinco formas que valen:
 *
 *   accion=atenuar&slot=N&arg=rw|ro|none      accion=perfil&arg=hardening|deception
 *   accion=reset&slot=N                       accion=zwm                accion=paquete
 *
 * false si no es exactamente una de esas. Que el slot exista lo decide sotsh_orch, no esto. */
bool web_action_parse(const uint8_t *body, uint32_t n, uint16_t *action, uint8_t *slot, uint32_t *arg);

/* La frase de un código: "OK", "Bad Request"... */
const char *web_http_reason(int code);
