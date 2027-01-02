/* SPDX-License-Identifier: MIT
 * La tabla de señuelos HTTP del slot 5. Son datos, como las de decoy_tables.c: cambiar lo que
 * "ve" quien sondea ese slot en deception es editar este archivo, no el gate.
 *
 * Aparenta el panel de administración de una pasarela: una página de ingreso, un área que pide
 * credenciales y un estado en JSON. Los textos son inventados; lo que importa es que sean
 * estables, que tengan forma de aplicación y que cada respuesta entre en una cápsula (292 bytes
 * con sus cabeceras: tests/host/http_wire_test.c arma todas y las mide).
 *
 * Está en un archivo aparte, y no en decoy_tables.c, para que quien enlace las tablas de los
 * otros protocolos no necesite las cabeceras de HTTP.
 */
#include "http_decoy.h"
#include "http_request.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

#define ASK_CREDENTIALS "WWW-Authenticate: Basic realm=\"admin\""

static const http_decoy_page_t slot5_pages[] = {
    { "/login", 0, 200, "OK", NULL, "text/html",
      "<form method=\"post\" action=\"/login\"><input name=\"user\"><input name=\"pass\" type=\"password\">"
      "<button>Sign in</button></form>" },
    { "/login", 1, 200, "OK", NULL, "text/html", "<p class=\"error\">Invalid username or password.</p>" },
    { "/admin", 0, 401, "Unauthorized", ASK_CREDENTIALS, "text/html", "<h1>401 Authorization Required</h1>" },
    { "/admin", 1, 401, "Unauthorized", ASK_CREDENTIALS, "text/html", "<h1>401 Authorization Required</h1>" },
    { "/api/v1/status", 0, 200, "OK", NULL, "application/json",
      "{\"status\":\"ok\",\"service\":\"gateway\",\"version\":\"2.4.1\",\"uptime\":86400}" },
};
/* Un método que no es de los seis: 405, y la conexión sigue. Todo lo demás que se rechaza, 400; lo
 * que ni siquiera entra en un mensaje, 431. En esos dos se avisa que la conexión no sigue, y el gate
 * la cierra. */
static const http_decoy_error_t slot5_errors[] = {
    { COMIC_E_ENUM, 405, "Not Allowed", NULL, 0 },
};
const http_decoy_table_t http_decoy_table_slot5 = {
    .name = "panel-web",
    .server = "nginx",
    .pages = slot5_pages, .npages = COUNT(slot5_pages),
    .missing = { NULL, 0, 404, "Not Found", NULL, "text/html", "<h1>404 Not Found</h1>" },
    .errors = slot5_errors, .nerrors = COUNT(slot5_errors),
    .other_error = { 0, 400, "Bad Request", "Connection: close", 1 },
    .too_large = { 0, 431, "Request Header Fields Too Large", "Connection: close", 1 },
};
