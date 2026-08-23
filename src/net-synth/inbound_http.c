/*
 * sotOs · net-synth · inbound HTTP responder (the :80 honeypot face).
 *
 * This is the plane a scanner touches first and the cheapest one to get wrong.
 * The previous version answered every request with 200 and a hand-written
 * body, which left four tells that cost one request each to find:
 *
 *   - HEAD was not implemented.  Only POST was ever tested for, so `curl -I`
 *     received a full response body.  Real nginx never does that (RFC 9110
 *     §9.3.2), and it is a one-command check.
 *   - Every unknown path returned 200.  A scanner asking for
 *     /nonexistent-a8f3 got a page; real nginx returns 404.
 *   - The `/` body was three hand-written tags, not nginx's stock index.html,
 *     so it was missing <!DOCTYPE html>, the stylesheet block and the
 *     "Thank you for using nginx." line that a fingerprinter greps for.
 *   - Static content carried no Last-Modified, ETag or Accept-Ranges, which
 *     nginx always sends for a file it served off disk.
 *
 * Remaining known tell, deliberately not papered over: `Date` is a fixed
 * string.  net-synth has no time source — no RTC, no calibrated TSC, and
 * inventing one from an uncalibrated rdtsc would trade a certain tell for a
 * clock that drifts visibly against the client's own.  Fixing it properly
 * needs a real time source plumbed into this process.
 */

#include <net-synth/inbound_http.h>
#include <string.h>
#include <stdio.h>

#define NGINX_VER "nginx/1.26.3"

/* Stock nginx index.html, byte-faithful (1.24+ ships the color-scheme block). */
static const char k_index_html[] =
    "<!DOCTYPE html>\n"
    "<html>\n"
    "<head>\n"
    "<title>Welcome to nginx!</title>\n"
    "<style>\n"
    "html { color-scheme: light dark; }\n"
    "body { width: 35em; margin: 0 auto;\n"
    "font-family: Tahoma, Verdana, Arial, sans-serif; }\n"
    "</style>\n"
    "</head>\n"
    "<body>\n"
    "<h1>Welcome to nginx!</h1>\n"
    "<p>If you see this page, the nginx web server is successfully installed and\n"
    "working. Further configuration is required.</p>\n"
    "\n"
    "<p>For online documentation and support please refer to\n"
    "<a href=\"http://nginx.org/\">nginx.org</a>.<br/>\n"
    "Commercial support is available at\n"
    "<a href=\"http://nginx.com/\">nginx.com</a>.</p>\n"
    "\n"
    "<p><em>Thank you for using nginx.</em></p>\n"
    "</body>\n"
    "</html>\n";

/* nginx's own 404 body, byte-faithful including the <hr> footer. */
static const char k_404_html[] =
    "<html>\n"
    "<head><title>404 Not Found</title></head>\n"
    "<body>\n"
    "<center><h1>404 Not Found</h1></center>\n"
    "<hr><center>" NGINX_VER "</center>\n"
    "</body>\n"
    "</html>\n";

static const char k_400_html[] =
    "<html>\n"
    "<head><title>400 Bad Request</title></head>\n"
    "<body>\n"
    "<center><h1>400 Bad Request</h1></center>\n"
    "<hr><center>" NGINX_VER "</center>\n"
    "</body>\n"
    "</html>\n";

/* Build one complete HTTP/1.1 response.
 *
 * `head_only` emits the identical header block with no body, which is what
 * makes HEAD indistinguishable from GET at the header level — the property
 * RFC 9110 requires and the previous version violated.  Content-Length still
 * advertises the length the body WOULD have had.
 *
 * `extra` carries the static-file headers (Last-Modified / ETag /
 * Accept-Ranges) for responses that represent a file on disk; pass "" for
 * generated responses, which is also what nginx does for its error pages. */
static uint32_t build_resp(uint8_t *out, uint32_t outmax, int head_only,
                           const char *status, const char *ctype,
                           const char *extra, const char *body)
{
    size_t blen = strlen(body);
    int n = snprintf((char *)out, outmax,
        "HTTP/1.1 %s\r\n"
        "Server: " NGINX_VER "\r\n"
        "Date: Mon, 01 Jun 2026 00:00:00 GMT\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "%s"
        "Connection: keep-alive\r\n"
        "\r\n"
        "%s",
        status, ctype, blen, extra, head_only ? "" : body);
    if (n < 0) return 0;
    return (uint32_t)((size_t)n < outmax ? (size_t)n : outmax - 1);
}

/* NOTE: there is deliberately no Content-Type-by-extension helper here.
 * Every path other than / and /index.html is a 404, and nginx serves its 404
 * page as text/html regardless of what was asked for — returning
 * `Content-Type: image/png` with an HTML error body would be a new tell, not
 * a fix for the old one. */

uint32_t http_route(const uint8_t *req, uint32_t reqlen, uint8_t *out, uint32_t outmax)
{
    /* Bounded request-line parse: method = first token, path = second token. */
    char method[8] = {0}, path[128] = {0};
    uint32_t i = 0, j = 0;
    while (i < reqlen && req[i] != ' ' && req[i] != '\r' && j < sizeof(method) - 1)
        method[j++] = (char)req[i++];
    while (i < reqlen && req[i] == ' ') i++;
    j = 0;
    while (i < reqlen && req[i] != ' ' && req[i] != '\r' && j < sizeof(path) - 1)
        path[j++] = (char)req[i++];

    /* A request with no path at all is not a request line nginx would accept. */
    if (path[0] != '/')
        return build_resp(out, outmax, 0, "400 Bad Request", "text/html", "",
                          k_400_html);

    int is_head = (strcmp(method, "HEAD") == 0);
    int is_get  = (strcmp(method, "GET")  == 0);
    int is_post = (strcmp(method, "POST") == 0);

    if (!is_get && !is_head && !is_post)
        return build_resp(out, outmax, 0, "405 Not Allowed", "text/html", "",
                          k_404_html);

    /* DELIBERATE DIVERGENCE from nginx: the /admin and /login bait exists to
     * keep an adversary engaged and to harvest credentials.  Kept, and kept
     * documented, so it is not mistaken for an accidental tell. */
    int is_admin = (strncmp(path, "/admin", 6) == 0 || strncmp(path, "/login", 6) == 0);

    if (is_admin && is_post)
        return build_resp(out, outmax, is_head, "200 OK", "text/html", "",
            "<html><body>Login successful. Redirecting to /dashboard...</body></html>");
    if (is_admin)
        return build_resp(out, outmax, is_head, "200 OK", "text/html", "",
            "<html><body><h1>Admin Login</h1>"
            "<form method=\"post\" action=\"/login\">"
            "<input name=\"user\"><input name=\"pass\" type=\"password\">"
            "<button>Sign in</button></form></body></html>");

    /* `/` and `/index.html` are the file nginx serves off disk, so they carry
     * the static-file header set.  The ETag is <hex mtime>-<hex size>, which is
     * exactly how nginx derives it: 0x698c9a30 is the Last-Modified epoch and
     * 0x267 is 615, the byte length of the index above — a fingerprinter that recomputes it from
     * Last-Modified and Content-Length gets a match. */
    if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)
        return build_resp(out, outmax, is_head, "200 OK", "text/html",
            "Last-Modified: Tue, 11 Feb 2026 15:03:12 GMT\r\n"
            "ETag: \"698c9a30-267\"\r\n"
            "Accept-Ranges: bytes\r\n",
            k_index_html);

    /* Everything else does not exist.  This used to be a catch-all 200, which
     * meant any random path a scanner tried came back as a page. */
    return build_resp(out, outmax, is_head, "404 Not Found", "text/html", "",
                      k_404_html);
}
