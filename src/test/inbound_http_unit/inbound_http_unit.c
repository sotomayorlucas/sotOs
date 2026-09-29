/*
 * sotOs · host unit suite · the :80 honeypot face.
 *
 * Run: just test-inbound-http-unit
 *
 * This is the plane a scanner touches first, so the assertions here are about
 * being INDISTINGUISHABLE from nginx, not about being reasonable HTTP.  Where
 * sotOs diverges on purpose (the /admin bait) the test pins the divergence so
 * it stays deliberate.
 *
 * The previous version of this file asserted `Server: nginx/1.18.0` while the
 * responder emitted 1.26.3, so it could not have passed — and there was no
 * justfile recipe, so nothing ever ran it.  Both are fixed.
 */

#include <net-synth/inbound_http.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int g_pass, g_fail;

static void ok(const char *name, int cond)
{
    if (cond) { printf("  ok   · %s\n", name); g_pass++; }
    else      { printf("  FAIL · %s\n", name); g_fail++; }
}

static uint8_t  g_out[4096];
static uint32_t g_len;

static const char *route(const char *req)
{
    g_len = http_route((const uint8_t *)req, (uint32_t)strlen(req),
                       g_out, sizeof g_out);
    g_out[g_len < sizeof g_out ? g_len : sizeof g_out - 1] = 0;
    return (const char *)g_out;
}

/* Offset of the body (first CRLFCRLF), or the whole length if absent. */
static uint32_t body_off(void)
{
    const char *p = strstr((const char *)g_out, "\r\n\r\n");
    return p ? (uint32_t)(p - (const char *)g_out) + 4 : g_len;
}

static unsigned long content_length(void)
{
    const char *p = strstr((const char *)g_out, "Content-Length: ");
    unsigned long v = 0;
    if (p) sscanf(p, "Content-Length: %lu", &v);
    return v;
}

int main(void)
{
    printf("inbound HTTP · nginx fidelity\n");
    printf("-----------------------------\n");

    /* --- the index is nginx's own file, byte for byte ------------------
     * 615 bytes is the length of stock nginx index.html with LF endings.  If
     * this drifts, Content-Length stops matching a real nginx and the ETag
     * below stops being derivable from it. */
    {
        const char *r = route("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        ok("GET / → 200", strstr(r, "HTTP/1.1 200 OK") != NULL);
        ok("Server header matches the version in the 404 footer",
           strstr(r, "Server: nginx/1.26.3") != NULL);
        ok("index is exactly 615 bytes (stock nginx, LF endings)",
           content_length() == 615);
        ok("body carries <!DOCTYPE html>", strstr(r, "<!DOCTYPE html>") != NULL);
        ok("body carries the color-scheme block (nginx >= 1.24)",
           strstr(r, "color-scheme: light dark;") != NULL);
        ok("body carries 'Thank you for using nginx.'",
           strstr(r, "Thank you for using nginx.") != NULL);
        ok("static-file headers present · Last-Modified",
           strstr(r, "Last-Modified: ") != NULL);
        ok("static-file headers present · Accept-Ranges",
           strstr(r, "Accept-Ranges: bytes") != NULL);
        /* nginx derives the ETag as "<hex mtime>-<hex size>".  0x267 == 615,
         * so a fingerprinter recomputing it from Content-Length must match. */
        ok("ETag size half equals Content-Length in hex",
           strstr(r, "-267\"") != NULL);
    }

    /* --- HEAD returns the GET headers with no body --------------------- */
    {
        route("HEAD / HTTP/1.1\r\nHost: x\r\n\r\n");
        uint32_t off = body_off();
        ok("HEAD / → 200", strstr((char *)g_out, "HTTP/1.1 200 OK") != NULL);
        ok("HEAD / sends NO body (this used to return the full page)",
           g_len == off);
        ok("HEAD / still advertises the body length it would have sent",
           content_length() == 615);
        ok("HEAD / keeps the static-file headers",
           strstr((char *)g_out, "ETag: ") != NULL);
    }

    /* --- unknown paths 404 -------------------------------------------- */
    {
        const char *r = route("GET /nonexistent-a8f3 HTTP/1.1\r\n\r\n");
        ok("unknown path → 404 (this used to be a catch-all 200)",
           strstr(r, "HTTP/1.1 404 Not Found") != NULL);
        ok("404 body is nginx's own page",
           strstr(r, "<center><h1>404 Not Found</h1></center>") != NULL);
        ok("404 footer carries the same version as the Server header",
           strstr(r, "<hr><center>nginx/1.26.3</center>") != NULL);
        ok("404 is served as text/html regardless of the requested suffix",
           strstr(r, "Content-Type: text/html") != NULL);
    }
    {
        const char *r = route("GET /favicon.ico HTTP/1.1\r\n\r\n");
        ok(".ico path → 404 text/html, not an image content-type",
           strstr(r, "404 Not Found") && strstr(r, "Content-Type: text/html"));
    }
    {
        route("HEAD /nonexistent HTTP/1.1\r\n\r\n");
        ok("HEAD on a missing path → 404 with no body",
           strstr((char *)g_out, "404") && g_len == body_off());
    }

    /* --- deliberate divergences, pinned so they stay deliberate -------- */
    {
        const char *r = route("GET /admin HTTP/1.1\r\n\r\n");
        ok("/admin bait still serves the login form (deliberate)",
           strstr(r, "Admin Login") && strstr(r, "<form"));
    }
    {
        const char *r = route("POST /login HTTP/1.1\r\n\r\nuser=root&pass=x");
        ok("POST /login bait still 'succeeds' (deliberate)",
           strstr(r, "Login successful") != NULL);
    }

    /* --- malformed and unsupported ------------------------------------- */
    {
        const char *r = route("FOO /x");
        ok("unknown method → 405, not 200",
           strstr(r, "HTTP/1.1 405") != NULL);
    }
    {
        const char *r = route("GARBAGE");
        ok("no request path → 400, not 200",
           strstr(r, "HTTP/1.1 400 Bad Request") != NULL);
    }

    /* --- the response must never overrun the caller's buffer ----------- */
    {
        uint8_t small[64];
        uint32_t n = http_route((const uint8_t *)"GET / HTTP/1.1\r\n\r\n", 18,
                                small, sizeof small);
        ok("a too-small output buffer is truncated, not overrun",
           n <= sizeof small - 1);
    }
    {
        /* A path longer than the internal buffer must not walk off the end. */
        char big[512];
        memset(big, 0, sizeof big);
        strcpy(big, "GET /");
        memset(big + 5, 'A', 400);
        strcat(big + 405, " HTTP/1.1\r\n\r\n");
        const char *r = route(big);
        ok("an over-long path is bounded and still answers",
           r != NULL && g_len > 0 && strstr(r, "HTTP/1.1 404") != NULL);
    }

    printf("-----------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) { printf("INBOUND-HTTP: PASS\n"); return 0; }
    printf("INBOUND-HTTP: FAIL\n");
    return 1;
}
