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
 * `Date` used to be a fixed string, and the reason given was sound as far as it
 * went: net-synth has no RTC, and inventing a clock from an UNCALIBRATED rdtsc
 * trades a certain tell for one that drifts visibly against the client's own.
 * The missing piece was never the counter, it was the rate. So orch — which has
 * the sotKernel kernel's PIT calibration — pushes a base (wall seconds, the TSC at
 * that instant, and the calibrated rate) with the same fire-and-forget NBSend
 * it already uses for entropy, and this file interpolates from it. The rdtsc
 * objection stands; that is exactly why the rate comes from orch rather than
 * from a constant here.
 *
 * If the push never lands, the fallback is LUCAS_CLOCK_EPOCH_SEC — the same
 * boot epoch the guest's own `date` reports. That matters: the old fixed string
 * said 01 Jun 2026 while the box's epoch is 15 Jun 2026, so an attacker with a
 * shell could hold `date` next to the HTTP header and read two different clocks
 * off one machine. Even a stopped clock has to be the SAME stopped clock.
 */

#include <net-synth/inbound_http.h>
#include <lucas/clock.h>          /* LUCAS_CLOCK_EPOCH_SEC (a constant, no sotKernel) */
#include <string.h>
#include <stdio.h>
#include <stdint.h>

#define NGINX_VER "nginx/1.26.3"

/* ---- clock ---------------------------------------------------------------
 *
 * Deliberately self-contained arithmetic rather than a call into
 * src/lucas/clock.c: that file is not linked into net-synth, and this one is
 * compiled standalone by the unit-test recipe in the justfile (`cc -std=c11
 * -Wall -Wextra -I include`). Pulling in a new translation unit to save eight
 * lines of division would cost both. */
static uint64_t g_base_wall_sec;   /* wall seconds at the instant of the push */
static uint64_t g_base_tsc;        /* TSC read at that same instant           */
static uint64_t g_tsc_hz;          /* kernel-calibrated rate; 0 = no push yet */

void http_clock_set_base(uint64_t wall_sec, uint64_t base_tsc, uint64_t tsc_hz)
{
    /* Same band check src/lucas/clock.c applies to an externally supplied rate,
     * and for the same reason: a rate of 0 does not make the clock inaccurate,
     * it makes it stopped, and this is the one entry point that could install
     * one. A wall_sec before the boot epoch is likewise refused — it would put
     * the HTTP face BEHIND the guest's own date, which is the incoherence this
     * whole change exists to remove. */
    if (tsc_hz < 500000000ULL || tsc_hz > 10000000000ULL) return;
    if (wall_sec < LUCAS_CLOCK_EPOCH_SEC) return;
    g_base_wall_sec = wall_sec;
    g_base_tsc      = base_tsc;
    g_tsc_hz        = tsc_hz;
}

static uint64_t http_now_sec(void)
{
    if (g_tsc_hz == 0) return LUCAS_CLOCK_EPOCH_SEC;   /* push never landed */
#if defined(__x86_64__) || defined(__i386__)
    uint64_t now = __builtin_ia32_rdtsc();
#else
    uint64_t now = g_base_tsc;
#endif
    if (now < g_base_tsc) return g_base_wall_sec;      /* migrated/reset TSC */
    return g_base_wall_sec + (now - g_base_tsc) / g_tsc_hz;
}

/* days -> y/m/d, civil calendar, valid for the whole range we can reach.
 * The shift-to-March form: it puts the leap day at the END of the year, so the
 * month-length irregularity stops interacting with the leap rule. */
static void http_civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d)
{
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);              /* [0,146096] */
    const unsigned yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    const int64_t  yy  = (int64_t)yoe + era * 400;
    const unsigned doy = doe - (365*yoe + yoe/4 - yoe/100);         /* [0,365]    */
    const unsigned mp  = (5*doy + 2)/153;                           /* [0,11]     */
    *d = doy - (153*mp+2)/5 + 1;
    *m = mp < 10 ? mp+3 : mp-9;
    *y = (int)(yy + (*m <= 2));
}

/* RFC 9110 §5.6.7 IMF-fixdate: "Wed, 11 Feb 2026 15:03:12 GMT". Exactly 29
 * characters plus the terminator, which is why the buffer is 30. Exposed so a
 * gate can check it against an independent oracle instead of against itself. */
void http_date_format(uint64_t epoch_sec, char out[30])
{
    static const char *const wd[] = {"Thu","Fri","Sat","Sun","Mon","Tue","Wed"};
    static const char *const mo[] = {"Jan","Feb","Mar","Apr","May","Jun",
                                     "Jul","Aug","Sep","Oct","Nov","Dec"};
    const int64_t  days = (int64_t)(epoch_sec / 86400ULL);
    const unsigned sod  = (unsigned)(epoch_sec % 86400ULL);
    int y; unsigned m, d;
    http_civil_from_days(days, &y, &m, &d);
    /* 1970-01-01 was a Thursday, hence the table's origin. */
    snprintf(out, 30, "%s, %02u %s %04d %02u:%02u:%02u GMT",
             wd[(size_t)(((days % 7) + 7) % 7)], d, mo[m-1], y,
             sod/3600, (sod/60)%60, sod%60);
}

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
    char datebuf[30];
    http_date_format(http_now_sec(), datebuf);
    /* The header ORDER is fingerprint surface (nginx emits Server before Date),
     * so Date stays exactly where it was; only its value moved. */
    int n = snprintf((char *)out, outmax,
        "HTTP/1.1 %s\r\n"
        "Server: " NGINX_VER "\r\n"
        "Date: %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "%s"
        "Connection: keep-alive\r\n"
        "\r\n"
        "%s",
        status, datebuf, ctype, blen, extra, head_only ? "" : body);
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
            /* Wed, not Tue.  0x698c9a30 = 1770822192, and that epoch is a
             * WEDNESDAY.  The comment above promises the ETag is derived from
             * this Last-Modified, so a fingerprinter that recomputes the weekday
             * from the ETag's own hex mtime catches the contradiction in a
             * single request -- the tree was refuting itself.  The date, time
             * and ETag are all correct and unchanged; only the weekday name was
             * wrong. */
            "Last-Modified: Wed, 11 Feb 2026 15:03:12 GMT\r\n"
            "ETag: \"698c9a30-267\"\r\n"
            "Accept-Ranges: bytes\r\n",
            k_index_html);

    /* Everything else does not exist.  This used to be a catch-all 200, which
     * meant any random path a scanner tried came back as a page. */
    return build_resp(out, outmax, is_head, "404 Not Found", "text/html", "",
                      k_404_html);
}
