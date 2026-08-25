/* sotOs · net-synth · N2-R Phase A · inbound HTTP response_profile router.
 * Transport/TLS-agnostic: takes a raw request buffer, writes a complete
 * HTTP/1.1 response into out[]. Reused by Phase C INSIDE the TLS tunnel.
 *
 * Pure PER REQUEST, with one piece of installed state: the clock base below.
 * http_route itself still reads nothing but its arguments and that base. */
#ifndef NET_SYNTH_INBOUND_HTTP_H
#define NET_SYNTH_INBOUND_HTTP_H
#include <stdint.h>
#include <stddef.h>
/* Parse the request line of `req` (method+path), build a credible Nginx
 * response into out[0..outmax). Returns the response length (>0), never 0
 * (a lenient honeypot always answers). */
uint32_t http_route(const uint8_t *req, uint32_t reqlen, uint8_t *out, uint32_t outmax);

/* Install the time base the `Date` header interpolates from: wall seconds, the
 * TSC at that same instant, and the kernel-calibrated TSC rate. Pushed once by
 * orch (ORCH_OP_TIME_PUSH) because net-synth has no clock of its own and an
 * uncalibrated rdtsc would drift visibly against the client's. Refused if the
 * rate is outside [0.5, 10] GHz or the wall time predates the boot epoch; with
 * no base installed the header falls back to LUCAS_CLOCK_EPOCH_SEC. */
void http_clock_set_base(uint64_t wall_sec, uint64_t base_tsc, uint64_t tsc_hz);

/* RFC 9110 §5.6.7 IMF-fixdate. Exposed so a gate can check the formatter
 * against an independent oracle rather than against the server's own output. */
void http_date_format(uint64_t epoch_sec, char out[30]);
#endif
