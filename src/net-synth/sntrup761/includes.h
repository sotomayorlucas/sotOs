/* shim · OpenSSH's sntrup761.c #includes "includes.h"; sotOs supplies its own.
 * The vendored constant-time code wipes scratch with explicit_bzero(); we point
 * it at a local wipe so net-synth never depends on the libc symbol.
 *
 * The rename is a macro, so <string.h> MUST be pulled in first: musl defaults
 * to _BSD_SOURCE when no feature macro is set, which declares
 *   void explicit_bzero (void *, size_t);
 * and a macro defined before that declaration mangles it into a syntax error.
 * Including it here (guarded, so sntrup761.c's own #include is a no-op) makes
 * the prototype land before the macro exists. */
#ifndef SOTOS_SNTRUP_INCLUDES_H
#define SOTOS_SNTRUP_INCLUDES_H
#include <stddef.h>
#include <string.h>
/* The host KAT builds against glibc (which also declares explicit_bzero), so
 * only shim under the sotOs net-synth build. */
#ifndef SNTRUP_HOST_KAT
static inline void sntrup_wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}
#define explicit_bzero(p, n) sntrup_wipe((p), (n))
#endif
#endif
