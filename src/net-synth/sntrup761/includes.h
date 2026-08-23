/* shim · OpenSSH's sntrup761.c #includes "includes.h"; sotOs supplies its own.
 * The vendored constant-time code wipes scratch with explicit_bzero(); musl
 * gates the prototype behind feature macros not set under the net-synth
 * -nostdinc build.  Rename the call to a local wipe (a macro, so it never
 * clashes with a libc explicit_bzero on the host KAT build). */
#ifndef SOTOS_SNTRUP_INCLUDES_H
#define SOTOS_SNTRUP_INCLUDES_H
#include <stddef.h>
/* Pull in the libc declaration BEFORE the name is shadowed below.
 *
 * The comment above used to assert that musl "gates the prototype behind
 * feature macros not set under the net-synth -nostdinc build".  That stopped
 * being true: musllibc as pinned in deps.lock declares
 *     void explicit_bzero (void *, size_t);
 * unconditionally in <string.h>.  With the macro defined first, that
 * declaration expanded into nonsense and the build died with
 *     error: expected declaration specifiers or '...' before '(' token
 *
 * Including <string.h> here makes the order deterministic instead of
 * depending on what the libc happens to gate: the declaration is parsed
 * while the name is still a plain identifier, and only later CALLS are
 * rewritten to the local wipe.  Correct whether or not the libc declares it. */
#include <string.h>
/* The host KAT builds against glibc (which declares explicit_bzero in <string.h>),
 * so only shim under the sotOs net-synth build. */
#ifndef SNTRUP_HOST_KAT
static inline void sntrup_wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}
#undef  explicit_bzero
#define explicit_bzero(p, n) sntrup_wipe((p), (n))
#endif
#endif
