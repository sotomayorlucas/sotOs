/* kstring.h -- the three mem functions the core uses; string.c provides them in the kernel, libc in hosted tests. */
#ifndef SOTK_KSTRING_H
#define SOTK_KSTRING_H

#include <stddef.h>

void	*memset(void *, int, size_t);
void	*memcpy(void *, const void *, size_t);
void	*memmove(void *, const void *, size_t);

#endif /* SOTK_KSTRING_H */
