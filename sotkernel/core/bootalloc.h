/*
 * bootalloc.h -- the boot-time bump allocator.  Ring 0 allocates NOTHING after boot_handoff(): every
 * later object comes from a retype on an untyped.  boot_alloc() after the handoff is a KASSERT.
 */
#ifndef SOTK_BOOTALLOC_H
#define SOTK_BOOTALLOC_H

#include <stdint.h>

void		bootalloc_init(uint64_t base, uint64_t end);
void		*boot_alloc(uint64_t size, uint64_t align);	/* zeroed; panics on exhaustion or after handoff */
void		boot_handoff(void);				/* freezes the allocator for good */
int		boot_frozen(void);
uint64_t	bootalloc_mark(void);				/* first byte NOT handed out */

#endif /* SOTK_BOOTALLOC_H */
