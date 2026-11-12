/*
 * bootalloc.h -- the boot-time bump allocator.  Ring 0 allocates NOTHING after boot_handoff(): every
 * later object comes from a retype on an untyped.  boot_alloc() after the handoff is a KASSERT.
 */
#ifndef SOTK_BOOTALLOC_H
#define SOTK_BOOTALLOC_H

#include <stdint.h>

#ifndef BOOT_VIRT_OFFSET
#define BOOT_VIRT_OFFSET 0ULL	/* what a physical address needs added to be a pointer (the direct map, in the kernel) */
#endif

void		bootalloc_init(uint64_t base, uint64_t end);	/* PHYSICAL bounds; boot_alloc returns pointers */
void		*boot_alloc(uint64_t size, uint64_t align);	/* zeroed; panics on exhaustion or after handoff */
void		boot_handoff(void);				/* freezes the allocator for good */
int		boot_frozen(void);
uint64_t	bootalloc_mark(void);				/* first physical byte NOT handed out */

#endif /* SOTK_BOOTALLOC_H */
