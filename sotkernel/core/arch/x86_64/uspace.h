/* uspace.h -- user address spaces.  Every space shares the kernel's PML4[0] (supervisor-only) and owns the rest. */
#ifndef SOTK_USPACE_H
#define SOTK_USPACE_H

#include <stdint.h>

#define USER_BASE	0x0000008000000000ULL	/* PML4 slot 1: 512 GiB, far from the identity-mapped kernel */
#define USER_TOP	0x00007FFFFFFFFFFFULL	/* last canonical lower-half address */

#define UP_R	1u
#define UP_W	2u
#define UP_X	4u

struct uas {
	uint64_t *pml4;
	uint16_t pcid;			/* tags this space's TLB entries when PCID is on */
	uint8_t  flushed;		/* has this PCID been flushed since the space was created? */
};

/* A page is never writable AND executable: uas_map() panics instead of creating one. */
void		uas_init(struct uas *);
void		uas_map(struct uas *, uint64_t va, uint64_t pa, unsigned prot);
uint64_t	uas_pte(const struct uas *, uint64_t va);	/* the leaf entry, 0 if any level is missing (allocates nothing) */
void		uas_unmap(struct uas *, uint64_t va);	/* clear the leaf and flush it; the tables stay */
uint64_t	uas_cr3(const struct uas *);		/* the bare PML4 physical address */
void		uas_switch(struct uas *);		/* load it: with PCID and no flush after the first time */
int		user_range_ok(uint64_t va, uint64_t len);	/* wholly inside [USER_BASE, USER_TOP], no overflow */
int		copy_from_user(void *dst, uint64_t user_src, uint64_t n);
int		copy_to_user(uint64_t user_dst, const void *src, uint64_t n);

#endif /* SOTK_USPACE_H */
