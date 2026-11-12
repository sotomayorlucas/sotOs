/* uspace.h -- user address spaces.  Every space shares the kernel's PML4[0] (supervisor-only) and owns the rest. */
#ifndef SOTK_USPACE_H
#define SOTK_USPACE_H

#include <stdint.h>

#define USER_BASE	0x0000000000010000ULL	/* the whole lower half is the user's (a null-pointer guard below this) */
#define USER_TOP	0x00007FFFFFFFFFFFULL	/* last canonical lower-half address */

#define UP_R	1u
#define UP_W	2u
#define UP_X	4u
#define UP_WX	16u		/* the owner of this space allows writable+executable pages (a guest) */
#define UP_DEV	8u		/* device memory: uncached (PCD|PWT) */

struct uas {
	uint64_t *pml4;
	uint16_t pcid;			/* tags this space's TLB entries when PCID is on */
	uint8_t  flushed;		/* has this PCID been flushed since the space was created? */
	uint8_t  allow_wx;		/* the owner allows writable+executable pages here (a guest that is not ours to police) */
	uint32_t mhead;			/* objs.c: the mapping records of this space */
	uint64_t pool_next, pool_end;	/* table pages come from here when pool_end != 0 (a VSpace object), else from boot_alloc */
};

/* A page is never writable AND executable: uas_map() panics instead of creating one. */
void		uas_init(struct uas *);
int		uas_map(struct uas *, uint64_t va, uint64_t pa, unsigned prot);	/* 0, or -1 when a pool-backed space has no table page left */
void		uas_init_pool(struct uas *, uint64_t mem, uint64_t pages);	/* pml4 = first page, the rest is the table pool; zeroed memory */
uint64_t	uas_pte(const struct uas *, uint64_t va);	/* the leaf entry, 0 if any level is missing (allocates nothing) */
void		uas_unmap(struct uas *, uint64_t va);	/* clear the leaf and flush it; the tables stay */
uint64_t	uas_cr3(const struct uas *);		/* the bare PML4 physical address */
void		uas_switch(struct uas *);		/* load it: with PCID and no flush after the first time */
int		user_range_ok(uint64_t va, uint64_t len);	/* wholly inside [USER_BASE, USER_TOP], no overflow */
struct uas	*current_as(void);			/* the space of the thread making the system call (syscall.c) */
int		copy_from_user(void *dst, uint64_t user_src, uint64_t n);
int		uas_copy(struct uas *, uint64_t va, void *buf, uint64_t n, int write);	/* another space's memory, through its tables: 0 or -1 */
int		copy_to_user(uint64_t user_dst, const void *src, uint64_t n);

#endif /* SOTK_USPACE_H */
