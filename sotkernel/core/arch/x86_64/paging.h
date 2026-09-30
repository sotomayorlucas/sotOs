/* paging.h -- kernel page tables: W^X by construction, and an auditor that checks it. */
#ifndef SOTK_PAGING_H
#define SOTK_PAGING_H

#include <stdint.h>

struct wx_report {
	uint64_t	leaves;		/* present leaf mappings visited */
	uint64_t	writable_exec;	/* effective W and effective X: must be 0 */
};

void	wx_audit(uint64_t cr3, struct wx_report *);
void	paging_map_mmio(uint64_t phys);	/* one uncached, supervisor, NX page at its own address in the kernel tables (shared by every space) */
void	paging_init(void);		/* replaces the boot identity map with W^X tables and switches to them */

#endif /* SOTK_PAGING_H */
