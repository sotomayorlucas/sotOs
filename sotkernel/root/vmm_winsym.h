/* vmm_winsym.h -- which Windows is this?  The tables tools/winsym/winsym.py makes from Microsoft's symbols say where things are in ONE
 * build of ntoskrnl.exe.  Before the monitor uses a table it reads the kernel image's own header out of the guest and compares: the
 * build's TimeDateStamp, SizeOfImage and CheckSum.  No match, no table, and nothing is armed (docs/hybrid-guest-plan.md, I4). */
#ifndef VMM_WINSYM_H
#define VMM_WINSYM_H
#include <stdint.h>
#include "vmm_vmi.h"
#include "winsym/winsym_enum.h"

struct winsym_table {
	uint32_t time_date_stamp, size_of_image, checksum;
	uint32_t fn[WINSYM_FN_COUNT];		/* RVA of each function; 0 = this build's table does not have it */
	uint32_t data[WINSYM_DATA_COUNT];
	uint32_t eprocess_size, eprocess_pid, eprocess_links, eprocess_image_name, kprocess_dirbase;
};

/* The table for the image whose first byte is at `base` in the guest, or NULL: not a PE32+ x86-64 image, or one no table knows. */
const struct winsym_table *winsym_match(const struct winsym_table *tabs, unsigned ntabs, const struct vmi_cpu *c, uint64_t base);
/* The image that contains `inside` (an address in it: a system-call entry, an interrupt handler): its base in *base and its table.
 * Looks back page by page for at most 64 MiB; an image no table knows is not found. */
const struct winsym_table *winsym_find(const struct winsym_table *tabs, unsigned ntabs, const struct vmi_cpu *c, uint64_t inside, uint64_t *base);
/* Where function `id` is in the guest, or 0: the table has no such function. */
uint64_t winsym_fn(const struct winsym_table *t, uint64_t base, unsigned id);
uint64_t winsym_data(const struct winsym_table *t, uint64_t base, unsigned id);
/* The offsets vmm_vmi.c reads an EPROCESS with */
struct vmi_offsets winsym_offsets(const struct winsym_table *t);
#endif /* VMM_WINSYM_H */
