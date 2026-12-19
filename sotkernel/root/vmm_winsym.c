/* vmm_winsym.c -- see vmm_winsym.h.  Pure: guest memory through vmm_vmi.c only. */
#include "vmm.h"
#include "vmm_winsym.h"

static uint32_t
le32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

const struct winsym_table *
winsym_match(const struct winsym_table *tabs, unsigned ntabs, const struct vmi_cpu *c, uint64_t base)
{
	uint8_t dos[0x40], nt[0x108];					/* the DOS header; the signature, file header and optional header up to CheckSum and beyond */
	uint32_t e_lfanew, stamp, size, sum;

	if ((base & 0xFFF) || vmi_read(c, base, dos, sizeof(dos)) != VMI_OK || dos[0] != 'M' || dos[1] != 'Z')
		return 0;
	e_lfanew = le32(dos + 0x3C);
	if (e_lfanew < sizeof(dos) || e_lfanew > 0x1000 - sizeof(nt) || (e_lfanew & 3))
		return 0;						/* the headers are inside the image's first page, where the loader keeps them */
	if (vmi_read(c, base + e_lfanew, nt, sizeof(nt)) != VMI_OK || le32(nt) != 0x00004550)
		return 0;
	if ((nt[4] | nt[5] << 8) != 0x8664 || (nt[24] | nt[25] << 8) != 0x20B)
		return 0;						/* x86-64, PE32+ */
	stamp = le32(nt + 8);
	size = le32(nt + 24 + 56);
	sum = le32(nt + 24 + 64);
	for (unsigned i = 0; i < ntabs; i++)
		if (tabs[i].time_date_stamp == stamp && tabs[i].size_of_image == size
#ifndef MUT_WINSYM_STAMP_ONLY
		    && tabs[i].checksum == sum
#endif
		    )
			return &tabs[i];
	(void)sum;
	return 0;
}

const struct winsym_table *
winsym_find(const struct winsym_table *tabs, unsigned ntabs, const struct vmi_cpu *c, uint64_t inside, uint64_t *base)
{
	uint64_t b = inside & ~0xFFFULL;

	for (unsigned n = 0; n < (64u << 20) / 4096; n++, b -= 4096) {
		const struct winsym_table *t = winsym_match(tabs, ntabs, c, b);

#ifndef MUT_WINSYM_FIND_ANY_BASE
		if (t && inside - b >= t->size_of_image)
			t = 0;						/* a known image, but `inside` is past its end: it is another image's address */
#endif
		if (t) {
			*base = b;
			return t;
		}
		if (b < 4096)
			break;
	}
	return 0;
}

uint64_t
winsym_fn(const struct winsym_table *t, uint64_t base, unsigned id)
{
	return id < WINSYM_FN_COUNT && t->fn[id] && t->fn[id] < t->size_of_image ? base + t->fn[id] : 0;
}

uint64_t
winsym_data(const struct winsym_table *t, uint64_t base, unsigned id)
{
	return id < WINSYM_DATA_COUNT && t->data[id] && t->data[id] < t->size_of_image ? base + t->data[id] : 0;
}

struct vmi_offsets
winsym_offsets(const struct winsym_table *t)
{
	struct vmi_offsets o = { t->eprocess_size, t->eprocess_pid, t->eprocess_image_name, t->kprocess_dirbase };

	return o;
}
