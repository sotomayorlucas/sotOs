/* vmm_vmi.c -- see vmm_vmi.h.  Guest memory is reached only through gpa_ptr (vmm.h), which answers NULL for anything outside it. */
#include "vmm.h"
#include "vmm_vmi.h"

#define PTE_P		1ULL
#define PTE_W		2ULL
#define PTE_U		4ULL
#define PTE_PS		0x80ULL
#define PTE_NX		(1ULL << 63)
#define PTE_ADDR	0x000FFFFFFFFFF000ULL

int
vmi_gva_to_gpa(const struct vmi_cpu *c, uint64_t gva, uint64_t *gpa, unsigned *flags)
{
	uint64_t t = c->cr3 & PTE_ADDR;
	unsigned f = VMI_PG_W | VMI_PG_U;

	if (!(c->cr0 & (1ULL << 31)) || !(c->efer & (1ULL << 10)) || (c->cr4 & (1ULL << 12)))
		return VMI_EMODE;					/* paging off; not long mode; 5-level paging */
#ifndef MUT_VMI_NO_CANONICAL
	if ((uint64_t)((int64_t)(gva << 16) >> 16) != gva)
		return VMI_EFAULT;					/* not canonical: the CPU itself would fault before any table */
#endif
	for (int lvl = 3; lvl >= 0; lvl--) {
		const uint8_t *ep = gpa_ptr(t + ((gva >> (12 + 9 * lvl)) & 511) * 8, 8);
		uint64_t e = 0;

		if (ep == 0)
			return VMI_EFAULT;				/* the guest's table points outside its own memory */
		for (int k = 7; k >= 0; k--)
			e = e << 8 | ep[k];
#ifndef MUT_VMI_NO_PRESENT
		if (!(e & PTE_P))
			return VMI_EFAULT;
#endif
		if (!(e & PTE_W))
			f &= ~VMI_PG_W;
		if (!(e & PTE_U))
			f &= ~VMI_PG_U;
		if (e & PTE_NX)
			f |= VMI_PG_NX;
		if (lvl == 3 && (e & PTE_PS))
			return VMI_EFAULT;				/* no such thing as a 512 GiB page: the bit is reserved there, and the CPU faults */
		if (lvl == 0 || (e & PTE_PS)) {
			uint64_t sz = 1ULL << (12 + 9 * lvl);

			*gpa = (e & PTE_ADDR & ~(sz - 1)) | (gva & (sz - 1));
			if (flags)
				*flags = f;
			return VMI_OK;
		}
		t = e & PTE_ADDR;
	}
	return VMI_EFAULT;
}

/* Page by page: two pages that follow each other in the guest's virtual memory are anywhere in its physical memory. */
int
vmi_read(const struct vmi_cpu *c, uint64_t gva, void *dst, uint64_t n)
{
	uint8_t *d = dst;

	if (n > VMI_READ_MAX)
		return VMI_EINVAL;
	while (n) {
		uint64_t gpa, chunk = 4096 - (gva & 4095);
		const uint8_t *p;
		int r = vmi_gva_to_gpa(c, gva, &gpa, 0);

		if (r != VMI_OK)
			return r;
#ifdef MUT_VMI_NO_PAGE_CROSS
		chunk = n;
#endif
		if (chunk > n)
			chunk = n;
		if ((p = gpa_ptr(gpa, chunk)) == 0)
			return VMI_EFAULT;
		for (uint64_t i = 0; i < chunk; i++)
			d[i] = p[i];
		d += chunk;
		gva += chunk;
		n -= chunk;
	}
	return VMI_OK;
}

static uint64_t
le(const uint8_t *p, unsigned n)
{
	uint64_t v = 0;

	while (n--)
		v = v << 8 | p[n];
	return v;
}

int
vmi_read_unicode(const struct vmi_cpu *c, uint64_t gva, char *out, unsigned out_size, unsigned *units)
{
	uint8_t us[16], w[2];
	unsigned len, max;
	uint64_t buf;
	int r;

	if (out_size == 0)
		return VMI_EINVAL;
	out[0] = 0;
	if ((r = vmi_read(c, gva, us, sizeof(us))) != VMI_OK)
		return r;
	len = (unsigned)le(us, 2);
	max = (unsigned)le(us + 2, 2);
	buf = le(us + 8, 8);
#ifndef MUT_VMI_NO_LEN_CHECK
	if ((len & 1) || len > max || len / 2 >= out_size)
		return VMI_EINVAL;					/* odd, longer than its own buffer, or longer than the caller's */
#endif
	for (unsigned i = 0; i < len / 2; i++) {
		unsigned ch;

		if ((r = vmi_read(c, buf + 2ULL * i, w, 2)) != VMI_OK) {
			out[0] = 0;
			return r;
		}
		ch = (unsigned)le(w, 2);
		out[i] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
	}
	out[len / 2] = 0;
	if (units)
		*units = len / 2;
	return VMI_OK;
}

int
vmi_read_objattr(const struct vmi_cpu *c, uint64_t gva, struct vmi_objattr *out)
{
	uint8_t oa[0x30];
	uint64_t name;
	int r;

	out->name[0] = 0;
	out->name_units = 0;
	if ((r = vmi_read(c, gva, oa, sizeof(oa))) != VMI_OK)
		return r;
	if (le(oa, 4) != 0x30)
		return VMI_EINVAL;					/* Length is the structure's own size: anything else is not one */
	out->root_directory = le(oa + 8, 8);
	out->attributes = (uint32_t)le(oa + 0x18, 4);
	name = le(oa + 0x10, 8);
	return name ? vmi_read_unicode(c, name, out->name, sizeof(out->name), &out->name_units) : VMI_OK;
}

int
vmi_read_process(const struct vmi_cpu *c, const struct vmi_offsets *o, uint64_t eprocess, struct vmi_process *out)
{
	uint8_t b[8];
	int r;

	if (o->eprocess_size > VMI_READ_MAX || o->eprocess_pid > o->eprocess_size || o->eprocess_size - o->eprocess_pid < 8 ||
	    o->eprocess_dirbase > o->eprocess_size || o->eprocess_size - o->eprocess_dirbase < 8 ||
	    o->eprocess_image_name > o->eprocess_size || o->eprocess_size - o->eprocess_image_name < 15)
		return VMI_EINVAL;					/* a table that points outside the structure it describes */
	if ((r = vmi_read(c, eprocess + o->eprocess_pid, b, 8)) != VMI_OK)
		return r;
	out->pid = le(b, 8);
	if ((r = vmi_read(c, eprocess + o->eprocess_dirbase, b, 8)) != VMI_OK)
		return r;
	out->dirbase = le(b, 8);
	if ((r = vmi_read(c, eprocess + o->eprocess_image_name, out->image, 15)) != VMI_OK)
		return r;
	out->image[15] = 0;
	for (unsigned i = 0; i < 15 && out->image[i]; i++)
		if (out->image[i] < 0x20 || out->image[i] >= 0x7F)
			out->image[i] = '?';
	return VMI_OK;
}
