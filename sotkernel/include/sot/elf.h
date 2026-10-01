/* sot/elf.h · ELF64 loader front end for libsot (M4). Replaces sotutils_elf_* (the parsing half).
 * sot_elf_parse turns an untrusted image into a load plan or refuses it; it never reads outside [buf, buf+len) and never
 * returns a plan the loader could not honour: segments page-disjoint, none writable AND executable, entry inside code. */
#ifndef SOT_ELF_H
#define SOT_ELF_H

#include <stddef.h>
#include <stdint.h>

#define SOT_ELF_MAXSEG		16
#define SOT_ELF_USER_TOP	0x0000800000000000ULL	/* user space ends at 2^47 */
#define SOT_ELF_MAX_MEM		(1ULL << 30)		/* one segment may not claim more than 1 GiB */
#define SOT_ELF_PAGE		4096ULL

struct sot_elf_seg {
	uint64_t	va;		/* page-aligned start of the mapping */
	uint64_t	pages;		/* pages to map (covers memsz plus the in-page offset) */
	uint64_t	off, filesz;	/* bytes to copy from the image... */
	uint64_t	dst;		/* ...to this virtual address (va + in-page offset); the rest of the pages stay zero */
	uint32_t	rights;		/* SOT_R | SOT_W | SOT_X as 1|2|4 */
};

struct sot_elf_plan {
	uint64_t		entry;
	unsigned		nseg;
	struct sot_elf_seg	seg[SOT_ELF_MAXSEG];
};

static inline uint16_t sot_elf_u16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static inline uint32_t sot_elf_u32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static inline uint64_t sot_elf_u64(const uint8_t *p) { return (uint64_t)sot_elf_u32(p) | (uint64_t)sot_elf_u32(p + 4) << 32; }

#define SOT_ELF_ALLOW_WX 1	/* sot_elf_parse_flags: accept a segment that is writable AND executable (images that were linked that way) */

/* 0 and *plan on success, -1 on anything wrong. */
static inline int
sot_elf_parse_flags(const uint8_t *buf, size_t len, struct sot_elf_plan *plan, unsigned flags_)
{
	uint64_t phoff, entry;
	unsigned phnum, i;
	int entry_ok = 0;

	plan->nseg = 0;
	if (len < 64 || buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F')
		return -1;
	if (buf[4] != 2 || buf[5] != 1 || buf[6] != 1)			/* 64-bit, little endian, version 1 */
		return -1;
	if (sot_elf_u16(buf + 16) != 2)					/* ET_EXEC only: a position-dependent image, no relocations to apply */
		return -1;
	if (sot_elf_u16(buf + 18) != 62)				/* EM_X86_64 */
		return -1;
	entry = sot_elf_u64(buf + 24);
	phoff = sot_elf_u64(buf + 32);
	if (sot_elf_u16(buf + 54) != 56)				/* e_phentsize */
		return -1;
	phnum = sot_elf_u16(buf + 56);
	if (phnum == 0 || phnum > 64 || phoff > len || (uint64_t)phnum * 56 > len - phoff)
		return -1;
	for (i = 0; i < phnum; i++) {
		const uint8_t *ph = buf + phoff + (uint64_t)i * 56;
		uint64_t off, va, filesz, memsz, lo, hi;
		uint32_t flags;
		struct sot_elf_seg *s;

		if (sot_elf_u32(ph) != 1)				/* PT_LOAD only; notes, TLS templates and the like are not our business here */
			continue;
		flags = sot_elf_u32(ph + 4);
		off = sot_elf_u64(ph + 8);
		va = sot_elf_u64(ph + 16);
		filesz = sot_elf_u64(ph + 32);
		memsz = sot_elf_u64(ph + 40);
		if (memsz == 0 || filesz > memsz || memsz > SOT_ELF_MAX_MEM)
			return -1;
		if (off > len || filesz > len - off)
			return -1;
		if (va >= SOT_ELF_USER_TOP || memsz > SOT_ELF_USER_TOP - va)
			return -1;
		if ((flags & 2) && (flags & 1) && !(flags_ & SOT_ELF_ALLOW_WX))	/* writable and executable */
			return -1;
		if (plan->nseg >= SOT_ELF_MAXSEG)
			return -1;
		lo = va & ~(SOT_ELF_PAGE - 1);
		hi = (va + memsz + SOT_ELF_PAGE - 1) & ~(SOT_ELF_PAGE - 1);
		for (unsigned j = 0; j < plan->nseg; j++) {
			uint64_t a = plan->seg[j].va, b = a + plan->seg[j].pages * SOT_ELF_PAGE;

			if (lo < b && a < hi)				/* two segments share a page */
				return -1;
		}
		s = &plan->seg[plan->nseg++];
		s->va = lo;
		s->pages = (hi - lo) / SOT_ELF_PAGE;
		s->off = off;
		s->filesz = filesz;
		s->dst = va;
		s->rights = ((flags & 4) ? 1u : 0u) | ((flags & 2) ? 2u : 0u) | ((flags & 1) ? 4u : 0u);
		if ((flags & 1) && entry >= va && entry - va < memsz)
			entry_ok = 1;
	}
	if (plan->nseg == 0 || !entry_ok)
		return -1;
	plan->entry = entry;
	return 0;
}

static inline int
sot_elf_parse(const uint8_t *buf, size_t len, struct sot_elf_plan *plan)
{
	return sot_elf_parse_flags(buf, len, plan, 0);
}

#endif
