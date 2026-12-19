/* Host test of the VMM's introspection library (sotkernel/root/vmm_vmi.c) over a synthetic guest: 64 pages of "physical" memory in an
 * allocation of exactly that size (so a read one byte past it is an ASan report), page tables built by hand, and Windows structures
 * laid across page boundaries.  Then a fuzz pass: tables and structures of random bytes, where the only claim is that nothing is read
 * outside guest memory and no call writes past what it was given.
 * Mutants, each of which must make the test die: MUT_VMI_NO_PRESENT, MUT_VMI_NO_CANONICAL, MUT_VMI_NO_PAGE_CROSS, MUT_VMI_NO_LEN_CHECK. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H							/* the monitor's own header is not ours: this is all the library needs of it */
#define NPAGES 64
static uint8_t *gmem;
static uint8_t *
gpa_ptr(uint64_t gpa, uint64_t n)
{
	return (gpa <= NPAGES * 4096ULL && n <= NPAGES * 4096ULL - gpa) ? gmem + gpa : 0;
}
#include "../../../sotkernel/root/vmm_vmi.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-vmi-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static unsigned next_page;
static uint64_t page(void) { uint64_t p = (uint64_t)next_page++ * 4096; memset(gmem + p, 0, 4096); return p; }
static void put64(uint64_t gpa, uint64_t v) { memcpy(gmem + gpa, &v, 8); }
static uint64_t get64(uint64_t gpa) { uint64_t v; memcpy(&v, gmem + gpa, 8); return v; }

/* map one 4 KiB page: gva -> gpa, making the intermediate tables as needed */
static void
map(uint64_t cr3, uint64_t gva, uint64_t gpa, uint64_t leaf_flags)
{
	uint64_t t = cr3;

	for (int lvl = 3; lvl > 0; lvl--) {
		uint64_t slot = t + ((gva >> (12 + 9 * lvl)) & 511) * 8;

		if (!(get64(slot) & 1))
			put64(slot, page() | 7);
		t = get64(slot) & 0x000FFFFFFFFFF000ULL;
	}
	put64(t + ((gva >> 12) & 511) * 8, gpa | leaf_flags);
}

static uint64_t
slot_of(uint64_t cr3, uint64_t gva, int lvl)
{
	uint64_t t = cr3;

	for (int l = 3; l > lvl; l--)
		t = get64(t + ((gva >> (12 + 9 * l)) & 511) * 8) & 0x000FFFFFFFFFF000ULL;
	return t + ((gva >> (12 + 9 * lvl)) & 511) * 8;
}

/* UTF-16 text at a guest-VIRTUAL address: where each byte lands in physical memory is the tables' business */
static void
wstr(const struct vmi_cpu *c, uint64_t gva, const char *s)
{
	for (; *s; s++, gva += 2) {
		uint64_t p0 = 0, p1 = 0;

		if (vmi_gva_to_gpa(c, gva, &p0, 0) != VMI_OK || vmi_gva_to_gpa(c, gva + 1, &p1, 0) != VMI_OK)
			exit(2);
		gmem[p0] = (uint8_t)*s;
		gmem[p1] = 0;
	}
}

int
main(void)
{
	struct vmi_cpu c = { 0x80000001ULL, 0, 0x20, 0x500 }, bad;
	uint64_t cr3, gpa, a, b, d, K = 0xFFFFF80000000000ULL, U = 0x00007FF600000000ULL;
	unsigned flags, units;
	char buf[64], big[600];
	uint8_t raw[8192 + 16];
	struct vmi_objattr oa;
	struct vmi_process pr;
	struct vmi_offsets off = { 0x800, 0x440, 0x5A8, 0x28 };
	uint64_t x = 0x9E3779B97F4A7C15ULL;

	gmem = malloc(NPAGES * 4096);
	if (!gmem)
		return 1;
	memset(gmem, 0, NPAGES * 4096);
	next_page = 1;							/* page 0 stays empty: a NULL table address lands there */
	cr3 = page();
	c.cr3 = cr3 | 0x18;						/* CR3's low bits are flags, not address */
	a = page(); b = page(); d = page();				/* three data pages, deliberately not adjacent in the order mapped */
	map(cr3, K + 0x1000, b, 3 | (1ULL << 63));			/* kernel: rw, no user, NX */
	map(cr3, K + 0x2000, a, 1);					/* read-only */
	map(cr3, U, d, 7);						/* user rwx */

	/* ---- 1 · the walk */
	CHECK(vmi_gva_to_gpa(&c, K + 0x1234, &gpa, &flags) == VMI_OK && gpa == b + 0x234 && flags == (VMI_PG_W | VMI_PG_NX));
	CHECK(vmi_gva_to_gpa(&c, K + 0x2FFF, &gpa, &flags) == VMI_OK && gpa == a + 0xFFF && flags == 0);
	CHECK(vmi_gva_to_gpa(&c, U + 8, &gpa, &flags) == VMI_OK && gpa == d + 8 && flags == (VMI_PG_W | VMI_PG_U));
	CHECK(vmi_gva_to_gpa(&c, U + 8, &gpa, 0) == VMI_OK);		/* flags are optional */
	CHECK(vmi_gva_to_gpa(&c, K + 0x3000, &gpa, 0) == VMI_EFAULT);	/* no leaf */
	CHECK(vmi_gva_to_gpa(&c, K + (1ULL << 30), &gpa, 0) == VMI_EFAULT);	/* no directory */
	CHECK(vmi_gva_to_gpa(&c, 0x0000800000000000ULL, &gpa, 0) == VMI_EFAULT);	/* not canonical, though its indices are a mapped address's... */
	CHECK(vmi_gva_to_gpa(&c, (K + 0x1000) & 0x0000FFFFFFFFFFFFULL, &gpa, 0) == VMI_EFAULT);	/* ...exactly: K's low 48 bits */
	/* a leaf that is there but not present: the frame bits are stale, and must not be followed */
	put64(slot_of(cr3, K + 0x1000, 0), b | 2);
	CHECK(vmi_gva_to_gpa(&c, K + 0x1000, &gpa, 0) == VMI_EFAULT);
	put64(slot_of(cr3, K + 0x1000, 0), b | 3 | (1ULL << 63));
	/* a directory that is not present */
	{ uint64_t s = slot_of(cr3, U, 2), keep = get64(s); put64(s, keep & ~1ULL); CHECK(vmi_gva_to_gpa(&c, U, &gpa, 0) == VMI_EFAULT); put64(s, keep); }
	/* a table outside guest memory */
	{ uint64_t s = slot_of(cr3, U, 1), keep = get64(s); put64(s, (NPAGES * 4096ULL) | 7); CHECK(vmi_gva_to_gpa(&c, U, &gpa, 0) == VMI_EFAULT);
	  put64(s, 0x000FFFFFFFFFF000ULL | 7); CHECK(vmi_gva_to_gpa(&c, U, &gpa, 0) == VMI_EFAULT); put64(s, keep); }
	/* large pages: 2 MiB and 1 GiB keep the low bits of the address; the bit at the top level is not a page */
	{ uint64_t s = slot_of(cr3, U, 1), keep = get64(s); put64(s, 0x200000 | 0x87 | 0x1000);	/* stray low address bits are ignored */
	  CHECK(vmi_gva_to_gpa(&c, U + 0x12345, &gpa, &flags) == VMI_OK && gpa == 0x200000 + 0x12345); put64(s, keep); }
	{ uint64_t s = slot_of(cr3, U, 2), keep = get64(s); put64(s, 0x40000000ULL | 0x87);
	  CHECK(vmi_gva_to_gpa(&c, U + 0x1234567, &gpa, 0) == VMI_OK && gpa == 0x40000000ULL + 0x1234567); put64(s, keep); }
	{ uint64_t s = slot_of(cr3, U, 3), keep = get64(s); put64(s, keep | 0x80); CHECK(vmi_gva_to_gpa(&c, U, &gpa, 0) == VMI_EFAULT); put64(s, keep); }
	/* modes the walk does not know */
	bad = c; bad.cr0 = 1; CHECK(vmi_gva_to_gpa(&bad, U, &gpa, 0) == VMI_EMODE);
	bad = c; bad.efer = 0x100; CHECK(vmi_gva_to_gpa(&bad, U, &gpa, 0) == VMI_EMODE);
	bad = c; bad.cr4 |= 1 << 12; CHECK(vmi_gva_to_gpa(&bad, U, &gpa, 0) == VMI_EMODE);

	/* ---- 2 · reads: within a page, across two that are not neighbours in physical memory, into a hole, too long */
	for (unsigned i = 0; i < 4096; i++) { gmem[b + i] = (uint8_t)(i * 7 + 1); gmem[a + i] = (uint8_t)(i * 13 + 5); }
	CHECK(vmi_read(&c, K + 0x1010, raw, 16) == VMI_OK && memcmp(raw, gmem + b + 0x10, 16) == 0);
	CHECK(vmi_read(&c, K + 0x1FF0, raw, 32) == VMI_OK && memcmp(raw, gmem + b + 0xFF0, 16) == 0 && memcmp(raw + 16, gmem + a, 16) == 0);
	CHECK(vmi_read(&c, K + 0x1000, raw, 8192) == VMI_OK && memcmp(raw, gmem + b, 4096) == 0 && memcmp(raw + 4096, gmem + a, 4096) == 0);
	CHECK(vmi_read(&c, K + 0x2FF0, raw, 32) == VMI_EFAULT);		/* runs into the unmapped page after */
	CHECK(vmi_read(&c, K + 0x1000, raw, 0) == VMI_OK);
	CHECK(vmi_read(&c, K + 0x1000, raw, VMI_READ_MAX + 1) == VMI_EINVAL);
	CHECK(vmi_read(&c, 0xFFFFFFFFFFFFFFF8ULL, raw, 16) == VMI_EFAULT);	/* wraps past the top */

	/* ---- 3 · UNICODE_STRING: the header on one page, its text across two */
	wstr(&c, K + 0x1FF4, "\\Device\\Harddisk");			/* 16 units = 32 bytes from 0x1FF4: 12 on page b, 20 on page a, which is mapped after it and lies before it */
	gmem[b + 0x800] = 32; gmem[b + 0x801] = 0; gmem[b + 0x802] = 34; gmem[b + 0x803] = 0; put64(b + 0x808, K + 0x1FF4);
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), &units) == VMI_OK && units == 16 && strcmp(buf, "\\Device\\Harddisk") == 0);
	gmem[b + 0xFF4 + 4] = 0x07; gmem[b + 0xFF4 + 5] = 0x26;		/* a unit that is not ASCII, and one that is a control character */
	gmem[b + 0xFF4 + 6] = 0x1B;
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), &units) == VMI_OK && strcmp(buf, "\\D??ice\\Harddisk") == 0);
	wstr(&c, K + 0x1FF4, "\\Device\\Harddisk");
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, 17, &units) == VMI_OK);	/* exactly fits: 16 and the NUL */
	memset(buf, 'Z', sizeof(buf));
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, 16, &units) == VMI_EINVAL && buf[0] == 0 && buf[16] == 'Z');	/* one short: refused, nothing past the buffer */
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, 0, &units) == VMI_EINVAL);
	gmem[b + 0x800] = 33; CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), 0) == VMI_EINVAL);	/* an odd Length */
	gmem[b + 0x800] = 36; CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), 0) == VMI_EINVAL);	/* longer than MaximumLength */
	gmem[b + 0x800] = 0xFE; gmem[b + 0x801] = 0xFF; gmem[b + 0x802] = 0xFE; gmem[b + 0x803] = 0xFF;	/* 65534 bytes, "valid": too long for any buffer here */
	memset(big, 'Z', sizeof(big));
	CHECK(vmi_read_unicode(&c, K + 0x1800, big, 512, 0) == VMI_EINVAL && big[0] == 0 && big[512] == 'Z');
	gmem[b + 0x800] = 32; gmem[b + 0x801] = 0; gmem[b + 0x802] = 34; gmem[b + 0x803] = 0;
	put64(b + 0x808, K + 0x2FF0);					/* the text runs off the end of mapped memory */
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), 0) == VMI_EFAULT && buf[0] == 0);
	put64(b + 0x808, 0);						/* a NULL Buffer with a length */
	CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), 0) == VMI_EFAULT);
	gmem[b + 0x800] = 0; CHECK(vmi_read_unicode(&c, K + 0x1800, buf, sizeof(buf), &units) == VMI_OK && units == 0 && buf[0] == 0);	/* ...and without one: empty */
	gmem[b + 0x800] = 32; put64(b + 0x808, K + 0x1FF4);

	/* ---- 4 · OBJECT_ATTRIBUTES in user memory naming that string */
	memset(gmem + d, 0, 4096);
	gmem[d + 0x100] = 0x30; put64(d + 0x108, 0x44); put64(d + 0x110, K + 0x1800); gmem[d + 0x118] = 0x40;
	CHECK(vmi_read_objattr(&c, U + 0x100, &oa) == VMI_OK && oa.root_directory == 0x44 && oa.attributes == 0x40 && oa.name_units == 16 &&
	    strcmp(oa.name, "\\Device\\Harddisk") == 0);
	put64(d + 0x110, 0);
	CHECK(vmi_read_objattr(&c, U + 0x100, &oa) == VMI_OK && oa.name[0] == 0 && oa.name_units == 0);	/* no name */
	gmem[d + 0x100] = 0x18; CHECK(vmi_read_objattr(&c, U + 0x100, &oa) == VMI_EINVAL);		/* not an OBJECT_ATTRIBUTES */
	gmem[d + 0x100] = 0x30; put64(d + 0x110, 0x1234);
	CHECK(vmi_read_objattr(&c, U + 0x100, &oa) == VMI_EFAULT && oa.name[0] == 0);			/* the name pointer goes nowhere */
	CHECK(vmi_read_objattr(&c, U + 0xFF0, &oa) == VMI_EFAULT);					/* the structure itself runs off the page */

	/* ---- 5 · EPROCESS by table */
	memset(gmem + a, 0, 4096);
	put64(a + 0x440, 4321); put64(a + 0x28, 0x1AD000); memcpy(gmem + a + 0x5A8, "notepad.exe\0\0\0\0", 15);
	CHECK(vmi_read_process(&c, &off, K + 0x2000, &pr) == VMI_OK && pr.pid == 4321 && pr.dirbase == 0x1AD000 && strcmp(pr.image, "notepad.exe") == 0);
	memcpy(gmem + a + 0x5A8, "fifteen_chars__", 15); gmem[a + 0x5A8 + 15] = 'X';
	CHECK(vmi_read_process(&c, &off, K + 0x2000, &pr) == VMI_OK && strcmp(pr.image, "fifteen_chars__") == 0);	/* not NUL-terminated in the guest */
	gmem[a + 0x5A8 + 3] = 0x1B;
	CHECK(vmi_read_process(&c, &off, K + 0x2000, &pr) == VMI_OK && pr.image[3] == '?');
	{ struct vmi_offsets o2 = off; o2.eprocess_pid = 0x7F9; CHECK(vmi_read_process(&c, &o2, K + 0x2000, &pr) == VMI_EINVAL);	/* the field would end past the structure */
	  o2 = off; o2.eprocess_image_name = 0x7F2; CHECK(vmi_read_process(&c, &o2, K + 0x2000, &pr) == VMI_EINVAL);
	  o2 = off; o2.eprocess_dirbase = 0xFFFFFFFF; CHECK(vmi_read_process(&c, &o2, K + 0x2000, &pr) == VMI_EINVAL);
	  o2 = off; o2.eprocess_size = 0x7FFFFFFF; CHECK(vmi_read_process(&c, &o2, K + 0x2000, &pr) == VMI_EINVAL); }
	CHECK(vmi_read_process(&c, &off, K + 0x3000, &pr) == VMI_EFAULT);

	/* ---- 6 · fuzz: the tables and everything else are noise.  Nothing to check but that it ends, reads inside gmem (ASan) and
	 * writes inside what it was handed (the canaries). */
	for (unsigned it = 0; it < 300; it++) {
		for (unsigned i = 0; i < NPAGES * 4096; i += 8) {
			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			put64(i, (it & 1) ? (x & 0x3FFFFULL) | (x >> 60) : x);		/* odd rounds: entries that mostly point back inside guest memory */
		}
		for (unsigned k = 0; k < 400; k++) {
			struct vmi_cpu f = { 0x80000001ULL, 0, 0x20, 0x500 };
			uint64_t v;
			struct { char name[40]; uint64_t canary; } s = { "", 0xC0FFEE };

			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			f.cr3 = x % (NPAGES * 4096ULL);
			v = (k & 1) ? x : (uint64_t)((int64_t)(x << 16) >> 16);
			(void)vmi_gva_to_gpa(&f, v, &gpa, &flags);
			(void)vmi_read(&f, v, raw, (x >> 20) % sizeof(raw));
			(void)vmi_read_unicode(&f, v, s.name, sizeof(s.name), &units);
			CHECK(s.canary == 0xC0FFEE && memchr(s.name, 0, sizeof(s.name)) != 0);
			memset(&oa, 0x5A, sizeof(oa));
			(void)vmi_read_objattr(&f, v, &oa);
			CHECK(memchr(oa.name, 0, sizeof(oa.name)) != 0);
			(void)vmi_read_process(&f, &off, v, &pr);
		}
	}
	printf("[vmm-vmi-unit] ALL PASS · %lu checks\n", checks);
	free(gmem);
	return 0;
}
