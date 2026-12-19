/* Host test of the monitor's "which Windows is this?" (sotkernel/root/vmm_winsym.c) over a synthetic guest: kernel images whose
 * headers are written here from a table's identity, mapped in guest page tables.  The claims: with two builds the right table is
 * chosen for each; an image whose header was altered in any field that matters is refused; an address is attributed only to an
 * image it lies inside.  With WINSYM_IMAGE=<ntoskrnl.exe> the real image's first page is put in the guest too, and must be matched by
 * the generated table (the image is Microsoft's and is not in the repository: without the variable that case is skipped, and says so).
 * Mutants that must make the test die: MUT_WINSYM_STAMP_ONLY, MUT_WINSYM_FIND_ANY_BASE. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#define NPAGES 96
static uint8_t *gmem;
static uint8_t *
gpa_ptr(uint64_t gpa, uint64_t n)
{
	return (gpa <= NPAGES * 4096ULL && n <= NPAGES * 4096ULL - gpa) ? gmem + gpa : 0;
}
#include "../../../sotkernel/root/vmm_vmi.c"
#include "../../../sotkernel/root/vmm_winsym.c"
#include "../../../sotkernel/root/winsym/winsym_tables.h"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-winsym-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static unsigned next_page = 1;
static uint64_t page(void) { uint64_t p = (uint64_t)next_page++ * 4096; memset(gmem + p, 0, 4096); return p; }
static void put64(uint64_t gpa, uint64_t v) { memcpy(gmem + gpa, &v, 8); }
static uint64_t get64(uint64_t gpa) { uint64_t v; memcpy(&v, gmem + gpa, 8); return v; }
static void put32(uint64_t gpa, uint32_t v) { memcpy(gmem + gpa, &v, 4); }

static uint64_t
map(uint64_t cr3, uint64_t gva)
{
	uint64_t t = cr3, gpa = page();

	for (int lvl = 3; lvl > 0; lvl--) {
		uint64_t slot = t + ((gva >> (12 + 9 * lvl)) & 511) * 8;

		if (!(get64(slot) & 1))
			put64(slot, page() | 3);
		t = get64(slot) & 0x000FFFFFFFFFF000ULL;
	}
	put64(t + ((gva >> 12) & 511) * 8, gpa | 3);
	return gpa;
}

/* the first page of a PE32+ x86-64 image with this identity */
static void
header(uint64_t gpa, uint32_t lfanew, const struct winsym_table *t)
{
	memset(gmem + gpa, 0, 4096);
	gmem[gpa] = 'M'; gmem[gpa + 1] = 'Z';
	put32(gpa + 0x3C, lfanew);
	put32(gpa + lfanew, 0x00004550);
	gmem[gpa + lfanew + 4] = 0x64; gmem[gpa + lfanew + 5] = 0x86;
	put32(gpa + lfanew + 8, t->time_date_stamp);
	gmem[gpa + lfanew + 24] = 0x0B; gmem[gpa + lfanew + 25] = 0x02;
	put32(gpa + lfanew + 24 + 56, t->size_of_image);
	put32(gpa + lfanew + 24 + 64, t->checksum);
}

int
main(void)
{
	struct vmi_cpu c = { 0x80000001ULL, 0, 0x20, 0x500 };
	struct winsym_table tabs[2];
	const struct winsym_table *real = &winsym_tables[0];
	uint64_t cr3, K1 = 0xFFFFF80052200000ULL, K2 = 0xFFFFF80012400000ULL,	/* 1 GiB apart: the first image is 16 MiB long and must not cover the second */
	    h1, h2, base = 0, x = 0x2545F4914F6CDD1DULL;
	const char *img = getenv("WINSYM_IMAGE");
	struct vmi_offsets o;

	gmem = malloc(NPAGES * 4096);
	if (!gmem)
		return 1;
	memset(gmem, 0, NPAGES * 4096);
	cr3 = page();
	c.cr3 = cr3;
	tabs[0] = *real;
	tabs[1] = *real;						/* a second build: another identity, everything a few bytes elsewhere */
	tabs[1].time_date_stamp ^= 0x5A5A5A5A;
	tabs[1].size_of_image = 0x8000;					/* a small one, so "inside" and "past the end" fit in a few pages */
	tabs[1].checksum += 77;
	tabs[1].fn[WINSYM_FN_PspInsertProcess] = 0x4000;
	tabs[1].fn[WINSYM_FN_NtLoadDriver] = 0;			/* this build's table does not have it */
	h1 = map(cr3, K1);
	h2 = map(cr3, K2);
	for (unsigned i = 1; i < 12; i++)
		(void)map(cr3, K2 + i * 4096ULL);			/* the second image's pages, and a few after its end */
	header(h1, 0x108, &tabs[0]);
	header(h2, 0xF8, &tabs[1]);

	/* ---- 1 · two builds in the guest: each image gets its own table */
	CHECK(winsym_match(tabs, 2, &c, K1) == &tabs[0]);
	CHECK(winsym_match(tabs, 2, &c, K2) == &tabs[1]);
	CHECK(winsym_match(tabs, 1, &c, K2) == 0);			/* a monitor that only knows the first build refuses the second */
	CHECK(winsym_match(tabs, 0, &c, K1) == 0);
	CHECK(winsym_fn(&tabs[0], K1, WINSYM_FN_PspInsertProcess) == K1 + real->fn[WINSYM_FN_PspInsertProcess]);
	CHECK(winsym_fn(&tabs[1], K2, WINSYM_FN_PspInsertProcess) == K2 + 0x4000);
	CHECK(winsym_fn(&tabs[1], K2, WINSYM_FN_NtLoadDriver) == 0 && winsym_fn(&tabs[0], K1, WINSYM_FN_COUNT) == 0 && winsym_fn(&tabs[0], K1, ~0u) == 0);
	CHECK(winsym_data(&tabs[0], K1, WINSYM_DATA_PsActiveProcessHead) == K1 + real->data[WINSYM_DATA_PsActiveProcessHead] && winsym_data(&tabs[0], K1, WINSYM_DATA_COUNT) == 0);
	{ struct winsym_table bad = tabs[1]; bad.fn[WINSYM_FN_IopCreateFile] = 0x8000; CHECK(winsym_fn(&bad, K2, WINSYM_FN_IopCreateFile) == 0); }	/* an RVA at the image's end is not in it */
	o = winsym_offsets(&tabs[0]);
	CHECK(o.eprocess_size == real->eprocess_size && o.eprocess_pid == real->eprocess_pid && o.eprocess_image_name == real->eprocess_image_name &&
	    o.eprocess_dirbase == real->kprocess_dirbase);
	/* the generated table itself: what the monitor will read an EPROCESS with must lie inside it */
	CHECK(real->eprocess_size && real->eprocess_pid + 8 <= real->eprocess_size && real->eprocess_image_name + 15 <= real->eprocess_size &&
	    real->kprocess_dirbase + 8 <= real->eprocess_size && real->eprocess_links + 16 <= real->eprocess_size);
	for (unsigned i = 0; i < WINSYM_FN_COUNT; i++)
		CHECK(real->fn[i] < real->size_of_image);

	/* ---- 2 · an altered image: one field at a time, and the image is no longer known */
	{
		static const struct { unsigned off; int in_nt; } f[] = { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 3, 1 }, { 4, 1 }, { 8, 1 }, { 11, 1 }, { 24, 1 }, { 25, 1 },
			{ 24 + 56, 1 }, { 24 + 58, 1 }, { 24 + 64, 1 }, { 24 + 67, 1 } };	/* MZ, PE, machine, stamp, magic, SizeOfImage, CheckSum */

		for (unsigned i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
			uint64_t at = h1 + (f[i].in_nt ? 0x108 : 0) + f[i].off;

			gmem[at] ^= 0x10;
			CHECK(winsym_match(tabs, 2, &c, K1) == 0);
			gmem[at] ^= 0x10;
		}
		CHECK(winsym_match(tabs, 2, &c, K1) == &tabs[0]);
	}
	/* the pointer to the PE header: inside the DOS header, past where the headers can be, misaligned, off the page */
	{ static const uint32_t bad[] = { 0, 0x3C, 0x10A, 0xF00, 0x1000, 0x7FFFFFFC, 0xFFFFFFFC };
	  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) { put32(h1 + 0x3C, bad[i]); CHECK(winsym_match(tabs, 2, &c, K1) == 0); }
	  put32(h1 + 0x3C, 0x108); }
	CHECK(winsym_match(tabs, 2, &c, K1 + 0x10) == 0);		/* not a page boundary */
	CHECK(winsym_match(tabs, 2, &c, K1 + 0x100000) == 0);		/* not mapped */
	CHECK(winsym_match(tabs, 2, &c, 0x0000800000000000ULL) == 0);	/* not an address */
	/* the same stamp and size as a known build, another checksum: a different binary (a patched kernel), not that build */
	{ struct winsym_table twin = tabs[0]; twin.checksum ^= 1; header(h1, 0x108, &twin); CHECK(winsym_match(tabs, 2, &c, K1) == 0); header(h1, 0x108, &tabs[0]); }

	/* ---- 3 · from an address to its image */
	CHECK(winsym_find(tabs, 2, &c, K2 + 0x4010, &base) == &tabs[1] && base == K2);
	CHECK(winsym_find(tabs, 2, &c, K2, &base) == &tabs[1] && base == K2);
	CHECK(winsym_find(tabs, 2, &c, K2 + 0x7FFF, &base) == &tabs[1]);
	base = 1;
	CHECK(winsym_find(tabs, 2, &c, K2 + 0x8000, &base) == 0 && base == 1);	/* one byte past the image's end: not its address */
	CHECK(winsym_find(tabs, 2, &c, K2 + 0xA000, &base) == 0);
	CHECK(winsym_find(tabs, 2, &c, K1 - 0x1000, &base) == 0);	/* below every image */
	CHECK(winsym_find(tabs, 2, &c, 0x2000, &base) == 0);		/* runs down to address zero and stops */

	/* ---- 4 · the real image, if this machine has it */
	if (img) {
		FILE *fp = fopen(img, "rb");
		size_t n = fp ? fread(gmem + h1, 1, 4096, fp) : 0;

		if (fp)
			fclose(fp);
		CHECK(n == 4096);
		CHECK(winsym_match(winsym_tables, sizeof(winsym_tables) / sizeof(winsym_tables[0]), &c, K1) == real);
		{ uint32_t l; memcpy(&l, gmem + h1 + 0x3C, 4); CHECK(l <= 0x1000 - 0x108); gmem[h1 + l + 8] ^= 1; }		/* its TimeDateStamp, one bit off */
		CHECK(winsym_match(winsym_tables, sizeof(winsym_tables) / sizeof(winsym_tables[0]), &c, K1) == 0);
		printf("[vmm-winsym-unit] the real image %s is matched by the generated table\n", img);
	} else {
		printf("[vmm-winsym-unit] SKIP · WINSYM_IMAGE not set: the generated table was not compared with a real ntoskrnl.exe\n");
	}

	/* ---- 5 · fuzz: a first page of noise is never a known image, and nothing reads outside the guest */
	for (unsigned it = 0; it < 20000; it++) {
		for (unsigned i = 0; i < 0x200; i += 8) {
			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			put64(h1 + i, x);
		}
		gmem[h1] = 'M'; gmem[h1 + 1] = 'Z';
		put32(h1 + 0x3C, (uint32_t)(x >> 40) & 0xFFC);
		(void)winsym_match(tabs, 2, &c, K1);
		(void)winsym_find(tabs, 2, &c, K1 + (x & 0xFFF), &base);
	}
	printf("[vmm-winsym-unit] ALL PASS · %lu checks\n", checks);
	free(gmem);
	return 0;
}
