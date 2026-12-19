/* Host test of SOT_OBJ_VM_PROT's table walk (sotkernel/core/arch/x86_64/vm.c, vm_tab_prot) on both table formats: EPT, and AMD's
 * nested paging -- the one a development machine with an Intel CPU never executes.  The kernel file is compiled here as it is, over
 * tables built in host memory (physical = virtual).  -DMUT_VM_PROT_IGNORED makes the call succeed without changing anything, and
 * -DMUT_VM_PROT_NO_HOLE_CHECK lets a range with an unmapped page be changed up to the hole: the test must die on each. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOTK_MEM_H						/* the kernel's direct map is not ours */
#define SOTK_VMX_H
static inline void *p2v(uint64_t pa) { return (void *)pa; }
static inline uint64_t v2p(const void *p) { return (uint64_t)p; }
int svm_ready;
static int svm_vm_ready(void) { return svm_ready; }
static int64_t svm_vm_map(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
static int64_t vmx_vm_map(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
static int64_t svm_vm_op(uint64_t a, uint64_t b) { (void)a; (void)b; return 0; }
static int64_t vmx_vm_op(uint64_t a, uint64_t b) { (void)a; (void)b; return 0; }
static int64_t svm_vm_prot(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
static int64_t vmx_vm_prot(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
int64_t vm_map(uint64_t phys, uint64_t bytes, uint64_t gpa);
int64_t vm_op(uint64_t op, uint64_t uptr);
int64_t vm_prot(uint64_t gpa, uint64_t bytes, uint64_t perms);
int64_t vm_tab_prot(uint64_t *root, uint64_t *pool, unsigned *used, unsigned max, uint64_t gpa, uint64_t bytes, uint64_t perms, int npt);
#include "../../../sotkernel/core/arch/x86_64/vm.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vm-prot-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

#define MAXP 16
static uint64_t *pool;
static unsigned used;
#define NX (1ULL << 63)

/* what the module's own map functions build: root -> l3 -> l2, where l2[0] is a 2 MiB page at `phys`, l2[1] a table of 4 KiB pages,
 * and l2[2] is empty */
static void
build(int npt, uint64_t leaf_flags)
{
	uint64_t *l3, *l2, *l1;

	memset(pool, 0, MAXP * 4096);
	used = 1;
	l3 = pool + 512 * used++; l2 = pool + 512 * used++; l1 = pool + 512 * used++;
	pool[0] = v2p(l3) | 7; l3[0] = v2p(l2) | 7;
	l2[0] = 0x40000000ULL | leaf_flags | 0x80;
	l2[1] = v2p(l1) | 7;
	for (unsigned i = 0; i < 512; i++)
		l1[i] = (0x80000000ULL + i * 4096ULL) | leaf_flags;
	(void)npt;
}

static uint64_t
leaf(uint64_t gpa)
{
	uint64_t *l3 = p2v(pool[0] & 0x000FFFFFFFFFF000ULL), *l2 = p2v(l3[(gpa >> 30) & 511] & 0x000FFFFFFFFFF000ULL), e = l2[(gpa >> 21) & 511];

	if (!(e & 1) || (e & 0x80))
		return e;
	return ((uint64_t *)p2v(e & 0x000FFFFFFFFFF000ULL))[(gpa >> 12) & 511];
}

static void
format(int npt)
{
	uint64_t full = npt ? 7 : (7 | (6ULL << 3) | (1ULL << 6)), mask = npt ? (2 | NX) : 6;
	uint64_t ro = npt ? 0 : 4, nx = npt ? (2 | NX) : 2, r = npt ? NX : 0;	/* the permission bits each request must leave */
	unsigned u;

	/* a 4 KiB page inside the table of small pages: only that entry changes */
	build(npt, full);
	u = used;
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000 + 5 * 4096, 4096, SOT_R | SOT_X, npt) == 0);
	CHECK((leaf(0x200000 + 5 * 4096) & mask) == ro && used == u);
	CHECK((leaf(0x200000 + 5 * 4096) & 0x000FFFFFFFFFF000ULL) == 0x80000000ULL + 5 * 4096);	/* the address it maps is untouched */
	CHECK((leaf(0x200000 + 5 * 4096) & ~mask & 0xFFF) == (full & ~mask & 0xFFF));		/* and so are the other flags */
	CHECK(leaf(0x200000 + 4 * 4096) == ((0x80000000ULL + 4 * 4096) | full) && leaf(0x200000 + 6 * 4096) == ((0x80000000ULL + 6 * 4096) | full));
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000 + 5 * 4096, 4096, SOT_R | SOT_W, npt) == 0);
	CHECK((leaf(0x200000 + 5 * 4096) & mask) == nx);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000 + 5 * 4096, 4096, SOT_R, npt) == 0);
	CHECK((leaf(0x200000 + 5 * 4096) & mask) == r);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000 + 5 * 4096, 4096, SOT_R | SOT_W | SOT_X, npt) == 0);
	CHECK(leaf(0x200000 + 5 * 4096) == ((0x80000000ULL + 5 * 4096) | full));			/* back to exactly what it was */

	/* a page inside a 2 MiB page: the large page is split into 512 that map the same memory with the same flags, and one changes */
	build(npt, full);
	u = used;
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 7 * 4096, 2 * 4096, SOT_R | SOT_W, npt) == 0);
	CHECK(used == u + 1);
	for (unsigned i = 0; i < 512; i++) {
		uint64_t e = leaf(i * 4096ULL);

		CHECK((e & 0x000FFFFFFFFFF000ULL) == 0x40000000ULL + i * 4096ULL && !(e & 0x80));
		CHECK((e & mask) == ((i == 7 || i == 8) ? nx : (full & mask)));
		CHECK((e & ~mask & 0xFFF) == (full & ~mask & 0xFFF));
	}
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 9 * 4096, 4096, SOT_R, npt) == 0 && used == u + 1);	/* already split: no second table */

	/* refused, and nothing changes: no read, unknown bits, unaligned, empty, beyond the table, wrapping */
	build(npt, full);
	u = used;
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, 4096, SOT_W | SOT_X, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, 4096, 0, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, 4096, SOT_R | 8, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200001, 4096, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, 4095, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, 0, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 1ULL << 39, 4096, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, (1ULL << 39) - 4096, 8192, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x200000, ~0xFFFULL, SOT_R, npt) == -SOT_EINVAL);
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x400000, 4096, SOT_R, npt) == -SOT_EINVAL);		/* nothing maps it (l2[2]) */
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 1ULL << 30, 4096, SOT_R, npt) == -SOT_EINVAL);		/* nothing maps it (l3[1]) */
	CHECK(leaf(0x200000) == (0x80000000ULL | full) && used == u);
	/* a range that ends in a hole: the pages before the hole keep what they had */
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 0x400000 - 2 * 4096, 3 * 4096, SOT_R, npt) == -SOT_EINVAL);
	CHECK(leaf(0x400000 - 4096) == ((0x80000000ULL + 511 * 4096ULL) | full) && leaf(0x400000 - 8192) == ((0x80000000ULL + 510 * 4096ULL) | full));
	/* no table page left to split with: refused, and the large page is still there */
	used = MAXP;
	CHECK(vm_tab_prot(pool, pool, &used, MAXP, 4096, 4096, SOT_R, npt) == -SOT_ENOMEM);
	CHECK(leaf(4096) == (0x40000000ULL | full | 0x80) && used == MAXP);
}

int
main(void)
{
	if (posix_memalign((void **)&pool, 4096, MAXP * 4096) != 0)
		return 1;
	format(0);
	format(1);
	printf("[vm-prot-unit] ALL PASS · %lu checks\n", checks);
	return 0;
}
