#include <assert.h>
#include <stdio.h>
#include <sot/vareserve.h>

#define P SOT_VA_PAGE

int main(void)
{
	sot_va_range_t st[3];
	sot_vareserve_t v;
	uint64_t a;

	sot_vareserve_init(&v, st, 3);
	assert(sot_vareserve_at(&v, 0x10000, 2 * P) == 0);
	assert(sot_vareserve_at(&v, 0x10000 + P, P) == -1);		/* overlaps */
	assert(sot_vareserve_at(&v, 0x10000 - P, 2 * P) == -1);		/* overlaps from below */
	assert(sot_vareserve_at(&v, 0x10000 + 2 * P, P) == 0);		/* adjacent is fine */
	assert(sot_vareserve_at(&v, 0x10001, P) == -1);			/* unaligned */
	assert(sot_vareserve_at(&v, 0x40000, 0) == -1);			/* empty */
	assert(sot_vareserve_at(&v, ~0ULL - P + 1, 2 * P) == -1);	/* wraps */
	assert(sot_vareserve_at(&v, 0x20000, P) == 0);
	assert(sot_vareserve_at(&v, 0x30000, P) == -1);			/* table full */
	assert(sot_vareserve_free(&v, 0x20000) == 0);
	assert(sot_vareserve_free(&v, 0x20000) == -1);			/* already gone */
	assert(sot_vareserve_free(&v, 0x10000 + P) == -1);		/* not a start */
	/* first fit: ranges are [0x10000,0x12000) [0x12000,0x13000); the hole starts at 0x13000 */
	assert(sot_vareserve_any(&v, 0x10000, 0x20000, P, &a) == 0 && a == 0x13000);
	assert(sot_vareserve_any(&v, 0x10000, 0x14000, P, &a) == -1);	/* [0x10000,0x14000) is now full */
	assert(sot_vareserve_free(&v, 0x10000) == 0);
	assert(sot_vareserve_any(&v, 0x10000, 0x14000, 2 * P, &a) == 0 && a == 0x10000);	/* freed hole reused */
	/* order stays sorted */
	for (size_t i = 1; i < v.n; i++)
		assert(v.r[i - 1].end <= v.r[i].start);
	{						/* bump: ranges come after the cursor, rights recorded, holes below are not reused */
		sot_va_range_t b[8];
		sot_vareserve_t w;
		uint64_t x, y, z;
		sot_vareserve_init(&w, b, 8);
		w.cursor = 0x10000000;
		assert(sot_vareserve_bump(&w, 0x80000000, 3 * P, 3, &x) == 0 && x == 0x10000000);
		assert(sot_vareserve_bump(&w, 0x80000000, P, 1, &y) == 0 && y == 0x10000000 + 3 * P);
		assert(sot_vareserve_find(&w, y)->rights == 1 && sot_vareserve_find(&w, x + P)->rights == 3);
		assert(sot_vareserve_free(&w, x) == 0);
		assert(sot_vareserve_bump(&w, 0x80000000, P, 0, &z) == 0 && z == y + P);		/* the freed hole below the cursor is not reused */
		assert(sot_vareserve_bump(&w, 0x10000000 + 5 * P, 2 * P, 0, &z) == -1);		/* nothing fits below hi */
	}
	printf("vareserve_test: ok\n");
	return 0;
}
