/* L0 fuzz: sot_vareserve vs a bitmap model over 64 pages. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/vareserve.h>

#define NP 64

int main(void)
{
	srand(12345);
	for (int round = 0; round < 2000; round++) {
		sot_va_range_t st[16];
		sot_vareserve_t v;
		unsigned char used[NP];
		unsigned start_of[NP];
		memset(used, 0, sizeof used);
		memset(start_of, 0, sizeof start_of);
		sot_vareserve_init(&v, st, 16);
		for (int op = 0; op < 60; op++) {
			unsigned pg = rand() % NP, len = 1 + rand() % 6;
			if (rand() % 3 == 0) {
				int expect = start_of[pg] ? 0 : -1;
				assert(sot_vareserve_free(&v, 0x100000 + pg * SOT_VA_PAGE) == expect);
				if (expect == 0) {
					for (unsigned i = 0; i < start_of[pg]; i++)
						used[pg + i] = 0;
					start_of[pg] = 0;
				}
			} else {
				if (pg + len > NP)
					continue;		/* outside what the bitmap models */
				int ok = v.n < 16;
				for (unsigned i = 0; ok && i < len; i++)
					if (used[pg + i])
						ok = 0;
				int rc = sot_vareserve_at(&v, 0x100000 + pg * SOT_VA_PAGE, len * SOT_VA_PAGE);
				assert((rc == 0) == ok);
				if (rc == 0) {
					for (unsigned i = 0; i < len; i++)
						used[pg + i] = 1;
					start_of[pg] = len;
				}
			}
		}
	}
	printf("vareserve_fuzz: ok\n");
	return 0;
}
