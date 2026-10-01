#include <assert.h>
#include <stdio.h>
#include <sot/slots.h>

int main(void)
{
	uint64_t fl[4];
	sot_slots_t s;
	uint64_t a, b, c;

	sot_slots_init(&s, 10, 14, fl, 4);
	assert(sot_slots_alloc(&s, &a) == 0 && a == 10);
	assert(sot_slots_alloc(&s, &b) == 0 && b == 11);
	assert(sot_slots_live(&s) == 2);
	assert(sot_slots_free(&s, a) == 0);
	assert(sot_slots_alloc(&s, &c) == 0 && c == a);		/* recycled before the bump range */
	assert(sot_slots_alloc(&s, &c) == 0 && c == 12);
	assert(sot_slots_alloc(&s, &c) == 0 && c == 13);
	assert(sot_slots_alloc(&s, &c) == -1);			/* exhausted */
	assert(sot_slots_free(&s, 14) == -1);			/* outside the range */
	assert(sot_slots_free(&s, 9) == -1);			/* below the range */
	assert(sot_slots_free(&s, 12) == 0 && sot_slots_free(&s, 13) == 0 && sot_slots_free(&s, 11) == 0);
	assert(sot_slots_live(&s) == 1);			/* only 10 is live */
	uint64_t fl1[1];
	sot_slots_t t;
	sot_slots_init(&t, 0, 8, fl1, 1);
	assert(sot_slots_alloc(&t, &a) == 0 && sot_slots_alloc(&t, &b) == 0);
	assert(sot_slots_free(&t, a) == 0 && sot_slots_free(&t, b) == -1);	/* free list full */
	printf("slots_test: ok\n");
	return 0;
}
