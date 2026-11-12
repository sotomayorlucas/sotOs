/*
 * test_harness.c -- drives kern.c from a text protocol so spec/difftest.py can run the SAME
 * operation sequence in the Python spec and here, and compare the canonical state after every
 * step.  Input: "init N" then one operation per line.  Output: one canonical line per operation.
 * Not part of the TCB (it is test code).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kassert.h"
#include "kern.h"

void
panic(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	abort();
}

#define KASSERT_H(c) do { if (!(c)) { fprintf(stderr, "harness: too many capabilities\n"); abort(); } } while (0)
static const char *tname[T_MAX] = { "none", "frame", "cnode", "tcb", "endpoint", "portal", "notification", "vspace" };

/* The kernel's capability ids carry the table index; the spec numbers capabilities 1, 2, 3.. in creation order.  The
 * harness keeps the translation so the two can be compared line for line. */
#define MAX_CANON 200000
static uint64_t real_of[MAX_CANON];
static uint64_t ncanon;

static uint64_t
canon_of(uint64_t real)
{
	for (uint64_t k = 1; k <= ncanon; k++)
		if (real_of[k] == real)
			return k;
	return 0;
}

static uint64_t
real_id(uint64_t canon)
{
	return (canon >= 1 && canon <= ncanon) ? real_of[canon] : 0;
}

static int64_t
made(int64_t real)
{
	if (real < 0)
		return real;
	KASSERT_H(ncanon + 1 < MAX_CANON);
	real_of[++ncanon] = (uint64_t)real;
	return (int64_t)ncanon;
}
static const char *sname[3] = { "LIVE", "DYING", "FREE" };

static unsigned
type_of(const char *s)
{
	for (unsigned t = 1; t < T_MAX; t++)
		if (strcmp(s, tname[t]) == 0)
			return t;
	return T_NONE;
}

static void
put_handle(const struct handle *h)
{
	if (h->h_arena == 0)
		putchar('-');
	else
		printf("%u.%llu.%llu", h->h_arena, (unsigned long long)h->h_off, (unsigned long long)h->h_epoch);
}

static int
cmp_handle(const void *pa, const void *pb)
{
	const struct handle *a = pa, *b = pb;

	if (a->h_arena != b->h_arena)
		return a->h_arena < b->h_arena ? -1 : 1;
	if (a->h_off != b->h_off)
		return a->h_off < b->h_off ? -1 : 1;
	return a->h_epoch < b->h_epoch ? -1 : a->h_epoch > b->h_epoch;
}

static int
cmp_obj(const void *pa, const void *pb)
{
	const struct kobj *a = pa, *b = pb;

	return a->k_off < b->k_off ? -1 : a->k_off > b->k_off;
}

static void
dump(void)
{
	for (uint32_t id = 1; id <= kst.ks_narena; id++) {
		const struct arena *a = &arena_tab[id];
		struct kobj objs[MEM_PAGES];
		struct handle slp[MAX_SLEEP];
		unsigned n = 0;

		printf("%sa%u:%llu:%llu:%llu:%llu:%s:%llu:%llu:", id > 1 ? " " : "", id,
		    (unsigned long long)a->a_base, (unsigned long long)a->a_mark, (unsigned long long)a->a_end,
		    (unsigned long long)a->a_epoch, sname[a->a_state], (unsigned long long)a->a_cpus, (unsigned long long)a->a_acks);
		for (uint64_t p = a->a_base / PAGE; p < a->a_end / PAGE; p++)
			putchar(kst.ks_page[p]);
		putchar(':');
		for (const struct kobj *o = k_obj_first(id); o != NULL; o = k_obj_next(id, o))
			objs[n++] = *o;
		qsort(objs, n, sizeof(objs[0]), cmp_obj);
		for (unsigned i = 0; i < n; i++) {
			printf("%s%llu.%s.%llu.%u.", i ? "," : "", (unsigned long long)objs[i].k_off,
			    tname[objs[i].k_type], (unsigned long long)objs[i].k_size, objs[i].k_fresh);
			put_handle(&objs[i].k_blocked);
		}
		putchar(':');
		memcpy(slp, kst.ks_sleep[id], kst.ks_nsleep[id] * sizeof(slp[0]));
		qsort(slp, kst.ks_nsleep[id], sizeof(slp[0]), cmp_handle);
		for (unsigned i = 0; i < kst.ks_nsleep[id]; i++) {
			if (i)
				putchar(',');
			put_handle(&slp[i]);
		}
	}
	printf(" | ");
	{	/* caps in canonical id order */
		int first = 1;

		for (uint64_t k = 1; k <= ncanon; k++) {
			const struct kcap *c = k_cap(real_of[k]);

			if (c == NULL)
				continue;
			printf("%sc%llu:", first ? "" : " ", (unsigned long long)k);
			first = 0;
			put_handle(&c->kc_h);
			printf(":%u:%llu", c->kc_rights, (unsigned long long)(c->kc_parent ? canon_of(c->kc_parent) : 0));
		}
	}
	printf(" | ");
	for (unsigned c = 0; c < kst.ks_ncpu; c++) {
		printf("%sm%u:", c ? " " : "", c);
		for (unsigned i = 0; i < kst.ks_nmbox[c]; i++)
			printf("%s%u", i ? "," : "", kst.ks_mbox[c][i]);
	}
	printf(" | ");
	for (unsigned i = 0; i < kst.ks_nrunq; i++) {
		if (i)
			putchar(',');
		put_handle(&kst.ks_runq[i]);
	}
	putchar('\n');
}

int
main(void)
{
	char line[256], op[32], ty[32];
	unsigned long a, b, c;

	setvbuf(stdout, NULL, _IOFBF, 1 << 16);
	while (fgets(line, sizeof(line), stdin)) {
		if (sscanf(line, "init %lu", &a) == 1) {
			k_init((unsigned)a);
			ncanon = 0;
			continue;
		}
		if (sscanf(line, "%31s", op) != 1)
			continue;
		if (strcmp(op, "arena_create") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			int64_t r = k_arena_create(a);

			r < 0 ? (void)printf("- | ") : (void)printf("%lld | ", (long long)r);
		} else if (strcmp(op, "retype") == 0 && sscanf(line, "%*s %lu %31s %lu", &a, ty, &b) == 3) {
			int64_t r = made(k_retype((uint32_t)a, type_of(ty), b));

			r < 0 ? (void)printf("- | ") : (void)printf("%lld | ", (long long)r);
		} else if (strcmp(op, "derive") == 0 && sscanf(line, "%*s %lu %lu", &a, &b) == 2) {
			int64_t r = made(k_derive(real_id(a), (unsigned)b));

			r < 0 ? (void)printf("- | ") : (void)printf("%lld | ", (long long)r);
		} else if (strcmp(op, "revoke") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_revoke(real_id(a)); printf(". | ");
		} else if (strcmp(op, "delete") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_delete(real_id(a)); printf(". | ");
		} else if (strcmp(op, "touch") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_touch(real_id(a)); printf(". | ");
		} else if (strcmp(op, "sleep_on") == 0 && sscanf(line, "%*s %lu %lu", &a, &b) == 2) {
			k_sleep_on(real_id(a), real_id(b)); printf(". | ");
		} else if (strcmp(op, "wake_all") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_wake_all((uint32_t)a); printf(". | ");
		} else if (strcmp(op, "enter_kernel") == 0 && sscanf(line, "%*s %lu %lu", &a, &b) == 2) {
			k_enter_kernel((unsigned)a, (uint32_t)b); printf(". | ");
		} else if (strcmp(op, "schedule") == 0) {
			struct handle h;

			if (k_schedule(&h)) {
				put_handle(&h); printf(" | ");
			} else
				printf("- | ");
		} else if (strcmp(op, "arena_kill") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_arena_kill((uint32_t)a); printf(". | ");
		} else if (strcmp(op, "ipi_handler") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_ipi_handler((unsigned)a); printf(". | ");
		} else if (strcmp(op, "arena_reap") == 0 && sscanf(line, "%*s %lu", &a) == 1) {
			k_arena_reap((uint32_t)a); printf(". | ");
		} else {
			fprintf(stderr, "bad op: %s", line);
			return 2;
		}
		dump();
		(void)c;
	}
	return 0;
}
