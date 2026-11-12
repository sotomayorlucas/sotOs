/*
 * test_portal.c -- boot-time tests of the F5 fast path (test code: not counted in the TCB).
 * Functional: a guest reaches its dispatcher, gets a result, keeps ALL its registers, and the dispatcher
 * sees none of them.  Hostile: every way to break the isolation or the frame must end the program and leave
 * the kernel standing.  Then the numbers: p50/p99 of the null syscall and of the portal round trip.
 */
#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "percpu.h"
#include "portal.h"
#include "syscall.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define X(n) extern const uint8_t n##_start[], n##_end[]
X(prog_portal); X(prog_call); X(prog_readdisp); X(prog_mretdirect);
X(prog_regfuzz); X(prog_badrsp);
X(prog_b_empty); X(prog_b_null); X(prog_b_portal);
X(disp_ok); X(disp_trivial); X(disp_peek); X(disp_cli); X(disp_forge); X(disp_reenter);

#define RUN(g, d) run(g##_start, g##_end, d##_start, d##_end)
#define RUN_NODISP(g) run(g##_start, g##_end, 0, 0)

static uint64_t
run(const uint8_t *gs, const uint8_t *ge, const uint8_t *ds, const uint8_t *de)
{
	struct run_cfg c = { .code_start = gs, .code_end = ge, .code_va = USER_BASE, .disp_start = ds, .disp_end = de };
	uint64_t rc = user_run_cfg(&c);

	KASSERT(cur_thread.depth == 0 && cur_thread.portal == NULL);	/* the migration stack never leaks a frame */
	return rc;
}

#define SAMPLES	4096
static uint64_t bench_pages_kva;

static void
shell_sort(uint64_t *a, unsigned n)
{
	for (unsigned gap = n / 2; gap > 0; gap /= 2)
		for (unsigned i = gap; i < n; i++) {
			uint64_t v = a[i];
			unsigned j = i;

			for (; j >= gap && a[j - gap] > v; j -= gap)
				a[j] = a[j - gap];
			a[j] = v;
		}
}

static void
bench(const char *what, const uint8_t *gs, const uint8_t *ge, const uint8_t *ds, const uint8_t *de, uint64_t *out)
{
	struct run_cfg c = { .code_start = gs, .code_end = ge, .code_va = USER_BASE, .disp_start = ds, .disp_end = de,
	    .bench_pages = SAMPLES * 8 / 4096, .bench = &bench_pages_kva };
	uint64_t rc = user_run_cfg(&c);
	uint64_t *s = (uint64_t *)bench_pages_kva;

	KASSERT(rc == 0);
	shell_sort(s, SAMPLES);
	out[0] = s[SAMPLES / 2];
	out[1] = s[SAMPLES * 99 / 100];
	out[2] = s[0];
	kprintf("bench: %s: min=%lu p50=%lu p99=%lu cycles (%d samples)\n", what, s[0], out[0], out[1], SAMPLES);
}

void
portal_selftest(void)
{
	uint64_t rc, e[3], n[3], p[3];

	rc = RUN(prog_portal, disp_ok);
	KASSERT(rc == 1234);			/* result came back, every register survived, the dispatcher saw none */
	rc = RUN(prog_readdisp, disp_ok);
	KASSERT(rc == USER_FAULT(14));		/* the guest cannot see the dispatcher's memory */
	rc = RUN(prog_call, disp_peek);
	KASSERT(rc == USER_FAULT(14));		/* the dispatcher cannot see the kernel */
	rc = RUN(prog_call, disp_cli);
	KASSERT(rc == USER_FAULT(13));		/* a dispatcher fault during a portal ends the program */
	rc = RUN(prog_call, disp_forge);
	KASSERT(rc == USER_FAULT(13));		/* a forged return frame is refused */
	rc = RUN(prog_mretdirect, disp_ok);
	KASSERT(rc == 0xFFFF);			/* SYS_MRET without a migration: -EPERM */
	rc = RUN_NODISP(prog_mretdirect);
	KASSERT(rc == 0xFFFF);
	rc = RUN(prog_call, disp_reenter);
	KASSERT(rc == 777);			/* the dispatcher's own syscalls never migrate again */
	for (unsigned lvl = 0; lvl <= 3; lvl++) {
		mitigate_level = lvl;
		rc = RUN(prog_regfuzz, disp_ok);
		KASSERT(rc == 0);		/* 2000 calls x 10 registers preserved at every mitigation level */
	}
	mitigate_level = 1;
	rc = RUN(prog_badrsp, disp_ok);
	KASSERT(rc == USER_FAULT(14));		/* a hostile rsp is the guest's own fault, not the kernel's */
	kprintf("portal: registers preserved, isolation both ways, faults/forged frames/mret misuse contained\n");

	kprintf("bench: PCID %s\n", pcid_enabled ? "on (no-flush CR3 switches)" : "off (CR3 switches flush)");
	bench("timer overhead (lfence;rdtsc..rdtscp)", prog_b_empty_start, prog_b_empty_end, 0, 0, e);
	bench("null syscall (kernel only)", prog_b_null_start, prog_b_null_end, 0, 0, n);
	bench("portal round trip (guest->dispatcher->guest)", prog_b_portal_start, prog_b_portal_end,
	    disp_trivial_start, disp_trivial_end, p);
	kprintf("bench: net of the timer: null syscall p50=%lu, portal round trip p50=%lu p99=%lu (mitigation level %u)\n",
	    n[0] > e[0] ? n[0] - e[0] : 0, p[0] > e[0] ? p[0] - e[0] : 0, p[1] > e[0] ? p[1] - e[0] : 0, mitigate_level);
	for (unsigned lvl = 0; lvl <= 3; lvl++) {
		mitigate_level = lvl;
		bench("portal round trip", prog_b_portal_start, prog_b_portal_end, disp_trivial_start, disp_trivial_end, p);
		kprintf("bench: MITIGATION LEVEL %u (%s): portal round trip net p50=%lu p99=%lu\n", lvl,
		    lvl == 0 ? "none" : lvl == 1 ? "RSB stuffing" : lvl == 2 ? "RSB + IBPB" : "RSB + IBPB + VERW",
		    p[0] > e[0] ? p[0] - e[0] : 0, p[1] > e[0] ? p[1] - e[0] : 0);
	}
	mitigate_level = 1;
}
