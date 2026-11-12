#include <sot/ipc.h>
/* Concurrent isolation fixtures and guest memory-mapping/reclaim scenarios. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"
#include "../launch_env.h"

void
orch_handle_validate(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	static const struct {
		const char *name;
		int tier;
		bool trusted;
	} TRIPLE[3] = {
	    {"wl_capture_client.bin",
		2,
		false}, /* graphical trojan  (canary capture)  */
	    {"tls_probe.bin", 2, false}, /* network infostealer (synth C2)   */
	    {"stage7_demo.bin",
		2,
		false}, /* destructive ransomware (persistence) */
	};
	vfs_set_profile(0);
	vfs_set_tier(2); /* all 3 tier-2 -> the global switch is consistent;
                                              is_isolated functor makes egress synth-redirect (5-critic (b)) */
	int seeded = 0;
	for (int i = 0; i < 3; ++i) {
		const void *elf = NULL;
		unsigned long sz = 0;
		const char *src = "?";
		if (orch_program_load(TRIPLE[i].name, &elf, &sz, &src) != 0) {
			printf("[validate] fixture '%s' not found · ABORT\n",
			    TRIPLE[i].name);
			break;
		}
		int p = -1;
		for (int k = 0; k < ORCH_VALIDATE_BOXES; ++k)
			if (!demo->used[k]) {
				p = k;
				break;
			}
		if (p < 0) {
			printf("[validate] pool full\n");
			break;
		}
		const char *argv[2] = {TRIPLE[i].name, NULL};
		int rc = sotbox_spawn_into(&demo->states[p],
		    elf,
		    sz,
		    argv,
		    TRIPLE[i].tier,
		    0,
		    TRIPLE[i].trusted);
		if (rc != 0) {
			printf("[validate] spawn '%s' rc=%d · ABORT\n",
			    TRIPLE[i].name,
			    rc);
			break;
		}
		demo->used[p] = true;
		lucas_state_t *st = &demo->states[p];
		uint32_t pslot = 0, pfpid = 0;
		orch_procd_spawn(0,
		    0,
		    1,
		    argv,
		    (proc_tier_t)TRIPLE[i].tier,
		    st->pledge,
		    /* the mask actually enforced, not the request */ 0,
		    TRIPLE[i].name,
		    &pslot,
		    &pfpid); /* per-sotbox, NOT slot 0 */
		st->procd_slot = pslot;
		printf("[validate] spawn '%s' slot=%d pid=%d\n",
		    TRIPLE[i].name,
		    st->slot_index,
		    st->synthetic_pid);
		seeded++;
	}
	if (seeded == 3) {
		printf("[validate] START 3 families concurrent\n");
		sot_msg_init(&_m, 0);
		_m.label = 0;
		_m.len = 0;
		sot_msg_reply(&_m);
	} else {
		printf("[validate] seeded %d/3 · draining\n", seeded);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
	}

	orch_fault_loop(
	    orch_get_fault_ep()); /* services ALL seeded sotboxes until alive_count==0 */
	printf("[validate] DONE · all families exited (alive=%d)\n",
	    sotbox_alive_count());

	/* slots + arenas were already reclaimed at each reap; only release the pool bookkeeping. */
	for (int k = 0; k < ORCH_VALIDATE_BOXES; ++k)
		demo->used[k] = false;
}

void
orch_handle_arena_churn(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[arena-churn] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf("[arena-churn] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);
	if (demo->used[0]) {
		printf("[arena-churn] pool slot 0 busy · ABORT\n");
		return;
	}
	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "N=300\n"
	    "for i in range(N):\n"
	    " x=bytearray(1048576)\n"
	    " x[0]=1; x[1048575]=1\n"
	    " del x\n"
	    " if i%50==0: print('CHURN',i,'of',N)\n"
	    "print('ARENA_CHURN_OK',N,'MiB cycled through the 128 MiB arena')\n",
	    NULL};
	printf(
	    "[arena-churn] === python: mmap+free 1 MiB ×300 (300 MiB through 128 MiB arena) ===\n");
	lucas_state_t *bx = orch_demo_acquire("churn");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[arena-churn] spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	printf("[arena-churn] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_mapfixed(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[mapfixed] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("mapfixed.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[mapfixed] mapfixed.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[mapfixed] mapfixed.bin found via %s · %lu bytes\n", src, sz);

	int p = 0;
	if (demo->used[p]) {
		printf("[mapfixed] pool slot 0 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"mapfixed", NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[mapfixed] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[mapfixed] spawned mapfixed.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[mapfixed] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}

void
orch_handle_protnone(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[protnone] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("protnone.bin", &elf, &sz, &src) != 0) {
		printf(
		    "[protnone] protnone.bin not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[protnone] protnone.bin found via %s · %lu bytes\n", src, sz);

	int p = 1;
	if (demo->used[p]) {
		printf("[protnone] pool slot 1 busy · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}

	const char *argv[] = {"protnone", NULL};
	vfs_set_profile(LUCAS_PROFILE_ALPINE);
	vfs_set_tier(0);

	sotbox_arena_trace(0);
	int rc = sotbox_spawn_into(&demo->states[p],
	    elf,
	    sz,
	    argv,
	    /*initial_tier=*/0,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[protnone] sotbox_spawn_into rc=%d · ABORT\n", rc);
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	demo->used[p] = true;
	printf("[protnone] spawned protnone.bin · slot=%d pid=%d\n",
	    demo->states[p].slot_index,
	    demo->states[p].synthetic_pid);

	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m);

	orch_fault_loop(orch_get_fault_ep());
	printf("[protnone] handler DONE alive=%d\n", sotbox_alive_count());

	demo->used[p] = false;
}
