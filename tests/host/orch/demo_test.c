/* Execute production handlers; replace only loading, spawn, IPC and reap.
 * Traces include argument bytes, environments, tier/trust and call order.
 * No guest code or outbound traffic executes in this test. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lucas/vfs.h>
#include <procd/proc.h>
#include "demo.h"
#include "launch_pool.h"
#include "launch_env.h"
#include "spawn.h"

int g_egress_trusted_active;
static int load_count, spawn_count, fail_load, fail_spawn;
static int nested_op, nested_done, next_pid = 100;
static const char *const *next_env;
static lucas_state_t *live[64];
static int live_count;
static const char image[] = "fixture-image";

static void
bytes(const char *label, const char *value)
{
	printf("%s=", label);
	for (const unsigned char *p = (const unsigned char *)value; *p; ++p)
		printf("%02x", *p);
	putchar('\n');
}

static void
strings(const char *label, const char *const values[])
{
	if (values)
		for (int i = 0; values[i]; ++i)
			bytes(label, values[i]);
	printf("%s.end\n", label);
}

int
orch_program_load(const char *name,
    const void **elf,
    unsigned long *size,
    const char **source)
{
	bytes("load", name);
	++load_count;
	if (fail_load == -1 || fail_load == load_count)
		return -1;
	*elf = image;
	*size = sizeof(image);
	*source = "host-fixture";
	return 0;
}

int
sotbox_spawn_into(struct lucas_state *state,
    const void *elf,
    unsigned long size,
    const char *const argv[],
    int tier,
    uint64_t pledge,
    bool trusted)
{
	assert(elf == image && size == sizeof(image));
	assert(!state->sot_objects_owned);
	printf("spawn tier=%d pledge=%llu trusted=%d egress=%d\n",
	    tier,
	    (unsigned long long)pledge,
	    trusted,
	    g_egress_trusted_active);
	strings("argv", argv);
	strings("env", next_env);
	next_env = NULL;
	++spawn_count;
	if (fail_spawn == spawn_count)
		return -2;
	assert(live_count < 64);
	state->sot_objects_owned = true;
	state->slot_index = live_count;
	state->synthetic_pid = next_pid++;
	state->pledge = 0x123456;
	live[live_count++] = state;
	return 0;
}

void
sotbox_spawn_set_envp_next(const char *const envp[])
{
	strings("setenv", envp);
	next_env = envp;
}

void
sotbox_request_heavy_next(void)
{
	puts("heavy");
}
void
sotbox_arena_trace(int on)
{
	printf("arena-trace %d\n", on);
}
void
vfs_set_profile(lucas_profile_t profile)
{
	printf("profile %d\n", profile);
}
void
vfs_set_tier(int tier)
{
	printf("tier %d\n", tier);
}

void
sot_Reply(sot_MessageInfo_t info)
{
	printf("reply label=%llu length=%llu\n",
	    (unsigned long long)info.label,
	    (unsigned long long)info.length);
}

sot_cap_t
orch_get_fault_ep(void)
{
	return 123;
}
int
sotbox_alive_count(void)
{
	return live_count;
}
void
orch_fault_loop(sot_cap_t ep)
{
	assert(ep == 123);
	printf("loop enter live=%d\n", live_count);
	if (nested_op && !nested_done) {
		nested_done = 1;
		printf(
		    "nested handled=%d\n", orch_demo_dispatch(nested_op, true));
	}
	while (live_count) {
		lucas_state_t *state = live[--live_count];
		assert(state->sot_objects_owned);
		printf("reap pid=%d\n", state->synthetic_pid);
		state->sot_objects_owned = false;
	}
	puts("loop leave");
}
/* The same loop with the operator's console served; the difference is not visible here. */
void
orch_operator_app_loop(void)
{
	orch_fault_loop(orch_get_fault_ep());
}

int
orch_procd_spawn(uint64_t parent,
    uint32_t parent_slot,
    int argc,
    const char *const argv[],
    proc_tier_t tier,
    uint64_t pledge,
    uint32_t session,
    const char *name,
    uint32_t *slot,
    uint32_t *pid)
{
	assert(parent == 0 && parent_slot == 0 && argc == 1 && session == 0);
	printf("procd tier=%d pledge=%llu\n", tier, (unsigned long long)pledge);
	strings("procd.argv", argv);
	bytes("procd.name", name);
	*slot = 42;
	*pid = 234;
	return 0;
}

int
lucas_sotfs_install_at(const char *path, const void *data, size_t len)
{
	bytes("install.path", path);
	assert(strlen(data) == len);
	bytes("install.data", data);
	return 0;
}

int
lucas_seed_baked_wineprefix(void)
{
	puts("wine.seed");
	return 0;
}

static void
pool_checks(void)
{
	lucas_state_t *a = orch_demo_acquire("one");
	assert(a && !a->sot_objects_owned && a->pledge == 0);
	a->sot_objects_owned = true;
	a->pledge = 42;
	char owner_copy[] = "one";
	assert(!orch_demo_acquire(owner_copy));
	assert(a->pledge == 42);
	lucas_state_t *b = orch_demo_acquire("two");
	assert(b && b != a);
	b->sot_objects_owned = true;
	lucas_state_t *c = orch_demo_acquire("three");
	assert(c && c != a && c != b);
	c->sot_objects_owned = true;
	assert(!orch_demo_acquire("four"));
	b->sot_objects_owned = false;
	b->pledge = 99;
	assert(orch_demo_acquire("four") == b && b->pledge == 0);
	assert(a->sot_objects_owned && a->pledge == 42);
	assert(c->sot_objects_owned);
	/* No resource ownership on failed spawn: the same storage is reusable. */
	assert(orch_demo_acquire("retry") == b);
	puts("pool contract PASS");
}

int
main(int argc, char **argv)
{
	assert(argc >= 3);
	const char *mode = argv[1];
	int op = atoi(argv[2]);
	if (!strcmp(mode, "pool")) {
		pool_checks();
		return 0;
	}
	if (!strcmp(mode, "missing"))
		fail_load = -1;
	if (!strcmp(mode, "load")) {
		assert(argc == 4);
		fail_load = atoi(argv[3]);
	}
	if (!strcmp(mode, "spawn")) {
		assert(argc == 4);
		fail_spawn = atoi(argv[3]);
	}
	if (!strcmp(mode, "exhaust")) {
		const char *owners[] = {"held-a", "held-b", "held-c"};
		for (int i = 0; i < 3; ++i) {
			lucas_state_t *state = orch_demo_acquire(owners[i]);
			assert(state);
			state->sot_objects_owned = true;
		}
	}
	if (!strcmp(mode, "nested")) {
		assert(argc == 4);
		nested_op = atoi(argv[3]);
	}
	bool handled = orch_demo_dispatch(op, strcmp(mode, "unready") != 0);
	printf("handled=%d loads=%d spawns=%d egress=%d\n",
	    handled,
	    load_count,
	    spawn_count,
	    g_egress_trusted_active);
	if (!strcmp(mode, "repeat"))
		printf("repeat=%d\n", orch_demo_dispatch(op, true));
	if (!strcmp(mode, "wine-sequence")) {
		assert(orch_demo_dispatch(ORCH_OP_WINE_CRT, true));
		assert(orch_demo_dispatch(ORCH_OP_WINE, true));
		assert(orch_demo_dispatch(ORCH_OP_WINE_GUI, true));
		assert(orch_demo_dispatch(ORCH_OP_WINE_BAKED, true));
	}
	if (!strcmp(mode, "environments")) {
		strings("egress", EGRESS_PY_ENVP);
		strings("trusted", TRUSTED_SHELL_PY_ENVP);
	}
	assert(live_count == 0);
	return 0;
}
