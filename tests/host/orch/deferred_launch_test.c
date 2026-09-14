/* Exercise production submission and polling against deterministic services.
 * No guest binary runs. Reap and heavy-arena failures are explicit inputs. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "deferred_launch.h"
#include "launch_pool.h"
#include "spawn.h"

static int missing, spawn_result, calls;
static lucas_state_t *live[3];
static int live_count;
static const char *const *next_env;
static char image[] = "image";

static void
vector(const char *label, const char *const values[])
{
	printf("%s", label);
	if (values)
		for (int i = 0; values[i]; ++i) {
			putchar(' ');
			for (const unsigned char *p =
				 (const unsigned char *)values[i];
			     *p;
			     ++p)
				printf("%02x", *p);
		}
	putchar('\n');
}

int
orch_program_load(const char *name,
    const void **elf,
    unsigned long *size,
    const char **source)
{
	printf("load %s\n", name);
	if (missing == -1 || missing == ++calls)
		return -1;
	*elf = image;
	*size = sizeof(image);
	*source = "fixture";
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
	assert(!state->seL4_objects_owned);
	assert(elf == image && size == sizeof(image));
	printf("spawn image=%s tier=%d pledge=%llu trusted=%d rc=%d\n",
	    (const char *)elf,
	    tier,
	    (unsigned long long)pledge,
	    trusted,
	    spawn_result);
	vector("argv", argv);
	vector("env", next_env);
	next_env = NULL;
	if (spawn_result)
		return spawn_result;
	assert(live_count < 3);
	state->slot_index = live_count;
	state->seL4_objects_owned = true;
	live[live_count++] = state;
	return 0;
}

void
sotbox_spawn_set_envp_next(const char *const envp[])
{
	next_env = envp;
}
void
sotbox_request_heavy_next(void)
{
	puts("heavy-request");
}
void
sotbox_require_heavy_next(void)
{
	puts("heavy-require");
}
void
lucas_console_set_focus(int slot)
{
	printf("focus %d\n", slot);
}
void
lucas_shell_out_write(int slot, const uint8_t *bytes, uint32_t size)
{
	printf("ssh %d", slot);
	for (uint32_t i = 0; i < size; ++i)
		printf(" %02x", bytes[i]);
	putchar('\n');
}

static void
poll(bool trusted, bool ssh, bool reap)
{
	printf("poll trusted=%d ssh=%d\n", trusted, ssh);
	orch_launch_poll(trusted, ssh);
	for (int i = 0; i < live_count; ++i) {
		lucas_state_t *s = live[i];
		printf(
		    "state slot=%d session=%u root=%u interactive=%u source=%u pkg=%u\n",
		    s->slot_index,
		    s->cow_session,
		    s->euid_root,
		    s->console_interactive,
		    s->console_src,
		    s->pkg_install);
		if (reap)
			s->seL4_objects_owned = false;
	}
	if (reap)
		live_count = 0;
}

static void
request(int kind,
    const char *const argv[],
    uint32_t session,
    const char *const envp[])
{
	switch (kind) {
	case 0:
		orch_launch_request_doom();
		break;
	case 1:
		orch_launch_request_python(argv);
		break;
	case 2:
		orch_launch_request_apt(argv, session, (session & 1) != 0);
		break;
	case 3:
		orch_launch_request_apk(argv, session);
		break;
	case 4:
		orch_launch_request_heavy(&(orch_launch_image_t){.bytes = image,
		    .size = sizeof(image),
		    .argv = argv,
		    .envp = envp,
		    .session = session,
		    .euid_root = (uint8_t)(session & 1)});
		break;
	case 5:
		for (int i = 0; i < 5; ++i)
			request(i, argv, session, envp);
		break;
	default:
		abort();
	}
}

int
main(int argc, char **argv)
{
	assert(argc == 3);
	int kind = atoi(argv[1]), mode = atoi(argv[2]);
	char command[] = "/usr/bin/tool", argument[] = "original",
	     env[] = "TERM=xterm";
	const char *args[33] = {command, argument, NULL};
	const char *envp[33] = {env, NULL};
	static char large[65537];
	memset(large, 'x', sizeof(large) - 1);
	if (mode == 1)
		args[0] = NULL;
	if (mode == 2)
		missing = -1;
	if (mode == 3)
		missing = 1;
	if (mode == 4)
		spawn_result = -1;
	if (mode == 5)
		spawn_result = -2;
	if (mode >= 10 && mode <= 15) {
		const int lengths[] = {255, 256, 16383, 16384, 65535, 65536};
		large[lengths[mode - 10]] = 0;
		args[0] = large;
		args[1] = NULL;
	}
	if (mode == 16 || mode == 17) {
		for (int i = 0; i < (mode == 16 ? 15 : 16); ++i)
			args[i] = "x";
		args[mode == 16 ? 15 : 16] = NULL;
	}
	if (mode == 18 || mode == 19) {
		for (int i = 0; i < (mode == 18 ? 31 : 32); ++i)
			envp[i] = "A=b";
		envp[mode == 18 ? 31 : 32] = NULL;
	}
	if (mode == 20)
		envp[0] = large;
	request(kind, mode == 21 ? NULL : args, 41, mode == 21 ? NULL : envp);
	if (mode == 6) {
		strcpy(argument, "mutated");
		strcpy(env, "TERM=vt100");
	}
	if (mode == 7) {
		const char *replacement[] = {"replacement", NULL};
		request(kind, replacement, 42, envp);
	}
	if (mode == 8) {
		for (int i = 0; i < 5; ++i)
			request(kind, args, 50 + i, envp);
	}
	if (mode == 9) {
		/* A busy heavy spawn preserves a borrow, not the underlying bytes. */
		spawn_result = -2;
		poll(false, false, true);
		strcpy(image, "other");
		spawn_result = 0;
	}
	poll(mode == 22, mode != 23, mode != 24);
	if (mode == 24)
		request(kind, args, 43, envp);
	for (int i = 0; i < 6; ++i)
		poll(false, false, true);
	if (mode == 8 || mode == 24) {
		request(kind, args, 99, envp);
		poll(false, false, true);
	}
	return 0;
}
