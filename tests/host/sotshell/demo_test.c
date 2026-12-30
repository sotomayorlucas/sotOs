/* Compile the real catalog in both profiles; no sotKernel test double is needed. */
#include "demo.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t
find_command(const char *name)
{
	for (size_t i = 0; i < sotshell_demo_count(); ++i) {
		const char *command = sotshell_demo_command(i);
		if (command && strcmp(command, name) == 0)
			return i;
	}
	return sotshell_demo_count();
}

int
main(int argc, char **argv)
{
	size_t count = sotshell_demo_count();
	assert(count > 0);
	assert(sotshell_demo_command(count) == NULL);
	assert(sotshell_demo_command((size_t)-1) == NULL);

	/* Ordered dump includes disabled slots and exact string bytes. This is also
     * used for the one-time comparison against the pre-extraction catalog. */
	if (argc == 2 && strcmp(argv[1], "--dump") == 0) {
		for (size_t i = 0; i < count; ++i) {
			const char *command = sotshell_demo_command(i);
			if (!command) {
				puts("-");
				continue;
			}
			printf("%zu:", strlen(command));
			fwrite(command, 1, strlen(command), stdout);
			putchar('\n');
		}
		return 0;
	}

	/* Interactive/isolated probes must never capture the unattended demo. */
	const char *manual[] = {"bbsh",
	    "quit",
	    "wine",
	    "protnone",
	    "egress-dns",
	    "egress-probe",
	    "canary-service"};
	for (size_t i = 0; i < sizeof(manual) / sizeof(manual[0]); ++i)
		assert(find_command(manual[i]) == count);

	const char *core[] = {"vdso-probe",
	    "ubench-libc",
	    "fastpath-probe",
	    "antidbg",
	    "privop",
	    "bbsh-auto",
	    "canary-read",
	    "sottrace on",
	    "sottrace"};
	for (size_t i = 0; i < sizeof(core) / sizeof(core[0]); ++i)
		assert(find_command(core[i]) < count);
	assert(find_command("vdso-probe") < find_command("ubench-libc"));
	assert(find_command("canary-read") < find_command("sottrace on"));

	const char *full[] = {"mapfixed",
	    "gtk3-widget-factory",
	    "ransomware-demo",
	    "udp-send",
	    "validate",
	    "soak",
	    "fork-bomb",
	    "churn",
	    "simreboot"};
	for (size_t i = 0; i < sizeof(full) / sizeof(full[0]); ++i) {
#ifdef SOTOS_DEMO_FULL
		assert(find_command(full[i]) < count);
#else
		assert(find_command(full[i]) == count);
#endif
	}
#ifdef SOTOS_DEMO_FULL
	assert(find_command("mapfixed") < find_command("gtk3-widget-factory"));
	/* It never ends by itself: nothing may follow it but what closes it. */
	assert(
	    find_command("kill 1") == find_command("gtk3-widget-factory") + 3);
	assert(find_command("kill 1") == count - 1);
	assert(find_command("validate") < find_command("soak"));
	assert(find_command("fork-bomb") < find_command("churn"));
	assert(find_command("churn") < find_command("simreboot"));
	size_t bench = find_command("bench baseline");
	assert(find_command("bench sto_ops") == bench + 1);
	assert(find_command("bench throughput") == bench + 2);
	assert(find_command("bench sweep_cost") == bench + 3);
#endif
	puts("sotShell demo: profile, ordering and manual-only contracts PASS");
	return 0;
}
