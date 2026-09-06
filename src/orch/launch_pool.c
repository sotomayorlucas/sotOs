#include <stdio.h>
#include <string.h>
#include "launch_pool.h"

/* Shared by deferred launches and synchronous operator commands. A failed
 * spawn leaves no owned objects and can be retried. Only normal reap releases
 * live ownership; acquiring never destroys or overwrites a live process. */
#define ORCH_DEMO_BOXES 3
static lucas_state_t g_demo_box[ORCH_DEMO_BOXES];
static const char *g_demo_owner[ORCH_DEMO_BOXES];

lucas_state_t *
orch_demo_acquire(const char *who)
{
	/* Re-entrancy first, and it is not the same question as "is a slot free":
     * a second box for the same demo would leave the first one's heavy arena
     * orphaned. */
	for (int i = 0; i < ORCH_DEMO_BOXES; ++i) {
		if (!g_demo_box[i].seL4_objects_owned)
			continue;
		const char *o = g_demo_owner[i];
		if (o && __builtin_strcmp(o, who) == 0) {
			printf(
			    "[%s] box still live (slot=%d) · ignoring re-entrant request\n",
			    who,
			    g_demo_box[i].slot_index);
			return NULL;
		}
	}
	for (int i = 0; i < ORCH_DEMO_BOXES; ++i) {
		if (g_demo_box[i].seL4_objects_owned)
			continue;
		memset(&g_demo_box[i], 0, sizeof g_demo_box[i]);
		g_demo_owner[i] = who;
		return &g_demo_box[i];
	}
	printf("[%s] all %d demo boxes still live · ignoring request\n",
	    who,
	    ORCH_DEMO_BOXES);
	return NULL;
}
