/* Host boundary model: only fields observed by launchers, not a guest ABI. */
#ifndef ORCH_TEST_SOTBOX_H
#define ORCH_TEST_SOTBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sotapi/sotapi.h>
#include <orch/proto.h>

typedef struct lucas_state {
	bool sot_objects_owned;
	int slot_index;
	int synthetic_pid;
	uint32_t procd_slot;
	uint64_t pledge;
	uint32_t cow_session;
	uint8_t console_interactive, console_src, euid_root, pkg_install;
} lucas_state_t;

#define LUCAS_CONSOLE_SRC_SSH_RING 1

int sotbox_alive_count(void);
static inline void
sotbox_set_exe(lucas_state_t *bx, const char *dir, const char *argv0)
{
	(void)bx;
	(void)dir;
	(void)argv0;
}
sot_cap_t orch_get_fault_ep(void);
void orch_fault_loop(sot_cap_t ep);
void orch_operator_app_loop(void);

#endif
