/* Host boundary model: only fields observed by launchers, not a guest ABI. */
#ifndef ORCH_TEST_SOTBOX_H
#define ORCH_TEST_SOTBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

typedef struct lucas_state {
	bool seL4_objects_owned;
	int slot_index;
	int synthetic_pid;
	uint32_t procd_slot;
	uint64_t pledge;
} lucas_state_t;

int sotbox_alive_count(void);
seL4_CPtr orch_get_fault_ep(void);
void orch_fault_loop(seL4_CPtr ep);

#endif
