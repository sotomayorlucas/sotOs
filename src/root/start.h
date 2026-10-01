#ifndef SOTOS_ROOT_START_H
#define SOTOS_ROOT_START_H

#include <sotapi/sotapi.h>

/* The boot information the kernel's entry glue built for the root task. */
sot_BootInfo *root_bootinfo(void);

#endif
