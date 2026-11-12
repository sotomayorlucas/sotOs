#ifndef SOTOS_ROOT_START_H
#define SOTOS_ROOT_START_H

#include <sotk/abi.h>

/* The boot information the kernel hands the root task at entry. */
const struct sot_bootinfo *root_kbi(void);

#endif
