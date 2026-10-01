/* Headless demo catalog; independent of sotKernel and command execution. */
#ifndef SOTOS_SOTSHELL_DEMO_H
#define SOTOS_SOTSHELL_DEMO_H

#include <stddef.h>

/* Includes disabled FULL slots so progress indices stay stable across profiles. */
size_t sotshell_demo_count(void);

/* Borrowed for process lifetime. NULL means a disabled or out-of-range slot. */
const char *sotshell_demo_command(size_t index);

#endif /* SOTOS_SOTSHELL_DEMO_H */
