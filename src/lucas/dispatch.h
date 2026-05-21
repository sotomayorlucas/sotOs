#ifndef SOTOS_LUCAS_DISPATCH_H
#define SOTOS_LUCAS_DISPATCH_H

#include "handlers.h"

struct lucas_state;

/* Find the handler for syscall number `sysno`. Returns the ENOSYS stub
 * if not registered. */
lucas_handler_fn lucas_dispatch(unsigned int sysno);

#endif
