#ifndef SOTRT_INTERNAL_H
#define SOTRT_INTERNAL_H

#include <sot/stack.h>

#ifndef SOTRT_STATIC_TLS
#define SOTRT_STATIC_TLS 16384
#endif

void sotrt_exit(int code) __attribute__((noreturn));
long sot_vsyscall(long sysnum, ...);

#endif
