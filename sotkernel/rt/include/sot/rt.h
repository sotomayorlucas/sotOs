/* sot/rt.h · the runtime every sotOs program starts on: process start, thread-local storage, the system-call layer of the C library
 * and the standard output hook. */
#ifndef SOT_RT_H
#define SOT_RT_H

#include <stddef.h>
#include <stdint.h>
#include <sot/ipc.h>

/* The program's own descriptive data from its start-up stack. */
const char *sotrt_process_name(void);
int sotrt_argc(void);
char const *const *sotrt_argv(void);
char const *const *sotrt_envp(void);

/* Standard output and error go through this function (a write of `count` bytes returns the number written); the default writes to the
 * debug console. Returns the function it replaces. */
typedef size_t (*write_buf_fn)(void *data, size_t count);
write_buf_fn sotrt_stdio_hook(write_buf_fn fn);

/* Common start of a program: parse its start-up vector, give the first thread its TLS and IPC buffer, run constructors, call main, exit. Used by the
 * generic entry and by the root task, which has no start-up stack of its own. */
struct sot_auxv;
void sotrt_start_main(int (*main_fn)(int, char **, char **), int argc, char const *const *argv, char const *const *envp,
    struct sot_auxv const *auxv);

/* Leave the program: run the destructors and stop. */
void sotrt_exit(int code) __attribute__((noreturn));


#endif
