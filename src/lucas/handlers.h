/*
 * sotOs · LUCAS · syscall handler signature common to all handlers.
 *
 * Args follow Linux x86_64: RAX = syscall_no, then RDI, RSI, RDX, R10, R8, R9.
 * Handlers receive args[0..5] = those registers (in that order; note: r10, not rcx).
 *
 * Handlers may issue STO IPC, modify *st, etc. They return an int64_t that
 * the dispatcher writes back to RAX.
 */

#ifndef SOTOS_LUCAS_HANDLERS_H
#define SOTOS_LUCAS_HANDLERS_H

#include <stdint.h>

struct lucas_state;

typedef int64_t (*lucas_handler_fn)(struct lucas_state *st,
                                     uint64_t a0, uint64_t a1, uint64_t a2,
                                     uint64_t a3, uint64_t a4, uint64_t a5);

#endif
