/*
 * objs.h -- kernel objects on real memory.  The verified model (kern.c: arenas, retype, derive, revoke, epochs)
 * decides what exists and who may use it; this layer gives the model's offsets a physical address, zeroes what
 * a retype hands out, and keeps every user mapping of a frame tied to the capability that authorised it.
 */
#ifndef SOTK_OBJS_H
#define SOTK_OBJS_H

#include <stdint.h>

#include "ipc.h"

struct trapframe;

void	obj_boot(void);					/* reserve the untyped pool and start the model; before the allocator freezes */
struct cspace *obj_root_cspace(void);			/* slot SOT_ROOT_UNTYPED_SLOT holds the whole pool */
struct trapframe *obj_syscall(struct trapframe *, struct tcb *cur);	/* SOT_SYS_OBJ */
uint64_t obj_phys(void);				/* physical address of the pool (tests only) */

#endif /* SOTK_OBJS_H */
