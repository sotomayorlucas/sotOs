/*
 * regcheck.h -- K4 · the checks a register chosen by user space passes before the kernel will ever load it.
 *
 * Pure functions over integers, used by objs.c (REGS_WRITE, TCB_CONFIGURE, SET_TLS, the first start of a thread) and by the
 * CBMC harness cbmc_regs.c, which proves for EVERY input that what they accept cannot fault in ring 0 when the kernel loads it
 * (sysret/iret to rip and rsp, wrfsbase / wrmsr of the two bases at each switch) and carries no privileged rflags bit.  The
 * GS-base panic sysfuzz found in this kernel was a value nothing here looked at.
 */
#ifndef SOTK_REGCHECK_H
#define SOTK_REGCHECK_H

#include <stdint.h>
#include <sotk/abi.h>

#include "uspace.h"

#define RFLAGS_USER_KEEP	0x8D5ULL	/* CF PF AF ZF SF OF: the arithmetic flags, and nothing else */
#define RFLAGS_USER_SET		0x202ULL	/* IF, and bit 1 (reserved, always 1) */

/* An address user code may run at, or point its stack at: [USER_BASE, USER_TOP], canonical and below the kernel. */
static inline int
uaddr_ok(uint64_t va)
{
	return va >= USER_BASE && va <= USER_TOP;
}

/* FS base: 0 (none) or a user address. */
static inline int
fs_base_ok(uint64_t b)
{
	return b == 0 || uaddr_ok(b);
}

/* GS base: loaded with wrmsr(KERNEL_GS_BASE) at every switch, so a non-canonical one is a #GP in ring 0. */
static inline int
gs_base_ok(uint64_t b)
{
#ifdef MUT_REGS_GS_ANY
	return (void)b, 1;			/* the defect sysfuzz found: any value is taken */
#else
	return b <= USER_TOP;
#endif
}

/* rflags as user code may run with: its arithmetic flags kept, IF on, IOPL 0, no TF/NT/RF/VM/AC/DF/ID. */
static inline uint64_t
rflags_user(uint64_t f)
{
#ifdef MUT_REGS_RFLAGS_ALL
	return f | RFLAGS_USER_SET;
#else
	return (f & RFLAGS_USER_KEEP) | RFLAGS_USER_SET;
#endif
}

/* A full register set for a thread: 1 = it may be loaded (rflags sanitized in place), 0 = refused, nothing changed but rflags. */
static inline int
regs_user_ok(struct sot_regs *rg)
{
#ifndef MUT_OBJ_NO_RIPCHECK
	if (!uaddr_ok(rg->rip) || !uaddr_ok(rg->rsp))
		return 0;			/* never a kernel or non-canonical address into a user frame */
#endif
	rg->rflags = rflags_user(rg->rflags);
	return fs_base_ok(rg->fs_base) && gs_base_ok(rg->gs_base);
}

#endif /* SOTK_REGCHECK_H */
