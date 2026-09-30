/*
 * sotk/abi.h -- the stable kernel <-> user ABI: syscall numbers, boot info, error codes.  Included by the kernel
 * and by every user program (libsot); nothing in here may depend on either side's private headers.
 */
#ifndef SOTK_ABI_H
#define SOTK_ABI_H

#include <stdint.h>

/* ---- syscall numbers (rax).  Numbers below 0x10 are kernel calls and are never migrated through a portal. ---- */
#define SOT_SYS_WRITE	1	/* debug console: rdi = buffer, rsi = length */
#define SOT_SYS_EXIT	2	/* rdi = code */
#define SOT_SYS_NOP	3
#define SOT_SYS_MRET	4	/* dispatcher: return from a portal migration */
#define SOT_SYS_YIELD	5
#define SOT_SYS_SLEEP	6	/* rdi = ticks */
#define SOT_SYS_CALL	7	/* rdi = endpoint slot, rsi/rdx/r8/r9 = words */
#define SOT_SYS_RECV	8
#define SOT_SYS_REPLY	9
#define SOT_SYS_SEND	10
#define SOT_SYS_SIGNAL	11
#define SOT_SYS_WAIT	12
#define SOT_SYS_KILL	13
#define SOT_SYS_OBJ	14	/* kernel objects: rdi = SOT_OBJ_* operation, rsi/rdx/r8/r9 = its arguments */

/* ---- SOT_SYS_OBJ operations.  A "slot" is an index into the calling process's capability space. ---- */
#define SOT_OBJ_ARENA	1	/* rsi = untyped slot, rdx = pages, r8 = dest slot: a new arena carved from the untyped */
#define SOT_OBJ_RETYPE	2	/* rsi = arena slot, rdx = type, r8 = pages, r9 = dest slot: a zeroed object */
#define SOT_OBJ_COPY	3	/* rsi = src slot, rdx = dest slot, r8 = rights mask, r9 = badge (endpoints and notifications): a derived capability */
#define SOT_OBJ_DELETE	4	/* rsi = slot */
#define SOT_OBJ_REVOKE	5	/* rsi = slot: delete every capability derived from it */
#define SOT_OBJ_MAP	6	/* rsi = frame slot, rdx = va, r8 = rights (SOT_R/W/X) */
#define SOT_OBJ_UNMAP	7	/* rsi = va */
#define SOT_OBJ_KILL	8	/* rsi = arena slot: every object in it dies; its frames are unmapped everywhere */
#define SOT_OBJ_REAP	9	/* rsi = arena slot: give the memory back (only after the kill was acknowledged) */
#define SOT_OBJ_TCB_START 11	/* rsi = tcb slot, rdx = entry, r8 = stack top, r9 = priority: run a thread in the caller's space */
#define SOT_OBJ_REGS_READ 13	/* rsi = tcb slot, rdx = struct sot_regs *: registers of a thread waiting for its fault handler */
#define SOT_OBJ_REGS_WRITE 14	/* same, the other way; rip/rsp must stay in user space, rflags is sanitized */
#define SOT_OBJ_STAT	12	/* rax = number of live user threads (tests, accounting) */
#define SOT_OBJ_INFO	10	/* rsi = slot: rax = type | rights << 8, rdx = size in bytes */

/* TCB_START's r9: priority | fault endpoint slot << 8 (0 = none) | SOT_START_INTERCEPT.  A fault (page fault, #GP, ...) or, with
 * INTERCEPT, every syscall of the thread becomes a Call on that endpoint: label word 0 = kind | vector << 8 (kind 1 = syscall,
 * 2 = exception), word 1 = rip, word 2 = syscall number or error code, word 3 = user rsp or cr2; the badge is the endpoint
 * capability's.  The thread waits; the handler reads/writes its registers and Replies to resume it. */
#define SOT_START_FAULT_SHIFT 8
#define SOT_START_INTERCEPT (1ULL << 16)
#define SOT_FAULT_SYSCALL 1
#define SOT_FAULT_EXCEPTION 2

struct sot_regs {
	uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rsp, rflags;
};

#define SOT_R		1
#define SOT_W		2
#define SOT_X		4

/* object types (same numbers as the kernel's enum obj_type) */
#define SOT_T_FRAME	1
#define SOT_T_CNODE	2
#define SOT_T_TCB	3
#define SOT_T_ENDPOINT	4
#define SOT_T_PORTAL	5
#define SOT_T_NOTIFICATION 6

#define SOT_ROOT_UNTYPED_SLOT 1	/* the root task's capability space starts with the untyped memory in this slot */

/* ---- errors (returned negated in rax) ---- */
#define SOT_EPERM	1
#define SOT_ENOENT	2
#define SOT_ENOMEM	12
#define SOT_EEXIST	17
#define SOT_EBUSY	16
#define SOT_EAGAIN	11
#define SOT_EFAULT	14
#define SOT_EINVAL	22
#define SOT_ENOSYS	38
#define SOT_EPIPE	32

/* ---- where the kernel puts things in the root task's address space ---- */
#define SOT_BOOTINFO_VA	0x0000008010000000ULL	/* one page, read-only; rdi points here at entry */
#define SOT_ROOT_STACK_TOP 0x0000008020000000ULL
#define SOT_ROOT_STACK_PAGES 16

#define SOT_BOOTINFO_MAGIC 0x746F6F62736F74ULL	/* "sotboot" */
#define SOT_BOOTINFO_VERSION 1
#define SOT_MAX_REGIONS	32

struct sot_region {
	uint64_t	base;
	uint64_t	size;
	uint32_t	type;		/* 1 = RAM the kernel left for the root task, 2 = reserved */
	uint32_t	pad;
};

struct sot_bootinfo {
	uint64_t	magic;
	uint32_t	version;
	uint32_t	ncpu;
	uint64_t	tsc_hz;
	uint32_t	nregions;
	uint32_t	pad;
	struct sot_region regions[SOT_MAX_REGIONS];
};

#endif /* SOTK_ABI_H */
