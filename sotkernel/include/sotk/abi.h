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

/* ---- errors (returned negated in rax) ---- */
#define SOT_EPERM	1
#define SOT_ENOMEM	12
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
