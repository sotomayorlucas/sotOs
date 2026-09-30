/* syscall.h -- the syscall path and running a user program to completion. */
#ifndef SOTK_SYSCALL_H
#define SOTK_SYSCALL_H

#include <stdint.h>

#include "idt.h"

/* guest ABI of the F5 test programs: rax = number, rdi/rsi/rdx = args, result in rax */
#define SYS_WRITE	1
#define SYS_EXIT	2
#define SYS_NOP		3
#define SYS_YIELD	5		/* give up the rest of the time slice */
#define SYS_SLEEP	6		/* rdi = ticks */
#define SYS_MRET	4		/* dispatcher only: return from a portal migration */

#define USER_FAULT(vec)	(0xFFFF0000ULL | (vec))	/* user_run() result when the program took an exception */

struct trapframe *syscall_dispatch(struct trapframe *);
void		user_fault(struct trapframe *);			/* a ring-3 exception: end the program, do not panic */
uint64_t	user_enter(struct trapframe *);			/* isr.S: run tf in ring 3 until user_leave() */
void		user_leave(uint64_t code) __attribute__((noreturn));

struct run_cfg {
	const uint8_t	*code_start, *code_end;		/* the guest */
	uint64_t	code_va, entry_off;
	const uint8_t	*disp_start, *disp_end;		/* the dispatcher, NULL = no portal */
	unsigned	bench_pages;			/* extra RW pages for the guest at BENCH_VA, kernel-readable */
	uint64_t	*bench;				/* out: kernel pointer to them */
};
#define BENCH_VA	(0x0000008000000000ULL + 0x200000)

uint64_t	user_run_cfg(const struct run_cfg *);

/* Record SYS_WRITE output (up to cap bytes) for tests that check ordering. */
void		console_capture_begin(char *buf, unsigned cap);
unsigned	console_capture_end(void);

/* Build an address space around [code_start, code_end), enter it at code_va and return the exit code. */
uint64_t	user_run(const uint8_t *code_start, const uint8_t *code_end, uint64_t code_va, uint64_t entry_off);

#endif /* SOTK_SYSCALL_H */
