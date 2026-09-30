/*
 * syscall.c -- syscall dispatch for the F5 test programs, ring-3 fault handling, and user_run().
 * Every argument that comes from ring 3 is validated: buffers by user_range_ok() (wholly in the user half,
 * no overflow), the return address by canonicality, the returned rflags forced to a safe value.
 */
#include <stdint.h>

#include "cpu.h"
#include "idt.h"
#include "smp.h"
#include "syscall.h"
#include "uspace.h"
#include "../../bootalloc.h"
#include "../../kassert.h"
#include "../../kprintf.h"

#define USER_FLAGS	0x202			/* IF set, IOPL 0, no TF/AC/NT/RF: what a user thread may run with */
#define USER_STACK_PAGES 1
#define USER_STACK_VA	(USER_BASE + 0x100000)
#define ENOSYS_		(-38)

static int
canonical(uint64_t a)
{
	return ((int64_t)a >> 47) == 0 || ((int64_t)a >> 47) == -1;
}

void
syscall_dispatch(struct trapframe *tf)
{
	tf->err = 0;
	switch (tf->rax) {
	case SYS_WRITE: {
		char buf[128];
		uint64_t n = tf->rsi;

		if (n > sizeof(buf) || copy_from_user(buf, tf->rdi, n) != 0) {
			tf->rax = (uint64_t)-14;	/* -EFAULT */
			break;
		}
		for (uint64_t i = 0; i < n; i++)
			console_putc(buf[i]);
		tf->rax = n;
		break;
	}
	case SYS_EXIT:
		user_leave(tf->rdi & 0xFFFF);	/* never returns */
	case SYS_NOP:
		tf->rax = 0;
		break;
	default:
		tf->rax = (uint64_t)ENOSYS_;
	}
	tf->rflags = (tf->rflags & 0x8D5) | USER_FLAGS;	/* keep only the arithmetic flags the user may set */
	if (!canonical(tf->rip))
		user_fault(tf);			/* SYSRET to a non-canonical address faults in ring 0: never do it */
}

void
user_fault(struct trapframe *tf)
{
	uint64_t cr2 = 0;

	if (tf->vec == 14)
		__asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
	kprintf("user fault: vec %lu err=%lx rip=%lx cr2=%lx -> program ended\n", tf->vec, tf->err, tf->rip, cr2);
	user_leave(tf->vec == 0x80 ? USER_FAULT(13) : USER_FAULT(tf->vec));
}

static struct uas cur_as;

uint64_t
user_run(const uint8_t *code_start, const uint8_t *code_end, uint64_t code_va, uint64_t entry_off)
{
	uint8_t *code = boot_alloc(4096, 4096), *stack = boot_alloc(USER_STACK_PAGES * 4096, 4096);
	struct trapframe tf;
	uint64_t rc;

	KASSERT(code_end - code_start <= 4096);
	for (const uint8_t *p = code_start; p < code_end; p++)
		code[p - code_start] = *p;
	uas_init(&cur_as);
	uas_map(&cur_as, code_va, (uint64_t)code, UP_R | UP_X);			/* R+X, never W */
	uas_map(&cur_as, USER_STACK_VA, (uint64_t)stack, UP_R | UP_W);		/* R+W+NX */

	for (unsigned i = 0; i < sizeof(tf) / 8; i++)
		((uint64_t *)&tf)[i] = 0;
	tf.rip = code_va + entry_off;
	tf.cs = 0x2B;
	tf.ss = 0x23;
	tf.rflags = USER_FLAGS;
	tf.rsp = USER_STACK_VA + USER_STACK_PAGES * 4096 - 8;
	write_cr3(uas_cr3(&cur_as));
	rc = user_enter(&tf);
	write_cr3(kernel_cr3);
	return rc;
}
