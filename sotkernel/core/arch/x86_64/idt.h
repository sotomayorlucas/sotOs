/* idt.h -- descriptor tables and exception handling. */
#ifndef SOTK_IDT_H
#define SOTK_IDT_H

#include <stdint.h>

/* Layout fixed by isr.S: registers pushed by isr_common (r15 last), then vector, error code, and the
 * frame the CPU pushed. */
struct trapframe {
	uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
	uint64_t rdi, rsi, rbp, rbx, rdx, rcx, rax;
	uint64_t vec, err;
	uint64_t rip, cs, rflags, rsp, ss;
};
#define VEC_SHOOTDOWN	240
#define VEC_YIELD	129
#define VEC_TIMER	239

_Static_assert(sizeof(struct trapframe) == 22 * 8, "struct trapframe layout");

struct trapframe *trap_dispatch(struct trapframe *);	/* returns the frame to resume */
void		trap_expect(int vec, unsigned skip_bytes);	/* self-tests: the next such trap is deliberate */
unsigned	trap_expect_hits(void);

#endif /* SOTK_IDT_H */
