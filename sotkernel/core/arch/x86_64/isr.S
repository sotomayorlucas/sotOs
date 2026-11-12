/*
 * isr.S -- the 32 exception entry points.  Each pushes a uniform frame (a dummy error code when the CPU
 * pushes none, then the vector) and jumps to isr_common, which saves the registers and calls
 * trap_dispatch(struct trapframe *).  The layout must match struct trapframe in idt.c.
 */
	.intel_syntax noprefix
	.text

.macro ISR_NOERR n
	.balign 8
isr\n:	push	0
	push	\n
	jmp	isr_common
.endm
.macro ISR_ERR n
	.balign 8
isr\n:	push	\n
	jmp	isr_common
.endm

	ISR_NOERR 0
	ISR_NOERR 1
	ISR_NOERR 2
	ISR_NOERR 3
	ISR_NOERR 4
	ISR_NOERR 5
	ISR_NOERR 6
	ISR_NOERR 7
	ISR_ERR   8
	ISR_NOERR 9
	ISR_ERR   10
	ISR_ERR   11
	ISR_ERR   12
	ISR_ERR   13
	ISR_ERR   14
	ISR_NOERR 15
	ISR_NOERR 16
	ISR_ERR   17
	ISR_NOERR 18
	ISR_NOERR 19
	ISR_NOERR 20
	ISR_ERR   21
	ISR_NOERR 22
	ISR_NOERR 23
	ISR_NOERR 24
	ISR_NOERR 25
	ISR_NOERR 26
	ISR_NOERR 27
	ISR_NOERR 28
	ISR_ERR   29
	ISR_ERR   30
	ISR_NOERR 31

	.altmacro
.macro ISR_IRQ n
	.balign 8
isr_irq\n:	push	0
	push	\n + 48
	jmp	isr_common
.endm
.macro IRQ_ENT n
	.quad	isr_irq\n
.endm
	.set	irq_i, 0
	.rept	48
	ISR_IRQ %irq_i
	.set	irq_i, irq_i + 1
	.endr

	ISR_NOERR 240			/* VEC_SHOOTDOWN */
	ISR_NOERR 129			/* VEC_YIELD: `int $0x81` -- a kernel thread gives up the CPU */
	ISR_NOERR 239			/* VEC_TIMER: LAPIC timer tick */

isr_common:
	test	byte ptr [rsp + 24], 3		/* came from ring 3? then gs still holds the user value */
	jz	1f
	swapgs
1:	push	rax
	push	rcx
	push	rdx
	push	rbx
	push	rbp
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	push	r13
	push	r14
	push	r15
	mov	rdi, rsp			/* struct trapframe * */
	cld
	call	trap_dispatch
	mov	rsp, rax			/* the frame to resume: ours, or another thread's */
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rbp
	pop	rbx
	pop	rdx
	pop	rcx
	pop	rax
	add	rsp, 16				/* vector + error code */
	test	byte ptr [rsp + 8], 3		/* returning to ring 3? */
	jz	2f
	swapgs
2:	iretq

	.section .rodata
	.balign 8
	.globl	isr_shootdown, isr_yield, isr_timer
isr_shootdown:
	.quad	isr240
isr_yield:
	.quad	isr129
isr_timer:
	.quad	isr239
	.globl	isr_irq_table
isr_irq_table:				/* external interrupts: vectors 48..95 */
	.set	irq_i, 0
	.rept	48
	IRQ_ENT %irq_i
	.set	irq_i, irq_i + 1
	.endr
	.globl	isr_table
isr_table:
	.quad isr0, isr1, isr2, isr3, isr4, isr5, isr6, isr7
	.quad isr8, isr9, isr10, isr11, isr12, isr13, isr14, isr15
	.quad isr16, isr17, isr18, isr19, isr20, isr21, isr22, isr23
	.quad isr24, isr25, isr26, isr27, isr28, isr29, isr30, isr31

/*
 * syscall_entry -- SYSCALL lands here with the user rsp still live, interrupts masked (SFMASK), rcx = user
 * rip, r11 = user rflags.  We build the SAME frame an interrupt would (so the C side has one struct
 * trapframe for both) on this CPU's kernel stack and call syscall_dispatch().  It reports in tf->err whether
 * the return must use iretq: SYSRET with a non-canonical rcx faults in ring 0 on Intel, so that case (and any
 * case the kernel wants to change cs/ss/flags) goes through iretq.
 */
	.text
	.globl	syscall_entry
syscall_entry:
	swapgs
	mov	gs:16, rsp			/* PERCPU_USERRSP */
	mov	rsp, gs:8			/* PERCPU_KSTACK */
	push	0x23				/* ss */
	push	qword ptr gs:16			/* user rsp */
	push	r11				/* rflags */
	push	0x2B				/* cs */
	push	rcx				/* rip */
	push	0				/* err: 0 = sysretq, 1 = iretq */
	push	0x80				/* vector: a syscall */
	push	rax
	push	rcx
	push	rdx
	push	rbx
	push	rbp
	push	rsi
	push	rdi
	push	r8
	push	r9
	push	r10
	push	r11
	push	r12
	push	r13
	push	r14
	push	r15
	mov	rdi, rsp
	cld
	call	syscall_dispatch
	mov	rsp, rax			/* the frame to resume */
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rbp
	pop	rbx
	pop	rdx
	pop	rcx
	pop	rax
	cmp	qword ptr [rsp], 0x80		/* a frame that did NOT come from SYSCALL has real rcx/r11: iretq */
	jne	.Liret
	cmp	qword ptr [rsp + 8], 0
	jne	.Liret
	add	rsp, 16				/* vector, err */
	pop	rcx				/* rip */
	add	rsp, 8				/* cs */
	pop	r11				/* rflags */
	mov	rsp, [rsp]			/* user rsp (ss stays below it, unused) */
	swapgs
	sysretq
.Liret:
	add	rsp, 16
	test	byte ptr [rsp + 8], 3		/* only a return to ring 3 flips gs: a kernel frame keeps the kernel's */
	jz	1f
	swapgs
1:	iretq

/*
 * uint64_t user_enter(struct trapframe *tf) -- run tf in ring 3.  Saves the callee-saved registers and rsp in
 * gs:24 and "returns" only when something calls user_leave(code), which resumes here with rax = code.
 */
	.globl	user_enter
user_enter:
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	mov	gs:24, rsp			/* PERCPU_KCONT */
	mov	rsp, rdi
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	r11
	pop	r10
	pop	r9
	pop	r8
	pop	rdi
	pop	rsi
	pop	rbp
	pop	rbx
	pop	rdx
	pop	rcx
	pop	rax
	add	rsp, 16
	swapgs
	iretq

	.globl	user_leave
user_leave:
	mov	rsp, gs:24
	mov	rax, rdi
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	ret
