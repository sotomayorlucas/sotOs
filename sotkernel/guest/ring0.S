/* ring0.S -- a guest that is nothing but ring 0: 4 KiB of "firmware" the monitor starts at the reset vector (BIOS=<this> build_vmm.sh -).
 *
 * A Linux process cannot ask what this asks: the instructions here fault in ring 3 before the hypervisor is ever consulted.  It goes
 * to 32-bit protected mode with its own IDT, runs each instruction with a handler that records the vector, and says what happened on
 * the firmware debug port (0x402), which the monitor prints as a line.  What a processor WITHOUT the feature does is the reference:
 * #UD for an instruction CPUID says is not there, #GP for a reserved control-register bit.
 *
 *   ring0: <instruction> -> #UD | #GP | ran | vector <n>
 *
 * With -DCUT_DELIVERY (and a monitor built with VMM_TEST_PROT) it takes one timer interrupt with its stack on a page the monitor
 * watches for writes: the delivery itself is cut in two by the hypervisor, and the interrupt must still arrive, once.
 * With -DWITH_CR4_BITS it tries CR4 bits of features the guest is and is not offered.  With -DWAIT_NMI it then waits a few seconds for a non-maskable interrupt and says whether one reached it.  With -DTASK_SWITCH it
 * ends with a far jump to a task state segment, which no hypervisor here carries out.  Otherwise it ends with a reset through port
 * 0xCF9, which the monitor takes as the guest's end.
 *
 * Linked at 0xFF000 (ring0.ld, which also gives the two addresses real mode needs as offsets in segment F000): the monitor copies a small image under 1 MiB (as a chipset shadows a BIOS) and maps it under 4 GiB, where the
 * processor starts.  tools/build_ring0.sh builds it.
 */
#define VARS		0x6000			/* got (the vector taken, or 0), resume (where the handler returns to) */
#define GOT		(VARS + 0)
#define RESUME		(VARS + 4)
#define TICKS		(VARS + 8)		/* CUT_DELIVERY: how many times the timer's interrupt arrived... */
#define SEEN		(VARS + 12)		/* ...and whether the monitor had by then seen the write its delivery makes */
#define IDT		0x5000
#define STACK		0x7000

	.section .text, "ax"
	.code32
	.globl	_start, start16, gdt_ptr
_start:
start32:
	mov	$0x10, %eax
	mov	%eax, %ds
	mov	%eax, %es
	mov	%eax, %ss
	mov	$STACK, %esp

	/* an IDT of 32 interrupt gates, all to `stray`, then the three that matter */
	mov	$IDT, %edi
	mov	$32, %ecx
1:	mov	$stray, %eax
	call	gate
	add	$8, %edi
	dec	%ecx
	jnz	1b
	mov	$IDT + 2 * 8, %edi
	mov	$on_nmi, %eax
	call	gate
	mov	$IDT + 6 * 8, %edi
	mov	$on_ud, %eax
	call	gate
	mov	$IDT + 13 * 8, %edi
	mov	$on_gp, %eax
	call	gate
	lidt	idt_ptr

	mov	$s_hello, %esi
	call	puts

#define TRY(name, after)		\
	mov	$name, %esi;		\
	call	puts;			\
	movl	$0, GOT;		\
	movl	$after, RESUME

#ifndef NO_MONITOR
	/* MONITOR and MWAIT: CPUID.1:ECX bit 3 is hidden, so a processor without them: #UD */
	TRY(s_monitor, 2f)
	mov	$VARS, %eax
	xor	%ecx, %ecx
	xor	%edx, %edx
	.byte	0x0F, 0x01, 0xC8		/* monitor */
2:	call	verdict
	TRY(s_mwait, 2f)
	xor	%eax, %eax
	xor	%ecx, %ecx
	.byte	0x0F, 0x01, 0xC9		/* mwait */
2:	call	verdict
	/* RDTSCP: CPUID 0x80000001:EDX bit 27 is hidden, so: #UD.  INVLPGA is SVM's, and SVM is hidden (on Intel it never existed): #UD */
	TRY(s_rdtscp, 2f)
	.byte	0x0F, 0x01, 0xF9		/* rdtscp */
2:	call	verdict
	TRY(s_invlpga, 2f)
	mov	$VARS, %eax
	xor	%ecx, %ecx
	.byte	0x0F, 0x01, 0xDF		/* invlpga */
2:	call	verdict
#endif

#ifdef WITH_VMX_INSNS
	/* INVEPT and INVVPID: VMX is hidden, so: #UD */
	TRY(s_invept, 2f)
	mov	$VARS + 16, %eax
	xor	%ecx, %ecx
	.byte	0x66, 0x0F, 0x38, 0x80, 0x08	/* invept (%eax), %ecx */
2:	call	verdict
	TRY(s_invvpid, 2f)
	mov	$VARS + 16, %eax
	xor	%ecx, %ecx
	.byte	0x66, 0x0F, 0x38, 0x81, 0x08	/* invvpid (%eax), %ecx */
2:	call	verdict
	/* CR4.VMXE: a reserved bit on a processor without VMX, so: #GP, and the bit stays clear */
	TRY(s_cr4, 2f)
	mov	%cr4, %eax
	or	$0x2000, %eax
	mov	%eax, %cr4
2:	call	verdict
	mov	%cr4, %eax
	test	$0x2000, %eax
	mov	$s_cr4_clear, %esi
	jz	3f
	mov	$s_cr4_set, %esi
3:	call	puts
#endif

#ifdef WITH_CR4_BITS
	/* CR4 bits.  One of a feature CPUID offers this guest (DE, debugging extensions) goes in and reads back.  One of a feature it does
	 * not (UMIP, XSAVE, protection keys, SMX) is reserved on the processor CPUID describes: #GP, and the bit stays clear.  GETSEC without
	 * CR4.SMXE is #UD. */
#define CR4_TRY(name, bit)		\
	TRY(name, 2f);			\
	mov	%cr4, %eax;		\
	or	$(1 << bit), %eax;	\
	mov	%eax, %cr4;		\
2:	call	verdict
	CR4_TRY(s_cr4_de, 3)
	mov	%cr4, %eax
	test	$(1 << 3), %eax
	mov	$s_de_set, %esi
	jnz	3f
	mov	$s_de_clear, %esi
3:	call	puts
	mov	%cr4, %eax
	and	$~(1 << 3), %eax
	mov	%eax, %cr4
	CR4_TRY(s_cr4_umip, 11)
	CR4_TRY(s_cr4_osxsave, 18)
	CR4_TRY(s_cr4_pke, 22)
	CR4_TRY(s_cr4_smxe, 14)
	mov	%cr4, %eax
	test	$((1 << 11) | (1 << 18) | (1 << 22) | (1 << 14)), %eax
	mov	$s_hid_clear, %esi
	jz	3f
	mov	$s_hid_set, %esi
3:	call	puts
	TRY(s_getsec, 2f)
	xor	%eax, %eax
	xor	%ebx, %ebx
	.byte	0x0F, 0x37			/* getsec, leaf 0 (CAPABILITIES) */
2:	call	verdict
#endif

#ifdef CUT_DELIVERY
	/* H-035 · An interrupt whose delivery is cut in two.  The timer's interrupt goes to vector 0x20; the page the stack is on is then
	 * made read-only for the monitor to watch, and nothing here touches the stack or writes a variable until the interrupt has come.
	 * Its delivery is then the first write to the page: the processor leaves for the hypervisor with the delivery half done, the
	 * monitor notes the write and gives the page back, and the interrupt must still arrive, once.  on_tick asks the monitor what it
	 * had seen by then. */
	mov	$IDT + 0x20 * 8, %edi
	mov	$on_tick, %eax
	call	gate
	lidt	idt_ptr_tick
	movl	$0, TICKS
	movl	$0, SEEN
	mov	$0x11, %al			/* the two interrupt controllers, as a firmware sets them: IRQ0 at vector 0x20, and only IRQ0 open */
	out	%al, $0x20
	out	%al, $0xA0
	mov	$0x20, %al
	out	%al, $0x21
	mov	$0x28, %al
	out	%al, $0xA1
	mov	$4, %al
	out	%al, $0x21
	mov	$2, %al
	out	%al, $0xA1
	mov	$1, %al
	out	%al, $0x21
	out	%al, $0xA1
	mov	$0xFE, %al
	out	%al, $0x21
	mov	$0xFF, %al
	out	%al, $0xA1
	mov	$s_cut, %esi
	call	puts
	mov	$0x30, %al			/* the timer, channel 0, mode 0: one interrupt 10 ms from now, and no other */
	out	%al, $0x43
	mov	$0x9C, %al
	out	%al, $0x40
	mov	$0x2E, %al
	out	%al, $0x40
	mov	$(STACK - 1) >> 12, %eax	/* the frame the stack is on: read-only from here on.  No call, no push, no variable written */
	mov	$0x5E4, %edx
	out	%eax, %dx
	sti
	rdtsc
	shrd	$24, %edx, %eax			/* the clock in units of 2^24 ticks: some 5 ms */
	mov	%eax, %ebx
1:	cmpl	$0, TICKS			/* reading the page is allowed */
	jne	2f
	rdtsc
	shrd	$24, %edx, %eax
	sub	%ebx, %eax
	cmp	$64, %eax			/* a third of a second, thirty times what the timer was asked for */
	jb	1b
2:	mov	$0x5E8, %edx			/* three trips through the hypervisor with interrupts open: a second copy of the interrupt would come in one of them */
	in	%dx, %eax
	in	%dx, %eax
	in	%dx, %eax
	cli
	mov	$1, %eax			/* writes the monitor has seen so far, asked before this code makes one of its own */
	out	%eax, %dx
	in	%dx, %eax
	mov	%eax, %edi
	mov	TICKS, %eax
	mov	$s_cut_twice, %esi
	cmp	$1, %eax
	ja	4f
	je	3f
	mov	$s_cut_never, %esi		/* none: was its delivery cut (the monitor saw the write), or was none sent? */
	test	%edi, %edi
	jnz	4f
	mov	$s_cut_none, %esi
	jmp	4f
3:	mov	$s_cut_once, %esi
	cmpl	$1, SEEN
	je	4f
	mov	$s_cut_whole, %esi
4:	call	puts
#endif

#ifdef WAIT_NMI
	/* a few seconds in which somebody outside sends an NMI: on_nmi says so if it gets here */
	mov	$s_wait, %esi
	call	puts
	rdtsc
	mov	%edx, %ebx			/* the high half moves once every 2^32 ticks: a second or so */
4:	pause
	rdtsc
	sub	%ebx, %edx
	cmp	$WAIT_NMI, %edx
	jb	4b
	mov	$s_no_nmi, %esi
	call	puts
#endif

#ifdef TASK_SWITCH
	/* a hardware task switch (32-bit systems use one for their double-fault handler): the processor always hands it to the hypervisor */
	mov	$s_task, %esi
	call	puts
	ljmp	$0x18, $0
	mov	$s_task_back, %esi
	call	puts
#endif

	mov	$s_done, %esi
	call	puts
reset:
	mov	$0xCF9, %edx
	mov	$6, %al
	out	%al, %dx
5:	hlt
	jmp	5b

/* what the instruction just tried did: the vector its handler recorded, or nothing */
verdict:
	mov	GOT, %eax
	mov	$s_ran, %esi
	test	%eax, %eax
	jz	6f
	mov	$s_ud, %esi
	cmp	$6, %eax
	je	6f
	mov	$s_gp, %esi
	cmp	$13, %eax
	je	6f
	mov	$s_other, %esi
6:	jmp	puts

/* an interrupt gate at (%edi) to the handler in %eax */
gate:
	mov	%ax, (%edi)
	movw	$8, 2(%edi)
	movw	$0x8E00, 4(%edi)
	shr	$16, %eax
	mov	%ax, 6(%edi)
	ret

puts:
	mov	$0x402, %edx
7:	lodsb
	test	%al, %al
	jz	8f
	out	%al, %dx
	jmp	7b
8:	ret

on_ud:
	movl	$6, GOT
	jmp	9f
on_gp:
	movl	$13, GOT
	add	$4, %esp			/* its error code */
9:	mov	RESUME, %eax
	mov	%eax, (%esp)			/* back to after the instruction, whatever its length */
	iret
#ifdef CUT_DELIVERY
on_tick:					/* here the stack can be written again: the monitor gave the page back when it saw the delivery's write */
	push	%eax
	push	%edx
	incl	TICKS
	mov	$0x5E8, %edx
	mov	$1, %eax			/* the monitor's count of writes to a watched page: this delivery's, and no other */
	out	%eax, %dx
	in	%dx, %eax
	cmp	$1, %eax
	jne	1f
	mov	$5, %eax			/* what it was: a write (bit 1)... */
	out	%eax, %dx
	in	%dx, %eax
	test	$2, %eax
	jz	1f
	mov	$4, %eax			/* ...to the stack's frame */
	out	%eax, %dx
	in	%dx, %eax
	cmp	$(STACK - 1) >> 12, %eax
	jne	1f
	movl	$1, SEEN
1:	mov	$0x20, %al			/* end of interrupt */
	out	%al, $0x20
	pop	%edx
	pop	%eax
	iret
#endif
on_nmi:
	mov	$s_nmi, %esi
	call	puts
	jmp	reset
stray:
	mov	$s_stray, %esi
	call	puts
	jmp	reset

s_hello:	.asciz	"ring0: a guest in ring 0, protected mode\n"
s_monitor:	.asciz	"ring0: MONITOR"
s_mwait:	.asciz	"ring0: MWAIT"
s_rdtscp:	.asciz	"ring0: RDTSCP"
s_invlpga:	.asciz	"ring0: INVLPGA"
s_invept:	.asciz	"ring0: INVEPT"
s_invvpid:	.asciz	"ring0: INVVPID"
s_cr4:		.asciz	"ring0: CR4.VMXE written"
s_cr4_clear:	.asciz	"ring0: CR4.VMXE reads back clear\n"
s_cr4_set:	.asciz	"ring0: CR4.VMXE reads back SET\n"
s_cr4_de:	.asciz	"ring0: CR4.DE written"
s_de_set:	.asciz	"ring0: CR4.DE reads back set\n"
s_de_clear:	.asciz	"ring0: CR4.DE reads back CLEAR\n"
s_cr4_umip:	.asciz	"ring0: CR4.UMIP written"
s_cr4_osxsave:	.asciz	"ring0: CR4.OSXSAVE written"
s_cr4_pke:	.asciz	"ring0: CR4.PKE written"
s_cr4_smxe:	.asciz	"ring0: CR4.SMXE written"
s_hid_clear:	.asciz	"ring0: the CR4 bits CPUID hides read back clear\n"
s_hid_set:	.asciz	"ring0: a CR4 bit CPUID hides reads back SET\n"
s_getsec:	.asciz	"ring0: GETSEC"
s_ud:		.asciz	" -> #UD\n"
s_gp:		.asciz	" -> #GP\n"
s_ran:		.asciz	" -> ran\n"
s_other:	.asciz	" -> another exception\n"
s_wait:		.asciz	"ring0: waiting for an NMI\n"
s_nmi:		.asciz	"ring0: an NMI reached the guest\n"
s_no_nmi:	.asciz	"ring0: no NMI reached the guest\n"
s_stray:	.asciz	"ring0: an exception nobody expected\n"
s_task:		.asciz	"ring0: a far jump to a task state segment\n"
s_task_back:	.asciz	"ring0: the far jump to a task state segment came back\n"
#ifdef CUT_DELIVERY
s_cut:		.asciz	"ring0: waiting for the timer's interrupt with the stack's page read-only\n"
s_cut_once:	.asciz	"ring0: the interrupt cut off mid-delivery arrived once, after the monitor saw its write to the stack's page\n"
s_cut_whole:	.asciz	"ring0: the interrupt arrived once, but the monitor had NOT seen a write to the stack's page: nothing was cut\n"
s_cut_never:	.asciz	"ring0: the interrupt cut off mid-delivery NEVER arrived (the monitor saw its write to the stack's page)\n"
s_cut_none:	.asciz	"ring0: no interrupt was sent at all\n"
s_cut_twice:	.asciz	"ring0: the interrupt cut off mid-delivery arrived MORE THAN ONCE\n"
#endif
s_done:		.asciz	"ring0: done\n"

	.balign	8
gdt:
	.quad	0
	.quad	0x00CF9B000000FFFF		/* 0x08: code, flat, 32 bits */
	.quad	0x00CF93000000FFFF		/* 0x10: data, flat */
	.quad	0x0000890080000067		/* 0x18: an available 32-bit TSS at 0x8000 */
gdt_ptr:
	.word	. - gdt - 1
	.long	gdt
idt_ptr:
	.word	32 * 8 - 1
	.long	IDT
#ifdef CUT_DELIVERY
idt_ptr_tick:
	.word	33 * 8 - 1			/* ...and vector 0x20 */
	.long	IDT
#endif

/* real mode, as after a reset: load the GDT, turn protection on, jump to 32 bits */
	.code16
start16:
	cli
	lgdtl	%cs:gdt_ptr_rm
	mov	%cr0, %eax
	or	$1, %eax
	mov	%eax, %cr0
	ljmpl	$8, $start32

/* the reset vector: F000:FFF0, the last 16 bytes under 4 GiB */
	.section .reset, "ax"
	.code16
	ljmp	$0xF000, $start16_rm
	.balign	16, 0x90
