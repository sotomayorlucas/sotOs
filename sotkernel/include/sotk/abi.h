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
#define SOT_IPC_NB	(1ULL << 62)	/* ORed into the slot in rdi: Send/Recv never block */
#define SOT_SYS_OBJ	14	/* kernel objects: rdi = SOT_OBJ_* operation, rsi/rdx/r8/r9 = its arguments */

/* ---- SOT_SYS_OBJ operations.  A "slot" is an index into the calling process's capability space. ---- */
#define SOT_OBJ_ARENA	1	/* rsi = untyped slot, rdx = pages, r8 = dest slot: a new arena carved from the untyped */
#define SOT_OBJ_RETYPE	2	/* rsi = arena slot, rdx = type, r8 = pages, r9 = dest slot: a zeroed object */
#define SOT_OBJ_COPY	3	/* rsi = src slot, rdx = dest slot, r8 = rights mask, r9 = badge (endpoints and notifications): a derived capability */
#define SOT_OBJ_DELETE	4	/* rsi = slot */
#define SOT_OBJ_REVOKE	5	/* rsi = slot: delete every capability derived from it */
#define SOT_OBJ_MAP	6	/* rsi = frame slot, rdx = va, r8 = rights (SOT_R/W/X), r9 = VSpace slot or SOT_CNODE_SELF */
#define SOT_OBJ_UNMAP	7	/* rsi = va, rdx = VSpace slot or SOT_CNODE_SELF */
#define SOT_OBJ_KILL	8	/* rsi = arena slot: every object in it dies; its frames are unmapped everywhere */
#define SOT_OBJ_REAP	9	/* rsi = arena slot: give the memory back (only after the kill was acknowledged) */
#define SOT_OBJ_TCB_START 11	/* rsi = tcb slot, rdx = entry, r8 = stack top, r9 = priority: run a thread in the caller's space */
#define SOT_OBJ_REGS_READ 13	/* rsi = tcb slot, rdx = struct sot_regs *: registers of a thread waiting for its fault handler */
#define SOT_OBJ_REGS_WRITE 14	/* same, the other way; rip/rsp must stay in user space, rflags is sanitized */
#define SOT_OBJ_CNODE_COPY 15	/* rsi = struct sot_cnode_op *: derive a capability from one CNode's slot into another's (Copy/Mint) */
#define SOT_OBJ_CNODE_DELETE 16	/* rsi = struct sot_cnode_op *: only dst_cnode/dst_idx are read */
#define SOT_OBJ_CNODE_REVOKE 17	/* same */
#define SOT_OBJ_TCB_CONFIGURE 18 /* rsi = tcb slot, rdx = struct sot_tcb_cfg * */
#define SOT_OBJ_TCB_RESUME 19	/* rsi = tcb slot: start the thread it describes */
#define SOT_OBJ_FRAME_ADDR 20	/* rsi = frame slot: rax = its physical address (what a DMA engine needs) */
#define SOT_OBJ_SET_IPCBUF 21	/* rsi = va of this thread's struct sot_ipcbuf (8-aligned, inside one page, mapped by the caller) */
#define SOT_OBJ_IOPORT_IN 22	/* rsi = IOPort slot, rdx = port, r8 = size (1, 2, 4): rax = value */
#define SOT_OBJ_IOPORT_OUT 23	/* rsi = IOPort slot, rdx = port, r8 = size, r9 = value */
#define SOT_OBJ_IOPORT_MINT 24	/* rsi = IOPort slot, rdx = dest slot, r8 = first, r9 = last: a narrower capability */
#define SOT_OBJ_DEVFRAME 25	/* rsi = DevMem slot, rdx = physical address (page aligned, not RAM), r8 = pages, r9 = dest slot */
#define SOT_OBJ_IRQ_BIND 26	/* rsi = IRQCtl slot, rdx = ISA irq 0..15, r8 = notification slot (W), r9 = dest slot for the handler */
#define SOT_OBJ_IRQ_ACK	27	/* rsi = IRQ handler slot: unmask the line again (it is masked while a signal is pending) */
#define SOT_OBJ_UNMAP_FRAME 28	/* rsi = frame slot: unmap everything that capability mapped (page unmap) */
#define SOT_OBJ_UT_SPLIT 29	/* rsi = untyped slot, rdx = pages, r8 = dest slot: a new untyped with that many pages of the source's budget */
#define SOT_OBJ_UT_INFO	30	/* rsi = untyped slot: rax = pages of budget left */
#define SOT_OBJ_SAVE_CALLER 31	/* rsi = dest slot: the reply to the last Call received, as a capability (Send on it answers once) */
#define SOT_OBJ_SET_TLS	32	/* rsi = TLS base for the calling thread */
#define SOT_OBJ_TCB_SUSPEND 33	/* rsi = tcb slot: stop the thread; a waiting call is cancelled and retried on resume */
#define SOT_OBJ_VS_ALLOW_WX 34	/* rsi = VSpace slot, rdx = 0/1: may its mappings be writable and executable at once (a guest's space) */
#define SOT_OBJ_IRQ_GET	35	/* rsi = IRQCtl slot, rdx = gsi | level << 8 | active_low << 9, r8 = dest slot: an unbound handler */
#define SOT_OBJ_IRQ_SET	36	/* rsi = handler slot, rdx = notification slot (W): bind and unmask */
#define SOT_OBJ_TCB_FLAGS 37	/* rsi = tcb slot, rdx = flags to clear, r8 = flags to set: rax = the flags now (2 = Linux ABI, syscalls become faults) */
#define SOT_OBJ_IRQ_CLEAR 38	/* rsi = handler slot: unbind it from its notification */
#define SOT_OBJ_DUMMY	39	/* rsi = dest slot: a placeholder capability (invoking it is answered by the runtime) */
#define SOT_OBJ_TCB_BIND_SELF 40 /* rsi = tcb slot (unstarted): it now names the calling thread */
#define SOT_OBJ_SLOT_TYPE 41	/* rsi = slot: rax = 0 if empty, else a non-zero code for what it holds */
#define SOT_OBJ_ISSUE	42	/* rsi = struct sot_issue *: an IOPort or IRQ-handler capability into a slot of any CNode the caller may write */
#define SOT_OBJ_RETYPE2	43	/* rsi = struct sot_retype *: retype from an arena or a budget into any CNode we may write */
#define SOT_OBJ_UT_RESET 44	/* rsi = untyped slot: destroy every object made from it (revoke on an untyped) */
#define SOT_OBJ_ARENA_RESET 45	/* rsi = arena slot: destroy everything in the arena and give the slot a fresh, empty arena of the same size (revoke on an untyped) */
/* SONDEO DEL ENTORNO · cuantas veces un hilo pregunto por el hipervisor y el kernel se lo emulo.  Es SOLO LECTURA
 * y no limpia nada: los contadores son acumulativos, asi que quien muestrea de a saltos no pierde nada -- la
 * diferencia contra su lectura anterior es el delta.  Las dos cuentas vuelven empaquetadas en rax para no gastar un
 * copy_to_user en el presupuesto del kernel: CPUID en los 32 bits altos, RDTSC/RDTSCP en los bajos.
 * `rsi` = slot del TCB.  Un hilo sin arrancar contesta 0. */
#define SOT_OBJ_TCB_PROBES 47	/* rsi = tcb slot: rax = (cpuid << 32) | rdtsc */
/* El estado x87/SSE de un hilo (el area FXSAVE, 512 bytes), lo que REGS_READ/REGS_WRITE son para los registros generales: de un hilo
 * que no corre (parado, esperando IPC o a su fault handler), o de uno sin arrancar, que empieza con lo que FPU_WRITE le dejo.  Hace falta
 * para fork (el hijo tiene que ver los xmm del padre: el compilador guarda constantes ahi a traves de una syscall) y para el frame de
 * una señal (el handler no puede pisarle los xmm al codigo interrumpido).  MXCSR se sanea: sus bits reservados harian fallar al kernel
 * al restaurarlo. */
#define SOT_OBJ_FPU_READ 48	/* rsi = tcb slot, rdx = buffer de 512 bytes */
#define SOT_OBJ_FPU_WRITE 49	/* rsi = tcb slot, rdx = buffer de 512 bytes */
#define SOT_OBJ_TCB_CPUTIME 50	/* rsi = tcb slot: rax = nanosegundos de CPU que el hilo lleva ejecutados (los ciclos que sched_switch le cierra en
				 * cada cambio, convertidos con tsc_hz).  Solo lectura; un TCB sin hilo vivo es error, como TCB_PROBES. */
#define SOT_OBJ_SET_FAULTFRAME 46 /* rsi = frame slot (a writable Frame capability of the CALLING thread's choosing), or ~0 to clear: the calling thread, as a
				 * fault handler, gets the saved register frame of an UnknownSyscall fault WRITTEN INTO THAT FRAME instead of copied into its IPC buffer */
/* A fault message delivered through the frame carries this bit in its label (above the fault kind and vector), length 3 (the first
 * three words still travel in registers), and the 19 words of the frame (struct sot_faultframe, the same order as the IPC
 * message words MR0..MR18) are at the start of the registered frame.  If the frame is gone (its arena was killed) or none was
 * registered, the message arrives as before, length 19, through the IPC buffer: a handler must read both. */
#define SOT_FAULT_FRAME (1ULL << 16)
#define SOT_FAULTFRAME_WORDS 19
#define SOT_MAP_REMAP 0x100	/* SOT_OBJ_MAP rights word: mapping a frame again where it already is replaces that mapping (remap) */
#define SOT_SLOT_UNTYPED 5	/* SOT_OBJ_SLOT_TYPE results: 0 = empty */
#define SOT_SLOT_ARENA	6
#define SOT_MAX_THREADS	64	/* threads in the whole system; TCB_RESUME of one more answers -SOT_ENOMEM */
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
/* A Reply to a thread waiting on an UnknownSyscall fault with this label and at least one word completes the syscall in the same
 * entry: rax = word 0, rip moves past the syscall instruction, rcx/r11 mirror rip/rflags as SYSRET would, every other register is
 * left as the thread had it.  Any other label resumes it as the handler left its registers (REGS_WRITE). */
#define SOT_REPLY_SYSRET 0x53

#define SOT_CNODE_SELF (~0ULL)	/* in a CNode operand: the caller's own capability space */
struct sot_cnode_op {
	uint64_t dst_cnode, dst_idx, src_cnode, src_idx, rights, badge;
};

#define SOT_TCB_SOTFAULT 2	/* struct sot_tcb_cfg.flags: its faults reach the handler in the fault-frame layout (UnknownSyscall, VMFault, UserException) */
#define SOT_TCB_VTSC 4		/* struct sot_tcb_cfg.flags: its RDTSC/RDTSCP (and CPUID) show a virtual clock: the kernel's emulation cost is hidden; TCB_FLAGS bit 16 */
#define SOT_TCB_INTERCEPT 1	/* struct sot_tcb_cfg.flags: every syscall of the thread is a fault */
#define SOT_CFG_SPACE	1	/* cnode, vspace, fault, flags */
#define SOT_CFG_PRIO	2
#define SOT_CFG_CTX	4	/* entry, sp, arg */
#define SOT_CFG_IPCBUF	8
#define SOT_CFG_TLS	16
#define SOT_CFG_CPUPROF	32	/* cpu_profile */
#define SOT_CFG_ALL	63

/* ---- EL PERFIL DE CPU de un hilo · que procesador ve cuando ejecuta CPUID.
 *
 * Los datos vienen de ARRIBA, no de una tabla del kernel: el procesador que declara una persona vive en UN archivo de su propio
 * lado (src/lucas/hw_identity.h para las personas Linux, dave/deception/hw_persona.h para daVE) y lo leen tambien su
 * /proc/cpuinfo y su tabla SMBIOS.  Copiarlo aqui seria el mismo hecho en dos sitios: en cuanto uno cambie, el programa que
 * compare CPUID con /proc/cpuinfo ve dos procesadores, que es exactamente el delator que esto viene a cerrar.
 *
 * `hide_hv` y el modelo son EJES DISTINTOS.  Una caja NT se presenta como una maquina sin hipervisor (hide_hv = 1) y una caja
 * Linux como el invitado KVM que es (hide_hv = 0), pero las dos necesitan que el modelo sea el que declara su propio cpuinfo:
 * sin perfil, las dos mostraban el procesador del ANFITRION.  Un hilo sin perfil no paga nada — CPUID no falla para el. ---- */
struct sot_cpu_profile {
	uint32_t sig;		/* CPUID.1:EAX · familia, modelo, stepping; 0 = el del anfitrion */
	uint32_t hide_hv;	/* 1 = hoja 1 ECX bit 31 en 0 y las hojas 0x4xxxxxxx tapadas: una maquina sin hipervisor */
	char	 brand[48];	/* la marca de las hojas 0x80000002..4 (48 bytes, con NUL); vacia = la del anfitrion */
};
struct sot_tcb_cfg {
	uint64_t mask;		/* which of the fields below apply (SOT_CFG_*); the others are left as they are */
	uint64_t cnode;		/* slot of a CNode capability (R+W), or SOT_CNODE_SELF: the thread's capability space */
	uint64_t vspace;	/* slot of a VSpace capability (W), or SOT_CNODE_SELF: the thread's address space */
	uint64_t fault;		/* slot, IN THE THREAD'S NEW CNODE (by index), of an endpoint capability (W) that receives its faults; 0 = none */
	uint64_t prio;		/* 1..20 */
	uint64_t flags;
	uint64_t entry, sp, arg;	/* rip, rsp and rdi at the first instruction */
	uint64_t ipcbuf;	/* user va of its IPC buffer, 0 = none */
	uint64_t tls;		/* its TLS base (IA32_FS_BASE) */
	uint64_t cpu_profile;	/* user va of a struct sot_cpu_profile, 0 = none (the thread sees the host's processor and CPUID does not fault for it) */
};

/* ---- IPC messages, in the layout the legacy shim expects, so it needs no translation.  rsi = info: length in words (bits 0..6, at most
 * SOT_MSG_MAX), number of capabilities (bits 7..8, at most 3), label (bits 12..63).  rdx, r8, r9 = words 0..2; words 3.. are
 * read from the sender's IPC buffer and written to the receiver's (each in its own address space).  Capabilities are the
 * sender's slot indices in caps[] and arrive in the receiver's slots recv_index, recv_index + 1, ... (a slot that is not free
 * is skipped); the receiver's info says how many arrived.  Capabilities travel only through an endpoint capability that
 * carries the grant right; a thread without an IPC buffer gets the registers only. ---- */
#define SOT_MSG_MAX	120
#define SOT_INFO(label, len, ncaps) ((uint64_t)(label) << 12 | (uint64_t)(ncaps) << 7 | (uint64_t)(len))
#define SOT_INFO_LABEL(i) ((uint64_t)(i) >> 12)
#define SOT_INFO_LEN(i)	((uint64_t)(i) & 0x7F)
#define SOT_INFO_NCAPS(i) (((uint64_t)(i) >> 7) & 3)
#define SOT_KEEP_BADGE (~0ULL)	/* sot_cnode_op.badge: the copy keeps the source's badge */
#define SOT_GRANT	8	/* rights bit for COPY on endpoints/notifications: the copy may carry capabilities through IPC */

struct sot_ipcbuf {			/* == sot_IPCBuffer (x86_64): 1024 bytes */
	uint64_t tag;
	uint64_t mr[SOT_MSG_MAX];	/* mr[0..2] travel in registers; only mr[3..] are read and written here */
	uint64_t user_data;
	uint64_t caps[3];		/* sender: slots to send */
	uint64_t recv_cnode, recv_index, recv_depth;	/* receiver: first slot for capabilities that arrive (cnode/depth unused) */
};
_Static_assert(sizeof(struct sot_ipcbuf) == 1024, "the IPC buffer is 1 KiB");

#define SOT_ISSUE_IOPORT 1
#define SOT_ISSUE_IRQ	2
struct sot_issue {
	uint64_t kind;
	uint64_t src;		/* the IOPort / IRQCtl slot it is made from (in the caller's cspace) */
	uint64_t dst_cnode, dst_idx;	/* where it goes: a CNode slot (or SOT_CNODE_SELF) and an index in it */
	uint64_t a, b;		/* IOPort: first, last.  IRQ: a = gsi | level << 8 | active_low << 9 */
};

struct sot_retype {
	uint64_t src;		/* an arena or an untyped (budget) slot of the caller */
	uint64_t type, pages;	/* SOT_T_*, and the object's size in pages */
	uint64_t dst_cnode, dst_idx;	/* where the capability goes */
};

struct sot_regs {
	uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rsp, rflags;
	uint64_t fs_base, gs_base;	/* sot_UserContext's last two fields */
};

#define SOT_R		1
#define SOT_W		2
#define SOT_X		4

/* object types (same numbers as the kernel's enum obj_type) */
/* ---- VMX (the optional module, SOTK_VMX=1): one guest machine with one vCPU.  rsi = the DEVMEM slot in every operation (the authority
 * to run guests); a kernel without the module answers -SOT_ENOSYS.  The guest's devices are the caller's job: the kernel serves the
 * exits that are only the CPU (CPUID, MSRs, the interrupt window) and hands back the rest. ---- */
#define SOT_OBJ_VM_MAP	51	/* rdx = frame slot, r8 = guest-physical address (4 KiB aligned), r9 = byte offset into the frame: the rest of the frame becomes
			 * guest RAM there (EPT, write-back; 2 MiB pages where both sides are 2 MiB aligned, so a caller that wants them offsets to align) */
#define SOT_OBJ_VM_SET	52	/* rdx = struct sot_vm_state *: the vCPU's whole state (segments, control registers, general registers) */
#define SOT_OBJ_VM_GET	53	/* rdx = struct sot_vm_state *: the same, read back */
#define SOT_OBJ_VM_RUN	54	/* rdx = struct sot_vm_run *: run the vCPU until something needs the caller; why comes back in *run */
#define SOT_OBJ_VM_PROT	55	/* rdx = guest-physical address, r8 = bytes (both 4 KiB aligned), r9 = SOT_R | SOT_W | SOT_X: what the guest may do with
			 * that memory from now on.  It must be mapped (VM_MAP); a 2 MiB page is split.  SOT_R is required: nested paging on AMD
			 * cannot take read away and leave the page present, so the contract is the common part (read-only, no-execute, or both).
			 * An access the permissions forbid ends the run with SOT_VMEXIT_EPT_PERM.  -SOT_EINVAL changes nothing. */

struct sot_vm_seg {
	uint64_t	base;
	uint32_t	limit, ar;	/* ar: the VMCS access-rights format (type, S, DPL, P, AVL, L, D/B, G; bit 16 = unusable) */
	uint16_t	sel, pad[3];
};

struct sot_vm_state {
	uint64_t	gpr[16];	/* hardware order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
	uint64_t	rip, rflags, cr0, cr2, cr3, cr4, efer;
	struct sot_vm_seg es, cs, ss, ds, fs, gs, ldtr, tr;
	uint64_t	gdtr_base, idtr_base;
	uint32_t	gdtr_limit, idtr_limit;
};

#define SOT_VM_CRYSTAL_HZ	25000000	/* the core crystal CPUID leaf 0x15 announces; the guest's local APIC timer counts at this rate */

#define SOT_VMEXIT_IO		1	/* the guest did IN or OUT: io_port, io_size, io_in; for OUT io_value is what it wrote.  For INS/OUTS (io_str bit 0) io_addr is
				 * the linear address of the buffer and io_count the elements asked for (bit 1: REP; bit 2: DF); complete with io_done = 1 and
				 * io_value = how many were done: the kernel moves rsi/rdi/rcx and, when all are done, rip */
#define SOT_VMEXIT_HLT		2	/* the guest executed HLT (rip is already past it) */
#define SOT_VMEXIT_INTR		3	/* a host interrupt arrived while the guest ran: nothing to do but call again */
#define SOT_VMEXIT_EPT		4	/* the guest touched a guest-physical address nothing maps: gpa, qual */
#define SOT_VMEXIT_SHUTDOWN	5	/* triple fault */
#define SOT_VMEXIT_ERROR	6	/* the module cannot go on.  qual says why in the processor's own numbers, so what it means depends on the vendor.  Intel: the
				 * VMX exit reason (bits 31 and 40 set: the entry failed on the guest state), or bit 32 set and the VM-instruction error in
				 * the low half when VMLAUNCH/VMRESUME itself failed.  AMD: the SVM exit code (all ones: VMRUN refused the guest state) */
#define SOT_VMEXIT_EPT_PERM	7	/* the guest touched mapped memory in a way SOT_OBJ_VM_PROT forbids: gpa; qual bit 0 a read, bit 1 a write, bit 2 an
				 * instruction fetch; rip and the rest of the state as on SOT_VMEXIT_EPT; gla where the CPU gives it.  Nothing was done:
				 * the instruction runs again when the run is called again, so the caller changes the permissions first */
#define SOT_VMEXIT_STEP		8	/* a run with `step` set: the guest executed one instruction, or took one interrupt or exception (rip is then at the
				 * handler's first instruction).  rip and the rest of the state as on SOT_VMEXIT_EPT */

struct sot_vm_run {
	int32_t		inject;		/* in: an external-interrupt vector to deliver as soon as the guest can take it, or -1 */
	uint32_t	io_done;	/* in: 1 = the I/O exit last returned is now served (io_value is the result of an IN) */
	uint64_t	io_value;	/* in: the IN result; out: the OUT value */
	uint32_t	reason;		/* out: SOT_VMEXIT_* */
	uint32_t	io_port, io_size, io_in, io_str;
	uint64_t	io_addr, io_count;
	uint64_t	qual, gpa;
	uint32_t	injected;	/* out: 1 = the interrupt asked for in `inject` was delivered to the guest during this run */
	uint32_t	step_int3;	/* in: 1 = an INT3 in the guest is stepped over instead of delivered (a guest that runs with no debugger and must not turn a debug break into a second crash) */
	uint64_t	exits_cpu;	/* out: exits the kernel served itself since the last return (CPUID, MSR, ...) */
	/* out, on SOT_VMEXIT_EPT: the guest as the monitor needs it to decode the instruction that touched `gpa` (the access size and the
	 * register are in the instruction; the address is `gpa`).  `qual` bit 1 is a write. */
	uint64_t	rip, cr0, cr3, cr4, efer, gpr[16];
	uint32_t	instr_len, cs_ar;
	/* in: complete the MMIO access the last run returned: put wr_val in register wr_reg (hardware order, as gpr[]) and move rip on */
	uint32_t	wr_valid, wr_reg, rip_adv, pad2;
	uint64_t	wr_val;
	/* in: the TSC value (the host's) at which this run must end with SOT_VMEXIT_INTR even if the guest keeps running: the monitor's
	 * next timer.  0 = none.  Enforced by the VMX preemption timer where the CPU has one. */
	uint64_t	deadline;
	/* the guest's CR8, the task priority (bits 3:0), in and out: CR8 accesses exit to the kernel, which keeps the value.  irr_cls (in) is
	 * 1 + the class (vector >> 4) of the highest interrupt the monitor holds, 0 = none: a CR8 write that lets it through ends the run with
	 * SOT_VMEXIT_INTR.  An interrupt `inject` waits while its class is not above the priority. */
	int32_t		tpr, irr_cls;
	/* out, on SOT_VMEXIT_EPT_PERM: the guest-linear address of the access, where the CPU reports one (gla_valid = 1; Intel does, for
	 * most accesses; AMD never does).  in, `step`: 1 = run one guest instruction and come back with SOT_VMEXIT_STEP.  The guest cannot
	 * tell: its own single-stepping (RFLAGS.TF) traps as it would, and the time out of the guest does not show on its TSC (nor does that
	 * of a SOT_VMEXIT_EPT_PERM).  A run may end for another reason first (an I/O exit, a host interrupt): the step has then not
	 * happened, and the caller asks again.  Intel: the monitor trap flag.  AMD: not implemented, -SOT_ENOSYS (and on a CPU without the flag). */
	uint64_t	gla;
	uint32_t	gla_valid, step;
};

#define SOT_T_FRAME	1
#define SOT_T_CNODE	2
#define SOT_T_TCB	3
#define SOT_T_ENDPOINT	4
#define SOT_T_PORTAL	5
#define SOT_T_NOTIFICATION 6
#define SOT_T_VSPACE	7

#define SOT_ROOT_UNTYPED_SLOT 1003	/* the whole memory pool */
#define SOT_ROOT_VSPACE_SLOT 1005	/* a capability for the root task's own address space */
#define SOT_ROOT_CNODE_SLOT 1004	/* a capability to the root task's own CNode */
#define SOT_ROOT_IOPORT_SLOT 1000	/* all 65536 ports */
#define SOT_ROOT_IRQCTL_SLOT 1001
#define SOT_ROOT_DEVMEM_SLOT 1002

/* ---- errors (returned negated in rax) ---- */
#define SOT_EPERM	1
#define SOT_ENOTEP	253	/* Call/Send on a capability that is not an endpoint, notification or reply: a kernel-object invocation */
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
	uint64_t	pool_paddr;	/* the memory the kernel manages as arenas: physical address and pages (the root task's untyped) */
	uint64_t	pool_pages;
	uint64_t	root_slots;	/* size of the root task's capability space */
};

#endif /* SOTK_ABI_H */
