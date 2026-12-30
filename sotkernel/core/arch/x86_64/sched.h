/*
 * sched.h -- threads and the scheduler (roadmap F3).  One kernel stack per thread; a thread's saved context is a
 * struct trapframe at the top of that stack, so every switch is "resume another frame" through the ordinary
 * interrupt/syscall exit path.  Priorities 0 (lowest, the idle thread) .. SCHED_PRIOS-1, round robin within one.
 */
#ifndef SOTK_SCHED_H
#define SOTK_SCHED_H

#include <stdint.h>

#include "idt.h"
#include "uspace.h"

#define SCHED_PRIOS	32
#define MAX_THREADS	64		/* = SOT_MAX_THREADS (sotk/abi.h) */
#define TSTACK_SIZE	8192
#define TICK_HZ		1000

enum tstate { TS_FREE = 0, TS_RUNNABLE, TS_RUNNING, TS_BLOCKED, TS_DEAD };

/* A thread named by (id, generation): the generation moves when the slot is freed, so an old name never
 * reaches a new thread that reuses the slot (the same idea as the arena epoch). */
struct tref {
	uint32_t	id;
	uint32_t	gen;
};

struct cspace;

enum wait_kind { W_NONE = 0, W_SLEEP, W_RECV, W_SEND, W_CALL_REPLY, W_NOTIFY, W_SUSPEND };

struct tcb {
	struct trapframe *saved;		/* where its context lives when it is not running */
	uint8_t		state;
	uint8_t		prio;
	uint8_t		kernel;			/* 1 = kernel thread (cs 0x08, no address space of its own) */
	uint32_t	id;
	struct uas	*as;
	uint64_t	kstack_top;
	uint64_t	wake_tick;		/* TS_BLOCKED with wake_tick != 0: sleeping until then */
	uint64_t	ticks_run;		/* time slices this thread has been given */
	uint64_t	tsc_run;		/* TSC cycles this thread has executed (closed at every switch away from it); SOT_OBJ_TCB_CPUTIME reads it */
	uint32_t	gen;			/* bumped whenever the slot is freed */
	uint8_t		wait_kind;		/* what a TS_BLOCKED thread is waiting for */
	uint64_t	wait_obj;		/* address of the endpoint / notification, for W_RECV, W_SEND, W_NOTIFY */
	uint64_t	send_badge;		/* a blocked sender: the badge of the capability it sent through */
	struct tref	reply_to;		/* a receiver: the caller it owes a reply (gen 0 = none) */
	struct tref	reply_from;		/* a caller blocked for a reply: who owes it */
	uint64_t	gs_base;			/* its user GS base (kept in IA32_KERNEL_GS_BASE while it runs in the kernel) */
	uint64_t	fs_base;		/* the thread's TLS pointer: loaded into IA32_FS_BASE whenever it runs */
	uint64_t	ipcbuf;			/* user VA of its struct sot_ipcbuf, 0 = none */
#ifdef MUT_FF_STALE_USE
	uint64_t	ffva;			/* mutant: the kernel address cached at registration, used without resolving the epoch */
#endif
	uint64_t	ffcid;			/* capability id of the frame its fault frames are written into (0 = none); resolved, with the epoch, on every use */
	uint8_t		send_grant;		/* a blocked sender: may its message carry capabilities? */
	uint64_t	fault_cid;		/* capability id of the fault endpoint (0 = none): faults become IPC to its handler */
	uint64_t	fault_badge;
	uint8_t		intercept;		/* every syscall of this thread is a fault (a guest whose kernel is emulated) */
	uint8_t		suspended;		/* stopped by its controller: not runnable until resumed (its blocked IPC was cancelled) */
	uint8_t		faulted;		/* blocked waiting for its fault handler: the words below are its pending message */
	uint8_t		compat32;		/* runs in 32-bit compatibility mode (cs 0x1B, ss/ds/es 0x4B, fs through the GDT) */
	uint64_t	dbg_w[4], dbg_s[4];	/* SOTK_TRACE_SYS: last REGS_WRITE (rip, rax, rsp, rflags) and last syscall fault (faultip, nr, rsp, rdi) */
	uint8_t		vtsc;			/* RDTSC/RDTSCP trap (CR4.TSD while it runs) and are answered with the virtual clock, see vtsc.c */
	/* El PERFIL DE CPU · que procesador ve este hilo cuando ejecuta CPUID (struct sot_cpu_profile, puesto por SOT_CFG_CPUPROF).
	 * Los campos van planos y no como la estructura del ABI para no arrastrar sotk/abi.h hasta aqui.  `cpuprof` manda: con 0,
	 * CPUID no falla para el hilo y ve el procesador del anfitrion (y no cuesta nada). */
	uint8_t		cpuprof;		/* tiene perfil: el CPUID de anillo 3 falla y lo contesta cpuid_emulate desde los campos de abajo */
	uint8_t		cpu_hide_hv;		/* ...y ese perfil es de una maquina SIN hipervisor (hoja 1 ECX bit 31 en 0, hojas 0x4xxxxxxx tapadas) */
	uint32_t	cpu_sig;		/* CPUID.1:EAX del perfil, 0 = el del anfitrion */
	char		cpu_brand[48];		/* la marca de las hojas 0x80000002..4, vacia = la del anfitrion */
	/* SONDEO DEL ENTORNO · cuantas veces este hilo ejecuto RDTSC/RDTSCP y CPUID y el kernel se lo tuvo que emular.
	 * El kernel ya atrapaba las dos y las contestaba EN SILENCIO: un programa que corre RDTSC;CPUID;RDTSC para
	 * saber si esta en un hipervisor producia tres #GP y ni un evento, o sea que la pregunta mas delatora que hace
	 * un atacante era la unica que no se registraba.  Contar es un incremento en un camino que ya existe; quien los
	 * lee y los convierte en telemetria es orch, por SOT_OBJ_TCB_PROBES.
	 *
	 * ASIMETRIA DICHA ACA: `cpuid` cuenta para CUALQUIER hilo con perfil de CPU (o sea toda celda), pero `rdtsc`
	 * solo para los que tienen reloj virtual (las cajas NT), porque sin CR4.TSD la instruccion no falla y el kernel
	 * no la ve.  Trampearla solo para contar le costaria un #GP a cada RDTSC de una celda Linux y le CAMBIARIA el
	 * tiempo, que es justo lo que no se puede hacer. */
	uint32_t	probe_rdtsc, probe_cpuid;
	uint8_t		fsys;			/* the pending fault is an UnknownSyscall (a SOT_REPLY_SYSRET answer is valid) */
	uint8_t		fmt;			/* fault messages in the fault-frame layout (label = fault type, MRs = the saved frame): what libsotapi clients decode */
	uint64_t	fw[20];			/* [0] = info, [1..] = the message words MR0.. */
	struct cspace	*cs;			/* capability slots (shared by the threads of a process) */
	uint8_t		fpu[512] __attribute__((aligned(16)));	/* FXSAVE area: x87/SSE state, saved when the thread is switched away from */
	uint8_t		stack[TSTACK_SIZE] __attribute__((aligned(16)));
};

extern volatile uint64_t sched_ticks;

/* The tick a sleep of `ticks` from `now` ends at.  The count comes from ring 3: a sum that wraps would be a deadline already past, so
 * it saturates (a thread that asks for the longest sleep there is sleeps until the counter ends, which is never). */
static inline uint64_t
sched_deadline(uint64_t now, uint64_t ticks)
{
	uint64_t at;

#ifdef MUT_SLEEP_WRAP
	return now + ticks;
#endif
	if (__builtin_add_overflow(now, ticks, &at))
		at = ~0ULL;
	return at;
}
extern struct tcb *sched_current;
extern int sched_active;

void		sched_init(void);				/* the boot thread becomes thread 0; creates the idle thread */
struct tcb	*thread_create_user(struct uas *, uint64_t entry, uint64_t stack_top, unsigned prio);
void		sched_start_timer(void);			/* LAPIC timer at TICK_HZ; the scheduler becomes preemptive */
void		sched_block(struct tcb *, uint64_t wake_tick);	/* mark blocked (does not switch by itself) */
void		sched_wake(struct tcb *);
struct trapframe *sched_switch(struct trapframe *cur);	/* pick the next thread and return the frame to resume */
void		sched_wait_all_user(void);			/* boot thread: sleep until every user thread has exited */
int		sched_wait_all_user_until(uint64_t ticks);	/* same, but gives up after `ticks`; 1 = all exited, 0 = timed out */
void		sched_init_once(void);
void		thread_exit(void);
void		thread_suspend(struct tcb *);		/* cancel what it waits for (it will retry on resume) and stop it */
void		thread_resume(struct tcb *);
void		thread_set_prio(struct tcb *, unsigned prio);
void		thread_kill(struct tcb *);			/* end another thread: frees it, fails whoever awaited a reply */
struct tcb	*sched_tcb(uint32_t id);
struct tref	tref_of(const struct tcb *);
struct tcb	*tref_get(struct tref);				/* NULL if the slot was freed or reused */				/* the calling user thread ends (never returns) */
unsigned	sched_user_threads(void);

#endif /* SOTK_SCHED_H */
