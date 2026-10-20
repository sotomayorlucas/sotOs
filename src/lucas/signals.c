/*
 * sotOs · LUCAS · U1 signals · helpers for rt_sigaction + delivery loop.
 *
 * Owns the signal-frame builder, alt-stack accessor, and the in-fault-loop
 * delivery dispatcher.  The four handler bodies live in handlers_proc.c as
 * required by the batch coordinator; this file holds the shared logic those
 * bodies call into AND the function the fault loop invokes after each
 * syscall return to deliver a queued signal.
 *
 * Ground rules (per worker brief):
 *  - C11, no malloc, bounded arrays only.
 *  - Logs use "[signals]" prefix.
 *  - Linux x86_64 ABI: 64 signals, 8-byte sigset_t, kernel struct sigaction
 *    layout = { handler, flags, restorer, mask } (8+8+8+8 = 32 B).
 */

#include "state.h"
#include "handlers.h"
#include <lucas/linux_abi.h>
#include <lucas/clock.h>

#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

extern int g_orch_quiet;   /* v2.9 · operator `watch` quiet mode (suppress per-syscall spam) */

/* Forward declarations for copy helpers (defined in handlers_fs.c). */
int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                          const void *src_buf, size_t size);
int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                            void *dst_buf, size_t size);

/* OBSD- OMALLOC · bounded-array alignment asserts (defense-in-depth).
 * Linux x86_64 has 64 signals, indexed 1..64 → array size 64.  Pending
 * queue is a small bounded buffer.  Sizes must be multiples of 8 so the
 * memset-on-release path on these slots is well-defined. */
_Static_assert((sizeof(((lucas_state_t *)0)->signal_handlers) /
                 sizeof(((lucas_state_t *)0)->signal_handlers[0])) == 64,
               "OBSD-: signal_handlers must have 64 slots");
_Static_assert((sizeof(((lucas_state_t *)0)->signal_handlers) % 8) == 0,
               "OBSD-: signal_handlers must be 8-byte aligned");
_Static_assert((sizeof(((lucas_state_t *)0)->pending_signals) % 8) == 0,
               "OBSD-: pending_signals must be 8-byte aligned");

/* Linux x86_64 sigprocmask "how" codes. */
#define LUCAS_SIG_BLOCK    0
#define LUCAS_SIG_UNBLOCK  1
#define LUCAS_SIG_SETMASK  2

/* Linux SA_* flag bits (subset). */
#define LUCAS_SA_NOCLDSTOP 0x00000001
#define LUCAS_SA_NODEFER   0x40000000
#define LUCAS_SA_RESTART   0x10000000
#define LUCAS_SA_SIGINFO   0x00000004
#define LUCAS_SA_ONSTACK   0x08000000
#define LUCAS_SA_RESTORER  0x04000000

/* Kernel ABI of struct sigaction (x86_64).  Matches what musl + glibc
 * marshal into the rt_sigaction syscall. */
struct lucas_k_sigaction {
    uint64_t handler;    /* sa_handler / sa_sigaction */
    uint64_t flags;      /* sa_flags · includes SA_RESTORER */
    uint64_t restorer;   /* sa_restorer · trampoline that issues rt_sigreturn */
    uint64_t mask;       /* sa_mask · 64-bit sigset */
};

/* Linux SIG_DFL / SIG_IGN anomalys (pointer-sized). */
#define LUCAS_SIG_DFL  0UL
#define LUCAS_SIG_IGN  1UL

/* Default action lookup · matches Linux for the signals user code installs.
 * Only signals listed here have a non-terminate default; everything else
 * terminates.  Return 1 = "ignore by default", 0 = "terminate by default". */
static int default_is_ignore(int sig) {
    switch (sig) {
        case 17:  /* SIGCHLD */
        case 18:  /* SIGCONT */
        case 23:  /* SIGURG */
        case 28:  /* SIGWINCH */
            return 1;
        default:
            return 0;
    }
}

/* Bit math helpers for the 64-bit sigset.  Signals are numbered 1..64; bit
 * (sig - 1) tracks them in our uint64_t.  Signal 0 is invalid input. */
static inline uint64_t sigmask_bit(int sig) {
    if (sig < 1 || sig > 64) return 0;
    return (uint64_t)1ULL << (sig - 1);
}

/* === rt_sigaction core ================================================ */

int64_t lucas_signals_rt_sigaction(lucas_state_t *st, int sig,
                                    uint64_t act_uptr, uint64_t oact_uptr,
                                    size_t sigsetsize) {
    if (sig < 1 || sig > 64) return -(int64_t)LX_EINVAL;
    /* SIGKILL (9) and SIGSTOP (19) cannot be caught/blocked. */
    if (sig == 9 || sig == 19) return -(int64_t)LX_EINVAL;
    if (sigsetsize != 8) return -(int64_t)LX_EINVAL;

    if (oact_uptr) {
        struct lucas_k_sigaction old = {
            .handler  = st->signal_handlers[sig - 1],
            .flags    = st->signal_flags[sig - 1],
            .restorer = st->signal_restorers[sig - 1],
            .mask     = st->signal_sa_mask[sig - 1],
        };
        if (lucas_copy_to_client(st, (uintptr_t)oact_uptr, &old, sizeof(old)) != 0)
            return -(int64_t)LX_EFAULT;
    }

    if (act_uptr) {
        struct lucas_k_sigaction newact;
        if (lucas_copy_from_client(st, (uintptr_t)act_uptr, &newact, sizeof(newact)) != 0)
            return -(int64_t)LX_EFAULT;
        st->signal_handlers[sig - 1]  = newact.handler;
        st->signal_flags[sig - 1]     = newact.flags;
        st->signal_restorers[sig - 1] = newact.restorer;
        st->signal_sa_mask[sig - 1]   = newact.mask;
        if (!g_orch_quiet)
        printf("[signals] rt_sigaction pid=%d sig=%d handler=0x%lx flags=0x%lx\n",
               st->synthetic_pid, sig,
               (unsigned long)newact.handler,
               (unsigned long)newact.flags);
        /* OBSD- OMALLOC · junk on free · when the client resets a signal
         * to the default disposition (SIG_DFL == 0), the handler slot is
         * effectively released.  Force the auxiliary fields to zero AFTER
         * the assignments above so future reads of this signal's slot
         * cannot observe stale flags, restorer ptr, or sa_mask bits left
         * over from a prior handler registration.  Defense-in-depth: the
         * client SHOULD pass zeros alongside SIG_DFL, but a buggy or
         * hostile caller could pass stale values · we drop them. */
        if (newact.handler == LUCAS_SIG_DFL) {
            st->signal_flags[sig - 1]     = 0;
            st->signal_restorers[sig - 1] = 0;
            st->signal_sa_mask[sig - 1]   = 0;
        }
    }
    return 0;
}

/* === rt_sigprocmask core ============================================== */

int64_t lucas_signals_rt_sigprocmask(lucas_state_t *st, int how,
                                      uint64_t set_uptr, uint64_t oset_uptr,
                                      size_t sigsetsize) {
    if (sigsetsize != 8) return -(int64_t)LX_EINVAL;

    /* La mascara de ESTE hilo · ver lucas_thread_sigmask. */
    uint64_t *maskp = lucas_thread_sigmask(st);

    if (oset_uptr) {
        uint64_t old = *maskp;
        if (lucas_copy_to_client(st, (uintptr_t)oset_uptr, &old, sizeof(old)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    if (set_uptr) {
        uint64_t in;
        if (lucas_copy_from_client(st, (uintptr_t)set_uptr, &in, sizeof(in)) != 0)
            return -(int64_t)LX_EFAULT;
        /* SIGKILL/SIGSTOP cannot be masked · strip them from any incoming mask. */
        in &= ~(sigmask_bit(9) | sigmask_bit(19));
        switch (how) {
            case LUCAS_SIG_BLOCK:    *maskp |=  in; break;
            case LUCAS_SIG_UNBLOCK:  *maskp &= ~in; break;
            case LUCAS_SIG_SETMASK:  *maskp  =  in; break;
            default: return -(int64_t)LX_EINVAL;
        }
        if (!g_orch_quiet)
        printf("[signals] rt_sigprocmask pid=%d how=%d mask=0x%lx\n",
               st->synthetic_pid, how, (unsigned long)*maskp);
    }
    return 0;
}

/* === sigaltstack core ================================================ */

/* Linux struct stack_t layout.  size_t is 8 bytes on x86_64. */
struct lucas_stack_t {
    uint64_t ss_sp;      /* base of the alt stack */
    int32_t  ss_flags;
    uint8_t  pad[4];
    uint64_t ss_size;
};

#define LUCAS_SS_DISABLE 2
#define LUCAS_MINSIGSTKSZ 2048

int64_t lucas_signals_sigaltstack(lucas_state_t *st,
                                   uint64_t ss_uptr, uint64_t oss_uptr) {
    if (oss_uptr) {
        struct lucas_stack_t old = {
            .ss_sp    = st->sigaltstack_sp,
            .ss_flags = st->sigaltstack_sp ? 0 : LUCAS_SS_DISABLE,
            .ss_size  = (uint64_t)st->sigaltstack_size,
        };
        if (lucas_copy_to_client(st, (uintptr_t)oss_uptr, &old, sizeof(old)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    if (ss_uptr) {
        struct lucas_stack_t in;
        if (lucas_copy_from_client(st, (uintptr_t)ss_uptr, &in, sizeof(in)) != 0)
            return -(int64_t)LX_EFAULT;
        if (in.ss_flags & LUCAS_SS_DISABLE) {
            st->sigaltstack_sp   = 0;
            st->sigaltstack_size = 0;
        } else {
            if (in.ss_size < LUCAS_MINSIGSTKSZ) return -(int64_t)LX_EINVAL;
            st->sigaltstack_sp   = in.ss_sp;
            st->sigaltstack_size = (size_t)in.ss_size;
        }
        printf("[signals] sigaltstack pid=%d sp=0x%lx size=%lu\n",
               st->synthetic_pid,
               (unsigned long)st->sigaltstack_sp,
               (unsigned long)st->sigaltstack_size);
    }
    return 0;
}

/* La mascara del hilo que esta faultando.
 *
 * `cur_fault_tcb` lo pone el fault loop al TCB que hizo la syscall, asi que
 * identifica al hilo sin ambiguedad — es el mismo dato que usa el park de
 * futex para saber a quien despertar.  Un TCB que no esta en thread_list[] es
 * el hilo principal, que no vive en esa tabla: su mascara es st->signal_mask.
 *
 * Devuelve un PUNTERO porque los tres caminos (leer, escribir, restaurar en
 * rt_sigreturn) tienen que operar sobre la misma mascara, y devolver una copia
 * haria que el SIG_SETMASK del handler se perdiera al volver. */
uint64_t *lucas_thread_sigmask(lucas_state_t *st)
{
    seL4_CPtr t = st->cur_fault_tcb;
    if (t) {
        for (int i = 0; i < LUCAS_MAX_THREADS; ++i) {
            if (st->thread_list[i].tcb != t) continue;
            if (!st->thread_list[i].mask_valid) {
                /* clone(2) · el hilo nuevo HEREDA la mascara del creador.
                 * Se hace perezosamente, en el primer uso, porque en el
                 * momento del clone el TCB todavia no esta en la tabla. */
                st->thread_list[i].signal_mask = st->signal_mask;
                st->thread_list[i].mask_valid  = 1;
            }
            return &st->thread_list[i].signal_mask;
        }
    }
    return &st->signal_mask;   /* hilo principal */
}

/* siginfo_t del guest · x86_64.
 *
 * Linux define siginfo_t en 128 bytes con este prefijo fijo:
 *
 *   offset  0 : int  si_signo
 *   offset  4 : int  si_errno
 *   offset  8 : int  si_code
 *   offset 12 : int  __pad0          (relleno de alineacion, solo x86_64)
 *   offset 16 : union _sifields
 *
 * y para I/O asincrona la union es _sigpoll:
 *
 *   offset 16 : long si_band
 *   offset 24 : int  si_fd
 *
 * Se construye byte a byte en vez de con una struct del host porque el que lo
 * lee es el guest: lo que importa son los OFFSETS que espera su libc, no como
 * el compilador de orch decida acomodar una struct equivalente. */
#define LUCAS_SIGINFO_BYTES   128
#define LUCAS_SI_OFF_SIGNO      0
#define LUCAS_SI_OFF_ERRNO      4
#define LUCAS_SI_OFF_CODE       8
#define LUCAS_SI_OFF_BAND      16
#define LUCAS_SI_OFF_ADDR      16   /* union con si_band · ver siginfo_build */
#define LUCAS_SI_OFF_FD        24

/* si_code · valores de uapi/asm-generic/siginfo.h */
#define LUCAS_POLL_IN           1
#define LUCAS_POLL_OUT          2
#define LUCAS_SI_KERNEL      0x80

/* Una señal de FALLO trae si_addr donde una de I/O trae si_band · en el
 * siginfo_t real es la misma union, y este es el unico lugar que tiene que
 * saberlo.  Arriba, en pending_info, son dos campos distintos a proposito. */
static int siginfo_is_fault(int signo)
{
    return signo == 11 /*SEGV*/ || signo == 7 /*BUS*/ ||
           signo == 4  /*ILL*/  || signo == 8 /*FPE*/;
}

static void siginfo_build(uint8_t buf[LUCAS_SIGINFO_BYTES], int signo,
                          int code, int fd, long band, uint64_t addr)
{
    memset(buf, 0, LUCAS_SIGINFO_BYTES);
    int32_t v32;
    int64_t v64;
    v32 = (int32_t)signo; memcpy(buf + LUCAS_SI_OFF_SIGNO, &v32, 4);
    v32 = 0;              memcpy(buf + LUCAS_SI_OFF_ERRNO, &v32, 4);
    v32 = (int32_t)code;  memcpy(buf + LUCAS_SI_OFF_CODE,  &v32, 4);
    if (siginfo_is_fault(signo)) {
        memcpy(buf + LUCAS_SI_OFF_ADDR, &addr, 8);   /* si_addr */
        return;
    }
    v64 = (int64_t)band;  memcpy(buf + LUCAS_SI_OFF_BAND,  &v64, 8);
    v32 = (int32_t)fd;    memcpy(buf + LUCAS_SI_OFF_FD,    &v32, 4);
}

/* === Signal frame layout =============================================
 *
 * Minimal rt-signal frame we build on the user stack when delivering.
 * NOT bit-compatible with the kernel struct rt_sigframe (which carries
 * full siginfo_t + ucontext_t).  We only need enough state to round-trip
 * RIP, RSP, RFLAGS, and the general-purpose register file so rt_sigreturn
 * can restore the pre-signal context.
 *
 * Layout (16-byte aligned · grows toward lower addresses):
 *
 *   [SP_after_push - 8]:   "magic"   (anomaly for validation)
 *   ...
 *   [SP_after_push +  0]:  saved_rip   (caller IP at delivery time)
 *   [SP_after_push +  8]:  saved_rsp
 *   [SP_after_push + 16]:  saved_rflags
 *   [SP_after_push + 24]:  saved_rax
 *   [SP_after_push + 32]:  saved_rbx
 *   [SP_after_push + 40]:  saved_rcx
 *   [SP_after_push + 48]:  saved_rdx
 *   [SP_after_push + 56]:  saved_rdi
 *   [SP_after_push + 64]:  saved_rsi
 *   [SP_after_push + 72]:  saved_rbp
 *   [SP_after_push + 80]:  saved_r8
 *   [SP_after_push + 88]:  saved_r9
 *   [SP_after_push + 96]:  saved_r10
 *   [SP_after_push + 104]: saved_r11
 *   [SP_after_push + 112]: saved_r12
 *   [SP_after_push + 120]: saved_r13
 *   [SP_after_push + 128]: saved_r14
 *   [SP_after_push + 136]: saved_r15
 *   [SP_after_push + 144]: saved_signal_mask
 *   [SP_after_push + 152]: magic
 *   [SP_after_push + 160]: return-address slot · trampoline / restorer
 *
 * Total = 168 B (already 8-aligned).  We pad to a multiple of 16 by
 * leaving the bottom slot as the trampoline return address so that when
 * the handler issues `ret`, the CPU pops the restorer and jumps to it.
 */
#define LUCAS_SIGFRAME_MAGIC 0x5347464D454D4F73ULL  /* "sotOMEMFGS" */

struct lucas_sigframe {
    uint64_t saved_rip;
    uint64_t saved_rsp;
    uint64_t saved_rflags;
    uint64_t saved_rax;
    uint64_t saved_rbx;
    uint64_t saved_rcx;
    uint64_t saved_rdx;
    uint64_t saved_rdi;
    uint64_t saved_rsi;
    uint64_t saved_rbp;
    uint64_t saved_r8;
    uint64_t saved_r9;
    uint64_t saved_r10;
    uint64_t saved_r11;
    uint64_t saved_r12;
    uint64_t saved_r13;
    uint64_t saved_r14;
    uint64_t saved_r15;
    uint64_t saved_signal_mask;
    uint64_t magic;
};

/* === Delivery dispatcher ==============================================
 *
 * Pick a deliverable pending signal, build the frame on the user stack,
 * rewrite `regs` so the post-syscall WriteRegisters lands us at the
 * handler.  Returns 1 if a signal was delivered (caller should NOT
 * advance RIP / set RAX; we already did), 0 otherwise.
 */
int lucas_signals_try_deliver(lucas_state_t *st, seL4_UserContext *regs) {
    if (st->in_signal_handler) return 0;     /* nested delivery suppressed */
    if (st->n_pending <= 0)    return 0;

    /* Scan in FIFO order; deliver the first signal whose handler is
     * installed AND not currently masked. */
    int picked_idx = -1;
    int picked_sig = 0;
    for (int i = 0; i < st->n_pending; ++i) {
        int sig = st->pending_signals[i];
        if (sig < 1 || sig > 64) continue;
        uint64_t bit = sigmask_bit(sig);
        /* La mascara del HILO que esta por retornar de la syscall.  Si este
         * hilo la tiene bloqueada, la señal se queda pendiente y se la lleva
         * otro hilo cuando le toque retornar — que es exactamente lo que hace
         * Linux, y lo que una mascara compartida hacia imposible. */
        if (*lucas_thread_sigmask(st) & bit) continue;
        uint64_t h = st->signal_handlers[sig - 1];
        if (h == LUCAS_SIG_DFL) {
            /* No handler installed.  If default is "ignore", drop;
             * otherwise the signal should terminate.  For -1 we drop
             * and log · termination is L11+. */
            (void)default_is_ignore(sig);
            continue;
        }
        if (h == LUCAS_SIG_IGN) continue;
        picked_idx = i;
        picked_sig = sig;
        break;
    }
    if (picked_sig == 0) return 0;

    /* El payload de la entrada elegida, ANTES de compactar. */
    int32_t  pi_code    = st->pending_info[picked_idx].code;
    uint64_t pi_addr    = st->pending_info[picked_idx].addr;
    int32_t  pi_fd      = st->pending_info[picked_idx].fd;
    int64_t  pi_band    = st->pending_info[picked_idx].band;
    uint8_t  pi_present = st->pending_info[picked_idx].present;

    /* Compact the queue · remove picked entry.  El payload viaja con su
     * señal: compactar uno sin el otro los desalinea y una señal se lleva el
     * siginfo de otra. */
    for (int i = picked_idx; i < st->n_pending - 1; ++i) {
        st->pending_signals[i] = st->pending_signals[i + 1];
        st->pending_info[i]    = st->pending_info[i + 1];
    }
    st->n_pending -= 1;
    /* OBSD- OMALLOC · junk on free · the slot now past n_pending is a
     * released queue entry.  Zero it AFTER the compaction so a future
     * over-read of pending_signals[n_pending] cannot observe a stale
     * signal number from the previous queue state. */
    if (st->n_pending >= 0 &&
        (size_t)st->n_pending < sizeof(st->pending_signals) /
                                sizeof(st->pending_signals[0])) {
        st->pending_signals[st->n_pending] = 0;
        memset(&st->pending_info[st->n_pending], 0,
               sizeof(st->pending_info[st->n_pending]));
    }

    /* Decide whether to use the alt stack. */
    uint64_t flags = st->signal_flags[picked_sig - 1];
    uint64_t base_sp;
    if ((flags & LUCAS_SA_ONSTACK) && st->sigaltstack_sp != 0 &&
        st->sigaltstack_size >= LUCAS_MINSIGSTKSZ) {
        base_sp = st->sigaltstack_sp + st->sigaltstack_size;
    } else {
        base_sp = regs->rsp;
    }

    /* Build the frame.  We reserve 16 B "red-zone scratch" below the
     * existing stack to be safe, then place the frame, then leave the
     * restorer address as the lowest slot so the handler's `ret` jumps
     * into the trampoline.  Final SP (handler's RSP on entry) must be
     * 16-aligned per the x86_64 SysV ABI, with the return address at
     * (SP).  Our frame size is 160 B (8-aligned); we offset by 8 to get
     * the trampoline-return slot 16-aligned at handler entry. */
    const size_t frame_bytes = sizeof(struct lucas_sigframe);  /* 160 */
    /* Pass the user-provided restorer through verbatim.  Linux x86_64
     * requires SA_RESTORER + a real trampoline (musl + glibc always set
     * both); we trust the stored pointer.  If a binary installs a handler
     * with sa_restorer = 0, the handler's terminating `ret` will fault on
     * RIP=0 (faithful to what Linux would do), and the fault is observable
     * via the standard VM-fault path. */
    uint64_t restorer = st->signal_restorers[picked_sig - 1];

    /* Reserve red zone (128 B) per System V ABI. */
    uint64_t sp = base_sp - 128;
    /* Push trampoline-return slot (8 B) then the frame above it. */
    sp -= 8;
    uint64_t restorer_slot_addr = sp;
    sp -= frame_bytes;
    /* Force 16-byte alignment of the handler's RSP entry point.  The
     * ret-address slot lives at (sp - 0), so we want (sp) % 16 == 0
     * after we account for the implicit `call` mismatch · easiest: align
     * sp downward to 16 B. */
    sp &= ~(uint64_t)0xF;
    /* After alignment, the restorer slot may have moved relative to the
     * frame; recompute by stacking frame ABOVE the restorer slot
     * deterministically. */
    uint64_t frame_addr   = sp;
    /* siginfo_t del guest · 128 B, justo debajo del frame.  Va ACA y no en
     * orch porque el handler recibe un PUNTERO: tiene que vivir en el vspace
     * del cliente y sobrevivir hasta que el handler retorne.  El stack del
     * handler es el unico lugar con esa vida util, igual que en Linux, que lo
     * pone dentro de su struct rt_sigframe. */
    uint64_t siginfo_addr = (frame_addr - LUCAS_SIGINFO_BYTES) & ~(uint64_t)0xF;
    restorer_slot_addr    = siginfo_addr - 8;
    uint64_t handler_rsp  = restorer_slot_addr;   /* handler sees ret-addr at (rsp) */

    struct lucas_sigframe frame;
    memset(&frame, 0, sizeof(frame));
    frame.saved_rip        = regs->rip;
    frame.saved_rsp        = regs->rsp;
    frame.saved_rflags     = regs->rflags;
    frame.saved_rax        = regs->rax;
    frame.saved_rbx        = regs->rbx;
    frame.saved_rcx        = regs->rcx;
    frame.saved_rdx        = regs->rdx;
    frame.saved_rdi        = regs->rdi;
    frame.saved_rsi        = regs->rsi;
    frame.saved_rbp        = regs->rbp;
    frame.saved_r8         = regs->r8;
    frame.saved_r9         = regs->r9;
    frame.saved_r10        = regs->r10;
    frame.saved_r11        = regs->r11;
    frame.saved_r12        = regs->r12;
    frame.saved_r13        = regs->r13;
    frame.saved_r14        = regs->r14;
    frame.saved_r15        = regs->r15;
    /* rt_sigsuspend: la mascara que sigreturn restaura es la de ANTES de la
     * espera (Linux: saved_sigmask), no la temporal con la que se espero.  Sin
     * esto la mascara de sigsuspend quedaba puesta para siempre despues del
     * handler. */
    if (st->suspend_restore) {
        frame.saved_signal_mask = st->suspend_saved_mask;
        st->suspend_restore = 0;
    } else {
        frame.saved_signal_mask = *lucas_thread_sigmask(st);
    }
    frame.magic            = LUCAS_SIGFRAME_MAGIC;

    if (lucas_copy_to_client(st, (uintptr_t)frame_addr, &frame, sizeof(frame)) != 0) {
        printf("[signals] deliver pid=%d sig=%d · frame copy_to_client FAILED · skip\n",
               st->synthetic_pid, picked_sig);
        return 0;
    }
    if (lucas_copy_to_client(st, (uintptr_t)restorer_slot_addr,
                              &restorer, sizeof(restorer)) != 0) {
        printf("[signals] deliver pid=%d sig=%d · restorer copy_to_client FAILED · skip\n",
               st->synthetic_pid, picked_sig);
        return 0;
    }

    /* El siginfo_t que el handler va a leer por rsi.
     *
     * Sin payload (pi_present == 0) se entrega en CERO con si_signo puesto y
     * si_code = SI_KERNEL, no un NULL: Linux dice que el contenido es
     * indefinido para un SIGIO sin F_SETSIG explicito, e "indefinido" es una
     * estructura que el handler puede leer sin fallar, no una direccion que
     * no puede dereferenciar. */
    {
        uint8_t si[LUCAS_SIGINFO_BYTES];
        if (pi_present)
            siginfo_build(si, picked_sig, pi_code, pi_fd, (long)pi_band, pi_addr);
        else
            siginfo_build(si, picked_sig, LUCAS_SI_KERNEL, 0, 0, 0);
        if (lucas_copy_to_client(st, (uintptr_t)siginfo_addr, si, sizeof(si)) != 0) {
            printf("[signals] deliver pid=%d sig=%d · siginfo copy_to_client FAILED · skip\n",
                   st->synthetic_pid, picked_sig);
            return 0;
        }
    }

    /* Apply the handler's sa_mask (and the signal itself unless SA_NODEFER).
     * We restore the saved mask in rt_sigreturn. */
    uint64_t *maskp = lucas_thread_sigmask(st);
    uint64_t new_mask = *maskp | st->signal_sa_mask[picked_sig - 1];
    if (!(flags & LUCAS_SA_NODEFER)) new_mask |= sigmask_bit(picked_sig);
    /* SIGKILL/SIGSTOP can never be in the mask. */
    new_mask &= ~(sigmask_bit(9) | sigmask_bit(19));
    *maskp = new_mask;

    /* Redirect execution: handler entry, with frame on stack. */
    regs->rip = st->signal_handlers[picked_sig - 1];
    regs->rsp = handler_rsp;
    regs->rdi = (uint64_t)picked_sig;   /* arg 1 · signum */
    regs->rsi = siginfo_addr;            /* arg 2 · siginfo_t * */
    /* arg 3 · ucontext sigue en NULL.  Es una carencia REAL y distinta: un
     * handler que lea ucontext (getcontext/backtrace desde una señal) se come
     * un NULL.  No se arregla acá porque el frame de esta implementacion no es
     * bit-compatible con struct rt_sigframe y ucontext_t exige serializar el
     * mcontext entero; el siginfo si se puede dar exacto y es lo que los
     * handlers SA_SIGINFO leen. */
    regs->rdx = 0;
    /* Mirror RIP into RCX in case seL4 returns via sysret. */
    regs->rcx = regs->rip;
    regs->r11 = regs->rflags;

    st->in_signal_handler = 1;

    printf("[signals] deliver pid=%d sig=%d handler=0x%lx rsp=0x%lx frame=0x%lx\n",
           st->synthetic_pid, picked_sig,
           (unsigned long)regs->rip,
           (unsigned long)regs->rsp,
           (unsigned long)frame_addr);

    return 1;
}

/* === rt_sigreturn core ===============================================
 *
 * Restore registers from the frame at the current RSP.  We are called
 * from the syscall path: the user's RSP at handler entry was
 * `restorer_slot_addr`; after the handler ran and the trampoline pushed
 * us into rt_sigreturn, RSP is somewhere past that.  We locate the
 * frame by scanning forward looking for our magic anomaly.
 *
 * Linux's rt_sigreturn is invoked with a precisely-known RSP layout.
 * Since we built the frame, the easiest robust approach is: search a
 * bounded window (256 B) above the current RSP for our magic, then
 * restore registers from there.  This tolerates small ABI variations
 * (e.g. whether the trampoline does an extra `add` before syscall).
 */
int64_t lucas_signals_rt_sigreturn(lucas_state_t *st, seL4_UserContext *regs) {
    /* Search for the frame within a small window of current RSP. */
    uint64_t scan_base = regs->rsp;
    struct lucas_sigframe frame;
    int found = 0;
    /* The trampoline at most decrements RSP slightly; in our default
     * "no restorer" case the handler issues rt_sigreturn directly and
     * RSP equals (restorer_slot_addr + 8) = frame_addr. */
    for (int delta = -16; delta <= 256 && !found; delta += 8) {
        uint64_t probe = scan_base + (int64_t)delta;
        if (lucas_copy_from_client(st, (uintptr_t)probe,
                                    &frame, sizeof(frame)) != 0) {
            continue;
        }
        if (frame.magic == LUCAS_SIGFRAME_MAGIC) {
            found = 1;
            break;
        }
    }
    if (!found) {
        /* Sin marco no hay contexto que restaurar.  "Seguir con los mismos
         * registros" dejaba rip sobre la instruccion syscall con rax=15: el hilo
         * repetia rt_sigreturn para siempre y tenia al orquestador girando por
         * el (sysfuzz: 3514 vueltas seguidas de un solo hijo).  Linux, con un
         * marco invalido, mata con SIGSEGV; el que llama hace lo mismo. */
        printf("[signals] rt_sigreturn pid=%d · frame not found near rsp=0x%lx · SIGSEGV\n",
               st->synthetic_pid, (unsigned long)regs->rsp);
        st->in_signal_handler = 0;
        return -1;
    }

    regs->rip    = frame.saved_rip;
    regs->rsp    = frame.saved_rsp;
    regs->rflags = frame.saved_rflags;
    regs->rax    = frame.saved_rax;
    regs->rbx    = frame.saved_rbx;
    regs->rcx    = frame.saved_rcx;
    regs->rdx    = frame.saved_rdx;
    regs->rdi    = frame.saved_rdi;
    regs->rsi    = frame.saved_rsi;
    regs->rbp    = frame.saved_rbp;
    regs->r8     = frame.saved_r8;
    regs->r9     = frame.saved_r9;
    regs->r10    = frame.saved_r10;
    regs->r11    = frame.saved_r11;
    regs->r12    = frame.saved_r12;
    regs->r13    = frame.saved_r13;
    regs->r14    = frame.saved_r14;
    regs->r15    = frame.saved_r15;
    *lucas_thread_sigmask(st) = frame.saved_signal_mask;
    st->in_signal_handler = 0;

    printf("[signals] rt_sigreturn pid=%d · restored rip=0x%lx rsp=0x%lx\n",
           st->synthetic_pid,
           (unsigned long)regs->rip,
           (unsigned long)regs->rsp);
    return 0;
}

/* === Test/utility hook ================================================
 *
 * Queue a pending signal for `st`.  Called from kill() / tkill() in
 * future L11+ work.  Dropped silently if the queue is full.
 */
/* Igual que lucas_signals_queue_pending pero con el siginfo de I/O asincrona
 * (si_code = POLL_IN/POLL_OUT, si_fd, si_band).  Lo usa el camino fasync.
 *
 * NO coalesce: dos eventos de I/O sobre el mismo fd son dos señales distintas
 * en Linux para las señales RT, y para las estandar la coalescencia la decide
 * lucas_signals_queue_pending igual que antes — asi que esta funcion delega y
 * despues rellena el payload de la entrada que quedo. */
void lucas_signals_queue_pending(lucas_state_t *st, int sig);   /* abajo */

void lucas_signals_queue_sigio(lucas_state_t *st, int sig, int code,
                               int fd, long band)
{
    if (!st) return;
    int before = st->n_pending;
    lucas_signals_queue_pending(st, sig);
    if (st->n_pending == before) return;   /* coalescio o se descarto */
    int i = st->n_pending - 1;
    st->pending_info[i].code    = (int32_t)code;
    st->pending_info[i].fd      = (int32_t)fd;
    st->pending_info[i].band    = (int64_t)band;
    st->pending_info[i].present = 1;
}

/* Encola una señal de FALLO · SIGSEGV/SIGBUS con su si_code y su si_addr.
 *
 * Existe para que el camino de VMFault pueda entregarle la señal a un
 * manejador del invitado en vez de matar la caja.  Un sandbox que no puede
 * entregar SIGSEGV a un handler se detecta en tres lineas —es de las huellas
 * anti-sandbox mas viejas que hay— y ademas rompe software real: los guard
 * pages de un JIT, las barreras de escritura de un GC y el crecimiento de
 * stack de un runtime usan exactamente esto.
 *
 * NO coalesce con una entrada previa del mismo numero: dos faults en
 * direcciones distintas son dos hechos distintos, y coalescerlos entregaria
 * la direccion equivocada.  Por eso escribe el payload despues de encolar y
 * verifica que la entrada sea nueva. */
void lucas_signals_queue_fault(lucas_state_t *st, int sig, int code,
                               uint64_t addr)
{
    if (!st) return;
    int before = st->n_pending;
    lucas_signals_queue_pending(st, sig);
    if (st->n_pending == before) {
        /* Coalescio con una pendiente · al menos que lleve ESTE payload, que
         * es el del fault que acaba de ocurrir. */
        for (int i = 0; i < st->n_pending; ++i)
            if (st->pending_signals[i] == (uint8_t)sig) {
                st->pending_info[i].code    = (int32_t)code;
                st->pending_info[i].addr    = addr;
                st->pending_info[i].present = 1;
                break;
            }
        return;
    }
    int i = st->n_pending - 1;
    st->pending_info[i].code    = (int32_t)code;
    st->pending_info[i].addr    = addr;
    st->pending_info[i].present = 1;
}

/* ¿Hay una señal pendiente que CORRERIA ahora (handler instalado, no bloqueada)? */
int lucas_signals_any_deliverable(lucas_state_t *st)
{
    if (!st) return 0;
    for (int i = 0; i < st->n_pending; ++i) {
        int sig = st->pending_signals[i];
        if (sig < 1 || sig > 64) continue;
        if (*lucas_thread_sigmask(st) & sigmask_bit(sig)) continue;
        uint64_t h = st->signal_handlers[sig - 1];
        if (h != LUCAS_SIG_DFL && h != LUCAS_SIG_IGN) return 1;
    }
    return 0;
}

void lucas_signals_queue_pending(lucas_state_t *st, int sig) {
    if (sig < 1 || sig > 64) return;
    /* Standard (non-RT) signals coalesce: at most ONE pending instance.  Without
     * this, a default-ignore signal (e.g. repeated SIGWINCH on terminal resize at
     * a no-handler prompt) is never consumed by try_deliver and floods the 8-slot
     * queue until it drops real signals. */
    for (int i = 0; i < st->n_pending; ++i)
        if (st->pending_signals[i] == (uint8_t)sig) return;
    if (st->n_pending >= (int)(sizeof(st->pending_signals) /
                                sizeof(st->pending_signals[0]))) {
        printf("[signals] queue pid=%d sig=%d · DROPPED (queue full)\n",
               st->synthetic_pid, sig);
        return;
    }
    /* Sin payload · "siginfo indefinido".  Limpiarlo importa: la entrada
     * puede venir de una señal fasync anterior y si_fd/si_band viejos se
     * entregarian como si fueran de esta. */
    st->pending_info[st->n_pending].code    = 0;
    st->pending_info[st->n_pending].fd      = 0;
    st->pending_info[st->n_pending].band    = 0;
    st->pending_info[st->n_pending].addr    = 0;
    st->pending_info[st->n_pending].present = 0;
    st->pending_signals[st->n_pending++] = (uint8_t)sig;
    printf("[signals] queue pid=%d sig=%d · n_pending=%d\n",
           st->synthetic_pid, sig, st->n_pending);
    /* Una caja en rt_sigsuspend espera exactamente esto. */
    if (st->state == SOTBOX_STATE_WAITING_FOR_SIGNAL && lucas_signals_any_deliverable(st)) {
        extern bool lucas_sigsuspend_wake(lucas_state_t *st);
        (void)lucas_sigsuspend_wake(st);
    }
}

/* rt_sigtimedwait(set, info, timeout, sigsetsize)
 *
 * "Esperar a que llegue una de estas señales, y darmela como DATO en vez de
 * interrumpirme."  Es como un programa consume una señal que tiene bloqueada:
 * bloquea SIGXFSZ, provoca la condicion, y despues pregunta si llego.
 *
 * Estaba solo como numero de syscall, asi que la respuesta era ENOSYS y el
 * programa se quedaba sin saber si la señal habia ocurrido — con la señal
 * REALMENTE pendiente en la cola.  Tener el hecho guardado y no poder
 * contestarlo es la peor de las dos mitades.
 *
 * Alcance honesto: esto NO duerme.  Mira la cola, y si no hay nada que
 * corresponda contesta EAGAIN, que es exactamente lo que Linux hace con
 * timeout {0,0}.  Con un timeout mayor Linux esperaria; aca no hay nadie que
 * pueda despertarnos sin un planificador de señales, y devolver EAGAIN
 * temprano es visible y comprobable, mientras que dormir para siempre no.
 * Los dos casos del oraculo (FixtureTruncateTest.{Truncate,Ftruncate} y
 * WriteTest.WriteExceedsRLimit) preguntan por una señal que YA esta encolada.
 */
int64_t lucas_sys_rt_sigtimedwait(lucas_state_t *st,
                                  uint64_t set_vaddr, uint64_t info_vaddr,
                                  uint64_t timeout_vaddr, uint64_t sigsetsize,
                                  uint64_t _a4, uint64_t _a5)
{
    (void)timeout_vaddr; (void)_a4; (void)_a5;
    if (sigsetsize != 8) return -(int64_t)LX_EINVAL;

    uint64_t set = 0;
    if (!set_vaddr ||
        lucas_copy_from_client(st, (uintptr_t)set_vaddr, &set, sizeof(set)) != 0)
        return -(int64_t)LX_EFAULT;

    int idx = -1;
    for (int i = 0; i < st->n_pending; ++i) {
        int sig = st->pending_signals[i];
        if (sig >= 1 && sig <= 64 && (set & (1ULL << (sig - 1)))) { idx = i; break; }
    }
    if (idx < 0) {
        printf("[signals] rt_sigtimedwait pid=%d set=0x%lx · nada pendiente · -EAGAIN\n",
               st->synthetic_pid, (unsigned long)set);
        return -(int64_t)LX_EAGAIN;
    }

    const int sig = st->pending_signals[idx];
    const int32_t code = st->pending_info[idx].present
                         ? st->pending_info[idx].code : 0 /*SI_USER*/;

    /* Sacarla de la cola · consumida, no entregada por handler. */
    for (int i = idx; i + 1 < st->n_pending; ++i) {
        st->pending_signals[i] = st->pending_signals[i + 1];
        st->pending_info[i]    = st->pending_info[i + 1];
    }
    st->n_pending--;
    st->pending_signals[st->n_pending] = 0;
    memset(&st->pending_info[st->n_pending], 0, sizeof(st->pending_info[0]));

    if (info_vaddr) {
        /* siginfo_t x86-64 · si_signo@0 si_errno@4 si_code@8, y para SI_USER
         * si_pid@16 si_uid@20 (los dos que el test compara). */
        uint8_t si[128];
        memset(si, 0, sizeof(si));
        int32_t v;
        v = sig;                       memcpy(si + 0,  &v, 4);
        v = 0;                         memcpy(si + 4,  &v, 4);
        v = code;                      memcpy(si + 8,  &v, 4);
        v = (int32_t)st->display_pid;  memcpy(si + 16, &v, 4);
        v = 0 /*uid root*/;            memcpy(si + 20, &v, 4);
        if (lucas_copy_to_client(st, (uintptr_t)info_vaddr, si, sizeof(si)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    printf("[signals] rt_sigtimedwait pid=%d · entrego sig=%d (quedan %d)\n",
           st->synthetic_pid, sig, st->n_pending);
    return (int64_t)sig;
}


/* === ITIMER_REAL / alarm(2) ===========================================
 *
 * Until now the guest NEVER received SIGALRM: setitimer was a declared no-op and
 * alarm(2) was not even dispatched.  Anything that needs a timeout by way of a
 * signal therefore could not make progress.  The visible case is busybox `ping`:
 * it sends one packet from a SIGALRM handler and waits for the reply in a blocking
 * recvfrom; the same alarm is what ends the wait.  With no SIGALRM it printed the
 * first reply and froze, and against a host that does not answer (the normal case
 * in a containing egress mode) it never returned — where a real machine prints
 * "100% packet loss" after -W seconds.
 *
 * Model: an expiry per process in lucas_now_realtime() nanoseconds (the SAME clock
 * the guest reads), checked from the orch loops by lucas_timers_tick().  On expiry
 * SIGALRM is queued and, if the process is parked in a blocking recvfrom, that wait
 * is interrupted with -EINTR so the handler runs — Linux semantics, and the same
 * wake pattern SIGWINCH already uses for a parked console read.
 *
 * SCOPE, deliberately narrow:
 *   · only a process that installed a SIGALRM handler and does not mask it is
 *     touched.  DFL/IGN/masked behave exactly as before (nothing delivered), so
 *     tools that arm an alarm as a watchdog with no handler (busybox wget around
 *     its TLS helper) keep their current behaviour instead of suddenly dying;
 *   · only a parked RECV wait is interrupted.  A process running normally gets the
 *     signal on its next syscall return; other park kinds are left alone. */
#define LX_SIGALRM 14
#define LUCAS_NS_PER_SEC 1000000000LL

static int64_t timer_now_ns(void) {
    int64_t s, n;
    lucas_now_realtime(&s, &n);
    return s * LUCAS_NS_PER_SEC + n;
}

/* Remaining nanoseconds of the armed timer, 0 if disarmed or already due. */
int64_t lucas_timer_remaining_ns(lucas_state_t *st) {
    if (!st || st->alarm_deadline_ns == 0) return 0;
    int64_t left = st->alarm_deadline_ns - timer_now_ns();
    return left > 0 ? left : 0;
}

/* (Re)arm the timer: fires value_ns from now, then every interval_ns if > 0.
 * value_ns <= 0 disarms.  Returns the remaining time of the PREVIOUS timer. */
int64_t lucas_timer_arm(lucas_state_t *st, int64_t value_ns, int64_t interval_ns) {
    if (!st) return 0;
    int64_t prev = lucas_timer_remaining_ns(st);
    if (value_ns <= 0) {
        st->alarm_deadline_ns = 0;
        st->alarm_interval_ns = 0;
    } else {
        st->alarm_deadline_ns = timer_now_ns() + value_ns;
        st->alarm_interval_ns = interval_ns > 0 ? interval_ns : 0;
    }
    return prev;
}

void lucas_timer_clear(lucas_state_t *st) {
    if (!st) return;
    st->alarm_deadline_ns = 0;
    st->alarm_interval_ns = 0;
}

/* alarm(seconds) → seconds left on the previous alarm, rounded up (Linux). */
int64_t lucas_sys_alarm(lucas_state_t *st, uint64_t seconds,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    int64_t prev = lucas_timer_arm(st, (int64_t)(uint32_t)seconds * LUCAS_NS_PER_SEC, 0);
    return (prev + LUCAS_NS_PER_SEC - 1) / LUCAS_NS_PER_SEC;
}

/* A signal interrupts a blocking syscall only if it will actually RUN a handler. */
static int sig_would_run_handler(lucas_state_t *st, int sig) {
    if (sig < 1 || sig > 64) return 0;
    uint64_t h = st->signal_handlers[sig - 1];
    if (h == LUCAS_SIG_DFL || h == LUCAS_SIG_IGN) return 0;
    if (*lucas_thread_sigmask(st) & sigmask_bit(sig)) return 0;
    return 1;
}

extern lucas_state_t *sotbox_get_slot(int i);
extern bool lucas_recv_wake_parked_eintr(lucas_state_t *st);
#ifndef SOTBOX_MAX_SLOTS
#define SOTBOX_MAX_SLOTS 8  /* fall-back · matches include/orch/sotbox.h */
#endif

/* Called from the orch loops on every iteration.  Cheap when nothing is armed: one
 * pointer and one integer compare per slot, and the clock is read only if some
 * timer is set. */
void lucas_timers_tick(void) {
    int64_t now = 0;
    int have_now = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st || st->alarm_deadline_ns == 0) continue;
        if (!have_now) { now = timer_now_ns(); have_now = 1; }
        if (now < st->alarm_deadline_ns) continue;

        if (st->alarm_interval_ns > 0) {          /* periodic · skip missed ticks */
            do { st->alarm_deadline_ns += st->alarm_interval_ns; }
            while (st->alarm_deadline_ns <= now);
        } else {
            st->alarm_deadline_ns = 0;            /* one-shot · consumed */
        }
        if (!sig_would_run_handler(st, LX_SIGALRM)) continue;

        lucas_signals_queue_pending(st, LX_SIGALRM);
        (void)lucas_recv_wake_parked_eintr(st);
    }
}
