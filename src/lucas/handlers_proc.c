/*
 * sotOs · LUCAS · proc handlers · exit, exit_group, and (in later tasks)
 * getpid, sched_yield, uname, arch_prctl.
 *
 * L1 scope. Other procs go into L2+.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/truth.h>
#include "antidos.h"        /* P2b · SOTBOX_FORK_QUOTA + lucas_antidos_quarantine */
#include <lucas/linux_abi.h>
#include <lucas/tty_termios.h>   /* TUI · per-session termios round-trip helpers */
#include <lucas/syscalls.h>
#include <lucas/clock.h>
#include <lucas/fs_trace.h>
#include <lucas/procd_view.h>
#include <persona/persona.h>       /* los hechos declarativos */
#include <persona/sentinel.h>      /* verdad · presentado · observado */
#include <lucas/persona_session.h>   /* M3 · per-session persona context (uname nodename) */
#include <lucas/persona_kernel.h>    /* single source of truth for release/version/nodename */
#include <orch/sotbox.h>
#include <procd/functor.h>
#include <sotos/random.h>
#include <sotos/pidrand.h>   /* C2 #10 · deterministic display_pid (ASLR-independent) */
#include <stdbool.h>

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/capops.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */

extern void lucas_park_set_deadline(lucas_state_t *st, int kind, uint64_t deadline_ms);
int lucas_persona_uid0(lucas_state_t *st);
uint32_t lucas_persona_guest_uid(lucas_state_t *st);
uint32_t lucas_persona_guest_gid(lucas_state_t *st);
/* ms del reloj monotonico dentro de `ns` nanosegundos (redondeado hacia arriba) · plazos de park */
static inline uint64_t lucas_mono_ms_from_now(uint64_t ns)
{
    int64_t s = 0, n = 0;
    lucas_now_monotonic(&s, &n);
    uint64_t now_ms = (uint64_t)s * 1000ULL + (uint64_t)(n / 1000000LL);
    uint64_t d = now_ms + (ns + 999999ULL) / 1000000ULL;
    return d ? d : 1;
}
/* El plazo de un poll/select que se vuelve a parkear tras un SIGSTOP/SIGCONT es el que tenia (jobctl.c), no `fresh`. */
static inline uint64_t park_deadline_kept_or(lucas_state_t *st, int kind, uint64_t fresh)
{
    extern uint64_t lucas_stop_restart_take(lucas_state_t *, uint8_t);
    uint64_t kept = lucas_stop_restart_take(st, (uint8_t)kind);
    return kept ? kept : fresh;
}

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

/* L3b-T2: declared in include/orch/sotbox.h but also forward-declared here
 * so handlers_proc.c (part of the lucas static lib) can call them. */
extern void sotbox_record_exit(int pid, int exit_code);
extern int  sotbox_try_wakeup_waiter(int exited_pid, int exit_code);
extern lucas_state_t *sotbox_get_slot(int idx);

/* Forward declarations for functions defined in handlers_fs.c (used by dup stub). */
int64_t lucas_sys_dup2(lucas_state_t *st, uint64_t oldfd, uint64_t newfd,
                        uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5);

/* Forward declaration (defined in handlers_fs.c). */
void lucas_close_all_fds(lucas_state_t *st);

/* Forward declaration (defined in threading.c).  Suspends all child TCBs
 * created via clone(CLONE_VM|CLONE_THREAD) so they don't outlive the
 * parent sotBox.  Critical for slot recycling: without this, leftover
 * child TCBs keep issuing syscalls via the shared badged fault EP, and
 * those land in whatever new sotBox is later allocated to the same slot
 * (L7 investigated this as the futex WAKE-storm contaminating Python's
 * slot after pthread_test exits). */
extern void lucas_threads_suspend_all(lucas_state_t *st);

int64_t lucas_sys_exit_group(lucas_state_t *st, uint64_t code,
                              uint64_t _a1, uint64_t _a2, uint64_t _a3,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* Lateral pivot · this process WAS the decoy host's shell (execve replaced
     * the ssh image with it).  Leaving it has to put the session back on the
     * host they pivoted FROM, or the parent shell keeps showing the neighbour's
     * hostname and /etc — a tell that unravels the whole illusion. */
    {   /* an exiting process takes its alarm with it: the slot is reused, and a stale
         * deadline would fire SIGALRM into whatever runs there next */
        extern void lucas_timer_clear(lucas_state_t *st);
        lucas_timer_clear(st);
    }
    if (st && st->pivot_restore_valid && st->cow_session != 0 &&
        (uint32_t)st->synthetic_pid == st->pivot_owner_pid) {
        extern int lucas_persona_count(void);
        extern const lucas_persona_t *lucas_persona_at(int);
        extern int lucas_persona_session_set(uint32_t, const lucas_persona_t *);
        for (int i = 0, n = lucas_persona_count(); i < n; ++i) {
            const lucas_persona_t *q = lucas_persona_at(i);
            if (!q || q->profile != st->pivot_prev_profile) continue;
            lucas_persona_t back = *q;
            back.tier = st->pivot_prev_tier;
            lucas_persona_session_set(st->cow_session, &back);
            lucas_persona_session_set_login(st->cow_session, 0, 0);   /* root@ otra vez */
            printf("[lucas] lateral pivot · sesion %u vuelve a %s\n",
                   st->cow_session, back.host);
            break;
        }
        st->pivot_restore_valid = 0;
    }
    /* C2 #3 (v2) · flush any buffered partial guest stdout line (a program that
     * exits without a trailing newline) before the system trace below. */
    extern void lucas_guest_line_flush(lucas_state_t *st);
    lucas_guest_line_flush(st);
    printf("[dtrace] pid=%d n=%llu seq=%016llx full=%016llx\n",
           (int)st->synthetic_pid, (unsigned long long)st->dtrace_n,
           (unsigned long long)st->dtrace_seq,
           (unsigned long long)st->dtrace_full);
    printf("[lucas] lucas_sys_exit_group(%lu) · client terminating\n",
           (unsigned long)code);

    /* Pledge census · the OR of every category this sotBox exercised.  Arming
     * a mask on an attacker-facing spawn needs evidence, not a guess: a denied
     * syscall does NOT fail, dispatch.c returns synthetic success, so a mask
     * that is one bit too narrow makes mmap return NULL or open return fd 0
     * rather than producing an error anyone would notice.  This line is the
     * measurement — run a real session, read what it used, and a candidate
     * mask is safe exactly when it covers this. */
    {
        char pbuf[128];
        printf("[pledge-census] pid=%d observed=0x%llx (%s)%s proc_id=%u\n",
               st->synthetic_pid,
               (unsigned long long)st->pledge_observed,
               pledge_mask_str(st->pledge_observed, pbuf, sizeof pbuf),
               (st->pledge == PLEDGE_ALL) ? " · unpledged" : " · pledged",
               (unsigned)st->proc_id);
    }

    /* Close all file descriptors: releases pipe refcounts and unblocks
     * any process waiting for EOF on the read end of a pipe we hold. */
    lucas_close_all_fds(st);

    /* WINE-M1 · drop any fcntl record locks this process held.  This is the
     * wineserver-liveness release: when wineserver exits/crashes, its prefix
     * F_WRLCK frees so the next wine launcher's F_SETLK is GRANTED and it
     * starts a fresh server (no permanently-wedged prefix). */
    {
        extern void lucas_reclock_release_owner(int synth_pid);
        lucas_reclock_release_owner(st->synthetic_pid);
    }

    /* Un MAP_SHARED escribible vuelve al archivo al salir el proceso · Linux
     * escribe las paginas sucias en el unmap implicito del exit. */
    {
        extern void lucas_fmap_release_owner(lucas_state_t *);
        lucas_fmap_release_owner(st);
    }

    /* M2-bug-5 · suspend any pthread child TCBs BEFORE the parent's TCB
     * is suspended.  Without this, the children outlive the parent and
     * keep issuing syscalls under the parent's badge, contaminating the
     * next sotBox that takes this slot (pthread_test → Python WAKE
     * storm on 0x402030 documented in L7).  This is a no-op when
     * n_threads == 0 (the common single-threaded L1 path). */
    lucas_threads_suspend_all(st);

    /* OBSD- OMALLOC · junk on free · the sotBox is about to be released
     * (st->exited = 1 below).  Zero all sotbox-local tracking tables AFTER
     * the close-fds + suspend-threads cleanup above so the next user of
     * this slot cannot observe stale tracking metadata from the exiting
     * client.  Defense-in-depth: orch's bootstrap path already memsets
     * the whole struct on spawn, but a future change that reuses a slot
     * without re-bootstrapping would otherwise expose residual state.
     * Each block targets a distinct sotbox-local tracking table; we do
     * NOT touch the slot's seL4 caps or the exit bookkeeping below. */
    memset(st->signal_handlers,  0, sizeof(st->signal_handlers));
    memset(st->signal_flags,     0, sizeof(st->signal_flags));
    memset(st->signal_restorers, 0, sizeof(st->signal_restorers));
    memset(st->signal_sa_mask,   0, sizeof(st->signal_sa_mask));
    memset(st->pending_signals,  0, sizeof(st->pending_signals));
    st->n_pending           = 0;
    st->signal_mask         = 0;
    st->sigaltstack_sp      = 0;
    st->sigaltstack_size    = 0;
    st->in_signal_handler   = 0;
    memset(st->futex_waiters, 0, sizeof(st->futex_waiters));
    st->n_futex_waiters     = 0;
    memset(st->epoll_table,    0, sizeof(st->epoll_table));
    st->n_epoll_instances   = 0;
    st->epoll_wait_slot     = -1;
    memset(st->eventfd_counters, 0, sizeof(st->eventfd_counters));
    st->n_eventfds          = 0;
    st->clear_child_tid     = 0;
    st->robust_list_head    = 0;
    st->robust_list_len     = 0;
    st->rseq_addr           = 0;
    st->rseq_registered     = 0;

    st->exited    = 1;
    st->exit_code = (int)code;
    seL4_TCB_Suspend(st->client_tcb);

    /* WINE-M1 · if this is a vfork child exiting WITHOUT having execve()d
     * (e.g. exec failed → glibc spawn helper _exit()s), the parent is still
     * parked in WAITING_FOR_VFORK · resume it now (no-op for non-vfork). */
    {
        extern void sotbox_vfork_resume_parent(lucas_state_t *child);
        sotbox_vfork_resume_parent(st);
    }

    /* orch_fault_loop records the exit before waking a wait4 caller. Waking
     * here delivered the status before its zombie existed; the loop then
     * inserted it and the next wait4 delivered the same child a second time. */

    /* PR 6/7 · shadow-announce the exit to procd so procd's view of the
     * proc_t flips to ZOMBIE and a PROC_EXITED + SIGCHLD event lands on
     * the ring for subscribers.  Lucas's authoritative SaveCaller path
     * stays in charge of unblocking blocked wait4 callers · procd's
     * polling wait does NOT replace it (blocking wait moves to procd
     * once reply-cap saving lands · a future PR).  PR 7 dropped the
     * PROCD_TAKEOVER_SPAWN gate · the announce is now unconditional.
     *
     * caller_slot is the procd-side slot cached on lucas_state_t at
     * spawn/fork announce time.  0 means "not announced" (announce
     * failed) · we skip the call to avoid handing procd the reserved
     * "no parent" slot 0. */
    if (st->procd_slot != 0) {
        extern int orch_procd_exit(uint32_t caller_slot, int32_t exit_status);
        int pd_rc = orch_procd_exit(st->procd_slot, (int32_t)code);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_EXIT announce failed rc=%d (slot=%u)\n",
                   pd_rc, st->procd_slot);
        }
    }

    /* Return value irrelevant · client is gone. */
    return 0;
}

int64_t lucas_sys_exit(lucas_state_t *st, uint64_t code,
                       uint64_t a1, uint64_t a2, uint64_t a3,
                       uint64_t a4, uint64_t a5) {
    /* exit(2) ends the CALLING THREAD; only exit_group(2) ends the process.
     * This used to forward to exit_group unconditionally — correct while the
     * box was single-threaded, and a process-killer once it was not.
     *
     * The main thread keeps the old behaviour: a single-threaded program's
     * exit() must still terminate it, and glibc's main thread reaches here only
     * on a real process exit. */
    extern int lucas_thread_exit_one(lucas_state_t *, seL4_CPtr);
    if (st->cur_fault_tcb != 0 && st->cur_fault_tcb != st->client_tcb &&
        lucas_thread_exit_one(st, st->cur_fault_tcb)) {
        /* Thread gone · do NOT reply (its TCB is suspended) and do NOT reap the
         * sotbox.  DEFERRED is exactly that contract in the fault loop. */
        return LUCAS_WAIT4_DEFERRED;
    }
    return lucas_sys_exit_group(st, code, a1, a2, a3, a4, a5);
}

int64_t lucas_sys_arch_prctl(lucas_state_t *st, uint64_t code, uint64_t addr,
                              uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* Target the CALLING thread, not always the main thread.  A WORKER thread
     * (a GLib/GTK pool thread) that sets its OWN TLS via arch_prctl must set ITS
     * tcb's FS base — using st->client_tcb set the MAIN thread's %fs instead, so
     * the worker's %fs stayed garbage → it read %fs:0x10 (the glibc pthread
     * self-pointer / pointer-guard) as garbage → garbage rbp/rdi → #GP (the GTK
     * render-thread crash).  cur_fault_tcb is the syscalling thread (SP-matched
     * by the fault loop); fall back to client_tcb single-thread. */
    seL4_CPtr tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    switch (code) {
        case LX_ARCH_SET_FS: {
            if (addr >= LX_TASK_SIZE_MAX) return -(int64_t)LX_EPERM;   /* ver syscalls.h */
            /* seL4 x86_64 provides seL4_TCB_SetTLSBase to set the FS base. */
            int err = seL4_TCB_SetTLSBase(tcb, addr);
            if (err) {
                printf("[lucas] arch_prctl SET_FS: TCB_SetTLSBase failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            printf("[lucas] arch_prctl SET_FS · base=0x%lx\n", (unsigned long)addr);
            return 0;
        }
        case LX_ARCH_SET_GS: {
            if (addr >= LX_TASK_SIZE_MAX) return -(int64_t)LX_EPERM;
            /* WINE-M1 · the Windows TEB lives in the %gs base: ntdll reads the
             * TEB self-pointer via `mov %gs:0x30,%rax`.  seL4 has no SetGSBase
             * (SetTLSBase is FS-only), but seL4_UserContext carries gs_base
             * (reg 20).  Read the TCB context, set gs_base, write it back.  The
             * fault-loop syscall return writes only the 18 general regs
             * (rip..r15), NOT fs_base/gs_base, so this value survives the return.
             * Without this, arch_prctl(SET_GS) returned -EINVAL → the spawned
             * wineboot's %gs base was never set → gs:[0x30] read garbage → #GP. */
            seL4_UserContext ctx;
            int err = seL4_TCB_ReadRegisters(tcb, false, 0,
                                              sizeof(ctx)/sizeof(seL4_Word), &ctx);
            if (err) {
                printf("[lucas] arch_prctl SET_GS: ReadRegisters failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            ctx.gs_base = (seL4_Word)addr;
            err = seL4_TCB_WriteRegisters(tcb, false, 0,
                                          sizeof(ctx)/sizeof(seL4_Word), &ctx);
            if (err) {
                printf("[lucas] arch_prctl SET_GS: WriteRegisters failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            {
                seL4_UserContext rb;
                if (seL4_TCB_ReadRegisters(tcb, false, 0,
                                           sizeof(rb)/sizeof(seL4_Word), &rb) == 0)
                    printf("[lucas] arch_prctl SET_GS readback gs_base=0x%lx\n",
                           (unsigned long)rb.gs_base);
            }
            printf("[lucas] arch_prctl SET_GS · base=0x%lx\n", (unsigned long)addr);
            return 0;
        }
        case LX_ARCH_GET_FS:
        case LX_ARCH_GET_GS: {
            /* Read the current FS/GS base from the TCB context and store it at
             * the user pointer `addr` (arch_prctl GET_* semantics). */
            /* The CALLING thread's FS/GS base.  client_tcb is the box's main
              * thread, so a worker asking arch_prctl(GET_FS) was handed the
              * main thread's base -- a different bug from the park ones, same
              * root: assuming one thread per sotbox. */
            seL4_UserContext ctx;
            int err = seL4_TCB_ReadRegisters(
                st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb,
                false, 0, sizeof(ctx)/sizeof(seL4_Word), &ctx);
            if (err) return -(int64_t)LX_EINVAL;
            uint64_t base = (code == LX_ARCH_GET_FS) ? (uint64_t)ctx.fs_base
                                                     : (uint64_t)ctx.gs_base;
            if (lucas_copy_to_client(st, (uintptr_t)addr, &base, sizeof(base)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        default:
            return -(int64_t)LX_EINVAL;
    }
}

int64_t lucas_sys_uname(lucas_state_t *st, uint64_t buf_vaddr,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    struct lx_utsname utsname;
    memset(&utsname, 0, sizeof(utsname));
    strcpy(utsname.sysname,  "Linux");
    /* Fidelity · ONE coherent identity across uname / /etc/hostname / /proc /
     * /sys: a real Alpine 3.20 box on the linux-lts 6.6.30 kernel.  nodename
     * MUST equal `cat /etc/hostname`, else `uname -n` vs hostname is a tell.
     * M3 · per-session persona seam: an SSH session resolves its nodename from
     * its OWN persona context (lucas_persona_session_get → host), so a future
     * session can wear a different identity without a global flip.  Fallback to
     * the per-tier default for the operator / compat guests with no ctx (Tier-2
     * canary = prod-db-01, Tier 0/1 = alpine-host). */
    {
        extern int lucas_persona_session_get(uint32_t, lucas_persona_t *);
        lucas_persona_t pc;
        int have_ctx = (st->cow_session != 0 &&
                        lucas_persona_session_get(st->cow_session, &pc));
        /* ── EL NOMBRE SALE DE LOS HECHOS, NO DE UN LITERAL ──────────────
         *
         * Antes habia dos fuentes y un literal de respaldo.  Ahora hay UNA: la
         * persona declarativa que esta puesta (persona/persona.h).  Si nadie
         * cargo ninguna, se cae a lo que traiga la sesion — pero no hay un
         * nombre de maquina escrito en este archivo, porque un nombre escrito
         * aqui es un nombre que nadie valido contra el resto de los hechos. */
        {
            const Persona *pa = persona_active();
            /* PRECEDENCIA · lo de la SESION le gana a lo global.
             *
             * Estaba al reves, y eso volvia decorativa la "costura por sesion"
             * que este mismo comentario describe: la persona declarativa global
             * ganaba siempre, asi que una sesion NO podia vestir otra identidad.
             * Se vio con el pivot lateral: tras `ssh deploy@10.0.4.12` el kernel
             * y /etc/os-release pasaban a Debian y el nodename seguia siendo
             * prod-db-01 — el banner del login prometia un host y `uname -n`
             * contestaba otro, en la misma pantalla.  Lo especifico manda; la
             * persona global queda de respaldo para quien no tiene sesion. */
            if (have_ctx && pc.host[0])       strcpy(utsname.nodename, pc.host);
            else if (pa && pa->hostname[0])   strcpy(utsname.nodename, pa->hostname);
            else                              utsname.nodename[0] = '\0';

            /* ── QUEDA ANOTADO · los tres campos ──────────────────────────
             *
             * La verdad de abajo es como se llama ESTA maquina de verdad; lo
             * presentado es lo que se acaba de contestar.  Guardar los dos por
             * separado es lo que despues permite contestar en que se esta
             * mintiendo — un registro que solo guarda lo ultimo es una lista
             * de actividad, no una cuenta de lo que se sostiene. */
            sentinel_note(SENTINEL_QUERY, st->synthetic_pid, "identidad",
                          "sotOs", utsname.nodename, "consulta del sistema");
        }
        /* release/version SALEN DE LA PERSONA · el `uname -a` de una sesion
         * tiene que coincidir con SU `/proc/version`, y la unica forma de que
         * no se puedan contradecir es que los dos LEAN el mismo campo.
         *
         * Esto era un `if (profile == DEBIAN)` con las dos cadenas del kernel
         * escritas aqui adentro, mientras `persona_session.c` tenia el nombre
         * y el hostname de las mismas distros.  Dos sitios que tenian que
         * estar de acuerdo sin que nada los obligara — y agregar una tercera
         * distro era acordarse de los dos. */
        if (have_ctx && pc.kernel_release[0]) {
            strcpy(utsname.release, pc.kernel_release);
            strcpy(utsname.version, pc.kernel_version);
        } else {
            /* Sin contexto de sesion —el operador, o un invitado de
             * compatibilidad— se usa la persona por omision, que tambien sale
             * del catalogo y no de una cadena suelta. */
            lucas_persona_t d;
            lucas_persona_default(&d);
            strcpy(utsname.release, d.kernel_release);
            strcpy(utsname.version, d.kernel_version);
        }
    }
    strcpy(utsname.machine,  "x86_64");
    /* Linux's default NIS domain is the literal string "(none)", never empty.
     * An empty domainname is a one-field tell: no stock Linux reports it, and
     * reading it costs a caller one syscall it was already making.
     * (gVisor: UnameTest.Sanity requires every field non-empty.) */
    strcpy(utsname.domainname, "(none)");


    /* La copia comun: con su propio dup_and_map, uname(0x400000) en un hijo de
     * fork escribia sobre una cap de solo lectura y colgaba al orquestador. */
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &utsname, sizeof(utsname)) != 0)
        return -(int64_t)LX_EFAULT;

    /* EL LOG DICE LO QUE SE DEVOLVIO, no lo que se devolvia antes.  Estaba
     * escrito `6.6.30-0-lts` fijo: una sesion Debian servia 6.12.43 y le
     * registraba al operador que habia servido Alpine.  No es un tell —el
     * atacante no ve esta linea— es peor de otra forma: es la vista del
     * operador contradiciendo a la caja. */
    printf("[lucas] uname · returned Linux %s / x86_64 (%s)\n",
           utsname.release, utsname.nodename);
    return 0;
}

/* ── syslog(2) · EL BUFER DEL KERNEL, QUE ES LO QUE LEE `dmesg` ──────────────
 *
 * `dmesg` es de los tres primeros comandos que alguien escribe al entrar en una
 * maquina que no conoce.  Aqui devolvia NADA —el syscall no existia y busybox
 * se comia el error en silencio— mientras `/var/log/dmesg` tenia el log de
 * arranque entero.  Un `dmesg` vacio en una maquina que lleva dias arriba no es
 * raro: es imposible.  Lo delata una tecla.
 *
 * La linea 0 del bufer es el `linux_banner`, el mismo que sirve
 * `/proc/version`, armado desde la persona de ESTA sesion.  El cuerpo sale del
 * mismo array que sirve `/var/log/dmesg`, asi que el archivo y el syscall no
 * pueden contar historias distintas.
 *
 * Las acciones son las de klogctl(2).  busybox dmesg pide SIZE_BUFFER (10) y
 * despues READ_ALL (3); util-linux pide READ_ALL directo.  Las de escritura
 * (CLEAR, CONSOLE_*) contestan 0 —exito sin efecto— porque el bufer aqui es de
 * solo lectura y un EPERM donde root no lo espera tambien es un tell.
 * Cualquier otra accion da -EINVAL, como Linux. */
extern const char *lucas_boot_log_body(void);

enum {                      /* linux/kernel.h · SYSLOG_ACTION_* */
    LX_SYSLOG_CLOSE = 0, LX_SYSLOG_OPEN = 1, LX_SYSLOG_READ = 2,
    LX_SYSLOG_READ_ALL = 3, LX_SYSLOG_READ_CLEAR = 4, LX_SYSLOG_CLEAR = 5,
    LX_SYSLOG_CONSOLE_OFF = 6, LX_SYSLOG_CONSOLE_ON = 7,
    LX_SYSLOG_CONSOLE_LEVEL = 8, LX_SYSLOG_SIZE_UNREAD = 9,
    LX_SYSLOG_SIZE_BUFFER = 10,
};

/* Arma el bufer completo (banner de la sesion + cuerpo) en `out`.  Devuelve el
 * largo, o 0 si no entra — media verdad seria peor: un dmesg truncado a la
 * mitad de una linea se nota mas que uno vacio. */
static int lucas_boot_log_render(lucas_state_t *st, char *out, size_t cap)
{
    lucas_persona_t p;
    if (!(st && st->cow_session && lucas_persona_session_get(st->cow_session, &p)))
        lucas_persona_default(&p);

    char banner[LUCAS_PERSONA_BANNER_MAX];
    int bn = lucas_persona_banner(&p, banner, (int)sizeof banner);
    if (bn <= 0) return 0;

    const char *pre  = "[    0.000000] ";
    const char *body = lucas_boot_log_body();
    size_t lpre = strlen(pre), lbody = strlen(body);
    if (lpre + (size_t)bn + lbody >= cap) return 0;

    memcpy(out, pre, lpre);
    memcpy(out + lpre, banner, (size_t)bn);
    memcpy(out + lpre + bn, body, lbody);
    out[lpre + bn + lbody] = 0;
    return (int)(lpre + bn + lbody);
}

int64_t lucas_sys_syslog(lucas_state_t *st, uint64_t type, uint64_t buf_vaddr,
                         uint64_t len, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a3; (void)a4; (void)a5;

    char log[LUCAS_PERSONA_BANNER_MAX + 2048];
    int total = lucas_boot_log_render(st, log, sizeof log);

    switch ((int)type) {
    case LX_SYSLOG_CLOSE:
    case LX_SYSLOG_OPEN:
    case LX_SYSLOG_CLEAR:
    case LX_SYSLOG_CONSOLE_OFF:
    case LX_SYSLOG_CONSOLE_ON:
    case LX_SYSLOG_CONSOLE_LEVEL:
        return 0;

    /* SIZE_UNREAD es lo que queda SIN LEER.  Un box que lleva dias arriba no
     * tiene mensajes nuevos esperando, asi que 0 es la respuesta honesta (y la
     * que da cualquier maquina tranquila). */
    case LX_SYSLOG_SIZE_UNREAD:
        return 0;

    case LX_SYSLOG_SIZE_BUFFER:
        /* El tamaño del anillo, no el de lo que hay dentro · CONFIG_LOG_BUF_SHIFT
         * por omision en x86_64 es 17 → 128 KiB, que es lo que reporta Alpine y
         * Debian.  busybox usa esto para dimensionar su malloc. */
        return 1 << 17;

    case LX_SYSLOG_READ:
    case LX_SYSLOG_READ_ALL:
    case LX_SYSLOG_READ_CLEAR: {
        if (total <= 0) return -(int64_t)LX_EIO;
        if ((int64_t)len < 0) return -(int64_t)LX_EINVAL;
        if (!buf_vaddr) return -(int64_t)LX_EINVAL;
        size_t n = (len < (uint64_t)total) ? (size_t)len : (size_t)total;
        /* READ_ALL devuelve el FINAL del anillo cuando no entra todo, que es lo
         * que hace el kernel: lo viejo se pierde primero. */
        const char *src = log + ((int)type == LX_SYSLOG_READ_ALL ? total - (int)n : 0);
        if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, src, n) != 0)
            return -(int64_t)LX_EFAULT;
        return (int64_t)n;
    }
    default:
        return -(int64_t)LX_EINVAL;
    }
}

/* OBSD- PID-DISPLAY-RANDOM · getpid/gettid return a per-sotbox random
 * uint32_t (anti-fingerprinting); internal LUCAS state still indexes by
 * the sequential synthetic_pid. */
int64_t lucas_sys_getpid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    /* Esta caja no tiene tabla de procesos de Linux: la presenta.  El numero
     * que sale de aca es el que el probe cruza contra /proc/self/stat. */
    {
        char vp[32]; snprintf(vp, sizeof(vp), "pid %d", (int)st->display_pid);
        lucas_sentinel_fact(st, "procesos", "sotbox sin pid", vp, "getpid");
    }
    return (int64_t)st->display_pid;
}

/* L11--4 · gettid stub.  LUCAS has no real threading yet (-4 will share
 * vspace between TCBs), so a single-threaded process has tid == pid.
 * OBSD- · return the randomized display_pid for anti-fingerprinting. */
int64_t lucas_sys_gettid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_sched_yield(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* Fast-path: single-thread sotbox has no peer to yield to — the yield is
     * semantically a no-op, so skip the seL4_Yield() kernel IPC entirely.
     * This keeps the fast-path latency in the hundreds of cycles (matching
     * getpid) rather than the thousands that a seL4_Yield() IPC would cost.
     * Multi-thread boxes still yield cooperatively (n_threads > 0 → else). */
    if (st->n_threads == 0) return 0;
    seL4_Yield();
    return 0;
}

/* Defined below · TIOCGPGRP must mirror its value (see the case). */
int64_t lucas_sys_getpgrp(lucas_state_t *st, uint64_t, uint64_t, uint64_t,
                          uint64_t, uint64_t, uint64_t);

static int proc_exe_is_wine(const lucas_state_t *st);   /* WINE-M1 · fwd decl, defined below */

static uint32_t pgrp_from_guest(lucas_state_t *st, uint32_t pid);   /* abajo · TIOCSPGRP y kill(-pgrp) */
int64_t lucas_sys_ioctl(lucas_state_t *st, uint64_t fd, uint64_t request,
                         uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;

    /* Doom Phase 1a · fbdev ioctls on a /dev/fb0 fd → early dispatch. */
    if (fd < LUCAS_MAX_FDS && st->fds[fd].kind == LUCAS_FD_FB) {
        extern int64_t lucas_fb_ioctl(lucas_state_t*, uint64_t, uint64_t);
        return lucas_fb_ioctl(st, request, arg);
    }

    /* For tty-related ioctls, check whether the fd is actually a terminal.
     * Pipe ends are NOT terminals; return ENOTTY so apps (ls, grep, …) detect
     * they are writing/reading from a pipe and avoid colour/column formatting. */
    bool fd_is_tty = false;
    if (fd < LUCAS_MAX_FDS) {
        lucas_fd_kind_t k = st->fds[fd].kind;
        /* STDIO fds (kind==STDIO or is_std && kind==INVALID) are ttys.
         * Pipe fds are not ttys. */
        fd_is_tty = (k == LUCAS_FD_STDIO) ||
                    (k == LUCAS_FD_INVALID && st->fds[fd].is_std);
        /* WINE-M1 · the wine launcher loads+runs the console PE in-process, so its
         * std fds 0/1/2 are hello.exe's std handles. If we report them as ttys,
         * wine's get_initial_console attaches a (nonexistent) conhost and NULLs
         * hStdOutput/hStdError → GetStdHandle returns NULL → WriteFile no-ops.
         * Force ENOTTY here: wine keeps CONSOLE_HANDLE_SHELL_NO_WINDOW, the valid
         * file handles survive into the PEB, and WriteFile reaches write_serial. */
        if (fd <= 2 && proc_exe_is_wine(st)) fd_is_tty = false;
    }

    switch (request) {
        case LX_TCGETS: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            if (!st->tty_init) { lucas_tty_termios_default(&st->cur_termios); st->tty_init = 1; }
            if (lucas_copy_to_client(st, arg, &st->cur_termios, sizeof(st->cur_termios)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TCSETS:
        case LX_TCSETSW:
        case LX_TCSETSF: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            struct lx_termios in;
            if (lucas_copy_from_client(st, (uintptr_t)arg, &in, sizeof(in)) != 0)
                return -(int64_t)LX_EFAULT;
            lucas_tty_termios_set(&st->cur_termios, &in);
            st->tty_init = 1;
            /* El tty es uno solo para toda la sesion: la disciplina de linea mira
             * el ultimo termios que cualquiera de sus procesos fijo (ash apaga
             * ISIG en el prompt y lo vuelve a prender antes de lanzar un comando). */
            { extern void lucas_tty_note_termios(const lucas_state_t *, const struct lx_termios *);
              lucas_tty_note_termios(st, &in); }
            return 0;   /* round-trips now: a follow-up TCGETS returns these flags */
        }
        case LX_TIOCGWINSZ: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            if (st->ws.ws_row == 0 || st->ws.ws_col == 0) {
                /* La ventana del atacante es una consola de verdad: su tamaño es el
                 * de la pantalla (80x45 a 1920x1080 con escala 3), no un 24x80 fijo
                 * con el que vi y less usaban media pantalla.  Por SSH lo fija el
                 * pty-req del cliente. */
                extern int console_fb_cols(void);
                extern int console_fb_rows(void);
                int fc = console_fb_cols(), fr = console_fb_rows();
                if (st->console_src != LUCAS_CONSOLE_SRC_SSH_RING && fc > 0 && fr > 0) {
                    st->ws.ws_row = (uint16_t)fr; st->ws.ws_col = (uint16_t)fc;
                } else {
                    st->ws.ws_row = 24; st->ws.ws_col = 80;   /* default until a pty-req sets it */
                }
            }
            if (lucas_copy_to_client(st, arg, &st->ws, sizeof(st->ws)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCSWINSZ: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            struct lx_winsize in;
            if (lucas_copy_from_client(st, (uintptr_t)arg, &in, sizeof(in)) != 0)
                return -(int64_t)LX_EFAULT;
            if (in.ws_row && in.ws_col) st->ws = in;
            return 0;
        }
        case LX_TIOCGPGRP: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            /* MUST return the SAME value as getpgrp() — busybox ash's
             * setjobctl spins `while (tcgetpgrp(tty) != getpgrp()) killpg(SIGTTIN)`
             * to become the foreground pgrp.  Returning synthetic_pid here while
             * getpgrp() returns display_pid (anti-fingerprint) made the two
             * never match → an infinite job-control loop that hung the
             * interactive shell before it ever printed a prompt.  Reuse the
             * exact getpgrp path so they always agree. */
            int64_t pg = lucas_sys_getpgrp(st, 0, 0, 0, 0, 0, 0);
            int32_t pgrp = (int32_t)(pg < 0 ? st->synthetic_pid : pg);
            if (lucas_copy_to_client(st, arg, &pgrp, sizeof(pgrp)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCSPGRP: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            /* El grupo en primer plano: a quien le llega ^C.  ash lo fija para
             * cada trabajo (tcsetpgrp) y lo devuelve al shell en el prompt.  Se
             * guarda en el espacio de procd, el mismo de setpgid: el invitado
             * habla en sus pids (getpgrp los traduce), y sin volver al espacio
             * de procd el ^C no encontraba a nadie en el grupo («0 proceso(s)»). */
            int32_t pgrp = 0;
            if (lucas_copy_from_client(st, (uintptr_t)arg, &pgrp, sizeof(pgrp)) != 0)
                return -(int64_t)LX_EFAULT;
            { extern void lucas_tty_note_fg(const lucas_state_t *, uint32_t);
              lucas_tty_note_fg(st, pgrp_from_guest(st, (uint32_t)pgrp));
              { extern void lucas_tty_note_fg_guest(const lucas_state_t *, uint32_t);
                lucas_tty_note_fg_guest(st, (uint32_t)pgrp); } }
            return 0;
        }
        case LX_FIONREAD: {
            uint32_t avail = 0;
            /* On a socket fd, report the byte count of the first pending RX
             * datagram (matching the connected peer).  glibc's parallel-A/AAAA
             * resolver calls ioctl(FIONREAD) to size its on-demand answer
             * buffer BEFORE recvfrom; a flat 0 left the AAAA buffer 0-length so
             * the answer was read into nothing and lost (DNS never completed).
             * Mirrors the source filter recvfrom uses on connected UDP. */
            if (fd < LUCAS_MAX_FDS && st->fds[fd].kind == LUCAS_FD_SOCKET) {
                extern int sotnet_recv_peek_len(uint32_t pid, uint32_t want_ip_be);
                int n = sotnet_recv_peek_len((uint32_t)st->synthetic_pid,
                                             st->fds[fd].connect_peer_ip_be);
                if (n > 0) avail = (uint32_t)n;
            }
            if (lucas_copy_to_client(st, arg, &avail, sizeof(avail)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_FIONBIO: {
            /* N-MISC-SYS · FIONBIO(*int) toggles non-blocking mode on the
             * fd.  Mirror the per-fd flag that fcntl(F_SETFL, O_NONBLOCK)
             * already manipulates so that Python's socket / selectors
             * paths see consistent state regardless of which ABI surface
             * they use.  Linux value: O_NONBLOCK == 04000 (octal). */
            #define LX_O_NONBLOCK_LOCAL 04000
            if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
            lucas_fd_t *e = &st->fds[fd];
            if (e->kind == LUCAS_FD_INVALID && !e->is_std)
                return -(int64_t)LX_EBADF;
            if (arg == 0) return -(int64_t)LX_EFAULT;
            uint32_t on = 0;
            if (lucas_copy_from_client(st, (uintptr_t)arg,
                                         &on, sizeof(on)) != 0)
                return -(int64_t)LX_EFAULT;
            if (on)
                e->flags |= LX_O_NONBLOCK_LOCAL;
            else
                e->flags &= ~LX_O_NONBLOCK_LOCAL;
            return 0;
        }
        /* ── SIOCGIFADDR / SIOCGIFNETMASK ────────────────────────────────
         *
         * La segunda via del dominio `red`.  El probe pregunta la direccion
         * de la interfaz por ioctl y la salida por /proc/net/route, y compara
         * que describan la MISMA red; sin esto el ioctl devolvia ENOTTY, la
         * comparacion quedaba adentro de un `if` que nunca se cumplia, y el
         * dominio se verificaba por UNA sola via — que es no verificarlo.
         *
         * Se agrega porque el probe la consume: es la excepcion que la propia
         * restriccion contempla, y esta es la justificacion.
         *
         * Los valores salen de lucas_net_identity, igual que la tabla de
         * rutas: dos respuestas que tienen que cerrar no pueden salir de dos
         * literales distintos.  El nombre de interfaz no se valida contra una
         * lista: cualquiera que pregunte por una iface recibe la de la caja,
         * que es lo que hace un Linux con un solo NIC cuando le preguntan por
         * el que tiene. */
        case 0x8915:   /* SIOCGIFADDR    */
        case 0x891b: { /* SIOCGIFNETMASK */
            if (arg == 0) return -(int64_t)LX_EFAULT;
            uint32_t ip = 0, mask = 0;
            lucas_net_identity(&ip, &mask, NULL);
            /* struct ifreq · 16 bytes de nombre y despues sockaddr_in:
             *   [16] sa_family (2) · sin_port (2) · sin_addr (4) */
            uint8_t ifr[40];
            if (lucas_copy_from_client(st, (uintptr_t)arg, ifr, sizeof(ifr)) != 0)
                return -(int64_t)LX_EFAULT;
            memset(ifr + 16, 0, sizeof(ifr) - 16);
            ifr[16] = 2; ifr[17] = 0;                      /* AF_INET */
            uint32_t v = (request == 0x8915) ? ip : mask;
            memcpy(ifr + 20, &v, 4);
            if (lucas_copy_to_client(st, (uintptr_t)arg, ifr, sizeof(ifr)) != 0)
                return -(int64_t)LX_EFAULT;
            {
                char b[40];
                const uint8_t *o = (const uint8_t *)&v;
                snprintf(b, sizeof(b), "%u.%u.%u.%u", o[0], o[1], o[2], o[3]);
                lucas_sentinel_fact(st, "red", b, b,
                                    request == 0x8915 ? "ioctl(SIOCGIFADDR)"
                                                      : "ioctl(SIOCGIFNETMASK)");
            }
            return 0;
        }
        default:
            return -(int64_t)25;  /* -ENOTTY */
    }
}

int64_t lucas_sys_rt_sigaction(lucas_state_t *st, uint64_t sig, uint64_t act,
                                uint64_t oact, uint64_t sigsetsize,
                                uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    /* Defined in signals.c · function-local extern keeps the include out
     * of file scope per worker-brief constraints. */
    extern int64_t lucas_signals_rt_sigaction(lucas_state_t *st, int sig,
                                               uint64_t act_uptr,
                                               uint64_t oact_uptr,
                                               size_t sigsetsize);
    return lucas_signals_rt_sigaction(st, (int)sig, act, oact,
                                       (size_t)sigsetsize);
}

int64_t lucas_sys_rt_sigprocmask(lucas_state_t *st, uint64_t how, uint64_t set,
                                  uint64_t oset, uint64_t sigsetsize,
                                  uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    extern int64_t lucas_signals_rt_sigprocmask(lucas_state_t *st, int how,
                                                 uint64_t set_uptr,
                                                 uint64_t oset_uptr,
                                                 size_t sigsetsize);
    return lucas_signals_rt_sigprocmask(st, (int)how, set, oset,
                                         (size_t)sigsetsize);
}

int64_t lucas_sys_sigaltstack(lucas_state_t *st, uint64_t ss, uint64_t oss,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_signals_sigaltstack(lucas_state_t *st,
                                              uint64_t ss_uptr,
                                              uint64_t oss_uptr);
    return lucas_signals_sigaltstack(st, ss, oss);
}

int64_t lucas_sys_set_tid_address(lucas_state_t *st, uint64_t tidptr,
                                   uint64_t _a1, uint64_t _a2, uint64_t _a3,
                                   uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* POST-L9-BUDGET diagnostic: count invocations so we can disambiguate
     * a true spin-loop (many calls, growing counter, no FS progress) from
     * a slow-init/silent hang (single call, then no further activity).
     * The static counter is per-process · which is exactly the scope we
     * want for the per-thread set_tid_address ABI.  No-op when
     * CONFIG_LUCAS_FS_TRACE is undefined. */
    static unsigned int set_tid_calls = 0;
    set_tid_calls++;
    /* L8-set_tid · Linux semantics: store tidptr in TCB.clear_child_tid
     * and return the calling thread's TID.  The handler has no other
     * side effects · Python's musl __init_tp uses the return value to
     * populate `td->tid` and continues the init path on a positive int.
     *
     * PIDUNI · display_pid, not synthetic_pid. musl caches this return in
     * td->tid and gettid() answers from that cache, so returning the internal
     * index here made a threaded process report tid=3 to itself while
     * gettid()'s own handler said 43465 -- two answers to the same question,
     * from the same process, in the same breath. display_pid is >= 1000, so the
     * "positive int" invariant musl's __init_tp needs holds with room to
     * spare. */
    if (st->synthetic_pid == 0) st->synthetic_pid = 1;
    if (st->display_pid == 0)
        st->display_pid = sotbox_pid_display_for(st);
    st->clear_child_tid = tidptr;
    int64_t ret = (int64_t)st->display_pid;
    LUCAS_FS_TRACE("set_tid n=%u tidptr=0x%lx -> %ld",
                   set_tid_calls, (unsigned long)tidptr, (long)ret);
    return ret;
}

struct lx_rlimit { uint64_t rlim_cur, rlim_max; };
struct lx_sysinfo {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram, freeram, sharedram, bufferram;
    uint64_t totalswap, freeswap;
    uint16_t procs;
    char     pad0[6];
    uint64_t totalhigh, freehigh;
    uint32_t mem_unit;
    char     pad1[4];
};

int64_t lucas_sys_prlimit64(lucas_state_t *st, uint64_t pid, uint64_t resource,
                             uint64_t new_lim, uint64_t old_lim,
                             uint64_t _a4, uint64_t _a5) {
    (void)pid; (void)_a4; (void)_a5;

    /* EL LADO DE ESCRITURA EXISTE AHORA.  new_lim se descartaba con
     * (void)new_lim, asi que setrlimit(2) no hacia nada — y un programa que
     * se auto-acota su espacio de direcciones seguia pudiendo mapear sin
     * limite.  Ignorar un limite que el proceso se puso a si mismo es lo
     * opuesto de lo que un supervisor con contencion deberia hacer, y es la
     * misma razon por la que RLIMIT_NOFILE ya se honraba. */
    if (new_lim && resource == 9 /*RLIMIT_AS*/) {
        struct lx_rlimit nr;
        if (lucas_copy_from_client(st, (uintptr_t)new_lim, &nr, sizeof(nr)) != 0)
            return -(int64_t)LX_EFAULT;
        /* Mismo cuidado que RLIMIT_DATA abajo: aca 0 todavia significa "sin
         * limite" porque la aplicacion de RLIMIT_AS esta desactivada (ver
         * lucas_as_would_exceed y docs/gvisor-oracle-findings.md).  Cuando se
         * vuelva a activar, esto necesita su propio bit igual que rlim_data_set
         * — un RLIMIT_AS de cero es un limite, no su ausencia. */
        st->rlim_as_cur = (nr.rlim_cur == ~0UL) ? 0 : nr.rlim_cur;
        printf("[rlimit] pid=%d RLIMIT_AS = %lu bytes%s\n", st->synthetic_pid,
               (unsigned long)st->rlim_as_cur,
               st->rlim_as_cur ? "" : " (sin limite)");
    }

    if (new_lim && resource == 7 /*RLIMIT_NOFILE*/) {
        /* musl implementa setrlimit() SOBRE prlimit64, asi que este es el
         * camino por el que llega de verdad.  Estaba solo en
         * lucas_sys_setrlimit — dos puertas a un solo hecho y una sin cablear:
         * un proceso que bajaba su limite de descriptores por la puerta que
         * usa la libc no acotaba nada.  (gVisor: DupTest.Rlimit.) */
        struct lx_rlimit nr;
        if (lucas_copy_from_client(st, (uintptr_t)new_lim, &nr, sizeof(nr)) != 0)
            return -(int64_t)LX_EFAULT;
        if (nr.rlim_cur > nr.rlim_max) return -(int64_t)LX_EINVAL;
        st->rlim_nofile_cur = (nr.rlim_cur > 0xFFFFFFFFULL) ? 0xFFFFFFFFu
                                                            : (uint32_t)nr.rlim_cur;
        printf("[rlimit] pid=%d RLIMIT_NOFILE = %lu · techo efectivo %d\n",
               st->synthetic_pid, (unsigned long)nr.rlim_cur, lucas_fd_limit(st));
    }

    if (new_lim && resource == 1 /*RLIMIT_FSIZE*/) {
        struct lx_rlimit nr;
        if (lucas_copy_from_client(st, (uintptr_t)new_lim, &nr, sizeof(nr)) != 0)
            return -(int64_t)LX_EFAULT;
        st->rlim_fsize_set = (nr.rlim_cur == ~0UL) ? 0 : 1;
        st->rlim_fsize_cur = st->rlim_fsize_set ? nr.rlim_cur : 0;
        printf("[rlimit] pid=%d RLIMIT_FSIZE = %s%lu\n", st->synthetic_pid,
               st->rlim_fsize_set ? "" : "sin limite (",
               (unsigned long)st->rlim_fsize_cur);
    }

    if (new_lim && resource == 2 /*RLIMIT_DATA*/) {
        struct lx_rlimit nr;
        if (lucas_copy_from_client(st, (uintptr_t)new_lim, &nr, sizeof(nr)) != 0)
            return -(int64_t)LX_EFAULT;
        /* CERO ES UN LIMITE, NO LA AUSENCIA DE UNO.
         *
         * El primer intento guardaba ~0 (RLIM_INFINITY) como 0 y usaba 0 para
         * decir "sin limite" — con lo cual un RLIMIT_DATA de CERO, que es
         * justamente lo que el test pone para que todo brk falle, entraba como
         * "sin limite" y no acotaba nada.  Dos significados en un campo, otra
         * vez.  Ahora el hecho "¿hay limite?" vive en su propio bit y el valor
         * es el valor. */
        st->rlim_data_set = (nr.rlim_cur == ~0UL) ? 0 : 1;
        st->rlim_data_cur = st->rlim_data_set ? nr.rlim_cur : 0;
        printf("[rlimit] pid=%d RLIMIT_DATA = %s%lu\n", st->synthetic_pid,
               st->rlim_data_set ? "" : "sin limite (",
               (unsigned long)st->rlim_data_cur);
    }

    if (!old_lim) return 0;
    struct lx_rlimit r = { ~0UL, ~0UL };
    switch (resource) {
        case 9:  /* RLIMIT_AS · lo que el proceso se puso, si se puso algo */
            if (st->rlim_as_cur) r.rlim_cur = st->rlim_as_cur;
            break;
        /* RLIMIT_CPU (0) queda en infinito: `ulimit -t` decia 0 segundos, un limite que ningun proceso
         * sobreviviria y que ningun Linux reporta por defecto.  Los demas, los valores de un Linux normal. */
        case 6:  r.rlim_cur = r.rlim_max = 15232;   break;              /* RLIMIT_NPROC */
        case 8:  r.rlim_cur = r.rlim_max = 8388608; break;              /* RLIMIT_MEMLOCK · 8 MiB */
        case 11: r.rlim_cur = r.rlim_max = 15232;   break;              /* RLIMIT_SIGPENDING */
        case 12: r.rlim_cur = r.rlim_max = 819200;  break;              /* RLIMIT_MSGQUEUE */
        case 13: case 14: r.rlim_cur = r.rlim_max = 0; break;           /* RLIMIT_NICE · RLIMIT_RTPRIO */
        case 1:  /* RLIMIT_FSIZE */
            if (st->rlim_fsize_set) r.rlim_cur = st->rlim_fsize_cur;
            break;
        case 2:  /* RLIMIT_DATA · lo que el proceso se puso, si se puso algo */
            if (st->rlim_data_set) r.rlim_cur = st->rlim_data_cur;
            break;
        case 3:
            /* RLIMIT_STACK · 2 MiB, not the 8 MiB default this reported before.
             *
             * This is the number glibc and musl size a THREAD STACK from, and
             * anonymous memory in sotOs is committed eagerly — so an 8 MiB
             * answer means every thread costs 8 MiB of real frames the moment
             * it is created, whether it touches them or not.  Measured: a test
             * holding 33 threads live consumed 255 of the heavy arena's 256 MiB
             * in stacks alone and the next pthread_create failed.
             *
             * Reporting a limit the system can actually honour is not a
             * deception, it is the truthful answer: plenty of real hosts run
             * `ulimit -s 2048`, and a bounded supervisor declaring a bound
             * consistent with its arena budget is exactly what it should do.
             * The alternative — promise 8 MiB per thread and fail on the 32nd —
             * is the version that lies.
             *
             * The principled fix is lazy anonymous commit, so an untouched
             * stack page costs nothing; see docs/gvisor-oracle-findings.md.
             * Until that lands, the declared limit and the enforced budget
             * should at least agree. */
            r.rlim_cur = 2 * 1024 * 1024;
            r.rlim_max = 8 * 1024 * 1024;
            break;
        case 4: r.rlim_cur = 0; break;                                   /* RLIMIT_CORE */
        case 7:  /* RLIMIT_NOFILE */
            /* Lo declarado y lo aplicado son el MISMO numero · ver
             * LUCAS_MAX_FDS en state.h.  Soft 1024 es lo que reporta Alpine 3.20
             * Y la verdad de esta caja: un invitado que confie en el no puede
             * pasar del techo de la mesa y cobrarse un EMFILE que habria que
             * explicar.  Una vez que el proceso fija SU PROPIO limite
             * (setrlimit) se lo devuelve tal cual — un getrlimit que
             * contradice el setrlimit recien aceptado es una huella, y los
             * llamadores lo releen.  El hard sigue siendo el de Alpine
             * (524288). */
            r.rlim_cur = st->rlim_nofile_cur ? st->rlim_nofile_cur
                                             : (uint64_t)LUCAS_MAX_FDS;
            r.rlim_max = 524288;
            break;
        default: break;
    }
    return lucas_copy_to_client(st, old_lim, &r, sizeof(r))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_getrlimit(lucas_state_t *st, uint64_t resource, uint64_t rlim,
                             uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3;
    return lucas_sys_prlimit64(st, 0, resource, 0, rlim, _a4, _a5);
}

/* setitimer/getitimer · ITIMER_REAL is real now (see the block in signals.c).
 *
 * It used to be a no-op that never delivered SIGALRM, which froze anything that
 * waits with a signal-driven timeout — busybox ping first among them.  Only
 * ITIMER_REAL (which=0) is implemented; ITIMER_VIRTUAL/PROF measure CPU time the
 * guest has no honest way to report, so they keep the old accept-and-report-
 * disarmed behaviour rather than pretending. */
struct lx_itimerval { int64_t it_iv_s, it_iv_us, it_v_s, it_v_us; };

extern int64_t lucas_timer_remaining_ns(lucas_state_t *st);
extern int64_t lucas_timer_arm(lucas_state_t *st, int64_t value_ns, int64_t interval_ns);

static void itimer_fill(struct lx_itimerval *o, int64_t value_ns, int64_t interval_ns) {
    o->it_v_s   = value_ns / 1000000000LL;
    o->it_v_us  = (value_ns % 1000000000LL) / 1000;
    o->it_iv_s  = interval_ns / 1000000000LL;
    o->it_iv_us = (interval_ns % 1000000000LL) / 1000;
}

int64_t lucas_sys_setitimer(lucas_state_t *st, uint64_t which, uint64_t new_val,
                             uint64_t old_val, uint64_t _a3,
                             uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (which > 2) return -(int64_t)LX_EINVAL;   /* ITIMER_REAL 0 · VIRTUAL 1 · PROF 2 */
    struct lx_itimerval nv;
    if (!new_val || lucas_copy_from_client(st, new_val, &nv, sizeof(nv)))
        return -(int64_t)LX_EFAULT;
    if (nv.it_v_s < 0 || nv.it_iv_s < 0 || nv.it_v_us < 0 || nv.it_v_us >= 1000000 ||
        nv.it_iv_us < 0 || nv.it_iv_us >= 1000000)
        return -(int64_t)LX_EINVAL;
    if (which != 0) {
        /* ITIMER_VIRTUAL / ITIMER_PROF · en CPU consumida por la caja (jobctl.c), que
         * aca no separa usuario de sistema: los dos miden lo mismo.  Vencen SIGVTALRM /
         * SIGPROF en lucas_timers_tick. */
        extern int64_t lucas_cpu_ns(const lucas_state_t *);
        const int k = (int)which - 1;
        const int64_t cpu = lucas_cpu_ns(st);
        int64_t prev_left = st->itimer_cpu_deadline_ns[k] ? st->itimer_cpu_deadline_ns[k] - cpu : 0;
        if (prev_left < 0) prev_left = 0;
        int64_t prev_interval = st->itimer_cpu_interval_ns[k];
        int64_t value_ns = nv.it_v_s * 1000000000LL + nv.it_v_us * 1000LL;
        st->itimer_cpu_interval_ns[k] = value_ns ? nv.it_iv_s * 1000000000LL + nv.it_iv_us * 1000LL : 0;
        st->itimer_cpu_deadline_ns[k] = value_ns ? cpu + value_ns : 0;
        if (old_val) {
            struct lx_itimerval ov; itimer_fill(&ov, prev_left, prev_interval);
            if (lucas_copy_to_client(st, old_val, &ov, sizeof(ov))) return -(int64_t)LX_EFAULT;
        }
        return 0;
    }

    int64_t prev_interval = st->alarm_interval_ns;
    int64_t prev_left = lucas_timer_arm(st,
        nv.it_v_s * 1000000000LL + nv.it_v_us * 1000LL,
        nv.it_iv_s * 1000000000LL + nv.it_iv_us * 1000LL);
    if (old_val) {
        struct lx_itimerval ov; itimer_fill(&ov, prev_left, prev_interval);
        if (lucas_copy_to_client(st, old_val, &ov, sizeof(ov))) return -(int64_t)LX_EFAULT;
    }
    return 0;
}

int64_t lucas_sys_getitimer(lucas_state_t *st, uint64_t which, uint64_t cur_val,
                             uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (which > 2) return -(int64_t)LX_EINVAL;
    if (cur_val) {
        struct lx_itimerval o = { 0, 0, 0, 0 };
        if (which == 0) itimer_fill(&o, lucas_timer_remaining_ns(st), st->alarm_interval_ns);
        else {
            extern int64_t lucas_cpu_ns(const lucas_state_t *);
            const int k = (int)which - 1;
            int64_t left = st->itimer_cpu_deadline_ns[k] ? st->itimer_cpu_deadline_ns[k] - lucas_cpu_ns(st) : 0;
            if (left < 0) left = 0;
            itimer_fill(&o, left, st->itimer_cpu_interval_ns[k]);
        }
        if (lucas_copy_to_client(st, cur_val, &o, sizeof(o))) return -(int64_t)LX_EFAULT;
    }
    return 0;
}

int64_t lucas_sys_sysinfo(lucas_state_t *st, uint64_t info_vaddr,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_sysinfo si = { 0 };
    /* DE truth-core, no de constantes · ver include/lucas/truth.h.
     * sysinfo decia 2 GiB y /proc/meminfo decia 2048392 kB: dos constantes que
     * ni siquiera coincidian entre si (50 MB de diferencia), y un runtime que
     * lea las dos para dimensionar su heap ve una contradiccion. */
    {
        struct truth_machine m;
        truth_get_machine(st, &m);
        si.uptime   = (int64_t)m.uptime_sec;
        si.totalram = m.ram_total;
        si.freeram  = m.ram_free;
        si.procs    = (uint16_t)truth_list_processes(NULL, 0);
        if (si.procs == 0) si.procs = 1;
        si.mem_unit = 1;
    }
    return lucas_copy_to_client(st, info_vaddr, &si, sizeof(si))
            ? -(int64_t)LX_EFAULT : 0;
}

/* === L3a-T9 / L3b-T2: fork / clone / wait4 ============================== */

extern int64_t sotbox_fork(lucas_state_t *parent);
extern int     sotbox_reap(int pid_want, int *out_exit);
extern bool    sotbox_has_children(int caller_slot, int64_t want);

int64_t lucas_sys_fork(lucas_state_t *st,
                       uint64_t _0, uint64_t _1, uint64_t _2,
                       uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if (++st->fork_attempts > SOTBOX_FORK_QUOTA)
        return lucas_antidos_quarantine(st);
    printf("[lucas] fork()\n");
    return sotbox_fork(st);
}

/* x86-64 raw clone ABI: clone(flags, stack, parent_tid, child_tid, tls)
 * = (rdi, rsi, rdx, r10, r8).  The dispatcher passes args positionally as
 * (a0..a5) = (rdi, rsi, rdx, r10, r8, r9), so the 4th handler arg is r10
 * (child_tid = ctid) and the 5th is r8 (tls).  These were previously NAMED
 * the other way round (tls, ctid), so CLONE_SETTLS handed the child_tid
 * POINTER to seL4_TCB_SetTLSBase instead of the real TLS base → the child's
 * %fs:0 self-pointer was bogus → the first TLS-relative access (e.g.
 * pthread_setcanceltype reading %fs:0 then [self+0x41]) faulted on a
 * near-NULL address.  Latent until Chocolate Doom: doomgeneric/doomsdl never
 * open audio so never spawn a pthread; Chocolate's sound thread is the first. */
int64_t lucas_sys_clone(lucas_state_t *st, uint64_t flags, uint64_t newsp,
                        uint64_t ptid, uint64_t ctid, uint64_t tls,
                        uint64_t _5) {
    /* L11--3 · log threading flags for visibility.  Python uses
     * CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD
     * | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID |
     * CLONE_CHILD_CLEARTID = 0x3d0f00.  Detect and log.
     *
     * PR 14 · LX_CLONE_* values come from lucas/syscalls.h (canonical
     * source shared with procd) instead of local #defines so the bit
     * positions stay in lockstep across the ABI. */

    int is_thread_create = (flags & LX_CLONE_VM) && (flags & LX_CLONE_THREAD);
    /* WINE-M1 · TRUE vfork: CLONE_VM | CLONE_VFORK without CLONE_THREAD is what
     * glibc's posix_spawn / vfork-based exec helper uses (wine starts wineserver
     * this way · flags 0x4111 = CLONE_VM|CLONE_VFORK|SIGCHLD).  The child must
     * SHARE the parent's live address space (not a copy-fork snapshot) and the
     * parent must block until the child execs/exits — see sotbox_vfork(). */
    int is_vfork = (flags & LX_CLONE_VM) && (flags & LX_CLONE_VFORK)
                   && !(flags & LX_CLONE_THREAD);
    printf("[clone] pid=%d flags=0x%lx %s%s%s%s%s%s%s%s%s· %s\n",
           st->synthetic_pid, (unsigned long)flags,
           (flags & LX_CLONE_VM)             ? "VM "      : "",
           (flags & LX_CLONE_FS)             ? "FS "      : "",
           (flags & LX_CLONE_FILES)          ? "FILES "   : "",
           (flags & LX_CLONE_SIGHAND)        ? "SIGHAND " : "",
           (flags & LX_CLONE_THREAD)         ? "THREAD "  : "",
           (flags & LX_CLONE_SETTLS)         ? "SETTLS "  : "",
           (flags & LX_CLONE_PARENT)         ? "PARENT "  : "",
           (flags & LX_CLONE_VFORK)          ? "VFORK "   : "",
           (flags & LX_CLONE_PIDFD)          ? "PIDFD "   : "",
           is_thread_create
               ? "POSIX-thread-create · real-TCB shared-vspace path (U2)"
               : "(treating as fork)");

    (void)_5;

    if (is_thread_create) {
        /* U2 · real threading: allocate a fresh TCB sharing parent's
         * vspace + cnode.  Helper is in threading.c · extern in-body to
         * comply with U2's no-file-scope-additions constraint.
         *
         * PR 13 · pass ctid (child_tid_ptr) through so the helper can
         * stash it in thread_list[slot].clear_tid_ptr for the per-thread
         * exit path's futex(addr, 1) wake (joiners block on this
         * address inside pthread_join). */
        (void)ptid;  /* thread-path: parent_tid_ptr handled by glibc-side
                       PARENT_SETTID flag which we honour for fork-like
                       below; the thread path doesn't write back. */
        extern int64_t lucas_thread_clone(lucas_state_t *, uint64_t newsp,
                                          uint64_t tls, uint64_t flags,
                                          uint64_t ctid,
                                          const lucas_thread_start_t *);
        /* NULL = semantica de clone · el hilo reanuda el camino del que llamo.
         * El parametro lo usa daVE, que arranca en una direccion elegida. */
        /* Como Linux: la TLS cuenta solo con CLONE_SETTLS, y una fuera del
         * espacio de usuario es EPERM antes de crear nada (ver syscalls.h). */
        if (!(flags & LX_CLONE_SETTLS)) tls = 0;
        else if (tls >= LX_TASK_SIZE_MAX) return -(int64_t)LX_EPERM;
        return lucas_thread_clone(st, newsp, tls, flags, ctid, NULL);
    }

    if (is_vfork) {
        /* WINE-M1 · share-vspace child + park the parent (deferred reply).
         * Counted toward the fork-bomb quota like any fork-like clone. */
        (void)ptid; (void)tls; (void)ctid;
        if (++st->fork_attempts > SOTBOX_FORK_QUOTA)
            return lucas_antidos_quarantine(st);
        extern int64_t sotbox_vfork(lucas_state_t *parent, uint64_t newsp);
        printf("[clone] pid=%d · routing to TRUE vfork (CLONE_VM|CLONE_VFORK)\n",
               st->synthetic_pid);
        return sotbox_vfork(st, newsp);
    }

    /* L3a: ignore clone-specific flags · treat as plain fork.
     *
     * PR 14 · honour CLONE_PARENT_SETTID and CLONE_PIDFD on the
     * fork-like path · both write a uint32_t into the caller's
     * parent_tid_ptr (Linux ABI · the ptr serves double duty).  We do
     * the fork first so we have a child pid to report, then write back
     * to the parent's vspace before returning.
     *
     * CLONE_PIDFD scope reduction · we don't allocate a real
     * "pidfd" object (procd has no per-sotbox fd table accessible
     * from procd's vspace today).  Instead we write the child's
     * synthetic_pid into parent_tid_ptr · operator-visible note logged so
     * a future PR landing real pidfd_open() can stop fudging this. */
    (void)newsp; (void)tls;
    /* P2b · count a fork-like clone toward the fork-bomb quota (a real pthread
     * thread-create — CLONE_VM|CLONE_THREAD — is handled above and NOT counted). */
    if (++st->fork_attempts > SOTBOX_FORK_QUOTA)
        return lucas_antidos_quarantine(st);
    printf("[clone] forwarding to fork (no CLONE_THREAD)\n");
    int64_t child_pid = sotbox_fork(st);

    if (child_pid > 0 && ptid != 0) {
        if (flags & LX_CLONE_PARENT_SETTID) {
            uint32_t pid32 = (uint32_t)child_pid;
            if (lucas_copy_to_client(st, (uintptr_t)ptid,
                                       &pid32, sizeof(pid32)) != 0) {
                printf("[clone] CLONE_PARENT_SETTID · copy_to_client failed "
                       "(ptid=0x%lx child=%ld)\n",
                       (unsigned long)ptid, (long)child_pid);
            } else {
                printf("[clone] CLONE_PARENT_SETTID · wrote child_pid=%u to "
                       "ptid=0x%lx\n", pid32, (unsigned long)ptid);
            }
        }
        if (flags & LX_CLONE_PIDFD) {
            /* PR 14 scope reduction · no real pidfd object today.  We
             * stash the child's synthetic_pid in ptid so the caller can
             * still address the child via the existing kill / waitpid
             * surfaces.  A future PR adding a real per-sotbox fd table
             * accessible across vspaces can replace this with a true
             * pidfd. */
            uint32_t pidfd_placeholder = (uint32_t)child_pid;
            if (lucas_copy_to_client(st, (uintptr_t)ptid,
                                       &pidfd_placeholder,
                                       sizeof(pidfd_placeholder)) != 0) {
                printf("[clone] CLONE_PIDFD recorded · copy_to_client failed\n");
            } else {
                printf("[clone] CLONE_PIDFD recorded · fd allocation deferred · "
                       "placeholder=%u at ptid=0x%lx\n",
                       pidfd_placeholder, (unsigned long)ptid);
            }
        }
    }
    return child_pid;
}

/*
 * L3b-T2: blocking wait4 via SaveCaller + async reply.
 *
 * Quick path: zombie already in the reap table → return immediately.
 * Slow path:  allocate a fresh cslot, SaveCaller into it, park the
 *             sotBox in WAITING_FOR_CHILD state, return the anomaly
 *             LUCAS_WAIT4_DEFERRED.  orch_fault_loop sees the anomaly
 *             and skips seL4_Reply; when the child exits,
 *             sotbox_try_wakeup_waiter sends to the saved reply cap.
 */
int64_t lucas_sys_wait4(lucas_state_t *st, uint64_t pid, uint64_t status_vaddr,
                        uint64_t options, uint64_t rusage,
                        uint64_t _4, uint64_t _5) {
    (void)_4; (void)_5;

    /* PIDUNI · the guest holds DISPLAY pids (fork returns one); everything below
     * this line -- the zombie table, sotbox_reap_p, waiting_for_pid, the procd
     * announce -- is indexed by synthetic_pid. Translate once, here, so the body
     * is untouched and the boundary is a single visible line.
     *
     * -1 (any child) and 0 (own process group) are not pids and pass through;
     * a value already in the synthetic range passes through too, so a fixture
     * or a pre-existing child that still speaks 1..8 keeps working. */
    /* 9w · a IDENTIDAD (proc_id), no a ranura: el hijo esperado puede estar muerto
     * y su ranura reasignada. kill() sigue traduciendo a ranura (objetivo vivo). */
    extern int64_t sotbox_pid_arg_to_key(int64_t pid);
    pid = (uint64_t)sotbox_pid_arg_to_key((int64_t)pid);

    /* F_proc · if pid > 0 names a synth child, return 0 immediately even
     * without WNOHANG (no real zombie will ever materialize).  BUT a canary-shell
     * real-fork child (e.g. dpkg-deb's decompressor/tar over SSH) is announced to
     * procd as FPROC_SYNTH_FORK yet runs for REAL — for it the shortcut must NOT
     * fire (it made dpkg-deb's blocking waitpid(tar) return 0 → "wait for tar
     * subprocess failed: Success" → abort, even though the extraction completed).
     * Skip the shortcut when a live TCB backs the pid; fall through to the real
     * blocking wait/reap. */
    if ((int64_t)pid > 0) {
        extern int sotbox_key_has_real_tcb(int key);
        lucas_proc_view_t target_view;
        if (lucas_proct_find_synthetic_pid((uint32_t)pid, &target_view) == 0 &&
            target_view.functor_proc == FPROC_SYNTH_FORK &&
            !sotbox_key_has_real_tcb((int)pid)) {
            printf("[lucas] wait4(pid=%d) synth child · returning 0 (no real zombie)\n",
                   (int)pid);
            return 0;
        }
    }

    /* Quick path: zombie already reaped.  Pass our OWN synthetic_pid so we can
     * only reap our OWN direct children — a grandparent's wait4(-1) must not
     * steal a grandchild's zombie (Linux semantics; the apt-get update hang). */
    extern int sotbox_reap_x(int64_t want, int caller_pid, int *out_exit, int *out_display);
    int exit_code = 0, reap_disp = 0;
    int reaped = sotbox_reap_x((int64_t)pid, st->synthetic_pid, &exit_code, &reap_disp);
    if (reaped >= 0) {
        /* Fork-bomb accounting: reaping a child cancels one outstanding fork, so
         * fork_attempts tracks LIVE un-reaped children, not lifetime forks.  A
         * normal interactive shell (fork→exec→exit→reap per command) stays near 0
         * and never trips the quota; a real fork bomb (children never reaped, they
         * keep forking) climbs past it.  Without this, ANY session that runs >16
         * commands was SIGKILL'd as a "fork bomb" (a usability + deception tell). */
        if (st->fork_attempts > 0) st->fork_attempts--;
        /* WIFSIGNALED vs WIFEXITED · ver lucas_state_t.exit_signal. */
        extern int sotbox_last_reap_signal(void);
        int rsig = sotbox_last_reap_signal();
        int wstatus = rsig ? (rsig & 0x7f) : ((exit_code & 0xff) << 8);
        if (status_vaddr) {
            if (lucas_copy_to_client(st, status_vaddr, &wstatus, sizeof(wstatus)) != 0)
                return -(int64_t)LX_EFAULT;
        }
        { extern void lucas_wait_write_rusage(lucas_state_t *, uint64_t); lucas_wait_write_rusage(st, rusage); }   /* `time` (jobctl.c) */
        if (st->waitid_infop_vaddr) {   /* waitid(2) · el mismo hecho, como siginfo_t */
            extern int lucas_waitid_write_info(lucas_state_t *, uint64_t, int, int);
            if (lucas_waitid_write_info(st, st->waitid_infop_vaddr,
                                        reap_disp ? reap_disp : reaped, wstatus) != 0)
                return -(int64_t)LX_EFAULT;
        }
        printf("[lucas] wait4(pid=%d): reaped pid=%d exit_code=%d (immediate)"
               " caller_proc_id=%u caller_display=%u reaped_display=%d\n",
               (int)(int64_t)pid, reaped, exit_code, (unsigned)st->proc_id,
               (unsigned)sotbox_pid_display_for(st), reap_disp);
        /* PIDUNI/9w · de vuelta al espacio del invitado: el display que la entrada
         * de zombie ANOTO al morir el hijo. Ya no se puede recalcular desde la
         * ranura (puede estar reasignada). Sin display anotado (entrada legada,
         * REAP_TEST) sale el valor crudo, como antes. */
        return reap_disp ? (int64_t)reap_disp : (int64_t)reaped;
    }

    /* If there are no living children and no zombies, return -ECHILD immediately.
     * sotbox_has_children checks the slot table (skip caller's own slot) and
     * the zombie table.  Without this, sh would park forever after reaping all
     * children since there's no one left to wake it. */
    if (!sotbox_has_children(st->slot_index, (int64_t)pid)) {
        printf("[lucas] wait4(pid=%d): no children · -ECHILD\n", (int)(int64_t)pid);
        return -(int64_t)10;  /* -ECHILD */
    }

    /* …y un pid CONCRETO que ya no existe tampoco puede despertarnos: no queda
     * quien emita su salida.  sotbox_has_children arriba solo mira si hay
     * alguien mas en el sistema, que no es la misma pregunta.  Ver
     * sotbox_pid_exists (sotbox_table.c) para el caso que lo destapo. */
    if ((int64_t)pid > 0) {
        extern bool sotbox_key_exists(int64_t key);   /* `pid` ya es una CLAVE (proc_id) */
        if (!sotbox_key_exists((int64_t)pid)) {
            printf("[lucas] wait4(pid=%d): ese pid ya no existe · -ECHILD\n",
                   (int)(int64_t)pid);
            return -(int64_t)10;  /* -ECHILD */
        }
    }

    /* PR 11 · WNOHANG (options & 1) · return 0 immediately instead of
     * parking the caller.  Necessary for synth-fork demos where the
     * "child" never produces a real exit (no TCB · silenced slot in procd
     * only).  Linux semantics: wait4 returns 0 when WNOHANG is set and
     * no zombie is reapable.  Pre-PR-11 lucas ignored options entirely;
     * the only known caller relying on WNOHANG before this PR was the
     * simulated_attacker Stage 6 fork, which only exists in PR 11+. */
#define LX_WNOHANG 0x00000001ull
    /* WUNTRACED (2) / WCONTINUED (8) · un hijo parado o continuado que todavia no se
     * informo se devuelve ya, con 0x7f|sig<<8 o 0xffff (jobctl.c). */
    if (options & (2 | 8)) {
        extern int lucas_wait_find_stopped(lucas_state_t *, int64_t, int, int *, int *);
        int disp = 0, wst = 0;
        if (lucas_wait_find_stopped(st, (int64_t)pid, (int)options, &disp, &wst)) {
            if (status_vaddr && lucas_copy_to_client(st, status_vaddr, &wst, sizeof(wst)) != 0)
                return -(int64_t)LX_EFAULT;
            if (st->waitid_infop_vaddr) {
                extern int lucas_waitid_write_info(lucas_state_t *, uint64_t, int, int);
                if (lucas_waitid_write_info(st, st->waitid_infop_vaddr, disp, wst) != 0) return -(int64_t)LX_EFAULT;
            }
            printf("[lucas] wait4(pid=%d): hijo display=%d %s (wstatus=0x%x)\n", (int)(int64_t)pid, disp,
                   wst == 0xffff ? "continuado" : "parado", (unsigned)wst);
            return disp;
        }
    }
    if (options & LX_WNOHANG) {
        printf("[lucas] wait4(pid=%d) WNOHANG · no zombie ready · returning 0\n",
               (int)(int64_t)pid);
        return 0;
    }

    /* Slow path: no zombie but children still alive · SaveCaller + park. */
    seL4_CPtr cslot;
    int err = vka_cspace_alloc(st->vka, &cslot);
    if (err) {
        printf("[lucas] wait4: vka_cspace_alloc failed (err=%d)\n", err);
        return -(int64_t)11;  /* -EAGAIN */
    }
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    err = seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth);
    if (err) {
        printf("[lucas] wait4: SaveCaller failed (err=%d)\n", err);
        vka_cspace_free(st->vka, cslot);
        return -(int64_t)11;
    }

    sotos_cap_alloc(st, cslot, "wait4/park");
    SOTOS_ASSERT_SHARED_FREE(st, st->waiting_reply_cap, cslot, "wait4/park publish");
    st->waiting_reply_cap    = cslot;
    lucas_park_record(st, st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb,
                      cslot, LUCAS_PARK_CHILD, 1);
    st->waiting_parked_tcb   = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    st->waiting_for_pid      = (int)(int64_t)pid;
    st->waiting_status_vaddr = status_vaddr;
    st->waiting_infop_vaddr  = st->waitid_infop_vaddr;   /* waitid(2) · lo rellena el que despierta */
    st->waiting_waitid       = st->waitid_infop_vaddr != 0;
    st->waiting_options      = (int)options;             /* WUNTRACED/WCONTINUED · jobctl.c mira esto al parar un hijo */
    st->waiting_rusage_vaddr = rusage;                   /* el que despierta escribe el rusage del hijo (jobctl.c) */
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_CHILD);

    printf("[lucas] wait4 PARKED · pid=%d (slot=%d) waiting_for=%d cslot=%lu\n",
           st->synthetic_pid, st->slot_index, (int)(int64_t)pid, (unsigned long)cslot);

    /* Signal orch_fault_loop: do NOT call seL4_Reply. */
    return LUCAS_WAIT4_DEFERRED;
}

/* === L3b-T6: process-group / session / getppid stubs ==================== */

int64_t lucas_sys_getppid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* El arbol de sotboxes PRIMERO: parent_slot apunta al que forkeo, y lo que
     * hay que devolver es el pid que ESE proceso ve de si mismo — su
     * display_pid — porque es el mismo numero que el padre obtiene de getpid(),
     * el que la tabla de locks reporta en F_GETLK.l_pid, y el que kill() sabe
     * traducir.  procd lleva OTRA numeracion (su ppid era 10 donde el padre se
     * veia como 1): un hijo que hacia kill(getppid(), SIGUSR1) le pegaba a un
     * pid que no existia y kill contestaba un exito inventado — el padre,
     * parkeado en pause(), no volvia nunca (medido con abi_probe, caso
     * pause-child-signal).
     *
     * Devolver 1 aca era una tercera version del mismo hecho: el padre se
     * llamaba P, la tabla de locks decia P, y el hijo preguntaba quien es mi
     * padre y le contestaban "init".  (gVisor: FcntlLockTest.GetWriteLockOn-
     * ReadLock y sus dos hermanos comparan l_pid contra getppid().) */
    if (st->parent_slot >= 0 && st->parent_slot < SOTBOX_MAX_SLOTS) {
        lucas_state_t *par = sotbox_get_slot(st->parent_slot);
        /* sotbox_pid_display_for y no par->display_pid: ese campo se rellena recien
         * cuando el padre llama a getpid(), y un padre que no lo hizo todavia tiene 0. */
        uint32_t pd = par ? sotbox_pid_display_for(par) : 0;
        if (pd) {
            printf("[lucas] getppid -> %u (slot padre=%d)\n", pd, st->parent_slot);
            return (int64_t)pd;
        }
    }
    lucas_proc_view_t view;
    if (lucas_proct_load(st->procd_slot, &view) == 0 &&
        view.valid && view.ppid != 0) {
        printf("[lucas] getppid -> %u (via procd)\n", view.ppid);
        return (int64_t)view.ppid;
    }
    /* Fallback · report parent as init (pid 1). */
    return 1;
}

/* ptrace · anti-debug fidelity AND the escalation tripwire.
 *
 * Pre-state was -ENOSYS, itself the anomaly a debugger-detection probe flags.
 * A clean, untraced Linux process calling ptrace(PTRACE_TRACEME) gets 0, which
 * is what makes src/test/antidbg_probe report invisible=YES; anything else
 * returns -1 (-EPERM), what you get attaching to a process you do not own.
 * Those return values are unchanged.
 *
 * What is new is that anyone hears about it.  ptrace is classified PLEDGE_PRIVOP
 * and it was the ONE syscall in that class with no capture handler and no event:
 * the guest could reach for another process's memory or registers and nothing
 * outside this function ever knew.
 *
 * TRACEME is deliberately NOT escalated.  It is a process asking about ITSELF,
 * the project's own antidbg_probe issues one on every boot, and treating it as
 * an attack would fire the tripwire on sotOs's own fixture.  It is logged,
 * because a guest checking whether it is being traced is worth an operator's
 * attention even when it is not worth a tier promotion.  Every other request
 * targets ANOTHER process and raises ANOMALY_EV_PRIVOP_ATTEMPT.
 *
 * The target's existence is answered honestly: -ESRCH when the guest cannot see
 * that pid, -EPERM when it can.  This used to be -EPERM unconditionally, which
 * is a process-existence oracle — sweep the pid space with a syscall you expect
 * to fail and read the errno.  lucas_pid_visible() reads the same two sources
 * /proc/<pid> does, so ptrace and procfs cannot disagree about who exists.
 */
int64_t lucas_sys_ptrace(lucas_state_t *st,
                          uint64_t request, uint64_t pid, uint64_t addr,
                          uint64_t data, uint64_t a4, uint64_t a5) {
    (void)addr; (void)data; (void)a4; (void)a5;
    if (request == LX_PTRACE_TRACEME) {
        printf("[abi] ptrace(TRACEME) · anti-debug self-check · 0 (untraced)\n");
        return 0;
    }
    const char *what;
    switch (request) {
        case LX_PTRACE_ATTACH:     what = "ATTACH";     break;
        case LX_PTRACE_SEIZE:      what = "SEIZE";      break;
        case LX_PTRACE_DETACH:     what = "DETACH";     break;
        case LX_PTRACE_PEEKTEXT:   what = "PEEKTEXT";   break;
        case LX_PTRACE_PEEKDATA:   what = "PEEKDATA";   break;
        case LX_PTRACE_PEEKUSER:   what = "PEEKUSER";   break;
        case LX_PTRACE_POKETEXT:   what = "POKETEXT";   break;
        case LX_PTRACE_POKEDATA:   what = "POKEDATA";   break;
        case LX_PTRACE_POKEUSER:   what = "POKEUSER";   break;
        case LX_PTRACE_GETREGS:    what = "GETREGS";    break;
        case LX_PTRACE_SETREGS:    what = "SETREGS";    break;
        case LX_PTRACE_SINGLESTEP: what = "SINGLESTEP"; break;
        case LX_PTRACE_SYSCALL:    what = "SYSCALL";    break;
        case LX_PTRACE_CONT:       what = "CONT";       break;
        case LX_PTRACE_KILL:       what = "KILL";       break;
        default:                   what = "?";          break;
    }
    /* -ESRCH when the target is not there, -EPERM when it is but may not be
     * traced.  Answering EPERM for everything told the attacker a process
     * exists at every pid they probed — a free process-existence oracle over
     * the whole pid space, from a syscall they already expected to fail. */
    int exists = lucas_pid_visible((int)pid);
    int64_t rc = exists ? -1 /* -EPERM */ : -3 /* -ESRCH */;
    printf("[abi-capture] ptrace %s(%lu) pid=%d · PROCESS-INSPECTION attempt · %s\n",
           what, (unsigned long)request, (int)pid, exists ? "-EPERM" : "-ESRCH");
    lucas_capture_privop(st, LX_SYS_ptrace);
    return rc;
}

/* PR 9 · setsid / setpgid / getpgid / getpgrp · route through procd so
 * the proc_t.sid / .pgid fields stay in sync across the audit + anomaly
 * views.  When procd_slot == 0 (announce failed at spawn, or feature
 * gate disabled) we keep the legacy stub semantics so the smoke + demo
 * stay green.  See src/procd/handlers_lifecycle.c for the procd-side
 * Linux-semantics rules (EPERM on duplicate setsid, target_pid==0 = self,
 * etc.).
 *
 * DOS NUMEROS PARA UN MISMO PROCESO · procd lleva SU contador de pids, y getpid()/fork()/wait4()/kill() le
 * hablan al guest en el espacio de PANTALLA (`display_pid`, el que no delata una caja que arranca en el pid 1).
 * Lo que procd devuelve como pgid o sid es un pid de procd, y se lo entregaba al guest tal cual: un lider de
 * sesion veia `getsid(0) == 7` con `getpid() == 4217`, que en Linux es imposible (el lider de su sesion ES su
 * pid) y, ademas, no era un pid que el guest pudiera usar con kill() o wait4().  Lo mismo al revés: el guest
 * pasa pids de pantalla a setpgid/getpgid/getsid y procd solo conoce los suyos.  Dos traductores, uno por
 * sentido, y la misma regla que ya aplican /proc y `ps` (truth_pid_for_procd_pid). */
extern int truth_pid_for_procd_pid(uint32_t procd_pid);
extern uint32_t sotbox_display_to_synthetic_pid(uint32_t display_pid);

/* El pid de procd de ESTE proceso, o 0 si no hay forma de saberlo. */
static uint32_t pgrp_self(lucas_state_t *st)
{
    lucas_proc_view_t v;
    if (st && st->procd_slot && lucas_proct_load(st->procd_slot, &v) == 0 && v.valid) return v.synthetic_pid;
    return 0;
}

/* pid de procd → pid de pantalla.  «Yo» se contesta con mi propio getpid(), sin pasar por la busqueda en la tabla: un proceso que no figura
 * en la tabla de cajas (o que figura con otro numero) no puede dejar de reconocerse a si mismo. */
static uint32_t pgrp_to_guest(lucas_state_t *st, uint32_t procd_pid)
{
    if (!procd_pid) return 0;
    if (st && st->display_pid && procd_pid == pgrp_self(st)) return st->display_pid;
    return (uint32_t)truth_pid_for_procd_pid(procd_pid);
}

/* pid de pantalla (o 0 = «yo») → pid de procd.  El propio se resuelve directo; uno que no es de pantalla pasa sin cambios, como antes. */
static uint32_t pgrp_from_guest(lucas_state_t *st, uint32_t pid)
{
    if (pid == 0) return 0;
    if (st && st->display_pid && pid == st->display_pid) {
        uint32_t me = pgrp_self(st);
        if (me) return me;
    }
    uint32_t synth = sotbox_display_to_synthetic_pid(pid);
    if (!synth) {
        /* un lider que ya murio · su grupo puede seguir vivo, y el guest lo nombra por el pid que el lider tuvo */
        extern uint32_t sotbox_procd_pid_for_dead_display(uint32_t display);
        uint32_t dead = sotbox_procd_pid_for_dead_display(pid);
        return dead ? dead : pid;
    }
    lucas_state_t *t = sotbox_get_slot((int)synth - 1);
    lucas_proc_view_t v;
    if (t && t->procd_slot && lucas_proct_load(t->procd_slot, &v) == 0 && v.valid && v.synthetic_pid)
        return v.synthetic_pid;
    return pid;
}

int64_t lucas_sys_getpgrp(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->procd_slot != 0) {
        extern int orch_procd_getpgid(uint32_t caller_slot,
                                       uint32_t target_pid,
                                       uint32_t *out_pgid);
        uint32_t pgid = 0;
        int pd_rc = orch_procd_getpgid(st->procd_slot, 0, &pgid);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_GETPGID(getpgrp) announce failed rc=%d\n",
                   pd_rc);
            return (int64_t)pd_rc;
        }
        return (int64_t)pgrp_to_guest(st, pgid);
    }
    /* OBSD- · process-group id mirrors the randomized display_pid so
     * anti-fingerprinting is consistent across all pid-returning calls. */
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_setpgid(lucas_state_t *st,
                           uint64_t pid, uint64_t pgid,
                           uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if ((int32_t)pgid < 0 || (int32_t)pid < 0) return -22;   /* EINVAL · pid o pgid negativos (setpgid(2)) */
    uint32_t target_pid = pgrp_from_guest(st, (uint32_t)pid);
    uint32_t new_pgid   = pgrp_from_guest(st, (uint32_t)pgid);
    if (st->procd_slot != 0) {
        extern int orch_procd_setpgid(uint32_t caller_slot,
                                       uint32_t target_pid_,
                                       uint32_t new_pgid_);
        int pd_rc = orch_procd_setpgid(st->procd_slot, target_pid, new_pgid);
        /* Tolerate "target not found" ONLY: GNU bash's job control calls
         * setpgid(child,child) right after fork, but a fast/transient child can
         * exit before procd registers it → ESRCH, which makes bash print a noisy
         * "child setpgid: No such process" tell on every external command.
         * EPERM SI se devuelve: antes se tragaba todo error, y `setpgid(0, N)` con N
         * que no es ningun grupo daba 0 donde Linux da EPERM (sandbox_tells:
         * setpgid-inexistente).  procd aplica las reglas de setpgid(2) que su
         * tabla puede comprobar (handlers_lifecycle.c). */
        if (pd_rc == -3 /* -ESRCH */) return 0;
        return (int64_t)pd_rc;
    }
    /* No-op: L3b has a single process group. */
    return 0;
}

int64_t lucas_sys_getpgid(lucas_state_t *st,
                           uint64_t pid,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    uint32_t target_pid = pgrp_from_guest(st, (uint32_t)pid);
    if (st->procd_slot != 0) {
        extern int orch_procd_getpgid(uint32_t caller_slot,
                                       uint32_t target_pid_,
                                       uint32_t *out_pgid);
        uint32_t pgid = 0;
        int pd_rc = orch_procd_getpgid(st->procd_slot, target_pid, &pgid);
        if (pd_rc < 0) return (int64_t)pd_rc;
        return (int64_t)pgrp_to_guest(st, pgid);
    }
    /* OBSD-ζ · anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_setsid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->procd_slot != 0) {
        extern int orch_procd_setsid(uint32_t caller_slot, uint32_t *out_sid);
        uint32_t sid = 0;
        int pd_rc = orch_procd_setsid(st->procd_slot, &sid);
        if (pd_rc < 0) {
            /* -1 (Linux EPERM) is expected when the caller is already a
             * pgrp leader · forward unchanged.  Other negatives are
             * announce failures · log for operator visibility. */
            if (pd_rc != -1) {
                printf("[lucas] procd OP_SETSID announce failed rc=%d\n", pd_rc);
            }
            return (int64_t)pd_rc;
        }
        return (int64_t)pgrp_to_guest(st, sid);
    }
    /* OBSD-ζ · anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_getsid(lucas_state_t *st,
                          uint64_t pid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    lucas_proc_view_t view;
    int ok;
    if (pid == 0) {
        ok = (lucas_proct_load(st->procd_slot, &view) == 0);
    } else {
        ok = (lucas_proct_find_synthetic_pid(pgrp_from_guest(st, (uint32_t)pid), &view) == 0);
    }
    if (ok && view.valid && view.sid != 0) return (int64_t)pgrp_to_guest(st, view.sid);

    /* Un pid que el guest no ve NO existe: ESRCH (antes devolvia el pid del que preguntaba, y getsid() servia de sonda de existencia al reves). */
    {
        extern int lucas_pid_visible(int pid);
        if (pid != 0 && (uint32_t)pid != st->display_pid && !lucas_pid_visible((int)pid)) return -(int64_t)3;   /* -ESRCH */
    }

    /* Fallback · OBSD-ζ anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotbox_pid_display_for(st); /* C2 #10 */
    return (int64_t)st->display_pid;
}

/* chdir / fchdir stubs: pretend we're always at "/". */
extern int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                       char *out, size_t cap);

int64_t lucas_sys_chdir(lucas_state_t *st,
                         uint64_t path_vaddr,
                         uint64_t _a1, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* Fidelity · resolve + validate the target dir against the VFS and store it
     * as the per-sotbox cwd so `cd X; ls`/relative paths behave like a real FS. */
    char raw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    return lucas_chdir_resolve(st, raw);
}

int64_t lucas_sys_fchdir(lucas_state_t *st,
                          uint64_t fd,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)st; (void)fd; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}

/* getcwd: always return "/" to the client. */
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);
int64_t lucas_sys_getcwd(lucas_state_t *st,
                          uint64_t buf_vaddr, uint64_t size,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    const char *cwd = (st->cwd[0]) ? st->cwd : "/";   /* fidelity · real per-sotbox cwd */
    size_t len = 0; while (cwd[len]) len++; len++;     /* include NUL */
    if ((uint64_t)len > size) return -(int64_t)LX_EINVAL;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, cwd, len) != 0)
        return -(int64_t)LX_EFAULT;
    /* The Linux getcwd(2) SYSCALL returns the LENGTH written (incl. NUL), NOT the
     * buffer pointer — that's the glibc/musl WRAPPER's return.  musl tolerated the
     * pointer (it only checks ret>=0 then returns buf), but glibc uses the returned
     * length and a huge pointer value made it distrust the result → the manual
     * getcwd fallback failed ("cannot access parent directories").  Return len. */
    return (int64_t)len;
}

/* clockid / flag values from the Linux uapi, used by clock_gettime and
 * clock_nanosleep alike. */
#ifndef LX_CLOCK_REALTIME
#define LX_CLOCK_REALTIME  0
#endif
#ifndef LX_CLOCK_MONOTONIC
#define LX_CLOCK_MONOTONIC 1
#endif
#define LX_TIMER_ABSTIME   1

/* nanosleep / clock_nanosleep · a REAL wait.
 *
 * This returned 0 immediately for a long time, and that is a first-order tell:
 * `time sleep 5` reads it with no tooling at all, and any script with a retry
 * delay spins instead of pacing.  It also quietly invalidated a test of mine --
 * an idle window built on `sleep 10` was never idle and never ten seconds, so
 * the TCP retransmit timer had nothing to fire into.
 *
 * The box parks with the same machinery a blocking read(fd0) uses (SaveCaller
 * into the reusable reply cslot, LUCAS_WAIT4_DEFERRED, woken from the fault
 * loop's idle branch), so orch keeps servicing every other box and the network
 * while this one waits.  Busy-waiting inside the handler would have been three
 * lines and would have frozen the whole dispatcher for the duration.
 *
 * Deliberately NOT interruptible by a signal: Linux returns -EINTR with the
 * remainder written to `rem`.  Nothing in the honey path signals a sleeping box
 * today, and inventing that path without a caller is how unexercised code gets
 * written.  `rem` is therefore never written -- correct for every completed
 * sleep, and a completed sleep is the only case we produce.
 */
static int64_t nanosleep_park(lucas_state_t *st, uint64_t req_vaddr,
                              int clockid, int flags, uint64_t rem_vaddr)
{
    struct { int64_t sec; int64_t nsec; } ts = { 0, 0 };
    if (!req_vaddr || lucas_copy_from_client(st, (uintptr_t)req_vaddr, &ts, sizeof ts) != 0)
        return -(int64_t)LX_EFAULT;
    if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1000000000LL)
        return -(int64_t)LX_EINVAL;

    int64_t mono_s = 0, mono_ns = 0;
    lucas_now_monotonic(&mono_s, &mono_ns);
    uint64_t now_ms  = (uint64_t)mono_s * 1000ULL + (uint64_t)(mono_ns / 1000000LL);
    uint64_t want_ms = (uint64_t)ts.sec * 1000ULL + (uint64_t)(ts.nsec / 1000000LL);
    uint64_t deadline_ms;

    if (flags & LX_TIMER_ABSTIME) {
        /* An absolute deadline is stated against the CALLER's clock, so it has
         * to be rebased onto the monotonic one the wake loop compares against.
         * CLOCK_REALTIME here is the synthetic wall clock (epoch + TSC delta),
         * which advances at the same rate -- so the rebase is a subtraction,
         * not a conversion. */
        /* El reloj que el invitado LEYO para calcular ese plazo: el monotonico/boottime lleva el uptime que la
         * persona declara (clock_gettime y el vDSO le suman lucas_persona_uptime_offset); el resto es el de
         * pared.  Antes se comparaba contra el monotonico crudo: un plazo absoluto quedaba DIAS en el futuro y el
         * hilo no despertaba nunca -- `pip install` se colgaba en el retry(wait=0.25) de os.replace y `time.sleep`
         * de Python tras el primer EINTR (medido en la sesion de pentest).  Y BOOTTIME caia en la rama del reloj de pared. */
        extern int64_t lucas_persona_uptime_offset(void);
        uint64_t base_ms = now_ms;
        if (clockid == LX_CLOCK_MONOTONIC || clockid == 4 /*MONOTONIC_RAW*/ || clockid == 6 /*MONOTONIC_COARSE*/ ||
            clockid == 7 /*BOOTTIME*/ || clockid == 9 /*BOOTTIME_ALARM*/) {
            base_ms = now_ms + (uint64_t)lucas_persona_uptime_offset() * 1000ULL;
        } else {
            int64_t rt_s = 0, rt_ns = 0;
            lucas_now_realtime(&rt_s, &rt_ns);
            base_ms = (uint64_t)rt_s * 1000ULL + (uint64_t)(rt_ns / 1000000LL);
        }
        if (want_ms <= base_ms) return 0;            /* deadline already past */
        deadline_ms = now_ms + (want_ms - base_ms);
    } else {
        if (want_ms == 0) return 0;                  /* sub-millisecond, already done */
        deadline_ms = now_ms + want_ms;
    }
    /* Reejecutada tras un SIGSTOP/SIGCONT: el plazo es el que tenia, no uno nuevo (jobctl.c · como restart_block). */
    { extern uint64_t lucas_stop_restart_take(lucas_state_t *, uint8_t);
      uint64_t kept = lucas_stop_restart_take(st, 1);
      if (kept) { if ((int64_t)(kept - now_ms) <= 0) return 0; deadline_ms = kept; } }

    /* A cslot of our OWN.  This used to reuse console_reply_cslot, which the
     * three console parks share; the Delete below would then have thrown away a
     * console waiter's saved reply cap. */
    if (st->timer_reply_cslot == 0) {
        seL4_CPtr cslot;
        if (vka_cspace_alloc(st->vka, &cslot) != 0) return -(int64_t)LX_EAGAIN;
        st->timer_reply_cslot = cslot;
    }
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, st->timer_reply_cslot, &cpath);
    seL4_CNode_Delete(cpath.root, cpath.capPtr, cpath.capDepth);
    if (seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth) != seL4_NoError)
        return -(int64_t)LX_EAGAIN;

    st->waiting_reply_cap = st->timer_reply_cslot;
    st->timer_deadline_ms = deadline_ms;
    /* Un plazo ABSOLUTO no escribe `rem` al interrumpirse (Linux igual). */
    st->timer_rem_vaddr   = (flags & LX_TIMER_ABSTIME) ? 0 : rem_vaddr;
    /* Record the thread that is actually going to sleep.  cur_fault_tcb is set
     * by lucas_handle_one_fault to the SP-matched faulting TCB and equals
     * client_tcb in a single-threaded box; in a multi-threaded one it does not,
     * and the difference is a corrupted thread. */
    st->timer_parked_tcb  = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_TIMER);
    return LUCAS_WAIT4_DEFERRED;      /* fault loop leaves us parked */
}

int64_t lucas_sys_nanosleep(lucas_state_t *st,
                              uint64_t req, uint64_t rem,
                              uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return nanosleep_park(st, req, LX_CLOCK_MONOTONIC, 0, rem);
}

/* clock_nanosleep(clockid, flags, req, rem) · a DIFFERENT argument order, which
 * is why it no longer shares a dispatch entry with nanosleep.  It could while
 * both were stubs that ignored every argument; the moment the handler started
 * dereferencing arg0 that aliasing would have turned Python's time.sleep() --
 * which routes here, not through nanosleep -- into EFAULT. */
int64_t lucas_sys_clock_nanosleep(lucas_state_t *st,
                              uint64_t clockid, uint64_t flags,
                              uint64_t req, uint64_t rem,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    return nanosleep_park(st, req, (int)clockid, (int)flags, rem);
}

/* Una señal con handler interrumpe un nanosleep parkeado: -EINTR, el resto que
 * faltaba en `rem` (Linux lo escribe siempre para un plazo relativo), y el
 * handler entra en el mismo retorno.  Lo llama lucas_signals_wake_parked.
 * nanosleep NUNCA se reinicia con SA_RESTART: la libc reintenta con `rem`. */
bool lucas_timer_wake_parked_eintr(lucas_state_t *st)
{
    extern int lucas_signals_try_deliver(lucas_state_t *st, seL4_UserContext *regs);
    if (!st || st->state != SOTBOX_STATE_WAITING_FOR_TIMER || st->waiting_reply_cap == 0) return false;
    if (st->timer_rem_vaddr) {
        int64_t sec = 0, nsec = 0;
        lucas_now_monotonic(&sec, &nsec);
        uint64_t now_ms = (uint64_t)sec * 1000ULL + (uint64_t)(nsec / 1000000LL);
        int64_t left_ms = (int64_t)(st->timer_deadline_ms - now_ms);
        if (left_ms < 0) left_ms = 0;
        struct { int64_t sec; int64_t nsec; } rem = { left_ms / 1000, (left_ms % 1000) * 1000000LL };
        (void)lucas_copy_to_client(st, (uintptr_t)st->timer_rem_vaddr, &rem, sizeof rem);
    }
    seL4_CPtr tcb = st->timer_parked_tcb ? st->timer_parked_tcb : st->client_tcb;
    seL4_UserContext regs;
    if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
        regs.rax  = (uint64_t)(int64_t)(-(int64_t)LX_EINTR);
        regs.rip += 2;
        regs.rcx  = regs.rip;
        regs.r11  = regs.rflags;
        seL4_CPtr saved = st->cur_fault_tcb; st->cur_fault_tcb = tcb;
        if (st->n_pending > 0) (void)lucas_signals_try_deliver(st, &regs);
        st->cur_fault_tcb = saved;
        seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
    }
        seL4_Send(st->waiting_reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
    st->waiting_reply_cap = 0;        /* el cslot del timer se reusa, no se libera */
    st->timer_deadline_ms = 0;
    st->timer_parked_tcb  = 0;
    st->timer_rem_vaddr   = 0;
    sotbox_set_state(st, SOTBOX_STATE_RUNNING);
    printf("[lucas] pid=%d nanosleep interrumpido por una señal · EINTR\n", st->synthetic_pid);
    return true;
}

/* Wake every box whose sleep deadline has passed.  Called from the fault loop's
 * idle branch next to lucas_console_resume_parked, and shaped exactly like it:
 * inject the return value into rax, step rip past the syscall instruction, and
 * send on the saved reply cap. */
void lucas_timer_resume_parked(void)
{
    int64_t sec = 0, nsec = 0;
    lucas_now_monotonic(&sec, &nsec);
    uint64_t now_ms = (uint64_t)sec * 1000ULL + (uint64_t)(nsec / 1000000LL);

    for (int slot = 0; slot < SOTBOX_MAX_SLOTS; ++slot) {
        lucas_state_t *st = sotbox_get_slot(slot);
        if (!st || st->state != SOTBOX_STATE_WAITING_FOR_TIMER) continue;
        if (st->exited) continue;   /* terminada por ^C mientras dormia: su teardown la barre */
        /* Signed difference, so a deadline that has not arrived yet stays
         * negative instead of wrapping to a huge unsigned value and waking the
         * box immediately. */
        if ((int64_t)(now_ms - st->timer_deadline_ms) < 0) continue;

        /* Resume the thread that slept, not the box's main thread. */
        seL4_CPtr tcb = st->timer_parked_tcb ? st->timer_parked_tcb : st->client_tcb;
        seL4_UserContext regs;
        if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
            regs.rax  = 0;                /* slept the whole interval */
            regs.rip += 2;                /* advance past the syscall instruction */
            regs.rcx  = regs.rip;
            regs.r11  = regs.rflags;
            seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
        }
        seL4_Send(st->waiting_reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
        /* Same as the console park: do NOT free timer_reply_cslot, it is
         * reused for the next sleep and reclaimed wholesale at arena teardown. */
        st->waiting_reply_cap = 0;
        st->timer_deadline_ms = 0;
        st->timer_parked_tcb  = 0;
        st->timer_rem_vaddr   = 0;
        sotbox_set_state(st, SOTBOX_STATE_RUNNING);
    }
}





/* set_robust_list: pthread thread init publishes its robust-futex list head.
 *
 * PR 13 · we now ALSO:
 *   1. Stash head into thread_list[i].robust_list_head for the most likely
 *      calling thread (the most recently spawned worker that hasn't yet
 *      published a robust head), so the per-thread exit path can walk
 *      this list and mark owned mutexes FUTEX_OWNER_DIED.  Falls back to
 *      st->robust_list_head when no thread slot is a plausible match
 *      (main thread case).
 *   2. Shadow-announce to procd via OP_SET_ROBUST so procd's thread_t
 *      entry tracks the same head pointer · operator sees the
 *      `[procd] set_robust tid=N head=0x..` line at every pthread init.
 *
 * Lucas single-vCPU model means we can't reliably tell which thread issued
 * the syscall from the badge alone (all threads share the parent badge in
 * the shared fault EP); the "most-recent-with-empty-head" heuristic is
 * deliberate scope reduction · pthread init's set_robust_list happens
 * immediately after the clone returns, so the heuristic matches in
 * practice.  If main calls set_robust_list (glibc's first thread), there
 * are no thread_list slots yet and we fall back to st->robust_list_head +
 * tid=0 (procd's "main thread" anomaly). */
int64_t lucas_sys_set_robust_list(lucas_state_t *st,
                                    uint64_t head, uint64_t len,
                                    uint64_t _a2, uint64_t _a3,
                                    uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* Find the most-recent thread slot that has no robust head yet ·
     * that's the most likely caller.  Scan in reverse so newer threads
     * win over older ones if both happen to be empty. */
    uint32_t pd_tid = 0;
    int target_idx = -1;
    for (int i = LUCAS_MAX_THREADS - 1; i >= 0; --i) {
        if (st->thread_list[i].tcb != 0 &&
            st->thread_list[i].robust_list_head == 0) {
            target_idx = i;
            pd_tid     = st->thread_list[i].procd_tid;
            break;
        }
    }
    if (target_idx >= 0) {
        st->thread_list[target_idx].robust_list_head = head;
    } else {
        /* Main thread or fallback · store on the legacy per-state slot. */
        st->robust_list_head = head;
        st->robust_list_len  = (size_t)len;
    }

    /* Shadow-announce to procd · best-effort.  pd_tid == 0 means "main
     * thread" · procd's handler can interpret 0 by falling back to the
     * proc's first thread_t entry (we keep the call so the smoke gate
     * fires even on the main-thread path). */
    if (st->procd_slot != 0) {
        extern int orch_procd_set_robust(uint32_t caller_slot, uint32_t tid,
                                           uint64_t robust_head);
        int pd_rc = orch_procd_set_robust(st->procd_slot, pd_tid, head);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_SET_ROBUST announce failed rc=%d (tid=%u head=0x%lx)\n",
                   pd_rc, pd_tid, (unsigned long)head);
        }
    }
    printf("[lucas] set_robust_list head=0x%lx len=%lu local_tid=%d pd_tid=%u\n",
           (unsigned long)head, (unsigned long)len, target_idx, pd_tid);
    return 0;
}

/* getrandom (sysno 318): fill client buffer with CSPRNG bytes.
 * obsd-: backed by sotos_arc4random_buf (ChaCha20).
 * flags (GRND_RANDOM / GRND_NONBLOCK) are ignored at L4 — all paths
 * return immediately with bytes from the arc4random pool.
 * count is capped at 4096 bytes per call to bound the stage buffer. */
int64_t lucas_sys_getrandom(lucas_state_t *st, uint64_t buf_vaddr,
                              uint64_t count, uint64_t flags,
                              uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)flags; (void)_a3; (void)_a4; (void)_a5;
    if (count == 0) return 0;
    if (count > 4096) count = 4096;
    /* Stack-allocated: avoids BSS bloat in the orch binary.
     * 4096 bytes on stack is safe: orch's fault-loop stack is 64 KiB. */
    uint8_t stage[4096];
    sotos_arc4random_buf(stage, (size_t)count);
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, stage, (size_t)count) != 0)
        return -(int64_t)LX_EFAULT;
    return (int64_t)count;
}

/* rseq: restartable sequences · U6 records the registration so glibc/musl
 * treat us as having opted-in.  We never actually fire the abort handler,
 * but musl's fallback path is gated by "rseq returned success" and that
 * is fine for now (single-threaded fast path is identical). */
int64_t lucas_sys_rseq(lucas_state_t *st,
                        uint64_t rseq_ptr, uint64_t rseq_len,
                        uint64_t flags, uint64_t sig,
                        uint64_t _a4, uint64_t _a5) {
    (void)rseq_len; (void)flags; (void)sig; (void)_a4; (void)_a5;
    st->rseq_addr       = rseq_ptr;
    st->rseq_registered = 1;
    return 0;
}

/* dup(oldfd): single-arg dup, creates a new fd referencing the same file. */
int64_t lucas_sys_dup(lucas_state_t *st, uint64_t oldfd,
                       uint64_t _a1, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (oldfd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *src = &st->fds[oldfd];
    if (src->kind == LUCAS_FD_INVALID && !src->is_std) return -(int64_t)LX_EBADF;

    /* Find the lowest unused fd >= 0. */
    int newfd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
            newfd = i;
            break;
        }
    }
    if (newfd < 0) return -(int64_t)24;  /* -EMFILE · table or RLIMIT_NOFILE */

    /* Reuse dup2 logic (it handles the pipe refcount bump). */
    return lucas_sys_dup2(st, oldfd, (uint64_t)newfd, 0, 0, 0, 0);
}

/* === L2 additions: uid/gid + time syscalls ============================== */

/* Wine M1 · the wine loader chain (trusted, operator-run) must present a
 * COHERENT identity for its WINEPREFIX ownership check: wine compares
 * stat(prefix).st_uid against geteuid() and refuses ("'…' is not owned by you")
 * on mismatch.  The VFS reports files as uid 0, so the wine sotbox must see
 * euid 0.  Gated on exe_path containing "wine" so the attacker-facing identity
 * persona (uid 1000) is unchanged for every other sotbox.  Substring scan
 * (exe_path is a 128-byte NUL-terminated buffer; no strstr dependency). */
static int proc_exe_is_wine(const lucas_state_t *st) {
    const char *p = st->exe_path;
    for (; *p; ++p)
        if (p[0] == 'w' && p[1] == 'i' && p[2] == 'n' && p[3] == 'e') return 1;
    return 0;
}
/* The box appears as root (uid/gid 0) to the GUEST when it is the real system
 * (trusted/operator/wine) OR a honey persona session (cow_session != 0).  A honey
 * SSH session authenticates as root@, so a real root login MUST report uid=0(root)
 * — uid=1000(admin) under a root login is an obvious honeypot tell.  This is the
 * guest-VISIBLE identity ONLY; orthogonal to st->trusted, which gates real
 * containment.  A honey-root box is root to the attacker yet fully contained — the
 * sotbox boundary isolates it, not its uid.  (dpkg's non-root "requires superuser"
 * refusal is now coherent for the root persona too.) */
int lucas_persona_uid0(lucas_state_t *st) {
    return lucas_persona_guest_uid(st) == 0;
}
/* El uid/gid que ve el invitado.  Root si es el sistema de verdad
 * (trusted/operador/wine); en una sesion señuelo, el usuario con que entro --
 * root@ salvo que un pivot lateral la haya llevado a un vecino como otro
 * usuario (deploy@10.0.4.12 → 1000, ver lucas_persona_session_set_login);
 * fuera de toda sesion, 1000. */
uint32_t lucas_persona_guest_uid(lucas_state_t *st) {
    if (st->trusted || st->euid_root || proc_exe_is_wine(st)) return 0;
    return st->cow_session != 0 ? lucas_persona_session_uid(st->cow_session) : 1000;
}
uint32_t lucas_persona_guest_gid(lucas_state_t *st) {
    if (st->trusted || st->euid_root || proc_exe_is_wine(st)) return 0;
    return st->cow_session != 0 ? lucas_persona_session_gid(st->cow_session) : 1000;
}
/* ------------------------------------------------------------------ *
 * capget / capset · syscalls 125 / 126
 *
 * Added under TDD from gVisor's suite: ChmodTest's AutoCapability calls
 * capget() before deciding whether a privileged case applies.  ENOSYS there
 * did not just fail that case — the harness CHECK-failed, called abort(), and
 * took the whole run with it, so every later test reported "absent" rather
 * than pass or fail.  A missing predicate syscall is expensive out of all
 * proportion to its size.
 *
 * Shape (include/uapi/linux/capability.h):
 *   struct __user_cap_header_struct { __u32 version; int pid; }
 *   struct __user_cap_data_struct   { __u32 effective, permitted, inheritable; }
 * VERSION_3 uses TWO data structs: index 0 holds bits 0..31, index 1 bits
 * 32..63.  VERSION_1 uses one.  Linux's own contract on a bad version is
 * specific and testable: write the PREFERRED version back into the header and
 * return EINVAL, so the caller can retry.  That is reproduced here.
 * ------------------------------------------------------------------ */
#define LX_CAP_VERSION_1  0x19980330u
#define LX_CAP_VERSION_2  0x20071026u
#define LX_CAP_VERSION_3  0x20080522u
#define LX_CAP_LAST_CAP   40                       /* CAP_CHECKPOINT_RESTORE */
#define LX_CAP_FULL_SET   ((1ULL << (LX_CAP_LAST_CAP + 1)) - 1)

struct lx_cap_header { uint32_t version; int32_t pid; };
struct lx_cap_data   { uint32_t effective, permitted, inheritable; };

/* A sotbox inherits its starting set from its persona, once, on first use:
 * uid 0 carries the full permitted+effective set exactly as Linux root does,
 * anything else carries none.  Deferred rather than done at spawn because the
 * persona itself can still change (setuid) before the first capability call. */
static void lucas_caps_init_once(lucas_state_t *st) {
    if (st->caps_init) return;
    st->caps_init = true;
    if (lucas_persona_uid0(st)) {
        st->cap_effective = st->cap_permitted = LX_CAP_FULL_SET;
    } else {
        st->cap_effective = st->cap_permitted = 0;
    }
    st->cap_inheritable = 0;
}

int64_t lucas_sys_capget(lucas_state_t *st,
                         uint64_t a0, uint64_t a1, uint64_t _a2,
                         uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_cap_header hdr;
    if (a0 == 0) return -(int64_t)LX_EFAULT;
    if (lucas_copy_from_client(st, (uintptr_t)a0, &hdr, sizeof(hdr)) != 0)
        return -(int64_t)LX_EFAULT;

    if (hdr.version != LX_CAP_VERSION_1 &&
        hdr.version != LX_CAP_VERSION_2 &&
        hdr.version != LX_CAP_VERSION_3) {
        /* Linux writes the preferred version back and fails with EINVAL. */
        hdr.version = LX_CAP_VERSION_3;
        (void)lucas_copy_to_client(st, (uintptr_t)a0, &hdr, sizeof(hdr));
        return -(int64_t)LX_EINVAL;
    }
    /* pid 0 means "me".  Querying another process is legal on Linux but has no
     * meaning for a contained sotbox, and answering for a neighbour would be a
     * capability leak across the boundary this OS exists to keep: refuse. */
    if (hdr.pid != 0 && (uint32_t)hdr.pid != (uint32_t)st->synthetic_pid)
        return -(int64_t)LX_EPERM;

    lucas_caps_init_once(st);

    /* A NULL data pointer with a VALID version is how userspace probes which
     * version the kernel speaks: the header is updated and the call succeeds. */
    if (a1 == 0) return 0;

    struct lx_cap_data data[2];
    memset(data, 0, sizeof(data));
    data[0].effective   = (uint32_t)(st->cap_effective   & 0xffffffffu);
    data[0].permitted   = (uint32_t)(st->cap_permitted   & 0xffffffffu);
    data[0].inheritable = (uint32_t)(st->cap_inheritable & 0xffffffffu);
    size_t n = sizeof(data[0]);
    if (hdr.version != LX_CAP_VERSION_1) {
        data[1].effective   = (uint32_t)(st->cap_effective   >> 32);
        data[1].permitted   = (uint32_t)(st->cap_permitted   >> 32);
        data[1].inheritable = (uint32_t)(st->cap_inheritable >> 32);
        n = sizeof(data);
    }
    if (lucas_copy_to_client(st, (uintptr_t)a1, data, n) != 0)
        return -(int64_t)LX_EFAULT;
    printf("[lucas] capget pid=%d ver=0x%x eff=0x%llx perm=0x%llx\n",
           st->synthetic_pid, hdr.version,
           (unsigned long long)st->cap_effective,
           (unsigned long long)st->cap_permitted);
    return 0;
}

int64_t lucas_sys_capset(lucas_state_t *st,
                         uint64_t a0, uint64_t a1, uint64_t _a2,
                         uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_cap_header hdr;
    if (a0 == 0 || a1 == 0) return -(int64_t)LX_EFAULT;
    if (lucas_copy_from_client(st, (uintptr_t)a0, &hdr, sizeof(hdr)) != 0)
        return -(int64_t)LX_EFAULT;

    if (hdr.version != LX_CAP_VERSION_1 &&
        hdr.version != LX_CAP_VERSION_2 &&
        hdr.version != LX_CAP_VERSION_3) {
        hdr.version = LX_CAP_VERSION_3;
        (void)lucas_copy_to_client(st, (uintptr_t)a0, &hdr, sizeof(hdr));
        return -(int64_t)LX_EINVAL;
    }
    /* capset() can only ever change the CALLER's own sets.  Linux returns
     * EPERM for anything else; there is no "set another process's caps". */
    if (hdr.pid != 0 && (uint32_t)hdr.pid != (uint32_t)st->synthetic_pid)
        return -(int64_t)LX_EPERM;

    lucas_caps_init_once(st);

    struct lx_cap_data data[2];
    memset(data, 0, sizeof(data));
    size_t n = (hdr.version == LX_CAP_VERSION_1) ? sizeof(data[0]) : sizeof(data);
    if (lucas_copy_from_client(st, (uintptr_t)a1, data, n) != 0)
        return -(int64_t)LX_EFAULT;

    uint64_t eff  = data[0].effective;
    uint64_t perm = data[0].permitted;
    uint64_t inh  = data[0].inheritable;
    if (hdr.version != LX_CAP_VERSION_1) {
        eff  |= (uint64_t)data[1].effective   << 32;
        perm |= (uint64_t)data[1].permitted   << 32;
        inh  |= (uint64_t)data[1].inheritable << 32;
    }
    eff &= LX_CAP_FULL_SET; perm &= LX_CAP_FULL_SET; inh &= LX_CAP_FULL_SET;

    /* The two invariants Linux enforces, and the reason DropPermittedCapability
     * drops EFFECTIVE alongside PERMITTED: the new permitted set may not gain
     * bits the old one lacked, and effective must stay a subset of permitted. */
    if (perm & ~st->cap_permitted) return -(int64_t)LX_EPERM;
    if (eff  & ~perm)              return -(int64_t)LX_EPERM;

    st->cap_effective   = eff;
    st->cap_permitted   = perm;
    st->cap_inheritable = inh;
    printf("[lucas] capset pid=%d eff=0x%llx perm=0x%llx\n",
           st->synthetic_pid, (unsigned long long)eff, (unsigned long long)perm);
    return 0;
}

int64_t lucas_sys_getuid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    {
        /* El probe cruza este uid contra /etc/passwd · es una consulta de
         * identidad como cualquier otra, y no dejaba rastro. */
        int u = (int)lucas_persona_guest_uid(st);
        char v[24]; snprintf(v, sizeof(v), "uid %d", u);
        lucas_sentinel_fact(st, "identidad", v, v, "getuid");
    }
    return lucas_persona_guest_uid(st);
}
int64_t lucas_sys_geteuid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return lucas_persona_guest_uid(st);
}
int64_t lucas_sys_getgid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return lucas_persona_guest_gid(st);
}
int64_t lucas_sys_getegid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return lucas_persona_guest_gid(st);
}
int64_t lucas_sys_setuid(lucas_state_t *st, uint64_t uid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    printf("[abi] setuid uid=%d (accepted)\n", (int)uid);
    lucas_capture_cred(st, LX_SYS_setuid);
    return 0;  /* claim success no-op · matches busybox expectation */
}
int64_t lucas_sys_setgid(lucas_state_t *st, uint64_t gid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    printf("[abi] setgid gid=%d (accepted)\n", (int)gid);
    lucas_capture_cred(st, LX_SYS_setgid);
    return 0;
}

/* Linux struct timespec / timeval for time syscalls. */
struct lx_timespec { int64_t tv_sec; int64_t tv_nsec; };
struct lx_timeval  { int64_t tv_sec; int64_t tv_usec; };

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

int64_t lucas_sys_gettimeofday(lucas_state_t *st, uint64_t tv_vaddr,
                                uint64_t tz_vaddr, uint64_t _a2, uint64_t _a3,
                                uint64_t _a4, uint64_t _a5) {
    (void)tz_vaddr; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (tv_vaddr) {
        int64_t sec, nsec;
        lucas_now_realtime(&sec, &nsec);
        struct lx_timeval tv = { sec, nsec / 1000 };  /* usec */
        if (lucas_copy_to_client(st, tv_vaddr, &tv, sizeof(tv)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return 0;
}

/* time(2) · SEGUNDOS DESDE EPOCH.
 *
 * Es el syscall mas viejo y mas simple del ABI, y faltaba: 75 llamadas con
 * ENOSYS en una sola sesion de recon.  glibc normalmente lo resuelve por el
 * vDSO sin bajar al kernel, asi que no se nota hasta que un binario toma el
 * camino del syscall — y entonces recibe -ENOSYS donde espera una fecha.
 *
 * Lo encontro la cobertura contra userland REAL.  Ninguna prueba propia lo
 * habria pedido: `time()` es lo que usa el codigo de otros.
 *
 * Linux escribe el valor en `*tloc` cuando no es NULL Y ADEMAS lo devuelve;
 * devolver solo una de las dos cosas rompe a los dos tipos de llamador. */
int64_t lucas_sys_time(lucas_state_t *st, uint64_t tloc_vaddr,
                       uint64_t _a1, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    int64_t sec, nsec;
    lucas_now_realtime(&sec, &nsec);
    if (tloc_vaddr) {
        if (lucas_copy_to_client(st, tloc_vaddr, &sec, sizeof(sec)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return sec;
}

/* ── LOS RELOJES DE LINUX SON NUEVE, NO DOS ───────────────────────────────
 *
 * Esto era `if (clockid == MONOTONIC) monotonic; else realtime;` — una rama de
 * dos valores decidiendo un hecho de nueve.  Todo lo que no fuera el 1 recibia
 * la hora de pared, y el que mas duele es CLOCK_BOOTTIME (7), porque es el que
 * cualquiera usa para preguntar «hace cuanto que arranco esto».
 *
 * Lo encontro el probe adversarial, que hace la misma pregunta por dos
 * caminos y compara:
 *
 *     cross encendido: reloj vs contador  1789473622  22  NO CIERRA
 *
 * 1789473622 es un epoch Unix; 22 son los segundos que esta caja llevaba
 * encendida.  Cincuenta y seis años de diferencia entre dos respuestas que en
 * un Linux de verdad difieren en cero.  No hace falta ser sutil para verlo:
 * es una resta.
 *
 * BOOTTIME cae en monotonic y eso no es una aproximacion: BOOTTIME solo se
 * separa de MONOTONIC cuando la maquina se suspende, y esta no suspende.
 * Los relojes de CPU-time (2 y 3) SI son una aproximacion — miden tiempo de
 * proceso, no de pared — y quedan anotados como tales aqui abajo.
 *
 * Un id que no conocemos se contesta EINVAL, que es lo que contesta Linux.
 * Devolver la hora de pared ante un id desconocido es inventar una respuesta
 * para una pregunta que no se entendio. */
#define LX_CLOCK_REALTIME            0
#define LX_CLOCK_MONOTONIC           1
#define LX_CLOCK_PROCESS_CPUTIME_ID  2
#define LX_CLOCK_THREAD_CPUTIME_ID   3
#define LX_CLOCK_MONOTONIC_RAW       4
#define LX_CLOCK_REALTIME_COARSE     5
#define LX_CLOCK_MONOTONIC_COARSE    6
#define LX_CLOCK_BOOTTIME            7
#define LX_CLOCK_REALTIME_ALARM      8
#define LX_CLOCK_BOOTTIME_ALARM      9
#define LX_CLOCK_TAI                11

int64_t lucas_sys_clock_gettime(lucas_state_t *st, uint64_t clockid,
                                 uint64_t tp_vaddr, uint64_t _a2, uint64_t _a3,
                                 uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    int desde_el_arranque;
    switch ((int)clockid) {
    case LX_CLOCK_REALTIME:
    case LX_CLOCK_REALTIME_COARSE:
    case LX_CLOCK_REALTIME_ALARM:
    case LX_CLOCK_TAI:
        desde_el_arranque = 0; break;
    case LX_CLOCK_MONOTONIC:
    case LX_CLOCK_MONOTONIC_RAW:
    case LX_CLOCK_MONOTONIC_COARSE:
    case LX_CLOCK_BOOTTIME:
    case LX_CLOCK_BOOTTIME_ALARM:
    case LX_CLOCK_PROCESS_CPUTIME_ID:   /* aproximacion · ver arriba */
    case LX_CLOCK_THREAD_CPUTIME_ID:
        desde_el_arranque = 1; break;
    default:
        return -(int64_t)LX_EINVAL;
    }
    if (tp_vaddr) {
        int64_t sec, nsec;
        if ((int)clockid == LX_CLOCK_PROCESS_CPUTIME_ID || (int)clockid == LX_CLOCK_THREAD_CPUTIME_ID) {
            /* CPU consumida por la caja (jobctl.c) · la MISMA cuenta que times() y
             * getrusage(): antes esto daba el monotonico desde el arranque y aquellas
             * daban cero, dos respuestas distintas a la misma pregunta. */
            extern int64_t lucas_cpu_ns(const lucas_state_t *);
            int64_t cpu = lucas_cpu_ns(st);
            sec = cpu / 1000000000LL; nsec = cpu % 1000000000LL;
        } else if (desde_el_arranque) {
            lucas_now_monotonic(&sec, &nsec);
            sec += lucas_persona_uptime_offset();   /* … mas lo que la persona declara que llevaba encendida */
        } else {
            lucas_now_realtime(&sec, &nsec);
        }
        /* ── QUEDA ANOTADO · es la consulta de tiempo mas directa ─────────
         *
         * El probe pregunta la hora por tres vias (REALTIME, BOOTTIME y
         * /proc/uptime) y hasta ahora solo la tercera dejaba rastro.  La de
         * pared sale de la caja tal cual; la de encendido lleva el desfase de
         * la persona, y por eso es la que difiere — que es justo el ejemplo
         * que el punto 5 pide poder mostrar. */
        {
            char vt[48], vp[48];
            if (desde_el_arranque &&
                (int)clockid != LX_CLOCK_PROCESS_CPUTIME_ID &&
                (int)clockid != LX_CLOCK_THREAD_CPUTIME_ID) {
                int64_t off = lucas_persona_uptime_offset();
                snprintf(vt, sizeof(vt), "%lld s encendida", (long long)(sec - off));
                snprintf(vp, sizeof(vp), "%lld s encendida", (long long)sec);
            } else {
                snprintf(vt, sizeof(vt), "%lld", (long long)sec);
                snprintf(vp, sizeof(vp), "%lld", (long long)sec);
            }
            char ob[40];
            snprintf(ob, sizeof(ob), "clock_gettime(%d)", (int)clockid);
            lucas_sentinel_fact(st, "tiempo", vt, vp, ob);
        }
        struct lx_timespec tp = { sec, nsec };
        if (lucas_copy_to_client(st, tp_vaddr, &tp, sizeof(tp)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return 0;
}

/* === L3c-T3: kill / signal delivery ===================================== */

#define LX_SIGINT   2
#define LX_SIGKILL  9
#define LX_SIGTERM 15
#define LX_SIGPIPE 13
/* Signals whose DEFAULT action on Linux is "terminate the process".  Missing
 * these is not a cosmetic gap: glibc's abort() resets the handler to SIG_DFL
 * and re-raises, so if the raise RETURNS, abort() falls through to its
 * "unreachable" guard — a `hlt`, which is privileged.  The guest then faults
 * on that instruction forever until the fault cap suspends it.  Observed with
 * gVisor's suite, where every CHECK failure aborts: one failed assertion
 * turned into a fault loop that truncated the rest of the run, so cases after
 * it reported neither pass nor fail. */
#define LX_SIGQUIT  3
#define LX_SIGILL   4
#define LX_SIGTRAP  5
#define LX_SIGABRT  6
#define LX_SIGBUS   7
#define LX_SIGFPE   8
#define LX_SIGSEGV 11
#define LX_SIGSYS  31
#define LX_SIGCHLD 17

/* ── EL QUE ESPERA A UN BOX DE POOL TERMINA CUANDO EL BOX TERMINA ─────────
 *
 * python corre en una caja aparte (necesita un arena pesado que el hijo del
 * execve no puede cambiar), y el hijo SALIA ENSEGUIDA con 0.  El shell veia
 * terminar a su hijo, imprimia el prompt, y la salida del interprete llegaba
 * despues:
 *
 *     root@debian-app-01:/# python3 -c 'print(1)'; echo fin
 *     fin
 *     1
 *
 * Ningun host real hace eso, y ademas el $? era siempre 0.  Ahora el hijo
 * queda BLOQUEADO en su execve (el orch no le contesta) y se lo termina aca,
 * con el codigo de salida del box, cuando el box termina — por la via que sea,
 * porque esto se llama desde sotbox_destroy, que es por donde pasa toda
 * destruccion.
 *
 * Es la MISMA receta que kill usa para terminar a otro proceso (suspender,
 * marcar salido, anotar la salida, despertar al padre que espera en wait4).
 * El pid se verifica contra el slot: si el que esperaba ya se fue y el slot se
 * reuso, no se toca a nadie. */
void lucas_pool_waiter_release(int slot, int pid, int code)
{
    extern lucas_state_t *sotbox_get_slot(int slot);
    if (pid <= 0) return;
    lucas_state_t *w = sotbox_get_slot(slot);
    if (!w || w->synthetic_pid != pid || w->exited) return;
    seL4_TCB_Suspend(w->client_tcb);
    w->exited              = 1;
    w->exit_code           = code;
    w->marked_for_teardown = 1;
    /* Sale sin pasar por exit_group: procd se entera aca, o el hijo que
     * esperaba a python quedaba vivo en `ps` despues de terminar. */
    if (w->procd_slot != 0) {
        extern int orch_procd_exit(uint32_t caller_slot, int32_t exit_status);
        (void)orch_procd_exit(w->procd_slot, (int32_t)code);
    }
    {
        /* Same identity-carrying pair the real exit paths use (fault_loop.c, kill): the
         * legacy _p variants key the zombie by pid alone, so the parent's wait4 never
         * matched it and the shell hung after `apk`/`apt`. */
        extern void sotbox_record_exit_x(lucas_state_t *, int);
        extern int  sotbox_try_wakeup_waiter_x(int, int, uint32_t, int, int);
        int ppid = (w->parent_slot >= 0) ? (w->parent_slot + 1) : 0;
        sotbox_record_exit_x(w, ppid);
        sotbox_try_wakeup_waiter_x(w->synthetic_pid, (int)w->proc_id,
                                   sotbox_pid_display_for(w), w->exit_code, ppid);
        extern void lucas_signals_child_exited(lucas_state_t *, int, int);
        lucas_signals_child_exited((w->parent_slot >= 0) ? sotbox_get_slot(w->parent_slot) : NULL,
                                   (int)sotbox_pid_display_for(w), (code & 0xff) << 8);
    }
    printf("[pool] el que esperaba (pid=%d) termina con el box · codigo %d\n", pid, code);
}

/* Accion por defecto TERMINAR · suspende el TCB y deja la caja como salida con
 * 128+signo.  Extraido de kill() para que un timer POSIX vencido sin handler
 * (timers.c) mate igual que un `kill` desde afuera: el mismo hecho, un camino. */
void lucas_proc_terminate_by_signal(lucas_state_t *target, int signo)
{
    if (!target || target->exited) return;
    seL4_TCB_Suspend(target->client_tcb);
    target->exited    = 1;
    target->exit_code = 128 + signo;
    /* Un destino dormido en nanosleep o en la consola tiene su reply cap en un
     * cslot PERMANENTE (se reusa, lo recoge la arena al final): si queda en
     * waiting_reply_cap, el destroy lo libera y la arena lo libera otra vez
     * (capinv: double-free-cslot · site=drop_waiting_reply_cap). */
    if (target->waiting_reply_cap &&
        (target->waiting_reply_cap == target->timer_reply_cslot ||
         target->waiting_reply_cap == target->console_reply_cslot))
        target->waiting_reply_cap = 0;
    /* WIFSIGNALED: el zombi anota la señal (sotbox_table consume este valor al
     * registrar la salida); antes un hijo matado por kill() se veia como una
     * salida normal con codigo 128+señal. */
    { extern void sotbox_set_exit_signal(int); sotbox_set_exit_signal(signo); }
    /* A suspended TCB never faults again, so the orch fault loop's
     * exit-reap path (result==1) is never reached for it — its arena
     * would LEAK.  Flag it for the loop's marked_for_teardown sweep,
     * which reaps suspended cells explicitly (sotbox_destroy → arena
     * revoked).  Without this, apt's speculative gpgv method (SIGINT'd
     * after trusted=yes makes verification unnecessary) leaked a heavy
     * arena per kill, exhausting the pool so the next method OOM'd. */
    target->marked_for_teardown = 1;
    /* WIFSIGNALED: el zombi anota la señal y wait4 arma el wstatus con ella.
     * Sin esto el padre veia una salida normal con 130, y ash no hacia lo que
     * hace con un trabajo matado por SIGINT (el salto de linea despues de ^C). */
    { extern void sotbox_set_exit_signal(int); sotbox_set_exit_signal(signo); }
    target->exit_signal = (uint8_t)signo;   /* el despertar inmediato del padre la lee de la caja */
    /* procd tiene que saber que salio, como en exit_group: si no, la caja
     * terminada por una señal (un `sleep` cortado con ^C) seguia viva para
     * procd y `ps`/`top` la listaban con PPID 1 despues de muerta. */
    if (target->procd_slot != 0) {
        extern int orch_procd_exit(uint32_t caller_slot, int32_t exit_status);
        (void)orch_procd_exit(target->procd_slot, (int32_t)(128 + signo));
    }
    {
        extern void sotbox_record_exit_x(lucas_state_t *, int);
        extern int  sotbox_try_wakeup_waiter_x(int, int, uint32_t, int, int);
        extern void lucas_signals_child_exited(lucas_state_t *, int, int);
        extern void lucas_cpu_account_enter(lucas_state_t *);
        int ppid = (target->parent_slot >= 0) ? (target->parent_slot + 1) : 0;
        extern void lucas_cpu_child_reaped(lucas_state_t *, lucas_state_t *);
        lucas_cpu_account_enter(target);                       /* su CPU pasa al padre (RUSAGE_CHILDREN) */
        { lucas_state_t *par0 = (target->parent_slot >= 0) ? sotbox_get_slot(target->parent_slot) : NULL;
          lucas_cpu_child_reaped(par0, target); }
        sotbox_record_exit_x(target, ppid);
        /* If the genuine parent is waiting for this pid · wake it. */
        sotbox_try_wakeup_waiter_x(target->synthetic_pid, (int)target->proc_id,
                                   sotbox_pid_display_for(target), target->exit_code, ppid);
        lucas_state_t *par = (target->parent_slot >= 0) ? sotbox_get_slot(target->parent_slot) : NULL;
        lucas_signals_child_exited(par, (int)sotbox_pid_display_for(target), signo & 0x7f);
    }
}

/* El nombre de siempre: lo usan la disciplina de linea del tty, el rt_sigreturn
 * sin marco y la rama SIN PROGRESO.  Un solo camino de terminacion. */
void lucas_terminate_by_signal(lucas_state_t *target, int signo)
{
    lucas_proc_terminate_by_signal(target, signo);
}

/* ¿La accion por defecto de `sig` es PARAR?  SIGSTOP 19 · SIGTSTP 20 · SIGTTIN 21 ·
 * SIGTTOU 22.  La parada la hace jobctl.c (lucas_proc_stop); SIGCONT la deshace. */
static int sig_is_stop(int sig) { return sig == 19 || sig == 20 || sig == 21 || sig == 22; }

/* Una señal generada por el TECLADO (^C, ^\\, ^Z) para una caja del grupo en
 * primer plano.  Lo mismo que kill_core decide por la disposicion, sin sus
 * mentiras de pid (el destino ya esta resuelto) y con si_code SI_KERNEL:
 *   SIG_IGN → nada;  handler → se encola y se despierta la espera en que este
 *   (lucas_signals_wake_parked, que incluye la entrega asincrona);
 *   SIG_DFL → parar (^Z), ignorar o terminar, como en Linux. */
void lucas_tty_signal_box(lucas_state_t *target, int sig)
{
    extern void lucas_signals_queue_with(lucas_state_t *, int, int, int, int, int, int, uint64_t);
    extern void lucas_signals_wake_parked(lucas_state_t *, int);
    extern int  lucas_sig_default_is_ignore(int);
    extern int  lucas_proc_stop(lucas_state_t *, int);
    if (!target || target->exited || sig < 1 || sig > 64) return;
    uint64_t h = target->signal_handlers[sig - 1];
    if (h == 1 /*SIG_IGN*/) return;
    if (h != 0 /*handler*/) {
        lucas_signals_queue_with(target, sig, 0x80 /*SI_KERNEL*/, 0, 0, 0, 0, 0);
        lucas_signals_wake_parked(target, sig);
        return;
    }
    if (lucas_sig_default_is_ignore(sig)) return;
    if (sig_is_stop(sig)) { (void)lucas_proc_stop(target, sig); return; }
    lucas_proc_terminate_by_signal(target, sig);
}

/* La disciplina de linea llama esta con `running_dies` para la caja con el foco
 * (el python que el shell lanzo aparte).  Con la entrega asincrona (jobctl.c) un
 * `while True: pass` con handler ya recibe la señal sobre sus registros: no hace
 * falta terminarlo para que el KeyboardInterrupt corra. */
void lucas_tty_signal_box_ex(lucas_state_t *target, int sig, int running_dies)
{
    (void)running_dies;
    lucas_tty_signal_box(target, sig);
}

/* El nucleo de kill/tkill/tgkill/rt_sigqueueinfo/pidfd_send_signal.
 * si_code: SI_USER 0 · SI_TKILL -6 · SI_QUEUE -1 (con si_value). */
int64_t lucas_sys_kill(lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static int64_t kill_core(lucas_state_t *st, uint64_t pid, uint64_t signo, int si_code, uint64_t si_value) {
    extern void lucas_signals_queue_with(lucas_state_t *, int, int, int, int, int, int, uint64_t);
    extern void lucas_signals_wake_parked(lucas_state_t *, int);
    extern int  lucas_sig_default_is_ignore(int);
    if (signo > 64) return -(int64_t)LX_EINVAL;

    /* kill(0, sig) y kill(-pgrp, sig) · a todo el grupo.  Caia en "fuera de
     * rango" → ESRCH, y busybox ash hace `kill %1` como kill(-pgid): decia
     * "can't kill pid -4874: No such process" y el trabajo seguia vivo.  El grupo
     * vive en procd, en el mismo espacio de pids que ve el invitado.
     * kill(-1) (todos) es EPERM: un atacante no mata al sistema entero. */
    {
        const int32_t p = (int32_t)(uint32_t)pid;
        if (p == -1) return -(int64_t)1;   /* -EPERM */
        if (p <= 0) {
            uint32_t want = 0;
            if (p == 0) {
                int64_t g = lucas_sys_getpgrp(st, 0, 0, 0, 0, 0, 0);
                if (g > 0) want = (uint32_t)g;
            } else {
                want = (uint32_t)(-p);
            }
            if (!want) return -(int64_t)3;
            want = pgrp_from_guest(st, want);   /* del espacio del invitado al de procd */
            if (!want) return -(int64_t)3;
            int hit = 0;
            for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
                lucas_state_t *t = sotbox_get_slot(i);
                if (!t || t->exited || !t->procd_slot) continue;
                lucas_proc_view_t v;
                if (lucas_proct_load(t->procd_slot, &v) != 0 || !v.valid || v.pgid != want) continue;
                hit++;
                if (signo != 0) (void)kill_core(st, (uint64_t)t->synthetic_pid, signo, 0, 0);   /* interno: espacio synthetic */
            }
            printf("[lucas] kill(pgrp=%u, sig=%d) · %d proceso(s)\n", want, (int)signo, hit);
            return hit ? 0 : -(int64_t)3;
        }
    }

    /* PIDUNI · translate once at the top, so the whole function works in the
     * internal space. fork() now hands the guest a display pid, and the
     * slot-arithmetic path below (`pid > SOTBOX_MAX_SLOTS → -ESRCH`) would otherwise reject
     * every child a shell ever created. A raw 1..8 passes through unchanged, so
     * `kill 1` in the demo scripts keeps working. */
    extern int64_t sotbox_pid_arg_to_synthetic(int64_t pid_in);
    pid = (uint64_t)sotbox_pid_arg_to_synthetic((int64_t)pid);

    /* F_proc · load caller's view to know if we're in SYNTH_FORK mode. */
    lucas_proc_view_t caller, target_view;
    int have_caller = (lucas_proct_load(st->procd_slot, &caller) == 0);

    /* Try to resolve target via procd's synthetic_pid table. */
    int have_target = (lucas_proct_find_synthetic_pid((uint32_t)pid, &target_view) == 0);

    if (have_target && target_view.functor_proc == FPROC_SYNTH_FORK) {
        /* Target is a synth child · pretend the signal landed. */
        printf("[lucas] kill(pid=%d, signo=%d) to synth slot · synthetic success rc=0\n",
               (int)pid, (int)signo);
        return 0;
    }

    if (!have_target && have_caller &&
        caller.functor_proc == FPROC_SYNTH_FORK &&
        pid >= 1 && pid <= 65535) {
        /* Un pid sin registro en procd existe si el invitado lo VE: la tabla sintetica de la persona o una caja
         * viva de su sesion, lo mismo que contestan /proc y ptrace (lucas_pid_visible).  Entonces la señal se
         * traga; si no, ESRCH.  Antes era 0 para CUALQUIER pid de [1, 65535]: un `kill -0` sobre un proceso que
         * ya habia terminado decia que seguia vivo, y el vigia de busybox `timeout` (que pregunta eso cada
         * segundo) dormia su plazo entero en vez de salir con su padre -- diez `timeout` seguidos llenaban las
         * ranuras (EAGAIN).  Y un barrido de `kill -0` encontraba 65535 procesos donde `ps` muestra veinte. */
        const int vis = lucas_pid_visible((int)pid);
        printf("[lucas] kill(pid=%d, signo=%d) · sin registro en procd · %s\n",
               (int)pid, (int)signo, vis ? "el invitado lo ve · rc=0" : "no existe · ESRCH");
        return vis ? 0 : -(int64_t)3;
    }

    /* Fallback: existing slot-arithmetic path (preserve PR-baseline behavior).
     * Find the target sotBox by pid (= slot_index + 1).  PIDUNI · `pid` was
     * translated to the internal space at the top of this function. */
    if (pid == 0 || pid > SOTBOX_MAX_SLOTS) { printf("[lucas] kill(pid=%lu) · fuera de rango tras traducir · -ESRCH\n", (unsigned long)pid); return -(int64_t)3; }
    int slot = (int)pid - 1;
    lucas_state_t *target = sotbox_get_slot(slot);
    if (!target) return -(int64_t)3;
    if (target->exited) return 0;  /* zombie · accept the signal silently */
    if (signo == 0) return 0;      /* kill(pid, 0) · solo pregunta si existe */

    /* python/apk/apt corren en una caja del pool y el pid que ve el shell es el de
     * la caja que ESPERA en su execve (lucas_pool_waiter_release).  La señal es
     * para la que corre: `kill %1` sobre `python3 -m http.server &` mataba solo
     * al que esperaba y el servidor seguia vivo, reteniendo la caja de python. */
    for (int k = 0; k < SOTBOX_MAX_SLOTS; ++k) {
        lucas_state_t *r = sotbox_get_slot(k);
        if (r && !r->exited && r != target && r->pool_waiter_pid == target->synthetic_pid &&
            r->pool_waiter_slot == target->slot_index) {
            printf("[lucas] kill(pid=%lu, signo=%lu) · a la caja que corre (pid=%d)\n",
                   (unsigned long)pid, (unsigned long)signo, r->synthetic_pid);
            target = r;
            slot = k;
            break;
        }
    }

    printf("[lucas] kill(pid=%lu, signo=%lu) · target_slot=%d\n",
           (unsigned long)pid, (unsigned long)signo, slot);

    /* LA DISPOSICION DEL DESTINO DECIDE, no el numero de la señal.  Antes SIGTERM
     * mataba aunque hubiera un `trap`, y SIGUSR1 no hacia nada aunque hubiera un
     * handler: dos mentiras con el mismo origen.
     *   SIG_IGN  → nada;
     *   handler  → se encola con su siginfo (quien la mando) y se despierta la
     *              espera en la que este el destino (sigsuspend, wait4, nanosleep,
     *              recv, consola) para que el handler corra;
     *   SIG_DFL  → la accion por defecto: terminar, o ignorar para las que Linux
     *              ignora (SIGCHLD, SIGURG, SIGWINCH, SIGCONT).  Parar no se modela.
     * SIGKILL y SIGSTOP no se pueden manejar ni ignorar. */
    if (signo == 18 /*SIGCONT*/) {
        /* Continuar es incondicional: reanuda aunque SIGCONT este ignorada o tenga
         * handler (el handler corre despues, ya en marcha).  jobctl.c */
        extern void lucas_proc_cont(lucas_state_t *);
        lucas_proc_cont(target);
    }
    if (signo != LX_SIGKILL && signo != 19 /*SIGSTOP*/) {
        uint64_t h = target->signal_handlers[signo - 1];
        if (h == 1 /*SIG_IGN*/) return 0;
        if (h != 0 /*SIG_DFL*/) {
            lucas_signals_queue_with(target, (int)signo, si_code,
                                     (int)sotbox_pid_display_for(st),
                                     (int)lucas_persona_guest_uid(st), 0, 0, si_value);
            if (target != st) lucas_signals_wake_parked(target, (int)signo);
            return 0;
        }
        if (lucas_sig_default_is_ignore((int)signo)) return 0;
    }
    if (sig_is_stop((int)signo)) {
        /* SIGSTOP (y TSTP/TTIN/TTOU sin handler) PARAN la caja: hilos suspendidos,
         * esperas canceladas, el padre lo ve por wait4(WUNTRACED) y SIGCHLD.  Si el
         * destino es quien llama, su retorno ya quedo escrito: no hay reply. */
        extern int lucas_proc_stop(lucas_state_t *, int);
        return lucas_proc_stop(target, (int)signo) ? LUCAS_WAIT4_DEFERRED : 0;
    }

    switch (signo) {
        case LX_SIGKILL:
        case LX_SIGTERM:
        case LX_SIGINT:
        /* Default action = terminate.  See the note by the defines above. */
        case LX_SIGQUIT:
        case LX_SIGILL:
        case LX_SIGTRAP:
        case LX_SIGABRT:
        case LX_SIGBUS:
        case LX_SIGFPE:
        case LX_SIGSEGV:
        case LX_SIGSYS:
        case LX_SIGPIPE:
        default:
            /* Todo lo que llega aca tiene accion por defecto TERMINAR: las de arriba,
             * SIGHUP/SIGUSR1/SIGUSR2/SIGALRM/SIGPROF/SIGVTALRM/SIGXCPU/SIGXFSZ/SIGPWR/
             * SIGSTKFLT/SIGIO y las de tiempo real.  SIGPIPE tambien: el EPIPE
             * sincrono de un write no pasa por aca, un `kill -PIPE` si. */
            lucas_proc_terminate_by_signal(target, (int)signo);
            return 0;
    }
}

/* El pid que NOMBRA EL INVITADO.  Los suyos son display (>= 1000, pidrand.h) y los de la tabla sintetica de la
 * persona (init, hilos del kernel, sshd...).  Un 1..8 crudo se aceptaba como synthetic (ranura+1), asi que
 * `kill(1, SIGHUP)` mataba a la caja de la ranura 0 -- el shell, y con el todo lo que compartia su TEXT (sysfuzz,
 * semilla 0x521e: el padre del fuzzer se quedo sin arbol).  En Linux el pid 1 es init, que descarta lo que no
 * maneja, y 2 y 3 son hilos del kernel, que ignoran las señales: 0 sin efecto (EPERM si no es root), o ESRCH si
 * la persona no muestra ese pid.  Devuelve 1 si `*rc` ya es la respuesta.  Los caminos internos (grupos de
 * procesos, hangup de la sesion) mandan en el espacio synthetic y no pasan por aca. */
static int guest_small_pid(lucas_state_t *st, uint64_t pid, uint64_t signo, int64_t *rc)
{
    const int32_t p = (int32_t)(uint32_t)pid;
    if (p < 1 || p > SOTBOX_MAX_SLOTS) return 0;
    if (signo > 64)                 *rc = -(int64_t)LX_EINVAL;
    else if (!lucas_pid_visible(p)) *rc = -(int64_t)3;      /* ESRCH */
    else                            *rc = lucas_persona_uid0(st) ? 0 : -(int64_t)LX_EPERM;
    printf("[lucas] kill(pid=%d, sig=%lu) · pid de la persona, no de una caja · rc=%ld\n",
           (int)p, (unsigned long)signo, (long)*rc);
    return 1;
}

/* kill(0, sig) y kill(-pgrp, sig) · a TODO el grupo de procesos (el propio, o el pgrp dado, en el espacio de pids
 * del invitado).  busybox ash hace `kill %1` como kill(-pgid): antes caia en "fuera de rango" → ESRCH y el shell
 * decia "can't kill pid -16058: No such process" (medido).  El grupo vive en procd (pgid por proceso). */
static int64_t kill_pgrp(lucas_state_t *st, uint32_t guest_pgrp, uint64_t signo)
{
    uint32_t want = 0;
    if (guest_pgrp == 0) {
        extern int orch_procd_getpgid(uint32_t, uint32_t, uint32_t *);
        if (st->procd_slot == 0 || orch_procd_getpgid(st->procd_slot, 0, &want) < 0 || !want) return -(int64_t)3;
    } else want = pgrp_from_guest(st, guest_pgrp);
    if (!want) return -(int64_t)3;
    int hit = 0; int64_t rc = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *t = sotbox_get_slot(i);
        if (!t || t->exited || !t->procd_slot) continue;
        lucas_proc_view_t v;
        if (lucas_proct_load(t->procd_slot, &v) != 0 || !v.valid || v.pgid != want) continue;
        hit++;
        if (signo == 0) continue;
        int64_t r = kill_core(st, (uint64_t)sotbox_pid_display_for(t), signo, 0, 0);
        if (r == LUCAS_WAIT4_DEFERRED) rc = r;               /* se paro a si mismo: no hay reply */
    }
    printf("[lucas] kill(pgrp=%u → %u, sig=%d) · %d proceso(s)\n", guest_pgrp, want, (int)signo, hit);
    return hit ? rc : -(int64_t)3;
}

int64_t lucas_sys_kill(lucas_state_t *st, uint64_t pid, uint64_t signo,
                       uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_2; (void)_3; (void)_4; (void)_5;
    const int32_t p = (int32_t)(uint32_t)pid;
    if (p == 0)  return kill_pgrp(st, 0, signo);
    if (p == -1) return -(int64_t)LX_EPERM;                  /* "todos" · un atacante no mata al sistema entero */
    if (p < 0)   return kill_pgrp(st, (uint32_t)(-p), signo);
    int64_t rc;
    if (guest_small_pid(st, pid, signo, &rc)) return rc;
    return kill_core(st, pid, signo, 0 /*SI_USER*/, 0);
}

/* rt_sigqueueinfo(pid, sig, uinfo) · como kill, pero el siginfo lo trae el que manda.
 * Linux solo deja fabricar un si_code >= 0 (los del nucleo) para uno mismo: a otro
 * proceso es EPERM.  Lo que viaja es si_code y si_value; si_pid/si_uid son los del
 * emisor real, no los que diga el buffer. */
int64_t lucas_sys_rt_sigqueueinfo(lucas_state_t *st, uint64_t pid, uint64_t sig, uint64_t uinfo,
                                  uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_3; (void)_4; (void)_5;
    uint8_t si[128];
    if (!uinfo || lucas_copy_from_client(st, (uintptr_t)uinfo, si, sizeof(si)) != 0) return -(int64_t)LX_EFAULT;
    int32_t code; uint64_t value;
    memcpy(&code, si + 8, 4); memcpy(&value, si + 24, 8);
    extern int64_t sotbox_pid_arg_to_synthetic(int64_t pid_in);
    if ((code >= 0 || code == -6 /*SI_TKILL*/) &&
        sotbox_pid_arg_to_synthetic((int64_t)pid) != (int64_t)st->synthetic_pid)
        return -(int64_t)LX_EPERM;
    int64_t rc;
    if (guest_small_pid(st, pid, sig, &rc)) return rc;
    return kill_core(st, pid, sig, code, value);
}

int64_t lucas_sys_rt_tgsigqueueinfo(lucas_state_t *st, uint64_t tgid, uint64_t tid, uint64_t sig, uint64_t uinfo,
                                    uint64_t _4, uint64_t _5) {
    (void)tgid; (void)_4; (void)_5;
    return lucas_sys_rt_sigqueueinfo(st, tid, sig, uinfo, 0, 0, 0);
}

int64_t lucas_sys_tkill(lucas_state_t *st, uint64_t tid, uint64_t signo,
                        uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5) {
    /* In L3c we have no thread vs process distinction · alias to kill. */
    (void)_2; (void)_3; (void)_4; (void)_5;
    int64_t rc;
    if (guest_small_pid(st, tid, signo, &rc)) return rc;
    return kill_core(st, tid, signo, -6 /*SI_TKILL*/, 0);
}

int64_t lucas_sys_tgkill(lucas_state_t *st, uint64_t tgid, uint64_t tid, uint64_t signo,
                         uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)tgid;
    (void)_3; (void)_4; (void)_5;
    int64_t rc;
    if (guest_small_pid(st, tid, signo, &rc)) return rc;
    return kill_core(st, tid, signo, -6 /*SI_TKILL*/, 0);
}

/* ===================================================================
 * L10: minimal stubs for busybox vi startup
 * ===================================================================
 *
 * vi probes these during initialisation.  The -c :q flag causes vi to
 * quit before any blocking input wait, so stubs that return "timeout /
 * nothing ready" are sufficient for this dispatch's goal.
 *
 * Full PTY / line-discipline support is deferred to L10 Phase 2.
 */

/* mprotect: musl calls this to mark stack guard + program segments.
 *
 * U5 · real seL4 page-protection ops.
 *
 * Translates Linux PROT_{NONE,READ,WRITE,EXEC} bits into seL4_CapRights
 * and remaps every frame in [addr, addr+len) at its current vaddr with
 * the new rights via seL4_X86_Page_Map (re-map = update permissions on
 * x86_64).  Pages that aren't mapped report -EACCES per Linux semantics. */
int64_t lucas_sys_mprotect(lucas_state_t *st,
                            uint64_t addr, uint64_t len, uint64_t prot,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;

    printf("[mprotect] pid=%d addr=0x%lx len=%lu prot=0x%lx\n",
           st->synthetic_pid,
           (unsigned long)addr,
           (unsigned long)len,
           (unsigned long)prot);

    /* La direccion tiene que estar alineada; el LARGO SE REDONDEA.
     *
     * Estaba escrito al reves y a proposito: "el contrato U5 es mas estricto —
     * rechazar los dos".  Mas estricto que el kernel no es mas seguro, es otra
     * ABI, y se nota. `mprotect(addr, (size_t)-1, PROT_READ)` tiene que
     * contestar ENOMEM — el largo redondeado desborda y el rango termina antes
     * de donde empieza, o sea que no existe — y contestaba EINVAL, que le dice
     * al que llama "te equivocaste de argumentos" cuando lo que pasa es que
     * pidio mas espacio del que hay.  (gVisor: MMapTest.MprotectHugeLength.)
     *
     * Linux: `if (start & ~PAGE_MASK) return -(int64_t)LX_EINVAL; len = PAGE_ALIGN(len);
     *         end = start + len; if (end <= start) return -ENOMEM;` */
    if (addr & 0xFFFUL)            return -(int64_t)LX_EINVAL;
    if (len == 0)                  return 0;  /* glibc-compatible no-op */
    {
        const uint64_t rounded = (len + 0xFFFUL) & ~0xFFFUL;
        const uint64_t end     = addr + rounded;
        if (rounded == 0 || end <= addr) {
            printf("[mprotect] len=%lu redondeado no cierra un rango · -ENOMEM\n",
                   (unsigned long)len);
            return -(int64_t)LX_ENOMEM;
        }
        len = rounded;
    }

    /* Build seL4 rights from Linux PROT_* bits.
     * Linux: PROT_NONE=0 PROT_READ=1 PROT_WRITE=2 PROT_EXEC=4.
     * seL4 on x86_64 has no separate execute bit; PROT_EXEC implies
     * read.  PROT_WRITE without PROT_READ is unusual but mappable.
     *
     * SP1 PR 4 · note on W^X: unlike the mmap rights blocks in
     * handlers_mem.c, mprotect has never carried the OBSD- W^X
     * rejection — a PROT_WRITE|PROT_EXEC request here maps to
     * can_read=1,can_write=1 (ReadWrite caprights, executable via the
     * default no-NX VMAttributes below) for trusted AND untrusted alike.
     * That already satisfies the trusted in-OS compiler's need for
     * writable-executable memory, so no trusted bypass is added here;
     * adding an untrusted W^X rejection would CHANGE existing untrusted
     * behavior, which SP1 PR 4 explicitly must not do. */
    /* Record (or clear) the client's inaccessible ranges so orch's own writes
     * respect them · see noaccess_regions in state.h. */
    {
        uintptr_t r_end = addr + len;
        for (int i = 0; i < LUCAS_MAX_NOACCESS_REGIONS; ++i) {
            struct lucas_noaccess_region *n = &st->noaccess_regions[i];
            if (n->in_use && n->vstart < r_end && addr < n->vend)
                n->in_use = false;     /* re-protected · drop the old record */
        }
        if (prot == 0) {
            for (int i = 0; i < LUCAS_MAX_NOACCESS_REGIONS; ++i) {
                struct lucas_noaccess_region *n = &st->noaccess_regions[i];
                if (n->in_use) continue;
                n->in_use = true; n->vstart = addr; n->vend = r_end;
                break;                 /* table full → degrade to old behaviour */
            }
        }
    }

    seL4_CapRights_t rights;
    if (prot == 0) {
        /* PROT_NONE · drop all access. */
        rights = seL4_NoRights;
    } else {
        int can_read  = (prot & (LX_PROT_READ | LX_PROT_EXEC)) ? 1 : 0;
        int can_write = (prot & LX_PROT_WRITE) ? 1 : 0;
        rights = seL4_CapRights_new(0, 0, can_read, can_write);
    }

    /* Iterate page-by-page across the requested range.  addr and len are
     * now both 4 KiB-aligned · end = addr + len.  Guard the addition
     * against wrap (huge len from a buggy/hostile client). */
    if (len > (UINTPTR_MAX - addr)) return -(int64_t)LX_EINVAL;
    uintptr_t end = addr + len;

    /* PROTPRES · record what the guest asked for, so a later fork() copies the
     * protection instead of handing the child ReadWrite. Noted BEFORE the remap
     * loop on purpose: the loop is best-effort on partial failure (Linux
     * semantics · pages already remapped keep their new rights), so recording
     * afterwards would skip the whole span on any mid-range error and lose the
     * protection for the pages that DID change. */
    extern void lucas_prot_note(lucas_state_t *, uintptr_t, uintptr_t,
                                seL4_CapRights_t);
    lucas_prot_note(st, addr, end, rights);
    for (uintptr_t va = addr; va < end; va += 0x1000UL) {
        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)va);
        /* A RESERVED marker is NOT a frame.  Testing only for zero let it fall
         * past the commit branch below and be remapped as though it were one —
         * which is how mprotect on a thread-stack reservation ended up invoking
         * cap #18446744073709551615. */
        if (!lucas_is_real_frame(frame_cap)) {
            /* Wine-prep · the page may lie in a logical address-space RESERVATION
             * (a large PROT_NONE mmap · see handlers_mem.c).  mprotect-to-
             * accessible commits a frame there (reserve-then-commit pattern);
             * PROT_NONE leaves it reserved-unmapped.  commit_reserved returns 1
             * if va is in a reservation (handled), 0 otherwise → real EACCES. */
            extern int lucas_mmap_commit_reserved(lucas_state_t *, uintptr_t, uint64_t);
            if (lucas_mmap_commit_reserved(st, va, prot)) continue;
            /* Linux returns EACCES (errno 13) for unmapped pages in the
             * range.  We log once and return immediately · pages already
             * remapped are left at their new rights (matches Linux best-
             * effort semantics on partial failure). */
            printf("[mprotect] pid=%d unmapped page at 0x%lx · -EACCES\n",
                   st->synthetic_pid, (unsigned long)va);
            return -(int64_t)13;  /* -EACCES */
        }

        /* PROT_NONE SE APLICA DESMAPEANDO, no mapeando con "sin derechos".
         *
         * x86 no tiene una codificacion de PTE que diga "presente pero
         * inaccesible": la forma de hacer una pagina inaccesible es sacarle el
         * bit de presente, o sea NO MAPEARLA.  Mapear con seL4_NoRights deja la
         * pagina legible, que es lo que venia pasando — el mismo error que ya
         * estaba en el camino de mmap y que alli se arreglo igual.
         *
         * Medido: WriteTest.PartialWriteSIGSEGV escribe dos paginas de las
         * cuales la segunda esta en PROT_NONE y espera que entren 2 de 3; con
         * la pagina todavia legible entraban las 3.  Y MMapTest.MprotectProtNone
         * lee una pagina PROT_NONE y espera morir.
         *
         * El frame sigue en la contabilidad del vspace, asi que un mprotect
         * posterior que la vuelva accesible la encuentra y la vuelve a mapear. */
        if (prot == 0) {
            (void)seL4_X86_Page_Unmap(frame_cap);
            continue;
        }

        int err = seL4_X86_Page_Map(frame_cap,
                                    st->client_vspace,
                                    (seL4_Word)va,
                                    rights,
                                    seL4_X86_Default_VMAttributes);
        if (err) {
            printf("[mprotect] pid=%d Page_Map failed at 0x%lx (err=%d)\n",
                   st->synthetic_pid, (unsigned long)va, err);
            return -(int64_t)LX_EINVAL;
        }
    }
    /* El rango cambio de proteccion · que fork se entere.  Un mprotect parcial
     * PARTE la VMA en dos o tres, y eso lo maneja vma_table_set. */
    (void)vma_table_set(&st->vmas, addr, end, (int)prot);

    return 0;
}

/* rt_sigreturn: signal trampoline return.  Pops the signal frame from the
 * user stack, restores RIP/RSP/regs, and signals the fault loop to send a
 * raw reply (LUCAS_EXEC_REPLY_RAW · the same anomaly execve uses to skip
 * the rax/rip mutation in lucas_handle_one_fault). */
int64_t lucas_sys_rt_sigreturn(lucas_state_t *st,
                                uint64_t _a0, uint64_t _a1, uint64_t _a2,
                                uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_signals_rt_sigreturn(lucas_state_t *st,
                                               seL4_UserContext *regs);
    /* rt_sigreturn restores the CALLING thread's context from its own signal
     * frame; on client_tcb it would restore the main thread from a worker's
     * frame. */
    seL4_CPtr rtcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    seL4_UserContext regs;
    int err = seL4_TCB_ReadRegisters(rtcb, false, 0,
                                      sizeof(regs)/sizeof(seL4_Word), &regs);
    if (err) {
        printf("[signals] rt_sigreturn pid=%d · ReadRegisters err=%d\n",
               st->synthetic_pid, err);
        return 0;
    }
    if (lucas_signals_rt_sigreturn(st, &regs) < 0) {
        /* marco invalido: muere como en Linux; el barrido de teardown la cosecha */
        lucas_terminate_by_signal(st, 11 /* SIGSEGV */);
        return LUCAS_EXEC_REPLY_RAW;
    }
    /* Lo que la mascara restaurada desbloquea se entrega AHORA, sobre el
     * contexto recien restaurado: es lo que hace Linux al volver a modo usuario.
     * Antes esperaba a la proxima syscall.  readline lo hace visible: su handler
     * de SIGINT reinstala el de Python y hace kill(self) con SIGINT bloqueada; en
     * Linux el de Python corre al salir del handler, ANTES de que el select
     * interrumpido devuelva EINTR, y el REPL ve el KeyboardInterrupt.  Aca el
     * select volvia primero, Python no encontraba nada y seguia esperando. */
    if (st->n_pending > 0) {
        extern int lucas_signals_try_deliver(lucas_state_t *st, seL4_UserContext *regs);
        (void)lucas_signals_try_deliver(st, &regs);
    }
    /* Mirror RIP into RCX in case seL4 returns via sysret. */
    regs.rcx = regs.rip;
    regs.r11 = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-handlers_proc:883] tcb=%lu rax=0x%lx rip=0x%lx (rt_sigreturn)\n",
           (unsigned long)st->client_tcb,
           (unsigned long)regs.rax,
           (unsigned long)regs.rip);
#endif
    err = seL4_TCB_WriteRegisters(rtcb, false, 0, 18, &regs);
    if (err) {
        /* Sin el contexto restaurado el hilo sigue sobre su syscall con rax=15:
         * volveria a pedir rt_sigreturn para siempre.  Muere como en Linux. */
        printf("[signals] rt_sigreturn pid=%d · WriteRegisters err=%d · SIGSEGV\n",
               st->synthetic_pid, err);
        lucas_terminate_by_signal(st, 11 /* SIGSEGV */);
    }
    return LUCAS_EXEC_REPLY_RAW;
}

/* U3 · forward declarations · real implementations live in iomux.c. */
extern int64_t iomux_select_scan(lucas_state_t *st, int nfds,
                                  uintptr_t rfds_vaddr, uintptr_t wfds_vaddr,
                                  uintptr_t efds_vaddr);
extern int64_t iomux_poll_scan  (lucas_state_t *st, uintptr_t fds_vaddr,
                                  unsigned int nfds);
extern int     iomux_poll_is_stdin_block(lucas_state_t *st, uintptr_t fds_vaddr,
                                          unsigned int nfds);
extern int     iomux_poll_has_pipe_read_block(lucas_state_t *st,
                                          uintptr_t fds_vaddr, unsigned int nfds);
/* apt arc · park a blocking poll on a not-ready pipe-read fd · iomux.c. */
extern int64_t lucas_poll_pipe_park(lucas_state_t *st, uintptr_t fds_vaddr,
                                    unsigned int nfds);
extern int64_t lucas_console_poll_park(lucas_state_t *st, uint64_t fds_vaddr,
                                       uint32_t nfds);

/* When a process has a live egress TCP connection, PUMP the real network a
 * bounded amount before an immediate select/poll scan.  select/poll otherwise
 * never drives sotnet_poll, so a select-driven egress client (python's ssl
 * socket with a timeout sets the fd non-blocking + select-waits for the next
 * record / FIN) would spin its own timeout without the arriving bytes ever
 * being processed → TimeoutError mid-download.  Gated to egress conns so
 * interactive/non-network poll-parkers (the busybox shell) are untouched.
 *
 * STARVATION BOUND (qa-fix · CPU-starvation DoS):  this loop runs INSIDE the
 * single-threaded orch fault handler — while it spins, NO other sotbox is
 * served.  It used to spin a FIXED 6'000'000 iterations regardless of the
 * caller's timeout; a guest that connects an egress socket to a peer that
 * ACCEPTS-BUT-NEVER-SENDS, then read-polls it, drove the ENTIRE count every
 * poll call (re-entrant per call), freezing the whole VM (cf. main.c:793).
 * The fix bounds each pump call by a WALL-CLOCK deadline (TSC, no VM-exit):
 *   budget_ns == 0          → indefinite-wait caller → LUCAS_EGRESS_PUMP_CAP_NS
 *                             safety cap (see below).
 *   0 < budget_ns           → caller's own poll/select timeout, clamped to the
 *                             cap so a huge timeout can't monopolize the orch.
 * The cap (50 ms) is comparable-order to, but ~an order of magnitude under,
 * what the old 6M spin cost (it visibly froze the VM ⇒ »100s of ms): it is
 * (a) long enough for hundreds of paced host-CPU yields so QEMU's iothread
 *     DMAs inbound bytes and a typical record round-trip lands within one pump
 *     (and a slower RTT lands across the caller's repeated re-polls — python's
 *     _ssl / curl / apt all loop on their own timeout), preserving downloads;
 * (b) short enough that an accept-but-silent peer adds at most ~50 ms of orch
 *     latency per poll call to other boxes (instead of unbounded), and the
 *     orch interleaves every other box's faults between the attacker's polls.
 * The early-return-on-readable and the load-bearing paced DebugPutChar yield
 * are preserved verbatim. */
#define LUCAS_EGRESS_PUMP_CAP_NS  50000000ULL  /* 50 ms · indefinite-wait safety cap */
#define LUCAS_EGRESS_PUMP_MIN_NS   1000000ULL  /* 1 ms  · non-blocking "pump minimally" */
static void lucas_egress_poll_pump(lucas_state_t *st, uint64_t budget_ns) {
    int tcpfd[LUCAS_MAX_FDS], ntcp = 0;
    int uxfd[LUCAS_MAX_FDS],  nux  = 0;
    int lwfd[LUCAS_MAX_FDS],  nlw  = 0;
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind != LUCAS_FD_SOCKET) continue;
        if (st->fds[i].lwip_sess != NULL)   lwfd[nlw++]   = i;   /* lwIP-egress fd */
        else if (st->fds[i].tcp_conn)       tcpfd[ntcp++] = i;
        /* connected-UDP egress (glibc's resolver UDP:53 socket) pays the pump TOO,
         * so the inbound DNS answer gets pumped (lucas_inet_poll_readable reports a
         * DGRAM fd readable on a queued answer · BG2). */
        /* El canal va ANTES que el par conectado: un cliente de loopback TCP tiene
         * connect_peer = 127.0.0.1 pero sus datos estan en el ring del canal, y
         * clasificado como egress cada poll sin datos giraba hasta 50 ms con
         * orch entero detenido. */
        else if (st->fds[i].unix_chan_idx1) uxfd[nux++]   = i;
        else if (st->fds[i].connect_peer_ip_be != 0) tcpfd[ntcp++] = i;
    }
    if (ntcp == 0 && nlw == 0) return;   /* gate: an egress socket pays the pump */
    extern int  sotnet_poll(void);
    extern void virtio_net_rx_kick(void);
    extern void tcp_timer_tick(void);
    extern int  lucas_inet_poll_readable(const lucas_state_t *st, int fd);
    extern int  lucas_unix_poll_readable(const lucas_state_t *st, int fd);
    extern void orch_lwip_egress_pump_once(void *handle);
    /* BLOCK (pump the wire) until SOMETHING the caller could be select()ing on is
     * readable — an egress socket got data / FIN'd, OR a socketpair end is ready.
     * select otherwise returns 0 IMMEDIATELY, which python's _ssl reads as "the
     * timeout elapsed" → TimeoutError on a download's final record.  We ALSO bail
     * the moment a socketpair is readable so the openssl s_client relay (which
     * select()s on BOTH its TLS socket AND its stdin socketpair) is never starved
     * of stdin while we wait on the wire. */
    /* Bound by a wall-clock deadline rather than a fixed spin count.  budget_ns
     * is the caller's poll/select timeout (0 ⇒ indefinite ⇒ the safety cap);
     * clamp so no single pump call can monopolize the orch for more than the
     * cap.  TSC ticks computed once; the periodic in-loop rdtsc has no VM-exit. */
    uint64_t boot_tsc = 0, tsc_per_sec = 0;
    lucas_clock_params(&boot_tsc, &tsc_per_sec);
    if (budget_ns == 0 || budget_ns > LUCAS_EGRESS_PUMP_CAP_NS)
        budget_ns = LUCAS_EGRESS_PUMP_CAP_NS;     /* indefinite / over-cap → cap */
    uint64_t budget_tsc = (budget_ns / 1000000000ULL) * tsc_per_sec
                        + ((budget_ns % 1000000000ULL) * tsc_per_sec) / 1000000000ULL;
    uint64_t deadline = lucas_clock_now_tsc() + budget_tsc;
    for (long i = 0; ; ++i) {
        for (int k = 0; k < nux;  ++k)
            if (lucas_unix_poll_readable(st, uxfd[k])) return;
        for (int k = 0; k < ntcp; ++k)
            if (lucas_inet_poll_readable(st, tcpfd[k])) return;
        /* lwIP egress: drive its OWN stack (raw_poll · flush queued GET + RX), then
         * the cheap readable check — return the moment the response lands. */
        for (int k = 0; k < nlw; ++k) {
            orch_lwip_egress_pump_once(st->fds[lwfd[k]].lwip_sess);
            if (lucas_inet_poll_readable(st, lwfd[k])) return;
        }
        (void)sotnet_poll();
        virtio_net_rx_kick();
        if ((i & 0xFF) == 0) tcp_timer_tick();
        /* KVM host-CPU YIELD · the load-bearing one (demo-ssh-watch): under
         * -enable-kvm a tight guest spin never yields the host CPU, so QEMU's
         * iothread never DMAs the SLIRP-received inbound (DNS answer / HTTP body)
         * into the virtio RX ring.  rx_kick / rdtsc spins do NOT help (BQL).  A
         * paced UART write (seL4_DebugPutChar → VM-exit → serial chardev) is the
         * ONLY thing that yields host-CPU so the iothread runs.  Paced so it does
         * not flood; the loop exits the instant the answer lands. */
        if ((i & 0x3FF) == 0) seL4_DebugPutChar('.');
        /* Starvation bound: stop once the wall-clock budget is spent.  Checked
         * on the tcp_timer_tick cadence (every 256 iters) so the overshoot is a
         * few µs — negligible vs the ms-scale budget — while keeping rdtsc out
         * of the very hottest path. */
        if ((i & 0xFF) == 0 && lucas_clock_now_tsc() >= deadline) return;
    }
}

/* Derive the egress-pump budget (ns) from a poll/select caller timeout pointer.
 * vaddr==0 ⇒ NULL timeout ⇒ indefinite wait ⇒ 0 (the pump uses its safety cap).
 * subsec_mul converts the struct's second field to ns: 1000 for select's
 * timeval.tv_usec, 1 for the timespec.tv_nsec of pselect6/ppoll.  An all-zero
 * {0,0} timeout is a non-blocking caller ⇒ pump MINIMALLY (don't spin a full
 * cap for a timeout=0 poll), but still one short DMA window so already-arrived
 * bytes are processed.  A finite timeout is honoured (clamped to the cap inside
 * the pump). */
static uint64_t egress_pump_budget_ns(lucas_state_t *st, uint64_t tv_vaddr,
                                      uint64_t subsec_mul) {
    if (tv_vaddr == 0) return 0;   /* NULL · indefinite · pump uses the cap */
    struct { int64_t sec; int64_t subsec; } tv = { 0, 0 };
    if (lucas_copy_from_client(st, (uintptr_t)tv_vaddr, &tv, sizeof(tv)) != 0)
        return 0;                  /* copy failed · be safe, fall back to the cap */
    if (tv.sec <= 0 && tv.subsec <= 0) return LUCAS_EGRESS_PUMP_MIN_NS; /* non-blocking */
    return (uint64_t)tv.sec * 1000000000ULL + (uint64_t)tv.subsec * subsec_mul;
}

/* select: walk the fd_set bitmaps via iomux.c · timeout is honoured as
 * "return immediately with whatever's ready right now" (no real timer). */
/* fd0 set in the select read-set? Read BEFORE iomux_select_scan overwrites it. */
static int sel_fd0_requested(lucas_state_t *st, uint64_t rfds) {
    if (rfds == 0) return 0;
    uint8_t b0 = 0;
    if (lucas_copy_from_client(st, (uintptr_t)rfds, &b0, 1) != 0) return 0;
    return (b0 & 1u) != 0;   /* fd0 == bit 0 of byte 0 */
}

/* A blocking (NULL-timeout) select/pselect whose read-set waits on the interactive
 * console fd0 must PARK like poll(stdin,-1) — GNU bash's readline blocks here.
 * Returns the park sentinel (propagate) or the immediate scan result. */
extern int iomux_select_has_pipe_read_block(lucas_state_t *st, int nfds,
                                            uintptr_t rfds_vaddr,
                                            uintptr_t wfds_vaddr,
                                            uintptr_t efds_vaddr);
extern int64_t lucas_select_pipe_park(lucas_state_t *st, int nfds,
                                      uintptr_t rfds_vaddr, uintptr_t wfds_vaddr,
                                      uintptr_t efds_vaddr,
                                      const uint64_t *rfds_orig);

/* Does the select WRITE-set request an egress socket?  Then the client is waiting
 * to WRITE (e.g. apt's WaitFd(POLLOUT) after connect→EINPROGRESS, to send the GET)
 * — a connected egress socket is writable NOW, so we must NOT run the read-wait
 * pump (which would block for data the client hasn't requested → deadlock). */
static int select_egress_write_interest(lucas_state_t *st, uint64_t nfds, uint64_t wfds) {
    if (wfds == 0) return 0;
    unsigned rn = (unsigned)nfds; if (rn > LUCAS_MAX_FDS) rn = LUCAS_MAX_FDS;
    uint64_t bits[(LUCAS_MAX_FDS + 63) / 64] = {0};
    size_t rb = (size_t)((rn + 63) / 64) * sizeof(uint64_t);
    if (rb > sizeof(bits)) rb = sizeof(bits);
    if (lucas_copy_from_client(st, (uintptr_t)wfds, bits, rb) != 0) return 0;
    for (unsigned fd = 0; fd < rn; ++fd) {
        if (!(bits[fd / 64] & (1ULL << (fd % 64)))) continue;
        if (st->fds[fd].kind != LUCAS_FD_SOCKET) continue;
        if (st->fds[fd].lwip_sess || st->fds[fd].tcp_conn || st->fds[fd].connect_peer_ip_be)
            return 1;
    }
    return 0;
}

static int64_t console_select(lucas_state_t *st, uint64_t nfds, uint64_t rfds,
                              uint64_t wfds, uint64_t efds, uint64_t timeout_vaddr,
                              uint64_t tv_subsec_mul) {
    if (!select_egress_write_interest(st, nfds, wfds))
        lucas_egress_poll_pump(st,
            egress_pump_budget_ns(st, timeout_vaddr, tv_subsec_mul));
    extern int64_t lucas_console_select_park(lucas_state_t *, uint32_t,
                                             uint64_t, uint64_t, uint64_t);
    int fd0req = (timeout_vaddr == 0 && st->console_interactive)
                     ? sel_fd0_requested(st, rfds) : 0;

    /* apt arc · capture the pipe-read-park eligibility from the ORIGINAL fd-sets
     * BEFORE iomux_select_scan runs — the scan OVERWRITES the client's rfds/wfds
     * with the (mostly-zero) result bitmaps, so checking after it always reports
     * "no read interest".  A blocking (p)select whose sole readable interest is
     * a not-ready pipe-read fd must PARK (cooperative-yield fix): apt's
     * pkgAcquire pselect6()s its forked http method's stdout pipe for the
     * `100 Capabilities` handshake; an immediate-0 return never yielded the
     * fault loop → the method child was never scheduled to execve+write → apt
     * SIGINT'd it.  pipe.c wakes the parked select on data OR HUP (a forked
     * method always writes or closes).  {0,0} timeout = non-blocking → no park. */
    int sel_blocking = 1;
    uint64_t sel_timeout_ns = 0;    /* 0 = sin plazo (NULL) */
    if (timeout_vaddr != 0) {
        struct { int64_t tv_sec; int64_t tv_nsec; } tv = { 0, 0 };
        if (lucas_copy_from_client(st, (uintptr_t)timeout_vaddr, &tv, sizeof(tv)) == 0) {
            if (tv.tv_sec == 0 && tv.tv_nsec == 0)
                sel_blocking = 0;   /* {0,0} · non-blocking select · must return now */
            else if (tv.tv_sec >= 0 && tv.tv_nsec >= 0)
                sel_timeout_ns = (uint64_t)tv.tv_sec * 1000000000ULL + (uint64_t)tv.tv_nsec * tv_subsec_mul;
        }
    }
    int pipe_block = sel_blocking &&
        iomux_select_has_pipe_read_block(st, (int)nfds, (uintptr_t)rfds,
                                         (uintptr_t)wfds, (uintptr_t)efds);

    /* Snapshot the ORIGINAL read-set before the destructive scan, so a pipe
     * park can restore it on each wake re-scan (the scan zeroes non-ready bits
     * in the client's rfds). */
    uint64_t rfds_orig[(LUCAS_MAX_FDS + 63) / 64] = {0};
    if (pipe_block && rfds) {
        unsigned rn = (unsigned)nfds; if (rn > LUCAS_MAX_FDS) rn = LUCAS_MAX_FDS;
        size_t rb = (size_t)((rn + 63) / 64) * sizeof(uint64_t);
        if (rb > sizeof(rfds_orig)) rb = sizeof(rfds_orig);
        if (lucas_copy_from_client(st, (uintptr_t)rfds, rfds_orig, rb) != 0)
            pipe_block = 0;   /* copy failed · don't park (safe immediate scan) */
    }

    int64_t r = iomux_select_scan(st, (int)nfds, (uintptr_t)rfds,
                                   (uintptr_t)wfds, (uintptr_t)efds);
    if (r != 0) return r;   /* something ready, or a copy error */

    if (pipe_block) {
        int64_t pk = lucas_select_pipe_park(st, (int)nfds, (uintptr_t)rfds,
                                            (uintptr_t)wfds, (uintptr_t)efds,
                                            rfds_orig);
        if (pk == LUCAS_WAIT4_DEFERRED) {
            if (sel_timeout_ns) lucas_park_set_deadline(st, LUCAS_PARK_SELECT, park_deadline_kept_or(st, LUCAS_PARK_SELECT, lucas_mono_ms_from_now(sel_timeout_ns)));
            return pk;
        }
        /* park unavailable → fall through to the immediate scan result. */
    }
    if (fd0req) {
        int64_t pk = lucas_console_select_park(st, (uint32_t)nfds, rfds, wfds, efds);
        if (pk == LUCAS_WAIT4_DEFERRED) return pk;
    }
    return r;
}

int64_t lucas_sys_select(lucas_state_t *st,
                          uint64_t nfds, uint64_t rfds, uint64_t wfds,
                          uint64_t efds, uint64_t timeout, uint64_t _a5) {
    (void)_a5;
    /* select's timeout is a struct timeval · second field is microseconds. */
    return console_select(st, nfds, rfds, wfds, efds, timeout, 1000ULL);
}

/* poll: walk the struct-pollfd array via iomux.c.
 *
 * Task 5 · busybox's interactive ash blocks in poll(stdin, -1).  An immediate
 * scan returns 0 (nothing ready) → busybox busy-loops, pinning the CPU.  When
 * the scan finds nothing ready, the timeout is infinite (<0), and the only
 * readable interest is stdin, PARK the caller on the console (reuses the
 * read-park machinery) so it sleeps until the operator types — the idle pump
 * (lucas_console_resume_parked) re-scans on UART data and wakes with the
 * ready-count.  Finite/zero timeouts and non-stdin polls keep the existing
 * immediate-scan behaviour. */
int64_t lucas_sys_poll(lucas_state_t *st,
                       uint64_t fds, uint64_t nfds, uint64_t timeout,
                       uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    /* Scan FIRST (cheap, non-pumping): a POLLOUT-only poll on a connected egress
     * socket is writable NOW and returns here — without the read-wait pump (which
     * would otherwise block waiting for data the client hasn't requested yet, e.g.
     * curl/apt's poll(POLLOUT) to send the GET → deadlock). */
    int64_t scanned = iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
    if (scanned != 0) return scanned;   /* something ready, or a copy error */
    /* Nothing ready → the client is waiting to READ; drive the wire until readable.
     * Bound the pump by poll()'s own timeout (int ms): <0 ⇒ indefinite ⇒ safety
     * cap; ==0 ⇒ non-blocking ⇒ pump minimally; >0 ⇒ that many ms (capped). */
    {
        int tmo_ms = (int)timeout;
        uint64_t budget = (tmo_ms < 0)  ? 0
                        : (tmo_ms == 0) ? LUCAS_EGRESS_PUMP_MIN_NS
                                        : (uint64_t)tmo_ms * 1000000ULL;
        lucas_egress_poll_pump(st, budget);
    }
    scanned = iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
    if (scanned != 0) return scanned;

    /* apt arc · a BLOCKING poll() whose sole readable interest is a not-ready
     * pipe-read fd parks here (cooperative-yield fix): the immediate-0 return
     * never yielded the fault loop, so a forked method child (apt's http) was
     * never scheduled to exec+write its handshake.  Park the poller on the
     * pipe-read fd; pipe.c wakes it on data OR HUP — a forked method ALWAYS
     * writes the handshake or closes its end, so the wake is guaranteed and no
     * timer is needed (timeout==0 is non-blocking → must return immediately).
     * Preferred over the stdin-park (apt's case has only the pipe).  NARROW:
     * iomux_poll_has_pipe_read_block requires EVERY POLLIN fd to be a pipe. */
    if (timeout != 0 &&
        iomux_poll_has_pipe_read_block(st, (uintptr_t)fds, (unsigned int)nfds)) {
        int64_t pk = lucas_poll_pipe_park(st, (uintptr_t)fds, (unsigned int)nfds);
        if (pk == LUCAS_WAIT4_DEFERRED) {
            /* timeout finito → el park tiene plazo y vuelve con 0 al vencer (antes
             * un poll(…, 100) sin evento se quedaba parkeado para siempre). */
            if ((int)timeout > 0) lucas_park_set_deadline(st, LUCAS_PARK_POLL, park_deadline_kept_or(st, LUCAS_PARK_POLL, lucas_mono_ms_from_now((uint64_t)(int)timeout * 1000000ULL)));
            return pk;
        }
        /* park unavailable (cap-alloc/SaveCaller failed) → fall through. */
    }
    if ((int)timeout < 0 &&
        iomux_poll_is_stdin_block(st, (uintptr_t)fds, (unsigned int)nfds)) {
        int64_t pk = lucas_console_poll_park(st, fds, (uint32_t)nfds);
        if (pk == LUCAS_WAIT4_DEFERRED) return pk;
        /* park unavailable (cap-alloc/SaveCaller failed) → fall through to the
         * immediate-scan result (0) rather than hang. */
    }
    return scanned;   /* 0 · immediate-timeout / non-stdin / non-blocking */
}

/* pselect6: signal-safe select · we ignore the sigmask (U1 owns signals). */
int64_t lucas_sys_pselect6(lucas_state_t *st,
                            uint64_t nfds, uint64_t rfds, uint64_t wfds,
                            uint64_t efds, uint64_t timeout, uint64_t sigmask) {
    (void)sigmask;
    /* pselect6's timeout is a struct timespec · second field is nanoseconds. */
    return console_select(st, nfds, rfds, wfds, efds, timeout, 1ULL);
}

/* ppoll: signal-safe poll · sigmask ignored (U1 owns signals).
 *
 * apt arc · apt's pkgAcquire uses ppoll() (NOT poll()) to wait on its forked
 * http method's stdout pipe for the `100 Capabilities` handshake.  Same fix as
 * lucas_sys_poll: park a BLOCKING ppoll whose sole readable interest is a
 * not-ready pipe-read fd, woken from pipe.c on data-or-HUP.  ppoll's `timeout`
 * is a `struct timespec *` (vaddr): NULL(0) = infinite; non-NULL = finite (we
 * still park — the pipe wake is prompt and guaranteed for a forked method).  An
 * explicit zero timespec {0,0} = non-blocking → must NOT park. */
int64_t lucas_sys_ppoll(lucas_state_t *st,
                        uint64_t fds, uint64_t nfds, uint64_t timeout,
                        uint64_t sigmask, uint64_t sigsetsize, uint64_t _a5) {
    (void)sigmask; (void)sigsetsize; (void)_a5;
    /* Scan FIRST (cheap) — a POLLOUT-only egress poll returns here without the
     * read-wait pump (see lucas_sys_poll). */
    int64_t scanned = iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
    if (scanned != 0) return scanned;   /* something ready, or a copy error */
    /* ppoll's timeout is a struct timespec* (nsec second-field): NULL ⇒ indefinite
     * ⇒ safety cap; {0,0} ⇒ non-blocking ⇒ minimal; else that interval (capped). */
    lucas_egress_poll_pump(st, egress_pump_budget_ns(st, timeout, 1ULL));
    scanned = iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
    if (scanned != 0) return scanned;

    /* Determine if this ppoll blocks: NULL timeout = infinite; a non-NULL
     * timespec is non-blocking ONLY if it is exactly {0,0}. */
    int blocking = 1;
    if (timeout != 0) {
        struct { int64_t tv_sec; int64_t tv_nsec; } ts = { 0, 0 };
        if (lucas_copy_from_client(st, (uintptr_t)timeout, &ts, sizeof(ts)) == 0 &&
            ts.tv_sec == 0 && ts.tv_nsec == 0) {
            blocking = 0;   /* {0,0} · non-blocking poll · must return now */
        }
    }
    if (blocking &&
        iomux_poll_has_pipe_read_block(st, (uintptr_t)fds, (unsigned int)nfds)) {
        int64_t pk = lucas_poll_pipe_park(st, (uintptr_t)fds, (unsigned int)nfds);
        if (pk == LUCAS_WAIT4_DEFERRED) {
            if (timeout != 0) {
                struct { int64_t tv_sec; int64_t tv_nsec; } ts = { 0, 0 };
                if (lucas_copy_from_client(st, (uintptr_t)timeout, &ts, sizeof(ts)) == 0 && ts.tv_sec >= 0)
                    lucas_park_set_deadline(st, LUCAS_PARK_POLL, park_deadline_kept_or(st, LUCAS_PARK_POLL,
                        lucas_mono_ms_from_now((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec)));
            }
            return pk;
        }
        /* park unavailable → fall through to the immediate-scan result. */
    }
    return scanned;
}
