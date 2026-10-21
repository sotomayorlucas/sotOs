/* lucAs · control de trabajos, entrega asincrona de señales y CPU consumida · con el modelo de Linux
 *
 * Tres limites que el codigo declaraba y que este archivo cierra:
 *
 *   1. SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU PARAN la caja: TODOS sus hilos suspendidos en el kernel (TCB_SUSPEND) y sus
 *      esperas canceladas; SIGCONT los reanuda.  El padre lo ve como en Linux: wait4/waitid con WUNTRACED/WCONTINUED
 *      (0x7f | sig<<8 y 0xffff), SIGCHLD con CLD_STOPPED/CLD_CONTINUED, y una 'T' en /proc.  Vale igual para una caja
 *      NT (daVE): sus parks viven en dave_box.c y se cancelan por dave_box_cancel_parks.
 *
 *      Como funciona la parada de un hilo que estaba BLOQUEADO en una syscall (parkeado): seL4, al suspender un hilo
 *      que espera a su fault handler, cancela esa espera y deja FaultIP SOBRE la instruccion syscall; al reanudarlo, la
 *      reejecuta (con una trampa en la vuelta: ver tcb_resume).  Asi que parar = suspender y tirar las reply caps que
 *      esos parks guardaban (ya no contestan a nadie: un Send sobre ellas daria EPIPE).  Es la semantica de ERESTARTSYS,
 *      con los tres matices de Linux:
 *        · nanosleep y poll/select con timeout RETOMAN el plazo que tenian (restart_block en Linux): la cancelacion
 *          guarda (hilo, rip, plazo) en stop_restart[] y la syscall reejecutada lo toma en vez de calcular uno nuevo;
 *        · epoll_wait vuelve con EINTR (Linux no lo reinicia nunca, tampoco tras un SIGSTOP/SIGCONT);
 *        · el hilo que pide pararse a si mismo (kill(getpid(), SIGSTOP)) recibe antes su retorno (rax=0, rip+2)
 *          para no reejecutar el kill al continuar.
 *
 *   2. Un proceso en un bucle de usuario SIN syscalls recibe señales: si el destino no esta parkeado ni es la caja
 *      cuya falta se esta sirviendo, se lo suspende, se le escribe el frame de señal sobre sus registros y se lo
 *      reanuda en el handler (lucas_signals_deliver_async).  Si al suspenderlo el rip quedo SOBRE una instruccion
 *      `syscall` -- estaba bloqueado en una falta que el orquestador aun no habia recibido, o estaba por ejecutarla --
 *      NO se le arma el frame: se lo reanuda tal cual, la syscall corre (o vuelve a llegar) y la señal se entrega a su
 *      retorno; si la syscall parkea con la señal ya pendiente, el fault loop interrumpe ese park al momento, con
 *      EINTR o reinicio segun SA_RESTART.  Es exactamente el orden de Linux (la syscall primero, la señal al salir).
 *
 *      Supuesto que lo hace correcto: la caja corre en UN vCPU junto al orquestador; cuando este codigo corre, ningun
 *      hilo invitado esta ejecutando, asi que el frame que ReadRegisters devuelve es el real.  threading.c ya se apoya en
 *      lo mismo ("lucas is single-vCPU").
 *
 *   3. La caja no media CPU consumida: times() y getrusage() daban cero, clock_gettime(CLOCK_PROCESS_CPUTIME_ID) daba
 *      el monotonico desde el arranque (dos respuestas incoherentes para la misma pregunta) y timer_create sobre un
 *      reloj de CPU era EINVAL.  Ahora se suma el tiempo que la caja pasa corriendo en usuario: desde que el fault loop
 *      contesta una falta (o despierta un park) hasta la falta siguiente.  Es una aproximacion dicha: no separa usuario
 *      de sistema, y en un vCPU compartido cuenta como CPU el tiempo en que el orquestador atendia a otra caja. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <vka/vka.h>
#include <vka/capops.h>
#include <lucas/syscalls.h>
#include <orch/sotbox.h>
#include <orch/cap_invariants.h>

#define LX_SIGCONT_   18
#define LX_SIGSTOP_   19
#define LX_SIGCHLD_   17
#define CLD_STOPPED_   5
#define CLD_CONTINUED_ 6
#define LX_WUNTRACED_  2
#define LX_WCONTINUED_ 8
#define LUCAS_FUTEX_WAITERS_MAX (int)(sizeof(((lucas_state_t *)0)->futex_waiters) / sizeof(((lucas_state_t *)0)->futex_waiters[0]))

int  lucas_signals_try_deliver(lucas_state_t *st, seL4_UserContext *regs);
int  lucas_signals_any_deliverable(lucas_state_t *st);
void lucas_signals_queue_with(lucas_state_t *st, int sig, int code, int pid, int uid, int status, int overrun, uint64_t value);
void lucas_signals_wake_parked(lucas_state_t *st, int sig);
int  lucas_waitid_write_info(lucas_state_t *st, uint64_t infop, int pid, int wstatus);
int  lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int  lucas_copy_from_client(lucas_state_t *st, uintptr_t src, void *dst, size_t n);
extern uint32_t sotbox_pid_display_for(lucas_state_t *st);
extern void dave_box_cancel_parks(lucas_state_t *st);          /* orch/dave_box.c */

/* Borrar la cap que hay en un cslot del vspace de orch, y devolver el cslot. */
static void gm_cap_delete(lucas_state_t *st, seL4_CPtr cap)
{
    cspacepath_t p;
    vka_cspace_make_path(st->vka, cap, &p);
    (void)seL4_CNode_Delete(p.root, p.capPtr, p.capDepth);
}
static void gm_slot_free(lucas_state_t *st, seL4_CPtr cap) { vka_cspace_free(st->vka, cap); }

/* === la caja cuya falta se esta sirviendo ================================
 * La entrega asincrona NO puede tocar el hilo que el fault loop tiene a medio
 * servir: al terminar le escribe los registros, y pisaria el frame de señal. */
static lucas_state_t *g_in_fault;
void lucas_fault_begin(lucas_state_t *st) { g_in_fault = st; }
void lucas_fault_end(void)                { g_in_fault = NULL; }
lucas_state_t *lucas_fault_current(void)  { return g_in_fault; }

/* === CPU consumida ======================================================= */
static int64_t mono_ns(void) { int64_t s = 0, n = 0; lucas_now_monotonic(&s, &n); return s * 1000000000LL + n; }

/* Entrada de una falta: el tramo que corria se cierra. */
void lucas_cpu_account_enter(lucas_state_t *st)
{
    if (!st || st->run_since_ns == 0) return;
    int64_t now = mono_ns();
    if (now > st->run_since_ns) st->cpu_ns += now - st->run_since_ns;
    st->run_since_ns = 0;
}

/* La caja vuelve a correr en usuario (respuesta a una falta, o despertar). */
void lucas_cpu_mark_running(lucas_state_t *st)
{
    if (!st || st->exited) return;
    st->run_since_ns = mono_ns();
}

int64_t lucas_cpu_ns(const lucas_state_t *st)
{
    if (!st) return 0;
    int64_t v = st->cpu_ns;
    if (st->run_since_ns) { int64_t now = mono_ns(); if (now > st->run_since_ns) v += now - st->run_since_ns; }
    return v;
}

/* Usuario y sistema por separado, para /proc/<pid>/stat y wait4(…, rusage).  Este arbol tiene UNA cuenta por caja
 * (arriba): va toda como usuario y el sistema es cero, que es lo que state.h declara. */
int64_t lucas_cpu_user_ns(const lucas_state_t *st) { return lucas_cpu_ns(st); }
int64_t lucas_cpu_sys_ns(const lucas_state_t *st)  { (void)st; return 0; }

/* Un hijo termina: lo suyo (y lo de sus hijos) pasa al padre · getrusage(RUSAGE_CHILDREN), tms_cutime, y el rusage
 * que el wait4 del padre va a escribir (last_child_*). */
void lucas_cpu_child_reaped(lucas_state_t *parent, lucas_state_t *child)
{
    if (!parent || !child) return;
    lucas_cpu_account_enter(child);
    parent->last_child_user_ns = child->cpu_ns + child->cpu_children_ns;
    parent->last_child_sys_ns  = 0;
    parent->cpu_children_ns   += parent->last_child_user_ns;
}

/* wait4(…, rusage): el struct rusage (18 longs) del hijo que se acaba de cosechar · ru_utime, ru_stime, el resto 0. */
void lucas_wait_write_rusage(lucas_state_t *parent, uint64_t vaddr)
{
    if (!parent || !vaddr) return;
    int64_t ru[18]; memset(ru, 0, sizeof(ru));
    ru[0] = parent->last_child_user_ns / 1000000000LL; ru[1] = (parent->last_child_user_ns % 1000000000LL) / 1000;
    ru[2] = parent->last_child_sys_ns  / 1000000000LL; ru[3] = (parent->last_child_sys_ns  % 1000000000LL) / 1000;
    (void)lucas_copy_to_client(parent, (uintptr_t)vaddr, ru, sizeof(ru));
}

/* La conexion SSH de la sesion `cow_session` se cerro (el cliente se fue, o el techo de inactividad la reseteo):
 * como un hangup del terminal en Linux, SIGHUP a todas las cajas de esa sesion.  Sin esto el shell y lo que
 * tuviera colgado (un `find /` eterno, un `wait`) se quedaban VIVOS y ocupando ranuras hasta agotar las 8:
 * medido, el tercer visitante recibia "spawn failed" y la conexion se cerraba sin shell. */
void lucas_session_hangup(uint32_t cow_session)
{
    extern void lucas_proc_terminate_by_signal(lucas_state_t *, int);
    if (cow_session == 0) return;
    int n = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st || st->exited || st->cow_session != cow_session) continue;
        uint64_t h = st->signal_handlers[1 - 1];                      /* SIGHUP */
        if (h == 1 /*IGN*/) continue;
        if (h != 0) { lucas_signals_queue_with(st, 1, 0, 0, 0, 0, 0, 0); lucas_signals_wake_parked(st, 1); }
        else lucas_proc_terminate_by_signal(st, 1);
        n++;
    }
    if (n) printf("[jobctl] sesion %u · conexion cerrada · SIGHUP a %d caja(s)\n", cow_session, n);
}

/* === plazos que una parada interrumpio y la syscall reejecutada retoma ===== */

/* Guarda el plazo del hilo `tcb` (cuya espera se acaba de cancelar: su rip esta sobre la syscall). */
static void stop_restart_put(lucas_state_t *st, seL4_CPtr tcb, uint64_t deadline_ms, uint8_t kind)
{
    if (!tcb || !deadline_ms) return;
    seL4_UserContext regs;
    if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) != 0) return;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i) {
        if (st->stop_restart[i].tcb && st->stop_restart[i].tcb != tcb) continue;
        st->stop_restart[i].tcb = tcb; st->stop_restart[i].rip = regs.rip;
        st->stop_restart[i].deadline_ms = deadline_ms; st->stop_restart[i].kind = kind;
        return;
    }
}

/* La syscall `kind` del hilo que esta faltando (cur_fault_tcb/cur_fault_rip) vuelve a parkear: si es la que la
 * parada interrumpio, devuelve el plazo que tenia (y lo consume); 0 si no hay nada que retomar.  Una entrada del
 * mismo hilo con otro rip es de una syscall que ya no existe: se tira. */
uint64_t lucas_stop_restart_take(lucas_state_t *st, uint8_t kind)
{
    seL4_CPtr tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i) {
        if (st->stop_restart[i].tcb != tcb) continue;
        uint64_t dl = (st->stop_restart[i].rip == st->cur_fault_rip && st->stop_restart[i].kind == kind)
                    ? st->stop_restart[i].deadline_ms : 0;
        if (dl) printf("[jobctl] pid=%d · la syscall reejecutada tras la parada retoma su plazo (kind=%d)\n", st->synthetic_pid, kind);
        memset(&st->stop_restart[i], 0, sizeof(st->stop_restart[i]));
        return dl;
    }
    return 0;
}

/* === el padre se entera de una parada / continuacion ====================== */

/* Despierta el wait4/waitid parkeado de `parent` con (display, wstatus): la
 * gemela de sotbox_try_wakeup_waiter_x para un hecho que no es una salida. */
static int wait_park_deliver(lucas_state_t *parent, int display, int wstatus)
{
    int idx = lucas_park_find(parent, LUCAS_PARK_CHILD);
    if (idx < 0) return 0;
    if (parent->waiting_status_vaddr)
        (void)lucas_copy_to_client(parent, parent->waiting_status_vaddr, &wstatus, sizeof(wstatus));
    if (parent->waiting_waitid && parent->waiting_infop_vaddr)
        (void)lucas_waitid_write_info(parent, parent->waiting_infop_vaddr, display, wstatus);
    seL4_CPtr tcb = parent->parks[idx].tcb ? parent->parks[idx].tcb
                  : (parent->waiting_parked_tcb ? parent->waiting_parked_tcb : parent->client_tcb);
    seL4_UserContext regs;
    if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
        regs.rax  = parent->waiting_waitid ? 0 : (uint64_t)display;
        regs.rip += 2;
        regs.rcx  = regs.rip;
        regs.r11  = regs.rflags;
        seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
    }
    if (!lucas_park_wake(parent, LUCAS_PARK_CHILD)) return 0;
    parent->waiting_for_pid = 0; parent->waiting_status_vaddr = 0;
    parent->waiting_infop_vaddr = 0; parent->waiting_waitid = 0; parent->waiting_parked_tcb = 0;
    parent->waiting_options = 0;
    sotbox_set_state(parent, SOTBOX_STATE_RUNNING);
    return 1;
}

/* ¿El wait4 parkeado de `parent` aceptaria este hecho de `child`? */
static int wait_park_accepts(const lucas_state_t *parent, const lucas_state_t *child, int option_bit)
{
    if (!(parent->waiting_options & option_bit)) return 0;
    if (parent->waiting_for_pid == -1) return 1;
    return parent->waiting_for_pid == (int)child->proc_id;
}

static void notify_parent(lucas_state_t *child, int stopped)
{
    lucas_state_t *parent = (child->parent_slot >= 0) ? sotbox_get_slot(child->parent_slot) : NULL;
    if (!parent || parent->exited) return;
    const int display = (int)sotbox_pid_display_for(child);
    const int wstatus = stopped ? (0x7f | (child->stopped_sig << 8)) : 0xffff;
    /* 1. un wait4(WUNTRACED/WCONTINUED) parkeado se lleva el hecho */
    if (wait_park_accepts(parent, child, stopped ? LX_WUNTRACED_ : LX_WCONTINUED_) &&
        wait_park_deliver(parent, display, wstatus)) {
        if (stopped) child->stop_unreported = 0; else child->cont_unreported = 0;
        printf("[jobctl] pid=%d · wait4 del padre pid=%d informa %s\n", child->synthetic_pid,
               parent->synthetic_pid, stopped ? "la parada" : "la continuacion");
    }
    /* 2. SIGCHLD con CLD_STOPPED/CLD_CONTINUED si el padre lo maneja (y no pidio SA_NOCLDSTOP) */
    uint64_t h = parent->signal_handlers[LX_SIGCHLD_ - 1];
    if (h == 0 /*DFL*/ || h == 1 /*IGN*/) return;
    if (parent->signal_flags[LX_SIGCHLD_ - 1] & 1 /*SA_NOCLDSTOP*/) return;
    lucas_signals_queue_with(parent, LX_SIGCHLD_, stopped ? CLD_STOPPED_ : CLD_CONTINUED_, display, 0,
                             stopped ? child->stopped_sig : LX_SIGCONT_, 0, 0);
    lucas_signals_wake_parked(parent, LX_SIGCHLD_);
}

/* wait4 inmediato: ¿hay un hijo de `st` parado/continuado sin informar que `want`
 * (clave de proceso o -1) y `options` acepten?  Devuelve el display y el wstatus. */
int lucas_wait_find_stopped(lucas_state_t *st, int64_t want, int options, int *display_out, int *wstatus_out)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *c = sotbox_get_slot(i);
        if (!c || c == st || c->exited || c->parent_slot != st->slot_index) continue;
        if (want != -1 && (int64_t)c->proc_id != want) continue;
        if ((options & LX_WUNTRACED_) && c->stop_unreported) {
            c->stop_unreported = 0;
            *display_out = (int)sotbox_pid_display_for(c);
            *wstatus_out = 0x7f | (c->stopped_sig << 8);
            return 1;
        }
        if ((options & LX_WCONTINUED_) && c->cont_unreported) {
            c->cont_unreported = 0;
            *display_out = (int)sotbox_pid_display_for(c);
            *wstatus_out = 0xffff;
            return 1;
        }
    }
    return 0;
}

/* === cancelar las esperas de una caja que se para ========================= */

/* Todas las reply caps que sus parks guardaban quedan muertas al suspender el hilo
 * (el kernel cancelo la espera): se borran, y los campos de cada espera vuelven a
 * cero para que la syscall reejecutada al continuar empiece limpia. */
static void cancel_all_waits(lucas_state_t *st)
{
    extern void iomux_forget_wait(lucas_state_t *, int);
    /* parks[] · el dueño del cslot lo libera; un cslot permanente (consola) solo
     * borra la cap que tenia adentro y se queda reservado para el proximo park. */
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i) {
        if (st->parks[i].kind == LUCAS_PARK_NONE) continue;
        const int kind = st->parks[i].kind;
        seL4_CPtr cap  = st->parks[i].reply_cap;
        seL4_CPtr ptcb = st->parks[i].tcb ? st->parks[i].tcb : st->client_tcb;
        if (kind == LUCAS_PARK_POLL || kind == LUCAS_PARK_SELECT) {
            stop_restart_put(st, ptcb, st->parks[i].deadline_ms, (uint8_t)kind);   /* retoma el timeout */
            iomux_forget_wait(st, kind);
        } else if (kind == LUCAS_PARK_EPOLL) {
            /* epoll_wait no se reinicia nunca: EINTR escrito ya, el hilo continua detras de la syscall */
            seL4_UserContext regs;
            if (seL4_TCB_ReadRegisters(ptcb, false, 0, 18, &regs) == 0) {
                regs.rax = (uint64_t)(int64_t)(-(int64_t)LX_EINTR); regs.rip += 2; regs.rcx = regs.rip; regs.r11 = regs.rflags;
                seL4_TCB_WriteRegisters(ptcb, false, 0, 18, &regs);
            }
            iomux_forget_wait(st, kind);
        }
        if (st->waiting_reply_cap == cap) st->waiting_reply_cap = 0;
        if (st->parks[i].owns_cslot) {
            lucas_park_clear(st, i);
        } else {
            if (cap && st->arena) gm_cap_delete(st, cap);
            memset(&st->parks[i], 0, sizeof(st->parks[i]));
        }
    }
    /* nanosleep · no pasa por parks[]: cslot permanente, estado WAITING_FOR_TIMER.  El plazo se retoma. */
    if (st->timer_deadline_ms || st->timer_parked_tcb) {
        stop_restart_put(st, st->timer_parked_tcb ? st->timer_parked_tcb : st->client_tcb, st->timer_deadline_ms, 1);
        if (st->timer_reply_cslot && st->arena) gm_cap_delete(st, st->timer_reply_cslot);
        if (st->waiting_reply_cap == st->timer_reply_cslot) st->waiting_reply_cap = 0;
        st->timer_deadline_ms = 0; st->timer_parked_tcb = 0; st->timer_rem_vaddr = 0;
    }
    /* pipe · cslot propio, fuera de parks[] (orch/pipe.c) */
    if (st->pipe_reply_cap) {
        if (st->arena) gm_cap_delete(st, st->pipe_reply_cap);
        gm_slot_free(st, st->pipe_reply_cap);
        if (st->waiting_reply_cap == st->pipe_reply_cap) st->waiting_reply_cap = 0;
        st->pipe_reply_cap = 0; st->pipe_parked_tcb = 0; st->waiting_pipe = NULL;
        st->waiting_pipe_buf = 0; st->waiting_pipe_count = 0; st->pipe_wait_kind = 0;
    }
    /* futex · las entradas cuyo dueño es esta caja, en la tabla que sea (memoria compartida) */
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        lucas_state_t *o = sotbox_get_slot(s);
        if (!o) continue;
        for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
            if (!o->futex_waiters[i].in_use || o->futex_waiters[i].owner_slot != st->slot_index) continue;
            seL4_CPtr cap = o->futex_waiters[i].reply_cap;
            if (cap && o->arena) { gm_cap_delete(o, cap); sotos_cap_release(o, cap, "jobctl/stop futex"); gm_slot_free(o, cap); }
            if (st->waiting_reply_cap == cap) st->waiting_reply_cap = 0;
            if (o->n_futex_waiters > 0) --o->n_futex_waiters;
            memset(&o->futex_waiters[i], 0, sizeof(o->futex_waiters[i]));
        }
    }
    /* lo que quede en el campo compartido es de un camino sin tabla: se suelta */
    if (st->waiting_reply_cap &&
        st->waiting_reply_cap != st->timer_reply_cslot && st->waiting_reply_cap != st->console_reply_cslot)
        sotbox_drop_waiting_reply_cap(st);
    st->waiting_reply_cap = 0;
    /* campos laterales de cada espera */
    st->waiting_for_pid = 0; st->waiting_status_vaddr = 0; st->waiting_infop_vaddr = 0;
    st->waiting_waitid = 0; st->waiting_parked_tcb = 0; st->waiting_options = 0;
    st->fdevent_wait_buf_vaddr = 0; st->fdevent_wait_count = 0; st->fdevent_wait_fd = -1; st->fdevent_wait_tcb = 0;
    st->waiting_recv_fd = 0; st->waiting_recv_buf_vaddr = 0; st->waiting_recv_buf_size = 0;
    st->waiting_recv_addr_vaddr = 0; st->waiting_recv_addrlen_vaddr = 0;
    st->console_wait_kind = 0;
    st->suspend_restore = 0;
}

static int tcb_suspend(seL4_CPtr t) { return seL4_TCB_Suspend(t); }

/* Reanudar un hilo que se suspendio a mitad de una syscall.  En seL4 x86_64 un hilo
 * que entro por `syscall` vuelve por sysretq, y esa salida pone rsp en CERO (el ABI
 * de seL4 no lo preserva; el parche 0001 solo lo guarda al entrar).  El fault loop
 * siempre escribe registros antes de contestar, y eso fuerza la vuelta por iretq;
 * un hilo suspendido y reanudado sin respuesta no pasa por ahi, y volvia a ejecutar
 * la syscall con rsp=0 (el `sleep` de `kill -STOP; kill -CONT` moria con SIGSEGV).
 * Reescribir rip con su mismo valor deja Error=0 (Mode_postModifyRegisters). */
static void tcb_force_full_restore(seL4_CPtr t)
{
    seL4_UserContext r;
    if (seL4_TCB_ReadRegisters(t, false, 0, 1, &r) == 0)
        (void)seL4_TCB_WriteRegisters(t, false, 0, 1, &r);
}
static int tcb_resume(seL4_CPtr t) { tcb_force_full_restore(t); return seL4_TCB_Resume(t); }

static void for_each_tcb(lucas_state_t *st, int (*fn)(seL4_CPtr))
{
    if (st->client_tcb) (void)fn(st->client_tcb);
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
        if (st->thread_list[i].tcb) (void)fn(st->thread_list[i].tcb);
}

/* === parar / continuar =================================================== */

/* Para `t` con `signo`.  Devuelve 1 si `t` es la caja cuya falta se esta sirviendo:
 * el llamador (kill_core) tiene que devolver LUCAS_WAIT4_DEFERRED, porque el retorno
 * del kill ya quedo escrito en el hilo y no hay a quien contestar. */
int lucas_proc_stop(lucas_state_t *t, int signo)
{
    if (!t || t->exited) return 0;
    if (t->stopped_sig) return 0;              /* ya parada: Linux no genera otra notificacion */
    const int self = (t == g_in_fault);
    if (self) {
        /* Su kill tiene que devolver 0 al continuar, no reejecutarse (volveria a pararse). */
        seL4_CPtr tcb = t->cur_fault_tcb ? t->cur_fault_tcb : t->client_tcb;
        seL4_UserContext regs;
        if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
            regs.rax = 0; regs.rip += 2; regs.rcx = regs.rip; regs.r11 = regs.rflags;
            seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
        }
    }
    lucas_cpu_account_enter(t);
    for_each_tcb(t, tcb_suspend);
    cancel_all_waits(t);
    if (LUCAS_ABI_IS_NT(t->abi)) dave_box_cancel_parks(t);   /* daVE parkea en su propia tabla */
    t->stopped_sig     = (uint8_t)signo;
    t->stop_unreported = 1;
    t->cont_unreported = 0;
    sotbox_set_state(t, SOTBOX_STATE_STOPPED);
    printf("[jobctl] pid=%d PARADA por la señal %d%s\n", t->synthetic_pid, signo, self ? " (a si misma)" : "");
    notify_parent(t, 1);
    return self;
}

void lucas_proc_cont(lucas_state_t *t)
{
    if (!t || t->exited || !t->stopped_sig) return;
    t->stopped_sig     = 0;
    t->stop_unreported = 0;
    t->cont_unreported = 1;
    sotbox_set_state(t, SOTBOX_STATE_RUNNING);
    for_each_tcb(t, tcb_resume);
    printf("[jobctl] pid=%d CONTINUA (SIGCONT)\n", t->synthetic_pid);
    notify_parent(t, 0);
    /* Lo que se encolo mientras estaba parada corre ahora si nadie la parkea. */
    extern void lucas_signals_deliver_async(lucas_state_t *);
    lucas_signals_deliver_async(t);
}

/* ¿Un hilo esta en una espera de futex?  (su park no vive en parks[]) */
static int tcb_in_futex_wait(const lucas_state_t *st, seL4_CPtr tcb)
{
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        const lucas_state_t *o = sotbox_get_slot(s);
        if (!o) continue;
        for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
            if (!o->futex_waiters[i].in_use || o->futex_waiters[i].owner_slot != st->slot_index) continue;
            seL4_CPtr p = o->futex_waiters[i].parked_tcb;
            if (p == tcb || (p == 0 && tcb == st->client_tcb)) return 1;
        }
    }
    return 0;
}

/* === entrega asincrona =================================================== */

/* Hay una señal pendiente que el hilo principal de `st` entregaria, y nadie la va a
 * entregar: la caja no esta parkeada (ningun despertador la toca) ni esta en una
 * falta (el fault loop la entregaria al retornar).  Se suspende el hilo, se le arma
 * el frame sobre sus registros y se lo reanuda en el handler. */
void lucas_signals_deliver_async(lucas_state_t *st)
{
    if (!st || st->exited || st->stopped_sig || st->in_signal_handler || st->n_pending <= 0) return;
    if (LUCAS_ABI_IS_NT(st->abi)) return;                       /* daVE: otro modelo */
    if (st == g_in_fault) return;
    if (st->state != SOTBOX_STATE_RUNNING) return;              /* parkeada: lo hace su despertador */
    if (!lucas_signals_any_deliverable(st)) return;
    seL4_CPtr tcb = st->client_tcb;
    if (!tcb) return;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i)
        if (st->parks[i].kind != LUCAS_PARK_NONE && (st->parks[i].tcb == tcb || st->parks[i].tcb == 0)) return;
    if (st->timer_parked_tcb == tcb || st->pipe_parked_tcb == tcb || tcb_in_futex_wait(st, tcb)) return;
    if (seL4_TCB_Suspend(tcb) != 0) return;
    seL4_UserContext regs;
    int delivered = 0;
    if (seL4_TCB_ReadRegisters(tcb, false, 0, 18, &regs) == 0) {
        uint8_t op[2] = { 0, 0 };
        if (lucas_copy_from_client(st, (uintptr_t)regs.rip, op, 2) == 0 && op[0] == 0x0f && op[1] == 0x05) {
            /* SOBRE una instruccion syscall: estaba bloqueado en una falta que el orquestador aun no recibio (la
             * suspension cancelo esa espera y dejo FaultIP ahi) o esta por ejecutarla.  Linux corre la syscall primero
             * y entrega al salir, y si bloquea la interrumpe segun SA_RESTART.  Se lo reanuda sin tocarlo (tcb_resume,
             * por el sysretq): la falta llega (o vuelve a llegar), y el fault loop entrega a su retorno o interrumpe el
             * park que arme con la señal ya pendiente. */
            tcb_resume(tcb);
            printf("[signals] pid=%d · señal pendiente sobre una syscall aun no servida · se entrega a su retorno\n", st->synthetic_pid);
            return;
        }
        seL4_CPtr saved = st->cur_fault_tcb;
        st->cur_fault_tcb = tcb;
        delivered = lucas_signals_try_deliver(st, &regs);
        st->cur_fault_tcb = saved;
        /* sin entrega tambien: el WriteRegisters es lo que evita el sysretq con rsp=0 (tcb_resume) */
        seL4_TCB_WriteRegisters(tcb, false, 0, 18, &regs);
    }
    seL4_TCB_Resume(tcb);
    if (delivered)
        printf("[signals] pid=%d · señal entregada a un hilo que corria en usuario · handler=0x%lx\n",
               st->synthetic_pid, (unsigned long)regs.rip);
}

/* /proc · ¿la caja de esa ranura de procd esta parada?  ('T' en ps) */
int lucas_procd_slot_is_stopped(uint32_t procd_slot)
{
    if (procd_slot == 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *st = sotbox_get_slot(i);
        if (st && st->procd_slot == procd_slot && !st->exited) return st->stopped_sig != 0;
    }
    return 0;
}
