/* lucAs · control de trabajos, entrega asincrona de señales y CPU consumida · con el modelo de Linux
 *
 *   1. SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU PARAN la caja: TODOS sus hilos suspendidos en el kernel (TCB_SUSPEND) y sus
 *      esperas canceladas; SIGCONT los reanuda.  El padre lo ve como en Linux: wait4/waitid con WUNTRACED/WCONTINUED
 *      (0x7f | sig<<8 y 0xffff), SIGCHLD con CLD_STOPPED/CLD_CONTINUED, y una 'T' en /proc.  Vale igual para una caja
 *      NT (daVE): sus parks viven en dave_box.c y se cancelan por dave_box_cancel_parks.
 *
 *      Como funciona la parada de un hilo que estaba BLOQUEADO en una syscall (parkeado): sotKernel, al suspender un hilo
 *      que espera a su fault handler, cancela esa espera y deja rip SOBRE la instruccion syscall; al reanudarlo, la
 *      reejecuta.  Asi que parar = suspender y tirar las reply caps que esos parks guardaban (ya no contestan a nadie:
 *      un Send sobre ellas daria EPIPE).  Es la semantica de ERESTARTSYS, con los tres matices de Linux:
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
 *      hilo invitado esta ejecutando, asi que el frame que REGS_READ devuelve es el real.  threading.c ya se apoya en
 *      lo mismo ("lucas is single-vCPU").
 *
 *   3. CPU consumida en DOS cuentas, como utime/stime de Linux:
 *        · USUARIO la lleva el kernel POR HILO: sched_switch suma a cada hilo los ciclos de TSC que ejecuto antes de
 *          sacarlo de la CPU, y SOT_OBJ_TCB_CPUTIME los devuelve en ns.  No cuenta a orch ni a otra caja, y un hilo
 *          suspendido (parado) no suma.  Un hilo que sale se lleva su cuenta: threading.c la pasa a la caja antes de
 *          retirar el TCB (cpu_dead_user_ns).
 *        · SISTEMA es lo que orch tarda en servir las faltas de la caja (lucas_fault_begin..end).
 *      De ahi salen times(), getrusage() (SELF/CHILDREN/THREAD), clock_gettime(PROCESS/THREAD_CPUTIME_ID),
 *      /proc/pid/stat (utime/stime), los timers sobre relojes de CPU e ITIMER_VIRTUAL (usuario) / ITIMER_PROF (ambas). */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <lucas/gt.h>
#include <lucas/gm.h>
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

int  lucas_signals_try_deliver(lucas_state_t *st, sot_UserContext *regs);
int  lucas_signals_any_deliverable(lucas_state_t *st);
void lucas_signals_queue_with(lucas_state_t *st, int sig, int code, int pid, int uid, int status, int overrun, uint64_t value);
void lucas_signals_wake_parked(lucas_state_t *st, int sig);
int  lucas_waitid_write_info(lucas_state_t *st, uint64_t infop, int pid, int wstatus);
int  lucas_copy_to_client(lucas_state_t *st, uintptr_t dst, const void *src, size_t n);
int  lucas_copy_from_client(lucas_state_t *st, uintptr_t src, void *dst, size_t n);
extern uint32_t sotbox_pid_display_for(lucas_state_t *st);
extern void dave_box_cancel_parks(lucas_state_t *st);          /* orch/dave_box.c */

/* === la caja cuya falta se esta sirviendo ================================
 * La entrega asincrona NO puede tocar el hilo que el fault loop tiene a medio
 * servir: al terminar le escribe los registros, y pisaria el frame de señal. */
static lucas_state_t *g_in_fault;
void lucas_fault_begin(lucas_state_t *st) { g_in_fault = st; }
void lucas_box_freeze(lucas_state_t *st);
void lucas_fault_end(void)
{
    lucas_state_t *st = g_in_fault;
    g_in_fault = NULL;
    /* Quedo esperando a procd durante esta falta: el fault loop no la contesto, y aca se para. */
    if (st && st->tier_held && !st->exited) lucas_box_freeze(st);
}
lucas_state_t *lucas_fault_current(void)  { return g_in_fault; }

/* === CPU consumida ======================================================= */
static int64_t mono_ns(void) { int64_t s = 0, n = 0; lucas_now_monotonic(&s, &n); return s * 1000000000LL + n; }

/* SISTEMA · orch empieza / termina de servir una falta de `st`. */
void lucas_cpu_sys_begin(lucas_state_t *st) { if (st) st->cpu_sys_since_ns = mono_ns(); }
void lucas_cpu_sys_end(lucas_state_t *st)
{
    if (!st || st->cpu_sys_since_ns == 0) return;
    int64_t now = mono_ns();
    if (now > st->cpu_sys_since_ns) {
        int64_t d = now - st->cpu_sys_since_ns;
        st->cpu_sys_ns += d;
        /* ...y al hilo que falto, para CLOCK_THREAD_CPUTIME_ID / RUSAGE_THREAD */
        sot_cap_t t = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
        if (t == st->client_tcb) st->cpu_sys_main_ns += d;
        else for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
            if (st->thread_list[i].tcb == t) { st->thread_list[i].cpu_sys_ns += d; break; }
    }
    st->cpu_sys_since_ns = 0;
}
int64_t lucas_cpu_sys_ns(const lucas_state_t *st)
{
    if (!st) return 0;
    int64_t v = st->cpu_sys_ns;
    if (st->cpu_sys_since_ns) { int64_t now = mono_ns(); if (now > st->cpu_sys_since_ns) v += now - st->cpu_sys_since_ns; }
    return v;
}

/* USUARIO · lo que el kernel conto para un hilo (0 si el TCB ya no tiene hilo). */
static int64_t thread_user_ns(sot_cap_t tcb)
{
    int64_t v = tcb ? gt_cpu_ns(tcb) : -1;
    return v < 0 ? 0 : v;
}
int64_t lucas_cpu_user_ns(const lucas_state_t *st)
{
    if (!st) return 0;
    int64_t v = st->cpu_dead_user_ns + thread_user_ns(st->client_tcb);
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
        if (st->thread_list[i].tcb && st->thread_list[i].tcb != st->client_tcb) v += thread_user_ns(st->thread_list[i].tcb);
    return v;
}
/* UN HILO · usuario (kernel) + su sistema: CLOCK_THREAD_CPUTIME_ID y RUSAGE_THREAD, que en Linux llevan los dos. */
int64_t lucas_cpu_thread_ns(const lucas_state_t *st, sot_cap_t tcb)
{
    if (!st || !tcb) return 0;
    int64_t v = thread_user_ns(tcb);
    if (tcb == st->client_tcb) return v + st->cpu_sys_main_ns;
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i)
        if (st->thread_list[i].tcb == tcb) return v + st->thread_list[i].cpu_sys_ns;
    return v;
}
/* Las dos juntas: clock_gettime(CLOCK_PROCESS_CPUTIME_ID), ITIMER_PROF, timer_create sobre el reloj de CPU. */
int64_t lucas_cpu_ns(const lucas_state_t *st) { return lucas_cpu_user_ns(st) + lucas_cpu_sys_ns(st); }

/* Un hilo se retira: su cuenta pasa a la caja ANTES de que el TCB deje de tener hilo (threading.c). */
void lucas_cpu_thread_retire(lucas_state_t *st, sot_cap_t tcb)
{
    if (!st || !tcb) return;
    int64_t v = gt_cpu_ns(tcb);
    if (v > 0) st->cpu_dead_user_ns += v;
}

/* Un hijo se cosecha: lo suyo (y lo de sus hijos) pasa al padre · getrusage(RUSAGE_CHILDREN), tms_cutime/cstime. */
void lucas_cpu_child_reaped(lucas_state_t *parent, lucas_state_t *child)
{
    if (!parent || !child) return;
    lucas_cpu_sys_end(child);
    parent->last_child_user_ns   = lucas_cpu_user_ns(child) + child->cpu_children_ns;
    parent->last_child_sys_ns    = lucas_cpu_sys_ns(child)  + child->cpu_children_sys_ns;
    parent->cpu_children_ns     += parent->last_child_user_ns;
    parent->cpu_children_sys_ns += parent->last_child_sys_ns;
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

/* /proc/<pid>/stat · utime y stime en ticks de USER_HZ (100) de la caja de esa ranura de procd. */
void lucas_procd_slot_cpu_ticks(uint32_t procd_slot, uint64_t *ut, uint64_t *stm)
{
    *ut = 0; *stm = 0;
    if (procd_slot == 0) return;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *st = sotbox_get_slot(i);
        if (!st || st->procd_slot != procd_slot || st->exited) continue;
        *ut  = (uint64_t)(lucas_cpu_user_ns(st) / 10000000LL);
        *stm = (uint64_t)(lucas_cpu_sys_ns(st)  / 10000000LL);
        return;
    }
}

/* === plazos que una parada interrumpio y la syscall reejecutada retoma ===== */

/* Guarda el plazo del hilo `tcb` (cuya espera se acaba de cancelar: su rip esta sobre la syscall). */
static void stop_restart_put(lucas_state_t *st, sot_cap_t tcb, uint64_t deadline_ms, uint8_t kind)
{
    if (!tcb || !deadline_ms) return;
    sot_UserContext regs;
    if (gt_read_regs(tcb, 18, &regs) != 0) return;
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
    sot_cap_t tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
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
    sot_cap_t tcb = parent->parks[idx].tcb ? parent->parks[idx].tcb
                  : (parent->waiting_parked_tcb ? parent->waiting_parked_tcb : parent->client_tcb);
    sot_UserContext regs;
    if (gt_read_regs(tcb, 18, &regs) == 0) {
        regs.rax  = parent->waiting_waitid ? 0 : (uint64_t)display;
        regs.rip += 2;
        regs.rcx  = regs.rip;
        regs.r11  = regs.rflags;
        gt_write_regs(tcb, 18, &regs);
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
        sot_cap_t cap  = st->parks[i].reply_cap;
        sot_cap_t ptcb = st->parks[i].tcb ? st->parks[i].tcb : st->client_tcb;
        if (kind == LUCAS_PARK_POLL || kind == LUCAS_PARK_SELECT) {
            stop_restart_put(st, ptcb, st->parks[i].deadline_ms, (uint8_t)kind);   /* retoma el timeout */
            iomux_forget_wait(st, kind);
        } else if (kind == LUCAS_PARK_EPOLL) {
            /* epoll_wait no se reinicia nunca: EINTR escrito ya, el hilo continua detras de la syscall */
            sot_UserContext regs;
            if (gt_read_regs(ptcb, 18, &regs) == 0) {
                regs.rax = (uint64_t)(int64_t)(-(int64_t)LX_EINTR); regs.rip += 2; regs.rcx = regs.rip; regs.r11 = regs.rflags;
                gt_write_regs(ptcb, 18, &regs);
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
            sot_cap_t cap = o->futex_waiters[i].reply_cap;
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

static void for_each_tcb(lucas_state_t *st, int (*fn)(sot_cap_t))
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
        sot_cap_t tcb = t->cur_fault_tcb ? t->cur_fault_tcb : t->client_tcb;
        sot_UserContext regs;
        if (gt_read_regs(tcb, 18, &regs) == 0) {
            regs.rax = 0; regs.rip += 2; regs.rcx = regs.rip; regs.r11 = regs.rflags;
            gt_write_regs(tcb, 18, &regs);
        }
    }
    for_each_tcb(t, gt_suspend);                 /* (el kernel deja de contarles CPU solo) */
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

/* La caja que espera el acuse de procd (lucas/tier_hold.h).  Es la parada de arriba sin señal: nadie la ve por
 * wait4 ni como 'T' en /proc.  Las dos se combinan: corre cuando no queda ninguna. */
void lucas_box_freeze(lucas_state_t *t)
{
    if (t->tier_frozen) return;
    t->tier_frozen = true;
    for_each_tcb(t, gt_suspend);
    cancel_all_waits(t);
    if (LUCAS_ABI_IS_NT(t->abi)) dave_box_cancel_parks(t);
    sotbox_set_state(t, SOTBOX_STATE_STOPPED);
}

void lucas_box_thaw(lucas_state_t *t)
{
    if (!t->tier_frozen) return;
    t->tier_frozen = false;
    if (t->exited || t->stopped_sig) return;    /* un SIGCONT la sigue */
    sotbox_set_state(t, SOTBOX_STATE_RUNNING);
    for_each_tcb(t, gt_resume);
    extern void lucas_signals_deliver_async(lucas_state_t *);
    lucas_signals_deliver_async(t);
}

void lucas_proc_cont(lucas_state_t *t)
{
    if (!t || t->exited || !t->stopped_sig) return;
    t->stopped_sig     = 0;
    t->stop_unreported = 0;
    t->cont_unreported = 1;
    if (!t->tier_frozen) {
        sotbox_set_state(t, SOTBOX_STATE_RUNNING);
        for_each_tcb(t, gt_resume);
    }
    printf("[jobctl] pid=%d CONTINUA (SIGCONT)\n", t->synthetic_pid);
    notify_parent(t, 0);
    /* Lo que se encolo mientras estaba parada corre ahora si nadie la parkea. */
    extern void lucas_signals_deliver_async(lucas_state_t *);
    lucas_signals_deliver_async(t);
}

/* ¿Un hilo esta en una espera de futex?  (su park no vive en parks[]) */
static int tcb_in_futex_wait(const lucas_state_t *st, sot_cap_t tcb)
{
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        const lucas_state_t *o = sotbox_get_slot(s);
        if (!o) continue;
        for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
            if (!o->futex_waiters[i].in_use || o->futex_waiters[i].owner_slot != st->slot_index) continue;
            sot_cap_t p = o->futex_waiters[i].parked_tcb;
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
    if (!st || st->exited || st->stopped_sig || st->tier_held || st->in_signal_handler || st->n_pending <= 0) return;
    if (LUCAS_ABI_IS_NT(st->abi)) return;                       /* daVE: otro modelo */
    if (st == g_in_fault) return;
    if (st->state != SOTBOX_STATE_RUNNING) return;              /* parkeada: lo hace su despertador */
    if (!lucas_signals_any_deliverable(st)) return;
    sot_cap_t tcb = st->client_tcb;
    if (!tcb) return;
    for (int i = 0; i < LUCAS_PARKS_MAX; ++i)
        if (st->parks[i].kind != LUCAS_PARK_NONE && (st->parks[i].tcb == tcb || st->parks[i].tcb == 0)) return;
    if (st->timer_parked_tcb == tcb || st->pipe_parked_tcb == tcb || tcb_in_futex_wait(st, tcb)) return;
    if (gt_suspend(tcb) != 0) return;
    sot_UserContext regs;
    int delivered = 0;
    if (gt_read_regs(tcb, 18, &regs) == 0) {
        uint8_t op[2] = { 0, 0 };
        if (lucas_copy_from_client(st, (uintptr_t)regs.rip, op, 2) == 0 && op[0] == 0x0f && op[1] == 0x05) {
            /* SOBRE una instruccion syscall: estaba bloqueado en una falta que el orquestador aun no recibio (la
             * suspension cancelo esa espera) o esta por ejecutarla.  Linux corre la syscall primero y entrega al
             * salir, y si bloquea la interrumpe segun SA_RESTART.  Se lo reanuda sin tocarlo: la falta llega (o
             * vuelve a llegar), y el fault loop entrega a su retorno o interrumpe el park que arme (ya pendiente). */
            gt_resume(tcb);
            printf("[signals] pid=%d · señal pendiente sobre una syscall aun no servida · se entrega a su retorno\n", st->synthetic_pid);
            return;
        }
        sot_cap_t saved = st->cur_fault_tcb;
        st->cur_fault_tcb = tcb;
        delivered = lucas_signals_try_deliver(st, &regs);
        st->cur_fault_tcb = saved;
        if (delivered) gt_write_regs(tcb, 18, &regs);
    }
    gt_resume(tcb);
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
