/*
 * sotOs · orchestrator · shared fault EP loop (L3b-T1).
 *
 * orch_fault_loop runs in orch's main thread after all sotBoxes have been
 * initialised.  It calls sot_NBRecv on the shared fault EP (non-blocking
 * busy-poll: when no fault is pending it drives sotnet_poll + tcp_timer_tick
 * + sot_Yield to keep the inbound TCP stack live), reads the badge to
 * identify the faulting sotBox, and dispatches to lucas_handle_one_fault.
 *
 * Badge encoding (set by client_setup.c via vka_cnode_mint):
 *   badge = st->slot_index + 1
 * Badge 0 means an unbadged message · treated as a protocol error and ignored.
 *
 * The loop exits when sotbox_alive_count() reaches 0 (all sotBoxes have
 * called exit/exit_group and been freed from the slot table).
 *
 * SESSION OWNER · alive_count==0 is the wrong condition for a client that
 * deliberately leaves a resident helper behind.  Wine is the case that forced
 * this: `wine hello_crt.exe` spawns the loader AND wineserver, the loader runs
 * the PE and exits, and wineserver — being a daemon — parks in epoll forever.
 * alive_count therefore never reaches 0, the handler's post-loop sot_Reply
 * never runs, and the operator console never gets its prompt back: measured as
 * a dead console for the rest of the boot, with the guest silent except for
 * `[epoll] PARK pid=<wineserver>`.  orch_fault_loop_set_owner_pid() lets such a
 * handler name the process whose exit ENDS the session; when that pid is gone
 * the loop reaps whatever the session left resident and returns through the
 * natural alive_count==0 door.  Opt-in: armed for exactly one loop and cleared
 * on the way out, so every other caller keeps the old behaviour.
 */

#include <sot/ipc.h>
#include "deferred_launch.h"
#include <lucas/clock.h>
#include <orch/sotbox.h>
#include <orch/proto.h>          /* ORCH_OP_SOTCTL · operator shell op labels */
#include <sotabi/proto.h>        /* SOTABI_OP_SESSIONS · sotctl default view */
#include <lucas/syscalls.h>
#include <sot/types.h>
#include <sot/mem.h>
#include <stdio.h>
#include <sottrace/trace.h>
#include <sottrace/commit.h>
#include <sotguard/engine.h>
#include "sotguard_pump.h"
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */

/* ── SONDEO DEL ENTORNO · del contador del kernel al evento de telemetria ─────────────────────────────────────────
 *
 * El kernel cuenta por hilo cuantas veces le emularon RDTSC/RDTSCP y CPUID (sched.h, `probe_rdtsc`/`probe_cpuid`),
 * que es exactamente la pregunta «¿estoy en un hipervisor?».  Antes esa pregunta -- la mas delatora que hace un
 * atacante -- era la unica que no dejaba rastro: el kernel la contestaba en silencio.
 *
 * El tick es POR CELDA, no global, y el intervalo es chico: con un contador compartido y 256 faltas, una celda
 * CORTA se moria sin que le toque un muestreo -- medido, sandbox_tells.bin hace unas decenas de faltas y el evento
 * no salia nunca -- y encima el muestreo le caia a cualquier celda, no a la que acababa de preguntar.  Ademas se
 * VUELCA al salir, con el hilo todavia vivo: un hilo muerto ya no tiene cuentas que dar (el op contesta error), asi
 * que si no se lee antes se pierde la cola.  Potencia de dos para que el gate sea un AND y no una division. */
#define ORCH_PROBE_SAMPLE 64u

static void orch_probe_sample(lucas_state_t *st)
{
    if (st == NULL || st->client_tcb == 0) return;
    int64_t v = sot_obj(SOT_OBJ_TCB_PROBES, st->client_tcb, 0, 0, 0);
    if (v < 0) return;                             /* el hilo ya no esta: no hay cuentas que leer */
    uint32_t rd = (uint32_t)(uint64_t)v;
    uint32_t cp = (uint32_t)((uint64_t)v >> 32);
    if ((rd | cp) == 0) return;                    /* no pregunto nada todavia */
    if (rd == st->probe_rdtsc_seen && cp == st->probe_cpuid_seen) return;
    st->probe_rdtsc_seen = rd;
    st->probe_cpuid_seen = cp;
    trace_emit_env_probe(st->slot_index, (uint32_t)st->synthetic_pid, rd, cp);
}

/* Defined in lucas/fault_loop.c (part of sotOs-lucas static lib). */
extern int lucas_handle_one_fault(lucas_state_t *st, const sot_msg_t *fault);

/* L3b-T2: declared in sotbox.h · forward-declare here for clarity. */
extern int sotbox_try_wakeup_waiter(int exited_pid, int exit_code);

/* Per-syscall trace prints (wait4-defer / execve-reply).  These fire on EVERY
 * deferred wait4 and every execve — fine during bring-up, but in an interactive
 * boot (`just run-interactive`) orch's printf tees to the framebuffer console, so
 * they flood the honey-shell view an attacker sees (a deception leak) and bury the
 * shell prompt.  Off by default; set to 1 to re-enable the bring-up trace. */
#ifndef ORCH_FAULTLOOP_VERBOSE
#define ORCH_FAULTLOOP_VERBOSE 0
#endif
#if ORCH_FAULTLOOP_VERBOSE
#define FL_TRACE(...) printf(__VA_ARGS__)
#else
#define FL_TRACE(...) ((void)0)
#endif

extern int  sotnet_poll(void);     /* drains one inbound frame · -1 if RX empty */
extern void tcp_timer_tick(void);  /* retransmit/timeout timers · self-gated */
extern void lucas_console_resume_parked(void); /* wake a shell parked on read(fd0) */
extern void lucas_timer_resume_parked(void);   /* wake a box parked on nanosleep */
extern void lucas_futex_timeout_scan(void);    /* expire timed FUTEX_WAITs */
extern void orch_bytepipe_drain_in_p2c_pub(void); /* SSH replies flow while busybox runs */
extern void orch_ssh_shell_kick_out(void);        /* wake net-synth to pump busybox stdout */
extern void orch_synth_time_push_retry(void);     /* HTTP Date time base · bounded retry   */
#include "operator_watch.h"
#include "operator_fs.h"
extern void kbd_poll(void);    /* virtio-keyboard · no-op if no device (headless) */
extern void mouse_poll(void);  /* virtio-tablet  · no-op if no device · moves the cursor */
extern int g_shell_trusted_egress;
/* PENDING-REQUEST LAUNCHERS THAT KEEP THE POOL-WAITER DEFERRED-RETURN FIX ·
 * python/apt/apk each register a waiter (see lucas_pool_waiter_release) so the
 * requesting shell's $? reflects the pool box's REAL exit code instead of
 * always reading 0 · execve.c sets these flags, this loop's idle branch
 * services them (doom/heavy-exec/sotctl route through orch_launch_poll
 * instead, which has no waiter equivalent to preserve). */
extern int  g_python_request;  /* attacker execve('python') in the canary shell */
extern void orch_spawn_python_pool(void);
extern int  g_apt_request;     /* Debian attacker execve('apt'/'apt-get'/'apt-cache') */
extern void orch_spawn_apt_pool(void);
extern int  g_apk_request;     /* Alpine attacker execve('apk') */
extern void orch_spawn_apk_pool(void);
extern int  g_sotctl_request;  /* operator typed `sotctl <sub>` in the trusted shell */
extern void orch_spawn_sotctl_pool(void);/* spawn the NATIVE sotctl + serve its render-stream */
extern int  kbd_f12_take(void);/* F12 toggle · operator pressed F12 (clears) */
extern int  g_bbsh_exit_f12;   /* set when this loop exits because of F12 (vs a guest exit) */
/* OPERATOR-DURING-ATTACK · the operator's sotShell command endpoint + the sotctl
 * op/arg.  While a live SSH attacker keeps orch in THIS nested loop, main()'s
 * command-window poll of shell_ep is suspended, so an operator `sotctl` would hang.
 * This loop polls shell_ep too and services the truth-plane (ORCH_OP_SOTCTL) so the
 * operator can OBSERVE + set egress policy WHILE the attacker is active. */
extern sot_cap_t g_orch_shell_ep;
extern int       g_sotctl_op;
extern uint32_t  g_sotctl_arg;
extern bool      g_ssh_shell_active;   /* gate: poll shell_ep only during a live SSH session */
static bool      g_operator_app;       /* ...or while a program opened from a console without keyboard runs: orch_operator_app_loop */
extern int       kbd_present(void);    /* 1 if a virtio-keyboard is live */

/* SESSION OWNER · 0 = disabled (the historic alive_count==0 behaviour). */
static int g_fl_owner_pid    = 0;
static int g_fl_owner_slot   = -1;
static int g_fl_owner_exited = 0;   /* set from the reap path · see fl_owner_gone */

void orch_fault_loop_set_owner_pid(int pid) {
    g_fl_owner_pid    = pid;
    g_fl_owner_slot   = (pid > 0) ? pid - 1 : -1;   /* synthetic_pid IS slot+1 */
    g_fl_owner_exited = 0;
}

/* True once the armed owner is gone.
 *
 * NOT by scanning for the pid.  synthetic_pid is DEFINED as slot+1
 * (src/orch/spawn.c, src/orch/fork.c), so it is recycled the instant the slot
 * is freed — identifying a process by it is the same defect this file's
 * sibling fix calls out in handlers_net.c.  If the owner exited and the
 * session's own next process landed in the freed slot, a pid scan would see
 * "owner still alive" and the loop would block on alive_count==0 exactly as
 * before the fix.  So the reap path below STAMPS g_fl_owner_exited when it
 * reaps the armed slot; that is an event, not an identity, and no recycling
 * can forge it.  The slot scan stays only as a fallback for an owner reaped
 * through some other path, where it can be wrong in the safe direction. */
static int fl_owner_gone(void) {
    if (g_fl_owner_pid == 0) return 0;
    if (g_fl_owner_exited)   return 1;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; i++) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (st && st->synthetic_pid == g_fl_owner_pid) return 0;
    }
    return 1;
}

/* Called from the reap path with the box being freed. */
static void fl_note_reap(lucas_state_t *st) {
    if (g_fl_owner_pid == 0 || !st) return;
    if (st->slot_index == g_fl_owner_slot && st->synthetic_pid == g_fl_owner_pid)
        g_fl_owner_exited = 1;
}

/* Tear down every sotBox the finished session left resident, using the SAME
 * teardown the F12 path uses (record_exit → drop reply cap → destroy → free →
 * release fork storage).  That drives alive_count to 0, so the caller's loop
 * ends through its natural condition — the door whose post-loop sot_Reply
 * actually reaches sotShell.
 *
 * SCOPE · this reaps every live box, not a descendant subtree, because the
 * session's residents are not reliably children of the owner (wineserver is
 * spawned beside the loader, not under it, so a ppid walk would miss exactly
 * the process this exists to collect).  That is only safe because orch
 * dispatches these handlers SERIALLY from main() — nothing unrelated holds a
 * slot while one is armed.  Whoever makes handler dispatch concurrent has to
 * revisit this, and the arming call is the place to look.
 *
 * The exit code is 137 (128+SIGKILL), not 0: these processes were killed at
 * session end, and recording a clean exit for a killed process would put a
 * lie in the zombie table that a later wait4 would read back. */
static void fl_reap_session_remnants(void) {
    for (int i = 0; i < SOTBOX_MAX_SLOTS; i++) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        printf("[orch] session owner pid=%d gone · reaping resident slot=%d pid=%d (code=137)\n",
               g_fl_owner_pid, st->slot_index, st->synthetic_pid);
        int slot = st->slot_index;
        sotbox_record_exit(st->synthetic_pid, 137);
        sotbox_drop_waiting_reply_cap(st);
        sotbox_destroy(slot);
        sotbox_free_slot(slot);
        sotbox_fork_release_storage(st);
    }
    g_fl_owner_pid    = 0;
    g_fl_owner_slot   = -1;
    g_fl_owner_exited = 0;
    /* Teorema 1 · la mitad ejecutable.  TLC certifica cero estados de fallo
     * en el modelo; esta linea dice si el C se comporto como el modelo
     * durante la corrida real.  El gate exige que los tres contadores sean
     * cero (formal/tla/CSpaceLifecycle.tla). */
    sotos_cap_report();
}

/* Dispatcher-rate counters · reported once, then left alone (see the loop). */
static uint64_t g_loop_pass, g_loop_idle, g_loop_fault, g_loop_first_ms;
static int      g_loop_reported;

extern sot_mem_t *orch_native(void);

/* M5 · the register frame of a guest's syscall fault goes straight into a page of ours (SOT_OBJ_SET_FAULTFRAME) instead of through the
 * IPC buffer; sot__xfer hands it to the loop as the same message.  Best effort: without the page everything works as before. */
#define FAULTFRAME_VA_LO 0x6e0000000000ULL
#define FAULTFRAME_VA_HI 0x6f0000000000ULL
static void fl_enable_faultframe(void) {
    sot_mem_t *nm = orch_native();
    uint64_t va, slot;
    if (nm == NULL || sot__faultframe != NULL) return;
    if (sot_vareserve_any(&nm->va, FAULTFRAME_VA_LO, FAULTFRAME_VA_HI, SOT_VA_PAGE, &va) != 0) return;
    if (sot_frame_new(nm, &slot) != 0) { (void)sot_vareserve_free(&nm->va, va); return; }
    if (sot_obj(SOT_OBJ_MAP, slot, va, SOT_R | SOT_W, SOT_CNODE_SELF) < 0 ||
        sot_obj(SOT_OBJ_SET_FAULTFRAME, slot, 0, 0, 0) < 0) {
        (void)sot_obj(SOT_OBJ_UNMAP, va, SOT_CNODE_SELF, 0, 0);
        sot_frame_drop(nm, slot);
        (void)sot_vareserve_free(&nm->va, va);
        printf("[orch] fault frame: not available · faults come through the IPC buffer\n");
        return;
    }
    sot__faultframe = (volatile uint64_t *)va;
    printf("[orch] fault frame @%lx · syscall faults arrive in a shared page\n", (unsigned long)va);
}

/* P2b · reap any cell flagged marked_for_teardown by lucas_antidos_quarantine (a quarantined
 * fork-bomb subtree) or by a signal (kill, ^C). They are suspended (won't fault again) so they
 * must be reaped explicitly rather than via their own fault.  Corre tambien en la rama ociosa:
 * un ^C a la caja de python, con el shell en wait4 y el hijo bloqueado en su execve, no deja a
 * NADIE que provoque un fault, y sin este barrido la caja no se destruia nunca ni liberaba al
 * que la esperaba. */
static void reap_marked_for_teardown(void)
{
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        lucas_state_t *d = sotbox_get_slot(s);
        if (d && d->marked_for_teardown) {
            printf("[p2b] reaping marked_for_teardown slot=%d pid=%d\n", s, d->synthetic_pid);
            sotbox_drop_waiting_reply_cap(d);
            d->marked_for_teardown = 0;
            /* Si tenia el teclado (python, apt), devolverlo: sin esto el shell
             * quedaba esperando la consola y nadie lo despertaba nunca. */
            { extern void lucas_console_clear_focus(int slot); lucas_console_clear_focus(s); }
            sotbox_destroy(s);
            sotbox_free_slot(s);
            sotbox_fork_release_storage(d);
        }
    }
}

void orch_fault_loop(sot_cap_t shared_ep) {
    fl_enable_faultframe();
    printf("[orch] orch_fault_loop entering · shared_ep=%lu · alive=%d\n",
           (unsigned long)shared_ep, sotbox_alive_count());

    while (sotbox_alive_count() > 0) {
        /* Checked at the TOP, before the idle/fault split: the owner exits
         * inside a fault iteration (result==1 reaps it), so by the time we get
         * here alive_count is still >0 for the resident daemon only. */
        if (fl_owner_gone()) {
            fl_reap_session_remnants();
            continue;   /* alive_count==0 next check → natural return */
        }
        /* HARDENING · service the inbound deception path + the stuck-conn reaper on
         * EVERY iteration, not only in the badge==0 idle branch below: a sotbox faulting
         * in a tight loop keeps badge!=0 and would otherwise starve :443/:80 responses
         * and tcp_timer_tick's reaper.  These are orthogonal to the fault handled below,
         * and the in_p2c drain is re-entrancy-safe (it stashes a SHELL_START rather than
         * re-entering this loop).  So a live SSH attacker — or a fault storm — no longer
         * dims the TLS/HTTP bait or lets stuck conns leak. */
        (void)sotnet_poll();              /* inbound request bytes → in_c2p (net-synth)   */
        tcp_timer_tick();                 /* retransmit timers + idle/stuck-conn reaper    */
        {   /* alarm(2)/setitimer expiry → SIGALRM (interrupts a parked recvfrom).  Here,
             * on EVERY iteration and not only in the idle branch, for the same reason as
             * the lines above: a guest parked on a wait must not be starved of its timeout
             * by another box faulting in a tight loop. */
            extern void lucas_timers_tick(void);
            lucas_timers_tick();
            /* …y los plazos de los parks, por la misma razon.  Estaban solo en la
             * rama ociosa: con otra caja faltando sin parar, un nanosleep, un futex
             * con timeout o un poll(…, 100) no vencian nunca. */
            lucas_timer_resume_parked();     /* nanosleep cuyo plazo paso */
            lucas_futex_timeout_scan();      /* -ETIMEDOUT para FUTEX_WAIT con plazo */
            { extern void iomux_park_timeout_scan(void); iomux_park_timeout_scan(); }   /* poll/epoll/select con plazo → 0 */
            { extern void lucas_tier_hold_tick(void); lucas_tier_hold_tick(); }         /* las que esperan el acuse de procd */
        }
        orch_bytepipe_drain_in_p2c_pub(); /* net-synth replies → tcp_send_data (ALL conns) */
        orch_synth_time_push_retry();     /* HTTP Date base · NBSend drops when busy      */

        /* Concurrent honey sessions · hoist any SHELL_START that arrived while
         * this dispatcher was already running.  The drain deliberately only
         * STASHES it (re-entrancy), and before sessions were per-slot there was
         * nowhere to put a second one, so it waited for the first to exit — and
         * net-synth refused it outright long before that.  This loop already
         * services every live sotbox by badge, so a session spawned here is
         * serviced alongside the others rather than nested behind them. */
        {
            extern int  orch_ssh_pending_take(uint16_t *conn_out);
            extern void orch_ssh_shell_spawn(uint16_t conn_id, int slot);
            uint16_t pc = 0; int ps;
            while ((ps = orch_ssh_pending_take(&pc)) >= 0)
                orch_ssh_shell_spawn(pc, ps);
        }

        /* Dispatcher rate, reported ONCE per boot after the first full second
         * of dispatching.  It is here because the number was assumed and the
         * assumption was wrong in an expensive direction: every parked thread
         * is woken from the idle branch below, so the loop period is the wake
         * latency floor, and a design was being drawn up on the belief that the
         * floor was hundreds of milliseconds.  Measured, it is ~65000 passes/s
         * -- about 15 microseconds.  The 286 ms a nanosleep wake actually takes
         * end-to-end is downstream of here (guest write, bytepipe, net-synth,
         * TCP, SSH), not the dispatcher.
         *
         * One line, once, so it can never become log noise: a rate that is
         * orders of magnitude off is visible immediately, and a healthy one
         * costs a single line per boot. */
        if (!g_loop_reported) {
            int64_t _s = 0, _n = 0;
            lucas_now_monotonic(&_s, &_n);
            uint64_t now_ms = (uint64_t)_s * 1000ull + (uint64_t)(_n / 1000000ll);
            g_loop_pass++;
            if (g_loop_first_ms == 0) g_loop_first_ms = now_ms;
            else if (now_ms - g_loop_first_ms >= 1000ull) {
                printf("[orch] dispatch: %lu passes/s (%lu idle, %lu faults)\n",
                       (unsigned long)g_loop_pass, (unsigned long)g_loop_idle,
                       (unsigned long)g_loop_fault);
                g_loop_reported = 1;
            }
        }

        sot_word_t badge = 0;
        sottrace_drain_to_serial();          /* gated: no-op unless g_trace_live */
        sottrace_commit_tick();              /* su resumen, por el canal de procd */
        { extern void orch_mgmt_poll(void); orch_mgmt_poll(); }   /* mgmtd · solo lectura · una peticion por pasada, sin bloquear */
        /* INSTRUMENTATION · the invalid-capability invocation happens between a
         * thread retiring and the next receive, and six diagnoses reached by
         * reading code have been wrong.  Trace the caps this loop invokes. */
        if (shared_ep == 0 || shared_ep == (sot_cap_t)-1)
            printf("[captrace] fault_loop/NBRecv(shared_ep) cap=0x%lx  <<< BAD\n",
                   (unsigned long)shared_ep);
        sot_msg_t fault;
        (void)sot_msg_nbrecv(shared_ep, &fault);
        badge = (sot_word_t)fault.badge;
        if (!g_loop_reported) { if (badge == 0) g_loop_idle++; else g_loop_fault++; }

        if (badge == 0) {
            /* v1 · no fault pending · operator/input housekeeping only (the inbound TCP
             * pump, reaper and in_p2c drain were hoisted above so a fault storm can't
             * starve them).  sot_Yield keeps this a cooperative busy-poll. */
            kbd_poll();                      /* continuous input: keys flow into the ring */
            { extern void lucas_tty_isig_scan(void);
              lucas_tty_isig_scan(); }       /* ^C/^Z → señal al grupo en primer plano, antes
                                              * de que el resume entregue bytes a un lector */
            reap_marked_for_teardown();      /* lo que esa señal termino, sin esperar un fault */
            mouse_poll();                    /* continuous input: cursor moves even when idle */
            { extern void gpu_flush_if_dirty(void);   /* coalesced present · one full-screen
                                              * flush per idle pass (vs a flood per commit) */
              gpu_flush_if_dirty(); }
            orch_launch_poll(g_shell_trusted_egress != 0, g_ssh_shell_active);

            if (g_python_request) {          /* attacker ran 'python' → spawn CPython here */
                g_python_request = 0;
                orch_spawn_python_pool();
            }
            if (g_apt_request) {             /* Debian attacker ran 'apt' → heavy-arena apt here */
                g_apt_request = 0;
                orch_spawn_apt_pool();
            }
            if (g_apk_request) {             /* Alpine attacker ran 'apk' → heavy-arena apk here */
                g_apk_request = 0;
                orch_spawn_apk_pool();
            }

            if (g_sotctl_request) {          /* operator ran `sotctl <sub>` → native CLI */
                g_sotctl_request = 0;
                orch_spawn_sotctl_pool();
            }
            /* OPERATOR-DURING-ATTACK · poll the operator's shell_ep so `sotctl`
             * works WHILE a live SSH attacker keeps orch in this nested loop (the
             * sotctl-freeze the operator hit).  g_orch_shell_ep is 0 until main()
             * opens the command window (after boot demos), so boot/demo loops skip
             * this.  Badge != 0 = a real op (cap is BADGE_SOTSHELL_OPERATOR); an
             * empty NBRecv zeroes the badge.  Served here: SOTCTL, and what looks or
             * contains (operator_watch.c) or touches files (operator_fs.c), which all
             * answer on the spot.  What needs a loop of its own (spawning a program)
             * gets an error reply so the operator's Call returns instead of hanging. */
            /* The sweep above may just have ended the last box: then nothing is asked here, and
             * the request waits for the command window, which serves everything. */
            if (g_orch_shell_ep != 0 && (g_ssh_shell_active || g_operator_app) &&
                sotbox_alive_count() > 0) {
                sot_word_t op_badge = 0;
                if (g_orch_shell_ep == (sot_cap_t)-1)
                    printf("[captrace] fault_loop/NBRecv(shell_ep) cap=0x%lx  <<< BAD\n",
                           (unsigned long)g_orch_shell_ep);
                sot_msg_t opm;
                (void)sot_msg_nbrecv(g_orch_shell_ep, &opm);
                op_badge = (sot_word_t)opm.badge;
                if (op_badge != 0) {
                    sot_word_t op = (sot_word_t)opm.label;
                    if (op == ORCH_OP_SOTCTL) {
                        sot_word_t len = (sot_word_t)opm.len;
                        g_sotctl_op  = (len >= 2) ? (int)opm.w[1] : SOTABI_OP_SESSIONS;
                        g_sotctl_arg = (len >= 3) ? (uint32_t)opm.w[2] : 0;
                        orch_spawn_sotctl_pool();
                        sot_msg_reply_label(0);
                    } else if (!orch_operator_watch_dispatch(op, &opm) &&
                               !orch_operator_fs_dispatch(op, (sot_word_t)opm.len, &opm)) {
                        sot_msg_reply_label(1);  /* busy · not serviceable mid-attacker */
                    }
                }
            }
            if (kbd_f12_take()) {            /* operator pressed F12 → hand the window
                                             * back to the sotShell operator console */
                g_bbsh_exit_f12 = 1;
                /* Tear the interactive primary (slot 0) down EXACTLY like a guest
                 * exit (the result==1 path below) so alive_count→0 and this loop
                 * returns via its NATURAL condition — that is the path whose
                 * reply-to-sotShell works.  A bare `break` returns through a
                 * different door (last op was an empty NBRecv) and the bbsh
                 * handler's post-loop sot_Reply never reaches sotShell. */
                lucas_state_t *prim = sotbox_get_slot(0);   /* NULL when slot free */
                if (prim) {
                    int slot = prim->slot_index;
                    { extern void sotbox_record_exit_x(lucas_state_t *, int); sotbox_record_exit_x(prim, 0); }
                    sotbox_drop_waiting_reply_cap(prim);
                    sotbox_destroy(slot);
                    sotbox_free_slot(slot);
                    sotbox_fork_release_storage(prim);
                }
                continue;   /* alive_count==0 next check → loop returns like a guest exit */
            }
            lucas_console_resume_parked();   /* wake a shell parked on read(fd0) */
            { extern void lucas_tcp_recv_resume_parked(void);
              lucas_tcp_recv_resume_parked(); }  /* read() bloqueante de TCP con datos */
            { extern void lucas_tcp_connect_resume_parked(void);
              lucas_tcp_connect_resume_parked(); }  /* connect() bloqueante que termino */
            { extern void lucas_unix_send_resume_parked(void);
              lucas_unix_send_resume_parked(); }  /* send() sobre un canal que ya tiene lugar */
            /* poll/select/epoll estacionados sobre sockets: solo se re-evaluaban
             * cuando cambiaba un PIPE, asi que un cliente no bloqueante (curl
             * esperando la respuesta TLS con poll) no despertaba nunca aunque
             * los datos ya hubieran llegado.  Cada 64 vueltas (~1 ms): la
             * re-evaluacion copia el arreglo de fds del invitado. */
            {
                static unsigned s_iomux_tick;
                if ((++s_iomux_tick & 63u) == 0) {
                    extern void iomux_check_poll_waiters(void *p);
                    extern void iomux_check_select_waiters(void *p);
                    extern void iomux_check_epoll_waiters(void *p);
                    iomux_check_poll_waiters(NULL);
                    iomux_check_select_waiters(NULL);
                    iomux_check_epoll_waiters(NULL);
                }
            }
            /* (los plazos de nanosleep/futex/poll se vencen arriba, en CADA pasada) */
            orch_ssh_shell_kick_out();       /* wake net-synth to pump busybox stdout */
            sot_yield();
            continue;
        }

        lucas_state_t *st = sotbox_lookup_by_badge(badge);
        if (!st) {
            printf("[orch] orch_fault_loop: unknown badge=%lu · ignored\n",
                   (unsigned long)badge);
            sot_msg_reply_label(0);
            continue;
        }

        /* zero-leak · charge any client-vspace bookkeeping grown while serving
         * this fault (lazy mmap/brk/execve) to the faulting box's window+arena. */
        /* LA CONEXION DE LA CELDA, antes de servir la falta · todo evento que se emita mientras la sirve lleva esta
         * conexion, y de ahi sale su padre (el ultimo evento de la misma).  Se sincroniza ACA y no en los sitios
         * que asignan `cow_session` -- son media docena, mas lo que heredan fork, execve y el pivot lateral, y
         * olvidarse de uno significa eventos que pierden su conexion EN SILENCIO.  Es un store a un array por
         * falta, que al lado de una falta no se mide. */
        sottrace_set_slot_conn(st->slot_index, (uint16_t)st->cow_session);
        /* ...y la PERSONALIDAD: una celda NT es daVE (Windows), el resto lucAs.  Por falta, por la misma razon que la conexion: una celda se reusa y su
         * ABI puede cambiar, y los eventos de un PE (el sondeo CPUID/RDTSC, por ejemplo) no pueden salir diciendo que son Linux. */
        sottrace_set_slot_os(st->slot_index, LUCAS_ABI_IS_NT(st->abi) ? SOTGUARD_OS_WINDOWS : SOTGUARD_OS_LINUX);
        /* jobctl.c · la caja cuya falta se sirve no recibe entrega asincrona de
         * señales mientras tanto (le vamos a escribir los registros al final), y
         * lo que tardemos en servirla es su tiempo de SISTEMA (el de usuario lo
         * cuenta el kernel por hilo). */
        { extern void lucas_fault_begin(lucas_state_t *); extern void lucas_cpu_sys_begin(lucas_state_t *);
          lucas_fault_begin(st); lucas_cpu_sys_begin(st); }
        int result = lucas_handle_one_fault(st, &fault);
        { extern void lucas_fault_end(void); extern void lucas_cpu_sys_end(lucas_state_t *); lucas_fault_end(); lucas_cpu_sys_end(st); }
        if (LUCAS_ABI_IS_NT(st->abi)) { extern void dave_box_prov_export(lucas_state_t *, unsigned); dave_box_prov_export(st, 8); }   /* daVE -> pipe */
        /* SONDEO DEL ENTORNO · de a saltos, no en cada falta: leerlo siempre agregaria una syscall por falta.  Los
         * contadores son acumulativos, asi que saltear no pierde preguntas, solo demora el aviso -- y una rafaga de
         * RDTSC;CPUID;RDTSC son cientos de faltas, asi que cae dentro de una ventana. */
        if ((++st->probe_tick & (ORCH_PROBE_SAMPLE - 1)) == 0)
            orch_probe_sample(st);
        sotguard_pump_tick();   /* H5 · the attacker's events, as they happen */
        if (result == -2) {
            /* L3b-T2: wait4 DEFERRED · sotBox is parked with a saved reply
             * cap.  Do NOT reply (handler already skipped it), do NOT free
             * the slot.  Just loop back to sot_Recv.
             * alive_count() still includes this sotBox so the loop continues. */
            FL_TRACE("[orch] sotbox pid=%d wait4 DEFERRED · loop continues\n",
                     st->synthetic_pid);
            continue;
        }
        if (result == -3) {
            /* L3b-T3: execve REPLY_RAW · handler reset registers and already
             * called sot_Reply.  sotBox is live with a new image; keep looping. */
            FL_TRACE("[orch] sotbox pid=%d execve REPLY_RAW · new image running\n",
                     st->synthetic_pid);
            continue;
        }
        if (result == 1) {
            /* EL VOLCADO DEL SONDEO va ANTES de reapear · el hilo todavia existe, y en cuanto se vaya el op deja de
             * contestar cuentas.  Sin esto la cola de una celda corta se pierde entera. */
            orch_probe_sample(st);
            /* Client exited: record in zombie table, free slot.
             * This covers both the normal lucas_sys_exit_group path and
             * forced exits (e.g. VM fault cap limit). Record FIRST: the wakeup
             * consumes this zombie when it delivers the status. If no parent
             * is waiting, a later wait4 consumes it through the quick path. */
            fl_note_reap(st);   /* stamp BEFORE the slot is freed and the pid recycled */
            sotguard_engine_reset_pid((uint32_t)st->synthetic_pid);   /* H5 · the pid gets recycled */
            {   /* su CPU consumida pasa al padre: getrusage(RUSAGE_CHILDREN), tms_cutime (jobctl.c) · ANTES de destruir sus TCBs */
                extern void lucas_cpu_child_reaped(lucas_state_t *, lucas_state_t *);
                lucas_cpu_child_reaped((st->parent_slot >= 0) ? sotbox_get_slot(st->parent_slot) : NULL, st);
            }
            int pid  = st->synthetic_pid;
            int code = st->exit_code;
            int slot = st->slot_index;
            int ppid = (st->parent_slot >= 0) ? (st->parent_slot + 1) : 0;
            printf("[orch] sotBox pid=%d (slot=%d) exited code=%d · reaping\n",
                   pid, slot, code);
            extern void sotbox_record_exit_x(lucas_state_t *, int);
            extern int  sotbox_try_wakeup_waiter_x(int, int, uint32_t, int, int);
            extern uint32_t sotbox_pid_display_for(lucas_state_t *);
            sotbox_record_exit_x(st, ppid);
            /* Wake a waiting parent · UNCONDITIONALLY.
             *
             * This used to be guarded by `if (!st->exited)`, on the reading that
             * st->exited means "lucas_sys_exit_group ran, and it already woke
             * the waiter". But that flag carries a second meaning, and the fault
             * path sets it for THAT one: src/lucas/fault_loop.c, on reaching the
             * non-syscall fault cap, suspends the client and sets
             * `st->exited = 1; st->exit_code = 139`. exit_group never ran, so
             * nobody woke the parent -- and the guard here then skipped the one
             * call that would have.
             *
             * A guest whose child segfaults hangs in wait() forever. Measured
             * with the PROT_NONE fixture: three wait4 PARKED lines, two WAKEUPs.
             * The missing one is the child that died reading a protected page,
             * and any real program that reaps a crashing child deadlocks the
             * same way.
             *
             * Both normal and forced exits use this ordered record/consume
             * path. No earlier wake runs inside lucas_sys_exit_group. */
            sotbox_try_wakeup_waiter_x(pid, (int)st->proc_id, sotbox_pid_display_for(st), code, ppid);
            {   /* SIGCHLD al padre que lo maneja (bash `wait` duerme en sigsuspend
                 * hasta que llega) y los poll sobre un pidfd del hijo se reevaluan. */
                extern void lucas_signals_child_exited(lucas_state_t *, int, int);
                extern int  sotbox_exit_signal_of(int pid);
                int csig = sotbox_exit_signal_of(pid);
                lucas_signals_child_exited((st->parent_slot >= 0) ? sotbox_get_slot(st->parent_slot) : NULL,
                                           (int)sotbox_pid_display_for(st),
                                           csig ? (csig & 0x7f) : ((code & 0xff) << 8));
            }
            /* WINE-M1 · safety net · a vfork child force-reaped by a fault
             * (never reached execve/exit) would otherwise leave its parent
             * wedged forever in WAITING_FOR_VFORK.  Resume it (no-op unless
             * this is a vfork child still borrowing the parent's vspace). */
            {
                extern void sotbox_vfork_resume_parent(lucas_state_t *st);
                sotbox_vfork_resume_parent(st);
            }
            /* WINE-M1 · safety net · a vfork child force-reaped by a fault
             * (never reached execve/exit) would otherwise leave its parent
             * wedged forever in WAITING_FOR_VFORK.  Resume it (no-op unless
             * this is a vfork child still borrowing the parent's vspace). */
            {
                extern void sotbox_vfork_resume_parent(lucas_state_t *st);
                sotbox_vfork_resume_parent(st);
            }
            /* v1.1 · a sotBox torn down while PARKED in
             * WAITING_FOR_ACCEPT/WAITING_FOR_RECV still owns the cslot it
             * allocated via vka_cspace_alloc + SaveCaller (both park paths
             * share st->waiting_reply_cap).  Neither the exit handler nor
             * sotbox_free_slot frees it, so a forced/normal exit-while-parked
             * leaks the cslot.  Free it here (the single teardown chokepoint
             * for both exit kinds).  Guarded: only when non-zero, zero after,
             * so the wait4-wakeup path (which already freed + zeroed it)
             * cannot double-free. */
            /* P2a · DELETE the kernel-minted reply cap (arena_cspace_free is a
             * no-op + revoke won't touch a non-arena-untyped-child cap, so the
             * cap must be explicitly deleted or the slot stays occupied). */
            sotbox_drop_waiting_reply_cap(st);
            /* P2a · arena-revoke teardown · reclaim the sotbox's whole arena
             * untyped (client PML4/TCB/CNode/IPC/ELF/stack + client-side PTs)
             * BEFORE freeing the slot. */
            /* Console FOCUS · if the box that just exited held the keyboard focus
             * (an interactive `python` REPL), return input to the shell that
             * spawned it. */
            { extern void lucas_console_clear_focus(int slot); lucas_console_clear_focus(slot); }
            sotbox_destroy(slot);
            sotbox_free_slot(slot);
            sotbox_fork_release_storage(st);   /* P2b · free the child_storage slot if forked */
            /* Note: st memory is not freed here (it lives in child_storage[]
             * in fork.c or on the stack in lucas_run_l1).  The slot is the
             * important thing to clear so sotbox_alive_count() decrements. */
        }

        reap_marked_for_teardown();
    }

    /* armed for one loop only · never leaks to the next handler */
    g_fl_owner_pid    = 0;
    g_fl_owner_slot   = -1;
    g_fl_owner_exited = 0;
    printf("[orch] orch_fault_loop: all sotBoxes exited\n");
}

/* Un programa grafico que abrio el operador no termina solo: se queda en pantalla hasta que alguien lo cierra.
 *   - Con teclado lo cierra F12 (arriba), y la consola no se atiende: el F12 y las teclas serian de ella, y lo que
 *     imprime caeria sobre la ventana.
 *   - Por el puerto serie, o en el arranque sin nadie, no hay F12: hasta el 2026-12-30 la consola quedaba muda hasta
 *     reiniciar (S-059).  Ahi se atiende igual que con un atacante adentro, y lo cierra `kill`.
 * Los programas que terminan solos siguen con orch_fault_loop: el pedido siguiente espera su turno, que es lo que
 * ordena al guion. */
void orch_operator_app_loop(void)
{
    g_operator_app = !kbd_present();
    orch_fault_loop(orch_get_fault_ep());
    g_operator_app = false;
}
