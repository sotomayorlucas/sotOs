/*
 * sotOs · orchestrator · multi-sotBox slot table.
 *
 * Each running sotBox occupies one slot.  The slot index + 1 is the
 * badge on the fault EP, so the fault loop can identify which
 * lucas_state_t to dispatch the syscall against.
 *
 * For L3a-T7 the table holds POINTERS to lucas_state_t instances
 * (the structs themselves live on the caller's stack inside
 * lucas_run_l1).  T9+ will move the instances into the table when
 * we add fork() · child sotBoxes need a longer-lived home.
 *
 * L3b-T1: also holds the shared fault EP singleton.
 * L3b-T2: sotbox_try_wakeup_waiter for blocking wait4.
 */

#include <orch/sotbox.h>
#include <orch/proto.h>
#include <sotos/pidrand.h>   /* PIDUNI · synthetic_pid -> display_pid is this map */
#include <lucas/procd_view.h>
#include <procd/proc.h>
#include <orch/arena.h>
#include <vka/capops.h>
#include <vka/object.h>      /* P2a · vka_free_object */
#include <vspace/vspace.h>   /* P2a · vspace_t */
#include <sel4/sel4.h>
#include <sotnet/synth.h>
#include <orch/pipe.h>
#include <sottrace/trace.h>
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */
#include <stdio.h>
#include <stdbool.h>
#include <string.h>

/* P2a · safe client-vspace reclaim (spawn.c — needs orch's g_parent_vspace). */
extern void orch_reclaim_client_vspace(vspace_t *client_abs);

static lucas_state_t *g_slots[SOTBOX_MAX_SLOTS];

/* L3b-T4: slot accessor for pipe.c (avoids extern on the static array). */
lucas_state_t *sotbox_get_slot(int i) {
    if (i < 0 || i >= SOTBOX_MAX_SLOTS) return NULL;
    return g_slots[i];
}

/* Strong override of sottrace's weak stub: the tier stamped on each trace
 * event is the one its sotbox had when it was emitted. */
int sottrace_slot_tier(int slot) {
    lucas_state_t *st = sotbox_get_slot(slot);
    return st ? st->tier : 0;
}

/* Curvature-anomaly exemption (strong override of the weak stub in
 * src/sotfs/graph_curvature.c): true when `pid` is a live package-manager box
 * (apk/apt pool · pkg_install set) o una caja TRUSTED.  Self-clearing — when
 * the box reaps it leaves g_slots, so no stale pid stays exempt.
 *
 * POR QUE SE AGREGO `trusted`, con la medicion que lo obligo. La Regla 1
 * reescrita (drenaje: una cadena de borrados en un mismo directorio) disparo
 * CUATRO veces en un arranque completo. Una era el fixture. Las otras tres
 * eran dpkg:
 *
 *     κ0=8   /usr/share/doc/hello/*.dpkg-tmp     (limpieza de temporales)
 *     κ0=7   /var/lib/dpkg/updates/0001,0002...  (limpieza del journal)
 *     κ0=12  una corrida de renames sobre existentes
 *
 * Tres de cada cuatro alertas falsas es exactamente como muere un detector:
 * el operador aprende a ignorar el marcador. Y la topologia NO puede
 * separarlas · un package manager vaciando un directorio de temporales deja
 * la misma forma que un ransomware vaciando uno de documentos. Lo unico que
 * las distingue es la PROCEDENCIA, que el honeypot conoce gratis.
 *
 * `trusted` es la propiedad correcta y no un parche por nombre: dpkg llega
 * por install_run (orch/main.c:1500), que spawnea con trusted=true, o sea que
 * es el honeypot corriendo sus propias herramientas · la misma categoria que
 * pid==0. Ademas lucas_set_tier ya se niega a promover una caja trusted
 * (functor.c:54), asi que la alerta ahi no contenia nada: era ruido puro.
 *
 * LO QUE ESTO CIEGA, dicho de frente: quien logre correr codigo en una caja
 * trusted drena sin alerta. Si un atacante llego ahi ya derroto la maquinaria
 * de tiers entera, y esta regla no es el control que importa en ese caso.
 * El drenaje igual queda en el log, etiquetado (exento). */
int sotfs_curvature_exempt(uint32_t pid) {
    if (pid == 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        if (st && (uint32_t)st->synthetic_pid == pid && (st->pkg_install || st->trusted))
            return 1;
    }
    return 0;
}

/* wait4 · is `synthetic_pid` backed by a REAL running sotbox (a live TCB)?
 * A canary-shell real-fork child (dpkg-deb's decompressor/tar) is announced to
 * procd as FPROC_SYNTH_FORK yet DOES run for real — so wait4's "synth child →
 * return 0" shortcut must NOT fire for it (it made dpkg-deb's blocking
 * waitpid(tar) return 0 → "wait for tar subprocess failed: Success").  True iff
 * some slot carries this synthetic_pid with a live client_tcb. */
int sotbox_pid_has_real_tcb(int synthetic_pid) {
    if (synthetic_pid <= 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        /* No cast: lucas_state_t::synthetic_pid is `int` (lucas/state.h), so the
         * (uint32_t) that used to sit on the right was what CREATED the
         * signedness mismatch rather than silencing one. */
        if (st && st->synthetic_pid == synthetic_pid && st->client_tcb)
            return 1;
    }
    return 0;
}

/*
 * S-PID · Translate a synthetic_pid (anomaly-ring index, slot+1) to the random
 * display_pid the sotbox sees through getpid().  Returns 0 if synthetic_pid is
 * out of range or the slot is empty.  Used at display-time (anomaly-log
 * reply build) to attach OBSD- display values without disturbing the
 * load-bearing synthetic_pid index in producer call sites.
 */
uint32_t sotbox_synthetic_to_display_pid(uint32_t synthetic_pid) {
    if (synthetic_pid == 0 || synthetic_pid > SOTBOX_MAX_SLOTS) return 0;
    lucas_state_t *st = sotbox_get_slot((int)synthetic_pid - 1);
    if (!st) return 0;
    return (uint32_t)st->display_pid;
}

/* PIDUNI · the same translation, but INDEPENDENT of whether the slot is still
 * occupied.
 *
 * The function above deliberately returns 0 for a freed slot, and a caller
 * relies on it: sotshell/main.c:494 reads display_pid==0 in an anomaly-log
 * entry as "the slot has been freed since the event was recorded". That is a
 * useful signal and it is not being taken away. But a pid that CROSSES TO THE
 * GUEST cannot go blank just because the process it names has exited -- wait4
 * returns the pid of a child that is, by definition, already dead.
 *
 * There is no table to consult and no lifetime to worry about, because the map
 * is a pure function: every one of the eight assignment sites in the tree
 * computes display_pid as sotos_pid_display(synthetic_pid), and pidrand.h
 * declares that generator stateless and keyed only on synthetic_pid. So the
 * translation is the generator itself, and the inverse is a scan of the eight
 * possible inputs. */
/* 9w · identidad de proceso, semilla del arranque y display.
 *
 * synthetic_pid sigue siendo slot+1: es el handle de RANURA y lo usan badges,
 * procd, WAL y el operador. La identidad de PROCESO es proc_id, monotonica,
 * asignada en sotbox_alloc_slot, por la que van la tabla de zombies y el
 * matching de wait4. El display (lo que ve el invitado) sale de proc_id.
 *
 * SECUENCIAL, no hash: Linux asigna pids con last_pid++, asi que tres hijos
 * seguidos son N, N+1, N+2. Un salto aleatorio por fork es otro tell. La base
 * es por arranque (de la semilla), en [1000, 20000): por encima de los
 * demonios de la persona (sshd 455, postgres 5xx, sshd:root 847) y por
 * debajo de pid_max. Envuelve en 32768 como el kernel.
 *
 * Todo vive aca y no en pidrand.c porque sotos-string la linkean PDs que no
 * tienen tabla de sotboxes; el hash de pidrand queda para los pids de procd
 * sin sotbox (truth_core). */
static uint64_t g_pid_seed     = SOTOS_PIDRAND_SEED;
static uint32_t g_pid_base     = 1000u;
static uint32_t g_next_proc_id = 1u;

void sotos_pid_seed_boot(uint64_t seed) {
    if (!seed) return;
    g_pid_seed = seed;
    g_pid_base = 1000u + (sotos_pid_display_keyed(seed, 0) - 1000u) % 19000u;
}

uint32_t sotos_pid_display(uint32_t procd_pid) {
    return sotos_pid_display_keyed(g_pid_seed, procd_pid);
}

static uint32_t pid_display_from_proc_id(uint32_t proc_id) {
    return 1000u + ((g_pid_base - 1000u) + proc_id) % 31768u;   /* [1000, 32768) */
}
uint32_t sotbox_pid_display_probe(uint32_t proc_id) { return pid_display_from_proc_id(proc_id); }

uint32_t sotbox_pid_display_for(lucas_state_t *st) {
    if (!st) return 0;
    if (st->proc_id == 0) st->proc_id = g_next_proc_id++;   /* red: un st que no paso por alloc */
    return pid_display_from_proc_id(st->proc_id);
}

/* El display del ocupante VIVO de una ranura, o 0. Ya no sirve para un hijo
 * muerto: para eso esta el display anotado en su entrada de zombie. */
uint32_t sotbox_pid_display_of(uint32_t synthetic_pid) {
    if (synthetic_pid == 0 || synthetic_pid > SOTBOX_MAX_SLOTS) return 0;
    lucas_state_t *st = g_slots[synthetic_pid - 1];
    return st ? sotbox_pid_display_for(st) : 0;
}

/* Inverso sobre los VIVOS: display -> synthetic (ranura+1), o 0. Es lo que
 * necesita kill(): un objetivo vivo. wait4 usa sotbox_pid_arg_to_key. */
uint32_t sotbox_display_to_synthetic_pid(uint32_t display_pid) {
    if (display_pid == 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        if (st && sotbox_pid_display_for(st) == display_pid) return (uint32_t)i + 1u;
    }
    return 0;
}

/* PIDUNI · accept a pid argument from the guest in EITHER space.
 *
 * The guest should only ever hold display pids once fork() returns them. This
 * still accepts a raw synthetic pid, and that is not politeness: a sotbox that
 * was forked BEFORE this change, a fixture that hardcodes a small pid, and the
 * `kill 1`-style commands in the demo scripts all pass 1..8. Rejecting them
 * would turn a cosmetic unification into a behaviour change in kill() and
 * wait4(), which is a much larger blast radius than the tell being closed.
 *
 * The two spaces cannot collide: sotos_pid_display never returns below 1000
 * (pidrand.h), and synthetic pids never exceed SOTBOX_MAX_SLOTS. Negative and
 * zero values (wait4's -1 = any child, kill's 0 = process group) pass through
 * untouched -- they are not pids. */
/* PIDUNI · the display pid of whichever sotbox owns this procd slot, or 0 if
 * no live sotbox does.
 *
 * procd mints its OWN pid from a monotonic counter that has nothing to do with
 * slot+1, so /proc and `ps` -- which render from procd -- were showing a third
 * number for a process whose getpid() said something else entirely. A guest
 * could create a child, be handed one pid by fork(), and find no such entry in
 * /proc.
 *
 * Resolved here rather than by teaching procd about display pids: orch already
 * holds both halves (every sotbox records its procd_slot), so this needs no
 * protocol change, no ABI field, and no second writer of a value that must
 * agree with getpid(). Eight iterations, cold path. */
static uint32_t zombie_display_for_procd(uint32_t slot);
uint32_t sotbox_display_pid_for_procd_slot(uint32_t procd_slot) {
    if (procd_slot == 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (st && st->procd_slot == procd_slot)
            return (uint32_t)st->display_pid;
    }
    return zombie_display_for_procd(procd_slot);
}

/* UN `pid_t` ES DE 32 BITS.  El registro del syscall trae el valor en los 32 bajos y NO define los altos: Linux los ignora (`(pid_t)`), y una libc que pasa el -1 de
 * `waitpid(-1, ...)` con un `mov $-1, %edi` deja 0x00000000ffffffff.  Sin truncar, ese «cualquier hijo» se leia como el pid 4294967295: ningun hijo tiene ese pid, wait4 daba ECHILD
 * de inmediato y el shell seguia sin esperar (bash 4.4 de la persona SUSE: `sleep 3` devolvia el prompt al instante y la salida de `cat` llegaba con un comando de retraso). */
static int64_t pid_arg_as_pid_t(int64_t pid) { return (int64_t)(int32_t)pid; }

int64_t sotbox_pid_arg_to_synthetic(int64_t pid) {
    pid = pid_arg_as_pid_t(pid);
    if (pid <= 0) return pid;
    if (pid <= (int64_t)SOTBOX_MAX_SLOTS) return pid;      /* already synthetic */
    uint32_t s = sotbox_display_to_synthetic_pid((uint32_t)pid);
    return s ? (int64_t)s : pid;                           /* unknown · unchanged */
}

/* 9w · wait4 traduce a IDENTIDAD (proc_id), no a ranura: el hijo que se espera
 * puede estar muerto y su ranura reasignada. Vivos primero, zombies despues.
 * Un synthetic chico (1..8) nombra al ocupante vivo de esa ranura, o al zombie
 * que salio de ella. Lo desconocido pasa sin cambios, como antes. */
static uint32_t sotbox_zombie_key_of_display(uint32_t display_pid);
static uint32_t sotbox_zombie_key_of_synthetic(uint32_t synthetic_pid);
int64_t sotbox_pid_arg_to_key(int64_t pid) {
    pid = pid_arg_as_pid_t(pid);
    if (pid <= 0) return pid;
    if (pid <= (int64_t)SOTBOX_MAX_SLOTS) {
        lucas_state_t *st = g_slots[pid - 1];
        if (st) { (void)sotbox_pid_display_for(st); return (int64_t)st->proc_id; }
        uint32_t z = sotbox_zombie_key_of_synthetic((uint32_t)pid);
        return z ? (int64_t)z : pid;
    }
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        if (st && sotbox_pid_display_for(st) == (uint32_t)pid) return (int64_t)st->proc_id;
    }
    uint32_t z = sotbox_zombie_key_of_display((uint32_t)pid);
    return z ? (int64_t)z : pid;
}

/* Twin de sotbox_pid_has_real_tcb por identidad. */
int sotbox_key_has_real_tcb(int key) {
    if (key <= 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        if (st && (int)st->proc_id == key && st->client_tcb) return 1;
    }
    return 0;
}

/* L3b-T1: shared fault EP for all sotBoxes. */
static seL4_CPtr g_orch_fault_ep = 0;

void orch_set_fault_ep(seL4_CPtr ep) { g_orch_fault_ep = ep; }
seL4_CPtr orch_get_fault_ep(void) { return g_orch_fault_ep; }

/* sotFS--Phase-B · STO server endpoint delegated from root at BOOTSTRAP.
 * 0 = not delegated (falls back to in-process counter in sto_local.c). */
static seL4_CPtr g_sto_ep = 0;

void orch_set_sto_ep(seL4_CPtr ep) { g_sto_ep = ep; }
seL4_CPtr orch_get_sto_ep(void) { return g_sto_ep; }

/* The UNBADGED STO listen endpoint (orch-owned · the cap orch_spawn_native
 * returned before orch minted its own 0xA003-badged copy).  Kept so orch can
 * mint a DISTINCT per-bench session badge from it — seL4 forbids re-badging an
 * already-badged cap, so the benches' sessions must derive from this unbadged
 * source, not from g_sto_ep. 0 = not available. */
static seL4_CPtr g_sto_listen_ep = 0;
void orch_set_sto_listen_ep(seL4_CPtr ep) { g_sto_listen_ep = ep; }
seL4_CPtr orch_get_sto_listen_ep(void) { return g_sto_listen_ep; }


/* §5a · FIVE DISJOINT FRAGMENTS, and a lookup by port.
 *
 * There is deliberately no "the IOPort cap" any more. orch used to hold one cap
 * for 0x0000-0xFFFF and hand copies of it to every natively spawned child; the
 * two ports a child actually reads had to be cut OUT of orch's range, because
 * seL4 refuses to issue a range overlapping a live one (isIOPortRangeFree ->
 * seL4_RevokeFirst) and offers no way to narrow a cap by derivation.
 *
 * The consequence worth keeping: a port orch was never given now resolves to 0,
 * so the access fails at the call site instead of succeeding quietly. The old
 * shape could not express "not allowed" at all. */
static struct { uint16_t first, last; seL4_CPtr cap; } g_io[ORCH_IO_PORT_CAPS];
static int g_io_n = 0;

/* H1 · what root issued: one cap per range orch drives (src/root/main.c). */
void orch_set_io_port_caps(const uint64_t *first, const uint64_t *last,
                           const uint64_t *slot, int n) {
    g_io_n = 0;
    for (int i = 0; i < n && g_io_n < ORCH_IO_PORT_CAPS; ++i) {
        if (slot[i] == 0) continue;
        g_io[g_io_n].first = (uint16_t)first[i];
        g_io[g_io_n].last  = (uint16_t)last[i];
        g_io[g_io_n].cap   = (seL4_CPtr)slot[i];
        g_io_n++;
    }
}

/* The one entry point for an I/O port access in orch. Returns 0 when no cap
 * covers `port`, which callers must treat as "not permitted" -- every seL4
 * IOPort invocation on cap 0 fails, so a missed check is loud, not silent. */
seL4_CPtr orch_io_cap_for_port(uint16_t port) {
    for (int i = 0; i < g_io_n; ++i)
        if (port >= g_io[i].first && port <= g_io[i].last)
            return g_io[i].cap;
    return 0;
}

/* A cap for exactly one port: what a child may be handed. */
static seL4_CPtr io_cap_exact(uint16_t port) {
    for (int i = 0; i < g_io_n; ++i)
        if (g_io[i].first == port && g_io[i].last == port)
            return g_io[i].cap;
    return 0;
}

/* The two the child may be given · spawn_native copies exactly these. */
seL4_CPtr orch_get_uart_data_cap(void) { return io_cap_exact(0x3F8); }
seL4_CPtr orch_get_uart_lsr_cap(void)  { return io_cap_exact(0x3FD); }

/* A3-Phase-B · external anomaly process event EP.
 * orch sends ORCH_OP_ANOMALY_EVENT to this EP when anomaly_on_write fires.
 * 0 = anomaly process not yet spawned (in-orch fallback rule still runs). */
static seL4_CPtr g_anomaly_ep = 0;

void orch_set_anomaly_ep(seL4_CPtr ep) { g_anomaly_ep = ep; }

/* When a TRUSTED Tier-0e egress handler runs, its network activity happens
 * INSIDE the orch process (the handler drives a nested fault loop on
 * orch_get_fault_ep, NOT the main dispatch).  A synchronous
 * seL4_Call(anomaly_ep) from that context lets anomaly-ext re-enter orch via
 * seL4_Call(orch_ep, ORCH_OP_PROMOTE_TIER) (TCP_OPEN / NET_PRECOMMIT-Rule-D /
 * CURVATURE auto-promote) — but the nested egress fault loop never services
 * orch_ep, so anomaly-ext blocks off its seL4_Recv and the NEXT net event's
 * Call(anomaly_ep) from orch deadlocks.  (Exposed by `pip install`, the first
 * guest to do two DNS resolutions / TCP opens in one egress handler.)  The
 * trusted egress client is OURS, not attacker-controlled, so it is exempt
 * from the malware auto-promote heuristics anyway: while it runs, report the
 * anomaly EP as absent so every emit site (all guard on `ep != 0`) cleanly
 * skips its Call and proceeds with the default COMMIT. */
int g_egress_trusted_active = 0;
seL4_CPtr orch_get_anomaly_ep(void) {
    return g_egress_trusted_active ? 0 : g_anomaly_ep;
}

/* sotNet- Phase 3-A · sotOs-net-synth process event EP (Path D).
 * synth_record_redirect() sends ORCH_OP_SYNTH_REDIRECT on this EP.
 * 0 = synth server not yet spawned (Phase 3-A disabled). */
static seL4_CPtr g_synth_event_ep = 0;

void orch_set_synth_event_ep(seL4_CPtr ep) { g_synth_event_ep = ep; }
seL4_CPtr orch_get_synth_event_ep(void) { return g_synth_event_ep; }

int sotbox_alive_count(void) {
    int n = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i)
        if (g_slots[i] != NULL) ++n;
    return n;
}

/* Bug #8 · true iff some OTHER live sotbox is a forked TEXT sharer that holds
 * RO cap-copies of owner_slot's owned (cookie != 0) TEXT frames.  An execve
 * full-reload must NOT reclaim such a vspace: sel4utils tear_down would
 * vka_utspace_free the owned TEXT untyped, dangling the sharer's copies (the
 * v1.0.0 freeze UAF).  Mirrors the ordered-teardown sharer scan above. */
int sotbox_has_live_text_sharer(int owner_slot) {
    if (owner_slot < 0 || owner_slot >= SOTBOX_MAX_SLOTS) return 0;
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        if (s == owner_slot) continue;
        lucas_state_t *sh = g_slots[s];
        if (sh && sh->forked && sh->seL4_objects_owned &&
            sh->text_owner_slot == owner_slot)
            return 1;
    }
    return 0;
}

int sotbox_alloc_slot(lucas_state_t *st) {
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        if (g_slots[i] == NULL) {
            g_slots[i] = st;
            /* 9w · proceso nuevo, identidad nueva. display_pid a 0 para que el
             * sitio que asigna (o el re-calculo perezoso) la derive de proc_id;
             * `*child = *parent` en fork.c corre ANTES de este alloc y habia
             * copiado el display del padre. */
            if (st) { st->proc_id = g_next_proc_id++; st->display_pid = 0; }
            return i;
        }
    }
    return -1;
}

void sotbox_free_slot(int slot) {
    if (slot >= 0 && slot < SOTBOX_MAX_SLOTS) {
        /* The pid this slot carried (synthetic_pid IS slot+1) is about to be
         * handed to whoever lands here next.  sotnet's recv queue is keyed by
         * pid alone, so anything still queued would be DELIVERED TO A DIFFERENT
         * sotBox — a leak across contained clients.  Purge it at the same point
         * the slot is released, the way sotbox_clear_zombie purges the zombie
         * table when a pid is reborn. */
        { extern int sotnet_recv_flush_pid(uint32_t pid);
          int dropped = sotnet_recv_flush_pid((uint32_t)(slot + 1));
          if (dropped)
              printf("[sotnet] slot=%d freed · dropped %d undelivered datagram(s) "
                     "for pid=%d (no inheritance by the next occupant)\n",
                     slot, dropped, slot + 1); }
        g_slots[slot] = NULL;
    }
}

void sotbox_drop_waiting_reply_cap(lucas_state_t *st) {
    if (!st || st->waiting_reply_cap == 0 || !st->vka) return;
    cspacepath_t rp;
    vka_cspace_make_path(st->vka, st->waiting_reply_cap, &rp);
    seL4_CNode_Delete(rp.root, rp.capPtr, rp.capDepth);
    sotos_cap_release(st, st->waiting_reply_cap, "drop_waiting_reply_cap");
    vka_cspace_free(st->vka, st->waiting_reply_cap);
    /* Un park que nombraba ESTA cap tiene que dejar de nombrarla, o su
     * lucas_park_clear la libera de nuevo · ver lucas_parks_forget_cap. */
    lucas_parks_forget_cap(st, st->waiting_reply_cap);
    st->waiting_reply_cap = 0;
}

void sotbox_set_state(lucas_state_t *st, sotbox_state_t next_state) {
    if (!st) return;
    sotbox_state_t old_state = st->state;
    st->state = next_state;
    if (old_state != next_state) {
        trace_emit_lifecycle_state(st->slot_index, (uint32_t)st->synthetic_pid,
                                   (uint32_t)old_state, (uint32_t)next_state);
        /* CPU consumida (jobctl.c): salir de una espera es volver a correr en
         * usuario.  Es el UNICO punto comun a todos los despertadores. */
        if (next_state == SOTBOX_STATE_RUNNING) {
            extern void lucas_cpu_mark_running(lucas_state_t *);
            lucas_cpu_mark_running(st);
        }
    }
}

void sotbox_resource_snapshot(lucas_state_t *st, sotbox_resource_counts_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!st) return;
    for (int fd = 0; fd < LUCAS_MAX_FDS; ++fd) {
        if (st->fds[fd].kind == LUCAS_FD_INVALID) continue;
        ++out->open_fds;
        switch (st->fds[fd].kind) {
        case LUCAS_FD_VFS:
            ++out->vfs_fds;
            break;
        case LUCAS_FD_SOCKET:
            ++out->socket_fds;
            break;
        case LUCAS_FD_PIPE_READ:
        case LUCAS_FD_PIPE_WRITE:
            ++out->pipe_fds;
            break;
        default:
            break;
        }
    }
    for (int lr = 0; lr < LUCAS_MAX_LAZY_REGIONS; ++lr) {
        if (st->lazy_regions[lr].in_use) ++out->lazy_regions;
    }
    if (st->saved_reply_cap) ++out->reply_caps;
    if (st->waiting_reply_cap) ++out->reply_caps;
    if (st->pipe_reply_cap) ++out->reply_caps;
    if (st->console_reply_cslot) ++out->reply_caps;
    out->threads = (uint16_t)(st->n_threads + (st->client_tcb ? 1 : 0));
    out->arena_attached = st->arena ? 1u : 0u;
}

uint16_t sotbox_resource_critical_residuals(const sotbox_resource_counts_t *resources)
{
    if (!resources) return 0;
    uint32_t total = (uint32_t)resources->reply_caps +
                     (uint32_t)resources->threads +
                     (uint32_t)resources->arena_attached;
    return total > UINT16_MAX ? UINT16_MAX : (uint16_t)total;
}

/* P2a · orch-owned shm pools etc. attached to a sotbox.  A later P2a task
 * defines the real implementation in the lucas lib; this weak empty stub lets
 * sotbox_destroy link now and is overridden at link time by the strong def. */
__attribute__((weak)) void lucas_free_owned_frames(lucas_state_t *st) { (void)st; }

/*
 * sotbox_destroy — P2a zero-leak teardown.  Manually reclaims every seL4
 * object the reaped sotbox owns so the allocman pool returns to baseline.
 *
 * CRITICAL · the reaped sotbox is NOT a sel4utils_process_t.  Its objects were
 * vka_alloc_*'d one-by-one in create_client_vspace + lucas_client_setup, and
 * the full vka_object_t (incl. the .ut allocman cookie) was captured on the
 * lucas_state_t at that time.  vka_free_object dereferences .ut to return the
 * untyped, so we MUST free the captured originals — a hand-built {.cptr,.ut=0}
 * would NULL-deref the allocator.  Every free is guarded on cptr != 0 so a
 * spawn-FAILURE state (objects never built · seL4_objects_owned==0) and a
 * partially-built one stay safe.
 */
void sotbox_destroy(int slot) {
    if (slot < 0 || slot >= SOTBOX_MAX_SLOTS) return;
    lucas_state_t *st = g_slots[slot];
    if (!st || !st->seL4_objects_owned) return;

    /* El estado de una caja daVE vuelve a su pool AQUI, que es el unico sitio
     * por donde pasa TODA la destruccion.
     *
     * La primera version lo soltaba solo en el camino de NtTerminateProcess, y
     * una caja que muere por un fault —que es como termina un binario que
     * encuentra un defecto, o sea el caso normal de un oraculo— no lo soltaba.
     * El pool se agotaba en la tercera corrida y el sintoma aparecia en un
     * binario que no tenia nada que ver. */
    { extern void dave_box_reap(lucas_state_t *); dave_box_reap(st); }

    /* El que espera a este box (python y los demas pools) termina AHORA, con
     * el codigo del box · ver lucas_pool_waiter_release.  Aca y no en
     * exit_group: un box que muere por un fault no pasa por exit_group, y el
     * que esperaba quedaria colgado para siempre — con la sesion SSH adentro. */
    if (st->pool_waiter_pid) {
        extern void lucas_pool_waiter_release(int, int, int);
        int code = st->exited ? st->exit_code : 139;
        /* Si el box murio por una señal (^C), el que espera tambien: ash mira
         * WIFSIGNALED para el salto de linea despues de "^C". */
        if (st->exited && st->exit_signal) {
            extern void sotbox_set_exit_signal(int);
            lucas_state_t *w = (st->pool_waiter_slot >= 0 && st->pool_waiter_slot < SOTBOX_MAX_SLOTS)
                             ? g_slots[st->pool_waiter_slot] : NULL;
            if (w && w->synthetic_pid == st->pool_waiter_pid && !w->exited) {
                w->exit_signal = st->exit_signal;
                sotbox_set_exit_signal(st->exit_signal);
            }
        }
        lucas_pool_waiter_release(st->pool_waiter_slot, st->pool_waiter_pid, code);
        st->pool_waiter_pid = 0;
    }

    /* P2b · forked children now acquire their OWN arena (fork.c), and the shared-TEXT
     * cap-copies live in the child arena's cslot range so the uniform delete-sweep in
     * sotbox_arena_revoke reclaims them.  So a forked child is reclaimed like any sotbox;
     * only a truly arena-less state (no arena to revoke) is skipped. */
    if (!st->arena) {   /* no arena → nothing to revoke */
        return;
    }

    sotbox_set_state(st, SOTBOX_STATE_REAPING);

    /* Teorema 1 · la mitad ejecutable, en el unico punto por el que pasa
     * TODA sotBox al morir.  Si esta linea no aparece en el log de serie, la
     * instrumentacion no corrio y "cero violaciones" no significa nada. */
    sotos_cap_report();

    /* Los timerfd que esta caja nombraba (tabla global, timers.c) · ANTES de soltar
     * las descripciones: el indice del timer vive en el cursor de la descripcion. */
    { extern void lucas_timerfd_box_teardown(lucas_state_t *); lucas_timerfd_box_teardown(st); }
    { extern void lucas_inotify_box_teardown(lucas_state_t *); lucas_inotify_box_teardown(st); }   /* idem · inotify.c */
    /* Las descripciones de archivo que esta caja nombraba (tabla global, ofd.c):
     * un close() nunca corrio para ellas y otra caja puede seguir usandolas. */
    { extern void lucas_ofd_box_teardown(lucas_state_t *); lucas_ofd_box_teardown(st); }

    /* Cerrar los fds de pipe ANTES de destruir la caja.
     *
     * sotbox_destroy solo los CONTABA (sotbox_resource_snapshot) y nunca los
     * cerraba, asi que un proceso matado por fault dejaba sus extremos de pipe
     * abiertos para siempre y cualquier par que leyera de ahi colgaba sin EOF.
     *
     * No es solo un caso de test: es un pipeline de shell donde un lado
     * crashea y el otro se queda esperando.  Aparecio midiendo
     * MMapTest.ProtNoneDeath — el hijo muere con SIGSEGV como corresponde, y
     * el padre, que lee el pipe de estado del death test de gtest, no
     * despierta nunca.
     *
     * lucas_pipe_close_writer ya hace lo correcto cuando el ultimo escritor se
     * va: despierta a los lectores con EOF y avisa a epoll/poll/select.  Lo
     * unico que faltaba era llamarlo. */
    {
        int cerrados = 0;
        for (int fd = 0; fd < LUCAS_MAX_FDS; ++fd) {
            if (!st->fds[fd].pipe) continue;
            if (st->fds[fd].kind == LUCAS_FD_PIPE_WRITE) {
                lucas_pipe_close_writer(st->fds[fd].pipe); ++cerrados;
            } else if (st->fds[fd].kind == LUCAS_FD_PIPE_READ) {
                lucas_pipe_close_reader(st->fds[fd].pipe); ++cerrados;
            }
            st->fds[fd].pipe = NULL;
            st->fds[fd].kind = LUCAS_FD_INVALID;
        }
        if (cerrados)
            printf("[p2a] destroy slot=%d · cerrados %d extremo(s) de pipe "
                   "(los pares ven EOF)\n", slot, cerrados);
        /* Lo mismo con los sockets de una caja que muere por señal o fault (el
         * exit normal ya los cierra en lucas_close_all_fds): la conexion TCP, el
         * extremo AF_UNIX/loopback y el listener.  Todos estan contados, asi que
         * cerrar la copia de esta caja no le corta nada a otra que la comparta. */
        extern void lucas_unix_close_fd(lucas_state_t *, int);
        extern void lucas_socket_close_conn(lucas_state_t *, uint64_t);
        int ucerr = 0;
        for (int fd = 0; fd < LUCAS_MAX_FDS; ++fd) {
            if (st->fds[fd].kind != LUCAS_FD_SOCKET) continue;
            lucas_socket_close_conn(st, (uint64_t)fd);
            lucas_unix_close_fd(st, fd);
            st->fds[fd].kind = LUCAS_FD_INVALID;
            ++ucerr;
        }
        if (ucerr)
            printf("[p2a] destroy slot=%d · cerrados %d socket(s)\n", slot, ucerr);
    }

    /* Teorema 1f · los cslots que los parks todavia tengan.  Sin esto una caja
     * destruida con hilos parkeados se los lleva puestos, que es la misma fuga
     * que NoOrphanSlot prohibe, movida del campo compartido a la tabla. */
    { extern void lucas_parks_release_all(lucas_state_t *);
      lucas_parks_release_all(st); }

    sotbox_resource_counts_t pre_resources;
    sotbox_resource_snapshot(st, &pre_resources);
    printf("[p2a] destroy resources slot=%d pid=%d fds=%u vfs=%u sock=%u pipe=%u"
           " lazy=%u replycaps=%u threads=%u arena=%u\n",
           slot, st->synthetic_pid,
           (unsigned)pre_resources.open_fds,
           (unsigned)pre_resources.vfs_fds,
           (unsigned)pre_resources.socket_fds,
           (unsigned)pre_resources.pipe_fds,
           (unsigned)pre_resources.lazy_regions,
           (unsigned)pre_resources.reply_caps,
           (unsigned)pre_resources.threads,
           (unsigned)pre_resources.arena_attached);

    /* M4 · force-free any wl_shm pools this sotbox still owns (exit-with-live-
     * objects).  Run BEFORE arena revoke so the guest vspace is still valid for
     * the per-pool unmap.  The pool frames are orch-root (not arena), so arena
     * revoke would NOT reclaim them — this is the only place they're freed when
     * the client exits without tearing its wl objects down. */
    {
        extern void orch_shm_pool_free_owner(uint32_t);
        orch_shm_pool_free_owner((uint32_t)st->synthetic_pid);
    }

    /* Release the VFS backend handles pinned by this sotbox's lazy file-backed
     * mmaps (one per mapped shared library · skipped at guest close() so faults
     * could still read).  Without this the GLOBAL sysroot/binstore handle pools
     * leak a slot per library per launch — a 57-lib GTK3 app exhausts them.
     * Pure bookkeeping (no cap/vspace ops), so it is order-independent here.
     *
     * ONLY the OWNER releases: a forked child's lazy_regions[] are a verbatim
     * `*child = *parent` copy (fork.c) that ALIAS the parent's pinned global
     * handle slots, so a child releasing them would double-free / UAF the
     * parent's still-live handles.  The ordered teardown reaps forked sharers
     * BEFORE the owner, so skipping the child here and letting the owner release
     * once is correct.  (A child that pins its OWN post-fork handles would leak
     * them — none do today; per-handle refcounting is the full fix.) */
    /* SIEMPRE, no solo el no-forkeado · la funcion ahora libera unicamente las
     * regiones cuyo dueño es ESTA ranura, asi que un hijo suelta las suyas y no
     * toca las que aliasa del padre.  Saltarla entera para los hijos dejaba
     * escapar todo lo que un hijo mapeaba por su cuenta — que hoy es cada
     * comando de una persona glibc. */
    {
        extern void lucas_release_lazy_regions(lucas_state_t *st);
        lucas_release_lazy_regions(st);
    }
    /* Close any still-open VFS fds (non-lazy-pinned) so their pooled backend
     * handles return to the pool.  Safe for forked children too: their VFS
     * handles are independent clones (lucas_dup_vfs_handles), and lazy-pinned
     * fds are skipped (released by the owner's lucas_release_lazy_regions).
     * Without this, a process reaped with open fds (dpkg's fork tree) leaked a
     * sotfs/union pool slot each → later ld-opens failed → exit 127. */
    {
        extern void lucas_release_open_vfs_fds(lucas_state_t *st);
        lucas_release_open_vfs_fds(st);
    }

    if (st->client_tcb) seL4_TCB_Suspend(st->client_tcb);
    {
        extern void lucas_threads_suspend_all(lucas_state_t *st);
        lucas_threads_suspend_all(st);
    }

    vka_t *vka = st->vka;

    /* The badged fault EP is a MINT/copy of orch's shared fault EP — it is NOT a
     * child of the arena untyped, so seL4_CNode_Revoke won't delete it.  Delete
     * the copy explicitly FIRST (its cslot is in the arena range → the bump
     * reset reclaims the slot).  The shared source EP (orch global cspace) is
     * untouched. */
    if (st->fault_ep) {
        cspacepath_t p; vka_cspace_make_path(vka, st->fault_ep, &p);
        seL4_CNode_Delete(p.root, p.capPtr, p.capDepth);
        st->fault_ep = 0;
    }

    /* v1.0-rc1 lifetime fix · ORDERED TEARDOWN.
     *
     * INVARIANT: no runnable TCB may retain an executable translation to frames
     * belonging to an arena that is about to be revoked.  A forked child's
     * TEXT+RODATA (0x400000) is RO cap-COPIES of THIS slot's arena frames
     * (share_region_ro); revoking this arena deletes those frame objects, so any
     * still-runnable sharer would instruction-fetch-fault at its ELF entry
     * (faultIP=0x40017c, ifetch=1) → exit code=139.  Before we revoke, enumerate
     * every live sharer (forked && text_owner_slot == this slot) and tear it down
     * FIRST: suspend its TCB (stop it executing the soon-dead text), then
     * recursively destroy + free its slot.  The sharer has its OWN arena; its
     * text cap-copies live in ITS cslot range, so its own revoke sweep reclaims
     * them — destroying it here is self-contained and does not touch our frames.
     *
     * Recursion is bounded: a sharer's text_owner_slot points at the ROOT owner
     * (inherited transitively in fork.c), never at a sibling, so this loop never
     * re-enters for `slot` and the depth is 1. */
    for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
        if (s == slot) continue;
        lucas_state_t *sh = g_slots[s];
        if (!sh || !sh->forked || sh->text_owner_slot != slot) continue;
        if (!sh->seL4_objects_owned) continue;   /* already torn down */
        /* Primero, lo que haria Linux: el hijo sigue.  Se le copia el texto a su arena (fork.c). */
        {
            extern int sotbox_fork_text_detach(lucas_state_t *);
            int n = sotbox_fork_text_detach(sh);
            if (n >= 0) {
                printf("[p2a] TEXT sharer slot=%d pid=%d · el dueño slot=%d pid=%d se va: %d pagina(s) de texto"
                       " copiadas a su arena · sigue corriendo\n", s, sh->synthetic_pid, slot, st->synthetic_pid, n);
                continue;
            }
        }
        printf("[p2a] ORDERED-TEARDOWN · owner slot=%d pid=%d revoking → first reaping"
               " TEXT sharer slot=%d pid=%d\n",
               slot, st->synthetic_pid, s, sh->synthetic_pid);
        /* Stop the sharer executing the about-to-vanish TEXT before we free it. */
        if (sh->client_tcb) seL4_TCB_Suspend(sh->client_tcb);
        /* Drop any parked kernel reply cap (mirror the fault-loop exit path) -- salvo
         * un cslot PERMANENTE (nanosleep, consola): ese lo recoge la arena, y soltarlo
         * aca lo liberaba dos veces (capinv double-free-cslot, sysfuzz semilla 0x521e:
         * el padre del fuzzer dormia cuando el dueño de su TEXT murio).  La misma
         * guarda que lucas_proc_terminate_by_signal. */
        if (sh->waiting_reply_cap &&
            (sh->waiting_reply_cap == sh->timer_reply_cslot ||
             sh->waiting_reply_cap == sh->console_reply_cslot))
            sh->waiting_reply_cap = 0;
        sotbox_drop_waiting_reply_cap(sh);
        int sh_pid = sh->synthetic_pid;
        sotbox_destroy(s);                  /* recursion depth 1 (root owner only) */
        sotbox_free_slot(s);
        /* Mark exited + record the zombie BEFORE releasing the child_storage idx:
         * fork_release_storage frees sh's child_storage[] slot, after which `sh`
         * may be reused by a future fork — so it must be the LAST touch of `sh`.
         * (Safe today single-threaded, but the order makes the contract explicit.) */
        sh->exited = 1;
        sotbox_record_exit(sh_pid, 137);    /* 128+SIGKILL · reaped with owner */
        sotbox_fork_release_storage(sh);    /* LAST touch of sh (frees its storage idx) */
    }

    /* zero-leak (residual) · free the malloc'd vspace RESERVATION nodes this
     * sotbox accreted during its life (brk/mmap → vspace_reserve_range_at).  They
     * are orch-heap malloc nodes, NOT arena-backed, so the arena revoke below
     * reclaims their frames but never the reservation list itself — each reaped
     * sotbox leaked ~1 node, the slow residual that survived the fork-side
     * reservation fixes.  Do it BEFORE the revoke while the vspace is still valid;
     * it frees metadata only (unmaps nothing).
     *
     * known-gaps §5d · but only free the list we actually OWN.  A vfork child
     * borrows its parent's address space and fork.c deliberately leaves
     * client_vspace_abs pointing at the parent (fork.c:890-900); the binding is
     * made once, on the parent, at lucas_l1.c:64.  Freeing through that alias
     * here frees the LIVE parent's reservation nodes and NULLs its
     * reservation_head — and by this point vfork has already resumed the parent,
     * so it is running against a freed list.  Reachable from an unmodified
     * guest: posix_spawn with a bad path is vfork + _exit, no execve (the
     * fault-loop comment names the case).  The execve path is already safe
     * because it memsets client_vspace_abs at execve.c:1248 before any teardown;
     * the _exit path has no such reset, so the ownership test lives here. */
    if (st->client_vspace_abs.data == (void *)&st->client_vspace_data) {
        extern void orch_free_client_reservations(vspace_t *vspace);
        orch_free_client_reservations(&st->client_vspace_abs);
    } else if (st->client_vspace_abs.data != NULL) {
        /* Expected exactly for a vfork child reaped without execve.  Logged
         * rather than silent: if this ever fires for a box that is NOT a vfork
         * borrower, the reservation nodes leak and we want to see it. */
        printf("[sotbox] destroy slot=%d pid=%d · reservation list is borrowed"
               " (vfork, parent_slot1=%d) · not freeing\n",
               slot, st->synthetic_pid, st->vfork_parent_slot1);
    }

    /* Revoke the arena untyped → TCB, client CNode (+ its EP copy), vspace/PML4,
     * IPC frame, ELF/stack frames, page-table intermediates, client-vspace
     * bookkeeping all gone at once; untyped freeIndex resets; cslot bump resets;
     * arena returns to the free-list. */
    sotbox_arena_revoke(st->arena, st->synthetic_pid);
    st->arena = NULL;
    /* zero-leak · the revoke just freed + unmapped this slot's arena-backed
     * client-vspace bookkeeping leaf frames; reset the slot's bookkeeping window
     * (reuse its address range + PT next spawn) and drop the net page count. */
    extern void orch_vspace_window_release(int slot);
    orch_vspace_window_release(slot);
    st->seL4_objects_owned = 0;
    /* The cap mirror fields now dangle (objects revoked); zero them so nothing
     * re-uses a stale cptr. */
    st->saved_reply_cap = 0;
    st->waiting_reply_cap = 0;
    st->pipe_reply_cap = 0;
    st->console_reply_cslot = 0;
    st->client_tcb = 0; st->client_cnode = 0; st->client_vspace = 0;
    st->client_ipc_buffer_frame = 0;
    sotbox_resource_counts_t post_resources;
    sotbox_resource_snapshot(st, &post_resources);
    uint16_t critical_residuals = sotbox_resource_critical_residuals(&post_resources);
    if (critical_residuals != 0) {
        printf("[p2a] destroy residual-critical slot=%d pid=%d replycaps=%u"
               " threads=%u arena=%u\n",
               slot, st->synthetic_pid,
               (unsigned)post_resources.reply_caps,
               (unsigned)post_resources.threads,
               (unsigned)post_resources.arena_attached);
    }
    sotbox_set_state(st, SOTBOX_STATE_REAPED);
    /* Forensic footer, one line per session, emitted where the record ends.
     *
     * emitted is every event this slot's ring ever published; retained is how
     * many survived the 128-entry window; chain is the rolling fold over ALL of
     * them, including the overwritten ones.  A reader that has the drained
     * events can recompute the fold and compare -- that is the difference
     * between a log nobody can pause (which seL4 already gives) and one that
     * can be shown not to have been edited.
     *
     * emitted > retained is the ring being a ring.  It is printed rather than
     * implied because a forensic report has to state what it does not have.
     *
     * `desde` es el ancla que hace verificable lo que SI se tiene. chain pliega
     * TODOS los eventos, incluidos los desalojados; con lost>0 un lector no
     * puede recomputarlo, porque le faltan entradas. Arrancando de `desde` y
     * plegando las retenidas en orden tiene que llegar a `chain`. Sin eso,
     * chain era un ancla contra la que no se podia anclar nada justamente en
     * las sesiones largas. Ver docs/known-gaps.md 9r. */
    {
        extern void sottrace_ring_integrity(int, uint64_t *, uint64_t *,
                                            uint64_t *, uint64_t *);
        uint64_t em = 0, re = 0, ch = 0, ev = 0;
        sottrace_ring_integrity(slot, &em, &re, &ch, &ev);
        extern void sottrace_forensic_integrity(int, uint64_t *, uint64_t *,
                                                uint64_t *, uint64_t *);
        uint64_t fem = 0, fre = 0, fch = 0, fev = 0;
        sottrace_forensic_integrity(slot, &fem, &fre, &fch, &fev);
        printf("[forensic] slot=%d pid=%d · events=%llu retained=%llu lost=%llu"
               " · chain=%016llx desde=%016llx\n",
               slot, st->synthetic_pid, (unsigned long long)em,
               (unsigned long long)re, (unsigned long long)(em > re ? em - re : 0),
               (unsigned long long)ch, (unsigned long long)ev);
        /* Y el material solo, sin el caudal. Esta es la linea que un lector
         * forense quiere: en las sesiones medidas el ring general perdia el
         * 98% mientras el material eran 34 eventos, asi que este casi nunca
         * deberia mostrar lost>0. Si lo muestra, el ring forense quedo chico
         * y hay que agrandarlo -- por eso se imprime igual. */
        printf("[forensic] slot=%d pid=%d · material=%llu retenido=%llu perdido=%llu"
               " · chain=%016llx desde=%016llx\n",
               slot, st->synthetic_pid, (unsigned long long)fem,
               (unsigned long long)fre,
               (unsigned long long)(fem > fre ? fem - fre : 0),
               (unsigned long long)fch, (unsigned long long)fev);
    }
    printf("[p2a] destroy slot=%d pid=%d · arena revoked\n", slot, st->synthetic_pid);

    /* recon-churn leak telemetry · the [stats] heartbeat is otherwise gated on the
     * soak loop (g_soak_spawn_count, STATS_EVERY=25), which a pure-SSH-recon
     * workload never drives — so such a run emitted only the boot-time iter=1
     * sample and the leak gate starved.  Emit a [stats] line every 25 REAPS too,
     * so box churn (forks/execs/reaps) produces the root_pages timeseries
     * regardless of workload.  The gate compares the FLOOR (min root_pages) of the
     * first vs second half of that series — in-flight boxes inflate root_pages, so
     * a rising idle floor is the true leak signal.  Read-only counters · safe here
     * (the box is fully reaped). */
    {
        extern void orch_emit_stats(uint32_t iter);
        static uint32_t s_reap_stats_n = 0;
        if (++s_reap_stats_n % 25u == 0) orch_emit_stats(s_reap_stats_n);
    }
}

lucas_state_t *sotbox_lookup_by_badge(seL4_Word badge) {
    /* badge = slot_index + 1; badge==0 means unbadged · ignore. */
    if (badge == 0 || badge > SOTBOX_MAX_SLOTS) return NULL;
    int slot = (int)(badge - 1);
    return g_slots[slot];
}

/* Reaped-but-not-yet-waited-for table.  wait4(pid) pops from here.
 * L3a-T9 single-parent assumption; 32 slots give honest headroom so an
 * eviction is a rare, logged event rather than routine. */
#define MAX_ZOMBIES 32
/* parent_pid · the synthetic_pid of the box that forked this child (0 = unknown,
 * only accepted by the bootstrap selftest). wait4/waitpid only reaps a process's
 * OWN direct children, never a grandchild (Linux semantics).  Without it, a
 * busybox shell's wait4(-1) stole apt-get's `dpkg --print-foreign-architectures`
 * grandchild, hanging `apt-get update` (apt parked on a child reaped by the
 * wrong process). */
/* 9w · proc_id y display_pid se ANOTAN al morir, no se recalculan: el mapa
 * dejo de ser puro sobre la ranura. proc_id=0 marca una entrada legada (el
 * selftest REAP_TEST), que se sigue matcheando por pid. */
static struct { int pid; uint32_t proc_id; int display_pid; int exit_code; int exit_signal; int parent_pid; int tier;
                uint32_t parent_proc_id, procd_slot, procd_pid;
                bool waiting; uint64_t seq; } g_zombies[MAX_ZOMBIES];

/* La señal con la que murio el pid, si murio por señal · 0 si salio normal.
 * Se setea junto al exit_code y viaja con el a la tabla de zombies, para que
 * un wait4 posterior pueda armar un wstatus WIFSIGNALED. */
static int g_pending_exit_signal;
void sotbox_set_exit_signal(int sig) { g_pending_exit_signal = sig; }

/* Señal del ultimo pid reapeado por sotbox_reap* · 0 si salio normalmente.
 * Se consulta INMEDIATAMENTE despues del reap, en el mismo camino, que es el
 * unico punto donde hace falta y evita cambiarle la firma a todos los
 * llamadores. */
static int g_last_reap_signal;
int sotbox_last_reap_signal(void) { return g_last_reap_signal; }
static uint64_t g_zombie_seq      = 0;   /* monotonic insertion order */
static uint64_t g_zombies_evicted = 0;   /* total oldest-evictions (honest accounting) */
/* procd can retain a zombie after the bounded wait queue evicts it or its
 * parent exits. Preserve display identity for the lifetime of that procd slot. */
static struct { uint32_t pid, display; } g_procd_displays[PROCD_MAX_PROCS];
/* LOS MUERTOS POR SU PID DE procd · `g_procd_displays` va por SLOT y se pisa cuando el slot se reusa; un grupo de procesos sobrevive a
 * su lider (en Linux el pgid sigue siendo el pid del lider muerto mientras quede un miembro), y su pgid se traducia con
 * sotos_pid_display(procd_pid): un numero que ese proceso NUNCA tuvo.  Este anillo recuerda el par por pid de procd (monotonico: no
 * hay colision) para las ultimas muertes. */
#define DEAD_PIDS_MAX 128
static struct { uint32_t procd_pid, display; } g_dead_pids[DEAD_PIDS_MAX];
static uint32_t g_dead_next;
static void dead_pid_remember(uint32_t procd_pid, uint32_t display)
{
    if (!procd_pid || !display) return;
    g_dead_pids[g_dead_next % DEAD_PIDS_MAX].procd_pid = procd_pid;
    g_dead_pids[g_dead_next % DEAD_PIDS_MAX].display = display;
    ++g_dead_next;
}
/* Y al reves · el pid de procd de un muerto, por el pid de pantalla que tuvo (setpgid(hijo, pgid) con el lider ya muerto). */
uint32_t sotbox_procd_pid_for_dead_display(uint32_t display)
{
    for (uint32_t i = 0; display && i < DEAD_PIDS_MAX; ++i)
        if (g_dead_pids[i].display == display) return g_dead_pids[i].procd_pid;
    return 0;
}
/* El pid de pantalla que TUVO un proceso ya muerto, por su pid de procd · 0 si no se recuerda. */
uint32_t sotbox_display_pid_for_dead_procd_pid(uint32_t procd_pid)
{
    for (uint32_t i = 0; procd_pid && i < DEAD_PIDS_MAX; ++i)
        if (g_dead_pids[i].procd_pid == procd_pid) return g_dead_pids[i].display;
    return 0;
}

static void zombie_put(int pid, uint32_t proc_id, int display_pid, int exit_code, int parent_pid);

void sotbox_record_exit_p(int pid, int exit_code, int parent_pid) {
    zombie_put(pid, 0, 0, exit_code, parent_pid);
}

/* 9w · la version con identidad. Ademas: los zombies cuyo padre es el que
 * acaba de salir se van con el · en Linux init los adopta y los cosecha. Sin
 * esto, y sin el clear_zombie de fork.c (que era el bug), una sesion que
 * lanza hijos sin esperarlos llenaria la tabla y desalojaria zombies buenos. */
/* init cosecha un huerfano.  procd guarda el zombi hasta un wait, y a un huerfano
 * no lo va a esperar nadie: quedaba ZOMBIE para siempre, `ps` lo listaba y la
 * tabla de procd (256) se llenaba -- diez `timeout` seguidos dejan diez vigias
 * cuyo padre (el hijo intermedio del vfork) ya salio.  Se le pide a procd con la
 * ranura del propio zombi, como sotbox_reap_x para los hijos del shell. */
static void zombie_reap_as_init(int i)
{
    if (g_zombies[i].procd_slot && g_zombies[i].procd_pid) {
        extern int orch_procd_wait(uint32_t, int32_t, int32_t, int32_t *, int32_t *);
        int32_t got = 0, status = 0;
        int rc = orch_procd_wait(g_zombies[i].procd_slot, (int32_t)g_zombies[i].procd_pid,
                                 1 /* WNOHANG */, &got, &status);
        if (rc < 0) printf("[orch] init no pudo cosechar pid=%d en procd · rc=%d\n", g_zombies[i].pid, rc);
    }
    g_zombies[i].waiting = false;
}

static int proc_id_alive(uint32_t proc_id)
{
    for (int k = 0; k < SOTBOX_MAX_SLOTS; ++k)
        if (g_slots[k] && !g_slots[k]->exited && g_slots[k]->proc_id == proc_id) return 1;
    return 0;
}

void sotbox_record_exit_x(lucas_state_t *ex, int parent_pid) {
    if (!ex) return;
    /* El SIGCHLD al padre lo manda lucas_signals_child_exited (signals.c), con su
     * siginfo (si_pid, si_status) y despertando la espera en la que este.  Aca se
     * encolaba OTRO sin payload que llegaba primero y coalescia: el padre veia
     * si_pid=0 (sonda: pause-child-signal). */
    zombie_put(ex->synthetic_pid, ex->proc_id, (int)sotbox_pid_display_for(ex),
               ex->exit_code, parent_pid);
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].parent_proc_id == ex->proc_id &&
            g_zombies[i].proc_id != ex->proc_id)
            zombie_reap_as_init(i);
    /* El que sale ya no tiene padre vivo (salio antes): tambien es de init. */
    if (ex->parent_proc_id && !proc_id_alive(ex->parent_proc_id))
        for (int i = 0; i < MAX_ZOMBIES; ++i)
            if (g_zombies[i].waiting && g_zombies[i].proc_id == ex->proc_id) { zombie_reap_as_init(i); break; }
}

static uint32_t sotbox_zombie_key_of_display(uint32_t display_pid) {
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].display_pid == (int)display_pid)
            return g_zombies[i].proc_id;
    return 0;
}
static uint32_t sotbox_zombie_key_of_synthetic(uint32_t synthetic_pid) {
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].pid == (int)synthetic_pid)
            return g_zombies[i].proc_id;
    return 0;
}

static void zombie_put(int pid, uint32_t proc_id, int display_pid, int exit_code, int parent_pid) {
    /* First free slot. */
    for (int i = 0; i < MAX_ZOMBIES; ++i) {
        if (!g_zombies[i].waiting) {
            g_zombies[i].pid        = pid;
            g_zombies[i].proc_id    = proc_id;
            g_zombies[i].display_pid= display_pid;
            g_zombies[i].exit_code  = exit_code;
            g_zombies[i].exit_signal = g_pending_exit_signal;
            /* Consumido · una salida NORMAL posterior no puede heredar la
             * señal de esta.  Es la misma clase de residuo que este campo
             * existe para evitar, un nivel mas abajo. */
            g_pending_exit_signal = 0;
            g_zombies[i].parent_pid = parent_pid;
            lucas_state_t *ex = pid > 0 && pid <= SOTBOX_MAX_SLOTS ? g_slots[pid - 1] : NULL;
            lucas_proc_view_t pv;
            g_zombies[i].parent_proc_id = ex && ex->proc_id == proc_id ? ex->parent_proc_id : 0;
            g_zombies[i].procd_slot = ex && ex->proc_id == proc_id ? ex->procd_slot : 0;
            g_zombies[i].tier = ex && ex->proc_id == proc_id ? ex->tier : 0;
            g_zombies[i].procd_pid = g_zombies[i].procd_slot &&
                lucas_proct_load(g_zombies[i].procd_slot, &pv) == 0 && pv.valid ? pv.synthetic_pid : 0;
            if (g_zombies[i].procd_pid && g_zombies[i].procd_slot < PROCD_MAX_PROCS) {
                g_procd_displays[g_zombies[i].procd_slot].pid = g_zombies[i].procd_pid;
                g_procd_displays[g_zombies[i].procd_slot].display = (uint32_t)display_pid;
            }
            dead_pid_remember(g_zombies[i].procd_pid, (uint32_t)display_pid);
            g_zombies[i].waiting    = true;
            g_zombies[i].seq        = ++g_zombie_seq;
            return;
        }
    }
    /* Full · evict the OLDEST waiting zombie (smallest seq) so the NEW exit is
     * never lost — the newest exit is the one most likely to be waited on.
     * Primero la HISTORIA: una entrada con parent_pid 0 (una caja de primer nivel, la lanzo orch) no la cosecha
     * ningun wait4 (zombie_owned_by) y queda solo para `sotctl list`.  Las cajas de la vitrina de daVE del arranque
     * llenaban la tabla y cada salida siguiente desalojaba la mas vieja, aunque fuera el hijo que un shell todavia
     * iba a esperar.  Desalojar historia no se anuncia; perder el estado de un hijo, si. */
    int oldest = -1;
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].parent_pid == 0 && (oldest < 0 || g_zombies[i].seq < g_zombies[oldest].seq)) oldest = i;
    const int history = oldest >= 0;
    if (!history) {
        oldest = 0;
        for (int i = 1; i < MAX_ZOMBIES; ++i)
            if (g_zombies[i].seq < g_zombies[oldest].seq) oldest = i;
    }
    ++g_zombies_evicted;
    if (!history)
        printf("[sotbox] zombie table full · evicted oldest pid=%d (evicted %lu total) to record pid=%d\n",
               g_zombies[oldest].pid, (unsigned long)g_zombies_evicted, pid);
    g_zombies[oldest].pid        = pid;
    g_zombies[oldest].proc_id    = proc_id;
    g_zombies[oldest].display_pid= display_pid;
    g_zombies[oldest].exit_code  = exit_code;
    g_zombies[oldest].exit_signal = g_pending_exit_signal;
    g_pending_exit_signal = 0;   /* consumido · ver arriba */
    g_zombies[oldest].parent_pid = parent_pid;
    lucas_state_t *ex = pid > 0 && pid <= SOTBOX_MAX_SLOTS ? g_slots[pid - 1] : NULL;
    lucas_proc_view_t pv;
    g_zombies[oldest].parent_proc_id = ex && ex->proc_id == proc_id ? ex->parent_proc_id : 0;
    g_zombies[oldest].procd_slot = ex && ex->proc_id == proc_id ? ex->procd_slot : 0;
    g_zombies[oldest].tier = ex && ex->proc_id == proc_id ? ex->tier : 0;
    g_zombies[oldest].procd_pid = g_zombies[oldest].procd_slot &&
        lucas_proct_load(g_zombies[oldest].procd_slot, &pv) == 0 && pv.valid ? pv.synthetic_pid : 0;
    if (g_zombies[oldest].procd_pid && g_zombies[oldest].procd_slot < PROCD_MAX_PROCS) {
        g_procd_displays[g_zombies[oldest].procd_slot].pid = g_zombies[oldest].procd_pid;
        g_procd_displays[g_zombies[oldest].procd_slot].display = (uint32_t)display_pid;
        dead_pid_remember(g_zombies[oldest].procd_pid, (uint32_t)display_pid);
    }
    g_zombies[oldest].waiting    = true;
    g_zombies[oldest].seq        = ++g_zombie_seq;
}

/* Keep the guest PID while procd retains this incarnation, including zombies.
 * A reused procd slot must never inherit the old display PID. */
static uint32_t zombie_display_for_procd(uint32_t slot) {
    lucas_proc_view_t pv;
    if (!slot || slot >= PROCD_MAX_PROCS || lucas_proct_load(slot, &pv) != 0 || !pv.valid)
        return 0;
    return g_procd_displays[slot].pid == pv.synthetic_pid ? g_procd_displays[slot].display : 0;
}

static bool zombie_owned_by(int i, int caller_pid) {
    if (caller_pid == 0) return true; /* bootstrap selftest only */
    if (g_zombies[i].parent_pid != caller_pid) return false;
    if (!g_zombies[i].proc_id) return true; /* explicit legacy parent */
    lucas_state_t *caller = caller_pid > 0 && caller_pid <= SOTBOX_MAX_SLOTS
                          ? g_slots[caller_pid - 1] : NULL;
    return caller && g_zombies[i].parent_proc_id != 0 &&
           g_zombies[i].parent_proc_id == caller->proc_id;
}

/* Back-compat shim: unknown parents are only reapable by the selftest. */
void sotbox_record_exit(int pid, int exit_code) {
    sotbox_record_exit_p(pid, exit_code, 0);
}

uint64_t sotbox_zombies_evicted(void) { return g_zombies_evicted; }

/* Synthetic pids are slot+1 and a slot is reused the instant its sotbox is
 * reaped — but Linux never reuses a pid while a zombie for it is pending.  A
 * freshly-forked child can be born with a pid that still has a STALE zombie (an
 * earlier same-slot child nobody wait4'd), and a later wait4(pid) FALSE-REAPS it
 * immediately with the old exit code instead of blocking for the new child
 * (broke dpkg -i: wait4(dpkg-split) got the prior pid=2 child's exit_code=0).
 * Purge any pending zombie for `pid` when that pid is (re)born. */
void sotbox_clear_zombie(int pid) {
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].pid == pid)
            g_zombies[i].waiting = false;
}

/* Deterministic over-capacity proof.  Runs at orch bootstrap BEFORE any
 * sotbox exits, on an empty table, and drains itself so the live table is
 * left pristine.  REAP_TEST_PID_BASE is far above any real synthetic_pid (which is
 * slot+1 <= SOTBOX_MAX_SLOTS) so synthetic pids never collide with a sotbox. */
#define REAP_TEST_PID_BASE 0x70000000
void sotbox_reaper_selftest(void) {
    uint64_t base_evicted = sotbox_zombies_evicted();
    int n = MAX_ZOMBIES + 2;                 /* 2 over capacity */
    for (int k = 0; k < n; ++k)
        sotbox_record_exit(REAP_TEST_PID_BASE + k, 0x100 + k);
    uint64_t evicted = sotbox_zombies_evicted() - base_evicted;
    int out = -1;
    int newest = REAP_TEST_PID_BASE + (n - 1);
    int got = sotbox_reap(newest, &out);
    bool newest_ok = (got == newest && out == (0x100 + (n - 1)));
    int drain = 0;
    while (sotbox_reap(-1, &drain) != -1) { /* pop everything the test inserted */ }
    if (evicted == 2 && newest_ok)
        printf("[sotbox] reaper selftest OK · cap=%d · evicted 2 · newest reapable\n", MAX_ZOMBIES);
    else
        printf("[sotbox] reaper selftest FAILED · evicted=%lu newest_ok=%d\n",
               (unsigned long)evicted, (int)newest_ok);
}

void sotbox_status_snapshot(orch_status_reply_t *reply)
{
    if (!reply) return;
    memset(reply, 0, sizeof(*reply));
    for (int i = 0; i < SOTBOX_MAX_SLOTS && reply->entry_count < ORCH_STATUS_MAX_ENTRIES; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        sotbox_resource_counts_t resources;
        sotbox_resource_snapshot(st, &resources);
        orch_status_entry_t *e = &reply->entries[reply->entry_count];
        e->slot_index            = i;
        e->synthetic_pid         = st->synthetic_pid;
        e->exit_code             = st->exit_code;
        e->state                 = (int)st->state;
        e->tier                  = st->tier;
        e->silenced_write_count  = st->silenced_write_count;
        e->canary_read_count     = st->canary_read_count;
        e->pledge_violations     = st->pledge_violations;
        e->anomaly_triggers      = st->anomaly_triggers;
        e->synth_redirects       = synth_get_redirects_pid((uint32_t)st->synthetic_pid);
        e->curvature_alerts      = st->curvature_alerts;
        e->display_pid           = (uint32_t)st->display_pid;
        e->resource_open_fds       = resources.open_fds;
        e->resource_vfs_fds        = resources.vfs_fds;
        e->resource_socket_fds     = resources.socket_fds;
        e->resource_pipe_fds       = resources.pipe_fds;
        e->resource_lazy_regions   = resources.lazy_regions;
        e->resource_reply_caps     = resources.reply_caps;
        e->resource_threads        = resources.threads;
        e->resource_arena_attached = resources.arena_attached;
        e->name[0]               = '\0';
        ++reply->entry_count;
    }
    int zombie_added = sotbox_dump_zombies(reply->entries,
                                           ORCH_STATUS_MAX_ENTRIES,
                                           (int)reply->entry_count);
    reply->entry_count += (uint32_t)zombie_added;
}

/* L4-T1: dump zombie table entries into entries[] starting at start_idx.
 * Returns number of entries added.  Caller ensures start_idx + added <= max. */
int sotbox_dump_zombies(orch_status_entry_t *entries, int max, int start_idx) {
    int added = 0;
    for (int i = 0; i < MAX_ZOMBIES && start_idx + added < max; ++i) {
        if (g_zombies[i].waiting) {
            orch_status_entry_t *e = &entries[start_idx + added];
            e->slot_index = -2;   /* zombie marker */
            e->synthetic_pid   = g_zombies[i].pid;
            e->display_pid = (uint32_t)g_zombies[i].display_pid;
            e->exit_code  = g_zombies[i].exit_code;
            e->state      = 4;    /* SOTBOX_STATE_EXITED */
            /* El tier con el que murio: el operador mira `list` despues de
             * que F12 desarmo la shell del atacante, y un 0 fijo aca decia
             * que esa caja nunca estuvo contenida. */
            e->tier       = g_zombies[i].tier;
            e->name[0]    = '\0';
            ++added;
        }
    }
    return added;
}

/* Real waiters must match both the parent's slot and stable process identity.
 * caller_pid=0 is reserved for the bootstrap reaper selftest. */
/* 9w · `want` es una IDENTIDAD (proc_id) o -1; una entrada legada (proc_id=0)
 * se matchea por pid. out_display devuelve el display ANOTADO al morir. */
int sotbox_reap_x(int64_t want, int caller_pid, int *out_exit, int *out_display) {
    g_last_reap_signal = 0;   /* esta cosecha dice la suya (ver sotbox_try_wakeup_waiter_x) */
    for (int i = 0; i < MAX_ZOMBIES; ++i) {
        if (!g_zombies[i].waiting) continue;
        if (want != -1) {
            int hit = g_zombies[i].proc_id ? ((int64_t)g_zombies[i].proc_id == want)
                                           : ((int64_t)g_zombies[i].pid == want);
            if (!hit) continue;
        }
        if (!zombie_owned_by(i, caller_pid)) continue;
        /* Both immediate and blocked waits announce the exact saved procd
         * identity, even after the child's runtime slot has been reused. */
        lucas_state_t *caller = caller_pid > 0 && caller_pid <= SOTBOX_MAX_SLOTS
                              ? g_slots[caller_pid - 1] : NULL;
        /* El shell del atacante de la ventana no esta anunciado en procd
         * (procd_slot 0), y por eso sus hijos figuran ahi con ppid=0.  Igual hay
         * que cosecharlos en procd o quedan como ZOMBIE para siempre (`ps`/`top`
         * los listaban en Z): sin llamador anunciado se usa la ranura del propio
         * hijo, y procd lo encuentra por su pid (procd_handle_wait). */
        uint32_t reap_caller = (caller && caller->procd_slot) ? caller->procd_slot
                                                               : g_zombies[i].procd_slot;
        if (caller && reap_caller && g_zombies[i].procd_pid) {
            extern int orch_procd_wait(uint32_t, int32_t, int32_t, int32_t *, int32_t *);
            int32_t pd_pid = 0, pd_status = 0;
            int rc = orch_procd_wait(reap_caller, (int32_t)g_zombies[i].procd_pid,
                                    1 /* WNOHANG */, &pd_pid, &pd_status);
            if (rc < 0) printf("[orch] procd reap announce failed rc=%d\n", rc);
        }
        *out_exit = g_zombies[i].exit_code;
        /* La señal viaja con el codigo · sin esto el reap inmediato arma un
         * wstatus WIFEXITED para una muerte por señal, que es el bug que este
         * campo existe para cerrar. */
        g_last_reap_signal = g_zombies[i].exit_signal;
        if (out_display) *out_display = g_zombies[i].display_pid;
        int got = g_zombies[i].pid;
        g_zombies[i].waiting = false;
        return got;
    }
    return -1;
}

int sotbox_reap_p(int pid_want, int caller_pid, int *out_exit) {
    return sotbox_reap_x(pid_want, caller_pid, out_exit, NULL);
}
/* Back-compat shim · no parent filtering (selftest + legacy callers). */
int sotbox_reap(int pid_want, int *out_exit) {
    return sotbox_reap_p(pid_want, 0, out_exit);
}

/* wait4(pid>0) · ¿ese pid existe todavia EN ALGUN LADO — slot vivo o zombie sin
 * cosechar?
 *
 * sotbox_has_children() contesta otra pregunta: "¿hay alguien mas en el
 * sistema?".  Con eso, un wait4 sobre un hijo YA cosechado se iba a dormir para
 * siempre, porque el suite de gVisor corre en el mismo arbol que el shell y
 * siempre hay otro slot ocupado.  Nadie va a emitir jamas la salida de un
 * proceso que ya no existe, asi que ese parking es un cuelgue garantizado: la
 * respuesta de Linux es ECHILD.
 *
 * Se vio en FcntlLockTest.SetReadLockMultiProc: el test cosecha al hijo con
 * waitpid() y despues el destructor de SubprocessLock vuelve a esperarlo.  El
 * primer wait4 devolvia el pid; el segundo colgaba el suite entero y se llevaba
 * 22 casos por delante. */
bool sotbox_pid_exists(int pid) {
    if (pid <= 0) return true;              /* -1/0 = "cualquiera": no aplica */
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i)
        if (g_slots[i] && (uint32_t)g_slots[i]->synthetic_pid == (uint32_t)pid) return true;
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].pid == pid) return true;
    return false;
}

/* ¿Existe un proceso con ESTA identidad (proc_id), vivo o zombi?  Es la pregunta
 * que wait4 tiene que hacer DESPUES de traducir su argumento a clave: pasarle la
 * clave a sotbox_pid_exists (que compara contra synthetic_pid, 1..8) decia "ese
 * pid ya no existe" para cualquier hijo con pid de pantalla > 8 y wait4 contestaba
 * ECHILD con el hijo vivo.  Medido con abi_probe (kill-ignored-survives). */
bool sotbox_key_exists(int64_t key) {
    if (key <= 0) return true;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i)
        if (g_slots[i] && (int64_t)g_slots[i]->proc_id == key) return true;
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && (int64_t)g_zombies[i].proc_id == key) return true;
    return false;
}

/* wait4 only waits for this process's selected direct children (want == -1
 * for "any"). Used by wait4 to decide whether to park or return -ECHILD. */
bool sotbox_has_children(int caller_slot, int64_t want) {
    lucas_state_t *caller = caller_slot >= 0 && caller_slot < SOTBOX_MAX_SLOTS
                          ? g_slots[caller_slot] : NULL;
    if (!caller) return false;
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && zombie_owned_by(i, caller->synthetic_pid) &&
            (want == -1 || want == (int64_t)(g_zombies[i].proc_id ? g_zombies[i].proc_id : (uint32_t)g_zombies[i].pid)))
            return true;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *child = g_slots[i];
        if (child && child != caller && child->parent_proc_id == caller->proc_id &&
            (want == -1 || want == (int64_t)child->proc_id)) return true;
    }
    return false;
}

/* L3b-T2: forward declaration for lucas_copy_to_client (in lucas static lib). */
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

/*
 * sotbox_try_wakeup_waiter — called after recording a sotBox exit.
 *
 * Iterates the slot table for any sotBox in WAITING_FOR_CHILD state whose
 * waiting_for_pid matches exited_pid (or is -1 = any child).  If found:
 *   1. Copies wstatus to parent's vspace if waiting_status_vaddr != 0.
 *   2. Re-reads parent's TCB registers, sets rax = exited_pid, rip += 2,
 *      writes back.
 *   3. seL4_Send to the saved reply cap → parent resumes.
 *   4. Frees the cslot, resets state = RUNNING.
 *
 * Returns 1 if a waiter was found and woken, 0 otherwise.
 */
/* 9w · exited_key/exited_display son la identidad del que salio; exited_pid
 * (synthetic) queda para el operador. */
int sotbox_try_wakeup_waiter_x(int exited_pid, int exited_key, uint32_t exited_display,
                               int exit_code, int parent_pid) {
    /* Wake the waiter that is the genuine parent of the exited box.  A process
     * tree with two concurrent waiters — e.g. the busybox shell blocked in
     * wait4(-1) on its apt-get child, AND apt-get blocked in waitpid(3) on its
     * own `dpkg --print-foreign-architectures` grandchild — must NOT let the
     * SHELL's wildcard wait STEAL apt-get's child (Linux: wait4(-1) reaps only
     * DIRECT children). Filter wildcard waiters by parent identity; the queue
     * reap below enforces ownership for exact-pid waits too. Two passes:
     * exact-pid first, then parent-matched wildcard. */
    for (int pass = 0; pass < 2; ++pass) {
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = g_slots[i];
        if (!st) continue;
        /* INSTRUMENTACION · el padre parkea (linea 986 del serial) ANTES de
         * que el hijo muera (1190) y no aparece ninguna linea WAKEUP.  Alguna
         * de las guardas lo rechaza; decir cual, en vez de deducirlo. */
        if (lucas_park_find(st, LUCAS_PARK_CHILD) < 0) {
            if (st->state == SOTBOX_STATE_WAITING_FOR_CHILD)
                printf("[wake?] slot=%d pid=%d state=WAITING_FOR_CHILD pero SIN "
                       "entrada de park · rechazado\n", st->slot_index,
                       st->synthetic_pid);
            continue;
        }
        printf("[wake?] slot=%d pid=%d parkeado · waiting_for=%d vs exited=%d "
               "(pass=%d parent_pid=%d mi_pid=%d)\n", st->slot_index,
               st->synthetic_pid, st->waiting_for_pid, exited_pid, pass,
               parent_pid, st->synthetic_pid);
        if (pass == 0) {
            /* Pass 0 · exact-pid waiters; queue ownership is checked below. */
            if (st->waiting_for_pid != exited_key) continue;
        } else {
            /* Pass 1 · wildcard wait4(-1); queue ownership remains authoritative. */
            if (st->waiting_for_pid != -1) continue;
            if (parent_pid != 0 && st->synthetic_pid != parent_pid) continue;
        }

        /* A wake is a reap. Claim the queued status before touching the
         * waiter: this also rejects an exact-pid wait by a non-parent, and a
         * repeated exit notification after the parent has parked again. */
        int consumed_exit = 0;
        if (sotbox_reap_x(exited_key, st->synthetic_pid, &consumed_exit, NULL) < 0)
            continue;

        /* Match · unblock this parent. */
        /* WIFSIGNALED vs WIFEXITED · un hijo matado por una señal NO salio
         * normalmente, y gtest (KilledBySignal) pregunta exactamente eso.
         *
         * LA SEÑAL ES LA DEL HIJO, NO LA DEL QUE ESPERA.  Esto leia
         * `st->exit_signal`, y `st` es EL PADRE — el que esta parkeado en
         * wait4.  El padre esta vivo, asi que su exit_signal es siempre 0, y
         * por lo tanto TODO hijo muerto por señal se reportaba como salida
         * normal con codigo 128+señal.  Un hecho de un proceso leido del campo
         * de otro: el mismo defecto que el cursor de directorio y que el
         * registro de parks.
         *
         * El camino de reap INMEDIATO (lucas_sys_wait4) ya lo hacia bien,
         * porque consulta la señal del ZOMBI.  Eran dos caminos para la misma
         * pregunta y solo uno estaba bien.
         *
         * Se vio en MMapTest.MapDevZeroSegfaultAfterUnmap, que comprueba
         * WIFSIGNALED && WTERMSIG == SIGSEGV y recibia WIFEXITED con 139. */
        /* La señal del zombi que ACABA DE COSECHARSE (sotbox_reap_x, por su
         * proc_id), no la de cualquier registro con el mismo pid: los pids son
         * ranura+1 y se reusan, y el zombi de una caja del pool muerta por ^C
         * (sin padre que la coseche) seguia ahi con exit_signal=2 — cada proceso
         * siguiente de esa ranura se reportaba «muerto por SIGINT» y ash
         * abortaba el resto de la linea. */
        int csig = g_last_reap_signal;
        int wstatus = csig ? (csig & 0x7f) : ((exit_code & 0xff) << 8);
        if (st->waiting_status_vaddr) {
            (void)lucas_copy_to_client(st, st->waiting_status_vaddr,
                                        &wstatus, sizeof(wstatus));
        }
        { extern void lucas_wait_write_rusage(lucas_state_t *, uint64_t);   /* wait4(…, rusage) · `time` (jobctl.c) */
          lucas_wait_write_rusage(st, st->waiting_rusage_vaddr); st->waiting_rusage_vaddr = 0; }
        if (st->waiting_waitid && st->waiting_infop_vaddr) {   /* waitid(2) · siginfo_t */
            extern int lucas_waitid_write_info(lucas_state_t *, uint64_t, int, int);
            (void)lucas_waitid_write_info(st, st->waiting_infop_vaddr,
                                          exited_display ? (int)exited_display : exited_pid, wstatus);
        }

        /* Write parent's RAX = exited_pid, RIP += 2 (skip syscall instr).
         * The PARKED thread, not client_tcb: a multi-threaded parent can have
         * a worker in wait4 while the main thread runs on. */
        seL4_CPtr wtcb = st->waiting_parked_tcb ? st->waiting_parked_tcb
                                                : st->client_tcb;
        seL4_UserContext regs;
        int err = seL4_TCB_ReadRegisters(wtcb, false, 0, 18, &regs);
        if (err == 0) {
            /* PIDUNI · rax crosses to the guest, so it carries the DISPLAY pid.
             * This is the parked twin of lucas_sys_wait4's immediate-reap return
             * and must agree with it: a shell that waits on one child and gets a
             * different number back than fork() gave it is a worse tell than the
             * one being closed. Falls back to the raw value outside the slot
             * range (synth-fork pids, selftest pids). */
            uint32_t disp = exited_display;
            regs.rax = (uint64_t)(disp ? (int)disp : exited_pid);
            if (st->waiting_waitid) regs.rax = 0;   /* waitid devuelve 0, el pid va en el siginfo */
            regs.rip += 2;
            regs.rcx = regs.rip;    /* mirror for sysret path */
            regs.r11 = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
            printf("[l:wr-sotbox_table:203] tcb=%lu rax=0x%lx rip=0x%lx (wait4_wake)\n",
                   (unsigned long)st->client_tcb,
                   (unsigned long)regs.rax,
                   (unsigned long)regs.rip);
#endif
            seL4_TCB_WriteRegisters(wtcb, false, 0, 18, &regs);
        }

        /* Unblock via Send to saved reply cap. */
        int woke_via_park = lucas_park_wake(st, LUCAS_PARK_CHILD);
        if (!woke_via_park) {
            SOTOS_ASSERT_CAP_LIVE(st, st->waiting_reply_cap,
                                  "wait4_wake/Send");
            seL4_Send(st->waiting_reply_cap, seL4_MessageInfo_new(0, 0, 0, 0));
        }

        /* Cleanup · DELETE the cap before freeing the cslot.  seL4_Send through a
         * SaveCaller reply cap USUALLY consumes it (slot ends empty), but under a
         * concurrent multi-process teardown (wine: services.exe wait4-reaps a
         * child while the child also faults-exit) the Send can leave the cap in
         * place → a bare vka_cspace_free aborts the root server with "slot is not
         * free: call vka_cnode_delete first".  Delete-then-free is the same
         * ordered teardown the fault-loop reap uses; Delete on an already-empty
         * slot is a harmless no-op.
         *
         * lucas_park_wake ya libero el cslot si desperto por la tabla; el drop
         * es para el camino de fallback (tabla llena al parkear). */
        if (!woke_via_park) sotbox_drop_waiting_reply_cap(st);
        sotbox_set_state(st, SOTBOX_STATE_RUNNING);
        /* Fork-bomb accounting · reaping a child cancels one outstanding fork
         * (see lucas_sys_wait4) so a long interactive session isn't SIGKILL'd as
         * a fork bomb after 16 commands. */
        if (st->fork_attempts > 0) st->fork_attempts--;
        printf("[orch] WAKEUP · sotbox pid=%d reaped child pid=%d code=%d"
               " child_proc_id=%d child_display=%u\n",
               st->synthetic_pid, exited_pid, exit_code, exited_key, exited_display);
        return 1;
    }
    }
    return 0;
}

/* La señal con la que murio `pid`, o 0 si salio normalmente / no se sabe.
 *
 * Se busca primero en la caja viva (el camino de muerte por fault todavia no
 * la destruyo cuando despierta al padre) y despues en la tabla de zombies (si
 * el orden fue al reves).  Dos lugares porque el hecho VIVE en dos lugares
 * segun el momento; lo que no puede pasar es preguntarselo a un tercero. */
int sotbox_exit_signal_of(int pid)
{
    if (pid <= 0) return 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *c = g_slots[i];
        if (c && c->synthetic_pid == pid && c->exit_signal)
            return (int)c->exit_signal;
    }
    for (int i = 0; i < MAX_ZOMBIES; ++i)
        if (g_zombies[i].waiting && g_zombies[i].pid == pid)
            return g_zombies[i].exit_signal;
    return 0;
}

/* Back-compat shim · unknown parent (legacy any-waiter behaviour). */
int sotbox_try_wakeup_waiter_p(int exited_pid, int exit_code, int parent_pid) {
    /* Legado: sin identidad a mano, la del ocupante vivo de la ranura (si sigue
     * ahi) o nada. Los tres callers reales usan la version _x. */
    lucas_state_t *st = (exited_pid > 0 && exited_pid <= SOTBOX_MAX_SLOTS) ? g_slots[exited_pid - 1] : NULL;
    return sotbox_try_wakeup_waiter_x(exited_pid, st ? (int)st->proc_id : exited_pid,
                                      st ? sotbox_pid_display_for(st) : 0u, exit_code, parent_pid);
}
int sotbox_try_wakeup_waiter(int exited_pid, int exit_code) {
    return sotbox_try_wakeup_waiter_p(exited_pid, exit_code, 0);
}
