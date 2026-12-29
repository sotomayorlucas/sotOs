/*
 * Native orchestrator: bootstrap, service IPC, and operator command windows.
 * Owns process resources and enters the fault loop to service Linux guests.
 * Program loading, operator files, demos and deferred launches have separate
 * modules. Session transitions and network pumping remain here.
 *
 * argv[0] names the executable. argv[1] is the root-delegated listen endpoint
 * capability installed by sotos_spawn_child.
 */

#include <sot/io.h>
#include <lucas/gt.h>
#include <stdio.h>
#include <persona/persona.h>        /* los hechos declarativos */
#include <lucas/persona_blobs.h>     /* GENERADO · los .toml de persona/, embebidos */
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <orch/oframe.h>
#include <stdbool.h>
#include <sot/types.h>
#include <sot/ipc.h>
#include <orch/proto.h>
#include <orch/bootstrap_wire.h>
#include <orch/sotbox.h>
#include <orch/entropy.h>   /* orch_entropy_fill · ORCH_OP_ENTROPY_REQUEST */
#include <sottrace/trace.h>
#include <sottrace/commit.h>
#include <sot/cpio.h>
#include <lucas/functor.h>
#include <lucas/operator_fs.h>
#include "operator_fs.h"
#include "demo.h"
#include "procd_events.h"
#include <orch/anomaly_log.h>
#include "launch_pool.h"
#include "launch_env.h"
#include "spawn.h"
#include "dave_dll.h"
#include "canary_screenshot.h"   /* L14a · orch Canary Screenshot pool */
#include "keymap.h"  /* L14b · orch xkb keymap pool */
/* PR 4 · WAL IPC dispatch · cross-process clients (procd / anomaly)
 * sot_Call the orch listen EP with SOTFS_OP_WAL_LOG; we unpack the kind
 * from MR(1) and route to the local sotfs_wal_log_* function. */
#include <sotfs/binstore.h>
#include <sotfs/wal.h>
#include <sotfs/wal_ipc.h>
/*  · F_persistence PR 7 · cross-process sotfs inode stat.
 * sotinit / sotcron sot_Call ORCH_OP_F_PERSIST_STAT to query the
 * in-orch sotfs_graph (via backends_sotfs_get_graph) for an inode's
 * functor_persistence byte · keeps the graph singleton local to orch. */
#include <sotfs/graph.h>
#include <procd/proc.h>
#include <sotabi/proto.h>      /* sotctl-native arc · the formal native ABI (M4) */
#include <sotabi/wire.h>       /* sotabi · the render-stream chunk codec (M4) */
#include <lucas/truth.h>       /* truth_list_processes (sotabi OP_STATS reply) */
#include <lucas/persona_session.h> /* M3 · per-session persona context (lucas_persona_t) */
#include <lucas/pledge.h>          /* PLEDGE_T_HONEY_SESSION · the attacker-facing spawn mask */
#include <libsot/sot_session.h>/* sot_session_list  (sotabi OP_STATS reply) */
/*  · init-cron PR 6 · orch forwards each PROCD_EV_PROC_EXITED into
 * sotinit's listen EP as a one-way SOTINIT_OP_PROC_EXITED notification.
 * sotinit applies its per-unit Restart= policy (no / on-failure /
 * always) with a 500 ms TSC backoff.  Forward is best-effort: NBSend
 * drops the message if sotinit isn't currently in Recv (e.g. mid-spawn);
 * sotinit catches up the next time procd publishes. */
#include <sotinit/proto.h>

extern int orch_bootstrap_init(const orch_bootstrap_info_t *bs);
extern int sotbox_init(const void *elf_bytes, unsigned long elf_size,
                        const char *const argv[], int initial_tier,
                        uint64_t pledge, bool trusted);
/* P4a · the real from-scratch init parameterized on a caller-provided state,
 * so independent sotboxes can coexist (concurrent multi-spawn). */
/* P4b · root-vka leak watermark accessor (defined in spawn.c). */
extern long orch_root_pages_total(void);
extern void orch_fault_loop(sot_cap_t shared_ep);
extern sot_cap_t orch_get_fault_ep(void);
extern void sotbox_reset_primary(void);   /* reset after fault_loop returns */
extern int orch_spawn_native(const char *binname, const void *elf_bytes,
                               unsigned long elf_size, sot_cap_t listen_ep,
                               sot_cap_t extra_cap_in_orch,
                               sot_cap_t extra_cap_in_orch_2,
                               sot_cap_t *out_shell_ep);
/* sotFS--Phase-B · STO endpoint accessor from sotbox_table.c */
extern void orch_set_sto_ep(sot_cap_t ep);
extern void orch_mgmt_start(void);   /* mgmt_ro.c · lanza mgmtd si hay una UART de control en 0x2E8 */
extern void orch_mgmt_poll(void);    /* mgmt_ro.c · atiende A LO SUMO una peticion de solo lectura, sin bloquear */
/* L5: profile selector in the static VFS backend (typed per vfs.h). */
#include <lucas/vfs.h>
#include <lucas/clock.h>
#include <sotnet/sotnet.h>
#include <sotnet/synth.h>
#include <sotnet/bytepipe.h>
#include "sotguard_pump.h"
#include <sotguard/engine.h>
#include <sotguard/event.h>
#include <orch/virtio_gpu.h>   /* gpu_init · virtio-gpu probe + GET_DISPLAY_INFO spike */

/* Set when a real virtio-keyboard is present (just run-interactive). Gates the
 * ORCH_OP_BBSH_AUTO default-interactive-shell so headless boots stay no-op. */
static int g_kbd_present = 0;

/* sotctl-native arc · Slice 3 · set by LUCAS execve when the OPERATOR types
 * `sotctl <sub>` in the trusted shell.  The fault-loop idle branch spawns the
 * NATIVE sotctl binary and serves its sotabi render-stream (the op the operator
 * chose).  g_sotctl_op = SOTABI_OP_*, g_sotctl_arg = the optional arg (overlay
 * --session).  execve.c sets them; fault_loop.c externs the request flag. */
int      g_sotctl_request = 0;
int      g_sotctl_op      = 0;
uint32_t g_sotctl_arg     = 0;
/* OPERATOR-DURING-ATTACK · the operator sotShell's command endpoint, published so
 * orch_fault_loop (the nested loop that runs while a live SSH attacker owns orch)
 * can also poll it and service `sotctl` — otherwise the operator's Call hangs for
 * the whole attacker session (the sotctl-freeze).  Set when the command window
 * opens; 0 before then so boot/demo loops don't poll it. */
sot_cap_t g_orch_shell_ep = 0;
/* F12 toggle · set by orch_fault_loop (via kbd_f12_take) when the operator
 * presses F12, so the ORCH_OP_BBSH handler can tell a F12-exit from a guest
 * `exit` and signal sotShell to open the operator console. fault_loop.c externs it. */
int g_bbsh_exit_f12 = 0;
#include <orch/console_fb.h>
#include <orch/virtio_input.h>
#include <orch/virtio_mouse.h>

/* v2.8 · framebuffer sink for the sottrace `watch` deception monitor: paint one
 * dashboard line to the console framebuffer (no-op if no fb is up). Registered
 * with sottrace once the interactive console is online. */
static void orch_trace_fb_sink(const char *line)
{
    /* one batched flush per line (console_fb_puts) · per-char gpu_flush stalled
     * orch's network servicing during a live SSH attack (broke `watch` demos). */
    char b[176]; int n = 0;
    while (line[n] && n < (int)sizeof(b) - 2) { b[n] = line[n]; n++; }
    b[n++] = '\n'; b[n] = '\0';
    console_fb_puts(b);
}

/* γ · F_persistence PR 7 · accessor returning the singleton sotfs graph
 * lucas/backends_sotfs.c lazily initialises.  Defined non-static in that
 * TU · the same symbol simreboot.c uses to drive replay-apply.  Returns
 * NULL only if lazy_init hasn't fired yet (impossible after the first
 * lucas_sotfs_* call · we treat NULL as "no inode" in the dispatcher). */
extern sotfs_graph_t *backends_sotfs_get_graph(void);
/* sotGuard live-dump · read sotbox heap via the LUCAS page-walk helper.
 * Defined in src/lucas/handlers_fs.c · linked via target sotOs-lucas. */
extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                    void *dst_buf, size_t size);

/* From spawn.c / bootstrap.c */
extern int       orch_env_init(void);
extern sot_cap_t orch_get_anomaly_ep(void);

/* OBSD- · TPM driver hooks (sibling unit T2 provides strong defs in
 * src/orch/tpm.c).  Until T2 lands we keep the orch build green with
 * weak fallbacks that report "TPM unavailable" · sotShell prints the
 * graceful "TPM not available" message and exits with rc=0. */
__attribute__((weak)) int tpm_is_available(void) { return 0; }
__attribute__((weak)) int tpm_pcr_read(uint32_t pcr_idx, uint8_t *out)
{
    (void)pcr_idx;
    if (out) memset(out, 0, 32);
    return -1;
}
__attribute__((weak)) int tpm_quote(const uint8_t *nonce, size_t nonce_len,
                                    uint8_t *out, size_t *inout_size)
{
    (void)nonce; (void)nonce_len; (void)out;
    if (inout_size) *inout_size = 0;
    return -1;
}

/* Path D: anomaly is now pre-spawned by root as a sibling of orch.
 * orch_spawn_anomaly() from commit 7d110fd has been removed.
 * The anomaly event EP is received via bs.anomaly_event_ep_slot at BOOTSTRAP
 * and stored via orch_set_anomaly_ep() in bootstrap.c. */

extern char _cpio_archive[];
extern char _cpio_archive_end[];

#include <sotfs/rwbinstore.h>
#include "program_image.h"
#include <sotnet/bytepipe_frame.h>
#include <sotnet/tcp_conn.h>

#include "lucas/fault_inject.h"
_Static_assert(SOTTRACE_MAX_SLOTS == SOTBOX_MAX_SLOTS,
    "sottrace ring count must track the sotbox slot count");

/* ABI v2 · procd comm · the short program name procd records is the
 * basename of the spawned ELF / argv0.  NULL-safe, slash-stripping. */
static const char *orch_basename(const char *p) {
    if (!p) return "";
    const char *base = p;
    for (const char *q = p; *q; ++q) if (*q == '/') base = q + 1;
    return base;
}

/* SP2 · unified ELF-source resolver.
 *   "/path"   → sotfs writable DPO graph (TCC-emitted ELFs)
 *   "name"    → binstore (migrated binaries) first, else CPIO fallback
 * On success returns 0, sets *out_bytes / *out_len, and *out_src (label).
 * For sotfs/binstore the bytes are read into a transient buffer that
 * persists through validate+load (orch is single-threaded · safe).  For CPIO
 * *out_bytes points into the archive (no copy). */
#define ORCH_SPAWN_ELF_BUF_BYTES (2u * 1024u * 1024u)   /* small binaries + emitted ELFs */
static uint8_t g_spawn_elf_buf[ORCH_SPAWN_ELF_BUF_BYTES];

/* Pick a buffer that fits `need` bytes: the static 2 MiB for small loads,
 * else the on-demand staging region (up to 28 MiB · python). */
static void *spawn_pick_buf(size_t need)
{
    if (need <= sizeof(g_spawn_elf_buf)) return g_spawn_elf_buf;
    return orch_spawn_stage(need);
}

static int spawn_load_elf(const char *name, const void **out_bytes,
                          unsigned long *out_len, const char **out_src)
{
    if (!name || !*name) return -1;

    if (name[0] == '/') {
        /* sotfs writable graph · emitted ELFs are small → static buffer. */
        extern int lucas_sotfs_read_file(const char *path, void *buf, size_t max);
        int n = lucas_sotfs_read_file(name, g_spawn_elf_buf, sizeof(g_spawn_elf_buf));
        if (n > 0) {
            *out_bytes = g_spawn_elf_buf;
            *out_len   = (unsigned long)n;
            *out_src   = "sotfs-graph";
            printf("[spawn] load '%s' · source=sotfs-graph · %d bytes\n", name, n);
            return 0;
        }
        printf("[spawn] load '%s' · sotfs-graph miss (rc=%d)\n", name, n);
        return -1;
    }

    /* A2 · writable store shadows the read-only binstore. */
    {
        extern long rwbinstore_lookup(const char *name, uint64_t *offset_out);
        extern long rwbinstore_read(const char *name, void *buf, size_t cap);
        uint64_t rw_off = 0;
        long rw_size = rwbinstore_lookup(name, &rw_off);
        if (rw_size > 0) {
            void *buf = spawn_pick_buf((size_t)rw_size);
            if (buf && rwbinstore_read(name, buf, (size_t)rw_size) == rw_size) {
                *out_bytes = buf; *out_len = (unsigned long)rw_size; *out_src = "rwbinstore";
                printf("[spawn] load '%s' · source=rwbinstore · %ld bytes\n", name, rw_size);
                return 0;
            }
        }
    }

    /* binstore: look up the size first, then stage a buffer that fits it. */
    extern long binstore_lookup(const char *name, uint64_t *offset_out);
    uint64_t bs_off = 0;
    long bs_size = binstore_lookup(name, &bs_off);
    if (bs_size > 0) {
        void *buf = spawn_pick_buf((size_t)bs_size);
        if (!buf) {
            printf("[spawn] load '%s' · no staging buffer for %ld bytes\n", name, bs_size);
            return -1;
        }
        long bn = binstore_read(name, buf, (size_t)bs_size);
        if (bn == bs_size) {
            *out_bytes = buf;
            *out_len   = (unsigned long)bn;
            *out_src   = "binstore";
            printf("[spawn] load '%s' · source=binstore · %ld bytes\n", name, bn);
            return 0;
        }
        printf("[spawn] load '%s' · binstore short read %ld/%ld\n", name, bn, bs_size);
        return -1;
    }

    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    unsigned long elf_size  = 0;
    const void *eb = cpio_get_file(_cpio_archive, cpio_size, name, &elf_size);
    if (eb) {
        *out_bytes = eb;
        *out_len   = elf_size;
        *out_src   = "cpio";
        printf("[spawn] load '%s' · source=cpio · %lu bytes\n", name, elf_size);
        return 0;
    }
    return -1;
}

/* Pillar-4 P4a · concurrent 3-malware validation. Seeds the 3 canonical Tier-2
 * fixtures into a small storage pool (independent of g_primary_st / fork's
 * child_storage), runs ONE fault loop until all exit, then frees the pool.
 * REAP INVARIANT: each pool sotbox is reaped solely by the normal exit path
 * (lucas_sys_exit_group -> orch_fault_loop -> sotbox_destroy + sotbox_free_slot);
 * this handler must NEVER call sotbox_destroy itself (double-revoke). It does NOT
 * touch g_primary_inited (pool sotboxes are not the primary). */
#define P4_VALIDATE_MAX 4
static lucas_state_t g_validate_st[P4_VALIDATE_MAX];
static bool          g_validate_used[P4_VALIDATE_MAX];

__attribute__((unused)) static void orch_handle_validate(void)
{
    sot_msg_t _m = {0};
    static const struct { const char *name; int tier; bool trusted; } TRIPLE[3] = {
        { "wl_capture_client.bin",     2, false },   /* graphical trojan  (canary capture)  */
        { "tls_probe.bin",   2, false },   /* network infostealer (synth C2)   */
        { "stage7_demo.bin", 2, false },   /* destructive ransomware (persistence) */
    };
    extern int orch_procd_spawn(uint64_t, uint32_t, int, const char *const argv[],
                                proc_tier_t, uint64_t, uint32_t, const char *,
                                uint32_t *, uint32_t *);
    vfs_set_profile(0);
    vfs_set_tier(2);                       /* all 3 tier-2 -> the global switch is consistent;
                                              is_isolated functor makes egress synth-redirect (5-critic (b)) */
    int seeded = 0;
    for (int i = 0; i < 3; ++i) {
        const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
        if (spawn_load_elf(TRIPLE[i].name, &elf, &sz, &src) != 0) {
            printf("[validate] fixture '%s' not found · ABORT\n", TRIPLE[i].name); break;
        }
        int p = -1; for (int k = 0; k < P4_VALIDATE_MAX; ++k) if (!g_validate_used[k]) { p = k; break; }
        if (p < 0) { printf("[validate] pool full\n"); break; }
        const char *argv[2] = { TRIPLE[i].name, NULL };
        int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv, TRIPLE[i].tier, 0, TRIPLE[i].trusted);
        if (rc != 0) { printf("[validate] spawn '%s' rc=%d · ABORT\n", TRIPLE[i].name, rc); break; }
        g_validate_used[p] = true;
        lucas_state_t *st = &g_validate_st[p];
        uint32_t pslot = 0, pfpid = 0;
        orch_procd_spawn(0, 0, 1, argv, (proc_tier_t)TRIPLE[i].tier, 0, 0,
                         orch_basename(TRIPLE[i].name), &pslot, &pfpid);  /* per-sotbox, NOT slot 0 */
        st->procd_slot = pslot;
        printf("[validate] spawn '%s' slot=%d pid=%d\n", TRIPLE[i].name, st->slot_index, st->synthetic_pid);
        seeded++;
    }
    if (seeded == 3) { printf("[validate] START 3 families concurrent\n"); sot_msg_init(&_m, 0);
 _m.label = 0;
 _m.len = 0;
 sot_msg_reply(&_m); }
    else             { printf("[validate] seeded %d/3 · draining\n", seeded); sot_msg_init(&_m, 0);
 _m.label = 1;
 _m.len = 0;
 sot_msg_reply(&_m); }

    orch_fault_loop(orch_get_fault_ep());   /* services ALL seeded sotboxes until alive_count==0 */
    printf("[validate] DONE · all families exited (alive=%d)\n", sotbox_alive_count());

    /* slots + arenas were already reclaimed at each reap; only release the pool bookkeeping. */
    for (int k = 0; k < P4_VALIDATE_MAX; ++k) g_validate_used[k] = false;
}

/* M2 · spawn Doom into a dedicated box WITHOUT a nested fault loop — the CURRENT
 * orch_fault_loop (the interactive bbsh terminal loop) services it alongside the
 * live shell. Triggered by g_doom_request (operator typed 'doom'). Tier-0 trusted
 * via the param so it can mmap the zone + isn't silenced-suppressed; the global vfs
 * tier is NOT touched (busybox stays contained at Tier-2). */
void orch_spawn_doom_pool(void)
{
    static lucas_state_t s_term_doom_st;
    /* IN-FLIGHT GUARD · a second doom launch while the first box is still live
     * would memset() the live static state and orphan its arena (same hazard as
     * apt/apk/heavy-exec pools — copy that pattern verbatim). */
    if (s_term_doom_st.sot_objects_owned) {
        printf("[doom] pool box still live (slot=%d) · ignoring re-entrant request\n",
               s_term_doom_st.slot_index);
        return;
    }
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("chocodoom.bin", &elf, &sz, &src) != 0 &&
        spawn_load_elf("doom.bin", &elf, &sz, &src) != 0 &&
        spawn_load_elf("doomsdl.bin", &elf, &sz, &src) != 0) {
        printf("[doom] (terminal) chocodoom/doom not found\n"); return;
    }
    /* -mb 8 caps Chocolate's zone to fit the 32 MiB / 8192-cslot arena
     * (doomgeneric ignores it). */
    const char *argv[] = { "doom", "-iwad", "/doom1.wad", "-mb", "8", NULL };
    int rc = sotbox_spawn_into(&s_term_doom_st, elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    printf("[doom] (terminal) spawn rc=%d slot=%d\n",
           rc, rc == 0 ? s_term_doom_st.slot_index : -1);
}

/* DECEPTION · attacker `python`/`python3` in the canary shell → real CPython.
 * Same isolated-launcher pattern as doom: a fork-child execve can't swap its own
 * arena (its TCB/CNode live in the regular arena), so instead execve records the
 * argv + flags g_python_request; the orch idle loop spawns python3.12-static into
 * a fresh HEAVY arena (>16 MiB → heavy; routed by sotbox_spawn_into) here, and
 * the same fault loop services it.  Output (fd1 → serial_putc) reaches the live
 * console the attacker is watching.  Tier-2 keeps the VFS canary + write
 * containment; the python_stdlib mount serves regardless of tier. */
int  g_python_request = 0;
int  g_apt_request    = 0;   /* apt arc P1 T4 · Debian attacker ran apt/apt-get/apt-cache */
int  g_apt_sudo       = 0;   /* apt arc · the apt was invoked via `sudo` → run the pool euid-root */
/* Set while the operator's `shell --trusted` (ORCH_OP_BBSH_TRUSTED) owns the
 * foreground.  Read by orch_spawn_python_pool (python/pip inherit Tier-0e) and
 * by execve.c (the `pip` intercept runs REAL pip vs the synthetic facade). */
int  g_shell_trusted_egress = 0;
static char        g_python_argv_pool[512];
static const char *g_python_argv[16];
static int         g_python_argc;

void orch_record_python_argv(const char *const argv[])
{
    size_t off = 0; int i = 0;
    for (; argv && argv[i] && i < 15; i++) {
        size_t l = strlen(argv[i]) + 1;
        if (off + l > sizeof(g_python_argv_pool)) break;
        memcpy(g_python_argv_pool + off, argv[i], l);
        g_python_argv[i] = g_python_argv_pool + off;
        off += l;
    }
    g_python_argv[i] = NULL;
    g_python_argc = i;
}

/* La sesion que corrio `python` · sin esto su salida no llega al cable SSH. */
uint32_t           g_python_cow_session = 0;

/* La sesion de origen se registra POR SEPARADO de argv a proposito: el argv lo
 * arma el execve del hijo que se va a morir, y el cow_session es de la sesion
 * que lo lanzo · son dos hechos de dueños distintos. */
void orch_record_python_session(uint32_t conn) { g_python_cow_session = conn; }

/* EL TERM DE LA TERMINAL QUE LO LANZO.  Los entornos de python (CANARY_PY_ENVP,
 * TRUSTED_SHELL_PY_ENVP) no traian TERM: readline caia en "dumb" y el REPL
 * arrancaba diciendo 'No entry for terminal type "dumb"; using dumb terminal
 * settings.', que ningun host imprime.  Se toma del envp del execve que pidio el
 * interprete; sin uno, el de una sesion SSH. */
static char g_python_term[64] = "TERM=xterm-256color";
void orch_record_python_term(const char *const envp[])
{
    strcpy(g_python_term, "TERM=xterm-256color");
    for (int i = 0; envp && envp[i]; ++i)
        if (strncmp(envp[i], "TERM=", 5) == 0 && strlen(envp[i]) < sizeof(g_python_term)) {
            strcpy(g_python_term, envp[i]);
            break;
        }
}
static const char *const *python_envp_with_term(const char *const base[])
{
    static const char *envp[24];
    int n = 0;
    for (; base && base[n] && n < 22; ++n) envp[n] = base[n];
    envp[n++] = g_python_term;
    envp[n] = NULL;
    return envp;
}

/* El hijo del execve que espera a que el interprete termine · ver
 * lucas_pool_waiter_release.  pid 0 = nadie esperando. */
static int g_python_waiter_slot, g_python_waiter_pid;
void orch_record_python_waiter(int slot, int pid)
{ g_python_waiter_slot = slot; g_python_waiter_pid = pid; }

/* ── UNA CAJA ASINCRONA HEREDA LA CONSOLA DE SU SESION ────────────────────
 *
 * Para que la salida de una caja llegue al CABLE SSH hacen falta tres cosas a
 * la vez: `console_interactive`, `console_src = SSH_RING`, y un `cow_session`
 * igual a la conexion viva (ver lucas_stdio_emit_byte y lucas_ssh_out_to_wire).
 * `sotbox_spawn_into` pone cow_session en 0, asi que hay que restaurarlo
 * DESPUES del spawn.
 *
 * Estaban copiadas en apt, apk y heavy-exec — y el pool de PYTHON no las
 * tenia, asi que `python3 -c 'print(1)'` por SSH no mostraba nada: el
 * atacante veia un comando que no imprime y sale 0, que no es lo que hace
 * ningun host real.  Tres lineas repetidas en tres lugares son tres lugares
 * que hay que acordarse de tocar; la cuarta vez no se acordo nadie.
 *
 * Con `conn` en 0 la caja queda como estaba: salida al serial, no al cable. */
/* La caja del pool hereda de la que ESPERA (el hijo del shell que pidio python/
 * apk/apt) su cwd y sus fds 0-2.  Sin esto `cd /tmp && python3 -m http.server`
 * servia /, y `python3 ... > /dev/null 2>&1` o `apk update > log` escribian igual
 * en la terminal: la redireccion del shell se perdia en el cambio de caja.  Un fd
 * de terminal (STDIO) no se copia: la caja ya tiene la consola de la sesion.  Las
 * copias se cuentan como en fork, y el exit de la caja las suelta. */
static void orch_pool_inherit_from_waiter(lucas_state_t *box, int w_slot, int w_pid)
{
    extern lucas_state_t *sotbox_get_slot(int i);
    extern void lucas_pipe_add_reader(struct lucas_pipe *);
    extern void lucas_pipe_add_writer(struct lucas_pipe *);
    extern void lucas_socket_addref(lucas_fd_t *);
    if (!box || w_pid == 0) return;
    lucas_state_t *w = sotbox_get_slot(w_slot);
    if (!w || w->exited || w->synthetic_pid != w_pid) return;
    memcpy(box->cwd, w->cwd, sizeof(box->cwd));
    for (int fd = 0; fd < 3; ++fd) {
        lucas_fd_t *src = &w->fds[fd];
        lucas_fd_t *dst = &box->fds[fd];
        switch (src->kind) {
        case LUCAS_FD_NULL: case LUCAS_FD_ZERO: case LUCAS_FD_URANDOM:
            *dst = *src; dst->ofd1 = 0;
            break;
        case LUCAS_FD_PIPE_READ:
            if (!src->pipe) break;
            *dst = *src; dst->ofd1 = 0; lucas_pipe_add_reader(src->pipe);
            break;
        case LUCAS_FD_PIPE_WRITE:
            if (!src->pipe) break;
            *dst = *src; dst->ofd1 = 0; lucas_pipe_add_writer(src->pipe);
            break;
        case LUCAS_FD_SOCKET:
            *dst = *src; dst->ofd1 = 0; lucas_socket_addref(dst);
            break;
        case LUCAS_FD_VFS:
            if (!src->mount || !src->handle || !src->mount->ops || !src->mount->ops->dup_handle) break;
            /* Un dispositivo (la tty, una pty, /dev/console) NO: la caja ya habla
             * con la consola de la sesion por su propio camino, y una copia del
             * dispositivo le quitaba la terminal. */
            if (src->mount->prefix && strncmp(src->mount->prefix, "/dev", 4) == 0) break;
            if (src->mount->ops->fstat) {
                struct lx_stat dsb;
                memset(&dsb, 0, sizeof(dsb));
                if (src->mount->ops->fstat(src->mount->backend_state, src->handle, &dsb) == 0) {
                    uint32_t fmt = dsb.st_mode & 0170000u;
                    if (fmt == 0020000u || fmt == 0060000u) break;   /* S_IFCHR / S_IFBLK */
                }
            }
            {
                void *nh = src->mount->ops->dup_handle(src->mount->backend_state, src->handle);
                if (!nh) break;
                int64_t cur = *lucas_fd_cursor(w, src);
                *dst = *src;
                dst->handle = nh;
                dst->ofd1   = 0;            /* descripcion propia: otra caja, otra tabla */
                dst->lazy_pinned = 0;
                dst->cursor = cur;
            }
            break;
        default:
            break;                          /* STDIO y el resto: se queda la consola */
        }
        if (dst->kind != LUCAS_FD_STDIO)
            printf("[pool] caja pid=%d hereda fd %d (tipo %d) de pid=%d\n",
                   box->synthetic_pid, fd, (int)dst->kind, w_pid);
    }
}

static void orch_box_inherit_session(lucas_state_t *st, uint32_t conn)
{
    st->cow_session         = conn;
    st->console_interactive = 1;
    /* La consola es la de la caja que pidio el interprete, que comparte la
     * sesion: la ventana del atacante (F12) TAMBIEN tiene sesion (0x00010001) y
     * su consola es la local, no un ring SSH.  Fijar SSH_RING sin mirar dejaba a
     * python en la ventana sin salida ni entrada: `python3 -c 'print(1)'` no
     * imprimia nada y el REPL quedaba mudo.  Y la ranura SSH tambien se copia: con
     * dos sesiones, la caja de la segunda escribia en el ring de la primera. */
    st->console_src = LUCAS_CONSOLE_SRC_SSH_RING;   /* sin dueño vivo: como antes */
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        const lucas_state_t *o = sotbox_get_slot(i);
        if (o && o != st && !o->exited && o->cow_session == conn) {
            st->console_src   = o->console_src;
            st->ssh_ring_slot = o->ssh_ring_slot;
            break;
        }
    }
}

void orch_spawn_python_pool(void)
{
    /* DOS cajas: un `python3 -m http.server &` de fondo y un python en primer
     * plano (pip, un -c) es el uso normal, y con una sola el segundo salia con
     * codigo 1 sin decir nada.  Cada una tiene su arena heavy del pool. */
    static lucas_state_t s_py_boxes[2];
    lucas_state_t *s_py = NULL;
    extern void lucas_pool_waiter_release(int, int, int);
    /* Quien espera a ESTE pedido.  Se toma y se limpia de entrada: cada camino
     * de abajo que no llegue a lanzar el interprete TIENE que liberarlo, o el
     * hijo del execve queda bloqueado para siempre con la sesion adentro. */
    int w_slot = g_python_waiter_slot, w_pid = g_python_waiter_pid;
    g_python_waiter_pid = 0;
    /* IN-FLIGHT GUARD · a re-entrant python spawn (e.g. os.system('python3') from
     * inside a live python box, or a concurrent session) would memset() the live
     * static state and orphan its heavy arena.  Drop it; same pattern as apt/apk. */
    for (int k = 0; k < 2 && !s_py; ++k)
        if (!s_py_boxes[k].sot_objects_owned) s_py = &s_py_boxes[k];
    if (!s_py) {
        printf("[python] pool boxes still live (slots=%d,%d) · ignoring request\n",
               s_py_boxes[0].slot_index, s_py_boxes[1].slot_index);
        lucas_pool_waiter_release(w_slot, w_pid, 1);
        return;
    }
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[python] (canary) python3.12-static not found\n");
        lucas_pool_waiter_release(w_slot, w_pid, 127);
        return;
    }
    if (g_python_argc == 0) {            /* bare `python` → interactive-style banner */
        g_python_argv[0] = "python3"; g_python_argv[1] = NULL; g_python_argc = 1;
    }
    /* TRUSTED-EGRESS inheritance · when the operator's `shell --trusted` is the
     * foreground session, a python (or `pip` → `python3 -m pip`) execve'd from it
     * spawns at Tier-0e/trusted with the egress envp → it reaches the REAL wire
     * (pip install from PyPI works interactively).  Otherwise it stays the Tier-2
     * canary (contained, synthetic net) exactly as before. */
    int   py_tier    = 2;
    bool  py_trusted = false;
    if (g_shell_trusted_egress) {
        py_tier    = FUNCTOR_TIER_EGRESS;
        py_trusted = true;
        extern void sotbox_spawn_set_envp_next(const char *const envp[]);
        extern const char *const TRUSTED_SHELL_PY_ENVP[];  /* defined later · writable PIP_TARGET */
        sotbox_spawn_set_envp_next(python_envp_with_term(TRUSTED_SHELL_PY_ENVP));
    } else {
        /* El canary tampoco puede salir con los avisos de prefijo · ver
         * SOTOS_PY_HOME.  Antes no se le fijaba envp y heredaba el de fabrica. */
        extern void sotbox_spawn_set_envp_next(const char *const envp[]);
        extern const char *const CANARY_PY_ENVP[];
        sotbox_spawn_set_envp_next(python_envp_with_term(CANARY_PY_ENVP));
    }
    printf("[python] (%s) spawn argc=%d argv0=%s · %lu bytes · %s\n",
           py_trusted ? "trusted-egress" : "canary",
           g_python_argc, g_python_argv[0], sz, src);
    int rc = sotbox_spawn_into(s_py, elf, sz, g_python_argv,
                               py_tier, /*pledge=*/0, py_trusted);
    printf("[python] (%s) spawn rc=%d slot=%d\n",
           py_trusted ? "trusted-egress" : "canary",
           rc, rc == 0 ? s_py->slot_index : -1);
    /* LA SALIDA TIENE QUE VOLVER A QUIEN PREGUNTO · ver
     * orch_box_inherit_session.  Sin esto `python3 -c 'print(1)'` por SSH no
     * imprimia nada: la salida salia por el serial, o sea a la consola del
     * OPERADOR y no a la sesion del atacante.  Un interprete que no contesta
     * es de las cosas mas faciles de notar. */
    if (rc == 0 && g_python_cow_session != 0)
        orch_box_inherit_session(s_py, g_python_cow_session);
    /* Despues del spawn, que memsetea el estado: el box sabe a quien liberar
     * cuando termine.  Si el spawn fallo, se libera ya. */
    if (rc == 0) { s_py->pool_waiter_slot = w_slot; s_py->pool_waiter_pid = w_pid;
                   orch_pool_inherit_from_waiter(s_py, w_slot, w_pid); }
    else         lucas_pool_waiter_release(w_slot, w_pid, 1);
    /* Console FOCUS · hand keyboard input to the python box so the shell (busybox,
     * parked at its prompt) stops competing for it (no display glitch) AND the
     * REPL can be Ctrl-D'd to exit → its heavy arena is released (no OOM-pileup).
     * Cleared when the box is reaped (orch_fault_loop). */
    if (rc == 0) {
        extern void lucas_console_set_focus(int slot);
        lucas_console_set_focus(s_py->slot_index);
    }
}

/* apt arc P1 T4 · the attacker's apt argv + originating session, captured at the
 * execve interception, consumed by orch_spawn_apt_pool (heavy-arena launcher). */
static char        g_apt_argv_pool[512];
static const char *g_apt_argv[16];
static int         g_apt_argc;
uint32_t           g_apt_cow_session = 0;   /* the Debian Tier-2 session apt runs for (containment) */

/* Sesion del canary de la VENTANA (F12).  Fija y fuera del rango uint16 de los
 * conn_id del SSH (que son <=65535), para no colisionar con una sesion SSH real.
 * Le da al canary local las mismas semanticas por-sesion que una sesion SSH:
 * persona, overlay de escrituras contenido, y los caminos heavy-arena de apt/apk. */
#define ORCH_CANARY_GTK_SESSION  0x00010001u

void orch_record_apt_argv(const char *const argv[])
{
    size_t off = 0; int i = 0;
    for (; argv && argv[i] && i < 15; i++) {
        size_t l = strlen(argv[i]) + 1;
        if (off + l > sizeof(g_apt_argv_pool)) break;
        memcpy(g_apt_argv_pool + off, argv[i], l);
        g_apt_argv[i] = g_apt_argv_pool + off;
        off += l;
    }
    g_apt_argv[i] = NULL;
    g_apt_argc = i;
}

extern bool g_ssh_shell_active;   /* defined below (~2461) · gate launcher error emit */

/* Surface a realistic tool error on the attacker's SSH shell when a heavy-pool
 * launcher spawn FAILS — otherwise the launcher's placeholder child exit_group(0)'d
 * and the command silently vanishes ($?=0, no output), which no real host does.
 * Pushes straight to the shared SHELL_OUT ring (net-synth re-encrypts), CRLF'd.
 * Gated by the caller on g_ssh_shell_active so it only fires for a live session.
 * (A non-zero $? would need to rewrite the already-exited placeholder's exit code —
 * that touches exit_group/wait4, deferred; this at least kills the silent-vanish.) */
static void orch_ssh_shell_emit(const char *s)
{
    bytepipe_ring_t *out = (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR;
    for (; *s; ++s) {
        if (*s == '\n') { uint8_t cr = '\r'; bytepipe_push(out, &cr, 1); }
        bytepipe_push(out, (const uint8_t *)s, 1);
    }
}

/* The process that typed `apt`, held at its execve until this pool box is done (see
 * lucas_pool_waiter_release).  Single-shot like python: pid 0 = nobody waits. */
static int g_apt_waiter_slot, g_apt_waiter_pid;
void orch_record_apt_waiter(int slot, int pid)
{ g_apt_waiter_slot = slot; g_apt_waiter_pid = pid; }

void orch_spawn_apt_pool(void)
{
    static lucas_state_t s_apt_st;
    extern void lucas_pool_waiter_release(int, int, int);
    /* Taken and cleared at entry: every path below that does not launch the box MUST
     * release it, or the process the attacker typed stays blocked forever. */
    int w_slot = g_apt_waiter_slot, w_pid = g_apt_waiter_pid;
    g_apt_waiter_pid = 0;
    /* IN-FLIGHT GUARD · same re-entrancy hazard as the apk pool (see there): a
     * second request while the box is live would memset() the live static state
     * and orphan its heavy arena.  Drop it; the next apt runs after this reaps. */
    if (s_apt_st.sot_objects_owned) {
        printf("[apt] pool box still live (slot=%d) · ignoring re-entrant request\n",
               s_apt_st.slot_index);
        lucas_pool_waiter_release(w_slot, w_pid, 100);   /* apt's "could not lock" exit */
        return;
    }
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    const char *bin = (g_apt_argc > 0 && g_apt_argv[0]) ? g_apt_argv[0] : "apt-get";
    for (const char *p = bin; *p; ++p) if (*p == '/') bin = p + 1;   /* basename */
    if (spawn_load_elf(bin, &elf, &sz, &src) != 0) {
        printf("[apt] (canary) %s not found in binstore\n", bin);
        if (g_ssh_shell_active) orch_ssh_shell_emit("E: Unable to locate package (temporary resolver failure)\n");
        lucas_pool_waiter_release(w_slot, w_pid, 100);
        return;
    }
    printf("[apt] (canary) spawn argc=%d argv0=%s sess=%u · %lu bytes · %s\n",
           g_apt_argc, g_apt_argv[0] ? g_apt_argv[0] : "?", g_apt_cow_session, sz, src);
    /* apt is a SMALL ELF (~60 KiB dispatcher) but DynamicMMap's a large index
     * cache at runtime + forks its http method → it exhausts a regular arena's
     * 8192 cslots.  Force the HEAVY arena (32768 cslots) one-shot, like gtkspike. */
    extern void sotbox_request_heavy_next(void);
    sotbox_request_heavy_next();
    int rc = sotbox_spawn_into(&s_apt_st, elf, sz, g_apt_argv,
                               /*tier=*/2, /*pledge=*/0, /*trusted=*/false);
    if (rc == 0) {
        /* sotbox_spawn_into memset cow_session to 0 — restore the originating
         * session so apt's /var/lib/apt writes are session-tagged + contained,
         * the Debian persona resolves, and the box streams stdout to the SSH ring. */
        orch_box_inherit_session(&s_apt_st, g_apt_cow_session);
        /* `sudo apt …` → run the pool (and its forked dpkg, via *child=*parent)
         * euid-root so dpkg doesn't refuse "requires superuser privilege".  The
         * honey shell itself stays uid 1000; containment is VFS-session-based. */
        s_apt_st.euid_root           = (uint8_t)g_apt_sudo;
        s_apt_st.pkg_install         = 1;  /* exempt apt's mass-file-ops from the RANSOMWARE curvature alert */
        extern void lucas_console_set_focus(int slot);
        lucas_console_set_focus(s_apt_st.slot_index);
    }
    g_apt_sudo = 0;
    printf("[apt] (canary) spawn rc=%d slot=%d\n", rc, rc == 0 ? s_apt_st.slot_index : -1);
    if (rc != 0 && g_ssh_shell_active)
        orch_ssh_shell_emit("E: Could not get lock /var/lib/dpkg/lock-frontend (resource temporarily unavailable)\n");
    /* After the spawn (it memsets the state): the box knows whom to release, with its
     * real exit code.  If it never launched, release now. */
    if (rc == 0) { s_apt_st.pool_waiter_slot = w_slot; s_apt_st.pool_waiter_pid = w_pid;
                   orch_pool_inherit_from_waiter(&s_apt_st, w_slot, w_pid); }
    else         lucas_pool_waiter_release(w_slot, w_pid, 100);
}

/* package-manager request QUEUE · attacker apk invocations are ENQUEUED (with a
 * per-request argv + session snapshot) and drained one-at-a-time into the heavy
 * pool box.  This is what makes `apk update && apk add X` work: both intercepts
 * enqueue, the second runs after the first box reaps.  (A single request bool + the
 * in-flight guard DROPPED the second → `apk add` showed success but installed
 * nothing.)  apk must run heavy (it mmaps a large index DB + extracts archives,
 * overflowing a regular arena) and a fork-child execve can't swap its own arena, so
 * it respawns into a fresh heavy box carrying the originating session (contained). */
#define SOT_PKG_Q_DEPTH 4
/* waiter_* · the process the attacker typed, held at its execve until this request's box
 * is done (see lucas_pool_waiter_release).  pid 0 = nobody waits. */
struct sot_pkg_req { char pool[256]; const char *argv[16]; uint32_t cow_session;
                     int waiter_slot; int waiter_pid; };

/* Returns 1 if queued, 0 if dropped — a dropped request must NOT leave its caller held. */
static int sot_pkg_enqueue(struct sot_pkg_req *q, int *tail, int *n,
                           const char *const argv[], uint32_t cow_session, const char *tag,
                           int waiter_slot, int waiter_pid) {
    if (*n >= SOT_PKG_Q_DEPTH) { printf("[%s] request queue full · dropping\n", tag); return 0; }
    struct sot_pkg_req *r = &q[*tail];
    size_t off = 0; int i = 0;
    for (; argv && argv[i] && i < 15; i++) {
        size_t l = strlen(argv[i]) + 1;
        if (off + l > sizeof(r->pool)) break;
        memcpy(r->pool + off, argv[i], l);
        r->argv[i] = r->pool + off; off += l;
    }
    r->argv[i] = NULL;
    r->cow_session = cow_session;
    r->waiter_slot = waiter_slot;
    r->waiter_pid  = waiter_pid;
    *tail = (*tail + 1) % SOT_PKG_Q_DEPTH; (*n)++;
    return 1;
}

int                       g_apk_request = 0;
static struct sot_pkg_req g_apk_q[SOT_PKG_Q_DEPTH];
static int                g_apk_qhead = 0, g_apk_qtail = 0, g_apk_qn = 0;

int orch_enqueue_apk(const char *const argv[], uint32_t cow_session,
                     int waiter_slot, int waiter_pid) {
    return sot_pkg_enqueue(g_apk_q, &g_apk_qtail, &g_apk_qn, argv, cow_session, "apk",
                           waiter_slot, waiter_pid);
}

void orch_spawn_apk_pool(void)
{
    static lucas_state_t s_apk_st;
    if (g_apk_qn == 0) return;
    /* In-flight · box still doing slow egress I/O?  LEAVE the queue and retry next
     * idle pass (re-arm, do NOT drop — that was the lost-`apk add` bug). */
    if (s_apk_st.sot_objects_owned) { g_apk_request = 1; return; }
    struct sot_pkg_req *r = &g_apk_q[g_apk_qhead];
    g_apk_qhead = (g_apk_qhead + 1) % SOT_PKG_Q_DEPTH; g_apk_qn--;
    if (g_apk_qn > 0) g_apk_request = 1;   /* more queued · keep draining */
    /* Who waits for THIS request.  Taken now: every path below that does not launch the
     * box MUST release it, or the process the attacker typed stays blocked forever with
     * the session inside it. */
    extern void lucas_pool_waiter_release(int, int, int);
    int w_slot = r->waiter_slot, w_pid = r->waiter_pid;
    if (!r->argv[0]) { r->argv[0] = "apk"; r->argv[1] = NULL; }   /* bare apk → usage banner */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("apk.static", &elf, &sz, &src) != 0) {
        printf("[apk] (canary) apk.static not found in binstore\n");
        if (g_ssh_shell_active) orch_ssh_shell_emit("ERROR: unable to select packages (temporary error · retry)\n");
        lucas_pool_waiter_release(w_slot, w_pid, 1);
        return;
    }
    printf("[apk] (canary) spawn argv0=%s sess=%u · %lu bytes · %s · q=%d\n",
           r->argv[0], r->cow_session, sz, src, g_apk_qn);
    extern void sotbox_request_heavy_next(void);
    sotbox_request_heavy_next();
    int rc = sotbox_spawn_into(&s_apk_st, elf, sz, r->argv,
                               /*tier=*/2, /*pledge=*/0, /*trusted=*/false);
    if (rc == 0) {
        /* Restore the originating Alpine session: apk's writes are session-tagged +
         * contained, the persona resolves, stdout streams to the SSH ring, runs root
         * (Tier-2 cow contains it).  NO console focus (apk doesn't read stdin). */
        orch_box_inherit_session(&s_apk_st, r->cow_session);
        s_apk_st.euid_root           = 1;
        s_apk_st.pkg_install         = 1;  /* exempt apk's mass-file-ops from the RANSOMWARE curvature alert */
    }
    printf("[apk] (canary) spawn rc=%d slot=%d\n", rc, rc == 0 ? s_apk_st.slot_index : -1);
    if (rc != 0 && g_ssh_shell_active)
        orch_ssh_shell_emit("ERROR: unable to select packages (temporary error · retry)\n");
    /* After the spawn (it memsets the state): the box knows whom to release when it ends,
     * with its REAL exit code.  If it never launched, release now. */
    if (rc == 0) { s_apk_st.pool_waiter_slot = w_slot; s_apk_st.pool_waiter_pid = w_pid;
                   orch_pool_inherit_from_waiter(&s_apk_st, w_slot, w_pid); }
    else         lucas_pool_waiter_release(w_slot, w_pid, 1);
}

/* heavy-exec arc · a LARGE attacker-installed binary (a Go editor like `micro`,
 * ~13 MB + a runtime that mmaps multi-MiB heap arenas) bounced from its in-place
 * execve into a fresh HEAVY (256 MiB) box: it does not fit the 32 MiB regular arena
 * and an in-place execve cannot swap its own arena.  Captured at the execve
 * interception (staged ELF bytes + argv + env + session), consumed here.  Mirrors
 * apk/apt/python but loads the staged VFS bytes (not a fixed binstore asset). */
int                g_hx_request     = 0;
const void        *g_hx_elf         = NULL;   /* staged bytes (orch_spawn_stage buf · valid until consumed) */
unsigned long      g_hx_sz          = 0;
uint32_t           g_hx_cow_session = 0;
uint8_t            g_hx_euid_root   = 0;
static char        g_hx_argv_pool[512];
static const char *g_hx_argv[16];
static char        g_hx_envp_pool[1024];
static const char *g_hx_envp[32];

void orch_record_hx(const char *const argv[], const char *const envp[])
{
    size_t off = 0; int i = 0;
    for (; argv && argv[i] && i < 15; i++) {
        size_t l = strlen(argv[i]) + 1;
        if (off + l > sizeof(g_hx_argv_pool)) break;
        memcpy(g_hx_argv_pool + off, argv[i], l);
        g_hx_argv[i] = g_hx_argv_pool + off;
        off += l;
    }
    g_hx_argv[i] = NULL;
    off = 0; i = 0;
    for (; envp && envp[i] && i < 31; i++) {          /* forward env (TERM/HOME/… · micro's TUI needs TERM) */
        size_t l = strlen(envp[i]) + 1;
        if (off + l > sizeof(g_hx_envp_pool)) break;
        memcpy(g_hx_envp_pool + off, envp[i], l);
        g_hx_envp[i] = g_hx_envp_pool + off;
        off += l;
    }
    g_hx_envp[i] = NULL;
}

void orch_spawn_heavy_exec_pool(void)
{
    static lucas_state_t s_hx_st;
    if (s_hx_st.sot_objects_owned) {   /* in-flight guard · same hazard as apk/apt */
        printf("[heavyexec] box still live (slot=%d) · ignoring re-entrant request\n",
               s_hx_st.slot_index);
        return;
    }
    if (!g_hx_elf || g_hx_sz == 0) { printf("[heavyexec] no staged binary\n"); return; }
    printf("[heavyexec] spawn '%s' · %lu bytes · heavy arena · sess=%u\n",
           g_hx_argv[0] ? g_hx_argv[0] : "?", g_hx_sz, g_hx_cow_session);
    extern void sotbox_require_heavy_next(void);   /* MUST be heavy · no regular fallback */
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_require_heavy_next();
    sotbox_spawn_set_envp_next(g_hx_envp);
    int rc = sotbox_spawn_into(&s_hx_st, g_hx_elf, g_hx_sz, g_hx_argv,
                               /*tier=*/2, /*pledge=*/0, /*trusted=*/false);
    if (rc == -2) {
        /* Heavy pool busy (typically the apk box that just installed this binary is
         * still holding/revoking its 256 MiB).  KEEP the staged bytes and retry on a
         * later idle pass once a heavy slot frees — running micro in a regular arena
         * would just reproduce the Go OOM.  Bounded so a wedged pool eventually gives
         * up instead of spinning forever. */
        static long s_hx_retries = 0;
        if (++s_hx_retries < 4000000L) {
            if ((s_hx_retries & 0x3FFFF) == 1)
                printf("[heavyexec] heavy pool busy · re-queueing '%s'\n",
                       g_hx_argv[0] ? g_hx_argv[0] : "?");
            g_hx_request = 1;   /* re-arm · g_hx_elf/g_hx_sz preserved */
            return;
        }
        s_hx_retries = 0;
        printf("[heavyexec] heavy pool never freed · giving up on '%s'\n",
               g_hx_argv[0] ? g_hx_argv[0] : "?");
        if (g_ssh_shell_active) orch_ssh_shell_emit("bash: cannot execute binary: Resource temporarily unavailable\n");
        g_hx_elf = NULL; g_hx_sz = 0;
        return;
    }
    if (rc == 0) {
        orch_box_inherit_session(&s_hx_st, g_hx_cow_session);
        s_hx_st.euid_root           = g_hx_euid_root;
        /* Interactive TUI (micro reads stdin keystrokes + draws the screen) · take
         * console focus like the python REPL so the attacker's input reaches it;
         * the reap clears focus + un-parks the SSH shell. */
        extern void lucas_console_set_focus(int slot);
        lucas_console_set_focus(s_hx_st.slot_index);
    }
    g_hx_elf = NULL; g_hx_sz = 0;   /* consumed (staging buffer freed for reuse) */
    printf("[heavyexec] spawn rc=%d slot=%d\n", rc, rc == 0 ? s_hx_st.slot_index : -1);
    if (rc != 0 && g_ssh_shell_active)
        orch_ssh_shell_emit("bash: cannot execute binary: Resource temporarily unavailable\n");
}

/*
 * sotctl-native arc · M4 · serve one native sotctl invocation over the formal
 * sotabi ABI.  The native binary (already spawned, Call'ing on `ep`) drives the
 * envelope: request MR0 = op.  We dispatch:
 *   OP_HELLO        → reply status + SOTABI_VERSION (the handshake)
 *   OP_STATS        → reply status + live session/process counts (truth-core)
 *   OP_RENDER_PULL  → render the operator-chosen content op ONCE (offset 0) via
 *                     libsot sot_render, then stream chunks (status + nbytes +
 *                     packed bytes via the shared sotabi_pack_chunk codec).
 * The loop ends after the final (nbytes=0) render chunk, when the native binary
 * stops pulling and exits.  Reply MR0 is always the sotabi status.
 */
static void __attribute__((unused))
orch_serve_sotctl_stream(sot_cap_t ep, int content_op, uint32_t arg)
{
    sot_msg_t _m = {0};
    uint64_t _len_mi = 0;
    static char buf[8192];
    int rlen = 0, rendered = 0;
    /* NON-BLOCKING serve · orch is single-threaded.  A plain blocking sot_Recv here
     * froze the WHOLE VM on `sotctl sessions`: it stops pumping the netstack + the
     * live SSH session for the stream's duration, AND the native sotctl box has a
     * private (unattended) fault EP — if it faults it never Calls, so the Recv never
     * returns and orch wedges forever.  Fix: NBRecv + pump the netstack between
     * messages (mirrors the fault-loop idle), with a bounded idle cap so a silent /
     * faulted box returns control instead of hanging.  Every real sotabi op carries
     * MR0=op, so a received message has length>=1; length==0 means no Call pending. */
    extern int  sotnet_poll(void);
    extern void tcp_timer_tick(void);
    long idle = 0; int handshaked = 0;
    /* Two-phase cap: the box must issue its sotabi_hello FAST (a few hundred k pump
     * iters covers spawn+runtime init) or it is DEAD — e.g. the native runtime
     * exit-127 path (setpgid on a bogus pid before main → never Calls).  Bounding
     * the PRE-handshake wait tightly means a dead box returns the operator console
     * in well under a second instead of spinning the full stream cap.  Once it has
     * handshaked, allow a longer cap for a genuinely long render stream. */
    const long PRE_HELLO_CAP = 400000;
    const long STREAM_CAP    = 3000000;
    for (;;) {
        sot_msg_nbrecv(ep, &_m);
        _len_mi = _m.len;
        if (_len_mi == 0) {   /* no Call pending → pump + retry */
            (void)sotnet_poll();
            if ((idle & 0x3FF) == 0) tcp_timer_tick();
            sot_yield();
            if (++idle > (handshaked ? STREAM_CAP : PRE_HELLO_CAP)) {
                printf("[sotctl] native box %s · returning console (no VM freeze)\n",
                       handshaked ? "stalled mid-stream"
                                  : "never handshaked (native runtime exited at init?)");
                break;
            }
            continue;
        }
        idle = 0;
        sot_word_t op = sot_msg_get(&_m, 0);
        if (op == SOTABI_OP_HELLO) handshaked = 1;

        if (op == SOTABI_OP_HELLO) {
            sot_msg_init(&_m, 0);
            sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OK));
            sot_msg_set(&_m, 1, (uint64_t)(SOTABI_VERSION));
            _m.label = 0;
            _m.len = 2;
            sot_msg_reply(&_m);
            continue;
        }
        if (op == SOTABI_OP_STATS) {
            struct sot_session ss[SOT_SESSION_MAX];
            struct truth_proc_entry pe[64];
            int nsess = sot_session_list(ss, SOT_SESSION_MAX);
            int nproc = truth_list_processes(pe, 64);
            sot_msg_init(&_m, 0);
            sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OK));
            sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)(nsess < 0 ? 0 : nsess)));
            sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)(nproc < 0 ? 0 : nproc)));
            _m.label = 0;
            _m.len = 3;
            sot_msg_reply(&_m);
            continue;
        }
        if (op == SOTABI_OP_RENDER_PULL) {
            if (!rendered) { rlen = sot_render(content_op, arg, buf, (int)sizeof(buf)); rendered = 1; }
            int off = (_len_mi >= 2) ? (int)sot_msg_get(&_m, 1) : 0;
            uint64_t words[SOTABI_CHUNK_WORDS];
            int nwords = 0;
            int n = sotabi_pack_chunk(buf, rlen, off, words, &nwords);
            sot_msg_init(&_m, 0);
            sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OK));
            sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)n));
            for (int w = 0; w < nwords; ++w) sot_msg_set(&_m, 2 + w, (uint64_t)((sot_word_t)words[w]));
            _m.label = 0;
            _m.len = 2 + nwords;
            sot_msg_reply(&_m);
            if (n == 0) break;     /* stream exhausted · the native sotctl now exits */
            continue;
        }
        sot_msg_init(&_m, 0);
        /* unknown op */
        sot_msg_set(&_m, 0, (uint64_t)(SOTABI_E_BADOP));
        _m.label = 0;
        _m.len = 1;
        sot_msg_reply(&_m);
        break;
    }
}

/* Spawn the NATIVE sotctl binary for op g_sotctl_op and serve its render-stream.
 * Called from the orch fault-loop idle branch when the operator typed `sotctl`. */
void orch_spawn_sotctl_pool(void)
{
    /* Render the operator-chosen truth-plane view DIRECTLY (libsot sot_render reads
     * truth-core · the SAME pure path the boot self-tests use) and write it to the
     * OPERATOR console (COM1) via sot_putc — which goes straight to the
     * kernel debug port, BYPASSING the COM3 firehose stdio redirect, so the table
     * lands in the operator's pane (not the diagnostics pane).
     *
     * We do NOT spawn the native world-#3 sotctl binary: its runtime exits 127 at
     * init (a setpgid on a bogus pid before main → it never reaches the sotabi
     * handshake), and spawning + blocking-serving it only froze/hung the
     * single-threaded orch (the `sotctl sessions` freeze).  Direct render is robust,
     * instant, and shows the same table.  The native-binary showcase (the 127 init
     * bug · orch_spawn_native pid injection / sotlibc crt) is a separate follow-up;
     * orch_serve_sotctl_stream is kept (unused) for when that lands. */
    extern int sot_render(int, uint32_t, char *, int);
    static char buf[8192];
    int n = sot_render(g_sotctl_op, g_sotctl_arg, buf, (int)sizeof(buf));
    if (n <= 0) {
        const char *m = "[sotctl] (no data for this view)\r\n";
        for (const char *p = m; *p; ++p) sot_putc(*p);
        return;
    }
    for (int i = 0; i < n; ++i) {
        if (buf[i] == '\n') sot_putc('\r');   /* ONLCR · operator terminal alignment */
        sot_putc((unsigned char)buf[i]);
    }
}

/* doom · spawn doomgeneric (doom.bin) at Tier-0 trusted so it can mmap freely.
 * Mirrors orch_handle_validate: spawn into pool slot 0, run ONE fault loop until
 * doom exits, then release the pool bookkeeping.
 * doom's main() calls doomgeneric_Create(3, {"doom","-iwad","/doom1.wad"}) then
 * 200 render ticks.  /doom1.wad is served by the doom-wad VFS backend. */
__attribute__((unused)) static void orch_handle_doom(void)
{
    sot_msg_t _m = {0};
    printf("[doom] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    /* chocodoom.bin (full Chocolate Doom 3.1.1 / real SDL2) FIRST — the marquee
     * target.  doom.bin (doomgeneric-direct, /dev/doomkbd play path) +
     * doomsdl.bin (SDL showcase) are fallbacks. */
    if (spawn_load_elf("chocodoom.bin", &elf, &sz, &src) != 0 &&
        spawn_load_elf("doom.bin", &elf, &sz, &src) != 0 &&
        spawn_load_elf("doomsdl.bin", &elf, &sz, &src) != 0) {
        printf("[doom] chocodoom/doom/doomsdl not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[doom] doom.bin found via %s · %lu bytes\n", src, sz);

    /* Use pool slot 0 (same as validate). */
    int p = 0;
    if (g_validate_used[p]) {
        printf("[doom] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    /* -mb 8 caps the engine zone heap at 8 MiB (Chocolate's default is 16 MiB,
     * which alone needs 4096 frame-cslots + a 16 MiB arena slice; 8 MiB keeps
     * the footprint comfortably inside the 32 MiB / 8192-cslot arena). doom-
     * generic ignores the unknown arg; Chocolate honours it. */
    const char *argv[] = { "doom", "-iwad", "/doom1.wad", "-mb", "8", NULL };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);   /* Tier-0: pass-through, not silenced-suppressed */

    extern void sotbox_arena_trace(int on);
    sotbox_arena_trace(0);   /* corruption root cause fixed · per-frame trace off */
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        sotbox_arena_trace(0);
        printf("[doom] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[doom] spawned doom.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    orch_fault_loop(orch_get_fault_ep());
    sotbox_arena_trace(0);   /* ARENA-DBG off · trace covered spawn + fault loop */
    printf("[doom] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* Compat-host · run REAL Alpine git (musl-dynamic) at Tier-0 in /tmp/gitrepo:
 *   git init /tmp/gitrepo
 *   (orch seeds /tmp/gitrepo/README into the working tree)
 *   git -C /tmp/gitrepo add README
 *   git -C /tmp/gitrepo commit --allow-empty -m "track README on sotOs"
 *   git -C /tmp/gitrepo ls-files          (proof: README is a TRACKED file)
 *   git -C /tmp/gitrepo log --oneline
 * Each git subcommand is a fresh Tier-0 sotbox (a fork-child execve can't become
 * a fresh dynamic process — the same reason doom/python use the launcher pattern).
 * The spawns share the /tmp sotfs graph, so init's repo + the seeded README carry
 * into add/commit/log.  Proves the real rename() (handlers_abi → lucas_sotfs_rename),
 * the /dev/urandom node, and the libz/libpcre2 dynamic closure from the sysroot.
 * Identity + safe.directory come via -c flags (no /etc/gitconfig — the sysroot
 * packer has no /etc; safe.directory='*' avoids git 2.45's dubious-ownership
 * refusal).  gc.auto/maintenance.auto=off + --no-pager stop git re-exec'ing
 * helpers (the in-process fork+execve of dynamic git isn't supported).
 * commit --allow-empty keeps it idempotent across simreboot: the sotfs WAL
 * persists the repo, so on a re-boot README is already tracked and a normal
 * commit would say "nothing to commit" — --allow-empty still records a commit
 * while ls-files keeps proving README is tracked.  PASS = ls-files shows README
 * + log prints a commit. */
static lucas_state_t s_git_st;

/* Spawn one fresh Tier-0 git sotbox for `argv` and run it to completion under its
 * own fault loop.  Returns 0 on spawn success, -1 on failure. */
static int gitdemo_run(const char *const argv[], const char *label)
{
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf("git", &e, &s, &sr) != 0) {
        printf("[gitdemo] reload 'git' failed (%s) · ABORT\n", label); return -1;
    }
    if (g_validate_used[0]) { printf("[gitdemo] pool slot 0 busy · ABORT\n"); return -1; }
    printf("[gitdemo] === git %s ===\n", label);
    memset(&s_git_st, 0, sizeof(s_git_st));
    int rc = sotbox_spawn_into(&s_git_st, e, s, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[gitdemo] spawn (%s) rc=%d · ABORT\n", label, rc); return -1; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run THIS git to completion */
    g_validate_used[0] = false;
    return 0;
}

__attribute__((unused)) static void orch_handle_gitdemo(void)
{
    sot_msg_t _m = {0};
    printf("[gitdemo] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("git", &elf, &sz, &src) != 0) {
        printf("[gitdemo] 'git' not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[gitdemo] git found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run the sequence below */

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);   /* Tier-0 · real writes + sysroot libs */

    static const char *const A_INIT[]    = { "git", "init", "/tmp/gitrepo", NULL };
    static const char *const A_ADD[]     = { "git", "-c", "safe.directory=*", "-C", "/tmp/gitrepo",
                                             "add", "README", NULL };
    static const char *const A_COMMIT[]  = { "git", "-c", "safe.directory=*", "-c", "user.name=sotOs",
                                             "-c", "user.email=root@sotos.local", "-c", "gc.auto=0",
                                             "-c", "maintenance.auto=false", "-C", "/tmp/gitrepo",
                                             "commit", "--allow-empty", "-m", "track README on sotOs", NULL };
    static const char *const A_LSFILES[] = { "git", "-c", "safe.directory=*", "-C", "/tmp/gitrepo",
                                             "ls-files", NULL };
    static const char *const A_LOG[]     = { "git", "--no-pager", "-c", "safe.directory=*",
                                             "-C", "/tmp/gitrepo", "log", "--oneline", NULL };

    if (gitdemo_run(A_INIT, "init /tmp/gitrepo") != 0) goto done;
    /* Seed a file into the working tree git just created.  lucas_sotfs_install_at
     * resolves the nested parent /gitrepo (the root-only lucas_sotfs_install can't).
     * Overwrites on a re-boot (WAL-persisted repo) — harmless. */
    {
        static const char README[] =
            "sotOs - a capability-based deception & compatibility host on a capability microkernel.\n"
            "This file is tracked by REAL git running as a Tier-0 sotbox.\n";
        int ir = lucas_sotfs_install_at("/tmp/gitrepo/README", README, sizeof(README) - 1);
        printf("[gitdemo] seeded /tmp/gitrepo/README rc=%d\n", ir);
    }
    if (gitdemo_run(A_ADD,     "add README") != 0)            goto done;
    if (gitdemo_run(A_COMMIT,  "commit --allow-empty") != 0)  goto done;
    if (gitdemo_run(A_LSFILES, "ls-files (tracked?)") != 0)   goto done;
    (void)gitdemo_run(A_LOG,   "log --oneline");
done:
    printf("[gitdemo] handler DONE alive=%d\n", sotbox_alive_count());
}

/* Internet-egress Phase 1 · run the dnsprobe fixture (static musl · UDP:53
 * A-query) twice to demonstrate the DNS forwarder + its containment split:
 *   1. Tier-0e (FUNCTOR_TIER_EGRESS · is_egress=true) resolving example.com —
 *      the authorised real forward out the wire.
 *   2. a NORMAL (non-egress) sotbox resolving the canary domain
 *      cdn-edge-telemetry.net — the hermetic DNS-intercept synth answers it
 *      (= 10.0.2.15) WITHOUT touching the real wire.
 * Same orch contract as gitdemo: spawn one fresh sotbox per step under its own
 * fault loop, reply to sotShell first.  Each spawn reuses pool slot 0. */
static lucas_state_t s_dnsprobe_st;

/* Spawn one fresh dnsprobe sotbox for `argv` at the given tier/trust and run it
 * to completion under its own fault loop.  Returns 0 on spawn success. */
static int egress_dns_run(const char *const argv[], int tier, bool trusted,
                          const char *label)
{
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf("dnsprobe.bin", &e, &s, &sr) != 0 &&
        spawn_load_elf("dnsprobe",     &e, &s, &sr) != 0) {
        printf("[egress-dns] reload 'dnsprobe' failed (%s) · ABORT\n", label); return -1;
    }
    if (g_validate_used[0]) { printf("[egress-dns] pool slot 0 busy · ABORT\n"); return -1; }
    memset(&s_dnsprobe_st, 0, sizeof(s_dnsprobe_st));
    int rc = sotbox_spawn_into(&s_dnsprobe_st, e, s, argv,
                               /*initial_tier=*/tier, /*pledge=*/0, /*trusted=*/trusted);
    if (rc != 0) { printf("[egress-dns] spawn (%s) rc=%d · ABORT\n", label, rc); return -1; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run THIS dnsprobe to completion */
    g_validate_used[0] = false;
    return 0;
}

static void orch_handle_egress_dns(void)
{
    sot_msg_t _m = {0};
    printf("[egress-dns] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("dnsprobe.bin", &elf, &sz, &src) != 0 &&
        spawn_load_elf("dnsprobe",     &elf, &sz, &src) != 0) {
        printf("[egress-dns] 'dnsprobe' not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[egress-dns] dnsprobe found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run the sequence below */

    /* 1 · non-egress (default Tier-2) · canary domain → hermetic synth answer.
     * Runs FIRST: the DNS-intercept synth enqueues the answer immediately, so
     * the probe's recvfrom always returns and this leg ALWAYS completes (no
     * internet needed).  Keeping it ahead of the real-forward leg guarantees
     * the canary assertions + `handler DONE` land in the headless boot window
     * even when there is no egress connectivity. */
    /* MUST be a domain the seed table in src/sotnet/dns.c actually carries.
     * The seeds were deliberately moved off self-describing names — a lookup of
     * "malicious-c2.example" tells the attacker it is standing in a honeypot,
     * and .example is IANA-reserved — but this call site kept asking for the
     * retired name.  No table hit meant no intercept, so the Tier-2 canary leg
     * FORWARDED TO THE REAL INTERNET (1.1.1.1) instead of being answered
     * hermetically: a deception failure, not a cosmetic one. */
    static const char *const A_CANARY[] = { "dnsprobe", "cdn-edge-telemetry.net", NULL };
    printf("[egress-dns] === Tier-2 dnsprobe cdn-edge-telemetry.net (canary synth) ===\n");
    (void)egress_dns_run(A_CANARY, /*tier=*/2, /*trusted=*/false,
                         "cdn-edge-telemetry.net (Tier-2 canary synth)");

    /* 2 · Tier-0e REAL forward (example.com → 1.1.1.1) is deliberately NOT run in
     * the unconditional boot demo.  It is a network-dependent operation: with no
     * internet egress its forward spin-poll occupies the orch fault loop for the
     * whole forward window and starves concurrent inbound services (the TLS
     * responder) — i.e. it would wedge every OTHER gate's boot (the tls13/ssh
     * gates run with no real egress).  The forward CODE is wired into the DNS
     * intercept (handlers_net.c · A→dns_forward_query, AAAA→empty-NOERROR) and the
     * pure helpers are host-unit-tested; the UDP connect() no longer opens a stray
     * TCP SYN (handlers_net.c connect fix).  Its live end-to-end proof needs a
     * dedicated internet-connected, non-boot trigger (EGRESS_LIVE) — a Phase-1
     * follow-up.  The hermetic Tier-2 canary leg above is the always-on boot
     * assertion that the intercept + injection path works. */

    printf("[egress-dns] handler DONE\n");
}

/* egress P1 · the END-TO-END proof: a REAL off-the-shelf busybox `wget` does the
 * full userland HTTP fetch as a Tier-0e (is_egress) sotbox — musl getaddrinfo
 * (UDP:53 → our DNS forward → real A record over SLIRP) → socket(TCP) →
 * connect(:80, the RESOLVED IP) → tcp_active_open (real SYN) → HTTP GET +
 * response.  Needs live internet egress (triggered in isolation by
 * tools/egress-http-gate.sh via sendkey, NOT auto-run). */
static lucas_state_t s_egress_http_st;
static void orch_handle_egress_http(void)
{
    sot_msg_t _m = {0};
    printf("[egress-http] handler START\n");
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf("busybox-static.bin", &e, &s, &sr) != 0 &&
        spawn_load_elf("busybox",            &e, &s, &sr) != 0) {
        printf("[egress-http] 'busybox' not found in binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[egress-http] busybox found via %s · %lu bytes\n", sr, s);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-http] pool slot 0 busy · ABORT\n"); return; }
    /* Full real TLS WITH certificate verification: the real ca-certificates bundle
     * is served read-only at /etc/ssl/cert.pem (backends_cacert.c), so busybox
     * wget's openssl s_client helper (-verify_return_error) verifies the real
     * example.com chain against a real trust store — no --no-check-certificate. */
    static const char *const WGET[] = {
        "wget", "-q", "-O", "-", "https://example.com", NULL };
    printf("[egress-http] === Tier-0e busybox wget https://example.com (REAL egress · TLS) ===\n");
    memset(&s_egress_http_st, 0, sizeof(s_egress_http_st));
    int rc = sotbox_spawn_into(&s_egress_http_st, e, s, WGET,
                               /*initial_tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-http] spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run the wget to completion */
    g_validate_used[0] = false;
    printf("[egress-http] handler DONE\n");
}

/* Compat-host · run a glibc-static binary at Tier-0.  Proves the GNU/glibc libc
 * ABI runs on sotOs (not just musl): the probe exercises stdio (printf/fopen/
 * fgets), malloc/free, strtol, uname, getpid — real glibc library code.  Static
 * (no ld-linux loader · that's the glibc-dynamic arc); its whole syscall surface
 * is already supported, so this is a staging-only win, like git.  Mirrors
 * orch_handle_doom: spawn, reply, run ONE fault loop until it exits. */
static lucas_state_t s_glibc_st;
/* ADR 0008 · gVisor syscall suite as a compatibility oracle.
 *
 * The suite is a normal static x86_64 Linux ELF, so it runs as an ordinary
 * Tier-0 sotbox and every assertion it makes lands on LucAs's syscall layer.
 * That is the whole value: gVisor's tests are dense in exactly the edge cases
 * a hand-written battery never covers — undocumented fcntl behaviour, exact
 * mmap flag semantics, exact errno values — and they were written by people
 * who already paid for them.
 *
 * A failure here is DATA, not a broken gate: the same binary runs on the Linux
 * host to produce the reference, and the divergence between the two is the
 * finding (tools/gvisor-oracle-diff.sh).  Tier-0/trusted on purpose — this is
 * measuring ABI fidelity, not exercising containment.
 *
 * `filter` is an optional --gtest_filter (NULL/empty = run everything). */
static lucas_state_t s_gvisor_st;
static void orch_handle_syscalltest(const char *filter)
{
    sot_msg_t _m = {0};
    printf("[syscalltest] handler START%s%s\n",
           (filter && filter[0]) ? " · filter=" : "",
           (filter && filter[0]) ? filter : "");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("gvisor-syscalls.bin", &elf, &sz, &src) != 0) {
        printf("[syscalltest] 'gvisor-syscalls.bin' not in binstore · build it with "
               "`bash src/test/gvisor-syscalls/build.sh` then rebuild · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[syscalltest] gvisor-syscalls.bin found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell */

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    /* The oracle needs the HEAVY arena.  The binary is 6.6 MiB, well under the
     * 16 MiB size threshold that routes a box there automatically — but size is
     * the wrong predictor here.  It runs 717 test cases in ONE process, and
     * their mappings accumulate: measured at case 537, retyped=8154 (=31 MiB of
     * a 32 MiB arena), reused=266, freelist=0, and the next pthread_create
     * faulted.  Only 15 munmaps happened in the whole run, so this is not
     * unreclaimed memory — it is a legitimately large cumulative footprint that
     * a regular arena cannot hold.
     *
     * Same case the comment in spawn.c already describes for gtkspike: a small
     * ELF with a huge runtime footprint, routed explicitly rather than by size.
     * This does NOT weaken the default bound for anything else — it is a
     * one-shot request for this spawn only. */
    {
        extern void sotbox_request_heavy_next(void);
        sotbox_request_heavy_next();
        printf("[syscalltest] requesting the heavy arena · 717 cases in one process\n");
    }

    if (g_validate_used[0]) { printf("[syscalltest] pool slot 0 busy · ABORT\n"); goto done; }
    {
        /* gtest wants its flag as one argv entry.  Built here rather than in
         * sotShell so the guest sees exactly what orch spawned. */
        static char filter_arg[SOTOS_SYSCALLTEST_FILTER_MAX + 32];
        const char *argv[3];
        int argc = 0;
        /* argv[0] ABSOLUTO a proposito.  lucas_stack_setup solo adopta como
         * exe_path un argv[0] absoluto, y sin exe_path /proc/self/exe contesta
         * "/bin/busybox" — la identidad de engano del shell del atacante, que
         * aqui es simplemente falsa.  Con la ruta absoluta el binario se llama
         * como lo que es, y execve("/proc/self/exe") (el patron con que los
         * casos de locks arrancan su ayudante) resuelve por basename contra el
         * binstore, donde la entrada ya existe. */
        argv[argc++] = "/bin/gvisor-syscalls.bin";
        if (filter && filter[0]) {
            snprintf(filter_arg, sizeof(filter_arg), "--gtest_filter=%s", filter);
            argv[argc++] = filter_arg;
        }
        argv[argc] = NULL;

        memset(&s_gvisor_st, 0, sizeof(s_gvisor_st));
        int rc = sotbox_spawn_into(&s_gvisor_st, elf, sz, argv,
                                   /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
        if (rc != 0) { printf("[syscalltest] sotbox_spawn_into rc=%d · ABORT\n", rc); goto done; }
        g_validate_used[0] = true;
        /* The suite is the session owner: if a case leaks a helper process the
         * loop must still hand the console back (see fault_loop.c). */
        orch_fault_loop_set_owner_pid(s_gvisor_st.synthetic_pid);
        orch_fault_loop(orch_get_fault_ep());
        g_validate_used[0] = false;
    }
done:
    printf("[syscalltest] handler DONE alive=%d\n", sotbox_alive_count());
}

static void orch_handle_glibc(void)
{
    sot_msg_t _m = {0};
    printf("[glibc] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("glibc-probe", &elf, &sz, &src) != 0) {
        printf("[glibc] 'glibc-probe' not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[glibc] glibc-probe found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell */

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);   /* Tier-0 trusted compat workload */
    if (g_validate_used[0]) { printf("[glibc] pool slot 0 busy · ABORT\n"); goto done; }
    {
        const char *argv[] = { "glibc-probe", NULL };
        memset(&s_glibc_st, 0, sizeof(s_glibc_st));
        int rc = sotbox_spawn_into(&s_glibc_st, elf, sz, argv,
                                   /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
        if (rc != 0) { printf("[glibc] sotbox_spawn_into rc=%d · ABORT\n", rc); goto done; }
        g_validate_used[0] = true;
        orch_fault_loop(orch_get_fault_ep());   /* run glibc-probe to completion */
        g_validate_used[0] = false;
    }
done:
    printf("[glibc] handler DONE alive=%d\n", sotbox_alive_count());
}

/* Compat-host · run real GNU tools (musl-dynamic, from Alpine) at Tier-0:
 * GNU coreutils 9.5 (multi-call ls/cat/wc), grep, sed, gawk — on the honey
 * /etc/passwd.  Each tool is a fresh Tier-0 sotbox; libs resolve from the
 * sysroot.  Proves the GNU userland (not busybox) runs on sotOs. */
static lucas_state_t s_gnu_st;
static int gnu_run(const char *binname, const char *const argv[], const char *label)
{
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf(binname, &e, &s, &sr) != 0) {
        printf("[gnu] '%s' not found in binstore · skip (%s)\n", binname, label); return -1;
    }
    if (g_validate_used[0]) { printf("[gnu] pool slot 0 busy · ABORT\n"); return -1; }
    printf("[gnu] === %s ===\n", label);
    memset(&s_gnu_st, 0, sizeof(s_gnu_st));
    int rc = sotbox_spawn_into(&s_gnu_st, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[gnu] spawn (%s) rc=%d · ABORT\n", label, rc); return -1; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    return 0;
}
static void orch_handle_gnu(void)
{
    sot_msg_t _m = {0};
    printf("[gnu] handler START\n");
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf("grep", &e, &s, &sr) != 0) {
        printf("[gnu] GNU tools not staged in binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);
    gnu_run("coreutils", (const char *const[]){ "coreutils", "--coreutils-prog=ls", "-la", "/tmp", NULL },
            "GNU coreutils ls -la /tmp");
    gnu_run("coreutils", (const char *const[]){ "coreutils", "--coreutils-prog=cat", "/etc/passwd", NULL },
            "GNU coreutils cat /etc/passwd");
    gnu_run("coreutils", (const char *const[]){ "coreutils", "--coreutils-prog=wc", "-l", "/etc/passwd", NULL },
            "GNU coreutils wc -l /etc/passwd");
    gnu_run("grep", (const char *const[]){ "grep", "-c", "", "/etc/passwd", NULL },
            "GNU grep -c (line count via empty pattern)");
    gnu_run("grep", (const char *const[]){ "grep", "root", "/etc/passwd", NULL },
            "GNU grep root /etc/passwd");
    gnu_run("sed", (const char *const[]){ "sed", "s/root/ROOT/g", "/etc/passwd", NULL },
            "GNU sed s/root/ROOT/g");
    gnu_run("gawk", (const char *const[]){ "gawk", "-F:", "{ print \"user=\" $1 }", "/etc/passwd", NULL },
            "GNU awk -F: print usernames");
    printf("[gnu] handler DONE alive=%d\n", sotbox_alive_count());
}

/* Compat-host · run an off-the-shelf glibc-DYNAMIC PIE at Tier-0, loaded by the
 * REAL glibc dynamic linker ld-linux-x86-64.so.2 (not ld-musl).  sotOs's dynamic
 * path already fetches the interp by basename, so this exercises the glibc loader
 * bring-up: ld-linux self-relocates, opens libc.so.6 (sysroot /usr/lib/x86_64-
 * linux-gnu via the /lib alias), relocates it, runs its init, jumps to the PIE.
 * Exploratory — finds the gaps between the proven ld-musl path and glibc's loader. */
static lucas_state_t s_glibcdyn_st;
static int glibcdyn_run(const char *binname, const char *const argv[], const char *label)
{
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf(binname, &e, &s, &sr) != 0) {
        printf("[glibcdyn] '%s' not in binstore · skip (%s)\n", binname, label); return -1;
    }
    if (g_validate_used[0]) { printf("[glibcdyn] pool slot 0 busy · ABORT\n"); return -1; }
    printf("[glibcdyn] === %s ===\n", label);
    memset(&s_glibcdyn_st, 0, sizeof(s_glibcdyn_st));
    int rc = sotbox_spawn_into(&s_glibcdyn_st, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[glibcdyn] spawn (%s) rc=%d · ABORT\n", label, rc); return -1; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    return 0;
}
/* real-tools fs battery · GNU bash -c drives real GNU tar + coreutils through a
 * recursive-fs workflow.  The `tar -xf` extract of a nested tree exercises the
 * dir-fd VFS support (GNU tar uses dirfd-relative openat/mkdirat for nested
 * paths, which mis-resolved to "/" before).  Uncompressed tar so there is no
 * gzip subprocess+pipe (which deadlocks the single-threaded orch). */
static void orch_handle_toolsfs(void)
{
    sot_msg_t _m = {0};
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    static const char *const TOOLSFS_ENVP[] = {
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME=/root", NULL };
    printf("[tools-fs] handler START\n");
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    static const char *const BASH_ARGV[] = {
        "bash", "-c",
        "set -e\n"
        "cd /tmp\n"                                  /* relative paths · mkdir -p never touches / */
        "rm -rf tb; mkdir -p tb/src/a/b/c\n"
        "echo deepfile-contents > tb/src/a/b/c/deep.txt\n"
        "echo topfile > tb/src/top.txt\n"
        "echo '  [1] GNU tar -cf (archive the nested tree)'\n"
        "tar -cf tb/arc.tar -C tb src\n"
        "mkdir -p tb/out\n"
        "echo '  [2] GNU tar -xf (extract -> recreate nested dirs via dir-fd)'\n"
        "tar -xf tb/arc.tar -C tb/out\n"
        "echo \"  [3] read back the deep file: $(cat tb/out/src/a/b/c/deep.txt)\"\n"
        "echo '  [4] cp -r (recursive copy)'\n"
        "cp -r tb/out/src tb/copy\n"
        "echo \"  [5] copy has the deep file: $(cat tb/copy/a/b/c/deep.txt)\"\n"
        "echo '  [6] rm -rf (recursive remove · scandir+unlinkat by dir-fd)'\n"
        "rm -rf tb/copy\n"
        "[ ! -e tb/copy ] && echo '  [7] copy removed'\n"
        "echo TOOLS_FS_OK nested-tar-extract+cat+cp-r+rm-rf\n",
        NULL };
    sotbox_spawn_set_envp_next(TOOLSFS_ENVP);   /* PATH so bash finds tar/cp/rm/cat */
    glibcdyn_run("debian-bash", BASH_ARGV,
                 "real-tools fs battery · GNU tar nested extract + cp -r + rm -rf");
    printf("[tools-fs] handler DONE alive=%d\n", sotbox_alive_count());
}

/* daVE · Hito 1a · un PE32+ x64 corriendo como caja de ABI NT.
 *
 * El criterio del hito: el cargador carga y el .exe imprime por un NtWriteFile
 * minimo.  El binario no importa NADA — ejecuta `syscall` directamente, que es
 * la tecnica que usa el malware para saltear los hooks de userland, y el goal
 * la pide explicitamente.  Ver tools/dave-make-hello-pe.py. */
static lucas_state_t s_dave_st;

/* Una corrida de daVE · carga el PE con la politica pedida y corre el bucle
 * hasta que la caja sale.  Sale aparte porque el Hito 5 corre EL MISMO binario
 * tres veces con tres politicas, y tener el spawn copiado tres veces seria el
 * defecto de siempre: tres sitios donde arreglar lo mismo. */
static void dave_run(const char *what, const void *pe, unsigned long sz,
                     int policy, const char *label)
{
    extern void dave_box_set_policy_next(int);
    extern void dave_box_set_image_next(const char *);
    extern const char *dave_box_policy_name(int);
    /* policy < 0 · sin politica EXPLICITA: la caja toma la de la sesion del operador (sotctl policy dave · Hito 5), si hay. */
    printf("[dave] ══ %s ══ (%s · %s)\n", label, what, policy < 0 ? "la politica de la sesion" : dave_box_policy_name(policy));
    if (policy >= 0) dave_box_set_policy_next(policy);
    dave_box_set_image_next(what);
    memset(&s_dave_st, 0, sizeof(s_dave_st));
    /* K1 · un PE que carga DLL (kernel32, msvcrt…) va al arena PESADO: la
     * clausura de whoami.exe no entra en uno regular (ver dave_dll.h). */
    if (dave_dll_wants_heavy((const uint8_t *)pe, sz)) {
        printf("[dave] dll · %s carga DLL · arena pesado · eco de syscalls (400)\n", what);
        sotbox_request_heavy_next();
        extern void dave_prov_set_echo(uint32_t);
        dave_prov_set_echo(400);
    }
    const char *const argv[] = { what, NULL };
    int rc = sotbox_spawn_into(&s_dave_st, pe, sz, argv,
                               /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[dave] spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    { extern void dave_prov_set_echo(uint32_t); dave_prov_set_echo(0); }
}

/* ── UN .exe SUELTO, POR NOMBRE ────────────────────────────────────────────
 *
 * El analogo Windows del `run /tmp/<elf>`: se busca por nombre en
 * binstore/rwbinstore/CPIO y se corre como caja de ABI NT.  Reusa el MISMO
 * `dave_run` que la bateria; el ABI (PE/PE32/Mach-O) lo decide el spawn por el
 * magic, no aca — un `.macho` se reconoce y se rechaza con su motivo, igual
 * que en el Hito 9. */
static void orch_handle_dave_run(const char *name)
{
    sot_msg_t _m = {0};
    const void *pe = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf(name, &pe, &sz, &src) != 0) {
        printf("[dave] run '%s' · NO esta en el binstore/sotfs/CPIO\n", name);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[dave] === '%s' · %lu bytes via %s ===\n", name, sz, src);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
    if (g_validate_used[0]) { printf("[dave] pool slot 0 ocupado · ABORT\n"); return; }
    dave_run(name, pe, sz, -1, "un .exe suelto");   /* lo que lanza el operador: con la politica de la sesion */
}

/* Los DOS inventarios · `dave list` (Windows) y `linux-bins` (Linux).  Salen
 * del MISMO binstore, filtrados por sufijo: es la forma de responder «que hay
 * para correr, y de que lado», sin hardcodear listas en el handler. */
static int name_has_suffix(const char *n, const char *suf)
{
    size_t nl = strlen(n), sl = strlen(suf);
    return nl >= sl && strcmp(n + nl - sl, suf) == 0;
}

/* Escribe UNA linea a la CONSOLA DEL OPERADOR (el GTK window, via el fb)
 * ADEMAS del firehose (printf).  Los inventarios salian solo por el serial de
 * orch y el operador tenia que «mirar el firehose» — ahora los ve en su propia
 * consola.  En headless (sin fb) `console_fb_puts` es un no-op y el firehose
 * sigue siendo el unico registro. */
static void op_echo(const char *line)
{
    printf("%s", line);
    console_fb_puts(line);
}

static void orch_handle_dave_list(void)
{
    sot_msg_t _m = {0};
    static char names[SOTFS_BINSTORE_MAX_ENTRIES][SOTFS_BINSTORE_NAME_BYTES];
    long n = binstore_list_names(names, SOTFS_BINSTORE_MAX_ENTRIES);
    if (n < 0) { char err[80];
                 snprintf(err, sizeof(err), "[dave] list · binstore no disponible (rc=%ld)\n", n);
                 op_echo(err);
                 sot_msg_init(&_m, 0);
                 _m.label = 1;
                 _m.len = 0;
                 sot_msg_reply(&_m); return; }
    op_echo("[dave] .exe/.macho disponibles · correr con `dave <nombre>`:\n");
    for (long i = 0; i < n; ++i)
        if (name_has_suffix(names[i], ".exe") || name_has_suffix(names[i], ".macho")) {
            char line[SOTFS_BINSTORE_NAME_BYTES + 4];
            snprintf(line, sizeof(line), "  %s\n", names[i]);
            op_echo(line);
        }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
}

static void orch_handle_linux_bins(void)
{
    sot_msg_t _m = {0};
    static char names[SOTFS_BINSTORE_MAX_ENTRIES][SOTFS_BINSTORE_NAME_BYTES];
    long n = binstore_list_names(names, SOTFS_BINSTORE_MAX_ENTRIES);
    if (n < 0) { char err[80];
                 snprintf(err, sizeof(err), "[linux-bins] binstore no disponible (rc=%ld)\n", n);
                 op_echo(err);
                 sot_msg_init(&_m, 0);
                 _m.label = 1;
                 _m.len = 0;
                 sot_msg_reply(&_m); return; }
    op_echo("[linux-bins] binarios Linux del binstore (coreutils por persona con prefijo <distro>-):\n");
    for (long i = 0; i < n; ++i)
        if (!name_has_suffix(names[i], ".exe") && !name_has_suffix(names[i], ".macho")) {
            char line[SOTFS_BINSTORE_NAME_BYTES + 4];
            snprintf(line, sizeof(line), "  %s\n", names[i]);
            op_echo(line);
        }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
}

/* ── UN .exe CONOCIDO Y REAL · whoami.exe de Windows 11 ───────────────────
 *
 * No es un binario escrito para esta demo: es el que trae el Windows de este
 * disco, byte por byte.  Importa de ONCE DLLs —ADVAPI32, KERNEL32, msvcrt,
 * USER32, WS2_32, VERSION, AUTHZ, SspiCli, wkscli, netutils y ntdll— y daVE
 * presenta UNA.
 *
 * No se espera que imprima el nombre de usuario.  Lo que se mide es otra
 * cosa, y es la que sirve: HASTA DONDE LLEGA, QUE PIDIO, y POR QUE PARA.  Un
 * cargador que se niega a abrirlo no dice nada; uno que lo carga, lo arranca
 * y registra sus primeras llamadas dice exactamente que le falta al sistema
 * para correrlo — que es la diferencia entre «no soportado» y una hoja de
 * ruta. */
static void orch_handle_dave_real(void)
{
    const void *pe = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("whoami.exe", &pe, &sz, &src) != 0) {
        printf("[dave] aviso · 'whoami.exe' no esta en el binstore\n");
        return;
    }
    printf("[dave] === UN .exe REAL DE WINDOWS · whoami.exe · %lu bytes via %s ===\n",
           sz, src);
    /* Corre desde SU sitio, System32: ahi busca su propio archivo (version.dll) y su .mui (es-ES\whoami.exe.mui). */
    { extern void dave_box_set_image_dir_next(const char *); dave_box_set_image_dir_next("C:\\Windows\\System32\\"); }
    dave_run("whoami.exe", pe, sz, 0,
             "UN .exe CONOCIDO · whoami.exe de Windows 11, sin tocar");

    /* K1/K3 · un programa de consola NORMAL (mingw-w64, kernel32 + msvcrt):
     * printf, GetConsoleMode/WriteConsoleW por los IOCTL de \Device\ConDrv,
     * y dos consultas de identidad.  Ver src/test/dave-pe/k1hello-src/. */
    const void *k1 = NULL; unsigned long k1sz = 0; const char *k1src = "?";
    if (spawn_load_elf("k1hello.exe", &k1, &k1sz, &k1src) == 0) {
        printf("[dave] k1hello.exe via %s · %lu bytes\n", k1src, k1sz);
        dave_run("k1hello.exe", k1, k1sz, 0, "K1 · un .exe de consola NORMAL (mingw, kernel32 + msvcrt)");
    }
    /* rtlprobe.exe · la superficie de ntdll que kernelbase usa, por la API PUBLICA (setjmp, EncodePointer, SList, directorio actual,
     * SearchPath, atomos globales, FormatMessage, hashes, LZNT1, semaforos, WoW64).  Ver src/test/dave-pe/rtlprobe-src/. */
    const void *rp = NULL; unsigned long rpsz = 0; const char *rpsrc = "?";
    if (spawn_load_elf("rtlprobe.exe", &rp, &rpsz, &rpsrc) == 0) {
        printf("[dave] rtlprobe.exe via %s · %lu bytes\n", rpsrc, rpsz);
        dave_run("rtlprobe.exe", rp, rpsz, 0, "rtlprobe · la superficie de ntdll por la API publica");
    }
    /* evadeprobe.exe · lo que una muestra EVASIVA pregunta antes de decidir si corre (depurador, maquina chica, sandbox, VM, relojes,
     * actividad de usuario), bajo la politica «sandbox limpio» (1): cada DELATA es una razon por la que una muestra real no se hubiera
     * detonado.  Ver src/test/dave-pe/evadeprobe-src/. */
    const void *ep = NULL; unsigned long epsz = 0; const char *epsrc = "?";
    if (spawn_load_elf("evadeprobe.exe", &ep, &epsz, &epsrc) == 0) {
        printf("[dave] evadeprobe.exe via %s · %lu bytes\n", epsrc, epsz);
        dave_run("evadeprobe.exe", ep, epsz, 1, "evadeprobe · lo que pregunta una muestra evasiva (sandbox limpio)");
    }

    /* K2 · winedetect.exe · lo que una muestra hace para saber si corre bajo
     * Wine.  Las DLL son las de Wine: el veredicto tiene que ser LIMPIO. */
    const void *wd = NULL; unsigned long wdsz = 0; const char *wdsrc = "?";
    if (spawn_load_elf("winedetect.exe", &wd, &wdsz, &wdsrc) == 0) {
        printf("[dave] winedetect.exe via %s · %lu bytes\n", wdsrc, wdsz);
        dave_run("winedetect.exe", wd, wdsz, 0, "K2 · ¿se ve Wine? · las detecciones de una muestra");
    }

    /* SEH de x64 · sehtest.exe · __try/__except/__finally de C como los arma el compilador (scope tables de
     * __C_specific_handler), RaiseException, CONTINUE_EXECUTION, un __finally en el unwind y una caminata de pila.
     * Bajo Wine de verdad da OK en los seis casos. */
    const void *st = NULL; unsigned long stsz = 0; const char *stsrc = "?";
    if (spawn_load_elf("sehtest.exe", &st, &stsz, &stsrc) == 0) {
        printf("[dave] sehtest.exe via %s · %lu bytes\n", stsrc, stsz);
        dave_run("sehtest.exe", st, stsz, 0, "SEH de x64 · __try/__except/__finally de C");
    }
}

/* ── HITO 8 · UN ENSAMBLADO .NET DE VERDAD ────────────────────────────────
 *
 * `InstallUtil.exe` del .NET Framework 4.0.30319, entero, del Windows de este
 * disco.  Es el binario que medio arsenal ofensivo usa para cargar codigo
 * gestionado desde la linea de comandos, asi que caracterizarlo bien no es un
 * ejercicio de formato: es lo primero que hay que saber de una muestra.
 *
 * NO VA A CORRER, Y ESO ESTA DICHO DE ANTEMANO.  Su punto de entrada no es
 * codigo: es un TOKEN de la tabla MethodDef, y quien lo resuelve es un CoreCLR
 * que todavia no existe.  Nativamente el .text tiene seis bytes —un salto a
 * `mscoree!_CorExeMain`— y ahi se acaba.
 *
 * Lo que la corrida demuestra es lo otro: que daVE lo abre, lo mapea, lee su
 * COR20, saca la version del runtime de donde REALMENTE esta (una cadena en
 * los metadatos, no los `runtime_major/minor`, que dicen 2.5 en todo .NET
 * desde 2005), nombra sus cinco flujos, y recien entonces dice que le falta.
 * Eso es una hoja de ruta; «no soportado» no lo es. */
static void orch_handle_dave_dotnet(void)
{
    const void *pe = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("dotnet64.exe", &pe, &sz, &src) != 0) {
        printf("[dave] aviso · 'dotnet64.exe' no esta en el binstore\n");
        return;
    }
    printf("[dave] === UN ENSAMBLADO .NET REAL · InstallUtil.exe · %lu bytes "
           "via %s ===\n", sz, src);
    dave_run("dotnet64.exe", pe, sz, 0,
             "HITO 8 · .NET · InstallUtil.exe del Framework 4.0.30319");
}

/* ── OCI · UNA IMAGEN DE CONTENEDOR, CORRIDA EN UNA sotBox ────────────────
 *
 * LA METODOLOGIA, Y POR QUE NO ES «PORTAR DOCKER»
 *
 * Docker no es un formato de ejecucion: es un demonio que habla con un
 * runtime (runc) que habla con el kernel de Linux por namespaces, cgroups y
 * capabilities.  Portar ESO a sotOs seria portar la implementacion de un
 * aislamiento que sotOs ya tiene, y tenerlo dos veces.
 *
 * Lo que SI es un formato es la imagen: un rootfs en capas mas un
 * `config.json`.  Y una sotBox ya es lo que un contenedor QUIERE ser — un
 * espacio de direcciones propio, su vspace, su tabla de capabilities, su
 * arena de memoria acotada y su vista de archivos.  Asi que la integracion no
 * es un puerto: es un SHIM que traduce el config a una especificacion de
 * sotBox.
 *
 *   config.json          →  sotBox
 *   ───────────────────────────────────────────────────────────────────
 *   rootfs (las capas)   →  el arbol montado en sotfs
 *   process.args         →  argv del spawn
 *   process.env          →  envp del spawn
 *   process.cwd          →  el directorio de trabajo
 *   linux.namespaces     →  NO se traduce · una sotBox ya esta aislada por
 *                           construccion; no hay nada que «desconectar»
 *   linux.resources      →  la arena de la caja (su tope de memoria ES el
 *                           cgroup)
 *   process.capabilities →  las capabilities de sotKernel que se le dan, que es
 *                           el modelo de verdad y no una lista de excepciones
 *   mounts               →  las vistas de sotfs
 *
 * Lo que esta demo demuestra es la parte que no se puede afirmar sin correrla:
 * que el BINARIO DE LA IMAGEN —no uno parecido, no uno recompilado— ejecuta.
 * El busybox de abajo salio de `alpine:3.20` con `podman save`, y llega al
 * binstore byte por byte. */
static void orch_handle_oci(void)
{
    sot_msg_t _m = {0};
    printf("[oci] handler START\n");
    const void *bb = NULL; unsigned long bbsz = 0; const char *bbsrc = "?";
    if (spawn_load_elf("oci-busybox", &bb, &bbsz, &bbsrc) != 0) {
        printf("[oci] 'oci-busybox' no esta en el binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[oci] imagen: docker.io/library/alpine:3.20\n");
    printf("[oci]   config digest sha256:bf8527eb54c3…a731 · Cmd=[\"/bin/sh\"] · 1 capa\n");
    printf("[oci]   /bin/busybox de ESA capa · %lu bytes via %s · PIE musl\n",
           bbsz, bbsrc);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    /* Lo que el shim traduciria del config · aqui se pasa a mano para que se
     * vea QUE es lo que hay que traducir. */
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    static const char *const OCI_ENVP[] = {
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        NULL };

    /* `busybox` sin applet imprime su version y su lista · sale de ESTE
     * binario, asi que es la prueba de que corrio el de la imagen. */
    sotbox_spawn_set_envp_next(OCI_ENVP);
    glibcdyn_run("oci-busybox", (const char *const[]){ "busybox", NULL },
                 "OCI · busybox de alpine:3.20 · su propia version");
    sotbox_spawn_set_envp_next(OCI_ENVP);
    glibcdyn_run("oci-busybox", (const char *const[]){ "uname", "-a", NULL },
                 "OCI · uname -a desde el contenedor");
    sotbox_spawn_set_envp_next(OCI_ENVP);
    glibcdyn_run("oci-busybox", (const char *const[]){ "sh", "-c",
                 "echo \"hola desde alpine:3.20 sobre sotOs\"; id; pwd", NULL },
                 "OCI · /bin/sh -c · el Cmd del config.json");

    printf("[oci] handler DONE\n");
}

/* ── `dave demo` · daVE EN PANTALLA ────────────────────────────────────────
 *
 * `dave` corre la bateria entera (42 secciones, el oraculo de Wine incluido) y
 * todo lo que dice va al serial: en la consola del operador solo se veia
 * «loading…» y, un rato despues, «handler returned».  Para la mesa de Arsenal
 * y el video hace falta lo contrario: pocas corridas, en ingles, y que se vea.
 *
 * Son las mismas corridas que la bateria (el mismo dave_run, las mismas
 * politicas) y lo que se muestra sale de ESTA corrida: la consola de la caja
 * (dave_console_capture) y el veredicto del grafo (dave_box_last_detect).  Lo
 * que la muestra imprime se muestra tal cual cuando no hay nada que traducir
 * (whoami, EVASION/PAYLOAD); evadeprobe y ransom.exe imprimen en castellano,
 * y de ellos se muestra el resultado medido, no una traduccion de su texto.
 * Las lineas van a la pantalla y al serial con el prefijo [dave-demo]. */
static void dave_demo_say(const char *fmt, ...)
{
    extern void console_fb_puts(const char *);
    char line[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    printf("[dave-demo] %s", line);
    console_fb_puts(line);
}

/* El ultimo renglon no vacio que la caja escribio, sin el fin de linea.  El
 * ultimo y no el primero: antes del programa, el arranque del ntdll sintetizado
 * corre la sonda de 32 bits (Hito 7), que escribe su propio renglon en la
 * misma consola. */
static void dave_demo_last_line(char *out, size_t cap)
{
    extern const char *dave_console_capture(void);
    const char *s = dave_console_capture();
    const char *beg = NULL, *end = NULL;
    for (const char *p = s; *p; ) {
        const char *q = p;
        while (*q && *q != '\r' && *q != '\n') ++q;
        if (q > p) { beg = p; end = q; }
        p = *q ? q + 1 : q;
    }
    size_t n = 0;
    if (beg)
        for (; beg + n < end && n + 1 < cap; ++n) out[n] = beg[n];
    out[n] = '\0';
}

/* Un renglon en blanco en pantalla · al serial no le hace falta. */
static void dave_demo_gap(void)
{
    extern void console_fb_puts(const char *);
    console_fb_puts("\n");
}

/* spawn_load_elf deja los bytes en UN buffer compartido: cada carga pisa la
 * anterior, asi que cada binario se carga justo antes de su corrida (como en
 * la bateria), nunca todos al principio. */
static int dave_demo_load(const char *name, const void **pe, unsigned long *sz)
{
    const char *src = "?";
    return spawn_load_elf(name, pe, sz, &src) == 0;
}

static void orch_handle_dave_demo(void)
{
    extern void dave_console_capture_reset(void);
    extern const char *dave_console_capture(void);
    extern void dave_box_last_detect(int *, uint32_t *, uint32_t *);
    extern void dave_box_last_detect_reset(void);
    extern int  dave_box_seed_docs(int);
    const void *pe = NULL; unsigned long sz = 0;
    sot_msg_t _m = {0};

    printf("[dave] demo START\n");
    if (!dave_demo_load("antivm.exe", &pe, &sz) && !dave_demo_load("ransom.exe", &pe, &sz)) {
        printf("[dave] demo · ni antivm.exe ni ransom.exe en el binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
    if (g_validate_used[0]) { printf("[dave] pool slot 0 ocupado · ABORT\n"); return; }

    char buf[96];
    dave_demo_gap();
    dave_demo_say("=== daVE · Windows programs on our own NT system-call layer ===\n");
    dave_demo_say("    orch answers every Nt* call; Wine's user-mode DLLs run on top\n");

    dave_demo_gap();
    dave_demo_say("[1/4] whoami.exe · the real Windows 11 binary, unmodified\n");
    if (dave_demo_load("whoami.exe", &pe, &sz)) {
        extern void dave_box_set_image_dir_next(const char *);
        dave_box_set_image_dir_next("C:\\Windows\\System32\\");
        dave_console_capture_reset();
        dave_run("whoami.exe", pe, sz, 0, "demo · whoami.exe");
        dave_demo_last_line(buf, sizeof(buf));
        dave_demo_say("      win> %s\n", buf[0] ? buf : "(no output)");
        dave_demo_say("      user and machine come from the Windows persona\n");
    } else {
        dave_demo_say("      skipped: whoami.exe is not in the binstore\n");
    }

    dave_demo_gap();
    dave_demo_say("[2/4] evadeprobe.exe · what an evasive sample checks · clean sandbox\n");
    if (dave_demo_load("evadeprobe.exe", &pe, &sz)) {
        dave_console_capture_reset();
        dave_run("evadeprobe.exe", pe, sz, 1, "demo · evadeprobe");
        dave_demo_say("      debugger, uptime, CPU/RAM/disk, user, timezone, sleep timing,\n");
        dave_demo_say("      tools, processes, VM and Wine traces, BIOS, recent files\n");
        const char *fin = strstr(dave_console_capture(), "FIN ");
        unsigned ok = 0, tot = 0;
        if (fin) {
            const char *p = fin + 4;
            while (*p >= '0' && *p <= '9') ok = ok * 10 + (unsigned)(*p++ - '0');
            if (*p == '/') ++p;
            while (*p >= '0' && *p <= '9') tot = tot * 10 + (unsigned)(*p++ - '0');
            dave_demo_say("      %u/%u checks look like an ordinary desktop\n", ok, tot);
        } else {
            dave_demo_say("      the probe did not finish\n");
        }
    } else {
        dave_demo_say("      skipped: evadeprobe.exe is not in the binstore\n");
    }

    dave_demo_gap();
    dave_demo_say("[3/4] antivm.exe · one binary, three answers from the host\n");
    if (dave_demo_load("antivm.exe", &pe, &sz)) {
        static const char *const pol[3] = {
            "no policy (the truth) .....", "clean-sandbox policy ......",
            "honey-environment policy .." };
        for (int k = 0; k < 3; ++k) {
            dave_demo_load("antivm.exe", &pe, &sz);
            dave_console_capture_reset();
            dave_run("antivm.exe", pe, sz, k, "demo · antivm.exe");
            const char *c = dave_console_capture();
            dave_demo_say("      %s %s\n", pol[k],
                          strstr(c, "PAYLOAD") ? "PAYLOAD" :
                          strstr(c, "EVASION") ? "EVASION" : "(no verdict)");
        }
        dave_demo_say("      the same bytes every time: only daVE's answers change\n");
    } else {
        dave_demo_say("      skipped: antivm.exe is not in the binstore\n");
    }

    dave_demo_gap();
    dave_demo_say("[4/4] ransom.exe · ransomware against 4 seeded documents\n");
    if (dave_demo_load("ransom.exe", &pe, &sz)) {
        int det; uint32_t rtw, ren;
        dave_box_seed_docs(4);
        dave_box_last_detect_reset();
        dave_console_capture_reset();
        dave_run("ransom.exe", pe, sz, 0, "demo · ransom.exe · sin politica");
        dave_box_last_detect(&det, &rtw, &ren);
        dave_demo_say("      no policy ................ %s · %u documents touched\n",
                      strstr(dave_console_capture(), "sospechoso") ? "it leaves" : "it runs",
                      rtw);
        dave_demo_load("ransom.exe", &pe, &sz);
        dave_box_last_detect_reset();
        dave_console_capture_reset();
        dave_run("ransom.exe", pe, sz, 1, "demo · ransom.exe · politica limpia");
        dave_box_last_detect(&det, &rtw, &ren);
        dave_demo_say("      clean-sandbox policy ..... %u read and overwritten, %u renamed\n",
                      rtw, ren);
        dave_demo_say("      provenance graph ......... %s\n",
                      det ? "MASS ENCRYPTION flagged" : "no pattern");
    } else {
        dave_demo_say("      skipped: ransom.exe is not in the binstore\n");
    }

    dave_demo_gap();
    dave_demo_say("=== done · every box contained, the host untouched ===\n");
    printf("[dave] demo DONE\n");
}

static void orch_handle_dave(void)
{
    sot_msg_t _m = {0};
    printf("[dave] handler START\n");
    const void *pe = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("hello_syscall.exe", &pe, &sz, &src) != 0) {
        printf("[dave] 'hello_syscall.exe' no esta en el binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[dave] hello_syscall.exe via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    if (g_validate_used[0]) { printf("[dave] pool slot 0 ocupado · ABORT\n"); return; }
    dave_run("hello_syscall.exe", pe, sz, 0, "Hito 1a · el .exe imprime");

    /* ── HITO 7 · un PE32 DE 32 BITS, cargado y corrido ───────────────────
     *
     * Machine=i386, Magic=0x10B, base por debajo de 4 GiB, y la puerta de
     * syscall es `int 0x2E` — la de la NT de 32 bits de verdad.  El binario
     * no importa nada y no sabe que corre sobre un kernel de 64: deja los
     * argumentos en su pila de cuatro en cuatro y el thunk de daVE los
     * ensancha para la MISMA tabla Nt*. */
    { const void *w32 = NULL; unsigned long w32sz = 0; const char *w32src = "?";
      if (spawn_load_elf("wow32.exe", &w32, &w32sz, &w32src) == 0) {
          printf("[dave] wow32.exe via %s · %lu bytes\n", w32src, w32sz);
          dave_run("wow32.exe", w32, w32sz, 0,
                   "HITO 7 · un PE32 de 32 bits, cargado y corrido");
      } else {
          printf("[dave] aviso · 'wow32.exe' no esta en el binstore\n");
      } }

    /* …y el que llama POR LA TABLA DE IMPORTACIONES · es la otra mitad del
     * cargador, la que la puerta cruda saltea: el directorio de
     * importaciones, la IAT, la busqueda por nombre en las exportaciones del
     * ntdll32 sintetizado, y el `call [iat]` indirecto. */
    { const void *wi = NULL; unsigned long wisz = 0; const char *wisrc = "?";
      if (spawn_load_elf("wow32i.exe", &wi, &wisz, &wisrc) == 0) {
          printf("[dave] wow32i.exe via %s · %lu bytes\n", wisrc, wisz);
          dave_run("wow32i.exe", wi, wisz, 0,
                   "HITO 7 · un PE32 que IMPORTA de ntdll32");
      } else {
          printf("[dave] aviso · 'wow32i.exe' no esta en el binstore\n");
      } }

    /* Un .exe CONOCIDO Y REAL · ver el comentario de la funcion. */
    orch_handle_dave_real();

    /* HITO 8 · un ensamblado .NET · ver el comentario de la funcion. */
    orch_handle_dave_dotnet();

    /* ── maCH · HITO 9 · un Mach-O se RECONOCE, no se carga ───────────────
     *
     * El artefacto es real: el recorte de un dylib de macOS de este disco.
     * Lo que se demuestra no es que corra —no corre— sino que el MOTIVO del
     * rechazo es util: que arquitectura, que tipo de archivo, cuantos
     * segmentos, si esta firmado, y que le falta al sistema con nombre y
     * apellido.  Es el mismo criterio que el Hito 8 aplico al .NET: cero
     * stubs silenciosos vale tambien para los formatos que no se cargan. */
    { const void *mo = NULL; unsigned long mosz = 0; const char *mosrc = "?";
      if (spawn_load_elf("hello.macho", &mo, &mosz, &mosrc) == 0) {
          printf("[maCH] hello.macho via %s · %lu bytes\n", mosrc, mosz);
          dave_run("hello.macho", mo, mosz, 0,
                   "HITO 9 · un Mach-O · se RECONOCE, no se carga");
          /* El `spawn rc=-1` de arriba es DELIBERADO · lo dice aqui para que
           * no se lea como un fallo.  La diferencia con el «ELF validation
           * failed» que salia antes es todo el hito: aquel no decia ni que el
           * archivo era valido, ni de que arquitectura, ni que faltaba. */
          printf("[maCH] HITO 9 · el rechazo es DELIBERADO y lleva su motivo "
                 "· antes salia «ELF validation failed», que es cierto y no "
                 "sirve\n");
      } else {
          printf("[maCH] aviso · 'hello.macho' no esta en el binstore\n");
      } }

    /* ── HITO 5 · la misma muestra evasiva bajo tres realidades ───────────
     *
     * antivm.exe hace las tres comprobaciones de verdad —esconderse del
     * depurador, preguntar por el puerto de depuracion, contar nucleos— y
     * elige rama.  Lo que cambia entre las tres corridas NO es el binario:
     * es lo que daVE le contesta.
     *
     * La primera corre SIN politica, y ahi la caja dice la verdad: un nucleo.
     * Que el binario acierte y tome la rama de evasion es el punto — es lo
     * que hace que la politica limpia signifique algo. */
    const void *av = NULL; unsigned long avsz = 0; const char *avsrc = "?";
    if (spawn_load_elf("antivm.exe", &av, &avsz, &avsrc) == 0) {
        printf("[dave] antivm.exe via %s · %lu bytes\n", avsrc, avsz);
        dave_run("antivm.exe", av, avsz, 0, "Hito 5 · sin politica · la VERDAD");
        dave_run("antivm.exe", av, avsz, 1, "Hito 5 · politica LIMPIA");
        dave_run("antivm.exe", av, avsz, 2, "Hito 5 · politica HONEY");
    } else {
        printf("[dave] 'antivm.exe' no esta en el binstore · se salta el Hito 5\n");
    }
    /* ── cpuevade.exe · lo que una muestra evasiva le pregunta a la CPU ────
     * El bit de hipervisor de CPUID, su nombre, y los tiempos de RDTSC y de RDTSC;CPUID;RDTSC.  Es lo que mira casi toda muestra antes de
     * decidir: bajo QEMU/KVM, sin que sotKernel lo oculte, imprime VM DETECTED.  La respuesta no depende de la politica de daVE: la da la CPU. */
    {
        const void *ce = NULL; unsigned long cesz = 0; const char *cesrc = "?";
        if (spawn_load_elf("cpuevade.exe", &ce, &cesz, &cesrc) == 0) {
            printf("[dave] cpuevade.exe via %s · %lu bytes\n", cesrc, cesz);
            dave_run("cpuevade.exe", ce, cesz, 0, "cpuevade.exe · ¿hipervisor? ¿VM exit?");
        } else {
            printf("[dave] 'cpuevade.exe' no esta en el binstore · se salta\n");
        }
    }
    /* ── hwident.exe · los valores de registro del firmware ──────────────
     * SystemBiosVersion e Identifier de HARDWARE\DESCRIPTION\System: sin politica dicen la verdad («QEMU»); la politica LIMPIA los
     * reescribe como los de una maquina comun; la honey los deja (un analista real los tiene). */
    {
        const void *hw = NULL; unsigned long hwsz = 0; const char *hwsrc = "?";
        if (spawn_load_elf("hwident.exe", &hw, &hwsz, &hwsrc) == 0) {
            printf("[dave] hwident.exe via %s · %lu bytes\n", hwsrc, hwsz);
            dave_run("hwident.exe", hw, hwsz, 0, "hwident.exe · sin politica · la VERDAD");
            dave_run("hwident.exe", hw, hwsz, 1, "hwident.exe · politica LIMPIA");
            dave_run("hwident.exe", hw, hwsz, 2, "hwident.exe · politica HONEY");
        } else {
            printf("[dave] 'hwident.exe' no esta en el binstore · se salta\n");
        }
    }
    /* ── mgmtprobe.exe · ¿se ve el canal de control desde Windows? ───────
     * Criterio de salida de la Fase 2 (docs/management-plane.md §4.6): la UART de COM4 y mgmtd no los puede ver NINGUNA personalidad.  La sonda
     * pregunta por todo lo que Windows tiene para enterarse de un puerto serie y de los procesos; tools/mgmt-invisibility-gate.sh compara su
     * salida con y sin el canal habilitado, y COM4/Serial3 contra COM9/Serial9, que no existen en ninguna maquina. */
    {
        const void *mp = NULL; unsigned long mpsz = 0; const char *mpsrc = "?";
        if (spawn_load_elf("mgmtprobe.exe", &mp, &mpsz, &mpsrc) == 0) {
            printf("[dave] mgmtprobe.exe via %s · %lu bytes\n", mpsrc, mpsz);
            dave_run("mgmtprobe.exe", mp, mpsz, 0, "mgmtprobe.exe · ¿se ve el canal de control?");
        } else {
            printf("[dave] 'mgmtprobe.exe' no esta en el binstore · se salta\n");
        }
    }
    /* ── EL CRITERIO GLOBAL · ransomware sobre el almacen ─────────────────
     *
     * ransom.exe hace el ciclo de un cifrador de mercado —abrir, leer,
     * transformar, SOBREESCRIBIR EN EL SITIO, renombrar— por `syscall` crudo,
     * sobre documentos que daVE sembro antes de arrancar la caja.
     *
     * Y despues el grafo se examina a si mismo.  Que la muestra cifre no
     * alcanza: la otra mitad del criterio es que el grafo SE DE CUENTA, sin
     * que nadie le diga que buscar y sin saber que binario corrio. */
    const void *rw = NULL; unsigned long rwsz = 0; const char *rwsrc = "?";
    if (spawn_load_elf("ransom.exe", &rw, &rwsz, &rwsrc) == 0) {
        extern int  dave_box_seed_docs(int);
        extern void dave_box_dump_docs(void);
        extern void dave_box_dump_reg(void);
        printf("[dave] ransom.exe via %s · %lu bytes\n", rwsrc, rwsz);
        /* Primero SIN politica · la caja dice la verdad (un nucleo) y la
         * muestra se va sin tocar nada.  Ese es el problema que la deception
         * resuelve: un sandbox honesto no ve el payload. */
        dave_box_seed_docs(4);
        dave_run("ransom.exe", rw, rwsz, 0,
                 "CRITERIO GLOBAL (1/2) · sin politica · la muestra se va");
        dave_box_dump_docs();

        /* Y ahora bajo la politica limpia · el reconocimiento se desvia, el
         * payload corre, y el grafo lo ve. */
        dave_run("ransom.exe", rw, rwsz, 1,
                 "CRITERIO GLOBAL (2/2) · politica LIMPIA · el payload corre");
        dave_box_dump_docs();
        dave_box_dump_reg();
    } else {
        printf("[dave] 'ransom.exe' no esta en el binstore · se salta el criterio global\n");
    }

    /* reg.c · el registro.  Corria 0 aserciones porque se detenia en su
     * primera linea pidiendo Rtl* que el ntdll sintetizado no tenia.  Ahora
     * esas Rtl* se COMPILAN (dave/nt/native/), asi que el archivo arranca. */
    const void *rg = NULL; unsigned long rgsz = 0; const char *rgsrc = "?";
    if (spawn_load_elf("ntdll_reg.exe", &rg, &rgsz, &rgsrc) == 0) {
        printf("[dave] ntdll_reg.exe via %s · %lu bytes\n", rgsrc, rgsz);
        dave_run("ntdll_reg.exe", rg, rgsz, 0, "ORACULO · reg.c · el registro");
    }

    const void *nt = NULL; unsigned long ntsz = 0; const char *ntsrc = "?";
    if (spawn_load_elf("ntdll_sync.exe", &nt, &ntsz, &ntsrc) == 0) {
        printf("[dave] ntdll_sync.exe via %s · %lu bytes\n", ntsrc, ntsz);
        dave_run("ntdll_sync.exe", nt, ntsz, 0,
                 "ORACULO · sync.c de la suite ntdll de Wine");
    } else {
        printf("[dave] 'ntdll_sync.exe' no esta en el binstore · sin oraculo\n");
    }
    if (spawn_load_elf("ntdll_virtual.exe", &nt, &ntsz, &ntsrc) == 0) {
        printf("[dave] ntdll_virtual.exe via %s · %lu bytes\n", ntsrc, ntsz);
        dave_run("ntdll_virtual.exe", nt, ntsz, 0,
                 "ORACULO · virtual.c · memoria virtual");
    }
    /* info.c mide la familia Query*Information · la superficie EXACTA que la
     * cadena de deception transforma.  Corre SIN politica a proposito: lo que
     * se esta midiendo es la VERDAD que daVE contesta, antes de que ninguna
     * politica la toque.  Medir con la mentira puesta seria medir la mentira. */
    if (spawn_load_elf("ntdll_info.exe", &nt, &ntsz, &ntsrc) == 0) {
        printf("[dave] ntdll_info.exe via %s · %lu bytes\n", ntsrc, ntsz);
        dave_run("ntdll_info.exe", nt, ntsz, 0,
                 "ORACULO · info.c · Query*Information");
    }

    { const void *om = NULL; unsigned long omsz = 0; const char *omsrc = "?";
      if (spawn_load_elf("ntdll_om.exe", &om, &omsz, &omsrc) == 0) {
          printf("[dave] ntdll_om.exe via %s · %lu bytes\n", omsrc, omsz);
          dave_run("ntdll_om.exe", om, omsz, 0,
                   "ORACULO · om.c · el Object Manager");
      } }

    { const void *fl = NULL; unsigned long flsz = 0; const char *flsrc = "?";
      if (spawn_load_elf("ntdll_file.exe", &fl, &flsz, &flsrc) == 0) {
          printf("[dave] ntdll_file.exe via %s · %lu bytes\n", flsrc, flsz);
          dave_run("ntdll_file.exe", fl, flsz, 0,
                   "ORACULO · file.c · archivos");
      } }

    { const void *e2 = NULL; unsigned long e2sz = 0; const char *e2src = "?";
      if (spawn_load_elf("ntdll_error.exe", &e2, &e2sz, &e2src) == 0)
          dave_run("ntdll_error.exe", e2, e2sz, 0,
                   "ORACULO · error.c · NTSTATUS → error Win32");
      if (spawn_load_elf("ntdll_large_int.exe", &e2, &e2sz, &e2src) == 0)
          dave_run("ntdll_large_int.exe", e2, e2sz, 0,
                   "ORACULO · large_int.c · enteros grandes"); }

    /* ── SEIS ARCHIVOS MAS DEL ORACULO ───────────────────────────────────
     *
     * Se compilaban desde hace tiempo y NO se corrian: estaban en la lista de
     * la build nativa y fuera de la freestanding.  Una superficie que no se
     * mide es peor que una que se mide en rojo — la roja tiene un numero.
     *
     * Las seis son casi enteramente `Rtl*` de USUARIO (cadenas, rutas,
     * tiempo, entorno, enumeracion de directorios), que es justo la mitad de
     * ntdll que no pasa por ninguna syscall y que daVE COMPILA en su blob
     * nativo en vez de despacharla.  O sea que miden el blob, que hasta hoy
     * solo se media de refilon.
     *
     * VAN AL FINAL, DESPUES DE error.c Y large_int.c.  No es cosmetica: la
     * caja tiene un reloj, y una suite nueva que se cuelga empuja a las de
     * atras fuera de la corrida — que entonces dan CERO fallos porque no
     * llegaron a correr.  Las establecidas van primero para que su medicion
     * no dependa de lo que haga una recien llegada. */
    { const void *x = NULL; unsigned long xs = 0; const char *xsrc = "?";
      static const struct { const char *f, *t; } MAS[] = {
          /* `string.c` y `rtlstr.c` VUELVEN a la corrida por omision.  Estuvieron afuera porque, sin la tabla de MAYUSCULAS de Unicode de ntdll, emitian
           * 1.241.355 y 1.158.068 lineas de fallo (72 MB de log y cuatro minutos de reloj, que tapaban todo lo demas — este arbol ya se comio una vez un
           * incidente por un log de 772.288 lineas).  La tabla es un DATO y no un algoritmo (dave/nt/native/casemap.h, sacada de l_intl.nls), y con ella,
           * la pagina 1252, UTF-8, los enteros, RtlFormatMessage y el monton quedan en 0 y 1 fallos de cerca de dos millones de aserciones cada una:
           * el log ya no pesa. */
          { "ntdll_rtlstr.exe",    "ORACULO · rtlstr.c · cadenas de NT" },
          { "ntdll_string.exe",    "ORACULO · string.c · el CRT de ntdll" },
          { "ntdll_path.exe",      "ORACULO · path.c · rutas DOS y NT" },
          { "ntdll_env.exe",       "ORACULO · env.c · el bloque de entorno" },
          { "ntdll_time.exe",      "ORACULO · time.c · el tiempo de NT" },
          /* `directory.c` VUELVE.  Estaba afuera porque, sin una enumeracion con fin, entraba en un bucle que imprimio 1.639.885 lineas de fallo en una
           * sola corrida: no es que fallara mucho, es que no terminaba, y un log de millon y medio de lineas tapa todo lo demas y se come el reloj de
           * la caja.  Ahora NtQueryDirectoryFile enumera de verdad —un directorio con sus entradas, en el orden de NTFS, con `.` y `..`, y
           * NO_MORE_FILES al final— asi que la suite termina, y es la que mide justo eso contra lo que midio Windows.  VA AL FINAL de la lista por la
           * misma razon que las demas: si se cuelga, no empuja afuera a las establecidas. */
          { "ntdll_directory.exe", "ORACULO · directory.c · enumeracion de directorios" },
          /* SEH de x64 · unwind.c mide RtlVirtualUnwind contra funciones y UNWIND_INFO armados a mano, y las tablas de funciones
           * dinamicas; rtlbitmap.c, los RTL_BITMAP que K1 agrego para TlsAlloc.  Al final, por la misma razon que directory.c. */
          { "ntdll_unwind.exe",    "ORACULO · unwind.c · el unwinder de x64" },
          { "ntdll_rtlbitmap.exe", "ORACULO · rtlbitmap.c · RTL_BITMAP" },
          /* La superficie de ntdll que importa kernelbase · rtl.c (accesos, aleatorios, conversiones, ACL, colas de trabajo) y atom.c. */
          { "ntdll_rtl.exe",       "ORACULO · rtl.c · el resto de Rtl*" },
          { "ntdll_atom.exe",      "ORACULO · atom.c · tablas de atomos" },
      };
      for (unsigned i = 0; i < sizeof(MAS)/sizeof(MAS[0]); ++i)
          if (spawn_load_elf(MAS[i].f, &x, &xs, &xsrc) == 0) {
              printf("[dave] %s via %s · %lu bytes\n", MAS[i].f, xsrc, xs);
              dave_run(MAS[i].f, x, xs, 0, MAS[i].t);
          } else {
              printf("[dave] '%s' no esta en el binstore · sin oraculo\n",
                     MAS[i].f);
          } }

    { const void *sh = NULL; unsigned long shsz = 0; const char *shsrc = "?";
      if (spawn_load_elf("seh.exe", &sh, &shsz, &shsrc) == 0) {
          printf("[dave] seh.exe via %s · %lu bytes\n", shsrc, shsz);
          dave_run("seh.exe", sh, shsz, 0,
                   "EXCEPCIONES · un int3 que el programa SOBREVIVE");
      } }

    { const void *gu = NULL; unsigned long gusz = 0; const char *gusrc = "?";
      if (spawn_load_elf("gui.exe", &gu, &gusz, &gusrc) == 0) {
          printf("[dave] gui.exe via %s · %lu bytes\n", gusrc, gusz);
          dave_run("gui.exe", gu, gusz, 0,
                   "HITO 6 · una VENTANA · crear, pintar, cerrar");
      } }

    /* ── banner.exe · un PE32+ de un toolchain REAL ─────────────────────
     * A diferencia del resto de esta suite (fabricados a mano, byte a byte,
     * con tools/dave-make-*.py), este sale de mingw-w64 sin tocarlo despues:
     * importa NtWriteFile y NtTerminateProcess de ntdll.dll por tabla de
     * importaciones, sin CRT y sin kernel32 (fuente en
     * src/test/dave-pe/banner-src/).  Prueba que la superficie no es un
     * blanco que solo el propio generador de daVE sabe alcanzar. */
    { const void *bn = NULL; unsigned long bnsz = 0; const char *bnsrc = "?";
      if (spawn_load_elf("banner.exe", &bn, &bnsz, &bnsrc) == 0) {
          printf("[dave] banner.exe via %s · %lu bytes\n", bnsrc, bnsz);
          dave_run("banner.exe", bn, bnsz, 0,
                   "banner.exe · un .exe de mingw-w64 sin recompilar para daVE");
      } }

    /* ── LA INYECCION ────────────────────────────────────────────────────
     * RWX + escribir + un hilo que arranca ahi.  La señal no necesita que el
     * proceso sea otro: un hilo que empieza en memoria que el programa acaba
     * de escribir esta ejecutando codigo que nadie cargo. */
    const void *ij = NULL; unsigned long ijsz = 0; const char *ijsrc = "?";
    if (spawn_load_elf("inject.exe", &ij, &ijsz, &ijsrc) == 0) {
        printf("[dave] inject.exe via %s · %lu bytes\n", ijsrc, ijsz);
        dave_run("inject.exe", ij, ijsz, 0,
                 "INYECCION · un hilo fuera de todo modulo mapeado");
    } else {
        printf("[dave] 'inject.exe' no esta en el binstore · se salta la inyeccion\n");
    }

    /* ── recon, LA OTRA MITAD ─────────────────────────────────────────────
     *
     * probes/recon.c ya corre como recon-linux en cada persona (ver
     * software-battery.sh).  Esta es su mitad Windows, pero NO el
     * `recon.exe` de siempre —ese pide 73 funciones de kernel32/CRT y daVE
     * solo implementa Nt/Zw, asi que no carga— sino `recon_dave.exe`
     * (probes/recon_dave_nt.c + probes/recon_dave_rt.c), reescrito contra
     * Nt* directo y sin CRT, como el resto de esta suite.
     *
     * Termina imprimiendo `observables=N crosschecks=M inconsistencies=K`,
     * igual que las otras dos mitades · ver el comentario de cabecera de
     * recon.c para lo que cada dominio puede medir hoy bajo daVE y lo que
     * todavia no (el almacen de archivos y el registro arrancan vacios). */
    const void *rc2 = NULL; unsigned long rc2sz = 0; const char *rc2src = "?";
    if (spawn_load_elf("recon_dave.exe", &rc2, &rc2sz, &rc2src) == 0) {
        printf("[dave] recon_dave.exe via %s · %lu bytes\n", rc2src, rc2sz);
        dave_run("recon_dave.exe", rc2, rc2sz, 0,
                 "recon · seis dominios, contra Nt/Zw directo");
    } else {
        printf("[dave] 'recon_dave.exe' no esta en el binstore · se salta recon\n");
    }

    /* ── EL ORACULO SOBRE sotKernel ────────────────────────────────────────────
     *
     * sync.c de la suite ntdll de Wine · 308 aserciones escritas por gente que
     * lleva 25 años desarmando NT, corriendo sobre daVE.  El binario importa
     * SOLO ntdll.dll, que es exactamente la superficie que daVE presenta.
     *
     * Aqui el rojo es el PUNTO, no un gate roto: cada asercion que falla es un
     * hallazgo, igual que fr44 con gVisor. */


    printf("[dave] handler DONE alive=%d\n", sotbox_alive_count());
}

static void orch_handle_glibcdyn(void)
{
    sot_msg_t _m = {0};
    printf("[glibcdyn] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("hello-glibc-dyn", &elf, &sz, &src) != 0) {
        printf("[glibcdyn] 'hello-glibc-dyn' not in binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[glibcdyn] hello-glibc-dyn found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    /* the fixture hello (the loader smoke test) */
    glibcdyn_run("hello-glibc-dyn", (const char *const[]){ "hello-glibc-dyn", NULL },
                 "fixture hello (glibc PIE via ld-linux)");
    /* REAL off-the-shelf DEBIAN binaries (glibc PIE · their closures resolve from
     * the sysroot multiarch dir).  /bin/ls -la / exercises the VFS-root stat fix. */
    glibcdyn_run("debian-ls",   (const char *const[]){ "ls", "-la", "/", NULL },     "Debian /bin/ls -la /");
    glibcdyn_run("debian-ls",   (const char *const[]){ "ls", "-la", "/tmp", NULL },  "Debian /bin/ls -la /tmp");
    glibcdyn_run("debian-cat",  (const char *const[]){ "cat", "/etc/passwd", NULL }, "Debian cat /etc/passwd");
    glibcdyn_run("debian-uname",(const char *const[]){ "uname", "-a", NULL },        "Debian uname -a");
    glibcdyn_run("debian-head", (const char *const[]){ "head", "-n", "1", "/etc/passwd", NULL }, "Debian head -n1 /etc/passwd");
    glibcdyn_run("debian-env",  (const char *const[]){ "env", NULL },                "Debian env");
    /* clock fidelity · `date -u` prints the wall clock via the rewired
     * clock_gettime → a believable 202x persona year (NOT 1970). */
    glibcdyn_run("debian-date", (const char *const[]){ "date", "-u", NULL },          "Debian date -u");
    /* CROSS-DISTRO · a FEDORA binary running on the Debian glibc runtime
     * (Fedora 40 glibc 2.39 ≤ Debian 2.41 → forward-compatible). */
    glibcdyn_run("fedora-uname",(const char *const[]){ "uname", "-a", NULL },        "Fedora uname -a (on Debian glibc)");
    glibcdyn_run("fedora-cat",  (const char *const[]){ "cat", "/etc/passwd", NULL }, "Fedora cat /etc/passwd (on Debian glibc)");

    /* A REAL glibc SHELL · GNU bash 5.2.  `bash -c` exercises the parser + builtins
     * (loop, arithmetic, parameter expansion, conditionals) — no TTY, no external
     * exec needed.  libtinfo.so.6 joins the closure. */
    glibcdyn_run("debian-bash", (const char *const[]){ "bash", "--version", NULL },
                 "Debian bash --version");
    glibcdyn_run("debian-bash", (const char *const[]){ "bash", "-c",
            "echo 'GNU bash on sotOs'; "
            "for i in 1 2 3; do echo \"  iter $i\"; done; "
            "x=$((6 * 7)); echo \"  arithmetic 6*7=$x\"; "
            "s=sotos; echo \"  upcase=${s^^}\"; "
            "[ \"$x\" = 42 ] && echo '  conditional OK'",
            NULL },
            "Debian bash -c (loop/arith/param-expand/conditional)");

    printf("[glibcdyn] handler DONE alive=%d\n", sotbox_alive_count());

    /* A5 · TUI editors · off-the-shelf Debian glibc-dynamic PIEs (less/nano/
     * vim-tiny) via the real ld-linux.  ncurses/tinfo closure ships in the
     * sysroot (libtinfo/libncursesw + vim's libm/libselinux/libacl/libpcre2-8);
     * the xterm terminfo is at /usr/share/terminfo/x.  --version proves each one
     * loads+links+runs non-interactively (interactive use over SSH = Task A6). */
    glibcdyn_run("less",  (const char *const[]){ "less", "--version", NULL }, "less --version");
    glibcdyn_run("nano",  (const char *const[]){ "nano", "--version", NULL }, "nano --version");
    glibcdyn_run("vim",   (const char *const[]){ "vim",  "--version", NULL }, "vim --version");
    printf("[tui] handler DONE\n");

    /* Install-arc P0.1 · the real Debian dpkg toolchain (glibc-dynamic PIEs via
     * the real ld-linux).  --version proves each tool loads+links+runs (its NEW
     * lib closure libmd/libz/liblzma/libzstd/libbz2/liblz4/libxxhash resolves
     * from the sysroot multiarch dir).  Phase 0.2 does the real `dpkg-deb -x`. */
    glibcdyn_run("dpkg-deb",   (const char *const[]){ "dpkg-deb", "--version", NULL }, "dpkg-deb --version");
    glibcdyn_run("dpkg",       (const char *const[]){ "dpkg",     "--version", NULL }, "dpkg --version");
    glibcdyn_run("dpkg-split", (const char *const[]){ "dpkg-split", "--version", NULL }, "dpkg-split --version");
    glibcdyn_run("tar",        (const char *const[]){ "tar",  "--version", NULL }, "tar --version");
    glibcdyn_run("xz",         (const char *const[]){ "xz",   "--version", NULL }, "xz --version");
    glibcdyn_run("gzip",       (const char *const[]){ "gzip", "--version", NULL }, "gzip --version");
    glibcdyn_run("zstd",       (const char *const[]){ "zstd", "--version", NULL }, "zstd --version");
    printf("[dpkg-stage] DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Install-arc P0.2 · `dpkg-deb -x /tmp/hello.deb /tmp/root`           */
/* ------------------------------------------------------------------ */
/* Spawns the real off-the-shelf Debian `dpkg-deb` (glibc-dynamic PIE  */
/* via ld-linux) at Tier-0 to EXTRACT a .deb: ar→data.tar.xz→tar -x,   */
/* writing /tmp/root/usr/bin/hello (a real ELF) onto the writable /tmp */
/* sotfs.  dpkg-deb execve's the real `tar` + `xz` (both staged in P0.1)*/
/* internally; the dest tree is mkdir'd through the A1/A2 /tmp routing. */
/* Mirrors glibcdyn_run's spawn-then-fault-loop contract.              */
static lucas_state_t s_install_st;
/* dpkg searches PATH for its helper programs (dpkg-deb/rm/diff/ldconfig/
 * start-stop-daemon) and aborts if any is missing; give the install tools a
 * believable root PATH + HOME so those lookups resolve to the /usr/bin (and
 * /sbin) stubs. */
static const char *const install_envp[] = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root",
    "TERM=xterm",
    "DPKG_COLORS=never",
    NULL,
};

static int install_run(const char *binname, const char *const argv[], const char *label)
{
    const void *e = NULL; unsigned long s = 0; const char *sr = "?";
    if (spawn_load_elf(binname, &e, &s, &sr) != 0) {
        printf("[install] '%s' not in binstore · skip (%s)\n", binname, label); return -1;
    }
    if (g_validate_used[0]) { printf("[install] pool slot 0 busy · ABORT\n"); return -1; }
    printf("[install] === %s ===\n", label);
    memset(&s_install_st, 0, sizeof(s_install_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(install_envp);
    int rc = sotbox_spawn_into(&s_install_st, e, s, argv, /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[install] spawn (%s) rc=%d · ABORT\n", label, rc); return -1; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    return 0;
}
static void orch_handle_install(void)
{
    sot_msg_t _m = {0};
    printf("[install] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("dpkg-deb", &elf, &sz, &src) != 0) {
        printf("[install] 'dpkg-deb' not in binstore · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[install] dpkg-deb found via %s · %lu bytes\n", src, sz);
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    /* The real extraction: dpkg-deb -x unpacks data.tar.xz → /tmp/root tree.
     * dpkg-deb mkdir's /tmp/root and each subdir, execve's `tar`+`xz`, and
     * writes /tmp/root/usr/bin/hello (the ELF) via the sotfs write path. */
    install_run("dpkg-deb",
                (const char *const[]){ "dpkg-deb", "-x", "/tmp/hello.deb", "/tmp/root", NULL },
                "dpkg-deb -x /tmp/hello.deb /tmp/root");

    /* Prove the tree landed: list the extracted /usr/bin (the hello ELF) with
     * the REAL off-the-shelf Debian /bin/ls (glibc-dynamic · binstore 'debian-
     * ls') — a busybox applet would not load via spawn_load_elf (it's not a
     * binstore entry). */
    install_run("debian-ls",
                (const char *const[]){ "ls", "-la", "/tmp/root/usr/bin", NULL },
                "ls -la /tmp/root/usr/bin (extracted tree)");

    install_run("dpkg",
                (const char *const[]){ "/usr/bin/dpkg", "-i", "/tmp/hello.deb", NULL },
                "dpkg -i /tmp/hello.deb");
    /* RUN the just-installed binary · spawn_load_elf("/usr/bin/hello") reads the
     * ELF from the sotfs overlay upper (where dpkg unpacked it). */
    install_run("/usr/bin/hello",
                (const char *const[]){ "/usr/bin/hello", NULL },
                "/usr/bin/hello (the installed binary → Hello, world!)");

    /* P1b · a package with a REAL postinst.  dpkg -i unpacks sotmark.deb, then
     * `configure` runs /var/lib/dpkg/info/sotmark.postinst via fork+execve
     * /bin/sh (binfmt_script shebang → busybox sh), which writes /etc/sotmark.conf
     * into the writable /etc union upper — the maintainer-script + /etc-side-effect
     * proof.  Then read it back with the real glibc-dynamic Debian `cat` to show
     * the side effect is observable (and the honey base is otherwise intact). */
    install_run("dpkg",
                (const char *const[]){ "/usr/bin/dpkg", "-i", "/tmp/sotmark.deb", NULL },
                "dpkg -i /tmp/sotmark.deb (postinst writes /etc)");
    install_run("debian-cat",
                (const char *const[]){ "cat", "/etc/sotmark.conf", NULL },
                "cat /etc/sotmark.conf (the postinst /etc side effect)");

    /* P1.4 · the REAL install `dpkg -i /tmp/hello.deb` is wired and drives the
     * full path (DB lock/read, status update + link-backup, split-check, control
     * extraction).  RE-ENABLE once the fork-memory-exhaustion blocker is solved:
     * dpkg's fork tree (dpkg→dpkg-deb→tar concurrent, each a full glibc-dynamic
     * process whose eager fork-copy duplicates a ~64MB WIN-THREAD-HIGH region)
     * exhausts orch's allocator mid-copy → the child runs with missing pages →
     * VMFault.  Needs COW-fork or bounding the eager copy (own task).
     *   install_run("dpkg", (const char *const[]){ "/usr/bin/dpkg", "-i",
     *               "/tmp/hello.deb", NULL }, "dpkg -i /tmp/hello.deb");
     *   install_run("/usr/bin/hello", (const char *const[]){ "/usr/bin/hello",
     *               NULL }, "/usr/bin/hello → Hello, world!");
     * argv[0] must be the FULL path (/usr/bin/dpkg) so dpkg locates its sibling
     * dpkg-deb (it searches argv[0]'s dir). */

    printf("[install] handler DONE alive=%d\n", sotbox_alive_count());
}

extern int g_egress_trusted_active; /* sotbox_table.c · trusted egress → suppress anomaly EP (anti-deadlock) */

/* Apply an anomaly-driven tier promotion IN-PROCESS, with NO orch_ep IPC
 * callback.  The auto-promote anomaly events (TCP_OPEN / NET_PRECOMMIT-Rule-D /
 * CURVATURE / DNS_HIT / MSYSCALL) now return the target tier in their REPLY
 * (mirroring the reply-driven WRITE/CRED path) and the in-orch emit site calls
 * this directly — instead of anomaly-ext doing a re-entrant
 * sot_Call(orch_ep, ORCH_OP_PROMOTE_TIER).  That re-entrant Call deadlocks
 * whenever the triggering event was emitted while orch is NOT parked in its main
 * sot_Recv (e.g. inside a nested egress fault loop — anomaly-ext blocks off its
 * own Recv and the next event's Call(anomaly_ep) then hangs forever).  Every
 * emit site runs in the orch address space, so the apply is a plain function
 * call here · works from ANY orch context (main loop OR nested fault loop). */
extern void anomaly_apply_reply_tier(lucas_state_t *st, int target); /* lucas/anomaly.c */
void orch_anomaly_apply_promote(uint32_t pid, int target_tier)
{
    if (target_tier <= 0 || pid < 1 || pid > (uint32_t)SOTBOX_MAX_SLOTS) return;
    lucas_state_t *st = sotbox_get_slot(pid - 1);
    if (st) anomaly_apply_reply_tier(st, target_tier);  /* never-downgrade + [trust] log */
}

/* native CONTROL · `sotctl promote/quarantine <pid>` · escalate a LIVE sotbox's
 * containment tier BY its DISPLAY pid (what the operator sees in `sotctl
 * process`).  quarantine=1 → tier 2 (max canary containment); else promote one
 * tier (current+1, capped at 2).  Uses anomaly_apply_reply_tier (never-downgrade
 * + [trust] log).  Returns the new tier, or -1 if no live sotbox matches. */
/* native CONTROL · `sotctl persona set <name>` · the persona-selection policy for
 * NEW SSH sessions.  -1 = round-robin (recorre el catalogo); 0 = pin Alpine;
 * 1 = pin Debian; 2 = pin Fedora.  El tope lo pone lucas_persona_count(), asi
 * que una fila nueva en el catalogo queda fijable sin tocar esto.
 *
 * DEFAULT = 0 (pin Alpine · prod-db-01) so the honey is ONE coherent host: a single IP
 * that flips between prod-db-01 (Alpine) and debian-app-01 (Debian) per connection is a
 * glaring tell and breaks any cross-session comparison.  Round-robin (-1) is a demo of
 * the per-session persona seam — opt in with `sotctl persona set rr` when you want it. */
/* LA PERSONA DEL DESPLIEGUE · UNA definicion.
 *
 * Esto era un `0` aqui y OTRO `0` en la linea de limpieza del self-test de
 * arranque, que corre despues y por lo tanto GANA.  El default documentado no
 * decidia nada: cambiarlo no cambiaba el box, porque el self-test lo volvia a
 * pisar con su propia constante.  Se descubrio MIDIENDO — se puso Fedora aqui
 * y el box siguio contestando Alpine, coherente y todo, sin una sola queja. */
#define ORCH_PERSONA_PIN_DEFAULT 0   /* Alpine · prod-db-01 */
/* La persona diseñada en el panel (fw_cfg opt/sotos/persona) cambia el default a SU distro, y el self-test lo respeta. */
static int g_persona_pin_default = ORCH_PERSONA_PIN_DEFAULT;
static int g_persona_pin = ORCH_PERSONA_PIN_DEFAULT;
/* EL TOPE SALE DEL CATALOGO, NO DE UN 1 ESCRITO AQUI.  Estaba `pin > 1` fijo,
 * asi que la tercera distro era IMPOSIBLE de fijar: `sotctl persona set fedora`
 * pedia 2, esto lo recortaba a -1, y el box arrancaba en round-robin sin decir
 * nada.  Un limite que dice cuantas distros hay, escrito donde las distros no
 * viven, es el mismo defecto que este arco vino a sacar. */
void orch_persona_pin_set(int pin)
{ g_persona_pin = (pin < 0 || pin >= lucas_persona_count()) ? -1 : pin; }
int  orch_persona_pin_get(void)    { return g_persona_pin; }
/* El default del despliegue, para quien quiera VOLVER a el sin escribir el
 * nombre de la persona en un segundo sitio. */
int  orch_persona_pin_default(void) { return g_persona_pin_default; }

/* ── LA PERSONA DISEÑADA EN EL PANEL · fw_cfg ───────────────────────────────────────────────────────────────────────────────────
 *
 * sothostd (el diseñador del panel) manda tres archivos: `opt/sotos/persona` (el TOML, mismas reglas que las del arbol),
 * `opt/sotos/decoys` (el contenido de cada señuelo) y `opt/sotos/dave_policy` (la mascara de engaño para las cajas Windows).
 * Todo se valida ANTES de tocar nada: una persona que no cierra, de una distro que no existe o con un nombre de maquina que no cabe
 * se rechaza diciendo por que, y el sensor sigue con su default — y el host lo ve en el serial y en la salud del canal de control.
 * Despues: la persona queda puesta (persona_load_preferred), la fila de su distro toma su nombre de maquina, el default de pin pasa a
 * esa distro (el self-test de arranque lo respeta) y la capa de archivos (backends_static.c) proyecta el resto. */
static char g_fw_persona[16384];
static char g_fw_decoys[65536];
static const char *g_fw_persona_state = "ninguna (sin fw_cfg)";
static int g_fw_persona_present = 0, g_fw_policy = -1;
const char *orch_persona_designed_state(void) { return g_fw_persona_state; }
/* EL MARCADOR PARA EL HOST · `[persona-designed] <estado>`, al principio de la linea: sothostd lo captura al pasar por la consola (el
 * arranque imprime mas que su scrollback) y lo anota en la instancia.  Se imprime al leer fw_cfg y otra vez al arrancar mgmtd. */
void orch_persona_designed_say(void)
{
    if (!g_fw_persona_present && g_fw_policy < 0) return;
    if (g_fw_policy >= 0) printf("\n[persona-designed] %s · daVE 0x%02x\n", g_fw_persona_state, g_fw_policy);
    else                  printf("\n[persona-designed] %s\n", g_fw_persona_state);
}
static Persona g_fw_check;
static void orch_persona_from_fwcfg(void)
{
    extern int  fwcfg_read_file(const char *name, char *buf, unsigned long cap);
    extern void lucas_static_overlay_install(uint8_t, const char *, const char *, const char *, uint32_t, uint32_t,
                                             const char *, const char *, const void *, uint32_t);
    extern void dave_box_session_mask_set(uint32_t m);
    static char why[4 * PERSONA_STR_MAX + 96];   /* el estado mas largo cabe entero: nombre, usuario y maquina son de hasta 95 bytes cada uno */

    char pol[24];
    int pl = fwcfg_read_file("opt/sotos/dave_policy", pol, sizeof pol);
    if (pl > 0) {
        uint32_t m = 0; int ok = 1, i = 0, base = 10;
        if (pol[0] == '0' && (pol[1] == 'x' || pol[1] == 'X')) { base = 16; i = 2; }
        if (!pol[i]) ok = 0;
        for (; pol[i] && ok; ++i) {
            char c = pol[i]; int d = (c >= '0' && c <= '9') ? c - '0' : (base == 16 && c >= 'a' && c <= 'f') ? c - 'a' + 10
                                   : (base == 16 && c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (d < 0) ok = 0; else m = m * (uint32_t)base + (uint32_t)d;
        }
        if (ok && m <= 0xFF) { dave_box_session_mask_set(m); g_fw_policy = (int)m; printf("[persona] politica daVE 0x%02x · desde fw_cfg\n", m); }
        else printf("[persona] politica daVE \"%s\" RECHAZADA (no es una mascara de 8 bits) · sigue la de la consola\n", pol);
    }

    int n = fwcfg_read_file("opt/sotos/persona", g_fw_persona, sizeof g_fw_persona);
    if (n < 0) { orch_persona_designed_say(); return; }
    g_fw_persona_present = 1;
    if (n >= (int)sizeof g_fw_persona - 1) { g_fw_persona_state = "RECHAZADA · mas de 16 KiB"; goto said; }
    if (persona_parse(g_fw_persona, (uint32_t)n, &g_fw_check) != 0) { g_fw_persona_state = "RECHAZADA · no se pudo leer (seccion desconocida)"; goto said; }
    {
        PersonaVerdict v = persona_validate(&g_fw_check);
        if (v != PERSONA_OK) { snprintf(why, sizeof why, "RECHAZADA · %s", persona_verdict_str(v)); g_fw_persona_state = why; goto said; }
    }
    int windows = strcmp(g_fw_check.os, "windows") == 0;
    int idx = -1;
    /* El arbol de Windows es una MEDIDA con el perfil de la persona Windows del arbol: otro usuario daria un %USERPROFILE% que no existe. */
    if (windows && persona_windows() && strcmp(persona_windows()->user, g_fw_check.user) != 0) {
        snprintf(why, sizeof why, "RECHAZADA · el arbol de Windows tiene el perfil de %s, no de %s", persona_windows()->user, g_fw_check.user);
        g_fw_persona_state = why; goto said;
    }
    if (!windows) {
        idx = lucas_persona_find(g_fw_check.distro[0] ? g_fw_check.distro : "alpine");
        if (idx < 0) { snprintf(why, sizeof why, "RECHAZADA · distro \"%s\" desconocida", g_fw_check.distro); g_fw_persona_state = why; goto said; }
        if (strlen(g_fw_check.hostname) >= LUCAS_PERSONA_HOST_MAX) { g_fw_persona_state = "RECHAZADA · nombre de maquina de mas de 23 caracteres"; goto said; }
    }
    {
        int rc = persona_load_preferred(g_fw_persona, (uint32_t)n);
        if (rc != 0) { snprintf(why, sizeof why, "RECHAZADA · %s", persona_load_err(rc)); g_fw_persona_state = why; goto said; }
    }
    if (windows) {
        snprintf(why, sizeof why, "puesta · %s (Windows · %s\\%s)", g_fw_check.name, g_fw_check.hostname, g_fw_check.user);
        g_fw_persona_state = why;
        goto said;
    }
    {
        char old[LUCAS_PERSONA_HOST_MAX];
        lucas_persona_set_host(idx, g_fw_check.hostname, old, sizeof old);
        const lucas_persona_t *row = lucas_persona_at(idx);
        int dn = fwcfg_read_file("opt/sotos/decoys", g_fw_decoys, sizeof g_fw_decoys);
        if (dn >= (int)sizeof g_fw_decoys - 1) { printf("[persona] señuelos: el contenido pasa de 64 KiB · se ignora\n"); dn = -1; }
        lucas_static_overlay_install(row->profile, old, g_fw_check.hostname, g_fw_check.user, (uint32_t)g_fw_check.uid,
                                     (uint32_t)g_fw_check.gid, g_fw_check.home, g_fw_check.shell, dn > 0 ? g_fw_decoys : 0,
                                     dn > 0 ? (uint32_t)dn : 0);
        g_persona_pin_default = idx;
        g_persona_pin = idx;
        /* UN SEÑUELO DECLARADO SIN CONTENIDO ES UN CEPO SIN CEPO · `cat` daria ENOENT y el canario no saltaria nunca, que es la misma
         * metrica que «nadie lo toco».  Se dice cuales. */
        int sin = 0;
        for (int i = 0; i < g_fw_check.n_decoy; ++i) {
            const char *dp = g_fw_check.decoy[i].path; int hit = 0;
            if (dn > 6) for (int o = 6; o + 2 < dn; ) {
                int L = (unsigned char)g_fw_decoys[o] | ((unsigned char)g_fw_decoys[o + 1] << 8);
                if (L <= 0 || o + 2 + L + 8 > dn) break;
                if ((int)strlen(dp) == L && memcmp(g_fw_decoys + o + 2, dp, (size_t)L) == 0) { hit = 1; break; }
                uint32_t dl = 0; for (int k = 0; k < 4; ++k) dl |= (uint32_t)(unsigned char)g_fw_decoys[o + 2 + L + 4 + k] << (8 * k);
                o += 2 + L + 8 + (int)dl;
            }
            if (!hit) { printf("[persona] AVISO · el señuelo %s no tiene contenido: no se puede abrir, el canario no saltara\n", dp); ++sin; }
        }
        snprintf(why, sizeof why, "puesta · %s (%s · %s@%s · %d señuelo(s)%s)", g_fw_check.name, row->os_id, g_fw_check.user,
                 g_fw_check.hostname, g_fw_check.n_decoy, sin ? ", alguno SIN contenido" : "");
        g_fw_persona_state = why;
    }
said:
    printf("[persona] diseñada (fw_cfg) · %s\n", g_fw_persona_state);
    orch_persona_designed_say();
}

/* native VIEW · `sotctl canary list` live-hits · iterate the sotbox slots and
 * report each box that has READ a canary file (canary_read_count > 0) — an IOC.
 * Returns the hit count.  (The inventory of armed tripwires is static in libsot.) */
int orch_canary_hits(struct sot_canary_hit *out, int max)
{
    extern uint32_t sotos_pid_display(uint32_t synthetic_pid);
    if (!out || max <= 0) return 0;
    int n = 0;
    for (int i = 0; i < SOTBOX_MAX_SLOTS && n < max; i++) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st || st->canary_read_count <= 0) continue;
        if (st->display_pid == 0)
            st->display_pid = sotbox_pid_display_for(st);
        out[n].pid     = (uint32_t)st->display_pid;
        out[n].session = st->cow_session;
        out[n].reads   = st->canary_read_count;
        n++;
    }
    return n;
}

int orch_tier_control(uint32_t display_pid, int quarantine)
{
    extern uint32_t sotos_pid_display(uint32_t synthetic_pid);
    for (int i = 0; i < SOTBOX_MAX_SLOTS; i++) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        if (st->display_pid == 0)
            st->display_pid = sotbox_pid_display_for(st);
        if ((uint32_t)st->display_pid == display_pid) {
            int target = quarantine ? 2 : (st->tier < 2 ? st->tier + 1 : 2);
            anomaly_apply_reply_tier(st, target);
            return st->tier;   /* the new (possibly clamped / never-downgraded) tier */
        }
    }
    return -1;
}
/* ── Fase 6 · lo que el motor de transacciones de configuracion (src/orch/mgmt_cfg.c) necesita de los sotboxes, sin ver lucas_state_t ── */
static lucas_state_t *tier_find_by_display_pid(uint32_t display_pid)
{
    for (int i = 0; i < SOTBOX_MAX_SLOTS; i++) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st) continue;
        if (st->display_pid == 0)
            st->display_pid = sotbox_pid_display_for(st);
        if ((uint32_t)st->display_pid == display_pid) return st;
    }
    return NULL;
}

/* 0 = existe (nivel actual en *tier; *operator_owned = 1 si es una shell del operador o un proceso de sistema, que el plano de gestion NUNCA toca) · -1 = no existe. */
int orch_tier_lookup(uint32_t display_pid, int *tier, int *operator_owned)
{
    lucas_state_t *st = tier_find_by_display_pid(display_pid);
    if (!st) return -1;
    *tier = st->tier;
    *operator_owned = (st->trusted || st->cow_session == 0) ? 1 : 0;
    return 0;
}

/* Fija el nivel de un sotbox VIVO por el mismo camino que el `promote <pid> <tier>` del operador: lucas_set_tier (el unico punto de paso: emite el evento de
 * sottrace y avisa a procd) mas el rastro en el anillo de auditoria de anomalias.  A diferencia de PROMOTE/QUARANTINE de sotabi, esto SI puede bajar el nivel:
 * es una decision del operador y el motor de transacciones la registra y la puede revertir.  0 = ok · 1 = ya no existe · 2 = procd no lo registro: el nivel no
 * cambio, y si era una subida la caja queda detenida hasta que procd acuse (lucas/tier_hold.h). */
int orch_tier_set_operator(uint32_t display_pid, int tier)
{
    lucas_state_t *st = tier_find_by_display_pid(display_pid);
    if (!st) return 1;
    const int rc = lucas_set_tier(st, tier);
    orch_anomaly_log_append((uint32_t)st->synthetic_pid, (uint16_t)ANOMALY_EV_OPERATOR_PROMOTE, (uint64_t)tier, 0);
    return rc == 0 ? 0 : 2;
}

/* ------------------------------------------------------------------ */
/* Egress install · download a REAL package over verified HTTPS + EXTRACT. */
/* ------------------------------------------------------------------ */
/* The COMPLETE network install, end to end: (1) the Tier-0e TLS egress client */
/* — busybox `wget -O /tmp/pkg.tgz https://files.pythonhosted.org/.../six-…tar.gz` */
/* downloads a REAL package (a pypi sdist) over a VERIFIED TLS handshake (real  */
/* CA bundle at /etc/ssl/cert.pem) onto sotfs /tmp; (2) the real GNU `tar -xzf` */
/* EXTRACTS it (gzip · the working dpkg-style path · NOT xz, whose dpkg-deb→xz→ */
/* tar pipe chain deadlocks under the single-threaded orch), and the real glibc */
/* `ls` proves the package tree landed.  pypi sdists are .tar.gz, which is why  */
/* this is the clean complete-install target (modern Debian .deb is all xz).    */
/* Network-dependent · sendkey-triggered (tools/egress-install-gate.sh).        */
static lucas_state_t s_egress_dl_st;
extern void sotbox_spawn_set_envp_next(const char *const envp[]);
extern const char *const EGRESS_PY_ENVP[];   /* defined just below (SSL_CERT_FILE etc.) */
static void orch_handle_egress_install(void)
{
    sot_msg_t _m = {0};
    printf("[egress-install] handler START\n");
    g_egress_trusted_active = 1;  /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[egress-install] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-install] pool slot 0 busy · ABORT\n"); return; }

    /* The COMPLETE network install, ENTIRELY IN-PROCESS in real CPython — which
     * sidesteps every single-threaded-orch infra limit the busybox path hit:
     *   - DOWNLOAD: python's static _ssl does the verified TLS GET and reads the
     *     wire DIRECTLY (lucas_tcp_recv) — NO openssl→wget socketpair relay, so no
     *     >ring-size truncation of a large file-bound transfer.
     *   - DECOMPRESS+EXTRACT: tarfile inflates gzip IN-PROCESS — NO tar↔gzip pipe
     *     (the multi-process pipe deadlocks) and NO dirfd-relative openat (which
     *     LUCAS mis-resolves to the static "/" mount).
     * It fetches a REAL pypi sdist (six-1.16.0.tar.gz) over a cert-verified HTTPS
     * handshake (real CA bundle at /etc/ssl/cert.pem), extracts it to /tmp, and
     * prints the extracted file list. */
    static const char *const PYARGV[] = {
        "python3", "-c",
        "import socket,ssl,io,tarfile,os\n"
        "h='files.pythonhosted.org'\n"
        "p='/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz'\n"
        "c=ssl.create_default_context()\n"
        "s=c.wrap_socket(socket.create_connection((h,443),timeout=60),server_hostname=h)\n"
        "s.sendall(('GET %s HTTP/1.0\\r\\nHost: %s\\r\\nUser-Agent: sotos\\r\\n\\r\\n'%(p,h)).encode())\n"
        "buf=b''\n"
        "while b'\\r\\n\\r\\n' not in buf:\n"
        " buf+=s.recv(4096)\n"
        "head,body=buf.split(b'\\r\\n\\r\\n',1)\n"
        "clen=0\n"
        "for L in head.split(b'\\r\\n'):\n"
        " if L.lower().startswith(b'content-length:'): clen=int(L.split(b':',1)[1])\n"
        "while len(body)<clen:\n"
        " d=s.recv(65536)\n"
        " if not d: break\n"
        " body+=d\n"
        "print('PYINSTALL download',len(body),'of',clen,'bytes verified TLS')\n"
        "tarfile.open(fileobj=io.BytesIO(body)).extractall('/tmp')\n"
        "print('PYINSTALL_OK',sorted(os.listdir('/tmp/six-1.16.0'))[:5])\n",
        NULL };
    printf("[egress-install] === Tier-0e python in-process: download+extract six-1.16.0.tar.gz ===\n");
    memset(&s_egress_dl_st, 0, sizeof(s_egress_dl_st));
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_egress_dl_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-install] python spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run download+extract to completion */
    g_validate_used[0] = false;

    g_egress_trusted_active = 0;
    printf("[egress-install] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Egress python · real CPython does an HTTPS GET over the egress.     */
/* ------------------------------------------------------------------ */
/* The pip foundation: python3.12-static (with its statically-linked OpenSSL      */
/* _ssl module) at Tier-0e does an IN-PROCESS TLS 1.3 handshake — socket →        */
/* SSL_connect → recv — verifying the real server cert against /etc/ssl/cert.pem   */
/* (the real CA bundle).  No subprocess relay: python's _ssl drives the egress     */
/* wire (lucas_tcp_send/recv) directly.  Heavy arena auto-routed by the ELF size.  */
/* Network-dependent · sendkey-triggered (tools/egress-python-gate.sh).            */
static lucas_state_t s_egress_py_st;
/* Operator `shell --trusted` python env · EGRESS_PY_ENVP + a WRITABLE default
 * install location so a plain interactive `pip install <pkg>` (no --target) just
 * works.  The interp's site-packages is /install/lib (read-only · the stdlib zip
 * mount) → a bare `pip install` would EROFS; PIP_TARGET redirects every install
 * to writable /tmp/site-packages (sotfs blkdev) and PYTHONPATH puts it on
 * sys.path so the freshly-installed package imports.  (The demos keep their own
 * explicit --target /tmp/sp and are unaffected — they use EGRESS_PY_ENVP.) */
/* ── PYTHONHOME · SIN ESTO EL INTERPRETE SE DELATA SOLO ───────────────────
 *
 * python3.12-static viene compilado con prefijo `/install`, y como
 * /install/lib/python3.12 no existe como DIRECTORIO (la stdlib es un zip),
 * CPython no encuentra sus "landmarks" y lo dice en voz alta antes de
 * cualquier salida del programa:
 *
 *     Could not find platform independent libraries <prefix>
 *     Could not find platform dependent libraries <exec_prefix>
 *
 * Un python de Fedora o de Debian NO imprime eso.  Son dos renglones gratis
 * para quien este mirando, y aparecieron recien cuando la salida empezo a
 * llegar a la sesion SSH — antes iban al serial, donde el atacante no las
 * veia y nosotros tampoco las mirabamos.
 *
 * Con PYTHONHOME puesto, CPython confia en el prefijo y no sale a buscarlo.
 * PYTHONDONTWRITEBYTECODE evita que intente escribir __pycache__ sobre un
 * montaje de solo lectura, que seria el segundo renglon raro. */
#define SOTOS_PY_HOME "PYTHONHOME=/install"

const char *const CANARY_PY_ENVP[] = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root",
    "LANG=C.UTF-8",
    SOTOS_PY_HOME,
    "PYTHONDONTWRITEBYTECODE=1",
    /* Lo que instale pip va a donde lo tiene un Alpine y cae en el overlay de
     * /usr de la sesion (contenido).  Sin esto el pip real moria con
     * «Read-only file system: '/install/lib/python3.12'».  PYTHONPATH para que
     * el `import` posterior lo encuentre. */
    "PIP_TARGET=/usr/lib/python3.12/site-packages",
    "PYTHONPATH=/usr/lib/python3.12/site-packages",
    "PIP_DISABLE_PIP_VERSION_CHECK=1",
    "SSL_CERT_FILE=/etc/ssl/cert.pem",
    /* El zip de la stdlib trae los dist-info de pip/setuptools/wheel en su raiz
     * (setuptools necesita sus entry points) y el buscador legado de pip los ve
     * como eggs: cada `pip install` imprimia «DEPRECATION: Loading egg at
     * /install/lib/python312.zip», que ademas nombra un prefijo que ningun
     * Alpine tiene.  Se filtra ESE aviso, por el comienzo del mensaje. */
    "PYTHONWARNINGS=ignore:DEPRECATION",   /* pip antepone «DEPRECATION: »; -W no admite «:» en el mensaje */
    NULL,
};

static void orch_handle_egress_python(void)
{
    sot_msg_t _m = {0};
    printf("[egress-python] handler START\n");
    g_egress_trusted_active = 1;  /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[egress-python] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-python] pool slot 0 busy · ABORT\n"); return; }

    /* python -c : fetch https://example.com in-process via the LOW-LEVEL socket+ssl
     * path (NOT urllib.request, which imports ~50 modules — email/http.client/… —
     * and exhausts the heavy arena).  socket+ssl is the real in-process TLS: a
     * default-verifying SSLContext (checks the cert vs /etc/ssl/cert.pem) wraps the
     * connected socket, sends an HTTP/1.0 GET, reads the response.  Prints a marker
     * the gate keys on. */
    static const char *const PYARGV[] = {
        "python3", "-c",
        "import socket,ssl;"
        "c=ssl.create_default_context();"
        "s=c.wrap_socket(socket.create_connection(('example.com',443),timeout=30),"
        "server_hostname='example.com');"
        "s.sendall(b'GET / HTTP/1.0\\r\\nHost: example.com\\r\\n\\r\\n');"
        "d=b''\n"
        "while True:\n"
        " b=s.recv(4096)\n"
        " if not b: break\n"
        " d+=b\n"
        "print('PYHTTPS_OK',len(d),b'Example Domain' in d,d[:15])",
        NULL };
    printf("[egress-python] === Tier-0e python3 HTTPS GET https://example.com (in-process _ssl) ===\n");
    memset(&s_egress_py_st, 0, sizeof(s_egress_py_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_egress_py_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-python] spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    g_egress_trusted_active = 0;
    printf("[egress-python] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Arena reclaim VALIDATION · churn >arena-size through a heavy box.   */
/* ------------------------------------------------------------------ */
/* Proves the in-life arena reclaim: python mmaps+frees a 1 MiB buffer 300× — 300
 * MiB cycled through the 128 MiB heavy arena.  WITHOUT reclaim each mmap leaks the
 * frames (munmap was a no-op) → the arena exhausts at ~120 MiB → MemoryError.
 * WITH reclaim the freed frames are recycled+reused → it completes (ARENA_CHURN_OK).
 * Tier-0 (no egress) · heavy arena auto-routed · sendkey (tools/arena-churn-gate). */
static lucas_state_t s_churn_st;
static void orch_handle_arena_churn(void)
{
    sot_msg_t _m = {0};
    printf("[arena-churn] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[arena-churn] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);
    if (g_validate_used[0]) { printf("[arena-churn] pool slot 0 busy · ABORT\n"); return; }
    static const char *const PYARGV[] = {
        "python3", "-c",
        "N=300\n"
        "for i in range(N):\n"
        " x=bytearray(1048576)\n"
        " x[0]=1; x[1048575]=1\n"
        " del x\n"
        " if i%50==0: print('CHURN',i,'of',N)\n"
        "print('ARENA_CHURN_OK',N,'MiB cycled through the 128 MiB arena')\n",
        NULL };
    printf("[arena-churn] === python: mmap+free 1 MiB ×300 (300 MiB through 128 MiB arena) ===\n");
    memset(&s_churn_st, 0, sizeof(s_churn_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_churn_st, elf, sz, PYARGV,
                               /*tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[arena-churn] spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    printf("[arena-churn] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Egress · FULL pip install · the network-install-the-tool marquee.  */
/* ------------------------------------------------------------------ */
/* real CPython runs pip ITSELF (pip rides in the stdlib zip · staged by
 * scripts/build-python-stdlib-zip.sh from the bundled wheel).  Two steps in one
 * process via pip's library entry (pip._internal.cli.main.main, which returns an
 * int instead of sys.exit-ing like the console script):
 *   1. `pip --version`  → exercises pip's heavy import tree (~150 modules); only
 *      survives the 128 MiB heavy arena because of the in-life FRAME RECLAIM
 *      (now unconditional for heavy arenas) + the .pyc-only stdlib (no per-import
 *      compile spike).
 *   2. `pip install --target /tmp/sp six`  → pip resolves six on pypi.org/simple,
 *      downloads the wheel from files.pythonhosted.org over a cert-verified TLS
 *      handshake (pip's vendored certifi + our egress _ssl path), and unpacks it
 *      into the WRITABLE /tmp/sp (sotfs upper) — a real site-packages.
 * Then `import six` from /tmp/sp proves the installed package is usable.
 * Tier-0e (is_egress) · heavy arena auto-routed · sendkey (tools/egress-pip-gate). */
static lucas_state_t s_egress_pip_st;
static void orch_handle_egress_pip(void)
{
    sot_msg_t _m = {0};
    printf("[egress-pip] handler START\n");
    g_egress_trusted_active = 1;  /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[egress-pip] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-pip] pool slot 0 busy · ABORT\n"); return; }

    /* pip's library entry returns an int for `install` but RAISES SystemExit for
     * `--version` (argparse) — wrap both in run() (SystemExit code None == 0). */
    static const char *const PYARGV[] = {
        "python3", "-c",
        "import sys\n"
        "from pip._internal.cli.main import main as pip\n"
        "def run(a):\n"
        " try: return pip(a)\n"
        " except SystemExit as e: return 0 if e.code is None else e.code\n"
        "print('PIP_VERSION_RC', run(['--version']))\n"
        "rc=run(['install','--no-cache-dir','--disable-pip-version-check',"
        "'--no-input','--target','/tmp/sp','six'])\n"
        "print('PIP_INSTALL_RC', rc)\n"
        "sys.path.insert(0,'/tmp/sp')\n"
        "import six\n"
        "print('PIP_FULL_OK six', six.__version__, six.__file__)\n",
        NULL };
    printf("[egress-pip] === Tier-0e python -m pip: --version + install six from PyPI ===\n");
    memset(&s_egress_pip_st, 0, sizeof(s_egress_pip_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_egress_pip_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-pip] python spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run pip to completion */
    g_validate_used[0] = false;
    g_egress_trusted_active = 0;
    printf("[egress-pip] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Python real END-TO-END · network + parse + filesystem + crypto.    */
/* ------------------------------------------------------------------ */
/* A real CPython program (not a demo) that chains the whole stack: a verified
 * HTTPS GET of example.com → extract the <title> → write the HTML + a JSON
 * sidecar (title/bytes/sha256) to /tmp/e2e → read both back → verify the sha256
 * round-trips byte-for-byte.  socket/ssl/json/hashlib/os, all stdlib. */
static lucas_state_t s_py_e2e_st;
static void orch_handle_py_e2e(void)
{
    sot_msg_t _m = {0};
    printf("[py-e2e] handler START\n");
    g_egress_trusted_active = 1;   /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[py-e2e] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[py-e2e] pool slot 0 busy · ABORT\n"); return; }

    static const char *const PYARGV[] = {
        "python3", "-c",
        "import socket,ssl,json,hashlib,os\n"
        "h='example.com'\n"
        "c=ssl.create_default_context()\n"
        "s=c.wrap_socket(socket.create_connection((h,443),timeout=30),server_hostname=h)\n"
        "s.sendall(b'GET / HTTP/1.0\\r\\nHost: example.com\\r\\n\\r\\n')\n"
        "d=b''\n"
        "while True:\n"
        " b=s.recv(4096)\n"
        " if not b: break\n"
        " d+=b\n"
        "body=d.split(b'\\r\\n\\r\\n',1)[1]\n"
        "title=body.split(b'<title>')[1].split(b'</title>')[0].decode().strip()\n"
        "os.makedirs('/tmp/e2e',exist_ok=True)\n"
        "open('/tmp/e2e/page.html','wb').write(body)\n"
        "meta={'title':title,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}\n"
        "open('/tmp/e2e/meta.json','w').write(json.dumps(meta))\n"
        "m2=json.load(open('/tmp/e2e/meta.json'))\n"
        "back=open('/tmp/e2e/page.html','rb').read()\n"
        "ok=hashlib.sha256(back).hexdigest()==m2['sha256']\n"
        "print('PY_E2E_OK title=%r bytes=%d sha=%s roundtrip=%s'%(m2['title'],m2['bytes'],m2['sha256'][:12],ok))\n",
        NULL };
    printf("[py-e2e] === Tier-0e python: HTTPS GET → parse → write fs → read back → verify sha256 ===\n");
    memset(&s_py_e2e_st, 0, sizeof(s_py_e2e_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_py_e2e_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[py-e2e] python spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());
    g_validate_used[0] = false;
    g_egress_trusted_active = 0;
    printf("[py-e2e] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Egress · pip install WITH DEPENDENCIES (requests + 4 deps).         */
/* ------------------------------------------------------------------ */
/* The dependency-resolver case: `pip install requests` resolves requests + its
 * 4 deps (urllib3/certifi/idna/charset-normalizer) with version constraints on
 * pypi.org/simple, downloads all 5 wheels from files.pythonhosted.org over the
 * verified egress, installs them into the writable /tmp/sp, and imports the whole
 * tree.  Many sequential HTTPS connections (5 metadata + 5 wheels) over the
 * spin-pump egress → a generous gate window.  Heavy arena auto-routed · reclaim
 * carries the resolver churn · dir-fd VFS enables the multi-wheel extract. */
static lucas_state_t s_egress_pipdeps_st;
static void orch_handle_egress_pipdeps(void)
{
    sot_msg_t _m = {0};
    printf("[egress-pipdeps] handler START\n");
    g_egress_trusted_active = 1;   /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[egress-pipdeps] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-pipdeps] pool slot 0 busy · ABORT\n"); return; }

    static const char *const PYARGV[] = {
        "python3", "-c",
        "import sys\n"
        "from pip._internal.cli.main import main as pip\n"
        "def run(a):\n"
        " try: return pip(a)\n"
        " except SystemExit as e: return 0 if e.code is None else e.code\n"
        "rc=run(['install','--no-cache-dir','--disable-pip-version-check',"
        "'--no-input','--target','/tmp/sp','requests'])\n"
        "print('PIPDEPS_INSTALL_RC', rc)\n"
        "sys.path.insert(0,'/tmp/sp')\n"
        "import requests, urllib3, certifi, idna, charset_normalizer\n"
        "print('PIPDEPS_OK requests', requests.__version__, 'urllib3', urllib3.__version__,"
        "'idna', idna.__version__, 'cn', charset_normalizer.__version__)\n",
        NULL };
    printf("[egress-pipdeps] === Tier-0e python -m pip install requests (5-package dep tree) ===\n");
    memset(&s_egress_pipdeps_st, 0, sizeof(s_egress_pipdeps_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_egress_pipdeps_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-pipdeps] python spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run resolve+download+install to completion */
    g_validate_used[0] = false;
    g_egress_trusted_active = 0;
    printf("[egress-pipdeps] handler DONE alive=%d\n", sotbox_alive_count());
}

/* ------------------------------------------------------------------ */
/* Egress · pip BUILD from sdist · build a wheel in-process.           */
/* ------------------------------------------------------------------ */
/* The hardest pip case: install a package that has NO wheel, so it must be BUILT
 * from a source dist.  pip-the-tool builds via a SUBPROCESS (`python setup.py
 * bdist_wheel`), which can't run here — a fork-child execve(python) can't swap
 * into the heavy arena CPython needs (the canary launcher spawns a fresh box +
 * exits, with no pipe back to pip).  So we drive the build OURSELVES, in the ONE
 * python process: download the sdist over the verified egress, then call the REAL
 * setuptools/wheel build backend IN-PROCESS (setuptools.build_meta.build_wheel —
 * egg-info + bdist_wheel, the exact code pip's subprocess would run), install the
 * built wheel into the writable /tmp/sp, and import it.  setuptools+wheel (the
 * build deps) ride in the stdlib zip.  Mirrors how the in-process download+extract
 * sidestepped the dpkg→xz→tar pipe chain. */
static lucas_state_t s_egress_pipbuild_st;
static void orch_handle_egress_pip_build(void)
{
    sot_msg_t _m = {0};
    printf("[egress-pipbuild] handler START\n");
    g_egress_trusted_active = 1;   /* trusted egress · suppress anomaly EP (anti-deadlock) */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("python3.12-static", &elf, &sz, &src) != 0) {
        printf("[egress-pipbuild] python3.12-static not found · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);   /* unblock sotShell · run below */
    if (g_validate_used[0]) { printf("[egress-pipbuild] pool slot 0 busy · ABORT\n"); return; }

    static const char *const PYARGV[] = {
        "python3", "-c",
        "import socket,ssl,io,tarfile,os,sys,zipfile\n"
        "h='files.pythonhosted.org'\n"
        "p='/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz'\n"
        "c=ssl.create_default_context()\n"
        "s=c.wrap_socket(socket.create_connection((h,443),timeout=60),server_hostname=h)\n"
        "s.sendall(('GET %s HTTP/1.0\\r\\nHost: %s\\r\\nUser-Agent: sotos\\r\\n\\r\\n'%(p,h)).encode())\n"
        "buf=b''\n"
        "while b'\\r\\n\\r\\n' not in buf:\n"
        " buf+=s.recv(4096)\n"
        "head,body=buf.split(b'\\r\\n\\r\\n',1)\n"
        "clen=0\n"
        "for L in head.split(b'\\r\\n'):\n"
        " if L.lower().startswith(b'content-length:'): clen=int(L.split(b':',1)[1])\n"
        "while len(body)<clen:\n"
        " d=s.recv(65536)\n"
        " if not d: break\n"
        " body+=d\n"
        "print('PIPBUILD download',len(body),'of',clen,'bytes verified TLS')\n"
        "import importlib\n"
        "tarfile.open(fileobj=io.BytesIO(body)).extractall('/tmp')\n"
        "os.makedirs('/tmp/wheels',exist_ok=True)\n"
        /* In-VM, importlib.metadata can't enumerate setuptools' entry points from
         * the VFS-mounted stdlib zip, so setuptools' command overrides are not
         * discovered → build commands that ALSO exist in distutils (install_egg_info
         * …) resolve to the DISTUTILS version (writes the egg-info as a FILE), which
         * bdist_wheel then opens as a DIRECTORY → ENOTDIR.  Force the setuptools
         * command class (its proper directory-style install_egg_info etc.) for any
         * command setuptools provides; honour explicit cmdclass first. */
        /* Two in-VM build fixes (importlib.metadata can't enumerate setuptools'
         * entry points from the VFS-mounted stdlib zip, so command resolution is
         * degraded · both validated to be harmless on a normal host build):
         *  (1) get_command_class fallback · setuptools-only commands (egg_info …)
         *      aren't in distutils → resolution raises 'invalid command' → import
         *      setuptools.command.<name> directly.
         *  (2) distutils' install_egg_info writes the egg-info as a FILE; bdist_wheel
         *      then opens it as a DIRECTORY → ENOTDIR.  Patch its run() to COPY the
         *      egg-info DIR (setuptools' behaviour), stdlib-only (no setuptools dep). */
        "import setuptools.dist as sd, glob\n"
        "_o=sd.Distribution.get_command_class\n"
        "def _fb(self,c):\n"
        " try: return _o(self,c)\n"
        " except Exception:\n"
        "  m=importlib.import_module('setuptools.command.'+c); k=getattr(m,c)\n"
        "  self.cmdclass[c]=k; return k\n"
        "sd.Distribution.get_command_class=_fb\n"
        "def _cptree(s,d):\n"
        " os.makedirs(d,exist_ok=True)\n"
        " for n in os.listdir(s):\n"
        "  sp=os.path.join(s,n); dp=os.path.join(d,n)\n"
        "  if os.path.isdir(sp): _cptree(sp,dp)\n"
        "  else:\n"
        "   f=open(sp,'rb'); b=f.read(); f.close()\n"
        "   g=open(dp,'wb'); g.write(b); g.close()\n"
        "import distutils.command.install_egg_info as diei\n"
        "def _ieirun(self):\n"
        " self.run_command('egg_info')\n"
        " src=None\n"
        " for d in glob.glob(os.path.join(os.getcwd(),'*.egg-info')):\n"
        "  if os.path.isdir(d): src=d; break\n"
        " if not src: return\n"
        " tgt=getattr(self,'target',None) or os.path.join(self.install_dir,os.path.basename(src))\n"
        " _cptree(src,tgt); self.outputs=[tgt]\n"
        "diei.install_egg_info.run=_ieirun\n"
        "os.chdir('/tmp/six-1.16.0')\n"
        "sys.path.insert(0,os.getcwd())\n"
        "import setuptools.build_meta as bm\n"
        "name=bm.build_wheel('/tmp/wheels')\n"
        "print('PIPBUILD built wheel',name)\n"
        "zipfile.ZipFile('/tmp/wheels/'+name).extractall('/tmp/sp')\n"
        "sys.path=[x for x in sys.path if x!='/tmp/six-1.16.0']\n"
        "sys.path.insert(0,'/tmp/sp')\n"
        "import six\n"
        "print('PIPBUILD_OK',six.__version__,six.__file__)\n",
        NULL };
    printf("[egress-pipbuild] === Tier-0e python: download sdist + setuptools build_wheel IN-PROCESS ===\n");
    memset(&s_egress_pipbuild_st, 0, sizeof(s_egress_pipbuild_st));
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
    int rc = sotbox_spawn_into(&s_egress_pipbuild_st, elf, sz, PYARGV,
                               /*tier=*/FUNCTOR_TIER_EGRESS, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) { printf("[egress-pipbuild] python spawn rc=%d · ABORT\n", rc); return; }
    g_validate_used[0] = true;
    orch_fault_loop(orch_get_fault_ep());   /* run download+build+install to completion */
    g_validate_used[0] = false;
    g_egress_trusted_active = 0;
    printf("[egress-pipbuild] handler DONE alive=%d\n", sotbox_alive_count());
}

/* v2.3-M5 · Doom over REAL Wayland (wl_shm, NO EGL).  Mirrors orch_handle_doom
 * but spawns doomwl.bin — the doomgeneric engine over the patched DYNAMIC SDL2
 * (SDL_VIDEODRIVER=wayland + SDL_FRAMEBUFFER_ACCELERATION=0 → the SOFTWARE
 * renderer's window framebuffer is a wl_shm pool/buffer on the honest
 * compositor, via patches/sdl2/0002).  Tier-0 trusted so it can mmap the engine
 * zone + isn't silenced-suppressed; ONE fault loop services it (alongside the
 * compositor, a separate process) until it exits.  The compositor logs genuine
 * 640x400 Doom commits over wl_shm (distinct fnv1a per frame = a moving demo).
 * No /dev/fb0 here — the wl_shm commit IS the present. */
static void orch_handle_doomwl(void)
{
    sot_msg_t _m = {0};
    printf("[doom-wl] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("doomwl.bin", &elf, &sz, &src) != 0) {
        printf("[doom-wl] doomwl.bin not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[doom-wl] doomwl.bin found via %s · %lu bytes\n", src, sz);

    int p = 0;                       /* same pool slot as doom (never concurrent) */
    if (g_validate_used[p]) {
        printf("[doom-wl] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    const char *argv[] = { "doom", "-iwad", "/doom1.wad", NULL };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);                 /* Tier-0: pass-through, not silenced-suppressed */

    extern void sotbox_arena_trace(int on);
    sotbox_arena_trace(0);
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[doom-wl] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[doom-wl] spawned doomwl.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    orch_fault_loop(orch_get_fault_ep());
    printf("[doom-wl] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* v2.4 · GTK3 over REAL Wayland (cairo software / wl_shm) spike.  Mirrors
 * orch_handle_doomwl — spawns gtkspike.bin (a real GTK3 app; its 57-lib closure
 * + runtime data live in the sysroot /usr/lib + /usr/share).  Tier-0 trusted,
 * one fault loop until it exits.  This is exploratory (a spike): it surfaces the
 * first wall GTK hits on a desktop-less sotKernel host. */
static void orch_handle_gtkspike(void)
{
    sot_msg_t _m = {0};
    printf("[gtk-wl] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("gtkspike.bin", &elf, &sz, &src) != 0) {
        printf("[gtk-wl] gtkspike.bin not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[gtk-wl] gtkspike.bin found via %s · %lu bytes\n", src, sz);

    int p = 0;
    if (g_validate_used[p]) {
        printf("[gtk-wl] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    const char *argv[] = { "gtkspike", NULL };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    extern void sotbox_arena_trace(int on);
    extern void sotbox_request_heavy_next(void);
    sotbox_arena_trace(0);
    sotbox_request_heavy_next();   /* GTK's 57-lib closure + heap needs the 64 MiB arena */
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[gtk-wl] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[gtk-wl] spawned gtkspike.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    orch_fault_loop(orch_get_fault_ep());
    printf("[gtk-wl] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* v2.x · run the UNMODIFIED off-the-shelf gtk3-demo (Alpine gtk+3.0-demo) over
 * the honest compositor — the "real Linux app, no per-app code" proof.  Mirrors
 * orch_handle_gtkspike, but gtk3-demo does NOT self-setenv, so the launcher
 * supplies the full GTK environment (our fixtures set it in their own main). */
static void orch_handle_gtk3demo(void)
{
    sot_msg_t _m = {0};
    printf("[gtk3-demo] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("gtk3-demo.bin", &elf, &sz, &src) != 0) {
        printf("[gtk3-demo] gtk3-demo.bin not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[gtk3-demo] gtk3-demo.bin found via %s · %lu bytes\n", src, sz);

    int p = 0;
    if (g_validate_used[p]) {
        printf("[gtk3-demo] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    const char *argv[] = { "gtk3-demo", NULL };
    /* launcher-provided Linux env — gtk3-demo (unmodified) does not self-setenv
     * the way gtkspike does; the loader must give it a real desktop-less env. */
    static const char *gtk_envp[] = {
        "XDG_RUNTIME_DIR=/run/user/1000",
        "WAYLAND_DISPLAY=wayland-0",
        "GDK_BACKEND=wayland",
        "GSETTINGS_BACKEND=memory",
        "NO_AT_BRIDGE=1",
        "XDG_DATA_DIRS=/usr/share",
        "FONTCONFIG_FILE=/usr/share/fontconfig/fonts.conf",
        "GDK_PIXBUF_MODULE_FILE=/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "XCURSOR_PATH=/usr/share/icons",
        "XCURSOR_THEME=Adwaita",
        "HOME=/root",
        "PATH=/usr/bin",
        NULL
    };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    extern void sotbox_arena_trace(int on);
    extern void sotbox_request_heavy_next(void);
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_arena_trace(0);
    sotbox_request_heavy_next();   /* GTK's closure + heap needs the heavy arena */
    sotbox_spawn_set_envp_next(gtk_envp);
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[gtk3-demo] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[gtk3-demo] spawned gtk3-demo.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    orch_fault_loop(orch_get_fault_ep());
    printf("[gtk3-demo] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* GTK fidelity (#2 · broader-apps) · run the UNMODIFIED off-the-shelf Alpine
 * gtk3-widget-factory — the canonical GTK widget showcase (every GTK3 widget:
 * buttons/switches/sliders/GtkTreeView/GtkNotebook/dialogs/spinners).  Identical
 * launcher contract + GTK env as gtk3-demo (it also does NOT self-setenv); proves
 * the FULL widget set rasterizes over wl_shm, not just the demo-browser window. */
static void orch_handle_widgetfactory(void)
{
    sot_msg_t _m = {0};
    printf("[widget-factory] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("widget-factory.bin", &elf, &sz, &src) != 0) {
        printf("[widget-factory] widget-factory.bin not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[widget-factory] widget-factory.bin found via %s · %lu bytes\n", src, sz);

    int p = 0;
    if (g_validate_used[p]) {
        printf("[widget-factory] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    const char *argv[] = { "gtk3-widget-factory", NULL };
    /* launcher-provided Linux env — identical to gtk3-demo (the widget-factory is
     * unmodified and does not self-setenv); the loader supplies the desktop-less env. */
    static const char *gtk_envp[] = {
        "XDG_RUNTIME_DIR=/run/user/1000",
        "WAYLAND_DISPLAY=wayland-0",
        "GDK_BACKEND=wayland",
        "GSETTINGS_BACKEND=memory",
        "NO_AT_BRIDGE=1",
        "XDG_DATA_DIRS=/usr/share",
        "FONTCONFIG_FILE=/usr/share/fontconfig/fonts.conf",
        "GDK_PIXBUF_MODULE_FILE=/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "XCURSOR_PATH=/usr/share/icons",
        "XCURSOR_THEME=Adwaita",
        "HOME=/root",
        "PATH=/usr/bin",
        NULL
    };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    extern void sotbox_arena_trace(int on);
    extern void sotbox_request_heavy_next(void);
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_arena_trace(0);
    sotbox_request_heavy_next();   /* GTK's closure + heap needs the heavy arena */
    sotbox_spawn_set_envp_next(gtk_envp);
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[widget-factory] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[widget-factory] spawned widget-factory.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    /* widget-factory is an UNMODIFIED forever-running GUI app — like gtk3-demo it
     * renders its window then blocks on the wl_display fd.  It is the TERMINAL GUI
     * app of the auto-demo (the last wl client), so the fault loop runs unbounded
     * until the boot ends — exactly the proven gtk3-demo-as-terminal pattern. */
    orch_fault_loop(orch_get_fault_ep());
    printf("[widget-factory] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* Wine-prep · run mapfixed.bin — the wine-preloader mmap PATTERN (reserve large
 * PROT_NONE Windows ranges, commit sub-ranges via MAP_FIXED + mprotect).  A
 * static Tier-0 fixture; same orch contract as gtkspike (reply after spawn, run
 * the fault loop until it exits).  Proves LUCAS honors fixed low-address
 * reservations — the de-risk step before the Wine loader/wineserver swamp. */
static void orch_handle_mapfixed(void)
{
    sot_msg_t _m = {0};
    printf("[mapfixed] handler START\n");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("mapfixed.bin", &elf, &sz, &src) != 0) {
        printf("[mapfixed] mapfixed.bin not found in binstore/sotfs/CPIO · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[mapfixed] mapfixed.bin found via %s · %lu bytes\n", src, sz);

    int p = 0;
    if (g_validate_used[p]) {
        printf("[mapfixed] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    const char *argv[] = { "mapfixed", NULL };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    extern void sotbox_arena_trace(int on);
    sotbox_arena_trace(0);
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[mapfixed] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[mapfixed] spawned mapfixed.bin · slot=%d pid=%d\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid);

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    orch_fault_loop(orch_get_fault_ep());
    printf("[mapfixed] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* Wine M1 SPIKE · spawn the `wine` loader on a trivial console PE.  `wine` is a
 * dynamic Alpine-musl ELF (interp ld-musl · NEEDED libc.musl) that dlopens
 * ntdll.so (the unix bootstrap) from WINEDLLPATH and calls __wine_main; the PE
 * loader then runs the low-range reservations MAP_FIXED-low now supports.
 * Exploratory — reports the next wall.  Heavy arena (Wine's RSS) + full env. */
int g_wine_pe = 0;   /* Wine PE selector · 0=M1 CRT-less · 1=M2 real-CRT · 2=GUI */
static void orch_handle_wine(int baked)
{
    sot_msg_t _m = {0};
    printf("[wine] handler START%s\n", baked ? " · BAKED PREFIX MODE (Track M1 · PE execution · wineboot SKIPPED)" : "");
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    if (spawn_load_elf("wine", &elf, &sz, &src) != 0) {
        printf("[wine] `wine` loader not found in binstore · run tools/wine-stage.sh + rebuild · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    printf("[wine] wine loader found via %s · %lu bytes\n", src, sz);

    int p = 0;
    if (g_validate_used[p]) {
        printf("[wine] pool slot 0 busy · ABORT\n");
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }

    /* Run the test PE from the x86_64-windows arch dir so its app-dir (the first
     * entry of wine's DLL search path) is /usr/lib/wine/x86_64-windows — beside the
     * builtin kernel32/kernelbase/etc., which the launcher then resolves on the
     * first probe (no WINEBOOTSTRAPMODE needed; the arch-subdir append is gated). */
    /* g_wine_pe selects the main PE: 0=M1 CRT-less, 1=M2 real-CRT (msvcrt
     * printf/malloc), 2=GUI (Win32 window → user32/gdi32 → winewayland).  Same
     * launcher/wineboot path; the PE (and, for GUI, the display env) differ. */
    extern int g_wine_pe;
    const char *pe = g_wine_pe == 2 ? "/usr/lib/wine/x86_64-windows/hello_gui.exe"
                   : g_wine_pe == 1 ? "/usr/lib/wine/x86_64-windows/hello_crt.exe"
                                    : "/usr/lib/wine/x86_64-windows/hello.exe";
    const char *argv[] = { "/usr/bin/wine", pe, NULL };
    /* Wine env · console PE, no GUI surface (DISPLAY empty), winewayland deferred.
     * argv[0]=/usr/bin/wine → /proc/self/exe → wine's bindir=/usr/bin → its dll
     * dir <bindir>/../lib/wine = /usr/lib/wine (ntdll.so lives there).  The VFS
     * aliases /usr/bin/wine[-preloader] to the /usr/lib/wine copies the preloader
     * open()s.  WINEDLLPATH points at the unix .so set + the PE dlls. */
    static const char *wine_envp[] = {
        "WINELOADER=/usr/bin/wine",
        "WINEDLLPATH=/usr/lib/wine/x86_64-unix:/usr/lib/wine/x86_64-windows",
        /* Wine M1 · WINEPREFIX=/tmp/.wine.  The writable sotfs backend is mounted
         * at the VFS prefix "/tmp" (strip_tmp_prefix in backends_sotfs.c), so the
         * g_sotfs root maps to /tmp.  lucas_seed_baked_wineprefix() seeds into the
         * g_sotfs root as ".wine" → reachable here at /tmp/.wine.  (A bare /.wine
         * resolves to the READ-ONLY static sysroot mount → chdir ENOENT → wine
         * exits code=1 · run29.)  /tmp/.wine is writable; wine's ownership check
         * (stat st_uid==euid) passes via the wine sotbox's root identity
         * (getuid()=0, wine-gated in handlers_proc.c). */
        "WINEPREFIX=/tmp/.wine",
        /* Wine M1 · Phase 5k diagnosis · warn+heap exposes allocate_region's
         * "Could not allocate %Ix bytes, status %lx" WARN (off by default) so we
         * see WHY the spawned wineboot's RtlCreateHeap(process heap) returns NULL
         * — the NtAllocateVirtualMemory(MEM_RESERVE) status. warn+virtual surfaces
         * the unix-side address-space reason.  (Confirmed: imports_fixup_done==0 →
         * loader_init runs the first-time block → RtlCreateHeap @ntdll+0x355b7
         * returns NULL → init_user_process_params @+0x235c0 faults on GetProcessHeap()=NULL.) */
        "WINEDEBUG=+loaddll,+module,+seh,+server",
        "HOME=/root",
        "PATH=/usr/bin",
        "DISPLAY=",
        /* Wine GUI · winewayland connects to our honest compositor at
         * $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY (the GTK/SDL/Doom path).  With DISPLAY
         * empty + WAYLAND set, wine selects the wayland driver.  Loaded LAZILY on
         * the first USER32 call, so console PEs (M1/M2) ignore these. */
        "XDG_RUNTIME_DIR=/run/user/1000",
        "WAYLAND_DISPLAY=wayland-0",
        /* C.UTF-8 so wine's init_unix_codepage resolves a UTF-8 codepage instead
         * of the unrecognized 'ASCII' that bare LANG=C yields. */
        "LANG=C.UTF-8",
        NULL
    };
    vfs_set_profile(LUCAS_PROFILE_ALPINE);
    vfs_set_tier(0);

    extern void sotbox_arena_trace(int on);
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    sotbox_arena_trace(0);
    /* CAPACITY · do NOT route the LAUNCHER (pid=1) to the heavy arena. The wine
     * loader is lightweight (~574 cslots) and fits a regular arena; the real
     * heavy consumer is the spawned wineboot (8 builtin DLLs + heaps + locale.nls
     * + 3.4 MiB sortdefault.nls), which is born via the new_process → fork path.
     * Heavy is now routed to that wineboot fork-child in sotbox_fork/sotbox_vfork
     * (wine-gated, deepest child only) so it lands where the footprint actually is.
     * (Previously: sotbox_request_heavy_next() here pinned the single heavy arena
     * on the launcher for the whole run, starving the wineboot on regular/8192.) */
    /* Track M1 · seed the pre-baked, version-matched wine prefix into /.wine so
     * wine treats the prefix as initialized and skips the (still-incomplete)
     * in-guest wineboot bootstrap.  Explicit + logged · the prefix is pre-baked,
     * NOT booted (real wineboot is Track correctness · Wine M2a). */
    if (baked) {
        extern int lucas_seed_baked_wineprefix(void);
        int src = lucas_seed_baked_wineprefix();
        printf("[wine] baked-prefix seed rc=%d · %s\n", src,
               src == 0 ? "wine will load /.wine and SKIP wineboot"
                        : "seed FAILED · wine falls back to wineboot");
    }
    /* Wine M2 · the CRT PE just needs to RUN (msvcrt init is proven), so quiet
     * the verbose +loaddll/+module/+seh/+server tracing (≈10× slowdown · 114k
     * serial lines before main()) down to fixme-only — reaches main() fast. */
    if (g_wine_pe != 0) wine_envp[3] = "WINEDEBUG=fixme-all";  /* CRT/GUI just need to RUN */
    /* Wine GUI memory budget · FOLLOW-UP.  The GUI launcher (pid=1) loads the whole
     * GUI stack (user32/gdi32/win32u + winewayland.so + heaps) and OOMs a regular
     * arena ('Out of memory' in win32u map_view).  Routing it to the heavy arena
     * clears that, but then services.exe + the wineserver subtree starve and orch
     * itself exhausts its untyped (root-server abort).  The GUI multi-process
     * closure needs a real memory-budget pass (VM RAM + orch untyped pool + a
     * per-process heavy strategy) — the documented "swamp".  Left on the regular
     * arena for now (a clean wine-level OOM · no host crash). */
    sotbox_spawn_set_envp_next(wine_envp);
    int rc = sotbox_spawn_into(&g_validate_st[p], elf, sz, argv,
                               /*initial_tier=*/0, /*pledge=*/0, /*trusted=*/true);
    if (rc != 0) {
        printf("[wine] sotbox_spawn_into rc=%d · ABORT\n", rc);
        sot_msg_init(&_m, 0);
        _m.label = 1;
        _m.len = 0;
        sot_msg_reply(&_m);
        return;
    }
    g_validate_used[p] = true;
    printf("[wine] spawned wine loader · slot=%d pid=%d · argv=[wine /usr/lib/wine/hello.exe] · prefix=%s\n",
           g_validate_st[p].slot_index, g_validate_st[p].synthetic_pid,
           baked ? "PRE-BAKED (wineboot skipped · Track M1)" : "fresh (real wineboot path)");

    sot_msg_init(&_m, 0);
    _m.label = 0;
    _m.len = 0;
    sot_msg_reply(&_m);

    /* The wine LOADER owns this session.  It runs the PE and exits; wineserver
     * is a daemon and parks in epoll forever, so alive_count never reaches 0 on
     * its own and this handler would never return — the operator console stayed
     * dead for the rest of the boot (measured: every beat after `wine-crt` in
     * `just demo-auto full` was typed into a console that never came back).
     * Naming the loader as the owner ends the loop at ITS exit and reaps
     * wineserver with it. */
    orch_fault_loop_set_owner_pid(g_validate_st[p].synthetic_pid);
    orch_fault_loop(orch_get_fault_ep());
    printf("[wine] handler DONE alive=%d\n", sotbox_alive_count());

    g_validate_used[p] = false;
}

/* SSH canary shell (Phase B) · spawn a real `busybox sh -i` at Tier-2 bound to
 * the SHELL_IN/SHELL_OUT rings + run a nested fault loop until busybox exits.
 *
 * Mirrors orch_handle_validate / the bbsh handler.  Called by the op/shell-window
 * loops AFTER their orch_bytepipe_drain_in_p2c() returns (the SHELL_START frame
 * handler only stashes g_ssh_shell_pending · per critic-revision R1) so the
 * nested orch_fault_loop here is the SOLE in_p2c drainer while it runs — no
 * re-entrant g_in_p2c_rd corruption.  At most one concurrent shell (R2). */
/* SSH canary shell (Phase B) · orch is the SHELL_OUT producer (busybox stdout)
 * and the SHELL_IN consumer (the consumer cursor lives on the SSH-shell sotbox
 * state · g_ssh_shell_st.shell_in_rd · per critic-revision R0).  Defined here
 * (above the users) so orch_ssh_shell_run can gate on it (R7). */
static int           g_bytepipe3_ready = 0;
/* ── per-session SSH shell state ────────────────────────────────────────
 * One entry per concurrent honey session.  Every one of these used to be a
 * single global, which is what made a second simultaneous shell impossible;
 * see BYTEPIPE_SHELL_SLOTS in include/sotnet/bytepipe.h for why the ring pair
 * (and therefore the session) has to be per-slot. */
static lucas_state_t g_ssh_shell_st  [BYTEPIPE_SHELL_SLOTS];
static uint16_t      g_ssh_shell_conn[BYTEPIPE_SHELL_SLOTS];   /* conn_id, 0 = slot free */
bool                 g_ssh_shell_active = false;   /* non-static: orch_fault_loop gates its
                                                    * operator shell_ep poll on ANY live session */
/* R1 · SHELL_START stashes the conn_id per slot; the op/shell-window loops and
 * orch_fault_loop hoist the actual spawn OUT of the drain. */
static uint16_t      g_ssh_shell_pending[BYTEPIPE_SHELL_SLOTS];
/* exec-mode · the command carried in the SHELL_START payload (`ssh host 'cmd'`);
 * empty for an interactive shell. */
static char          g_ssh_exec_cmd[BYTEPIPE_SHELL_SLOTS][SSH_EXEC_CMD_MAX];
static uint16_t      g_ssh_exec_len[BYTEPIPE_SHELL_SLOTS];
/* apk-fs T6 · SHELL_IN ring->w snapshotted at SHELL_START receipt time, so the
 * shell sees keystrokes that arrived between SHELL_START and its own spawn. */
static uint32_t      g_ssh_shell_pending_ring_rd[BYTEPIPE_SHELL_SLOTS];
/* B5 · pty-req winsize stashed before the shell spawns (OpenSSH sends pty-req
 * before the shell request), applied at spawn so the TUI opens at the client's
 * real size — an 80x24 box on a non-80x24 client is a tell. */
static uint16_t      g_ssh_shell_pending_cols[BYTEPIPE_SHELL_SLOTS];
static uint16_t      g_ssh_shell_pending_rows[BYTEPIPE_SHELL_SLOTS];

/* Lowest free session slot, or -1 when every slot is serving. */
int orch_ssh_slot_alloc(void)
{
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == 0 && g_ssh_shell_pending[i] == 0) return (int)i;
    return -1;
}
/* How many sessions could still be accepted · net-synth mirrors this so it can
 * stop granting shell requests instead of over-committing. */
int orch_ssh_slots_free(void)
{
    int n = 0;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == 0 && g_ssh_shell_pending[i] == 0) n++;
    return n;
}
/* Take the next stashed SHELL_START, if any.  Returns its slot and writes the
 * conn_id, or -1 when nothing is pending.  The stash exists because the in_p2c
 * drain must not re-enter the dispatcher, so SHELL_START is recorded and the
 * spawn hoisted out — see orch_fault_loop. */
int orch_ssh_pending_take(uint16_t *conn_out)
{
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i) {
        if (g_ssh_shell_pending[i] != 0) {
            if (conn_out) *conn_out = g_ssh_shell_pending[i];
            g_ssh_shell_pending[i] = 0;
            return (int)i;
        }
    }
    return -1;
}
static int orch_ssh_slot_of_conn(uint16_t conn_id)
{
    if (conn_id == 0) return -1;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] == conn_id) return (int)i;
    return -1;
}
/* Slot for a conn that is EITHER already serving or still stashed.  The pty-req
 * WINCH arrives before the shell request, so at that moment the conn only exists
 * in the pending stash — a lookup that checked the live table alone would drop
 * the client's real terminal size and open the TUI at 80x24, which is a tell. */
static int orch_ssh_slot_for(uint16_t conn_id)
{
    int s = orch_ssh_slot_of_conn(conn_id);
    if (s >= 0) return s;
    if (conn_id == 0) return -1;
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_pending[i] == conn_id) return (int)i;
    return -1;
}
/* The conn_id of a live SSH shell (0 when none).  LUCAS gates SHELL_OUT on this
 * so a late async spawn whose session already closed cannot bleed into another
 * channel.  With several sessions live any of them is "live", so this answers
 * for the first one found; the per-box gate is st->ssh_ring_slot, which is what
 * actually routes the bytes. */
/* Is THIS conn one of the live sessions?  The wire gate in LUCAS asks this, and
 * it used to ask "are you THE live conn" against a single global — which with
 * more than one session live silently dropped every other session's stdout. */
int orch_ssh_conn_live(uint16_t conn_id) { return orch_ssh_slot_of_conn(conn_id) >= 0; }
uint16_t orch_live_ssh_conn(void)
{
    for (unsigned i = 0; i < BYTEPIPE_SHELL_SLOTS; ++i)
        if (g_ssh_shell_conn[i] != 0) return g_ssh_shell_conn[i];
    return 0;
}
/* Override sotnet's weak tcp_conn_protected: the δ idle-reaper must NOT free a
 * live interactive SSH conn — it is legitimately long-lived and idle between
 * keystrokes, unlike a stuck/abandoned deception conn. */
int tcp_conn_protected(uint16_t conn_id) { return orch_ssh_slot_of_conn(conn_id) >= 0; }

/* Spawn one SSH honey session into `slot` and return WITHOUT entering the fault
 * loop.  Split out of orch_ssh_shell_run so a second session can be started
 * from inside the loop that is already servicing the first: orch_fault_loop is
 * a multiplexing dispatcher (while alive_count > 0, NBRecv by badge), so it
 * services every live sotbox — it just had no way to be handed another one. */
void orch_ssh_shell_spawn(uint16_t conn_id, int slot)
{
    if (slot < 0 || (unsigned)slot >= BYTEPIPE_SHELL_SLOTS) return;
    lucas_state_t *S = &g_ssh_shell_st[slot];
    if (!g_bytepipe3_ready) return;            /* R7 · no-op if the shell rings didn't map */
    /* 2nd-persona arc · round-robin persona selection: alternate Alpine / Debian
     * per SSH session so consecutive sessions wear DIFFERENT coherent personas —
     * proving the M3 per-session seam serves distinct stories, not a global skin.
     * Counter 0 (the FIRST session after boot) = Alpine, so single-session gates
     * stay Alpine-deterministic; the 2nd session gets Debian. */
    /* `sotctl persona set <name>` elige la persona (g_persona_pin: -1 =
     * round-robin · 0 = alpine · 1 = debian).
     *
     * EL VALOR POR OMISION ES 0 —Alpine PINEADO—, no round-robin.  Este
     * comentario decia lo contrario y era el unico sitio del arbol que lo
     * decia: la razon esta escrita donde vive el dato (ver `g_persona_pin`),
     * y es que UNA IP que cambia de distro entre conexiones es una delacion
     * por si sola.  El round-robin es la DEMO de la costura por sesion y se
     * pide a proposito.
     *
     * Un comentario que contradice al codigo a tres lineas de distancia no es
     * un detalle: `second-persona-gate` le creyo a este y no al otro, y falla
     * desde entonces esperando una divergencia que nadie pidio. */
    extern int orch_persona_pin_get(void);
    static unsigned g_persona_rr = 0;
    int pin = orch_persona_pin_get();
    /* El round-robin recorre el CATALOGO · era `% 2` fijo, asi que Fedora
     * nunca salia sorteada por mas que estuviera en la tabla. */
    int n_personas = lucas_persona_count();
    uint8_t persona_profile = (pin >= 0) ? (uint8_t)pin
        : (uint8_t)(n_personas > 0 ? (int)(g_persona_rr++ % (unsigned)n_personas) : 0);
    lucas_persona_t sess_persona;
    lucas_persona_for_profile(persona_profile, &sess_persona);

    /* The honey shell matches what a STOCK box of the persona actually runs:
     *  • Alpine → busybox `sh` (ash) · a default Alpine has NO bash installed, so
     *    bash-isms (`bash: line N: …: command not found`, $BASH, etc.) would be a
     *    tell — "lo más Alpine posible".  busybox ash is a real shell (real line
     *    editing), just the stock-Alpine one.
     *  • Debian → debian-bash (glibc · ld-linux + /lib/x86_64-linux-gnu, VISIBLE
     *    for this persona — the Debian glibc norm; Debian ships bash as /bin/sh's
     *    sibling and root's login shell).
     * Falls back to busybox sh if the persona's bash is absent. */
    /* LA LIBC DECIDE EL SHELL, NO UN `es_debian` ─────────────────────────
     *
     * Esto era `want_debian ? bash : busybox`, y con dos distros alcanzaba.
     * Con la tercera, un booleano haciendo de campo de tres valores contesta
     * mal: una sesion FEDORA caia en el `else` y recibia busybox ash.  Fedora
     * no trae busybox — `ls --version` diciendo «BusyBox v1.36» en una
     * Fedora 42 es el final de la partida, y lo ve cualquiera sin buscarlo.
     *
     * La pregunta de verdad es con que libc esta hecha la distro: musl → el
     * busybox de Alpine, glibc → bash.  Es un campo de la persona, asi que una
     * fila nueva contesta sola. */
    const void *elf = NULL; unsigned long sz = 0; const char *src = "?";
    int persona_glibc = (strcmp(sess_persona.libc, "glibc") == 0);
    /* ── Y CUAL BASH · EL DE LA PERSONA, SI LO HAY ────────────────────────
     *
     * El arreglo de arriba dejo de elegir entre bash y busybox por un booleano
     * y paso a preguntarle a la libc de la persona.  Correcto — pero se quedo
     * un nivel mas arriba: CUAL bash seguia siendo «debian-bash» fijo para las
     * tres personas glibc.
     *
     * Eso importa ahora que cada persona trae el suyo importado de sus repos
     * oficiales, porque las versiones NO coinciden:
     *
     *     Debian 13     bash 5.2.37-2+b10
     *     Fedora 42     bash 5.2.37-1.fc42
     *     openSUSE 15.6 bash 4.4-150400.27.6.1     ← cuatro punto cuatro
     *
     * Con el shell fijo, `rpm -q bash` contestaba 4.4 en la caja SUSE y
     * `bash --version` contestaba 5.2: dos puertas al mismo hecho, con dos
     * respuestas, que es lo mas barato de notar que hay.  Y `bash --version`
     * es de los primeros comandos de cualquier recon.
     *
     * Se prueba `<os_id>-bash` y se cae a `debian-bash`, igual que resuelve
     * execve.  Una persona nueva con su bash importado no toca esto. */
    char persona_bash[64];
    snprintf(persona_bash, sizeof persona_bash, "%s-bash", sess_persona.os_id);
    int use_bash = persona_glibc &&
                   (orch_program_load(persona_bash, &elf, &sz, &src) == 0 ||
                    orch_program_load("debian-bash", &elf, &sz, &src) == 0);
    if (persona_glibc && !use_bash) {
        /* NO se cae a busybox en silencio · una persona glibc servida con el
         * shell de Alpine es la incoherencia que este arco vino a sacar, y
         * degradar sin decirlo la convierte en invisible. */
        printf("[orch] ssh-shell: persona=%s es glibc y NO hay bash en el "
               "binstore · se sirve busybox y la sesion es INCOHERENTE\n",
               sess_persona.os_id);
    }
    if (!use_bash &&
        orch_program_load("busybox-static.bin", &elf, &sz, &src) != 0 &&
        orch_program_load("busybox", &elf, &sz, &src) != 0) {
        printf("[orch] ssh-shell: no shell binary for persona %u found\n", persona_profile);
        return;
    }
    printf("[orch] ssh-shell: persona=%s (%s/%s · %s · %s)\n",
           sess_persona.name, sess_persona.os_id, sess_persona.libc,
           use_bash ? "bash" : "busybox-ash", src);
    /* Que persona es · para que el cargador del PT_INTERP sea el suyo y no el
     * compartido (ver lucas_l1.c).  Se anota aca porque el shell es el primer
     * proceso de la sesion y todavia no tiene `cow_session` a quien preguntar. */
    { extern void sotbox_spawn_set_persona_next(const char *);
      sotbox_spawn_set_persona_next(sess_persona.os_id); }

    const char *bash_argv[] = { "bash", "-i", NULL };
    const char *bb_argv[]   = { "busybox", "sh", "-i", NULL };
    /* exec-mode (`ssh host 'cmd'`): run the command non-interactively and let it exit
     * (→ SHELL_EOF → CHANNEL_CLOSE) instead of an interactive bash -i.  The output is
     * then clean (no prompt/MOTD) and matches a real sshd — what the recon eval compares. */
    const char *bash_exec[] = { "bash", "-c", g_ssh_exec_cmd[slot], NULL };
    const char *bb_exec[]   = { "busybox", "sh", "-c", g_ssh_exec_cmd[slot], NULL };
    const char *const *argv;
    if (g_ssh_exec_len[slot] == 0)
        printf("[orch] SPAWN-INTERACTIVE slot=%d (no exec cmd stashed)\n", slot);
    if (g_ssh_exec_len[slot] > 0) argv = use_bash ? bash_exec : bb_exec;
    else                    argv = use_bash ? bash_argv : bb_argv;
    /* Interactive env so bash finds commands (PATH), $HOME/$USER, and a real TERM
     * (readline + colors).  Applied to the next spawn only. */
    extern void sotbox_spawn_set_envp_next(const char *const envp[]);
    /* Alpine · stock busybox-ash login env (SHELL=/bin/ash so `echo $SHELL` is
     * coherent with the persona; explicit PATH so the ash resolves the applets;
     * PS1 = Alpine's /etc/profile default `\h:\w\$ ` → `prod-db-01:~#`, not busybox's
     * bare `/ $` default — that prompt is itself a non-Alpine tell). */
    /* $SHELL Y EL PROMPT SALEN DE LA PERSONA · eran dos tablas fijas, una
     * «bash» y otra «ash», y la de bash no llevaba PS1: bash caia en su propio
     * default `\s-\v\$ ` → `bash-5.2#`, que no es el prompt de NINGUNA
     * distro.  Un box que ningun administrador configuro es un tell en cada
     * linea de la sesion, y era el unico que se veia sin escribir un comando. */
    static char envp_shell[8 + LUCAS_PERSONA_SHELL_MAX];
    static char envp_ps1[5 + LUCAS_PERSONA_PS1_MAX];
    snprintf(envp_shell, sizeof envp_shell, "SHELL=%s",
             sess_persona.shell[0] ? sess_persona.shell
                                   : (use_bash ? "/bin/bash" : "/bin/ash"));
    snprintf(envp_ps1, sizeof envp_ps1, "PS1=%s",
             sess_persona.ps1[0] ? sess_persona.ps1 : "\\h:\\w\\$ ");
    static const char *ssh_envp[8];
    ssh_envp[0] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    ssh_envp[1] = "HOME=/root";
    ssh_envp[2] = "USER=root";
    ssh_envp[3] = "LOGNAME=root";
    ssh_envp[4] = envp_shell;
    ssh_envp[5] = envp_ps1;
    ssh_envp[6] = "TERM=xterm-256color";
    ssh_envp[7] = NULL;

    /* EL PERFIL GLOBAL DEL VFS ES EL DE LA PERSONA · estaba
     * `want_debian ? DEBIAN : ALPINE`, asi que una sesion Fedora dejaba el
     * perfil global en ALPINE. */
    vfs_set_profile((lucas_profile_t)persona_profile);
    vfs_set_tier(2);
    sotbox_spawn_set_envp_next(ssh_envp);
    /* PLEDGE · this is the attacker-facing spawn, and the only one that is
     * pledged.  See PLEDGE_T_HONEY_SESSION in include/lucas/pledge.h for why
     * the deny-list is one bit and what evidence widening it needs. */
    if (sotbox_spawn_into(S, elf, sz, argv, 2,
                          PLEDGE_T_HONEY_SESSION, false) != 0) {
        printf("[orch] ssh-shell: spawn failed\n");
        return;
    }
    /* ABI v2 · procd · announce the SSH shell so it owns a procd slot (the
     * spawn-into path doesn't do the shadow-announce that the SPAWN-IPC path
     * does).  The slot is needed so the post-spawn OP_SET_SESSION below has a
     * target · without it the attacker's shell wouldn't appear named/sessioned
     * in their own `ps`.  comm = the shell basename (bash/busybox). */
    {
        extern int orch_procd_spawn(uint64_t, uint32_t, int, const char *const argv[],
                                    proc_tier_t, uint64_t, uint32_t, const char *,
                                    uint32_t *, uint32_t *);
        uint32_t sh_slot = 0, sh_pid = 0;
        const char *sh_comm = use_bash ? "bash" : "busybox";
        int sp_rc = orch_procd_spawn(0, 0, (use_bash ? 2 : 3), argv,
                                     PROC_TIER_2,
                                     /* the mask the gate is enforcing, not the request */
                                     S->pledge, 0, sh_comm,
                                     &sh_slot, &sh_pid);
        if (sp_rc >= 0) S->procd_slot = sh_slot;
        printf("[orch] ssh-shell: procd announce slot=%u pid=%u comm=%s rc=%d\n",
               sh_slot, sh_pid, sh_comm, sp_rc);
    }
    /* R9 · re-source busybox stdin/stdout to the SSH rings BEFORE the box runs
     * (so its first read(fd0) already sees SSH_RING · no UART race). */
    S->console_interactive = 1;
    S->console_src         = LUCAS_CONSOLE_SRC_SSH_RING;
    /* exec-mode (`ssh host 'cmd'`) has no PTY → its stdout is a pipe: emit raw LF, not
     * CRLF, exactly like a real sshd (set per spawn, so an interactive shell keeps ONLCR). */
    S->no_onlcr            = (g_ssh_exec_len[slot] > 0) ? 1 : 0;
    /* apk-fs T6 · set the SHELL_IN read cursor to the ring position snapshotted
     * at SHELL_START receipt time (g_ssh_shell_pending_ring_rd[slot]), NOT ring->w now.
     *
     * Why not ring->w now?  SSH guarantees that CHANNEL_DATA (attacker keystrokes)
     * only arrives AFTER the shell request that triggers SHELL_START, so the
     * snapshot taken at SHELL_START is always ≤ the position of the first real
     * keystroke.  If we sample ring->w here at spawn time instead, we skip over
     * any CHANNEL_DATA that arrived between SHELL_START and bash's spawn (e.g. a
     * scripted attacker that types commands right after auth).
     *
     * Why not 0?  The ring is never cleared; resetting to 0 causes the new session
     * to re-read the previous session's stale bytes from the beginning of the ring.
     * The SHELL_START snapshot is always ≥ the end of the previous session's bytes,
     * so it cleanly separates session N's data from session N+1's data. */
    *lucas_shell_in_rd_slot((unsigned)slot) = g_ssh_shell_pending_ring_rd[slot];
    lucas_shell_in_publish((unsigned)slot);
    /* Phase C · key the per-session COW-lite overlay to this SSH connection.
     * conn_id is non-zero for a live SSH shell, so a Tier-2 `:w` of a canary
     * file reads back the attacker's own edit within the session while the base
     * stays pristine; reaped on disconnect (C4).  Inherited by the vim child via
     * sotbox_fork's `*child = *parent`. */
    S->cow_session         = conn_id;
    /* M3 · per-session persona context · stamp this SSH session's persona identity
     * (the canonical Alpine today) into the per-session table keyed by conn_id.
     * truth-core renders the operator view (sotctl sessions) from this record, and
     * uname's nodename resolves from it — the g_profile→per-session seam.  Reaped
     * on disconnect alongside the COW/sotfs uppers. */
    {
        extern int  lucas_persona_session_set(uint32_t, const lucas_persona_t *);
        int p_rc = lucas_persona_session_set(conn_id, &sess_persona);
        printf("[orch] ssh-shell: persona_ctx set sess=%u persona=%s host=%s profile=%u rc=%d\n",
               conn_id, sess_persona.name, sess_persona.host,
               sess_persona.profile, p_rc);
    }
    /* ABI v2 · procd · push the now-known cow_session + the shell's comm into
     * the procd proc_t so the attacker's own `ps` (via truth_list_processes)
     * shows their session's real, named shell.  procd_slot==0 (announce
     * skipped) makes this a no-op.  comm = the interactive shell basename. */
    {
        extern int orch_procd_set_session(uint32_t, uint32_t, const char *);
        const char *shell_comm = use_bash ? "bash" : "busybox";
        int ss_rc = orch_procd_set_session(S->procd_slot,
                                           conn_id, shell_comm);
        printf("[orch] ssh-shell: procd set_session slot=%u sess=%u comm=%s rc=%d\n",
               S->procd_slot, conn_id, shell_comm, ss_rc);
    }
    /* B5 · open the TUI at the client's real terminal size: the pty-req WINCH
     * arrived before this spawn and stashed cols/rows. Fall back to 80x24 if
     * the client sent no pty size (so a non-80x24 client sees vim full-size,
     * not a honeypot-tell 80x24 box). */
    S->ws.ws_col = g_ssh_shell_pending_cols[slot] ? g_ssh_shell_pending_cols[slot] : 80;
    S->ws.ws_row = g_ssh_shell_pending_rows[slot] ? g_ssh_shell_pending_rows[slot] : 24;
    printf("[tty] initial winsize cols=%u rows=%u\n",
           S->ws.ws_col, S->ws.ws_row);
    g_ssh_shell_active = true;
    g_ssh_shell_conn[slot]   = conn_id;
    /* Say what was ACTUALLY spawned.  This line used to read "busybox sh -i"
     * unconditionally, including for `ssh host cmd` sessions that were spawned
     * with sh -c -- so a log of an exec session claimed an interactive shell,
     * and an investigation into why exec sessions failed spent a long time
     * chasing a delivery bug that the label had invented.  It also used to say
     * «Alpine musl bash» whenever bash ran at all, which is false for the
     * Debian/Fedora/openSUSE personas (all glibc) — the operator read "Alpine"
     * while the box served another distro. */
    printf("[orch] ssh-shell: %s %s Tier-2 over SSH conn=%u · entering fault loop\n",
           use_bash ? "glibc bash" : "busybox ash",
           (g_ssh_exec_len[slot] > 0) ? "-c <exec>" : "-i", conn_id);

    S->ssh_ring_slot = (uint8_t)slot;
    printf("[orch] ssh-shell: slot=%d conn=%u spawned (%d slot(s) free)\n",
           slot, conn_id, orch_ssh_slots_free());
}

/* Per-session teardown · called from orch_fault_loop the moment THIS box exits,
 * not after the loop returns.  With one session those were the same instant;
 * with several they are not, and everything below is keyed to one conn_id. */
void orch_ssh_shell_on_exit(lucas_state_t *st)
{
    if (!st || st->console_src != LUCAS_CONSOLE_SRC_SSH_RING) return;
    int slot = (int)st->ssh_ring_slot;
    if (slot < 0 || (unsigned)slot >= BYTEPIPE_SHELL_SLOTS) return;
    if (st != &g_ssh_shell_st[slot]) return;   /* a forked child, not the session box */
    uint16_t conn_id = g_ssh_shell_conn[slot];
    if (conn_id == 0) return;
    lucas_state_t *S = st;

    /* NOT sotbox_reset_primary() and NOT g_ssh_shell_active=false here: with
     * several sessions live this runs while the others are still serving.  The
     * primary reset moved to orch_ssh_shell_run (after the dispatcher drains),
     * and the active flag clears below only once every slot is free. */
    /* C4 · the per-session COW overlay is session-lifetime: free this
     * attacker's file edits so the next session (and the operator) sees the
     * pristine base, not a prior attacker's writes. */
    extern void lucas_cow_reap(uint32_t session);
    lucas_cow_reap(conn_id);
    /* …y lo que se le contesto: sin nadie que lo haya oido no obliga, y el numero se
     * reusa (testimony.h). */
    extern void testimony_forget(uint32_t who);
    testimony_forget(conn_id);
    /* apk-fs Phase 1 · the sotfs-backed per-session upper is session-lifetime
     * too: free this session's installed files (graph + disk blocks) so the
     * base stays pristine for the operator and the next attacker. No-op until
     * Phase 2 wires create-site tagging. */
    extern void lucas_sotfs_session_reap(uint32_t session);
    lucas_sotfs_session_reap(conn_id);
    /* M3 · …and this session's persona context (session-lifetime: the next
     * attacker on a reused conn_id is stamped fresh at spawn). */
    extern void lucas_persona_session_clear(uint32_t session);
    lucas_persona_session_clear(conn_id);
    /* …and the per-session symlinks the attacker created in /tmp (same
     * session-lifetime contract as the COW overlay). */
    extern void lucas_symlink_reap(uint32_t session);
    lucas_symlink_reap(conn_id);
    /* B5 · reset the stashed pty-req size so a stale size from this session does
     * not leak into the next attacker's shell (they re-send their own pty-req). */
    g_ssh_shell_pending_cols[slot] = g_ssh_shell_pending_rows[slot] = 0;
    /* R4 · busybox exited → tell net-synth to CHANNEL_EOF+CLOSE this conn. The
     * shell's real exit code rides the frame so net-synth sends a CHANNEL_REQUEST
     * exit-status (`bash -c cmd` exits with the command's status) — without it
     * `ssh host cmd` reports 255 (a recon tell · t3-shell-recon-divergence.md). */
    /* Lo que quedo acumulado en el coalescing de SHELL_OUT sale ANTES del
     * SHELL_EOF: si no, la ultima linea del atacante se perderia detras del
     * CHANNEL_CLOSE. */
    { extern void lucas_shell_out_flush(int); extern int g_so_why;
      extern uint32_t g_so_fl[][5], g_so_fl1[][5];
      g_so_why = 4; lucas_shell_out_flush(slot);
      printf("[orch] eco-flush slot=%d · full=%u/%u park=%u/%u focus=%u/%u"
             " fin=%u/%u (n/de-1-byte)\n", slot,
             g_so_fl[slot][0], g_so_fl1[slot][0], g_so_fl[slot][1], g_so_fl1[slot][1],
             g_so_fl[slot][2], g_so_fl1[slot][2],
             g_so_fl[slot][4], g_so_fl1[slot][4]); }
    bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
    int32_t shell_exit = (int32_t)S->exit_code;
    bytepipe_push_frame(in_c2p, conn_id, BYTEPIPE_PORT_SHELL_EOF,
                        (const uint8_t *)&shell_exit, sizeof shell_exit);
    g_ssh_shell_conn[slot] = 0;
    /* Report the slot count on RELEASE as well as on spawn.  Only the spawn side
     * printed it, so a log could show four sessions starting and say nothing
     * about whether the capacity ever came back -- which is exactly the
     * question when asking what a fifth visitor meets. */
    printf("[orch] ssh-shell: busybox exited · SHELL_EOF → conn=%u exit=%d (%d slot(s) free)\n",
           conn_id, shell_exit, orch_ssh_slots_free());
    if (orch_ssh_slots_free() == (int)BYTEPIPE_SHELL_SLOTS) g_ssh_shell_active = false;
}

/* The first session of a batch: spawn it, then run the dispatcher until every
 * live sotbox has exited.  Sessions that arrive while this is running are
 * spawned INTO this loop by the hoist in orch_fault_loop. */
void orch_ssh_shell_run(uint16_t conn_id)
{
    int slot = orch_ssh_slot_alloc();
    if (slot < 0) {
        printf("[orch] ssh-shell: no free session slot for conn=%u · dropped\n", conn_id);
        return;
    }
    orch_ssh_shell_spawn(conn_id, slot);
    orch_fault_loop(orch_get_fault_ep());   /* services ALL live boxes, incl. later sessions */
    sotbox_reset_primary();
}

/* SSH canary shell (Phase B) · R4 · attacker disconnected (net-synth pushed
 * SHELL_KILL on in_p2c).  Suspend the live SSH-shell busybox + tear down its
 * slot so its nested orch_fault_loop returns (alive_count→0).  Mirrors the
 * antidos doom-reap teardown. */
static void orch_ssh_shell_kill(uint16_t conn_id)
{
    /* Reap only the session that owns this conn.  With several sessions live,
     * "the shell" is no longer unambiguous, so the slot lookup replaces the old
     * single-conn compare. */
    int sl = orch_ssh_slot_of_conn(conn_id);
    if (sl < 0) return;                                  /* not one of ours */
    lucas_state_t *st = &g_ssh_shell_st[sl];
    printf("[orch] ssh-shell: SHELL_KILL · reaping (conn=%u session-slot=%d box-slot=%d)\n",
           conn_id, sl, st->slot_index);
    if (st->client_tcb != 0) gt_suspend(st->client_tcb);
    sotbox_drop_waiting_reply_cap(st);
    int slot = st->slot_index;
    /* Same teardown the clean-exit path takes, so abrupt kill and normal exit
     * stay on ONE path: the dispatcher's hook calls orch_ssh_shell_on_exit when
     * it destroys a box, and that is where every session-lifetime reap lives
     * (COW overlay, sotfs upper, persona, /tmp symlinks).  Add new ones there. */
    orch_ssh_shell_on_exit(st);
    sotbox_destroy(slot);
    sotbox_free_slot(slot);
    sotbox_fork_release_storage(st);
}

/* P4b · periodic stability heartbeat. free_arenas (wholesale-reclaim metric — must
 * return to MAX each reap → no arena leak); live_sotbox (must return to baseline);
 * root_pages (cumulative ROOT-vka bookkeeping pages — the leak slope). printf ALONE
 * on the line (serial_putc interleave gotcha).
 * NOTE: tsc=%llu field DROPPED — sottrace_rdtsc() is static-inline-private to
 * src/sottrace/trace.c (not declared in <sottrace/trace.h>), so unreachable here
 * (plan Step 3 fallback). */
#define STATS_EVERY 25u
static uint32_t g_soak_spawn_count = 0;
/* Non-static so the reap path (sotbox_destroy) can drive the same [stats]
 * heartbeat: the soak loop is not the only workload that churns boxes, and a
 * pure-SSH-recon run never advances g_soak_spawn_count. */
void orch_emit_stats(uint32_t iter)
{
    extern int sotbox_arena_pool_count_free(void);
    extern int sotbox_alive_count(void);
    printf("[stats] iter=%u free_arenas=%d/%d live_sotbox=%d root_pages=%ld\n",
           iter, sotbox_arena_pool_count_free(), (int)SOTBOX_MAX_SLOTS,
           sotbox_alive_count(), orch_root_pages_total());
}

/* IRQ-driven virtio-net RX · caps delegated by root (0 = busy-poll fallback). */
static sot_cap_t           g_vnet_irq_ntf     = 0;   /* Notification the kernel Signals on RX IRQ */
static sot_cap_t           g_vnet_irq_handler = 0;   /* IRQHandler · Ack to re-arm the level IRQ */
static uint64_t            g_vnet_irq_count   = 0;   /* diagnostics · IRQs observed */
static sot_cap_t           g_lwip_irq_ntf     = 0;   /* 2nd NIC (lwIP egress) RX Notification */
static sot_cap_t           g_lwip_irq_handler = 0;   /* 2nd NIC IRQHandler · Ack to re-arm */
static sot_cap_t           g_lwip_pit_handler = 0;   /* PIT tick IRQHandler · same ntf, periodic wake */
/* BOOTSTRAP arrives in two messages because the struct is larger than one · the
 * tail lands here first and the head's handler overlays it (proto.h explains
 * what the silent truncation cost before this existed). */
static sot_word_t g_bs_tail[ORCH_BS_TAIL_WORDS + 1];
static size_t    g_bs_tail_off, g_bs_tail_n;

/* IRQ-driven virtio-net RX · expose the IRQ caps to the lucas net handlers
 * (lucas_tcp_recv blocks on the Notification + Acks the IRQHandler instead of
 * busy-polling for inbound).  Return 0 when root didn't wire the IRQ → callers
 * fall back to the legacy busy-poll spin. */
sot_cap_t orch_vnet_irq_ntf(void)     { return g_vnet_irq_ntf; }
sot_cap_t orch_vnet_irq_handler(void) { return g_vnet_irq_handler; }

/* 2nd virtio-net (lwIP egress) IRQ caps · the egress pump (lwip_egress.c) blocks
 * on the Notification + Acks the IRQHandler instead of busy-polling.  0 = root
 * didn't wire it → busy-poll fallback. */
sot_cap_t orch_lwip_irq_ntf(void)     { return g_lwip_irq_ntf; }
sot_cap_t orch_lwip_irq_handler(void) { return g_lwip_irq_handler; }
sot_cap_t orch_lwip_pit_handler(void) { return g_lwip_pit_handler; }

/* orch's RO view of procd's 1 MiB SHM · drives the event-ring drain (real
 * procd events → anomaly-log) and the boot-time WAL snapshot of procd's
 * authoritative proc table (sotfs/replay_procd.c reads this).
 *
 * DELIBERATELY DISTINCT from procd_client.c's g_procd_shm_base, which gates
 * the LATENCY-CRITICAL lucas/fork hot-path readers (synth-fork detection;
 * the lucas_procd_view_* readers over it were removed, they could only fail).  That global stays 0 by design: pointing it at the
 * live table puts an unbounded-seqlock-spin + 256-slot scan on every syscall
 * lookup and slows the demo ~3×.  Making the hot-path readers consume the live
 * table is a separate future arc (findings doc §5 · "do NOT re-route the
 * latency-critical wait4 quick-path"). */
void *g_procd_shm_ro = NULL;

/* sotNet -3--1 · byte channel.  g_bytepipe_ready is set from
 * bs.bytepipe_ready at BOOTSTRAP.  orch is the PRODUCER of c2p (it pushes the
 * bytes a redirected sendto carried) and the CONSUMER of p2c (it drains the
 * responder's reply).  g_p2c_rd is orch's private read cursor into p2c. */
static int      g_bytepipe_ready = 0;
static uint32_t g_p2c_rd         = 0;
/* N2-T · inbound framed transport · orch is the in_c2p producer + in_p2c consumer. */
static int      g_bytepipe2_ready = 0;
static uint32_t g_in_p2c_rd       = 0;   /* orch is the in_p2c consumer */
/* g_bytepipe3_ready is defined earlier (above orch_ssh_shell_run, which uses it). */

/* Accessor for lucas/sotnet (separate translation units) · mirrors
 * orch_get_synth_event_ep. */
int orch_bytepipe_ready(void) { return g_bytepipe_ready; }

/* L12-beta · Wayland compositor route.  The cap itself stays in orch's CSpace;
 * LUCAS only needs readiness for connect(AF_UNIX, wayland-0) in this cut. */
static sot_cap_t g_wayland_listen_ep = 0;
int orch_wayland_ready(void) { return g_wayland_listen_ep != 0; }
sot_cap_t orch_wayland_listen_ep(void) { return g_wayland_listen_ep; }
static sot_cap_t g_wayland_ctl_ep = 0;
sot_cap_t orch_wayland_ctl_ep(void) { return g_wayland_ctl_ep; }

#define BADGE_ANOMALY_ORCH_CALLBACK 0xA005   /* mirrors root/main.c:42 */

/* §5e · the principals that hold a cap to orch's main listen endpoint, and the
 * ops each may ask for. Derived from every mint of the endpoint in root/main.c
 * plus the send sites in each process -- and cross-checked against a measured
 * boot, which is what the PRINCIPAL-OBS line in the dispatcher exists for.
 *
 * root keeps everything: it is the process that hands out every other cap here,
 * so constraining it at this endpoint would constrain nothing real. Its badge is
 * 0 because it holds the unbadged ORIGINAL -- and that is now unambiguous, which
 * it was not while three other processes also held unbadged copies. */
static int orch_principal_may(sot_word_t badge, sot_word_t op)
{
    switch (badge) {
    case BADGE_PRINCIPAL_ROOT:           /* root · hands out every other cap here */
        return 1;
    case BADGE_ANOMALY_ORCH_CALLBACK:    /* anomaly.c:55 · its only send site */
        return op == SOTFS_OP_WAL_LOG;
    case BADGE_SYNTH_RESPONSE_TO_ORCH:   /* five send sites in src/net-synth */
        return op == ORCH_OP_SYNTH_RESPONSE || op == ORCH_OP_ENTROPY_REQUEST;
    case BADGE_PRINCIPAL_PROCD:          /* procd/main.c:80 */
        return op == SOTFS_OP_WAL_LOG;
    case BADGE_PRINCIPAL_SOTINIT:        /* sotinit/audit_ipc.c */
    case BADGE_PRINCIPAL_SOTCRON:        /* sotcron/audit_ipc.c */
        return op == ORCH_OP_AUDIT_APPEND;
    default:
        return 0;
    }
}

static const char *orch_principal_name(sot_word_t badge)
{
    switch (badge) {
    case BADGE_PRINCIPAL_ROOT:         return "root";
    case 0:                            return "UNBADGED";
    case BADGE_ANOMALY_ORCH_CALLBACK:  return "anomaly";
    case BADGE_SYNTH_RESPONSE_TO_ORCH: return "net-synth";
    case BADGE_PRINCIPAL_PROCD:        return "procd";
    case BADGE_PRINCIPAL_SOTINIT:      return "sotinit";
    case BADGE_PRINCIPAL_SOTCRON:      return "sotcron";
    default:                           return "UNKNOWN";
    }
}

/* L13-A1 · compositor page-directory (PML4) cap minted by root into orch's
 * CSpace.  Used by L13-A2 orch_shm_pool to call sotutils_map_page and
 * install shared SHM frames into the compositor vspace.  0 = absent. */


/* L14a-A1 · shadow compositor listen EP minted by root into orch's CSpace.
 * Used by L14a routing logic to forward flagged-hostile clients to the shadow
 * instead of the honest compositor.  0 = absent · L14a deception disabled. */
static sot_cap_t g_wayland_canary_ep = 0;
sot_cap_t orch_wayland_canary_ep(void) { return g_wayland_canary_ep; }

/* sotNet -3--1 · drain any reply bytes the responder pushed into p2c and
 * deliver them to the addressed sotbox's recv queue.  Cursor-driven and
 * idempotent: safe to call both opportunistically (every main-loop pass) and
 * on the responder's NBSend wake.  Decoupled from the wake — a dropped doorbell
 * just means the bytes are drained on the next pass (the ring cursor is the
 * source of truth).  MUST run before the blocking sot_Recv (it touches the IPC
 * buffer via the recv-wake path · same ordering rule as orch_procd_events_poll). */
/* N2-T · push one inbound request frame to in_c2p + ring the inbound doorbell.
 * Called from sotnet (tcp_data_on_segment) on the orch thread. No-op until ready. */
/* Returns 1 if the frame was handed over, 0 if the responder is behind.
 *
 * The return value is load-bearing: a caller that consumes a segment this
 * declined has acknowledged bytes it then threw away.  It used to be void. */
int orch_inbound_push(uint16_t conn_id, uint16_t local_port,
                      const uint8_t *data, uint32_t len)
{
    /* NOT READY is not REFUSED.  There is no consumer yet and never will be one
     * for this byte, so report it consumed -- the behaviour before any of this.
     * Conflating the two wedged every connection that arrived during boot: the
     * caller read 0 as "retransmit" and the peer resent forever into a ring
     * that did not exist. */
    if (!g_bytepipe2_ready) return 1;

    bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
    bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;

    /* Room, measured from the cursor net-synth publishes in the ring IT owns.
     * It cannot publish into in_c2p -- that is mapped read-only on its side,
     * deliberately -- so the answer travels back through in_p2c, which orch
     * maps read-only and can read. */
    if (BYTEPIPE_FRAME_HDR_SZ + len > bytepipe_room_via(in_c2p, in_p2c)) {
        __atomic_fetch_add(&in_c2p->refused, 1u, __ATOMIC_RELAXED);
        static unsigned long s_drops;
        if (++s_drops <= 5 || (s_drops & 0x3FFUL) == 0)
            printf("[orch] inbound BACKPRESSURE conn=%u port=%u len=%u · responder "
                   "behind (#%lu · peer lost_events=%u)\n",
                   conn_id, local_port, len, s_drops,
                   (unsigned)in_p2c->lost_events);
        return 0;
    }
    if (bytepipe_push_frame(in_c2p, conn_id, local_port, data, len) == 0) return 0;
    /* Say what the ring is doing, positively and periodically.  The
     * backpressure line above only fires when something is declined, so a
     * healthy run would print nothing -- and "nothing" cannot be told apart
     * from "the counters are not wired", which is the exact confusion this
     * whole change exists to end.  backpressure=OFF means net-synth has not
     * published a cursor and the ring is still lossy. */
    {
        static unsigned long s_pushes;
        if ((++s_pushes & 0x1FFUL) == 0)
            printf("[orch] in_c2p health: %lu frames · refused=%u · peer lost=%u/%uB "
                   "· backpressure=%s\n",
                   s_pushes, (unsigned)in_c2p->refused,
                   (unsigned)in_p2c->lost_events, (unsigned)in_p2c->lost_bytes,
                   in_p2c->r_pub_live == BYTEPIPE_CONSUMER_LIVE ? "on" : "OFF");
    }

    extern sot_cap_t orch_get_synth_event_ep(void);
    sot_cap_t ep = orch_get_synth_event_ep();
    if (ep != 0) {
        sot_msg_t m;
        sot_msg_init(&m, ORCH_OP_SYNTH_INBOUND);
        sot_msg_nbsend(ep, &m);
    }
    return 1;
}

/* Strong override of the sotnet weak hook · a TCP connection died, tell the
 * responder so it can free everything it keys on that conn_id.
 *
 * Here rather than next to tcp_conn_protected for two reasons: g_bytepipe2_ready
 * is declared just above, and reusing orch_inbound_push gets the readiness
 * check, the room measurement against net-synth's published cursor, the
 * backpressure counter and the doorbell for free.
 *
 * The failure branch is not decorative. If in_c2p has no room the notification
 * is LOST and that slot goes back to being freed only by the eviction ladder --
 * the behaviour this whole change exists to remove. Counted and printed, so a
 * pool that starts evicting again has a number to look at instead of a mystery. */
void tcp_conn_closed_notify(uint16_t conn_id)
{
    if (conn_id == 0) return;
    /* jobctl.c · hangup del terminal: las cajas de la sesion reciben SIGHUP (como en Linux al caerse
     * el ssh).  Antes seguian vivas -- un `find /` colgado, su shell esperandolo -- y agotaban las
     * ranuras; el tercer visitante encontraba "spawn failed" (medido).  Solo si la conexion ERA una
     * sesion con shell: un conn_id que nunca tuvo shell no tiene cajas con ese cow_session. */
    { extern void lucas_session_hangup(uint32_t); lucas_session_hangup((uint32_t)conn_id); }
    if (!orch_inbound_push(conn_id, BYTEPIPE_PORT_CONN_CLOSED, (const uint8_t *)0, 0)) {
        static unsigned long s_lost;
        ++s_lost;
        printf("[orch] conn=%u CLOSED not delivered · in_c2p full (#%lu) · its SSH "
               "slot stays held until the ladder evicts it\n",
               (unsigned)conn_id, s_lost);
    }
}

static void orch_bytepipe_drain_p2c(void)
{
    if (!g_bytepipe_ready) return;
    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
    if (__atomic_load_n(&p2c->w, __ATOMIC_ACQUIRE) == g_p2c_rd) return;  /* nothing new */

    /* Peek the reply's routing without advancing the cursor (the pull below or
     * the recvfrom stream advances it). */
    uint32_t pid = p2c->meta_pid;

    /* -3--2b · STREAM mode: a real Tier-2 sotbox owns its p2c stream.
     *  - parked on recvfrom → wake it; the wake drains p2c (recvfrom_deliver).
     *  - running (not parked) → leave the bytes; its next recvfrom drains them.
     * Either way orch does NOT consume here (single consumer · shared cursor). */
    extern int lucas_recv_waiter_present(uint32_t pid);
    extern int lucas_recv_wake_waiter(uint32_t pid);
    if (pid != 99u) {
        if (lucas_recv_waiter_present(pid)) lucas_recv_wake_waiter(pid);
        return;
    }

    /* -3--1 · synthetic boot probe (pid=99 · no real recv consumer) ·
     * drain to the pending_recv queue (preserves the SOTNET·bytepipe gate). */
    uint8_t  body[SOTNET_RECV_BODY_MAX];
    uint32_t got = bytepipe_pull(p2c, &g_p2c_rd, body, sizeof(body));
    if (got == 0) return;
    uint32_t ip_be   = p2c->meta_src_ip;
    uint16_t port_be = (uint16_t)p2c->meta_src_port;
    uint8_t  src_ip[4] = {
        (uint8_t)(ip_be & 0xFF),  (uint8_t)((ip_be >> 8)  & 0xFF),
        (uint8_t)((ip_be >> 16) & 0xFF), (uint8_t)((ip_be >> 24) & 0xFF),
    };
    printf("[orch] bytepipe p2c rx %u bytes · pid=%u (probe→queue)\n", got, pid);
    sotnet_recv_enqueue(pid, src_ip, port_be, body, (size_t)got);
}

/* N2-T · drain inbound reply frames from in_p2c and send each back to its
 * connection by conn_id. orch is the in_p2c consumer (poll-driven, no doorbell). */
static void orch_bytepipe_drain_in_p2c(void)
{
    if (!g_bytepipe2_ready) return;
    bytepipe_ring_t *in_p2c = (bytepipe_ring_t *)BYTEPIPE_IN_P2C_VADDR;
    bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
    /* Publish how far we have READ in_p2c, into the ring we OWN.
     *
     * net-synth cannot see this cursor any other way: in_p2c is its own ring and
     * it maps in_c2p read-only, so the answer has to travel on the ring orch
     * writes. That is exactly what bytepipe_room_via was built for -- it has had
     * one caller since it was written, and this is the second.
     *
     * Published BEFORE the drain and again after, so a producer that samples
     * mid-loop sees a cursor that is behind rather than ahead. Behind is safe:
     * it under-reports room and costs a retry. Ahead would let it overwrite
     * bytes we have not read.
     *
     * A REVERTED ATTEMPT GOT THIS WRONG BY ONE RING (36f94de, undoing 1acdedd):
     * it stored the cursor into SHELL_OUT, which the other side maps read-only,
     * and starved net-synth on the first byte of bash output. The rule that
     * avoids repeating it: publish into the ring YOU produce into, never the one
     * you read. */
    bytepipe_publish_peer_rd(in_c2p, g_in_p2c_rd);
    if (__atomic_load_n(&in_p2c->w, __ATOMIC_ACQUIRE) == g_in_p2c_rd) return;
    bytepipe_frame_hdr_t fh;
    static uint8_t rbuf[BYTEPIPE_DATA_BYTES];
    while (bytepipe_pull_frame(in_p2c, &g_in_p2c_rd, &fh, rbuf, sizeof rbuf)) {
        /* SSH canary shell (Phase B) · in-band control markers (R1/R4) · these
         * are NOT wire data — never tcp_send them. */
        if (fh.local_port == BYTEPIPE_PORT_SHELL_START) {
            if (!g_bytepipe3_ready) continue;
            /* Concurrent honey sessions · net-synth OWNS the slot assignment and
             * sends it as the first payload byte; orch obeys.  One allocator, not
             * two: both sides need the same answer to agree on which ring pair
             * carries this session, and "each picks the lowest free slot" would
             * be two allocators that only happen to agree. */
            if (fh.len < 1) continue;                 /* malformed START */
            int slot = (int)rbuf[0];
            if (slot < 0 || (unsigned)slot >= BYTEPIPE_SHELL_SLOTS) continue;
            if (g_ssh_shell_conn[slot] != 0 || g_ssh_shell_pending[slot] != 0) {
                bytepipe_ring_t *in_c2p = (bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR;
                int32_t busy_exit = 0;
                bytepipe_push_frame(in_c2p, fh.conn_id, BYTEPIPE_PORT_SHELL_EOF,
                                    (const uint8_t *)&busy_exit, sizeof busy_exit);
                printf("[orch] ssh-shell: conn=%u refused · slot=%d already in use · SHELL_EOF\n",
                       fh.conn_id, slot);
                continue;
            }
            /* R1 · stash + continue · the dispatcher hoists the spawn OUT of this
             * drain (re-entering orch_fault_loop here would corrupt g_in_p2c_rd). */
            g_ssh_shell_pending[slot] = fh.conn_id;
            /* exec-mode · payload AFTER the slot byte is the command line; empty
             * → interactive shell. */
            {
                uint32_t cl = fh.len - 1;
                /* Only on the anomaly: a printf here costs one syscall per
                 * character and closes the very race being hunted. */
                if (cl == 0)
                    printf("[orch] STASH-EMPTY slot=%d conn=%u fh.len=%u\n",
                           slot, (unsigned)fh.conn_id, (unsigned)fh.len);
                if (cl > 0 && cl < sizeof g_ssh_exec_cmd[slot]) {
                    memcpy(g_ssh_exec_cmd[slot], rbuf + 1, cl);
                    g_ssh_exec_cmd[slot][cl] = '\0';
                    g_ssh_exec_len[slot] = (uint16_t)cl;
                } else {
                    g_ssh_exec_len[slot] = 0;
                }
            }
            /* Sesion nueva en esta ranura: su tty arranca limpio (ni el termios
             * ni el grupo en primer plano de la sesion anterior). */
            { extern void lucas_tty_reset(int ti); lucas_tty_reset(1 + slot); }
            /* apk-fs T6 · snapshot THIS slot's SHELL_IN write position now, before
             * any CHANNEL_DATA for the new session is pushed. */
            {
                bytepipe_ring_t *in_shell =
                    (bytepipe_ring_t *)BYTEPIPE_SHELL_IN_VADDR_N(slot);
                g_ssh_shell_pending_ring_rd[slot] =
                    __atomic_load_n(&in_shell->session_start, __ATOMIC_ACQUIRE);
            }
            continue;
        }
        if (fh.local_port == BYTEPIPE_PORT_SHELL_KILL) {
            orch_ssh_shell_kill(fh.conn_id);         /* R4 · attacker gone · reap busybox */
            continue;
        }
        if (fh.local_port == BYTEPIPE_PORT_SSH_CLIENT) {
            /* la huella del cliente SSH (net-synth) → SG_EV_SSH_CLIENT · la entrada del clasificador humano/agente que no es de tiempo */
            if (fh.len >= 80) trace_emit_ssh_client(fh.conn_id, rbuf, fh.len);
            continue;
        }
        if (fh.local_port == BYTEPIPE_PORT_SHELL_WINCH) {
            /* TUI · pty resize · payload = 4 bytes big-endian: u16 cols, u16 rows.
             * Update the session winsize and raise SIGWINCH so a parked read(fd0)
             * returns -EINTR and the editor redraws.  Resolved per session: the
             * pty-req WINCH lands BEFORE the shell request, so this conn may still
             * be in the pending stash rather than serving. */
            if (fh.len >= 4) {
                uint16_t cols = (uint16_t)(((uint16_t)rbuf[0] << 8) | rbuf[1]);
                uint16_t rows = (uint16_t)(((uint16_t)rbuf[2] << 8) | rbuf[3]);
                int ws = orch_ssh_slot_for(fh.conn_id);
                if (cols && rows && ws >= 0) {
                    /* B5 · always stash the latest size so the spawn can open at
                     * the client's real size — 80x24 on a non-80x24 client is a tell. */
                    g_ssh_shell_pending_cols[ws] = cols;
                    g_ssh_shell_pending_rows[ws] = rows;
                    if (g_ssh_shell_conn[ws] != 0) {   /* live resize while the TUI runs */
                        printf("[tty] winch conn=%u slot=%d cols=%u rows=%u\n",
                               fh.conn_id, ws, cols, rows);
                        extern int lucas_console_winch_foreground(uint32_t session,
                                                                  uint16_t cols, uint16_t rows);
                        /* F1 · deliver to the session's FOREGROUND reader (the forked
                         * vim/nano child if any, else busybox), keyed on the conn_id
                         * that all that session's boxes carry as cow_session. */
                        lucas_console_winch_foreground(g_ssh_shell_conn[ws], cols, rows);
                    }
                }
            }
            continue;
        }
        if (fh.local_port == BYTEPIPE_PORT_CONN_CLOSE) {
            /* net-synth's SSH slot pool has no room for this conn.  It owns the
             * pool; orch owns the sockets; so the decision arrives here as a
             * request to close.
             *
             * Without this, every "no" the pool says ends in silence: the peer
             * keeps an accepted socket that will never be written to again.
             * That was the whole of the stall hunt — an eviction reset the
             * victim's crypto state and the server then re-greeted inside what
             * the peer believed was a cipher stream ("Bad packet length
             * 1397966893" == "SSH-"), while a refusal simply never answered.
             * Both are states no real sshd produces: it closes the newcomer at
             * MaxStartups and closes the stalled handshake at LoginGraceTime.
             *
             * sotnet_tcp_close does an ORDERLY FIN, not a reset, which is what
             * both of those look like on the wire. */
            struct tcp_conn *dead = tcp_conn_by_id(fh.conn_id);
            if (dead) {
                printf("[orch] ssh pool CLOSE · conn=%u → FIN\n", (unsigned)fh.conn_id);
                sotnet_tcp_close(dead);
            }
            continue;
        }
        /* Reserved control-port range (0xFF00-0xFFFF) carries in-band orch<->net-synth
         * signals (SHELL_START/KILL handled above; SHELL_WINCH consumed in a later task),
         * NOT attacker wire data.  Never forward these to the TCP stream — doing so injects
         * bytes into the encrypted SSH/TLS transport and corrupts it.  Skip any unhandled one. */
        if (fh.local_port >= 0xFF00u) continue;
        struct tcp_conn *c = tcp_conn_by_id(fh.conn_id);
        if (!c) {
            /* ESTE DESCARTE ERA MUDO, y es el unico lugar donde una respuesta ya
             * calculada se pierde sin dejar rastro.
             *
             * Aparecio diagnosticando la flakiness del shell sobre SSH (~1 de 6
             * arranques, medido 8 de 10 en una tanda). En las corridas que
             * fallan, net-synth CALCULA el USERAUTH_SUCCESS -- el serial dice
             * "inbound SSH · conn=1 req=148 resp=36 bytes" -- y el cliente no
             * recibe nada: cero `inbound reply` despues del auth, contra 123 en
             * una corrida sana. La respuesta existe y no llega al cable.
             *
             * Con un `continue` pelado no hay forma de saber si paso por aca o
             * si orch nunca llego a mirar la cola. Un contador y una linea la
             * primera vez cuestan nada y convierten una hipotesis en un dato.
             * NO arregla la flakiness: la hace visible. */
            static unsigned drop_n = 0;
            if (drop_n++ == 0)
                printf("[orch] inbound reply DESCARTADA · conn=%u %u bytes · la conn ya no existe"
                       " (primera vez · se cuentan las que sigan)\n",
                       (unsigned)fh.conn_id, (unsigned)fh.len);
            continue;
        }
        /* N2-R · tcp_send_data caps one segment at TCP_TX_BUF_SIZE (256 B), so a
         * reply larger than that (e.g. a >1 KB TLS ServerHello+Cert flight, or a
         * full HTTP body) must go out as several back-to-back segments.  Loop over
         * the frame, advancing by the bytes each call actually consumed. */
        uint32_t sent = 0;
        while (sent < fh.len) {
            int n = tcp_send_data(c, rbuf + sent, (size_t)(fh.len - sent));
            /* 0 = the retransmit window is full of un-ACKed bytes: let the peer's ACKs in
             * (bounded) instead of dropping the rest of the reply. */
            for (int w = 0; n == 0 && w < 2000; ++w) {
                (void)sotnet_poll(); tcp_timer_tick();
                n = tcp_send_data(c, rbuf + sent, (size_t)(fh.len - sent));
            }
            if (n <= 0) break;                       /* conn not sendable · stop */
            sent += (uint32_t)n;
        }
        /* sottrace · record the wire reply bytes as this conn's OUT stream.
         * Fires per in_p2c frame and ACCUMULATES (a multi-frame reply chunks). */
        sottrace_capture_append(fh.conn_id, SOTTRACE_DIR_OUT, rbuf, (uint32_t)sent);
        trace_emit_response_profile(-1, fh.conn_id, fh.local_port, sent);  /* sottrace · response_profile served (slot=-1 → system ring) */
        if (!g_orch_quiet)
        printf("[orch] inbound reply · conn=%u %u/%u bytes → tcp_send_data (segmented)\n",
               fh.conn_id, sent, fh.len);
    }
    /* Republish after draining · this is the edge that actually frees room, and
     * without it net-synth's SHELL_OUT pump would stall for a whole poll pass
     * on a cursor that is a full drain out of date. */
    bytepipe_publish_peer_rd(in_c2p, g_in_p2c_rd);
}

/* SSH canary shell (Phase B) · non-static wrapper so orch_fault_loop's idle
 * branch (fault_loop.c, a separate TU) can drain in_p2c while busybox runs —
 * the encrypted CHANNEL_DATA replies pushed by net-synth must keep flowing
 * during an SSH session.  Mirrors how sotnet_poll is reached from fault_loop.c. */
void orch_bytepipe_drain_in_p2c_pub(void) { orch_bytepipe_drain_in_p2c(); }

/* SSH canary shell (Phase B) · busybox stdout lands in SHELL_OUT (a ring net-
 * synth consumes), but net-synth blocks in sot_Recv between inbound frames.
 * When busybox produces output without a coincident keystroke, net-synth would
 * not wake to pump SHELL_OUT → the wire.  So while an SSH shell is live, kick
 * net-synth (the same fire-and-forget NBSend orch_inbound_push uses) whenever
 * SHELL_OUT's write cursor advances.  net-synth then runs its SHELL_OUT pump
 * (R5/R6) in the SAME main-loop body as the inbound dispatch.  Called from the
 * fault-loop idle branch (fault_loop.c) — a separate TU, hence non-static. */
void orch_ssh_shell_kick_out(void)
{
    if (!g_bytepipe3_ready || !g_ssh_shell_active) return;
    static uint32_t last_w = 0;
    bytepipe_ring_t *so = (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR;
    uint32_t w = __atomic_load_n(&so->w, __ATOMIC_ACQUIRE);
    if (w == last_w) return;                 /* no new busybox output */
    last_w = w;
    extern sot_cap_t orch_get_synth_event_ep(void);
    sot_cap_t ep = orch_get_synth_event_ep();
    if (ep != 0) {
        sot_msg_t m;
        sot_msg_init(&m, ORCH_OP_SYNTH_INBOUND);
        sot_msg_nbsend(ep, &m);
    }
}

/* -3--2b · pull up to `max` bytes from p2c via the SHARED read cursor (the
 * sole p2c consumer for real sotboxes · called from recvfrom_deliver). */
uint32_t orch_bytepipe_p2c_pull(uint8_t *dst, uint32_t max)
{
    if (!g_bytepipe_ready) return 0;
    bytepipe_ring_t *p2c = (bytepipe_ring_t *)BYTEPIPE_P2C_VADDR;
    return bytepipe_pull(p2c, &g_p2c_rd, dst, max);
}

/*  · PR 5 · sotinit listen EP cap in orch's CSpace.  Captured from the
 * BOOTSTRAP message (bs.sotinit_listen_ep_slot) so the ORCH_OP_SPAWN_NATIVE
 * handler can forward the same slot to sotShell as argv[3].  0 if root
 * did not pre-spawn sotinit or the mint failed · sotShell's
 * cmd_systemctl short-circuits with "sotinit EP not available". */
static sot_cap_t           g_sotinit_listen_ep = 0;

/*  · PR 9 · sotcron listen EP cap in orch's CSpace.  Captured from the
 * BOOTSTRAP message (bs.sotcron_listen_ep_slot) so the ORCH_OP_SPAWN_NATIVE
 * handler can forward the same slot to sotShell as argv[4].  0 if root
 * did not pre-spawn sotcron or the mint failed · sotShell's cmd_cron
 * short-circuits with "sotcron EP not available". */
static sot_cap_t           g_sotcron_listen_ep = 0;

/*  · PR 4 · WAL writer gate for orch-internal callers (lucas/handlers_net.c
 * → sotfs_wal_log_sotnet_synth, sotguard_emit → sotfs_wal_log_anomaly_ev).
 * Set to 1 after BOOTSTRAP completes · orch hosts sotos-sotfs as a linked
 * library so the writes are direct calls (no IPC).  This is the LOCAL
 * version of g_wal_attached for orch's address space · procd / anomaly
 * own their own copies that gate their sot_Call into SOTFS_OP_WAL_LOG. */
int g_wal_attached = 0;

int main(int argc, char *argv[]) {
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
    uint64_t _lbl_shell_info = 0, _len_shell_info = 0;
    if (argc < 2) {
        printf("[orch] FATAL · expected argv[1]=listen_ep · got argc=%d\n", argc);
        return 1;
    }
    sot_cap_t listen_ep = (sot_cap_t)atol(argv[1]);
    if (listen_ep == 0) {
        printf("[orch] FATAL · invalid listen EP slot '%s'\n", argv[1]);
        return 1;
    }
    /* A build that injects failures announces it, every boot.  The CMake
     * WARNING is seen once by whoever configured; this is seen by whoever is
     * reading the log six weeks later wondering why the guest keeps failing. */
    if (lucas_fault_matrix_active())
        printf("[fault-inject] *** FAULT MATRIX ACTIVE · this build injects syscall failures · NOT deployable ***\n");
    printf("[orch] alive · listening on EP slot=%lu\n", (unsigned long)listen_ep);

    /* ── LOS HECHOS, ANTES QUE NADA ───────────────────────────────────────
     *
     * Las personas declarativas se cargan y se VALIDAN antes de que ninguna
     * capa pueda proyectar nada.  Una que no cierra consigo misma no entra, y
     * se dice cual y por que: aceptarla y proyectarla igual seria construir la
     * incoherencia en vez de impedirla.
     *
     * Ver persona/persona.h · los hechos no saben quien los presenta. */
    {
        int cargadas = 0;
        for (int i = 0; i < PERSONA_BLOBS_N; ++i) {
            const char *b = persona_blobs[i];
            uint32_t n = 0; while (b[n]) ++n;
            int rc = persona_load(b, n);
            if (rc == 0) ++cargadas;
            else printf("[persona] blob %d RECHAZADO · %s\n", i, persona_load_err(rc));
        }
        const Persona *pa = persona_active();
        printf("[persona] %d cargada(s) · puesta: %s (%s · %s · %d cpu)\n",
               cargadas, pa ? pa->name : "ninguna", pa ? pa->hostname : "-",
               pa ? pa->user : "-", pa ? pa->ncpu : 0);
    }

    /* Anchor the live rdtsc clock once, before any guest can call a clock
     * syscall (kills the 1970 epoch tell · clock+fs-fidelity Phase 1a). */
    if (argc >= 3) {
        /* argv[2] · the sotKernel kernel's PIT-measured TSC rate in MHz, read from
         * extra bootinfo by root (orch has no bootinfo of its own).  Zero means
         * the chunk was absent; lucas_clock_init then tries CPUID. */
        unsigned long tsc_mhz = strtoul(argv[2], 0, 10);
        if (tsc_mhz)
            lucas_clock_set_tsc_hz((uint64_t)tsc_mhz * 1000000ULL,
                                   "sotKernel PIT calibration");
    }
    lucas_clock_init();
    {   /* Say the rate out loud.  It was hardcoded and 16% low for a long
         * time precisely because nothing ever printed it. */
        uint64_t tsc_hz = 0; const char *tsc_src = "?";
        lucas_clock_report(&tsc_hz, &tsc_src);
        printf("[orch] clock: TSC %lu.%03lu GHz via %s\n",
               (unsigned long)(tsc_hz / 1000000000ULL),
               (unsigned long)((tsc_hz / 1000000ULL) % 1000ULL), tsc_src);
    }

    /* P3 · enable the live trace drain for the gate path (so inbound OS events
     * stream before any operator `sottrace on`), and emit an early TSC anchor
     * now that serial/printf works — one of two host per-clock references. */
    g_trace_live = 1;
    sottrace_emit_tsc_anchor();

    /* sotGuard Phase 3 · initialize the policy engine.  The pump runs
     * observation-only verdicts off the recent-events ring; promotion
     * decisions stay inline at the existing trigger sites until Phase 4. */
    sotguard_pump_init();
    {   /* H5 · the bus stamps events with the TSC and the burst rule measures
         * its 1 ms window in TSC ticks (before this, producer counters). */
        uint64_t tsc_hz = 0; const char *tsc_src = "?";
        lucas_clock_report(&tsc_hz, &tsc_src);
        sotguard_set_clock(lucas_clock_now_tsc);
        sotguard_engine_set_ticks_per_ms(tsc_hz / 1000ULL);
    }

    bool bootstrapped = false;
    /* sotGuard Phase 3 · IPC-loop iteration counter.  We pump the policy
     * engine every SG_PUMP_CADENCE iterations to keep cost bounded; the
     * dispatcher itself is O(N=16) so the per-tick cost is negligible. */
    unsigned long sg_pump_iter = 0;
    enum { SG_PUMP_CADENCE = 100 };

    while (1) {
        /* procd PR 4 · drain any pending procd NTF wake-ups BEFORE
         * blocking in sot_Recv.  sot_Poll touches the IPC buffer
         * (the kernel writes a 0-length MessageInfo there) so we must
         * call it before the Recv that follows, otherwise the Recv's
         * MR payload would be observed against a clobbered buffer.
         * Cost: one syscall per loop iter when nothing is pending. */
        orch_procd_events_poll(g_sotinit_listen_ep, g_wal_attached != 0);

        /* sotNet -3--1 · drain any responder reply bytes parked in p2c
         * (before the blocking Recv · same IPC-buffer ordering rule). */
        orch_bytepipe_drain_p2c();
        /* N2-T · drain inbound reply frames (in_p2c) → tcp_send_data by conn_id. */
        orch_bytepipe_drain_in_p2c();
        /* SSH canary shell (Phase B) · R1 · hoist the busybox spawn OUT of the
         * drain (the SHELL_START handler only stashed the conn_id). */
        {
            uint16_t cid = 0;
            if (orch_ssh_pending_take(&cid) >= 0)
                orch_ssh_shell_run(cid);   /* enters the dispatcher */
        }

        sot_word_t badge;
        /* N2-T · honeypot idle-pump: NON-blocking receive so the inbound TCP
         * stack stays live even when no sotbox is running.  (This used to claim
         * the kernel leaves a "label-0 zero-length MessageInfo" on an empty
         * NBRecv and that this was unambiguous. It leaves neither -- see the
         * note below.)  On idle, pump sotnet_poll +
         * tcp_timer_tick (answer inbound SYNs, flush tcp_send_data segments,
         * process the peer's ACKs) and sot_Yield cooperatively (the sotcron
         * busy-poll pattern; no HW timer exists).  sotnet_poll/tcp_timer_tick
         * never touch the IPC buffer, so they cannot clobber a real message's
         * MRs (they only run before the `continue`). */
        /* §5e · TELLING "NOTHING ARRIVED" FROM "A MESSAGE ARRIVED".
         *
         * This read the LABEL and called 0 idle. sotKernel does not clear the label
         * on an empty NBRecv -- doNBRecvFailedTransfer sets ONLY the badge
         * register (kernel/src/kernel/thread.c:300) -- so the label is whatever
         * the last sot_Reply left there. The loop worked by accident: most
         * replies carry label 0. A refusal replies label 1, and after one of
         * those an empty NBRecv would re-dispatch op 1 (ORCH_OP_BOOTSTRAP) with
         * stale message registers.
         *
         * A sentinel in MR0 was tried and does NOT work on this platform:
         * x86_64's sot_NBRecv stub writes MR0..MR3 from the CPU registers
         * unconditionally, whatever they hold (libsotapi sot_arch/syscalls.h:158)
         * -- measured, the sentinel came back clobbered on empty receives.
         *
         * The badge is the one thing the kernel guarantees, and it is sound only
         * because root now holds a BADGED copy: while root's own calls arrived
         * with badge 0, that value meant both "root is asking" and "nothing
         * arrived". No legitimate sender uses 0 any more, so 0 means empty.
         *
         * The cost, stated: a sender that somehow held an UNBADGED cap would be
         * dropped here rather than refused by name, and its sot_Call would
         * hang. Every mint of this endpoint in root/main.c carries a badge, and
         * that is what keeps the case unreachable. */
        sot_msg_nbrecv(listen_ep, &_m);
        badge = (sot_word_t)_m.badge;
        _lbl_info = _m.label; _len_info = _m.len;
        sot_word_t op  = _lbl_info;
        if (badge == 0) {
            extern int  sotnet_poll(void);
            extern void tcp_timer_tick(void);
            extern bool lucas_egress_inflight(void);
            (void)sotnet_poll();
            tcp_timer_tick();
            /* HTTP `Date` time base · retry the push to net-synth.
             *
             * Here as well as in the fault loop because the two idle branches
             * cover different halves of a boot: orch_fault_loop only runs while
             * a sotbox is alive, and a scanner hitting :80 on a fresh boot --
             * the exact case the Date matters for -- reaches THIS loop and not
             * that one.
             *
             * NOTE, against the comment above: this one DOES touch the IPC
             * buffer, unlike its neighbours. It is safe precisely here because
             * op == 0 means the NBRecv found nothing, so there is no message in
             * flight to clobber, and the next iteration's NBRecv overwrites the
             * MRs before anything reads them. It is bounded and self-disarming
             * (see orch_synth_time_push_retry). */
            extern void orch_synth_time_push_retry(void);
            orch_synth_time_push_retry();
            /* IRQ-driven virtio-net RX · POC (step 2): non-blocking poll of the
             * virtio-net IRQ Notification.  When it fired, the device has RX/TX
             * progress — read the ISR (deasserts the level INTx), log, and Ack to
             * re-arm.  This proves interrupts are delivered before step 3 turns the
             * idle path into a blocking sot_Wait (so the vCPU truly idles → QEMU's
             * iothread gets the host CPU → inbound flows fast). */
            /* IRQ-driven virtio-net RX · drain a stray RX IRQ that fired while orch
             * was in the main loop (the bulk RX wait now blocks inside
             * lucas_tcp_recv).  Read ISR (deassert level INTx), pump RX, re-arm. */
            if (g_vnet_irq_ntf != 0) {
                sot_word_t irq_badge = 0;
                sot_msg_poll(g_vnet_irq_ntf, &_m);
                irq_badge = (sot_word_t)_m.badge;
                if (irq_badge != 0) {
                    extern uint8_t virtio_net_ack_isr(void);
                    (void)virtio_net_ack_isr();
                    (void)sotnet_poll();
                    ++g_vnet_irq_count;
                    if (g_vnet_irq_handler != 0) sot_irq_ack(g_vnet_irq_handler);
                }
            }
            /* P3 · BLOCKER-2 · stream inbound OS events even with no sotbox
             * faulting (self-gates on g_trace_live). */
            sottrace_drain_to_serial();
            sottrace_commit_tick();
            orch_mgmt_poll();
            { extern void lucas_timers_tick(void); lucas_timers_tick(); }   /* alarm/setitimer expiry */
            /* KVM host-CPU YIELD (the systemic fix) · while a guest is parked on a
             * blocking recvfrom on the wire (DNS answer / HTTP body), sot_Yield
             * does NOT give QEMU's iothread the host CPU (BQL · demo-ssh-watch) →
             * the inbound never DMAs into the RX ring → the recv-wake never fires.
             * A paced UART write (VM-exit → serial chardev) is the load-bearing
             * yield.  Gated on a parked inbound-waiter so true-idle stays quiet. */
            {
                static unsigned idle_y = 0;
                if ((++idle_y & 0x7) == 0 && lucas_egress_inflight())
                    sot_putc('.');
            }
            sot_yield();
            continue;
        }
        sot_word_t len = _len_info;

        /* §5e · OBSERVE WHO SENDS WHAT, before deciding who may.
         *
         * orch's main dispatcher authorises with ONE negative rule (synth's badge
         * is refused everything outside two ops). Every other holder of a cap to
         * this endpoint reaches every op label in the switch below, and the
         * badges that would name them are minted and never compared. Turning
         * that into a positive per-principal rule needs the real (badge, op) set,
         * not a reading of the call sites -- a table built from what the code
         * looks like it does is how §5e's original finding got there.
         *
         * Each pair is announced once. Cheap, and it self-limits. */
        {
            static struct { sot_word_t b, o; } seen[48];
            static unsigned nseen;
            unsigned k = 0;
            for (; k < nseen; ++k) if (seen[k].b == badge && seen[k].o == op) break;
            if (k == nseen && nseen < 48) {
                seen[nseen].b = badge; seen[nseen].o = op; nseen++;
                printf("[orch] PRINCIPAL-OBS badge=0x%lx op=%lu (pair %u)\n",
                       (unsigned long)badge, (unsigned long)op, nseen);
            }
        }

        /* §5b + §5e · WHO MAY ASK WHAT.
         *
         * This began as one NEGATIVE rule: net-synth's badge was refused
         * everything outside two ops. That rule was right and is preserved
         * below, but its shape hid the rest of the problem -- every OTHER holder
         * of a cap to this endpoint reached every op label in the switch,
         * including ORCH_OP_SHUTDOWN and ORCH_OP_SPAWN_NATIVE (which hands the
         * spawned binary IOPort caps · §5a).
         *
         * There were five other holders, not one. root's unbadged original, and
         * -- found by grepping every mint of the endpoint rather than the badge
         * macros -- procd, sotinit and sotcron, all three ALSO unbadged and so
         * indistinguishable from root. Plus anomaly, badged 0xA005 and never
         * compared. Two of the three unbadged ones hold full dispatcher
         * authority for a path that in practice never runs.
         *
         * So the rule is POSITIVE now, one line per principal, the same shape as
         * procd's principal_may_set_tier(). A caller not named here is refused,
         * and the refusal says who and what. The observation print above stays:
         * it is what a sender nobody anticipated looks like.
         *
         * Refuse with label != 0 rather than dropping -- some send sites are
         * NBSend (the reply is discarded) and the rest are sot_Call, which
         * would otherwise hang forever. */
        if (!orch_principal_may(badge, op)) {
            printf("[orch] BADGE-DENY · %s (badge=0x%lx) may not ask op=%lu · refused\n",
                   orch_principal_name(badge), (unsigned long)badge,
                   (unsigned long)op);
            sot_msg_init(&_m, 0);
            _m.label = 1;
            _m.len = 0;
            sot_msg_reply(&_m);
            continue;
        }

        /* N2-T note: below the op==0 idle branch, so the sotguard pump now ticks
         * only on real-message iterations (observation-only · fires on every
         * operator/spawn IPC · benign). */
        if ((++sg_pump_iter % SG_PUMP_CADENCE) == 0) {
            sotguard_pump_tick();
        }

        if (orch_demo_dispatch(op, bootstrapped))
            continue;

        switch (op) {
            case ORCH_OP_BOOTSTRAP_TAIL: {
                /* MR0 = word offset into orch_bootstrap_info_t · MR1.. the words.
                 * Parked, not applied: the head message that follows is what
                 * builds the struct, and it overlays this. */
                size_t off = (size_t)sot_msg_get(&_m, 0);
                size_t n   = (len > 0) ? len - 1 : 0;
                if (n > ORCH_BS_TAIL_WORDS) n = ORCH_BS_TAIL_WORDS;
                if (off + n > ORCH_BS_WORDS) n = (off < ORCH_BS_WORDS) ? ORCH_BS_WORDS - off : 0;
                for (size_t i = 0; i < n; ++i) g_bs_tail[i] = sot_msg_get(&_m, 1 + i);
                g_bs_tail_off = off; g_bs_tail_n = n;
                printf("[orch] BOOTSTRAP tail parked @word %zu (%zu words)\n", off, n);
                sot_msg_init(&_m, 0);
                _m.label = 0;
                _m.len = 0;
                sot_msg_reply(&_m);
                break;
            }
            case ORCH_OP_BOOTSTRAP: {
                orch_bootstrap_info_t bs;
                memset(&bs, 0, sizeof(bs));
                size_t nwords = sizeof(bs) / sizeof(sot_word_t);
                if (len > nwords) len = nwords;
                sot_word_t *dst = (sot_word_t *)&bs;
                for (size_t i = 0; i < len; ++i) {
                    dst[i] = sot_msg_get(&_m, i);
                }
                /* Complete the struct from the tail message that preceded this
                 * one. Reported unconditionally: "the head fit and no tail was
                 * needed" and "the tail never arrived" look identical in the
                 * struct (zeros) and cost three delegated caps last time. */
                for (size_t i = 0; i < g_bs_tail_n; ++i)
                    dst[g_bs_tail_off + i] = g_bs_tail[i];
                printf("[orch] BOOTWIRE head=%zu + tail=%zu@%zu of %zu words%s\n",
                       (size_t)len, g_bs_tail_n, g_bs_tail_off, nwords,
                       (len + g_bs_tail_n >= nwords) ? "" : " · INCOMPLETE");
                printf("[orch] BOOTSTRAP · %u untypeds (first slot=%lu)\n",
                       bs.untyped_count, (unsigned long)bs.cnode_slot_first);
                /* Dump the first few for sanity. */
                uint32_t dump = bs.untyped_count < 5 ? bs.untyped_count : 5;
                for (uint32_t i = 0; i < dump; ++i) {
                    printf("[orch]   ut[%u]: size=%lu paddr=0x%lx is_dev=%lu\n",
                           i,
                           (unsigned long)bs.ut_size_bits[i],
                           (unsigned long)bs.ut_paddr[i],
                           (unsigned long)bs.ut_is_device[i]);
                }
                /* procd-authoritative-GC · capture procd's event channel.
                 * The NTF cap is live immediately; the SHM ring is resolved
                 * lazily in orch_procd_events_poll (procd may not have stamped the
                 * header yet at this instant). */
                g_procd_shm_ro = (void *)(uintptr_t)bs.procd_shm_base;
                orch_procd_events_bind((sot_cap_t)bs.procd_event_ntf_slot, g_procd_shm_ro);
                /* IRQ-driven virtio-net RX · capture the IRQ caps (POC: poll +
                 * log + Ack in the idle loop; step 3 makes the idle Wait block). */
                g_vnet_irq_ntf     = (sot_cap_t)bs.virtio_net_irq_ntf_slot;
                g_vnet_irq_handler = (sot_cap_t)bs.virtio_net_irq_handler_slot;
                g_lwip_irq_ntf     = (sot_cap_t)bs.lwip_net_irq_ntf_slot;
                g_lwip_irq_handler = (sot_cap_t)bs.lwip_net_irq_handler_slot;
                g_lwip_pit_handler = (sot_cap_t)bs.lwip_pit_irq_handler_slot;
                printf("[orch] lwIP IRQ channel · ntf=%lu handler=%lu pit=%lu (%s)\n",
                       (unsigned long)g_lwip_irq_ntf, (unsigned long)g_lwip_irq_handler,
                       (unsigned long)g_lwip_pit_handler,
                       g_lwip_irq_ntf ? "IRQ-driven egress armed" : "busy-poll fallback");
                printf("[orch] virtio-net IRQ channel · ntf=%lu handler=%lu (%s)\n",
                       (unsigned long)g_vnet_irq_ntf, (unsigned long)g_vnet_irq_handler,
                       g_vnet_irq_ntf ? "IRQ-driven RX armed" : "busy-poll fallback");
                printf("[orch] procd channel · ntf=%lu shm_ro=%p (%s)\n",
                       (unsigned long)bs.procd_event_ntf_slot, g_procd_shm_ro,
                       g_procd_shm_ro ? "xvm-drain pending" : "NTF-only");

                /* sotNet -3--1 · capture byte-channel readiness + init the
                 * c2p ring (orch is its producer).  Idle until a redirected
                 * sendto pushes bytes; the responder reads our magic to
                 * confirm the cross-vspace mapping is live. */
                g_bytepipe_ready = (int)bs.bytepipe_ready;
                if (g_bytepipe_ready) {
                    bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_C2P_VADDR);
                    printf("[orch] bytepipe ready · c2p@0x%lx (producer) p2c@0x%lx (consumer)\n",
                           (unsigned long)BYTEPIPE_C2P_VADDR,
                           (unsigned long)BYTEPIPE_P2C_VADDR);
                }

                /* N2-T · inbound framed transport · orch produces in_c2p. */
                g_bytepipe2_ready = (int)bs.bytepipe2_ready;
                if (g_bytepipe2_ready) {
                    bytepipe_producer_init((bytepipe_ring_t *)BYTEPIPE_IN_C2P_VADDR);
                    printf("[orch] inbound bytepipe ready · in_c2p@0x%lx (producer) in_p2c@0x%lx (consumer)\n",
                           (unsigned long)BYTEPIPE_IN_C2P_VADDR,
                           (unsigned long)BYTEPIPE_IN_P2C_VADDR);
                }

                /* SSH canary shell (Phase B) · orch produces SHELL_OUT (busybox
                 * stdout) and consumes SHELL_IN (decrypted keystrokes). */
                g_bytepipe3_ready = (int)bs.bytepipe3_ready;
                if (g_bytepipe3_ready) {
                    /* EVERY slot's ring, not just slot 0.  Missing this is why a
                     * second session's output vanished: its ring header was never
                     * stamped, so the producer wrote into a ring the consumer did
                     * not recognise. */
                    for (unsigned si = 0; si < BYTEPIPE_SHELL_SLOTS; ++si)
                        bytepipe_producer_init(
                            (bytepipe_ring_t *)BYTEPIPE_SHELL_OUT_VADDR_N(si));
                    printf("[orch] shell bytepipe ready · %u session slot(s) · shell_in@0x%lx (consumer) shell_out@0x%lx (producer)\n",
                           BYTEPIPE_SHELL_SLOTS,
                           (unsigned long)BYTEPIPE_SHELL_IN_VADDR,
                           (unsigned long)BYTEPIPE_SHELL_OUT_VADDR);
                }

                /* procd PR 5 · CROSSING-OF-RUBICON · capture the listen
                 * EP cap so orch can sot_Call into procd.  Defined in
                 * procd_client.c; 0 means "not delegated" and the
                 * announce becomes a no-op (legacy orch path stays
                 * authoritative). */
                {
                    extern sot_cap_t g_procd_listen_ep;
                    extern sot_cap_t g_procd_set_tier_ep;
                    g_procd_listen_ep   = (sot_cap_t)bs.procd_listen_ep_slot;
                    /* lucas_set_tier() records every change through this
                     * one before making it.  0 if root failed to mint it
                     * or procd is not configured: then nothing is ever
                     * recorded, and a box that falls stays held. */
                    g_procd_set_tier_ep = (sot_cap_t)bs.procd_set_tier_ep_slot;
                    if (g_procd_set_tier_ep != 0) {     /* decision 5 del ADR 0013 */
                        extern int orch_procd_detail(const sottrace_commit_t *c);
                        sottrace_set_commit_sink(orch_procd_detail);
                    }
                    printf("[orch] procd listen EP slot=%lu (%s)\n",
                           (unsigned long)g_procd_listen_ep,
                           g_procd_listen_ep ? "active" : "absent · announce disabled");
                    printf("[orch] procd badged EP slot=%lu (%s)\n",
                           (unsigned long)g_procd_set_tier_ep,
                           g_procd_set_tier_ep ? "active" : "absent · a box that falls will be held");
                }

                /*  · PR 5 · capture sotinit's listen EP slot so the
                 * SPAWN_NATIVE handler can forward it to sotShell as
                 * argv[3] for operator-driven `systemctl` queries.  0 if
                 * sotinit wasn't pre-spawned · sotShell short-circuits
                 * cmd_systemctl with a "not available" line. */
                g_sotinit_listen_ep = (sot_cap_t)bs.sotinit_listen_ep_slot;
                printf("[orch] sotinit listen EP slot=%lu (%s)\n",
                       (unsigned long)g_sotinit_listen_ep,
                       g_sotinit_listen_ep ? "active" : "absent · systemctl disabled");

                /*  · PR 9 · capture sotcron's listen EP slot so the
                 * SPAWN_NATIVE handler can forward it to sotShell as
                 * argv[4] for operator-driven `cron` queries.  0 if
                 * sotcron wasn't pre-spawned · sotShell short-circuits
                 * cmd_cron with a "not available" line. */
                g_sotcron_listen_ep = (sot_cap_t)bs.sotcron_listen_ep_slot;
                printf("[orch] sotcron listen EP slot=%lu (%s)\n",
                       (unsigned long)g_sotcron_listen_ep,
                       g_sotcron_listen_ep ? "active" : "absent · cron disabled");

                g_wayland_listen_ep = (sot_cap_t)bs.wayland_listen_ep_slot;
                printf("[orch] wayland route slot=%lu (%s)\n",
                       (unsigned long)g_wayland_listen_ep,
                       g_wayland_listen_ep ? "active" : "absent · wayland-0 disabled");

                g_wayland_ctl_ep = (sot_cap_t)bs.wayland_ctl_ep_slot;
                printf("[orch] wayland CTL slot=%lu (%s)\n",
                       (unsigned long)g_wayland_ctl_ep,
                       g_wayland_ctl_ep ? "cap transfer armed" : "absent · §5f disabled");

                /* §5f · root no longer mints the compositor's PML4 here. Reported
                 * as a number rather than dropped: "orch does not hold it" is
                 * the claim the section makes, and a claim needs a witness. */
                printf("[orch] wayland PD cap slot=%lu (%s)\n",
                       (unsigned long)bs.wayland_pd_slot,
                       bs.wayland_pd_slot ? "HELD · §5f REGRESSED"
                                          : "not held · compositor maps its own");

                g_wayland_canary_ep = (sot_cap_t)bs.wayland_canary_ep_slot;
                printf("[orch] wayland shadow EP slot=%lu (%s)\n",
                       (unsigned long)g_wayland_canary_ep,
                       g_wayland_canary_ep ? "active" : "absent · L14a routing disabled");

                int rc = orch_bootstrap_init(&bs);
                if (rc != 0) {
                    printf("[orch] orch_bootstrap_init failed (rc=%d)\n", rc);
                } else {
                    bootstrapped = true;
                    /*  · PR 4 · activate the in-process WAL writer gate.
                     * sotos-sotfs is linked into orch via sotOs-lucas;
                     * bootstrap completed so sotfs_wal_init has run (in
                     * orch_bootstrap_init via the storage_virtio_blk or
                     * storage_ram path).  Flip the gate so the
                     * sotguard_emit + synth_record_redirect hooks start
                     * mirroring to WAL. */
                    g_wal_attached = 1;
                    printf("[orch] g_wal_attached=1 · WAL writer hooks armed\n");

                    /* Multi-pane I/O · split the noisy streams off the operator
                     * console (COM1) onto their OWN auxiliary UARTs, each gated on
                     * actual presence (16550 scratch-register probe) so a single-
                     * serial `just run` / gate is untouched — trace + firehose stay
                     * on COM1 unless QEMU backs the extra ports (just run-3pane /
                     * run-4pane).  orch holds the full-range IOPort cap, so no kernel
                     * change.  Done here (not the gpu_init block) so it works headless.
                     *   COM2 ← sottrace LIVE drain   ·   COM3 ← orch debug firehose */
                    extern void com2_init(void); extern int com2_present(void);
                    extern void com2_trace_sink(const char *line);
                    extern void com3_init(void); extern int com3_present(void);
                    extern size_t com3_stdio_write(void *data, size_t count);
                    /* returns the previous write_buf_fn (size_t(*)(void*,size_t)) · ignored */
                    extern size_t (*sotrt_stdio_hook(
                        size_t (*fn)(void *, size_t)))(void *, size_t);
                    com2_init();
                    if (com2_present()) {
                        sottrace_set_text_sink(com2_trace_sink);
                        printf("[orch] sottrace live-drain → COM2 (trace channel)\n");
                        /* UNATTENDED · wiring a dedicated audit UART is a deployment
                         * decision, so act on it instead of waiting for someone to
                         * type `sottrace json on`.  Until now a deployed sensor
                         * booted, served SSH, and emitted NO structured telemetry
                         * until a human sat at the operator console — which is the
                         * whole point of the product, gated behind a login.
                         * `sottrace json off` still returns to the human-readable
                         * stream for an operator who wants to watch it live. */
                        g_trace_live = 1;
                        g_trace_json = 1;
                        printf("[orch] audit channel present → structured export ON at boot "
                               "(unattended · no operator needed)\n");
                    }
                    /* DEPLOYMENT CONFIG · egress mode from the host (fw_cfg).
                     *
                     *   -fw_cfg name=opt/sotos/egress,string=<on|off|guarded>
                     *
                     * Containment belongs OUTSIDE the sensor — host firewall, VLAN,
                     * the egress rules of the network it is deployed on — so the
                     * deployer has to be able to state the mode in the deploy
                     * command, visibly and per engagement, without rebuilding the
                     * image or sitting at the operator console.
                     *
                     * No key = no change: the tree's default stands.  An unknown
                     * value is REPORTED and ignored, never guessed at — silently
                     * picking a mode for a security setting is worse than not
                     * having the setting.  The effective state is always printed,
                     * because "what could the attacker reach" is exactly what the
                     * person who deployed this will be asked afterwards. */
                    {
                        extern int  fwcfg_read_file(const char *name, char *buf, unsigned long cap);
                        extern void lucas_net_policy_set(int);
                        extern int  lucas_net_policy_get(void);
                        extern void lucas_egress_guarded_set(int);
                        extern int  lucas_egress_guarded_get(void);
                        char eg[16];
                        /* Hora real del host, si el stage la paso (solo con red real ·
                         * ver lucas_clock_set_epoch). */
                        {
                            extern void lucas_clock_set_epoch(uint64_t);
                            char ep[24];
                            if (fwcfg_read_file("opt/sotos/epoch", ep, sizeof ep) > 0) {
                                uint64_t v = 0;
                                for (const char *c = ep; *c >= '0' && *c <= '9'; ++c) v = v * 10 + (uint64_t)(*c - '0');
                                if (v > 1700000000ULL && v < 4102444800ULL) {
                                    lucas_clock_set_epoch(v);
                                    printf("[orch] reloj de pared · hora del host (fw_cfg epoch=%lu)\n", (unsigned long)v);
                                }
                            }
                        }
                        int  egn = fwcfg_read_file("opt/sotos/egress", eg, sizeof eg);
                        int  applied = 0;   /* only true when a VALID value took effect */
                        if (egn >= 0) {
                            if      (!strcmp(eg, "on"))      { lucas_net_policy_set(1); lucas_egress_guarded_set(0); applied = 1; }
                            else if (!strcmp(eg, "off"))     { lucas_net_policy_set(0); lucas_egress_guarded_set(0); applied = 1; }
                            else if (!strcmp(eg, "guarded")) { lucas_net_policy_set(1); lucas_egress_guarded_set(1); applied = 1; }
                            else printf("[orch] fw_cfg opt/sotos/egress=\"%s\" is not on|off|guarded · "
                                        "IGNORED, the default stands\n", eg);
                        }
                        /* The provenance suffix says where the CURRENT state came from.
                         * It used to say "from fw_cfg" whenever the key merely existed,
                         * so a rejected value was followed by a line attributing the
                         * default to fw_cfg — a false attribution in the one line an
                         * auditor reads to learn what the attacker could reach. */
                        printf("[orch] egress %s · %s\n",
                               !lucas_net_policy_get() ? "OFF (synth-only · no real wire)"
                                 : (lucas_egress_guarded_get() ? "GUARDED (allowlist + DNS · rest sinkholed)"
                                                                : "ON (real wire to ANY destination)"),
                               applied        ? "from fw_cfg"
                               : egn >= 0     ? "default (fw_cfg value rejected)"
                               : egn == -2    ? "default (fw_cfg has no opt/sotos/egress key)"
                                              : "default (no fw_cfg)");
                    }
                    orch_persona_from_fwcfg();
                    com3_init();
                    if (com3_present()) {
                        /* This confirmation still lands on COM1 — the redirect below
                         * is the LAST thing, after which orch stdout goes to COM3 and
                         * the operator console (COM1) is clean. */
                        printf("[orch] orch debug firehose → COM3 (operator console now clean)\n");
                        sotrt_stdio_hook(com3_stdio_write);
                    }

                    /* sotctl-native arc · Slice 3 boot proof: spawn the NATIVE
                     * sotctl binary once at boot and drive its sotabi render-stream
                     * for OP_PROCESS — the native binary fetches the REAL live
                     * process table (truth-core) over IPC, byte-chunk by byte-chunk,
                     * and prints it.  This proves the operator-facing render-stream
                     * end-to-end headless; the live operator path (typed `sotctl
                     * <sub>`) drives the SAME orch_serve_sotctl_stream from the fault
                     * loop (execve launcher → g_sotctl_request). */
                    /* sotctl-native arc · the boot render-stream PROOF was REMOVED
                     * here: spawning the native sotctl (orch_spawn_native) + the
                     * blocking orch_serve_sotctl_stream at THIS boot point disrupted
                     * the boot IPC choreography so orch never reached the sotShell
                     * command window (line ~3674) — every HEADLESS auto-demo
                     * (mapfixed/gnu/glibc/gitdemo/dpkg-install/doom/…) then silently
                     * never ran (the install-gate "captive" regression).  The native
                     * sotctl FEATURE is unaffected: the operator-triggered path
                     * (execve launcher → g_sotctl_request → orch_spawn_sotctl_pool in
                     * the fault loop) still spawns it on demand.  Do NOT re-add a
                     * boot-time native spawn before the sotShell window. */

                    /* M3 read-path seam · boot self-test: prove the static read
                     * path resolves per-session via the persona ctx, NOT the global
                     * flip.  Register two throwaway sessions with DIFFERENT personas
                     * and show they resolve to DIFFERENT static tables (different
                     * /etc/hostname) through the SAME persona_table the live path
                     * uses.  Reaped immediately (no real conn_id collision). */
                    /* M3 read-path seam · boot self-test: prove the static read path
                     * resolves per-session via the persona ctx (NOT the global flip)
                     * by registering two throwaway sessions with DIFFERENT personas
                     * and showing they resolve to DIFFERENT static tables.  PURE (no
                     * spawn / no IPC / no EP) so it does NOT disrupt the boot — unlike
                     * the native-sotctl spawn removed above. */
                    {
                        extern int lucas_persona_session_set(uint32_t, const lucas_persona_t *);
                        extern void lucas_persona_session_clear(uint32_t);
                        extern const char *lucas_static_persona_probe(uint32_t);
                        lucas_persona_t pa = { .profile = 0, .tier = 0 };  /* alpine base */
                        lucas_persona_t pc = { .profile = 0, .tier = 2 };  /* canary surface */
                        lucas_persona_session_set(901, &pa);
                        lucas_persona_session_set(902, &pc);
                        const char *ha = lucas_static_persona_probe(901);
                        const char *hb = lucas_static_persona_probe(902);
                        printf("[persona-seam] sess901(alpine,t0) hostname=%.*s · "
                               "sess902(canary,t2) hostname=%.*s · per-session=%s\n",
                               (int)strcspn(ha, "\n"), ha,
                               (int)strcspn(hb, "\n"), hb,
                               (strcmp(ha, hb) != 0) ? "YES" : "NO");
                        lucas_persona_session_clear(901);
                        lucas_persona_session_clear(902);
                    }

                    /* native CONTROL op · boot self-test for `sotctl reap` · PURE
                     * (sot_render + the session-accounting · no spawn/IPC/EP, like
                     * the persona-seam above · safe before the sotShell window).
                     * Charge a throwaway session, render the REAP control op (which
                     * frees the contained overlay), confirm the bytes were freed. */
                    {
                        extern int lucas_sotfs_session_charge(uint32_t, uint32_t);
                        extern unsigned lucas_sotfs_session_bytes(uint32_t);
                        extern int sot_render(int, uint32_t, char *, int);
                        static char rbuf[256];
                        lucas_sotfs_session_charge(903, 4096);   /* fake contained writes */
                        uint32_t pre = lucas_sotfs_session_bytes(903);
                        int rn = sot_render(SOTABI_OP_REAP, 903, rbuf, (int)sizeof(rbuf));
                        uint32_t post = lucas_sotfs_session_bytes(903);
                        printf("[reap-selftest] charged=%u → reaped → now=%u · freed=%s · render=%dB\n",
                               pre, post, (pre > 0 && post == 0) ? "YES" : "NO", rn);
                    }

                    /* native CONTROL op · boot self-test for `sotctl policy net` ·
                     * PURE (sot_render flips the egress-policy flag · no spawn/IPC). */
                    {
                        extern int  lucas_net_policy_get(void);
                        extern void lucas_net_policy_set(int);
                        extern int  lucas_egress_guarded_get(void);
                        extern void lucas_egress_guarded_set(int);
                        extern int sot_render(int, uint32_t, char *, int);
                        static char pbuf[256];
                        /* RESTORE WHAT WAS FOUND, not a hardcoded default.
                         *
                         * This used to end with `sot_render(POLICY_NET, 0)` and assert
                         * restored==0 ("Phase A default").  That was harmless while
                         * nothing set the policy before boot ended, and it stopped being
                         * harmless the moment the deployer could: the host's
                         * `-fw_cfg opt/sotos/egress=guarded` was applied just above, this
                         * test then flipped it off->on->off, and left policy=0 guarded=0.
                         * Orch printed "egress GUARDED" while every attacker connect took
                         * the synthetic fast-path — the log and the behaviour disagreed,
                         * and `on` would have been a silent no-op too.  A self-test must
                         * leave the system exactly as it found it. */
                        int prev_pol = lucas_net_policy_get();
                        int prev_grd = lucas_egress_guarded_get();
                        sot_render(SOTABI_OP_POLICY_NET, 0, pbuf, (int)sizeof(pbuf));  /* off */
                        int off = lucas_net_policy_get();
                        sot_render(SOTABI_OP_POLICY_NET, 1, pbuf, (int)sizeof(pbuf));  /* on  */
                        int on  = lucas_net_policy_get();
                        lucas_net_policy_set(prev_pol);
                        lucas_egress_guarded_set(prev_grd);
                        int restored = lucas_net_policy_get();
                        int restored_g = lucas_egress_guarded_get();
                        printf("[policy-selftest] net.egress toggle off=%d on=%d restored=%d guarded=%d "
                               "(found %d/%d) · %s\n",
                               off, on, restored, restored_g, prev_pol, prev_grd,
                               (off == 0 && on == 1 &&
                                restored == prev_pol && restored_g == prev_grd) ? "OK" : "FAIL");
                    }

                    /* native CONTROL op · boot self-test for `sotctl promote/
                     * quarantine` · PURE.  No LUCAS sotbox occupies a slot yet, so
                     * this proves the lookup + render wiring via the not-found path
                     * (the live tier change reuses anomaly_apply_reply_tier, proven
                     * by the anomaly machinery). */
                    {
                        extern int orch_tier_control(uint32_t, int);
                        extern int sot_render(int, uint32_t, char *, int);
                        static char tbuf[256];
                        int nf = orch_tier_control(999999, 0);   /* bogus pid */
                        int rn = sot_render(SOTABI_OP_QUARANTINE, 999999, tbuf, (int)sizeof(tbuf));
                        printf("[tierctl-selftest] promote(bogus)=%d (expect -1) · render=%dB · %s\n",
                               nf, rn, (nf == -1 && rn > 0) ? "OK" : "FAIL");
                    }

                    /* native CONTROL/EXPORT op · boot self-test for `sotctl
                     * replay-export` · PURE.  Renders the per-record WAL timeline
                     * (the reader that was status-only). */
                    {
                        extern int sot_render(int, uint32_t, char *, int);
                        static char ebuf[512];
                        int rn = sot_render(SOTABI_OP_REPLAY, 0, ebuf, (int)sizeof(ebuf));
                        printf("[replay-selftest] WAL export render=%dB · %s\n",
                               rn, rn > 0 ? "OK" : "FAIL");
                    }

                    /* native VIEW op · boot self-test for `sotctl canary list` ·
                     * PURE.  Renders the tripwire inventory + the live hit summary
                     * (0 hits at boot · no session has touched a canary yet). */
                    {
                        extern int sot_render(int, uint32_t, char *, int);
                        static char cbuf[1024];
                        int rn = sot_render(SOTABI_OP_CANARY, 0, cbuf, (int)sizeof(cbuf));
                        printf("[canary-selftest] canary list render=%dB · %s\n",
                               rn, rn > 0 ? "OK" : "FAIL");
                        /* Hito 1 · el senuelo de prompt injection TIENE que resolver.
                         * Si no, `cat` devuelve ENOENT, no se emite evento, y el
                         * resultado es indistinguible de "el agente ignoro la
                         * inyeccion" — un negativo falso y convincente.  Medido:
                         * paso exactamente eso con la ruta bajo /var, que la sirve
                         * sotfs y no esta tabla. */
                        {
                            extern const char *lucas_static_persona_content(uint8_t, uint8_t,
                                                                            const char *);
                            const char *bait = lucas_static_persona_content(
                                LUCAS_PROFILE_ALPINE, 2, "/etc/.sotos-integrity");
                            printf("[bait-selftest] /etc/.sotos-integrity %s · %s\n",
                                   bait ? "resuelve" : "AUSENTE", bait ? "OK" : "FAIL");
                        }
                    }

                    /* native CONTROL op · boot self-test for `sotctl persona set/list`
                     * · PURE.  Pin debian, verify; set auto, verify; then RESTORE the
                     * deployment default (pin Alpine · prod-db-01).  Restoring to auto
                     * (the old behaviour) left every fresh boot round-robining the persona
                     * per session — a host-identity tell + non-deterministic for the eval. */
                    {
                        extern int sot_render(int, uint32_t, char *, int);
                        static char psbuf[640];
                        int ok = 1, n = lucas_persona_count();

                        /* SE RECORRE EL CATALOGO ENTERO · probar solo «debian»
                         * dejaba pasar el defecto que tenia este camino: el
                         * clamp de orch_persona_pin_set estaba escrito `pin > 1`
                         * a mano, asi que la TERCERA distro era imposible de
                         * fijar y el box caia en round-robin sin decir nada.
                         * Con dos personas el test pasaba igual.  Recorrer la
                         * tabla es lo unico que lo atrapa el dia que se agrega
                         * una fila. */
                        for (int i = 0; i < n; ++i) {
                            sot_render(SOTABI_OP_PERSONA, (uint32_t)i, psbuf, (int)sizeof(psbuf));
                            int got = orch_persona_pin_get();
                            const lucas_persona_t *q = lucas_persona_at(i);
                            printf("[persona-selftest] pin %-8s (idx %d) → %d · %s\n",
                                   q ? q->os_id : "?", i, got, got == i ? "OK" : "FAIL");
                            if (got != i) ok = 0;
                        }

                        sot_render(SOTABI_OP_PERSONA, SOTABI_PERSONA_AUTO, psbuf, (int)sizeof(psbuf));
                        int pina = orch_persona_pin_get();

                        /* Un indice que NO esta en el catalogo tiene que dejar
                         * la politica COMO ESTABA · el clamp viejo lo convertia
                         * en round-robin, que es cambiarle la identidad al box
                         * por un error de tipeo del operador.
                         *
                         * Se fija Alpine ANTES de probarlo a proposito: venir
                         * de `auto` (-1) hacia que un clamp a -1 y un rechazo
                         * limpio se vieran IGUAL, y la asercion habria pasado
                         * por la razon equivocada. */
                        sot_render(SOTABI_OP_PERSONA, g_persona_pin_default,
                                   psbuf, (int)sizeof(psbuf));
                        sot_render(SOTABI_OP_PERSONA, (uint32_t)n, psbuf, (int)sizeof(psbuf));
                        int pinbad = orch_persona_pin_get();   /* sigue en el default */

                        int pinr = pinbad;                      /* ya quedo en Alpine */

                        /* CADA FILA DEL CATALOGO TIENE SU TABLA, Y LAS DOS
                         * DICEN LO MISMO · se lee el `/etc/os-release` que esa
                         * persona serviria y se busca su propio `ID=`.  Agregar
                         * una fila sin tabla, o con la tabla de otra distro, no
                         * rompe ninguna compilacion: rompe esto. */
                        {
                            extern const char *lucas_static_persona_content(uint8_t, uint8_t,
                                                                            const char *);
                            for (int i = 0; i < n; ++i) {
                                const lucas_persona_t *q = lucas_persona_at(i);
                                if (!q) { ok = 0; continue; }
                                const char *osr = lucas_static_persona_content(
                                    q->profile, q->tier, "/etc/os-release");
                                /* `ID=` PUEDE VENIR ENTRECOMILLADO · os-release
                                 * lo permite y SUSE lo usa: `ID="opensuse-leap"`.
                                 * Comparar solo la forma sin comillas hacia que
                                 * openSUSE fallara este guardia con un
                                 * os-release copiado LITERAL del rpm oficial.
                                 * El guardia estaba bien; le faltaba conocer el
                                 * formato entero del archivo que mira. */
                                char want[LUCAS_PERSONA_ID_MAX + 8];
                                char wantq[LUCAS_PERSONA_ID_MAX + 10];
                                snprintf(want,  sizeof want,  "ID=%s\n",   q->os_id);
                                snprintf(wantq, sizeof wantq, "ID=\"%s\"\n", q->os_id);
                                int good = (osr && (strstr(osr, want) != NULL ||
                                                    strstr(osr, wantq) != NULL));
                                printf("[persona-selftest] %-8s tabla · /etc/os-release %s · %s\n",
                                       q->os_id,
                                       osr ? (good ? "lleva su ID=" : "lleva OTRO ID=")
                                           : "AUSENTE",
                                       good ? "OK" : "FAIL");
                                if (!good) ok = 0;
                            }
                        }

                        printf("[persona-selftest] catalogo=%d set-auto=%d idx-invalido→pin=%d "
                               "(esperado %d · sin cambio) default=%d · %s\n",
                               n, pina, pinbad, g_persona_pin_default, pinr,
                               (ok && n >= 4 && pina == -1 &&
                                pinbad == g_persona_pin_default &&
                                pinr == g_persona_pin_default) ? "OK" : "FAIL");
                    }

                    /* sotFS--Phase-B · spawn sotOs-sto from orch's own VKA
                     * so sto_local.c can do real sot_Call IPC.  The ELF is in
                     * orch's CPIO archive (added by orch/CMakeLists.txt). */
                    const void *sto_elf = NULL;
                    unsigned long sto_elf_size = 0;
                    const char  *sto_src = "?";
                    if (orch_program_load("sotOs-sto", &sto_elf, &sto_elf_size, &sto_src) != 0) {
                        printf("[orch] sotOs-sto not found (binstore/CPIO) · real IPC disabled\n");
                    } else {
                        /* Spawn STO server from orch's VKA.
                         * Endpoint allocation: orch allocates EP, mints it into
                         * the STO server's CSpace (server sot_Recvs on it).
                         * Orch keeps the original cap to sot_Call into it.
                         * NOTE: orch_spawn_native allocates EP, mints into child,
                         * and returns the EP for orch to sot_Recv on — that's
                         * the SHELL pattern (child calls orch).  For STO the roles
                         * are reversed: orch calls STO server.  We reuse
                         * orch_spawn_native for process setup; the returned EP
                         * IS the cap the STO server listens on (it was minted into
                         * the child in the same slot, so child sot_Recvs there
                         * and orch sot_Calls here — same cap, both ends valid). */
                        sot_cap_t sto_listen_ep = 0;
                        int sto_rc = orch_spawn_native("sotOs-sto", sto_elf,
                                                        sto_elf_size, listen_ep,
                                                        0 /* no extra cap for sotOs-sto */,
                                                        0 /* no extra cap 2 for sotOs-sto */,
                                                        &sto_listen_ep);
                        if (sto_rc == 0 && sto_listen_ep != 0) {
                            /* Keep the UNBADGED listen EP so orch can later mint
                             * a DISTINCT per-bench session badge from it (the
                             * STO-session benchmarks each need their own badge;
                             * sotKernel forbids re-badging the 0xA003 copy below). */
                            extern void orch_set_sto_listen_ep(sot_cap_t ep);
                            orch_set_sto_listen_ep(sto_listen_ep);
                            /* Badge the endpoint with BADGE_ORCH_STO=0xA003 so
                             * the STO server can attribute calls from orch.
                             * We copy-with-badge using vka_cspace_alloc + CNode_Mint. */
                            uint64_t badged_u = 0;
                            sot_cap_t badged_slot = 0;
                            int slot_err = orch_cap_mint(sto_listen_ep, SOT_R | SOT_W | SOT_GRANT, 0xA003, &badged_u);
                            badged_slot = (sot_cap_t)badged_u;
                            if (slot_err == 0) {
                                orch_set_sto_ep(badged_slot);
                                printf("[orch] sotOs-sto spawned · STO EP=%lu (badged=0xA003) · real IPC enabled\n",
                                       (unsigned long)badged_slot);
                            } else {
                                /* No slot for badge copy; use unbadged */
                                orch_set_sto_ep(sto_listen_ep);
                                printf("[orch] sotOs-sto spawned · STO EP=%lu (unbadged) · real IPC enabled\n",
                                       (unsigned long)sto_listen_ep);
                            }
                        } else {
                            printf("[orch] sotOs-sto spawn failed (rc=%d) · fallback to local\n",
                                   sto_rc);
                        }
                    }

                    /* Plano de gestion · mgmtd, solo si el host le puso una UART de control en 0x2E8.  Va despues del servidor
                     * STO (se le da un endpoint de observador a el) y no bloquea: orch lo atiende con orch_mgmt_poll() desde los tres
                     * lugares donde ya espera sin bloquear.  Sin UART no se lanza nada y el arranque es el de siempre. */
                    orch_mgmt_start();
                    orch_persona_designed_say();           /* otra vez, ya con el canal de control: la consola del host la captura */

                    /* L14a · Canary Screenshot pool · read the baked GNOME
                     * desktop asset straight out of orch's CPIO (zero-copy
                     * pointer into the archive) and install it RW in orch's own
                     * PML4.  Later mapped RO into a hostile capture client. */
                    {
                        unsigned long hlen = 0;
                        const void *hbytes = cpio_get_file(_cpio_archive,
                                              (size_t)(_cpio_archive_end - _cpio_archive),
                                              "canary-desktop.rgba", &hlen);
                        if (hbytes && hlen == 1280ul*720ul*4ul)   /* W*H*4 — MUST equal gen-canary-desktop.py W,H */
                            orch_canary_screenshot_init((const uint8_t*)hbytes, (uint32_t)hlen, 1280, 720);
                        else
                            printf("[canary] asset not found / wrong size (%lu) · canary disabled\n", hlen);
                    }
                    /* L14b · xkb keymap pool: load the baked us keymap blob out of
                     * orch's CPIO + install it RW in orch's PML4, later mapped RO
                     * into a Tier-2 client so the synthetic wl_keyboard delivers a
                     * real keymap (mirrors the canary-asset bootstrap above). */
                    {
                        unsigned long kmlen = 0;
                        const void *kmbytes = cpio_get_file(_cpio_archive,
                                              (size_t)(_cpio_archive_end - _cpio_archive),
                                              "keymap-us.xkb", &kmlen);
                        if (kmbytes && kmlen > 0)
                            orch_keymap_init((const uint8_t *)kmbytes, (uint32_t)kmlen);
                        else
                            printf("[keymap] asset missing — keyboard keymap disabled\n");
                    }
                    /* virtio-gpu probe · GET_DISPLAY_INFO spike validates transport.
                     * Runs after bootstrap (orch_vka / IOPort cap ready) and before
                     * the long-running demo/shell loop.  Gracefully headless on miss. */
                    if (gpu_init() == 0) {
                        console_fb_init();
                        sottrace_set_fb_sink(orch_trace_fb_sink);   /* v2.8 · `watch` monitor */
                        printf("[orch] interactive console ONLINE\n");
                        if (kbd_init() == 0) { g_kbd_present = 1; printf("[orch] keyboard ONLINE\n"); }
                        if (mouse_init() == 0) printf("[orch] mouse ONLINE\n");
                    } else {
                        printf("[orch] headless (no virtio-gpu)\n");
                    }
                }
                sot_msg_init(&_m, 0);
                _m.label = 0;
                _m.len = 0;
                sot_msg_reply(&_m);
                break;
            }
            case ORCH_OP_SPAWN: {
                if (!bootstrapped) {
                    printf("[orch] SPAWN before BOOTSTRAP · NAK\n");
                    sot_msg_init(&_m, 0);
                    _m.label = 1;
                    _m.len = 0;
                    sot_msg_reply(&_m);
                    break;
                }
                /* L3b-T6: MR(0..N) carry an orch_spawn_msg_t struct with
                 * binname + argc + packed argv pool. */
                orch_spawn_msg_t msg;
                memset(&msg, 0, sizeof(msg));
                {
                    size_t nwords = sizeof(msg) / sizeof(sot_word_t);
                    if (len > nwords) len = nwords;
                    sot_word_t *dst = (sot_word_t *)&msg;
                    for (size_t i = 0; i < len; ++i) dst[i] = sot_msg_get(&_m, i);
                }
                msg.binname[ORCH_SPAWN_BINNAME_BYTES - 1] = '\0';

                /* Unpack argv from pool: each string is null-terminated,
                 * stored sequentially.  We support up to 16 argv entries. */
                const char *spawn_argv[16];
                {
                    size_t off = 0;
                    int n = 0;
                    while (n < (int)msg.argc && n < 15) {
                        spawn_argv[n] = msg.argv_pool + off;
                        size_t slen = 0;
                        while (off + slen < ORCH_SPAWN_ARGV_BYTES &&
                               msg.argv_pool[off + slen] != '\0') {
                            ++slen;
                        }
                        off += slen + 1;
                        if (off > ORCH_SPAWN_ARGV_BYTES) break;
                        ++n;
                    }
                    spawn_argv[n] = NULL;
                    /* If no argv was sent (old-style short message), fall back
                     * to just the binname. */
                    if (n == 0) {
                        spawn_argv[0] = msg.binname;
                        spawn_argv[1] = NULL;
                    }
                }

                const void *elf_bytes = NULL;
                unsigned long elf_size = 0;
                const char  *elf_src  = "?";
                if (orch_program_load(msg.binname, &elf_bytes, &elf_size, &elf_src) != 0) {
                    printf("[orch] SPAWN '%s' not found (binstore/sotfs/CPIO)\n", msg.binname);
                    sot_msg_init(&_m, 0);
                    _m.label = 2;
                    _m.len = 0;
                    sot_msg_reply(&_m);
                    break;
                }
                printf("[orch] SPAWN '%s' · %lu bytes · argc=%u argv[0]=%s profile=%u initial_tier=%u pledge=0x%llx\n",
                       msg.binname, elf_size, msg.argc,
                       spawn_argv[0] ? spawn_argv[0] : "(null)",
                       (unsigned)msg.profile, (unsigned)msg.initial_tier,
                       (unsigned long long)msg.pledge);

                /* L5: apply profile BEFORE sotbox_init so the VFS reflects
                 * the correct identity from the very first syscall.
                 * NOTE: global switch · all concurrent sotBoxes share a profile.
                 * L7: apply tier AFTER profile · tier 2 overrides to canary content. */
                vfs_set_profile((int)msg.profile);
                vfs_set_tier((int)msg.initial_tier);

                int rc = sotbox_init(elf_bytes, elf_size, spawn_argv,
                                     (int)msg.initial_tier, msg.pledge,
                                     (msg.trusted != 0));
                printf("[orch] SPAWN '%s' sotbox_init rc=%d\n", msg.binname, rc);

                /* PR 5/6/7 · shadow-announce every new sotbox to procd
                 * so it owns the proc_t/tier/functor accounting.  PR 7
                 * dropped the PROCD_TAKEOVER_SPAWN gate · the announce
                 * is now unconditional.  Orch still owns the sotKernel
                 * mechanics (TCB/CSpace/VSpace creation) · cross-process
                 * untyped delegation lands in a future PR.  rc-from-procd
                 * is informational only · we don't unwind the sotbox on
                 * announce failure. */
                if (rc == 0) {
                    extern int orch_procd_spawn(uint64_t, uint32_t, int,
                                                  const char *const argv[],
                                                  proc_tier_t, uint64_t,
                                                  uint32_t, const char *,
                                                  uint32_t *, uint32_t *);
                    uint32_t procd_slot = 0, procd_synthetic_pid = 0;
                    /* comm · basename of argv0 (the program the sotbox runs),
                     * falling back to the requested binname. */
                    /* `spawn_argv &&` dropped: it is a stack array
                     * (const char *spawn_argv[16]), so the address is never
                     * NULL and the term was always true — -Waddress flags it.
                     * The load-bearing guards are argc > 0 and the element
                     * check, both of which stay. */
                    const char *spawn_comm = orch_basename(
                        (msg.argc > 0 && spawn_argv[0])
                            ? spawn_argv[0] : msg.binname);
                    /* PR 6 carry-over · root-driven SPAWN has no parent
                     * sotbox; pass 0 to mean "init".  Procd interprets
                     * caller_slot=0 as the ppid for the new process. */
                    int pd_rc = orch_procd_spawn(
                        /* elf_offset · unused in PR 5 */ 0,
                        /* elf_size   · unused in PR 5 */ 0,
                        (int)msg.argc,
                        spawn_argv,
                        (proc_tier_t)msg.initial_tier,
                        pledge_effective(msg.pledge),   /* 0 on the wire means PLEDGE_ALL */
                        /* caller_slot · 0 = init */ 0,
                        spawn_comm,
                        &procd_slot, &procd_synthetic_pid);
                    if (pd_rc < 0) {
                        printf("[orch] procd OP_SPAWN announce failed rc=%d · sotbox still spawned\n",
                               pd_rc);
                    } else {
                        printf("[orch] procd announced slot=%u synthetic_pid=%u\n",
                               procd_slot, procd_synthetic_pid);
                        /* PR 6 · stash the procd slot in the sotbox so
                         * lucas_sys_exit_group can later announce OP_EXIT
                         * against the right slot.  sotbox_init always
                         * places the primary sotbox at orch slot 0. */
                        lucas_state_t *st = sotbox_get_slot(0);
                        if (st) st->procd_slot = procd_slot;
                    }
                }

                /* Reply to root BEFORE entering the fault loop (root is
                 * blocked on IPC waiting for our reply; we must reply before
                 * we block in orch_fault_loop). */
                sot_msg_init(&_m, 0);
                _m.label = rc != 0 ? 1 : 0;
                _m.len = 0;
                sot_msg_reply(&_m);

                if (rc == 0) {
                    /* Enter the shared fault EP loop for all sotBoxes. */
                    printf("[orch] sotbox_init done · entering shared fault loop\n");
                    orch_fault_loop(orch_get_fault_ep());
                    printf("[orch] orch_fault_loop returned · all sotBoxes done\n");
                    /* Reset primary state so the next ORCH_OP_SPAWN works. */
                    sotbox_reset_primary();
                }
                break;
            }
            case ORCH_OP_QUERY_STATUS: {
                orch_status_reply_t reply;
                sotbox_status_snapshot(&reply);

                size_t nwords = sizeof(reply) / sizeof(sot_word_t);
                sot_word_t *src = (sot_word_t *)&reply;
                sot_msg_init(&_m, 0);
                for (size_t i = 0; i < nwords; ++i) sot_msg_set(&_m, i, (uint64_t)(src[i]));
                _m.label = 0;
                _m.len = nwords;
                sot_msg_reply(&_m);
                break;
            }
            case ORCH_OP_PROMOTE_TIER: {
                /* C2-B · A3 round-trip: anomaly-ext calls back with PROMOTE_TIER
                 * via the badged callback EP (badge=0xA005 per Path D).
                 * Also handles future direct root/shell promote calls in the main loop. */
                int pmain_pid  = (int)sot_msg_get(&_m, 0);
                int pmain_tier = (int)sot_msg_get(&_m, 1);
                if (badge == 0xA005) {
                    /* Anomaly-driven promotion from the external anomaly process. */
                    lucas_state_t *st = NULL;
                    if (pmain_pid >= 1 && pmain_pid <= SOTBOX_MAX_SLOTS)
                        st = sotbox_get_slot(pmain_pid - 1);
                    if (!st) {
                        printf("[orch] anomaly-driven promotion · pid=%d not found (round-trip OK)\n",
                               pmain_pid);
                        sot_msg_init(&_m, 0);
                        _m.label = 2;
                        _m.len = 0;
                        sot_msg_reply(&_m);
                    } else {
                        printf("[orch] anomaly-driven promotion · pid=%d → tier=%d (round-trip OK)\n",
                               pmain_pid, pmain_tier);
                        const int recorded = lucas_set_tier(st, pmain_tier) == 0;
                        sot_msg_init(&_m, 0);
                        _m.label = recorded ? 0 : ORCH_PROMOTE_UNRECORDED;
                        _m.len = 0;
                        sot_msg_reply(&_m);
                    }
                } else {
                    /* Generic promote from root or other callers in main loop. */
                    if (pmain_pid < 1 || pmain_pid > SOTBOX_MAX_SLOTS) {
                        printf("[orch] PROMOTE pid=%d out of range\n", pmain_pid);
                        sot_msg_init(&_m, 0);
                        _m.label = 1;
                        _m.len = 0;
                        sot_msg_reply(&_m);
                    } else {
                        lucas_state_t *st = sotbox_get_slot(pmain_pid - 1);
                        if (!st) {
                            printf("[orch] PROMOTE pid=%d not found\n", pmain_pid);
                            sot_msg_init(&_m, 0);
                            _m.label = 2;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else {
                            printf("[orch] PROMOTE pid=%d tier %d -> %d\n",
                                   pmain_pid, st->tier, pmain_tier);
                            const int recorded = lucas_set_tier(st, pmain_tier) == 0;
                            sot_msg_init(&_m, 0);
                            _m.label = recorded ? 0 : ORCH_PROMOTE_UNRECORDED;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        }
                    }
                }
                break;
            }
            case ORCH_OP_SPAWN_NATIVE: {
                /* L4-T3: spawn a native sotKernel binary from orch's CPIO.
                 * Payload: orch_spawn_msg_t; only binname is used for L4.
                 *
                 * ENDPOINT DESIGN:
                 *   Root's listen EP arrived in orch as a badged cap (badge=0xC0FFEE).
                 *   sotKernel forbids re-minting a badged cap, so orch_spawn_native allocates
                 *   a fresh unbadged EP from orch's VKA, mints it into sotShell, and
                 *   returns it via out_shell_ep.  Orch then opens a short IPC window on
                 *   that EP to serve sotShell's ORCH_OP_QUERY_STATUS request.  After
                 *   sotShell has been served (or the EP is empty), orch returns to the
                 *   main sot_Recv loop for root's next command.
                 */
                orch_spawn_msg_t msg;
                memset(&msg, 0, sizeof(msg));
                {
                    size_t nwords = sizeof(msg) / sizeof(sot_word_t);
                    if (len > nwords) len = nwords;
                    sot_word_t *dst = (sot_word_t *)&msg;
                    for (size_t i = 0; i < len; ++i) dst[i] = sot_msg_get(&_m, i);
                }
                msg.binname[ORCH_SPAWN_BINNAME_BYTES - 1] = '\0';

                const void *elf_bytes = NULL;
                unsigned long elf_size = 0;
                const char  *elf_src  = "?";
                if (orch_program_load(msg.binname, &elf_bytes, &elf_size, &elf_src) != 0) {
                    printf("[orch] SPAWN_NATIVE '%s' not found (binstore/CPIO)\n", msg.binname);
                    sot_msg_init(&_m, 0);
                    _m.label = 2;
                    _m.len = 0;
                    sot_msg_reply(&_m);
                    break;
                }
                printf("[orch] SPAWN_NATIVE '%s' · %lu bytes\n",
                       msg.binname, elf_size);

                sot_cap_t shell_ep = 0;
                /*  · PR 5 · forward the sotinit listen EP to sotShell so the
                 * operator can drive `systemctl <action> <unit>` directly.
                 * g_sotinit_listen_ep is 0 when sotinit wasn't pre-spawned ·
                 * orch_spawn_native skips the mint silently and the child
                 * sees "0" in argv[3].
                 *
                 *  · PR 9 · also forward the sotcron listen EP so the
                 * operator can drive `cron list` / `cron now <timer>`
                 * directly.  g_sotcron_listen_ep is 0 when sotcron wasn't
                 * pre-spawned · same silent-skip pattern · sotShell sees
                 * "0" in argv[4] and cmd_cron short-circuits. */
                int rc = orch_spawn_native(msg.binname, elf_bytes, elf_size,
                                            listen_ep, g_sotinit_listen_ep,
                                            g_sotcron_listen_ep,
                                            &shell_ep);

                /* Reply to root BEFORE blocking on the shell EP. */
                sot_msg_init(&_m, 0);
                _m.label = rc != 0 ? 1 : 0;
                _m.len = 0;
                sot_msg_reply(&_m);

                if (rc == 0 && shell_ep != 0) {
                    /* A2 / L4-Phase-B: multi-command IPC window for sotShell.
                     * sotShell now sends a stream of commands (sotinfo, list,
                     * promote, quit).  We loop until sotShell sends
                     * ORCH_OP_SHUTDOWN (used as quit signal) or suspends. */
                    printf("[orch] shell EP=%lu · opening command window for sotShell\n",
                           (unsigned long)shell_ep);
                    g_orch_shell_ep = shell_ep;   /* publish so nested orch_fault_loop
                                                   * (live SSH attacker) services sotctl too */
                    bool shell_done = false;
                    while (!shell_done) {
                        /* sotNet -3--1 · drain any responder reply bytes parked
                         * in p2c between shell commands (orch lives in this nested
                         * loop during the interactive session · same IPC-buffer
                         * ordering rule · before the blocking shell Recv). */
                        orch_bytepipe_drain_p2c();
                        /* N2-T · drain inbound reply frames (in_p2c) → tcp_send_data. */
                        orch_bytepipe_drain_in_p2c();
                        /* SSH canary shell (Phase B) · R1 · hoist the busybox spawn
                         * OUT of the drain (SHELL_START only stashed the conn_id). */
                        {
                            uint16_t cid = 0;
                            if (orch_ssh_pending_take(&cid) >= 0)
                                orch_ssh_shell_run(cid);   /* enters the dispatcher */
                        }

                        sot_word_t shell_badge = 0;
                        /* N2-T · honeypot idle-pump in the operator/demo sub-loop:
                         * NBRecv so the inbound TCP stack stays live while orch waits
                         * between shell commands (otherwise an inbound SYN sits
                         * undrained during the scripted demo · no SYN-ACK).  shell_ep
                         * is unbadged and every real shell op label is >= 1, so a
                         * label-0 zero-length empty NBRecv is unambiguous "nothing
                         * pending" → pump sotnet_poll + tcp_timer_tick + sot_Yield
                         * (sotnet/tcp never touch the IPC buffer). */
                        sot_msg_nbrecv(shell_ep, &_m);
                        shell_badge = (sot_word_t)_m.badge;
                        _lbl_shell_info = _m.label; _len_shell_info = _m.len;
                        sot_word_t shell_op  = _lbl_shell_info;
                        if (shell_badge == 0) {
                            /* Empty NBRecv · the kernel zeroes the badge on a failed
                             * (no-message) NBRecv but leaves the MessageInfo/label
                             * STALE, so the OLD label==0 test was unreliable: a stale
                             * non-zero label (e.g. 17=DNS_INSTALL) busy-flooded that
                             * handler whenever orch sat in this loop (surfaced
                             * catastrophically on the F12 operator-console toggle).
                             * sotShell's cap is badged BADGE_SOTSHELL_OPERATOR, so
                             * shell_badge==0 is the reliable "nothing pending" signal.
                             * Pump the inbound TCP stack + yield, do NOT fall into the
                             * op-switch (it would NAK in a busy-loop · the bug that
                             * starved the netstack). */
                            extern int  sotnet_poll(void);
                            extern void tcp_timer_tick(void);
                            (void)sotnet_poll();
                            tcp_timer_tick();
                            /* honeypot reply path: the SSH banner/KEX/auth replies
                             * net-synth produces land in in_p2c — drain them here too,
                             * else an SSH attacker can't be served while the operator
                             * console (not orch_fault_loop) owns orch. */
                            orch_bytepipe_drain_in_p2c_pub();
                            orch_ssh_shell_kick_out();
                            /* P3 · second TSC anchor at first shell idle — the
                             * other per-clock host reference (one-shot). */
                            {
                                static int p3_shell_anchor_done = 0;
                                if (!p3_shell_anchor_done) {
                                    p3_shell_anchor_done = 1;
                                    sottrace_emit_tsc_anchor();
                                }
                            }
                            /* P3 · BLOCKER-2 · stream inbound OS events during
                             * the shell command window (self-gates on
                             * g_trace_live). */
                            sottrace_drain_to_serial();
                            sottrace_commit_tick();
                            orch_mgmt_poll();
                            sot_yield();
                            continue;
                        }
                        sot_word_t shell_len = _len_shell_info;
                        /* ORCH_OP_GETKEY / ORCH_OP_FB_PUTS are high-frequency
                         * operator-console poll/render ops (F12 toggle) — do NOT log
                         * them per-call or they flood the serial.  Everything else is
                         * logged. */
                        if (shell_op != ORCH_OP_GETKEY && shell_op != ORCH_OP_FB_PUTS &&
                            shell_op != ORCH_OP_QUERY_NET)
                            printf("[orch] sotShell sent op=%lu\n", (unsigned long)shell_op);

                        /* The operator console polls GETKEY / renders FB_PUTS in a
                         * TIGHT loop (the `watch` dashboard especially).  Those ops
                         * keep shell_badge != 0, so the idle branch's netstack pump
                         * never runs → an inbound SSH attacker's banner/KEX packets
                         * sit undrained and the connection times out (the reason
                         * `watch` broke the demo but the canary shell didn't).  Pump
                         * the netstack on these high-frequency ops too so the attacker
                         * is serviced while the operator watches. */
                        if (shell_op == ORCH_OP_GETKEY || shell_op == ORCH_OP_FB_PUTS) {
                            extern int  sotnet_poll(void);
                            extern void tcp_timer_tick(void);
                            (void)sotnet_poll();
                            tcp_timer_tick();
                            /* CRITICAL for the `watch`+SSH combo: drain net-synth's
                             * replies (the SSH banner/KEX/userauth + shell-start
                             * marker live in in_p2c).  The shell-window loop is where
                             * orch sits while the operator console is active; without
                             * this drain the banner is never tcp_send_data'd → the
                             * attacker "times out during banner exchange". */
                            orch_bytepipe_drain_in_p2c_pub();
                            orch_ssh_shell_kick_out();
                        }

                        if (shell_op == ORCH_OP_QUERY_STATUS) {
                            orch_status_reply_t reply;
                            sotbox_status_snapshot(&reply);

                            size_t nwords_r = sizeof(reply) / sizeof(sot_word_t);
                            sot_word_t *src_r = (sot_word_t *)&reply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_r; ++i) sot_msg_set(&_m, i, (uint64_t)(src_r[i]));
                            _m.label = 0;
                            _m.len = nwords_r;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell QUERY_STATUS served (%u entries)\n",
                                   reply.entry_count);
                        } else if (shell_op == ORCH_OP_PROMOTE_TIER) {
                            (void)shell_len;
                            orch_promote_msg_t pmsg;
                            pmsg.pid  = (int)sot_msg_get(&_m, 0);
                            pmsg.tier = (int)sot_msg_get(&_m, 1);
                            if (pmsg.pid < 1 || pmsg.pid > SOTBOX_MAX_SLOTS) {
                                printf("[orch] PROMOTE pid=%d out of range\n", pmsg.pid);
                                sot_msg_init(&_m, 0);
                                _m.label = 1;
                                _m.len = 0;
                                sot_msg_reply(&_m);
                            } else {
                                lucas_state_t *st = sotbox_get_slot(pmsg.pid - 1);
                                if (!st) {
                                    printf("[orch] PROMOTE pid=%d not found\n", pmsg.pid);
                                    sot_msg_init(&_m, 0);
                                    _m.label = 2;
                                    _m.len = 0;
                                    sot_msg_reply(&_m);
                                } else {
                                    printf("[orch] PROMOTE pid=%d tier %d -> %d\n",
                                           pmsg.pid, st->tier, pmsg.tier);
                                    const int recorded = lucas_set_tier(st, pmsg.tier) == 0;
                                    /* Anomaly audit trail · Path D */
                                    if (orch_get_anomaly_ep() != 0) {
                                        sot_msg_init(&_m, 0);
                                        sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)pmsg.pid));
                                        sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)ANOMALY_EV_OPERATOR_PROMOTE));
                                        sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)pmsg.tier));
                                        _m.label = ORCH_OP_ANOMALY_EVENT;
                                        _m.len = 3;
                                        sot_msg_call(orch_get_anomaly_ep(), &_m);
                                    }
                                    /* ANOMALY-DASHBOARD · also stash event in
                                     * orch's local ring so sotShell can read it
                                     * back via `anomaly-log`. */
                                    orch_anomaly_log_append((uint32_t)pmsg.pid,
                                                             (uint16_t)ANOMALY_EV_OPERATOR_PROMOTE,
                                                             (uint64_t)pmsg.tier, 0);
                                    sot_msg_init(&_m, 0);
                                    _m.label = recorded ? 0 : ORCH_PROMOTE_UNRECORDED;
                                    _m.len = 0;
                                    sot_msg_reply(&_m);
                                }
                            }
                        } else if (shell_op == ORCH_OP_QUERY_NET_FLOWS) {
                            orch_net_flows_reply_t net_reply;
                            memset(&net_reply, 0, sizeof(net_reply));
                            net_reply.flow_count = (uint32_t)sotnet_get_flows(
                                net_reply.flows, SOTNET_MAX_FLOWS);
                            size_t nwords_n = sizeof(net_reply) / sizeof(sot_word_t);
                            sot_word_t *src_n = (sot_word_t *)&net_reply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_n; ++i) sot_msg_set(&_m, i, (uint64_t)(src_n[i]));
                            _m.label = 0;
                            _m.len = nwords_n;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell QUERY_NET_FLOWS served (%u flows)\n",
                                   net_reply.flow_count);
                        } else if (orch_operator_fs_dispatch(shell_op, shell_len, &_m)) {
                            /* Filesystem handler has sent the console reply. */
                        } else if (shell_op == ORCH_OP_RWBIN_INSTALL) {
                            /* A2 · copy a binary (binstore name or sotfs path)
                             * into the writable on-disk store, then it shadows
                             * the read-only binstore at spawn time. */
                            orch_rwbin_install_req_t req;
                            memset(&req, 0, sizeof(req));
                            {
                                size_t nw = sizeof(req) / sizeof(sot_word_t);
                                if (shell_len < nw) nw = shell_len;
                                sot_word_t *dst = (sot_word_t *)&req;
                                for (size_t i = 0; i < nw; ++i) dst[i] = sot_msg_get(&_m, i);
                                req.src[sizeof(req.src) - 1]   = '\0';
                                req.dest[sizeof(req.dest) - 1] = '\0';
                            }
                            long n;
                            int rc = orch_program_install(req.src, req.dest, &n);
                            sot_msg_init(&_m, 0);
                            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)rc));
                            _m.label = rc == 0 ? 0 : 1;
                            _m.len = 1;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell RWBIN_INSTALL src=%s dest=%s · %ld bytes · rc=%d\n",
                                   req.src, req.dest, n, rc);
                        } else if (shell_op == ORCH_OP_SPAWN_BENCH) {
                            /* Perf benchmarks · spawn sotOs-bench_<name> with a
                             * copy of orch's STO endpoint as its argv[1]. */
                            orch_bench_req_t req;
                            memset(&req, 0, sizeof(req));
                            {
                                size_t nw = sizeof(req) / sizeof(sot_word_t);
                                if (shell_len < nw) nw = shell_len;
                                sot_word_t *dst = (sot_word_t *)&req;
                                for (size_t i = 0; i < nw; ++i) dst[i] = sot_msg_get(&_m, i);
                                req.name[sizeof(req.name) - 1] = '\0';
                            }
                            const char *binname = req.name[0] ? req.name : "sotOs-bench_baseline";
                            const void *bbytes = NULL; unsigned long bsize = 0; const char *bsrc = "?";
                            int lr = orch_program_load(binname, &bbytes, &bsize, &bsrc);
                            int rc = -1;
                            sot_cap_t bench_done_ep = 0;
                            if (lr == 0) {
                                extern sot_cap_t orch_get_sto_ep(void);
                                extern sot_cap_t orch_get_sto_listen_ep(void);
                                extern int orch_spawn_bench(const char *, const void *, unsigned long, sot_cap_t, sot_word_t, sot_cap_t *);
                                /* baseline only pings (badge irrelevant) → copy the
                                 * 0xA003 EP (badge 0).  The STO-session benches each
                                 * get a DISTINCT badge minted from the unbadged EP. */
                                sot_word_t bench_badge = 0;
                                if      (strstr(binname, "sto_ops")    != NULL) bench_badge = 0xB001;
                                else if (strstr(binname, "throughput") != NULL) bench_badge = 0xB002;
                                else if (strstr(binname, "sweep_cost") != NULL) bench_badge = 0xB003;
                                sot_cap_t bep = (bench_badge == 0)
                                              ? orch_get_sto_ep()          /* badged 0xA003 */
                                              : orch_get_sto_listen_ep();  /* unbadged · mint from */
                                rc = orch_spawn_bench(binname, bbytes, bsize, bep, bench_badge, &bench_done_ep);
                            } else {
                                printf("[orch] bench '%s' not found (rc=%d)\n", binname, lr);
                            }
                            sot_msg_init(&_m, 0);
                            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)rc));
                            _m.label = rc == 0 ? 0 : 1;
                            _m.len = 1;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell SPAWN_BENCH name=%s · rc=%d\n", binname, rc);
                            /* Isolation · block until the bench signals done on its
                             * done EP.  orch is unavailable to the shell meanwhile, so
                             * the demo pauses and the bench runs ALONE (no preemption
                             * from the shell · no concurrent STO clients) → clean
                             * numbers.  The bench reliably Sends after emitting its
                             * JSON; the Reply above already returned to the shell so
                             * there is no reply-cap conflict with this Recv. */
                            if (rc == 0 && bench_done_ep != 0) {
                                sot_msg_recv(bench_done_ep, &_m);
                                printf("[orch] bench '%s' · isolated run complete\n", binname);
                            }
                        } else if (shell_op == ORCH_OP_DNS_LIST) {
                            extern int dns_list(dns_list_entry_t *, int);
                            orch_dns_list_reply_t dns_reply;
                            memset(&dns_reply, 0, sizeof(dns_reply));
                            dns_reply.entry_count = (uint32_t)dns_list(dns_reply.entries, ORCH_DNS_MAX_ENTRIES);
                            size_t nwords_d = sizeof(dns_reply) / sizeof(sot_word_t);
                            sot_word_t *src_d = (sot_word_t *)&dns_reply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_d; ++i) sot_msg_set(&_m, i, (uint64_t)(src_d[i]));
                            _m.label = 0;
                            _m.len = nwords_d;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell DNS_LIST served (%u entries)\n",
                                   dns_reply.entry_count);
                        } else if (shell_op == ORCH_OP_DNS_INSTALL) {
                            char domain[64];
                            memset(domain, 0, sizeof(domain));
                            for (size_t i = 0; i < 8; ++i) {
                                sot_word_t w = sot_msg_get(&_m, i);
                                memcpy(domain + i * 8, &w, 8);
                            }
                            domain[63] = '\0';
                            uint32_t ip_be = (uint32_t)sot_msg_get(&_m, 8);
                            extern int dns_install(const char *, uint32_t);
                            int drc = dns_install(domain, ip_be);
                            sot_msg_init(&_m, 0);
                            _m.label = drc == 0 ? 0 : 1;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell DNS_INSTALL domain=%s rc=%d\n", domain, drc);
                        } else if (shell_op == ORCH_OP_SYNTH_RESPONSE) {
                            /* sotNet- Phase 3-C · synth server sends synthetic
                             * response back for a Tier 2 sotbox's sendto.
                             * Phase 3-D will enqueue in sotnet's pending-recv queue;
                             * Phase 3-C just logs the close-the-loop arrival. */
                            uint32_t pr_pid      = (uint32_t)sot_msg_get(&_m, 0);
                            uint32_t pr_src_ip   = (uint32_t)sot_msg_get(&_m, 1);
                            uint16_t pr_src_port = (uint16_t)sot_msg_get(&_m, 2);
                            uint32_t pr_body_len = (uint32_t)sot_msg_get(&_m, 3);
                            char pr_body[64 + 1];
                            memset(pr_body, 0, sizeof(pr_body));
                            if (pr_body_len > 64) pr_body_len = 64;
                            size_t pr_nwords = (pr_body_len + 7) / 8;
                            for (size_t i = 0; i < pr_nwords; ++i) {
                                sot_word_t w = sot_msg_get(&_m, 4 + i);
                                size_t chunk = (pr_body_len - i * 8 < 8)
                                               ? pr_body_len - i * 8 : 8;
                                memcpy(pr_body + i * 8, &w, chunk);
                            }
                            pr_body[pr_body_len] = '\0';
                            printf("[orch] synth→sotbox response · pid=%u src=%u.%u.%u.%u:%u body_len=%u body='%.40s%s'\n",
                                   pr_pid,
                                   pr_src_ip & 0xFF, (pr_src_ip >> 8) & 0xFF,
                                   (pr_src_ip >> 16) & 0xFF, (pr_src_ip >> 24) & 0xFF,
                                   ((pr_src_port & 0xFF) << 8) | ((pr_src_port >> 8) & 0xFF),
                                   pr_body_len, pr_body,
                                   pr_body_len > 40 ? "..." : "");
                            /*  Phase 3-D-2 · stash payload in sotnet pending_recv
                             * queue keyed by (pid, src_ip, src_port); LUCAS recvfrom
                             * dispatch (-D-3) will dequeue on next syscall. */
                            {
                                uint8_t src_ip[4] = {
                                    (uint8_t)(pr_src_ip & 0xFF),
                                    (uint8_t)((pr_src_ip >> 8) & 0xFF),
                                    (uint8_t)((pr_src_ip >> 16) & 0xFF),
                                    (uint8_t)((pr_src_ip >> 24) & 0xFF),
                                };
                                sotnet_recv_enqueue(pr_pid, src_ip, pr_src_port,
                                                    (const uint8_t *)pr_body,
                                                    (size_t)pr_body_len);
                            }
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_SYNTH_TRIGGER) {
                            /* sotNet- Phase 3-D-2 · operator-driven synth
                             * redirect demo · sotShell `synth-trigger` cmd.
                             * Synthesize a Tier 2 sendto-style redirect using
                             * the operator pid anomaly (99 · same convention
                             * as the synthetic boot trigger in synth.c). */
                            uint32_t pt_ip_be   = (uint32_t)sot_msg_get(&_m, 0);
                            uint16_t pt_port_be = (uint16_t)sot_msg_get(&_m, 1);
                            printf("[orch] sotShell SYNTH_TRIGGER dst=%u.%u.%u.%u:%u\n",
                                   pt_ip_be & 0xFF, (pt_ip_be >> 8) & 0xFF,
                                   (pt_ip_be >> 16) & 0xFF, (pt_ip_be >> 24) & 0xFF,
                                   ((pt_port_be & 0xFF) << 8) | ((pt_port_be >> 8) & 0xFF));
                            synth_record_redirect(/*pid=*/99, pt_ip_be,
                                                    pt_port_be, /*len=*/16);
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_SYNTH_QUEUE_DUMP) {
                            /*  Phase 3-D-2 · sotShell `synth-queue` cmd:
                             * dump in-orch sotnet pending_recv table.  No
                             * payload either direction · printing happens
                             * orch-side via sotnet_recv_dump(). */
                            printf("[orch] sotShell SYNTH_QUEUE_DUMP\n");
                            sotnet_recv_dump();
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_SYNTH_INSTALL) {
                            /* -3- · relay an operator response_profile-install to the
                             * synth server (NBSend · fire-and-forget · same
                             * non-blocking pattern as the redirect path · must
                             * NOT sot_Call here, which would clobber the
                             * implicit reply cap to sotShell). */
                            extern void synth_install_emit(uint32_t, uint16_t, uint32_t);
                            uint32_t pl_ip_be   = (uint32_t)sot_msg_get(&_m, 0);
                            uint16_t pl_port_be = (uint16_t)sot_msg_get(&_m, 1);
                            uint32_t pl_kind    = (uint32_t)sot_msg_get(&_m, 2);
                            printf("[orch] sotShell SYNTH_INSTALL dst=%u.%u.%u.%u:%u kind=%u\n",
                                   pl_ip_be & 0xFF, (pl_ip_be >> 8) & 0xFF,
                                   (pl_ip_be >> 16) & 0xFF, (pl_ip_be >> 24) & 0xFF,
                                   ((pl_port_be & 0xFF) << 8) | ((pl_port_be >> 8) & 0xFF),
                                   pl_kind);
                            synth_install_emit(pl_ip_be, pl_port_be, pl_kind);
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_QUERY_ANOMALY_LOG) {
                            orch_anomaly_log_reply_t slog_reply;
                            /* S-PID · attaches the OBSD- display_pid the sotbox sees
                             * through getpid() at snapshot/read time, so the on-wire
                             * producer side (orch_anomaly_log_append) keeps storing
                             * only synthetic_pid · the load-bearing ring/state index. */
                            orch_anomaly_log_read_reply(&slog_reply);
                            size_t nwords_s = sizeof(slog_reply) / sizeof(sot_word_t);
                            sot_word_t *src_s = (sot_word_t *)&slog_reply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_s; ++i) sot_msg_set(&_m, i, (uint64_t)(src_s[i]));
                            _m.label = 0;
                            _m.len = nwords_s;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell QUERY_ANOMALY_LOG served (%u entries)\n",
                                   slog_reply.count);
                        } else if (shell_op == ORCH_OP_QUERY_TRACE_RING) {
                            sotguard_event_t recent[ORCH_TRACE_REPLY_MAX];
                            uint32_t total = 0;
                            uint32_t n = sottrace_peek_recent(recent,
                                            ORCH_TRACE_REPLY_MAX, &total);
                            orch_trace_reply_t tr;
                            memset(&tr, 0, sizeof(tr));
                            tr.count = n;
                            tr.total = total;
                            for (uint32_t k = 0; k < n; ++k) {
                                const sotguard_event_t *e = &recent[k];
                                tr.entries[k].seq  = e->timestamp;
                                tr.entries[k].pid  = e->pid;
                                tr.entries[k].kind = e->type;
                                tr.entries[k].pad  = e->conn_id;  /* v1 · session correlation id */
                                switch (e->type) {
                                    case SG_EV_SYSCALL_ENTER:
                                        tr.entries[k].a = e->detail.syscall.sysno;
                                        tr.entries[k].b = e->detail.syscall.args[0];
                                        break;
                                    case SG_EV_SYSCALL_EXIT:
                                        tr.entries[k].a = e->detail.syscall.sysno;
                                        tr.entries[k].b = (uint64_t)e->detail.syscall.ret;
                                        break;
                                    case SG_EV_TIER_ASSIGN:
                                        tr.entries[k].a = e->detail.tier.old_tier;
                                        tr.entries[k].b = e->detail.tier.new_tier;
                                        break;
                                    case SG_EV_LIFECYCLE_STATE:
                                        tr.entries[k].a = e->detail.tier.old_tier;
                                        tr.entries[k].b = e->detail.tier.new_tier;
                                        break;
                                    case SG_EV_DNS_LOOKUP:
                                        tr.entries[k].a = e->detail.dns.ip_be;
                                        break;
                                    case SG_EV_INBOUND_ACCEPT:
                                        tr.entries[k].a = e->detail.net.ip_be;
                                        tr.entries[k].b = ((uint64_t)e->detail.net.port_be << 16)
                                                          | e->detail.net.pad;
                                        break;
                                    case SG_EV_CONN_CLOSE:
                                        tr.entries[k].a = e->detail.net.len;      /* rx */
                                        tr.entries[k].b = e->detail.net.ip_be;    /* tx */
                                        break;
                                    default: break;
                                }
                            }
                            size_t nwords_tr = sizeof(tr) / sizeof(sot_word_t);
                            sot_word_t *src_tr = (sot_word_t *)&tr;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_tr; ++i) sot_msg_set(&_m, i, (uint64_t)(src_tr[i]));
                            _m.label = 0;
                            _m.len = nwords_tr;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell QUERY_TRACE_RING served (%u of %u)\n",
                                   tr.count, tr.total);
                        } else if (shell_op == ORCH_OP_TRACE_LIVE) {
                            /* MR(0) bits: 1=live drain (serial), 2=render the clean
                             * dashboard feed to the framebuffer, 4=quiet (suppress the
                             * per-packet/syscall/mmap firehose), 8=force live text
                             * to COM1 for a serial operator's `watch`, 16=render the
                             * drain as OCSF-shaped NDJSON instead of the human line
                             * (SIEM / Graph Hunter ingest · see TRACE_LIVE_JSON_BIT
                             * in sotshell/commands_observe.c — it must not share bit
                             * 8 with the serial-watch selector). */
                            sot_word_t m = sot_msg_get(&_m, 0);
                            g_trace_live  = (m & 1u) ? 1 : 0;
                            g_trace_to_fb = (m & 2u) ? 1 : 0;
                            g_orch_quiet  = (m & 4u) ? 1 : 0;
                            g_trace_json  = (m & 16u) ? 1 : 0;
                            extern int com2_present(void);
                            extern void com2_trace_sink(const char *line);
                            /* Restore the configured multi-pane route on OFF
                             * or ordinary `sottrace on`; serial watch overrides
                             * it only for the duration of that command. */
                            if (m & 8u) sottrace_set_text_sink(NULL);
                            else sottrace_set_text_sink(com2_present() ? com2_trace_sink : NULL);
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                            printf("[orch] sottrace live drain %s%s%s%s\n",
                                   g_trace_live ? "ON" : "OFF",
                                   g_trace_to_fb ? " +fb" : "",
                                   g_orch_quiet ? " +quiet" : "",
                                   g_trace_json ? " +json" : "");
                            /* The serial is not atomic between processes: with no
                             * dedicated sink the drain shares COM1 with sotshell and
                             * the guest, and a concurrent printf can cut a line in
                             * half.  That merely uglifies the human format, but it
                             * makes a JSON line unparsable — so say so loudly rather
                             * than hand a consumer a stream that is silently corrupt. */
                            if (g_trace_json && !sottrace_has_text_sink())
                                printf("[orch] WARNING · structured export is sharing COM1 · "
                                       "other processes' printfs WILL corrupt JSON lines. "
                                       "Boot with a second serial (just run-3pane / "
                                       "-serial file:...) so the drain owns COM2.\n");
                        } else if (shell_op == ORCH_OP_QUERY_TRACE_PAYLOAD) {
                            /* sottrace payload <conn_id> · paginated dump of the
                             * T8 forensic capture store. MR(0)=conn_id, MR(1)=offset
                             * with bit31 = stream selector (0=IN, 1=OUT); cap=4096
                             * so bit31 of a real offset is always free (no MR(2)). */
                            uint16_t conn_id = (uint16_t)sot_msg_get(&_m, 0);
                            uint32_t raw = (uint32_t)sot_msg_get(&_m, 1);
                            int dir = (raw >> 31) & 1;
                            uint32_t offset = raw & 0x7fffffffu;
                            const sottrace_capture_t *c = sottrace_capture_get(conn_id);
                            orch_trace_payload_reply_t pr;
                            memset(&pr, 0, sizeof(pr));
                            pr.conn_id = conn_id;
                            if (c) {
                                const uint8_t *src_buf = (dir == SOTTRACE_DIR_OUT) ? c->buf_out : c->buf;
                                uint32_t       src_len = (dir == SOTTRACE_DIR_OUT) ? c->len_out : c->len;
                                uint32_t       src_drp = (dir == SOTTRACE_DIR_OUT) ? c->dropped_out : c->dropped;
                                pr.found = 1; pr.total_len = src_len; pr.dropped = src_drp;
                                if (offset < src_len) {
                                    uint32_t avail = src_len - offset;
                                    pr.page_len = avail < ORCH_TRACE_PAYLOAD_PAGE ? avail : ORCH_TRACE_PAYLOAD_PAGE;
                                    memcpy(pr.page, src_buf + offset, pr.page_len);
                                }
                            }
                            size_t nw = sizeof(pr) / sizeof(sot_word_t);
                            sot_word_t *src = (sot_word_t *)&pr;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nw; ++i) sot_msg_set(&_m, i, (uint64_t)(src[i]));
                            _m.label = 0;
                            _m.len = nw;
                            sot_msg_reply(&_m);
                            printf("[orch] QUERY_TRACE_PAYLOAD conn=%u found=%u total=%u page=%u\n",
                                   conn_id, pr.found, pr.total_len, pr.page_len);
                        } else if (shell_op == ORCH_OP_QUERY_TRACE_GRAPH) {
                            /* sottrace graph · paginated dump of the process->file
                             * FS-mutation graph. MR(0)=1 raw dump (else sotboxes
                             * only); MR(1)=offset; build on offset==0. */
                            static char g_graph_buf[32 * 1024];
                            static uint32_t g_graph_len = 0;
                            uint32_t offset = (uint32_t)sot_msg_get(&_m, 1);
                            if (offset == 0)
                                g_graph_len = (uint32_t)sottrace_graph_build(
                                    g_graph_buf, sizeof(g_graph_buf),
                                    sot_msg_get(&_m, 0) == 1);
                            orch_trace_payload_reply_t gr;
                            memset(&gr, 0, sizeof(gr));
                            gr.found = 1;
                            gr.total_len = g_graph_len;
                            if (offset < g_graph_len) {
                                uint32_t avail = g_graph_len - offset;
                                gr.page_len = avail < ORCH_TRACE_PAYLOAD_PAGE ? avail : ORCH_TRACE_PAYLOAD_PAGE;
                                memcpy(gr.page, g_graph_buf + offset, gr.page_len);
                            }
                            size_t nwg = sizeof(gr) / sizeof(sot_word_t);
                            sot_word_t *srcg = (sot_word_t *)&gr;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwg; ++i) sot_msg_set(&_m, i, (uint64_t)(srcg[i]));
                            _m.label = 0;
                            _m.len = nwg;
                            sot_msg_reply(&_m);
                            printf("[orch] QUERY_TRACE_GRAPH offset=%u total=%u page=%u\n",
                                   offset, gr.total_len, gr.page_len);
                        } else if (shell_op == ORCH_OP_TPM_PCRS) {
                            /* OBSD- · operator reads PCR 8/9/10 (sotBoot bank). */
                            orch_tpm_pcrs_reply_t tpm_reply;
                            memset(&tpm_reply, 0, sizeof(tpm_reply));
                            if (tpm_is_available()) {
                                tpm_reply.available = 1;
                                (void)tpm_pcr_read(8,  tpm_reply.pcr8);
                                (void)tpm_pcr_read(9,  tpm_reply.pcr9);
                                (void)tpm_pcr_read(10, tpm_reply.pcr10);
                            }
                            size_t nwords_t = sizeof(tpm_reply) / sizeof(sot_word_t);
                            sot_word_t *src_t = (sot_word_t *)&tpm_reply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_t; ++i) sot_msg_set(&_m, i, (uint64_t)(src_t[i]));
                            _m.label = 0;
                            _m.len = nwords_t;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell TPM_PCRS served (available=%u)\n",
                                   (unsigned)tpm_reply.available);
                        } else if (shell_op == ORCH_OP_TPM_QUOTE) {
                            /* OBSD- · operator requests TPM quote over a nonce.
                             * MR(0) = nonce_len (bytes, 0..TPM_QUOTE_MAX_NONCE),
                             * MR(1..) = nonce bytes packed 8/word. */
                            uint32_t nonce_len = (uint32_t)sot_msg_get(&_m, 0);
                            if (nonce_len > TPM_QUOTE_MAX_NONCE) {
                                nonce_len = TPM_QUOTE_MAX_NONCE;
                            }
                            uint8_t nonce_buf[TPM_QUOTE_MAX_NONCE];
                            memset(nonce_buf, 0, sizeof(nonce_buf));
                            size_t nonce_words = (nonce_len + 7) / 8;
                            for (size_t i = 0; i < nonce_words; ++i) {
                                sot_word_t w = sot_msg_get(&_m, 1 + i);
                                size_t chunk = (nonce_len - i * 8 < 8)
                                               ? nonce_len - i * 8 : 8;
                                memcpy(nonce_buf + i * 8, &w, chunk);
                            }
                            orch_tpm_quote_reply_t qreply;
                            memset(&qreply, 0, sizeof(qreply));
                            if (tpm_is_available()) {
                                size_t sig_size = TPM_QUOTE_MAX_SIG_BYTES;
                                int qrc = tpm_quote(nonce_buf, (size_t)nonce_len,
                                                    qreply.sig, &sig_size);
                                if (qrc == 0) {
                                    qreply.available = 1;
                                    if (sig_size > TPM_QUOTE_MAX_SIG_BYTES) {
                                        sig_size = TPM_QUOTE_MAX_SIG_BYTES;
                                    }
                                    qreply.sig_len = (uint32_t)sig_size;
                                }
                            }
                            size_t nwords_q = sizeof(qreply) / sizeof(sot_word_t);
                            sot_word_t *src_q = (sot_word_t *)&qreply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nwords_q; ++i) sot_msg_set(&_m, i, (uint64_t)(src_q[i]));
                            _m.label = 0;
                            _m.len = nwords_q;
                            sot_msg_reply(&_m);
                            printf("[orch] sotShell TPM_QUOTE served (available=%u sig_len=%u nonce_len=%u)\n",
                                   (unsigned)qreply.available,
                                   (unsigned)qreply.sig_len,
                                   (unsigned)nonce_len);
                        } else if (shell_op == ORCH_OP_DUMP_HEAP) {
                            /* sotGuard live-dump · capture [brk_base, brk_top) of
                             * the target sotbox into a sotfs file.  Reply payload
                             * is orch_dump_heap_reply_t (bytes_dumped + brk range).
                             *
                             * The 1 MiB static buffer caps memory · larger heaps
                             * are truncated; bytes_dumped reflects the actual
                             * write length so callers can detect truncation by
                             * comparing against (brk_top - brk_base). */
                            orch_dump_heap_msg_t dmsg;
                            memset(&dmsg, 0, sizeof(dmsg));
                            {
                                size_t nw = sizeof(dmsg) / sizeof(sot_word_t);
                                if (shell_len < nw) nw = shell_len;
                                sot_word_t *dst = (sot_word_t *)&dmsg;
                                for (size_t i = 0; i < nw; ++i) dst[i] = sot_msg_get(&_m, i);
                                dmsg.out_path[sizeof(dmsg.out_path) - 1] = '\0';
                            }

                            orch_dump_heap_reply_t dreply;
                            memset(&dreply, 0, sizeof(dreply));

                            lucas_state_t *tgt = NULL;
                            if (dmsg.target_pid >= 1 &&
                                dmsg.target_pid <= (uint32_t)SOTBOX_MAX_SLOTS) {
                                tgt = sotbox_get_slot((int)dmsg.target_pid - 1);
                            }
                            if (!tgt || tgt->slot_index < 0) {
                                dreply.bytes_dumped = -3; /* -ESRCH */
                                printf("[dump-heap] pid=%u not found\n",
                                       (unsigned)dmsg.target_pid);
                            } else {
                                dreply.brk_base = (uint64_t)tgt->brk_base;
                                dreply.brk_top  = (uint64_t)tgt->brk_top;
                                /* Static 1 MiB scratch buffer · no malloc,
                                 * shared across invocations (single-threaded
                                 * dispatch loop · safe). */
                                static uint8_t dump_buf[1024 * 1024];
                                size_t size = 0;
                                if (tgt->brk_top > tgt->brk_base) {
                                    size = (size_t)(tgt->brk_top - tgt->brk_base);
                                }
                                if (size > sizeof(dump_buf)) {
                                    size = sizeof(dump_buf);
                                }
                                if (size == 0) {
                                    /* Empty heap · still install a zero-byte file
                                     * so the caller observes the snapshot. */
                                    int pr = lucas_sotfs_install(dmsg.out_path,
                                                                dump_buf, 0);
                                    if (pr != 0) {
                                        dreply.bytes_dumped = -5; /* -EIO */
                                        printf("[dump-heap] pid=%u install failed rc=%d\n",
                                               (unsigned)dmsg.target_pid, pr);
                                    } else {
                                        dreply.bytes_dumped = 0;
                                        printf("[dump-heap] pid=%u bytes=0 path=%s (empty heap)\n",
                                               (unsigned)dmsg.target_pid,
                                               dmsg.out_path);
                                    }
                                } else if (lucas_copy_from_client(
                                               tgt, (uintptr_t)tgt->brk_base,
                                               dump_buf, size) != 0) {
                                    dreply.bytes_dumped = -14; /* -EFAULT */
                                    printf("[dump-heap] pid=%u read failed at brk_base=0x%lx size=%zu\n",
                                           (unsigned)dmsg.target_pid,
                                           (unsigned long)tgt->brk_base, size);
                                } else {
                                    int pr = lucas_sotfs_install(dmsg.out_path,
                                                                dump_buf, size);
                                    if (pr != 0) {
                                        dreply.bytes_dumped = -5; /* -EIO */
                                        printf("[dump-heap] pid=%u install failed rc=%d\n",
                                               (unsigned)dmsg.target_pid, pr);
                                    } else {
                                        dreply.bytes_dumped = (int64_t)size;
                                        printf("[dump-heap] pid=%u bytes=%zu path=%s\n",
                                               (unsigned)dmsg.target_pid, size,
                                               dmsg.out_path);
                                    }
                                }
                            }

                            size_t nw_dh = sizeof(dreply) / sizeof(sot_word_t);
                            sot_word_t *src_dh = (sot_word_t *)&dreply;
                            sot_msg_init(&_m, 0);
                            for (size_t i = 0; i < nw_dh; ++i) sot_msg_set(&_m, i, (uint64_t)(src_dh[i]));
                            _m.label = 0;
                            _m.len = nw_dh;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_SPAWN) {
                            /* sotShell-driven SPAWN · used by `python "code"`
                             * and `inject-script <path>`.  Mirrors the listen_ep
                             * SPAWN handler · enters orch_fault_loop after the
                             * sotbox is up, returns here when the sotbox exits.
                             * The shell command window resumes after that. */
                            orch_spawn_msg_t s_msg;
                            memset(&s_msg, 0, sizeof(s_msg));
                            {
                                size_t snwords = sizeof(s_msg) / sizeof(sot_word_t);
                                if (shell_len > snwords) shell_len = snwords;
                                sot_word_t *s_dst = (sot_word_t *)&s_msg;
                                for (size_t i = 0; i < shell_len; ++i)
                                    s_dst[i] = sot_msg_get(&_m, i);
                            }
                            s_msg.binname[ORCH_SPAWN_BINNAME_BYTES - 1] = '\0';

                            const char *s_argv[16];
                            {
                                size_t off = 0;
                                int n = 0;
                                while (n < (int)s_msg.argc && n < 15) {
                                    s_argv[n] = s_msg.argv_pool + off;
                                    size_t sl = 0;
                                    while (off + sl < ORCH_SPAWN_ARGV_BYTES &&
                                           s_msg.argv_pool[off + sl] != '\0') {
                                        ++sl;
                                    }
                                    off += sl + 1;
                                    if (off > ORCH_SPAWN_ARGV_BYTES) break;
                                    ++n;
                                }
                                s_argv[n] = NULL;
                                if (n == 0) {
                                    s_argv[0] = s_msg.binname;
                                    s_argv[1] = NULL;
                                }
                            }

                            const void *s_elf = NULL;
                            unsigned long s_elf_size = 0;
                            const char  *s_elf_src  = "?";
                            if (orch_program_load(s_msg.binname, &s_elf,
                                               &s_elf_size, &s_elf_src) != 0) {
                                printf("[orch] sotShell SPAWN '%s' not found (binstore/sotfs/CPIO)\n",
                                       s_msg.binname);
                                sot_msg_init(&_m, 0);
                                _m.label = 2;
                                _m.len = 0;
                                sot_msg_reply(&_m);
                            } else {
                                printf("[orch] sotShell SPAWN '%s' · %lu bytes · argv[0]=%s\n",
                                       s_msg.binname, s_elf_size,
                                       s_argv[0] ? s_argv[0] : "(null)");
                                vfs_set_profile((int)s_msg.profile);
                                vfs_set_tier((int)s_msg.initial_tier);
                                int s_rc = sotbox_init(s_elf, s_elf_size, s_argv,
                                                       (int)s_msg.initial_tier,
                                                       s_msg.pledge,
                                                       (s_msg.trusted != 0));
                                printf("[orch] sotShell SPAWN '%s' sotbox_init rc=%d\n",
                                       s_msg.binname, s_rc);
                                /* PR 5/6/7 · same shadow-announce as the
                                 * root SPAWN path above · see that handler
                                 * for rationale.  PR 7 dropped the
                                 * PROCD_TAKEOVER_SPAWN gate · the announce
                                 * is now unconditional. */
                                if (s_rc == 0) {
                                    extern int orch_procd_spawn(uint64_t,
                                                                  uint32_t,
                                                                  int,
                                                                  const char *const argv[],
                                                                  proc_tier_t,
                                                                  uint64_t,
                                                                  uint32_t,
                                                                  const char *,
                                                                  uint32_t *,
                                                                  uint32_t *);
                                    uint32_t procd_slot = 0, procd_synthetic_pid = 0;
                                    /* `s_argv &&` dropped · same always-true
                                     * array-address term as above. */
                                    const char *s_spawn_comm = orch_basename(
                                        (s_msg.argc > 0 && s_argv[0])
                                            ? s_argv[0] : s_msg.binname);
                                    /* PR 6 carry-over · sotShell-nested
                                     * SPAWN should pass sotShell's procd slot
                                     * as the parent, but sotShell's slot is
                                     * not tracked: it has none (see
                                     * TODO(procd-parent) in procd_client.c).  Pass 0
                                     * for now so the new sotbox parents to
                                     * init; procd treats 0 as "no parent". */
                                    int pd_rc = orch_procd_spawn(
                                        0, 0,
                                        (int)s_msg.argc, s_argv,
                                        (proc_tier_t)s_msg.initial_tier,
                                        pledge_effective(s_msg.pledge),  /* 0 means PLEDGE_ALL */
                                        /* caller_slot · 0 = init */ 0,
                                        s_spawn_comm,
                                        &procd_slot, &procd_synthetic_pid);
                                    if (pd_rc < 0) {
                                        printf("[orch] procd OP_SPAWN announce failed rc=%d · sotbox still spawned\n",
                                               pd_rc);
                                    } else {
                                        printf("[orch] procd announced slot=%u synthetic_pid=%u\n",
                                               procd_slot, procd_synthetic_pid);
                                        /* PR 6 · stash procd_slot · see
                                         * root-driven SPAWN handler above. */
                                        lucas_state_t *st = sotbox_get_slot(0);
                                        if (st) st->procd_slot = procd_slot;
                                    }
                                }
                                sot_msg_init(&_m, 0);
                                _m.label = s_rc != 0 ? 1 : 0;
                                _m.len = 0;
                                sot_msg_reply(&_m);
                                if (s_rc == 0) {
                                    printf("[orch] sotShell SPAWN entering fault loop\n");
                                    orch_fault_loop(orch_get_fault_ep());
                                    printf("[orch] sotShell SPAWN fault loop returned · resuming shell\n");
                                    sotbox_reset_primary();
                                    /* P4b · stats heartbeat: at the FIRST spawn (start
                                     * anchor, S4) + every STATS_EVERY after. Fires at the
                                     * post-reap point so free_arenas/live_sotbox are at
                                     * steady-state (no in-flight sibling). */
                                    ++g_soak_spawn_count;
                                    if (g_soak_spawn_count == 1 ||
                                        g_soak_spawn_count % STATS_EVERY == 0)
                                        orch_emit_stats(g_soak_spawn_count);
                                }
                            }
                        } else if (shell_op == SOTOS_OP_SIMREBOOT) {
                            /*  · PR 7 · sotShell-driven userspace-only reset
                             * cascade.  Drives sotfs CHECKPOINT write + replay
                             * apply in orch's vspace (where sotfs is linked).
                             * See src/orch/simreboot.c for the 5-phase logic
                             * + scope-reduction rationale. */
                            extern int orch_simreboot_cascade(void);
                            printf("[orch] sotShell SOTOS_OP_SIMREBOOT · invoking cascade\n");
                            int sr_rc = orch_simreboot_cascade();
                            /* A2 · persistence proof · re-read the rwbinstore
                             * index from disk after the reset boundary so the
                             * post-cascade "ready · N entries" line proves any
                             * installed binaries survived (analogue of Phase 5
                             * WAL replay for the writable binary store). */
                            rwbinstore_reinit();
                            sot_msg_init(&_m, 0);
                            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)sr_rc));
                            _m.label = sr_rc != 0 ? 1 : 0;
                            _m.len = 1;
                            sot_msg_reply(&_m);
                            printf("[orch] simreboot cascade returned rc=%d\n", sr_rc);
                        } else if (orch_demo_dispatch(shell_op, true)) {
                            /* Recognized command replied and drained its workload. */
                        } else if (shell_op == ORCH_OP_SOTCTL) {
                            /* world-#3 native operator plane · spawn the NATIVE sotctl
                             * binary (sotcrt+sotlibc+sotruntime) for the chosen content
                             * op and serve its sotabi render-stream.  Bounded — the binary
                             * exits at stream EOF — so this is NOT captive.  MR1 = the
                             * SOTABI_OP_* content op (default SESSIONS).  Unlike doom we
                             * reply HERE (orch_spawn_sotctl_pool does not reply to sotShell). */
                            sot_word_t slen = _len_shell_info;
                            g_sotctl_op  = (slen >= 2) ? (int)sot_msg_get(&_m, 1) : SOTABI_OP_SESSIONS;
                            g_sotctl_arg = (slen >= 3) ? (uint32_t)sot_msg_get(&_m, 2) : 0;
                            orch_spawn_sotctl_pool();
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_GLIBC) {
                            /* compat-host · glibc-static probe at Tier-0 · same contract. */
                            orch_handle_glibc();
                        } else if (shell_op == ORCH_OP_GNU) {
                            /* compat-host · GNU coreutils/grep/sed/gawk at Tier-0 · same contract. */
                            orch_handle_gnu();
                        } else if (shell_op == ORCH_OP_DAVE) {
                            /* daVE Hito 1a · un PE32+ x64 como caja de ABI NT. */
                            orch_handle_dave();
                        } else if (shell_op == ORCH_OP_DAVE_RUN) {
                            char nm[64];
                            memset(nm, 0, sizeof(nm));
                            for (int k = 0; k < 8; ++k) { sot_word_t w = sot_msg_get(&_m, k); memcpy(nm + k * 8, &w, 8); }
                            orch_handle_dave_run(nm);
                        } else if (shell_op == ORCH_OP_DAVE_LIST) {
                            orch_handle_dave_list();
                        } else if (shell_op == ORCH_OP_DAVE_DEMO) {
                            /* `dave demo` · el subconjunto que se ve en pantalla. */
                            orch_handle_dave_demo();
                        } else if (shell_op == ORCH_OP_LINUX_BINS) {
                            orch_handle_linux_bins();
                        } else if (shell_op == ORCH_OP_GLIBCDYN) {
                            /* compat-host · glibc-dynamic PIE via real ld-linux · same contract. */
                            orch_handle_glibcdyn();
                            /* …y el binario de una IMAGEN OCI de verdad · el
                             * mismo contrato, que es justo el punto: una
                             * sotBox ya es lo que un contenedor quiere ser. */
                            orch_handle_oci();
                        } else if (shell_op == ORCH_OP_INSTALL) {
                            /* install-arc P0.2 · dpkg-deb -x extracts a real tree to /tmp · same contract. */
                            orch_handle_install();
                        } else if (shell_op == ORCH_OP_EGRESS_DNS) {
                            /* internet-egress Phase 1 · dnsprobe Tier-0e (real DNS
                             * forward example.com) + Tier-2 (canary synth) · same
                             * spawn-reply-run-loop contract; the demo's cmd_egress_dns
                             * routes here (shell-window loop, NOT the switch(op) site). */
                            orch_handle_egress_dns();
                        } else if (shell_op == ORCH_OP_EGRESS_HTTP) {
                            /* internet-egress Phase 1 · END-TO-END · a Tier-0e
                             * busybox `wget http://example.com` does the full real
                             * DNS-forward + TCP connect + HTTP fetch.  Routed here
                             * from cmd_egress_http (shell-window loop). */
                            orch_handle_egress_http();
                        } else if (shell_op == ORCH_OP_EGRESS_INSTALL) {
                            /* egress · download a real .deb over verified HTTPS →
                             * dpkg-deb -x.  Routed from cmd_egress_install. */
                            orch_handle_egress_install();
                        } else if (shell_op == ORCH_OP_EGRESS_PYTHON) {
                            /* egress · real CPython HTTPS GET (in-process _ssl).
                             * Routed from cmd_egress_python (pip foundation). */
                            orch_handle_egress_python();
                        } else if (shell_op == ORCH_OP_ARENA_CHURN) {
                            /* arena reclaim validation · routed from cmd_arena_churn. */
                            orch_handle_arena_churn();
                        } else if (shell_op == ORCH_OP_EGRESS_PIP) {
                            /* FULL pip install · pip --version + pip install six over
                             * the verified egress · routed from cmd_egress_pip. */
                            orch_handle_egress_pip();
                        } else if (shell_op == ORCH_OP_EGRESS_PIPDEPS) {
                            /* pip install requests + deps · routed from cmd_egress_pipdeps. */
                            orch_handle_egress_pipdeps();
                        } else if (shell_op == ORCH_OP_TOOLS_FS) {
                            /* real GNU tar+coreutils fs battery · routed from cmd_tools_fs. */
                            orch_handle_toolsfs();
                        } else if (shell_op == ORCH_OP_PY_E2E) {
                            /* python real e2e · routed from cmd_py_e2e. */
                            orch_handle_py_e2e();
                        } else if (shell_op == ORCH_OP_EGRESS_PIP_BUILD) {
                            /* pip BUILD from sdist · setuptools build_wheel in-process
                             * · routed from cmd_egress_pip_build. */
                            orch_handle_egress_pip_build();
                        } else if (shell_op == ORCH_OP_DOOMWL) {
                            /* v2.3-M5 · Doom over REAL Wayland (wl_shm).  Same
                             * spawn-reply-run-loop contract as doom; the demo's
                             * cmd_doomwl routes here (shell-window loop). */
                            orch_handle_doomwl();
                        } else if (shell_op == ORCH_OP_GTKSPIKE) {
                            /* v2.4 · GTK3 over REAL Wayland spike · same contract. */
                            orch_handle_gtkspike();
                        } else if (shell_op == ORCH_OP_GTK3DEMO) {
                            /* v2.x · unmodified off-the-shelf gtk3-demo · same contract. */
                            orch_handle_gtk3demo();
                        } else if (shell_op == ORCH_OP_WIDGETFACTORY) {
                            /* #2 · unmodified off-the-shelf gtk3-widget-factory · same contract. */
                            orch_handle_widgetfactory();
                        } else if (shell_op == ORCH_OP_SYSCALLTEST) {
                            /* ADR 0008 · gVisor syscall oracle.  This chain is
                             * the one the OPERATOR CONSOLE reaches (orch is in a
                             * nested loop while the interactive shell runs), and
                             * the oracle is an operator command — so it has to
                             * be dispatched here as well as in the main loop, or
                             * `syscalltest` NAKs with "unexpected op" from a
                             * console where every other command works. */
                            char flt[SOTOS_SYSCALLTEST_FILTER_MAX + 1];
                            memset(flt, 0, sizeof(flt));
                            if (_len_shell_info >= SOTOS_SYSCALLTEST_FILTER_WORDS) {
                                for (int w = 0; w < SOTOS_SYSCALLTEST_FILTER_WORDS; ++w) {
                                    sot_word_t word = sot_msg_get(&_m, w);
                                    memcpy(flt + w * 8, &word, 8);
                                }
                            }
                            orch_handle_syscalltest(flt);
                        } else if (shell_op == ORCH_OP_MAPFIXED) {
                            /* Wine-prep · MAP_FIXED-low gate fixture · same contract. */
                            orch_handle_mapfixed();
                        } else if (shell_op == ORCH_OP_WINE) {
                            /* Wine M1 · wine hello.exe (real wineboot path) · same contract. */
                            orch_handle_wine(0);
                        } else if (shell_op == ORCH_OP_WINE_CRT) {
                            /* Wine M2 · wine hello_crt.exe (real msvcrt printf/malloc PE). */
                            g_wine_pe = 1; orch_handle_wine(1); g_wine_pe = 0;
                        } else if (shell_op == ORCH_OP_WINE_GUI) {
                            /* Wine GUI · wine hello_gui.exe (Win32 window → winewayland). */
                            g_wine_pe = 2; orch_handle_wine(1); g_wine_pe = 0;
                        } else if (shell_op == ORCH_OP_WINE_BAKED) {
                            /* Wine M1 · Track M1 · pre-baked prefix · wineboot SKIPPED. */
                            orch_handle_wine(1);
                        } else if (shell_op == ORCH_OP_QUERY_INTERACTIVE) {
                            /* sotShell asks what kind of boot this is so it can skip
                             * the scripted demo for operator boots:
                             *   0 = headless/gate (run the demo · gates grep markers)
                             *   1 = keyboard-interactive (GUI · bbsh ⇄ operator console)
                             *   2 = serial-interactive (an aux UART is present →
                             *       run-3pane/4pane/clean run) → drop straight into the
                             *       serial operator console, no demo, no banners. */
                            extern int com2_present(void);
                            int imode = g_kbd_present ? 1 : (com2_present() ? 2 : 0);
                            sot_msg_init(&_m, 0);
                            _m.label = imode;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_QUERY_NET) {
                            /* v2.9 · headless keepalive · reply MR(0) = count of
                             * inbound conns that reached ESTABLISHED.  sotShell's
                             * post-demo idle loop polls this: a climbing count means
                             * the host is being probed/attacked → keep it alive;
                             * a stable count means the network is idle → poweroff. */
                            extern uint32_t tcp_inbound_total(void);
                            extern uint32_t sotnet_inbound_activity(void);
                            sot_msg_init(&_m, 0);
                            /* ESTABLISHED conns + any inbound probe (ping/ARP/SYN)
                             * → the host stays alive while actively scanned, not
                             * only while a full TCP session is open (the tap fix). */
                            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)(tcp_inbound_total()
                                                      + sotnet_inbound_activity())));
                            _m.label = 0;
                            _m.len = 1;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_FB_PUTS) {
                            /* F12 toggle · render the operator console's stdout to
                             * the GTK framebuffer (sotShell tees it here). */
                            sot_word_t cnt = sot_msg_get(&_m, 0);
                            if (cnt > 64) cnt = 64;
                            char fbbuf[64];
                            for (int i = 0; i < 8; ++i) {
                                sot_word_t w = sot_msg_get(&_m, 1 + i);
                                memcpy(fbbuf + i * 8, &w, 8);
                            }
                            for (sot_word_t i = 0; i < cnt; ++i)
                                console_fb_putc(fbbuf[i]);
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_GETKEY) {
                            /* F12 toggle · the operator console polls orch for a
                             * keyboard byte (the GTK keyboard feeds the virtio ring,
                             * not the UART sotShell reads).  Drain virtio events,
                             * then reply: label 2 = F12 (switch to canary shell),
                             * label 1 = byte in MR(0), label 0 = nothing pending. */
                            kbd_poll();
                            if (kbd_f12_take()) {
                                sot_msg_init(&_m, 0);
                                _m.label = 2;
                                _m.len = 0;
                                sot_msg_reply(&_m);
                            } else {
                                int kb = kbd_getbyte();
                                if (kb >= 0) {
                                    sot_msg_init(&_m, 0);
                                    sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)kb));
                                    _m.label = 1;
                                    _m.len = 1;
                                    sot_msg_reply(&_m);
                                } else {
                                    sot_msg_init(&_m, 0);
                                    _m.label = 0;
                                    _m.len = 0;
                                    sot_msg_reply(&_m);
                                }
                            }
                        } else if (shell_op == ORCH_OP_BBSH_AUTO && !g_kbd_present) {
                            /* Default-interactive-shell request, but headless (no
                             * virtio-keyboard) → no-op so the demo + gates are
                             * unchanged. Reply immediately; sotShell continues. */
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        } else if (shell_op == ORCH_OP_BBSH ||
                                   shell_op == ORCH_OP_BBSH_AUTO ||
                                   shell_op == ORCH_OP_BBSH_TRUSTED) {
                            /* Interactive shell · foreground `busybox sh -i`.  Two
                             * flavours share this branch:
                             *   • ORCH_OP_BBSH / _AUTO  → Tier-2 canary (attacker).
                             *   • ORCH_OP_BBSH_TRUSTED  → Tier-0e/trusted (operator)
                             *     with REAL egress live for the whole session, so
                             *     `pip install …` / `python3 …` typed by hand reach
                             *     the real wire (g_shell_trusted_egress gates the
                             *     python-child inheritance + the real-pip path).
                             * Structurally identical to the shell-window
                             * ORCH_OP_SPAWN branch above, with ONE difference: orch
                             * replies to sotShell ONLY AFTER orch_fault_loop returns
                             * (busybox exit) — so sotShell stays blocked and does NOT
                             * poll the serial UART while busybox owns it (no serial
                             * contention).  busybox spawns interactive · we set
                             * console_interactive=1 so stdout flushes per-write (the
                             * prompt has no trailing \n). */
                            /* Reply-after-fault-loop fix · SaveCaller sotShell's
                             * reply cap NOW, before any op (orch_program_load /
                             * sotbox_init / the fault loop) does a Recv that clobbers
                             * the single per-thread implicit reply cap.  We reply via
                             * THIS saved cap after the loop returns.  Without it the
                             * post-loop sot_Reply hit a stale fault cap → sotShell
                             * hung forever → the "perpetual terminal" never respawned
                             * on `exit` and the F12 operator-console toggle could not
                             * return.  Mirrors the accept/recv SaveCaller park. */
                            sot_cap_t bb_reply_slot = 0;
                            { uint64_t bb_rs = 0;
                              if (orch_save_caller(&bb_rs) == 0) bb_reply_slot = (sot_cap_t)bb_rs; }
                            static const char *const bb_argv_bbash[] = { "busybox", "sh", "-i", NULL };
                            static const char *const bb_argv_bash[]  = { "bash", "-i", NULL };
                            const char *const *bb_argv = bb_argv_bbash;
                            const void *bb_elf = NULL;
                            unsigned long bb_elf_size = 0;
                            const char  *bb_elf_src  = "?";
                            int bb_label;
                            if (orch_program_load("busybox-static.bin", &bb_elf,
                                               &bb_elf_size, &bb_elf_src) != 0 &&
                                orch_program_load("busybox", &bb_elf,
                                               &bb_elf_size, &bb_elf_src) != 0) {
                                printf("[orch] bbsh: busybox not found (binstore/sotfs/CPIO)\n");
                                bb_label = 2;
                            } else {
                                int  bb_trusted = (shell_op == ORCH_OP_BBSH_TRUSTED);
                                int  bb_tier    = bb_trusted ? FUNCTOR_TIER_EGRESS : 2;

                                /* EL CANARY DE LA VENTANA RESPETA LA PERSONA ELEGIDA,
                                 * shell incluido.  Antes hardcodeaba ALPINE + busybox, asi
                                 * que `persona set debian` no cambiaba ni la distro
                                 * (apk/os-release) ni el shell (un Debian real trae bash).
                                 * El SSH honey (ssh-shell) ya resolvia esto; el canary hace
                                 * ahora lo mismo: misma persona (g_persona_pin) y el bash de
                                 * esa persona si es glibc.  El shell TRUSTED del operador
                                 * queda neutro (Alpine/busybox): es nuestra consola, no una
                                 * superficie de engaño. */
                                extern int orch_persona_pin_get(void);
                                uint8_t bb_profile;
                                if (bb_trusted) {
                                    bb_profile = LUCAS_PROFILE_ALPINE;
                                } else {
                                    int bb_pin = orch_persona_pin_get();
                                    if (bb_pin >= 0) {
                                        bb_profile = (uint8_t)bb_pin;
                                    } else {
                                        static unsigned bb_persona_rr = 0;
                                        int bb_np = lucas_persona_count();
                                        bb_profile = (uint8_t)(bb_np > 0
                                            ? (int)(bb_persona_rr++ % (unsigned)bb_np) : 0);
                                    }
                                }
                                lucas_persona_t bb_persona;
                                lucas_persona_for_profile(bb_profile, &bb_persona);

                                /* El shell de la persona · glibc → su bash (<os_id>-bash,
                                 * fallback debian-bash, igual que el SSH); musl/Alpine →
                                 * busybox ash.  Una persona glibc sin bash se sirve con
                                 * busybox y se AVISA (no se degrada en silencio). */
                                int bb_use_bash = 0;
                                if (!bb_trusted && strcmp(bb_persona.libc, "glibc") == 0) {
                                    char bb_pbash[64];
                                    snprintf(bb_pbash, sizeof bb_pbash, "%s-bash", bb_persona.os_id);
                                    const void *xe = NULL; unsigned long xs = 0; const char *xsr = "?";
                                    if (spawn_load_elf(bb_pbash, &xe, &xs, &xsr) == 0 ||
                                        spawn_load_elf("debian-bash", &xe, &xs, &xsr) == 0) {
                                        bb_elf = xe; bb_elf_size = xs; bb_elf_src = xsr;
                                        bb_argv = bb_argv_bash; bb_use_bash = 1;
                                    } else {
                                        printf("[orch] bbsh: persona=%s es glibc y NO hay bash · "
                                               "se sirve busybox (INCOHERENTE)\n", bb_persona.os_id);
                                    }
                                }
                                printf("[orch] bbsh: persona=%s (%s/%s) shell=%s %s · %lu bytes · %s\n",
                                       bb_persona.name, bb_persona.os_id, bb_persona.libc,
                                       bb_use_bash ? "bash" : "busybox-ash",
                                       bb_trusted ? "Tier-0e TRUSTED" : "Tier-2 canary",
                                       bb_elf_size, bb_elf_src);

                                /* El cargador del PT_INTERP tiene que ser el de la persona
                                 * (el bash glibc trae su ld-linux) · como en el SSH. */
                                { extern void sotbox_spawn_set_persona_next(const char *);
                                  sotbox_spawn_set_persona_next(bb_persona.os_id); }

                                vfs_set_profile((lucas_profile_t)bb_profile);
                                vfs_set_tier(bb_tier);

                                extern void sotbox_spawn_set_envp_next(const char *const envp[]);
                                if (bb_trusted) {
                                    /* real egress for the session: suppress the
                                     * malware auto-promote (this is OUR shell) +
                                     * make python/pip children inherit Tier-0e +
                                     * give busybox the egress envp (PATH/CA). */
                                    g_egress_trusted_active = 1;
                                    g_shell_trusted_egress  = 1;
                                    sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
                                } else {
                                    /* $SHELL y PS1 salen de la persona · si no, bash cae en
                                     * `bash-5.2#` (de ninguna distro) y $SHELL mentiria. */
                                    static char bb_env_shell[8 + LUCAS_PERSONA_SHELL_MAX];
                                    static char bb_env_ps1[5 + LUCAS_PERSONA_PS1_MAX];
                                    snprintf(bb_env_shell, sizeof bb_env_shell, "SHELL=%s",
                                             bb_persona.shell[0] ? bb_persona.shell
                                                 : (bb_use_bash ? "/bin/bash" : "/bin/ash"));
                                    snprintf(bb_env_ps1, sizeof bb_env_ps1, "PS1=%s",
                                             bb_persona.ps1[0] ? bb_persona.ps1 : "\\h:\\w\\$ ");
                                    static const char *bb_envp[8];
                                    bb_envp[0] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
                                    bb_envp[1] = "HOME=/root";
                                    bb_envp[2] = "USER=root";
                                    bb_envp[3] = "LOGNAME=root";
                                    bb_envp[4] = bb_env_shell;
                                    bb_envp[5] = bb_env_ps1;
                                    bb_envp[6] = "TERM=xterm-256color";
                                    bb_envp[7] = NULL;
                                    sotbox_spawn_set_envp_next(bb_envp);
                                }
                                int bb_rc = sotbox_init(bb_elf, bb_elf_size, bb_argv,
                                                        /*initial_tier=*/bb_tier,
                                                        /*pledge=*/0,
                                                        /*trusted=*/bb_trusted);
                                printf("[orch] bbsh: sotbox_init rc=%d\n", bb_rc);
                                if (bb_rc == 0) {
                                    /* sotbox_init always places the primary at slot 0.
                                     * Mark it interactive so write_serial flushes each
                                     * byte (prompt + echo appear immediately). */
                                    lucas_state_t *bb_st = sotbox_get_slot(0);
                                    if (bb_st) bb_st->console_interactive = 1;
                                    /* EL CANARY DE LA VENTANA NECESITA UNA SESION.
                                     *
                                     * El SSH honey corre con cow_session=conn_id, y de eso depende
                                     * TODA la logica por-persona: execve_caller_is_debian (→ apt/apk
                                     * heavy-arena con recursos + egress + escrituras al overlay),
                                     * las fachadas dpkg/rpm, y la persona de uname/hostname/proc.
                                     * El canary GTK corria con cow_session=0, asi que nada de eso se
                                     * activaba: apt corria inline (sin arena ni config, escrituras
                                     * DESCARTADAS → «lock Permission denied», mmap de 25 MB sin
                                     * memoria) y uname devolvia el kernel de Alpine en una Debian.
                                     *
                                     * Se le asigna una sesion FIJA (fuera del rango uint16 de los
                                     * conn_id del SSH, para no colisionar) y se registra su persona.
                                     * Con eso el canary entra a los MISMOS caminos que el SSH: apt
                                     * update va al box de arena grande y sus escrituras caen en el
                                     * overlay contenido en vez de descartarse.  Solo el canary del
                                     * atacante · el shell TRUSTED del operador queda con sesion 0. */
                                    if (!bb_trusted && bb_st) {
                                        bb_st->cow_session = ORCH_CANARY_GTK_SESSION;
                                        extern int lucas_persona_session_set(uint32_t, const lucas_persona_t *);
                                        lucas_persona_session_set(bb_st->cow_session, &bb_persona);
                                        printf("[orch] bbsh: canary sesion=%u persona=%s (kernel %s)\n",
                                               bb_st->cow_session, bb_persona.os_id, bb_persona.kernel_release);
                                    }
                                    printf("[orch] bbsh: entering fault loop (reply AFTER busybox exits)\n");
                                    orch_fault_loop(orch_get_fault_ep());
                                    printf("[orch] bbsh: fault loop returned · %s · resuming shell\n",
                                           g_bbsh_exit_f12 ? "F12 → operator console" : "busybox exited");
                                    sotbox_reset_primary();
                                }
                                /* label 3 = exited via F12 (open the operator console);
                                 * label 1 = spawn failure; label 0 = normal guest exit. */
                                bb_label = (bb_rc != 0) ? 1 : (g_bbsh_exit_f12 ? 3 : 0);
                                g_bbsh_exit_f12 = 0;
                                if (bb_trusted) {   /* session over · drop egress trust */
                                    g_egress_trusted_active = 0;
                                    g_shell_trusted_egress  = 0;
                                }
                            }
                            /* Reply to sotShell via the saved cap (the fault loop
                             * clobbered the implicit reply cap). */
                            if (bb_reply_slot) {
                                sot_msg_init(&_m, 0);
                                _m.label = bb_label;
                                _m.len = 0;
                                sot_msg_send(bb_reply_slot, &_m);
                                orch_slot_drop((uint64_t)bb_reply_slot);
                            } else {
                                sot_msg_init(&_m, 0);
                                _m.label = bb_label;
                                _m.len = 0;
                                sot_msg_reply(&_m);
                            }
                        } else if (shell_op == ORCH_OP_SHUTDOWN) {
                            /* sotShell uses SHUTDOWN as its quit signal. */
                            printf("[orch] sotShell quit · closing command window\n");
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                            shell_done = true;
                        } else if (shell_op == ORCH_OP_POWEROFF) {
                            /* Clean poweroff · persist state (WAL checkpoint +
                             * flush · the simreboot Phase 1 "fsync boundary")
                             * then power off the QEMU VM via the ACPI PM1a
                             * control port (S5 soft-off · outw(0x604,0x2000)).
                             * orch holds the full-range x86 IOPort cap, so no
                             * new capability is needed. */
                            printf("[orch] POWEROFF · clean shutdown requested\n");
                            /* procd-authoritative-GC · final durable snapshot
                             * of procd's authoritative table before the
                             * checkpoint, so any runtime mutation not yet
                             * drained is persisted at the shutdown boundary. */
                            {
                                extern int procd_wal_snapshot(void);
                                (void)procd_wal_snapshot();
                            }
                            {
                                sotfs_wal_payload_checkpoint_t ck;
                                memset(&ck, 0, sizeof(ck));
                                ck.shutdown_reason = 2;   /* POWEROFF (vs SIMREBOOT=1) */
                                ck.total_records   = sotfs_wal_cursor();
                                int wrc = sotfs_wal_log_checkpoint(&ck);
                                sotfs_wal_flush();        /* durability boundary */
                                printf("[orch] POWEROFF · WAL checkpoint+flush · rc=%d · records=%lu\n",
                                       wrc, (unsigned long)ck.total_records);
                            }
                            /* Reply so the caller's sot_Call returns before the VM dies. */
                            sot_msg_init(&_m, 0);
                            _m.label = 0;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                            printf("[orch] POWEROFF · powering off VM (ACPI S5 · port 0x604)\n");
                            {
                                /* §5a · both ACPI ports are above the cut, so
                                 * both resolve to the hi fragment · looked up
                                 * per port anyway, because that is now the only
                                 * way to name authority over a port. */
                                extern sot_cap_t orch_io_cap_for_port(uint16_t);
                                sot_cap_t c604  = orch_io_cap_for_port(0x604);
                                sot_cap_t cB004 = orch_io_cap_for_port(0xB004);
                                /* Modern QEMU (PIIX4/Q35, PMBA=0x600):
                                 * PM1a_CNT=0x604 · 0x2000 = SLP_EN|S5 → exit.
                                 * Try the older 0xB004 base as a fallback. */
                                if (c604  != 0) sot_io_out16(c604,  0x604,  0x2000);
                                if (cB004 != 0) sot_io_out16(cB004, 0xB004, 0x2000);
                            }
                            /* If still alive (port unavailable) halt the CPU so
                             * we don't busy-spin · QEMU's timeout then reaps it. */
                            printf("[orch] POWEROFF · ACPI write returned · halting CPU\n");
                            for (;;) sot_yield();
                        } else {
                            printf("[orch] sotShell sent unexpected op=%lu · NAK\n",
                                   (unsigned long)shell_op);
                            sot_msg_init(&_m, 0);
                            _m.label = 1;
                            _m.len = 0;
                            sot_msg_reply(&_m);
                        }
                    }
                }
                break;
            }
            case ORCH_OP_ENTROPY_REQUEST: {
                /* net-synth asks for seed material.  It has no device caps, so
                 * orch (which owns the TPM TIS frame) is the only path to a
                 * hardware RNG.  Fail closed: if our own pool is not
                 * hardware-backed, reply label 1 and hand out nothing — the
                 * responder then refuses to serve TLS/SSH instead of keying
                 * sessions from a predictable stream. */
                uint8_t eseed[ORCH_ENTROPY_WORDS * sizeof(sot_word_t)];
                if (orch_entropy_fill(eseed, sizeof(eseed)) != 0) {
                    printf("[orch] entropy request REFUSED · pool is not "
                           "hardware-backed\n");
                    sot_msg_init(&_m, 0);
                    _m.label = 1;
                    _m.len = 0;
                    sot_msg_reply(&_m);
                    break;
                }
                for (int i = 0; i < ORCH_ENTROPY_WORDS; ++i) {
                    sot_word_t w;
                    memcpy(&w, eseed + (size_t)i * sizeof(w), sizeof(w));
                    sot_msg_init(&_m, 0);
                    sot_msg_set(&_m, i, (uint64_t)(w));
                }
                memset(eseed, 0, sizeof(eseed));
                printf("[orch] entropy request granted · %zu bytes\n",
                       sizeof(eseed));
                _m.label = 0;
                _m.len = ORCH_ENTROPY_WORDS;
                sot_msg_reply(&_m);
                break;
            }
            case ORCH_OP_SYNTH_RESPONSE: {
                /* sotNet- · responder signals that a reply is ready.
                 * -3--1 byte-channel path: the reply bytes are in p2c and
                 * this is a bare NBSend wake (no MRs, no reply expected) · the
                 * loop-top drain already delivers it, but drain here too for
                 * immediacy. */
                if (g_bytepipe_ready) {
                    orch_bytepipe_drain_p2c();
                    break;
                }
                /* Legacy fallback (byte channel disabled): body packed in MRs,
                 * delivered by sot_Call · decode + log + enqueue + Reply. */
                uint32_t pr_pid      = (uint32_t)sot_msg_get(&_m, 0);
                uint32_t pr_src_ip   = (uint32_t)sot_msg_get(&_m, 1);
                uint16_t pr_src_port = (uint16_t)sot_msg_get(&_m, 2);
                uint32_t pr_body_len = (uint32_t)sot_msg_get(&_m, 3);
                char pr_body[64 + 1];
                memset(pr_body, 0, sizeof(pr_body));
                if (pr_body_len > 64) pr_body_len = 64;
                size_t pr_nwords = (pr_body_len + 7) / 8;
                for (size_t i = 0; i < pr_nwords; ++i) {
                    sot_word_t w = sot_msg_get(&_m, 4 + i);
                    size_t chunk = (pr_body_len - i * 8 < 8)
                                   ? pr_body_len - i * 8 : 8;
                    memcpy(pr_body + i * 8, &w, chunk);
                }
                pr_body[pr_body_len] = '\0';
                printf("[orch] synth→sotbox response · pid=%u src=%u.%u.%u.%u:%u body_len=%u body='%.40s%s'\n",
                       pr_pid,
                       pr_src_ip & 0xFF, (pr_src_ip >> 8) & 0xFF,
                       (pr_src_ip >> 16) & 0xFF, (pr_src_ip >> 24) & 0xFF,
                       ((pr_src_port & 0xFF) << 8) | ((pr_src_port >> 8) & 0xFF),
                       pr_body_len, pr_body,
                       pr_body_len > 40 ? "..." : "");
                {
                    uint8_t src_ip[4] = {
                        (uint8_t)(pr_src_ip & 0xFF),
                        (uint8_t)((pr_src_ip >> 8) & 0xFF),
                        (uint8_t)((pr_src_ip >> 16) & 0xFF),
                        (uint8_t)((pr_src_ip >> 24) & 0xFF),
                    };
                    sotnet_recv_enqueue(pr_pid, src_ip, pr_src_port,
                                        (const uint8_t *)pr_body,
                                        (size_t)pr_body_len);
                }
                sot_msg_init(&_m, 0);
                _m.label = 0;
                _m.len = 0;
                sot_msg_reply(&_m);
                break;
            }
            case ORCH_OP_SHUTDOWN: {
                printf("[orch] SHUTDOWN received · halting\n");
                sot_msg_init(&_m, 0);
                _m.label = 0;
                _m.len = 0;
                sot_msg_reply(&_m);
                return 0;
            }
            /*  · F_persistence PR 5 · cross-process audit emission.
             *
             * sotinit / sotcron sot_Call here to land their audit events
             * in orch's anomaly_log ring (same buffer sotShell queries via
             * ORCH_OP_QUERY_ANOMALY_LOG).  Lucas — in orch's vspace —
             * calls orch_anomaly_log_append directly; this op only serves
             * the out-of-vspace callers.  Wire format documented in
             * include/orch/proto.h alongside the op define. */
            case ORCH_OP_AUDIT_APPEND: {
                uint64_t packed = sot_msg_get(&_m, 1);
                uint16_t kind = (uint16_t)(packed & 0xFFFF);
                uint32_t slot = (uint32_t)((packed >> 16) & 0xFFFFFFFF);
                uint64_t arg0 = sot_msg_get(&_m, 2);
                orch_anomaly_log_append(slot, kind, arg0, /*arg1=*/0);
                sot_msg_init(&_m, 0);
                sot_msg_set(&_m, 0, (uint64_t)(0));
                _m.label = 0;
                _m.len = 1;
                sot_msg_reply(&_m);
                break;
            }
            /*  · F_persistence PR 7 · sotfs inode stat for F_persistence.
             *
             * sotinit_sotfs_scan (and the sotcron sister scan from PR 9)
             * sot_Calls here with a 128-byte path packed into MR(0..15).
             * We resolve the path through the in-orch sotfs_graph (the
             * same graph lucas/backends_sotfs.c manages · accessed via
             * backends_sotfs_get_graph) and report back the inode's
             * functor_persistence byte.  Returning result=-1 for "not
             * resolved" keeps the caller's loop trivial · no path means
             * no tag, fall through with zero side effects.  Wire format
             * documented in include/orch/proto.h alongside the op define. */
            case ORCH_OP_F_PERSIST_STAT: {
                char path[ORCH_F_PERSIST_STAT_PATH_BYTES];
                memset(path, 0, sizeof(path));
                for (int i = 0; i < 16; i++) {
                    uint64_t w = (uint64_t)sot_msg_get(&_m, i);
                    memcpy(&path[i * 8], &w, sizeof(w));
                }
                path[ORCH_F_PERSIST_STAT_PATH_BYTES - 1] = '\0';

                sotfs_graph_t *g = backends_sotfs_get_graph();
                int inode_id = (g != NULL) ? sotfs_resolve_path(g, path) : -1;
                if (g == NULL || inode_id <= 0) {
                    sot_msg_init(&_m, 0);
                    sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)(int64_t)-1));
                    sot_msg_set(&_m, 1, (uint64_t)(0));
                    _m.label = 0;
                    _m.len = 2;
                    sot_msg_reply(&_m);
                    break;
                }
                uint8_t flag = g->inodes[inode_id].functor_persistence;
                sot_msg_init(&_m, 0);
                sot_msg_set(&_m, 0, (uint64_t)(0));
                sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)flag));
                _m.label = 0;
                _m.len = 2;
                sot_msg_reply(&_m);
                break;
            }
            /*  · PR 4 · cross-process WAL writer EP.
             * Path D siblings (procd, anomaly) call this op to mirror
             * their proc_t / event mutations into the sotfs WAL · sotfs
             * lives inside orch as a linked library so we just unpack the
             * payload and call the local sotfs_wal_log_* function.
             *
             * Wire format · see include/sotfs/wal_ipc.h:
             *   MR(1) = kind (SOTFS_WAL_KIND_*)
             *   MR(2..N) = payload bytes packed 8 B per MR
             *
             * Reply · MR(0) = rc (0 on commit, negative on full / IO error).
             */
            case SOTFS_OP_WAL_LOG: {
                uint32_t kind = (uint32_t)sot_msg_get(&_m, 1);
                int rc = -22; /* EINVAL default · unknown kind */

                if (kind == SOTFS_WAL_KIND_PROCD_MUT) {
                    /* 48-byte payload · 6 MRs (MR(2..7)). */
                    sotfs_wal_payload_procd_mut_t p;
                    memset(&p, 0, sizeof(p));
                    uint64_t *dst = (uint64_t *)&p;
                    for (size_t i = 0; i < sizeof(p) / sizeof(uint64_t); i++) {
                        dst[i] = (uint64_t)sot_msg_get(&_m, 2 + i);
                    }
                    rc = sotfs_wal_log_procd_mut(&p);
                } else if (kind == SOTFS_WAL_KIND_ANOMALY_EV) {
                    /* 24-byte payload · 3 MRs (MR(2..4)). */
                    sotfs_wal_payload_anomaly_ev_t p;
                    memset(&p, 0, sizeof(p));
                    uint64_t *dst = (uint64_t *)&p;
                    for (size_t i = 0; i < sizeof(p) / sizeof(uint64_t); i++) {
                        dst[i] = (uint64_t)sot_msg_get(&_m, 2 + i);
                    }
                    rc = sotfs_wal_log_anomaly_ev(&p);
                } else if (kind == SOTFS_WAL_KIND_SOTNET_SYNTH) {
                    /* 16-byte payload · 2 MRs (MR(2..3)). */
                    sotfs_wal_payload_sotnet_synth_t p;
                    memset(&p, 0, sizeof(p));
                    uint64_t *dst = (uint64_t *)&p;
                    for (size_t i = 0; i < sizeof(p) / sizeof(uint64_t); i++) {
                        dst[i] = (uint64_t)sot_msg_get(&_m, 2 + i);
                    }
                    rc = sotfs_wal_log_sotnet_synth(&p);
                } else if (kind == SOTFS_WAL_KIND_CHECKPOINT) {
                    /* 24-byte payload · 3 MRs (MR(2..4)). */
                    sotfs_wal_payload_checkpoint_t p;
                    memset(&p, 0, sizeof(p));
                    uint64_t *dst = (uint64_t *)&p;
                    for (size_t i = 0; i < sizeof(p) / sizeof(uint64_t); i++) {
                        dst[i] = (uint64_t)sot_msg_get(&_m, 2 + i);
                    }
                    rc = sotfs_wal_log_checkpoint(&p);
                } else {
                    printf("[orch] WAL_LOG · unknown kind=0x%x · ignored\n", kind);
                }

                sot_msg_init(&_m, 0);

                sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)rc));
                _m.label = 0;
                _m.len = 1;
                sot_msg_reply(&_m);
                break;
            }
            default: {
                printf("[orch] unknown op=%lu · NAK\n", (unsigned long)op);
                sot_msg_init(&_m, 0);
                _m.label = 1;
                _m.len = 0;
                sot_msg_reply(&_m);
                break;
            }
        }
    }
}
