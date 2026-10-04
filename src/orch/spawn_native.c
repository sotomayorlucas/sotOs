/*
 * sotOs · orchestrator · native (non-Linux) process spawner.
 *
 * L4-T3: orch_spawn_native spawns a sotKernel-native binary from orch's CPIO
 * using orch's own VKA (delegated untypeds).  This avoids draining root's
 * allocman budget which is tight after loading the heavy orch ELF.
 *
 * DESIGN — endpoint delegation:
 *   Root minted a badged EP into orch's CSpace (badge=0xC0FFEE).  sotKernel does
 *   not allow re-minting an already-badged cap (error: "Mutated cap would be
 *   invalid").  Therefore orch_spawn_native allocates a fresh unbadged EP from
 *   its own VKA, mints that into the child's CSpace, and returns the new EP via
 *   *out_shell_ep so the caller (orch/main.c) can open a short IPC window on
 *   that EP for the child to call into.
 *
 * For L4 this is used exclusively to spawn sotOs-shell.
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sot/types.h>
#include <sot/cpio.h>
#include <sot/spawn.h>
#include <orch/sotbox.h>
#include <orch/proto.h>      /* BADGE_SOTSHELL_OPERATOR */
#include <sotcron/proto.h>   /*  · PR 9 · BADGE_SOTCRON_OPERATOR */
#include <mgmt/ro_wire.h>     /* MGMT_BADGE_ORCH / MGMT_BADGE_STO · el agente de gestion */
#include <mgmt/cfg_wire.h>    /* MGMT_BADGE_ORCH_W · la capacidad de escritura (solo si el despliegue la pidio) */
#include <procd/proc.h>      /* proc_tier_t · el anuncio de mgmtd a procd */
#include <lucas/pledge.h>     /* PLEDGE_ALL */
#include <sot/io.h>

/* procd_client.c · anuncia un proceso a procd (la tabla que lee `sotctl process`) */
extern int orch_procd_spawn(uint64_t elf_offset, uint32_t elf_size, int argc, const char *const argv[], proc_tier_t initial_tier,
                            uint64_t pledge, uint32_t caller_slot, const char *comm, uint32_t *out_slot, uint32_t *out_synthetic_pid);

/* From spawn.c / bootstrap.c */
extern int          orch_env_init(void);
extern sot_cap_t    orch_io_cap_for_port(uint16_t port);
#define SOTUTILS_CSPACE_BITS_NATIVE 12        /* the default child CNode: 4096 slots */
#define NPROC_SCRATCH_VA 0x6e0000000000ULL    /* a free page of orch's space for staging */

/* ---- native (non-Linux) children, started with libsot (sot/spawn.h) ----
 * nproc_configure replaces process_config_* + sotutils_configure_process_custom + the ELF load; nproc_launch replaces
 * sotutils_spawn_process_v.  The nproc_t the callers keep is the handle to that child. */
extern sot_mem_t *orch_native(void);
extern char _cpio_archive[];
extern char _cpio_archive_end[];

#define NPROC_MAX        32
#define NPROC_MAX_PAGES  8192
typedef struct { sot_proc_t *np; } nproc_t;      /* the native child a caller is building */
static sot_proc_t     g_nproc[NPROC_MAX];
static sot_va_range_t g_nproc_va[NPROC_MAX][32];
static unsigned       g_nnproc;
static uint64_t       g_nproc_frames[NPROC_MAX_PAGES], g_nproc_fva[NPROC_MAX_PAGES];   /* configure-time scratch, shared */


static int nproc_configure(nproc_t *child, const char *binname, const void *elf_bytes, unsigned long elf_size)
{
    sot_mem_t *nm = orch_native();
    const uint8_t *img = elf_bytes;
    unsigned long len = elf_size;
    uint64_t fault_ep;

    memset(child, 0, sizeof *child);
    if (!nm) { printf("[orch] spawn_native(%s): no libsot share\n", binname); return -1; }
    if (g_nnproc >= NPROC_MAX) { printf("[orch] spawn_native(%s): native process table full\n", binname); return -1; }
    if (!img) {                                    /* by name from orch's own CPIO */
        img = (const uint8_t *)cpio_get_file(_cpio_archive, (unsigned long)(_cpio_archive_end - _cpio_archive), binname, &len);
        if (!img) { printf("[orch] spawn_native(%s): not in the CPIO archive\n", binname); return -1; }
    }
    if (sot_obj_new(nm, SOT_T_ENDPOINT, 1, &fault_ep) != 0) {      /* a fault endpoint nobody listens on, as before */
        printf("[orch] spawn_native(%s): fault endpoint alloc failed\n", binname);
        return -1;
    }
    sot_proc_t *np = &g_nproc[g_nnproc];
    struct sot_spawn_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.cs_slots = (uint64_t)1 << SOTUTILS_CSPACE_BITS_NATIVE;
    cfg.stack_pages = 16;
    cfg.prio = 20;                                 /* sot_MaxPrio on the kernel's 1..20 scale */
    cfg.fault_src = fault_ep;
    cfg.elf_flags = SOT_ELF_ALLOW_WX;
    cfg.scratch_va = NPROC_SCRATCH_VA;
    cfg.frames = g_nproc_frames;
    cfg.fva = g_nproc_fva;
    cfg.frames_cap = NPROC_MAX_PAGES;
    if (sot_spawn_configure(nm, np, g_nproc_va[g_nnproc], 32, img, len, &cfg) != 0) {
        printf("[orch] spawn_native(%s): sot_spawn_configure failed (image %lu bytes)\n", binname, len);
        return -1;
    }
    g_nnproc++;
    child->np = np;
    return 0;
}

/* Give the child capability `src` (a slot in orch's CNode); its slot in the child's CNode, or 0. */
static sot_cap_t nproc_give(nproc_t *child, uint64_t src, uint64_t badge)
{
    if (!child->np) return 0;
    return (sot_cap_t)sot_cs_give(child->np, src, SOT_R | SOT_W | SOT_X | SOT_GRANT, badge);
}

static int nproc_launch(nproc_t *child, int argc, char **argv)
{
    if (!child->np) return -1;
    return sot_spawn_launch(orch_native(), child->np, NPROC_SCRATCH_VA, 20, argc, (const char *const *)argv, 0, NULL, 1 /* resume */);
}

/* From sotbox_table.c · the x86 IOPort cap delegated from root */
/* §5a · the two single-port UART caps root issues FOR A CHILD · sotbox_table.c */
extern sot_cap_t    orch_get_uart_data_cap(void);
extern sot_cap_t    orch_get_uart_lsr_cap(void);

/*
 * orch_spawn_native — spawn a native sotKernel binary from orch's CPIO.
 *
 * binname        : CPIO filename (e.g. "sotOs-shell")
 * elf_bytes      : ELF data (already located in CPIO by caller)
 * elf_size       : byte count
 * listen_ep      : unused (kept for API compatibility; was the badged EP from
 *                 root — cannot be re-minted)
 * extra_cap_in_orch  :  · PR 5 · optional extra cap (in orch's CSpace) to
 *                     mint unbadged into the child as argv[3].  Today this
 *                     is the sotinit listen EP forwarded to sotShell so the
 *                     operator can drive `systemctl <action> <unit>`.  Pass 0
 *                     to skip the mint · argv[3] then carries "0" and the
 *                     child treats it as "feature disabled".
 * extra_cap_in_orch_2 :  · PR 9 · optional second extra cap (in orch's
 *                       CSpace) to mint BADGED into the child as argv[4].
 *                       Today this is the sotcron listen EP forwarded to
 *                       sotShell so the operator can drive `cron list` /
 *                       `cron now <timer>` directly against sotcron's
 *                       non-blocking IPC drain.  Pass 0 to skip the mint
 *                       · argv[4] then carries "0" and cmd_cron prints
 *                       "sotcron EP not available".  Badged with
 *                       BADGE_SOTCRON_OPERATOR so sotcron's NBRecv drain
 *                       can detect message arrival via the badge register.
 * out_shell_ep   : on success, receives the fresh unbadged EP allocated from
 *                 orch's VKA that the child will use to call back into orch.
 *                 The caller must sot_Recv on this EP to serve the child.
 *
 * Returns 0 on success, -1 on failure.
 */
int orch_spawn_native(const char *binname, const void *elf_bytes,
                      unsigned long elf_size, sot_cap_t listen_ep,
                      sot_cap_t extra_cap_in_orch,
                      sot_cap_t extra_cap_in_orch_2,
                      sot_cap_t *out_shell_ep)
{
    (void)listen_ep;   /* badged — cannot be re-minted; we use a fresh EP */

    if (orch_env_init() != 0) return -1;
    sot_mem_t *nm   = orch_native();

    /* A fresh unbadged EP, fully owned by orch, so we can freely mint it into the child's CSpace. */
    uint64_t shell_ep_slot = 0;
    if (!nm || sot_obj_new(nm, SOT_T_ENDPOINT, 1, &shell_ep_slot)) {
        printf("[orch] spawn_native(%s): endpoint alloc failed\n", binname);
        return -1;
    }

    /* The child: its objects, its image (from the supplied bytes, e.g. binstore/sotfs, or by name from the CPIO), IPC buffer, stack and
     * CSpace slots 1..7 (sot_spawn_configure). */
    nproc_t child;
    int err;
    if (nproc_configure(&child, binname, elf_bytes, elf_size)) return -1;
    if (elf_bytes != NULL)
        printf("[spawn-native] '%s' from bytes · %lu bytes\n", binname, elf_size);

    /* Mint the fresh EP into child's CSpace BADGED with BADGE_SOTSHELL_OPERATOR.
     * orch's shell-window NBRecv loop relies on the badge to tell "real op
     * arrived" (badge != 0) from "nothing pending" (kernel zeroes the badge on a
     * failed NBRecv but leaves the MessageInfo/label STALE).  Unbadged collapses
     * both states to badge==0 and the loop busy-floods the stale label's handler
     * (e.g. a synth DNS_INSTALL storm) — the same bug the sotcron EP avoids. */
    sot_cap_t child_slot = nproc_give(&child, shell_ep_slot, BADGE_SOTSHELL_OPERATOR);
    if (child_slot == 0) {
        printf("[orch] spawn_native(%s): mint_cap_to_process failed\n", binname);
        return -1;
    }

    /* §5a · TWO SINGLE PORTS, and only to the binary that reads them.
     *
     * This used to copy orch's own IOPort cap -- the full 0x0000-0xFFFF root
     * issues -- into EVERY natively spawned child, with no per-binary gate. Two
     * separate things were wrong with that.
     *
     * The reach: 65536 ports includes 0xCF8/0xCFC (all PCI config space, so
     * every BAR and every bus-master bit -- DMA reprogramming of both virtio-net
     * devices and the GPU), 0x604/0xB004 (ACPI PM1a_CNT: power off the machine),
     * 0x40-0x43 (the i8254 root programmed to 100 Hz, which orch's egress pump
     * blocks on), plus 0x60/0x64, 0x70/0x71, 0x92.
     *
     * The inheritance: a decision taken once in an ancestor became ambient
     * authority for every descendant. The graph looks bounded at its top edges
     * while each new node is handed the universe again. Measured: `sotOs-sto`
     * received it on every spawn and never reads argv[2] at all.
     *
     * sotShell's actual need is two ports (main.c: In8 on 0x3FD, then In8 on
     * 0x3F8), so it gets two caps of one port each -- not the 0x3F8-0x3FD
     * interval, whose four interior addresses are IER/IIR/LCR/MCR, and whose LCR
     * write would reinterpret 0x3F8 as the baud divisor.
     *
     * Failure is downward-only: a cap that cannot be issued or copied leaves the
     * child slot 0, the child sees "0" in its argv and disables interactive
     * serial. Less authority, never more. */
    const bool wants_uart = (binname && strcmp(binname, "sotOs-shell") == 0);
    sot_cap_t io_port_child_slot = 0;   /* argv[2] · 0x3F8 data */
    sot_cap_t uart_lsr_child_slot = 0;  /* argv[5] · 0x3FD line status */
    if (!wants_uart) {
        printf("[orch] spawn_native(%s): no UART caps (not the serial shell)\n", binname);
    } else {
        const sot_cap_t data_cap = orch_get_uart_data_cap();
        const sot_cap_t lsr_cap  = orch_get_uart_lsr_cap();
        if (data_cap == 0 || lsr_cap == 0) {
            printf("[orch] spawn_native(%s): root issued no single-port UART caps "
                   "(data=%lu lsr=%lu) · serial disabled\n", binname,
                   (unsigned long)data_cap, (unsigned long)lsr_cap);
        } else {
            io_port_child_slot   = nproc_give(&child, data_cap, SOT_KEEP_BADGE);
            uart_lsr_child_slot  = nproc_give(&child, lsr_cap, SOT_KEEP_BADGE);
            if (io_port_child_slot == 0 || uart_lsr_child_slot == 0) {
                /* Half a UART is not a smaller grant, it is a broken one: the
                 * shell would spin on a status register it cannot read. Drop
                 * both so the child takes the no-serial path cleanly. */
                printf("[orch] spawn_native(%s): UART cap copy failed "
                       "(data=%lu lsr=%lu) · serial disabled\n", binname,
                       (unsigned long)io_port_child_slot,
                       (unsigned long)uart_lsr_child_slot);
                io_port_child_slot = 0;
                uart_lsr_child_slot = 0;
            } else {
                printf("[orch] spawn_native(%s): UART caps copied · 2 ports "
                       "(0x3F8 slot=%lu, 0x3FD slot=%lu) · not the full range\n",
                       binname, (unsigned long)io_port_child_slot,
                       (unsigned long)uart_lsr_child_slot);
            }
        }
    }

    /* THE QUANTITATIVE INVARIANT · total I/O ports this child may address.
     *
     * Printed as a number, on purpose. "sotShell still works" is compatible with
     * handing it 65536 ports, which is exactly how the old grant survived so
     * long; a count is not. A regression from 2 back to the full range shows up
     * here as ports=65536 and a gate can assert on it arithmetically, without
     * knowing anything about UARTs.
     *
     * Derived from the caps actually copied, not from what we intended to copy:
     * if a copy failed above, both slots are 0 and this prints 0. */
    {
        unsigned io_ports = 0;
        if (io_port_child_slot  != 0) io_ports += 1;   /* 0x3F8 */
        if (uart_lsr_child_slot != 0) io_ports += 1;   /* 0x3FD */
        printf("[orch] spawn_native(%s): io-authority ports=%u\n", binname, io_ports);
    }

    /*  · PR 5 · mint the optional extra cap (sotinit listen EP) into the
     * child's CSpace unbadged.  Skips silently when extra_cap_in_orch is 0
     * (sotinit not pre-spawned by root) · the child sees "0" in argv[3]
     * and disables the dependent feature (cmd_systemctl for sotShell).
     * Unbadged because sotinit's PR 5 IPC loop accepts the wire protocol
     * verb (MR(0)) without per-caller authentication. */
    sot_cap_t extra_child_slot = 0;
    if (extra_cap_in_orch != 0) {
        extra_child_slot = nproc_give(&child, extra_cap_in_orch, 0 /* unbadged */);
        if (extra_child_slot == 0) {
            printf("[orch] spawn_native(%s): mint extra cap (slot=%lu) failed · feature disabled\n",
                   binname, (unsigned long)extra_cap_in_orch);
        } else {
            printf("[orch] spawn_native(%s): extra cap minted · child_slot=%lu (sotinit EP forward)\n",
                   binname, (unsigned long)extra_child_slot);
        }
    }

    /*  · PR 9 · mint the optional second extra cap (sotcron listen EP)
     * into the child's CSpace BADGED with BADGE_SOTCRON_OPERATOR so
     * sotcron's non-blocking IPC drain can distinguish "real message
     * arrived" from "no message pending" · the kernel writes the cap
     * badge into the badge register on a successful sot_NBRecv and
     * zeroes it via doNBRecvFailedTransfer on a failed one.  Unbadged
     * would collapse both states to badge==0 and the drain would loop
     * forever on stale IPC-buffer contents.  Skips silently when
     * extra_cap_in_orch_2 is 0 · the child sees "0" in argv[4] and
     * disables the dependent feature (cmd_cron for sotShell). */
    sot_cap_t extra_child_slot_2 = 0;
    if (extra_cap_in_orch_2 != 0) {
        extra_child_slot_2 = nproc_give(&child, extra_cap_in_orch_2, BADGE_SOTCRON_OPERATOR);
        if (extra_child_slot_2 == 0) {
            printf("[orch] spawn_native(%s): mint extra cap 2 (slot=%lu) failed · feature disabled\n",
                   binname, (unsigned long)extra_cap_in_orch_2);
        } else {
            printf("[orch] spawn_native(%s): extra cap 2 minted · child_slot=%lu badge=0x%lx (sotcron EP forward)\n",
                   binname, (unsigned long)extra_child_slot_2,
                   (unsigned long)BADGE_SOTCRON_OPERATOR);
        }
    }

    /* Build argv: argv[0]=binname, argv[1]=orch_ep_slot, argv[2]=io_port_slot,
     * argv[3]=sotinit_ep_slot ( · PR 5 · 0 if not forwarded),
     * argv[4]=sotcron_ep_slot ( · PR 9 · 0 if not forwarded). */
    char slot_str[32];
    char io_slot_str[32];
    char extra_slot_str[32];
    char extra_slot_str_2[32];
    snprintf(slot_str,         sizeof(slot_str),         "%lu", (unsigned long)child_slot);
    snprintf(io_slot_str,      sizeof(io_slot_str),      "%lu", (unsigned long)io_port_child_slot);
    snprintf(extra_slot_str,   sizeof(extra_slot_str),   "%lu", (unsigned long)extra_child_slot);
    snprintf(extra_slot_str_2, sizeof(extra_slot_str_2), "%lu", (unsigned long)extra_child_slot_2);
    /* argv[5] = the 0x3FD line-status cap · appended rather than folded into
     * argv[2] so an older child that only reads argv[2] still gets a working
     * data port instead of a slot number it would misparse. */
    char lsr_slot_str[32];
    snprintf(lsr_slot_str, sizeof(lsr_slot_str), "%lu",
             (unsigned long)uart_lsr_child_slot);
    char *argv[7];
    argv[0] = (char *)binname;
    argv[1] = slot_str;
    argv[2] = io_slot_str;
    argv[3] = extra_slot_str;
    argv[4] = extra_slot_str_2;
    argv[5] = lsr_slot_str;
    argv[6] = NULL;

    /* argc=6 · argv[5] is the 0x3FD cap added by §5a. This was 5 and the shell never saw it: its selftest reported SKIPPED, which is
     * exactly what that probe is for. */
    err = nproc_launch(&child, 6, argv);
    if (err) {
        printf("[orch] spawn_native(%s): launch failed (err=%d)\n",
               binname, err);
        return -1;
    }

    printf("[orch] spawn_native(%s) OK · shell_ep=%lu child_slot=%lu extra_slot=%lu extra_slot_2=%lu\n",
           binname, (unsigned long)(sot_cap_t)shell_ep_slot,
           (unsigned long)child_slot, (unsigned long)extra_child_slot,
           (unsigned long)extra_child_slot_2);

    if (out_shell_ep) *out_shell_ep = (sot_cap_t)shell_ep_slot;
    return 0;
}

/*
 * orch_spawn_bench — spawn a performance-benchmark harness.
 *
 * Mirrors orch_spawn_native's byte-load path (no-ELF config + manual
 * elf_newFile + sotutils_elf_load + auxv bookkeeping) but, instead of
 * minting a fresh orch callback EP, it COPIES orch's STO endpoint (sto_ep,
 * already badged 0xA003 in orch's CSpace) into the child and passes that slot
 * as argv[1] — the bench's `session_ep` contract (it sot_Calls the STO
 * server directly and times the roundtrip). No IO/sotinit/sotcron caps.
 *
 *   binname   : "sotOs-bench_<name>" (resolved to bytes by the caller)
 *   sto_ep    : orch_get_sto_ep() · the STO server endpoint to hand the bench
 * Returns 0 on success, -1 on failure.
 */
int orch_spawn_bench(const char *binname, const void *elf_bytes,
                     unsigned long elf_size, sot_cap_t sto_ep, sot_word_t badge,
                     sot_cap_t *out_done_ep)
{
    if (orch_env_init() != 0) return -1;
    sot_mem_t *nm  = orch_native();

    /* badge == 0 → copy orch's badged (0xA003) STO EP as-is (micro_baseline ·
     *              only needs a replying endpoint for the invalid-op ping).
     * badge != 0 → sto_ep is the UNBADGED listen EP · mint a DISTINCT
     *              per-bench session badge from it so the STO-session benches
     *              (sto_ops/throughput/sweep_cost) get their own tx namespace. */
    if (sto_ep == 0) {
        printf("[orch] spawn_bench(%s): no STO EP available · bench would halt\n", binname);
        return -1;
    }

    nproc_t child;
    int err;
    if (nproc_configure(&child, binname, elf_bytes, elf_size)) return -1;

    /* Give the bench its argv[1] STO session cap.  badge==0 → copy orch's
     * badged 0xA003 EP (baseline ping); badge!=0 → mint a fresh per-bench
     * badge from the unbadged listen EP (sto_ep) so the bench has its own
     * STO tx namespace. */
    sot_cap_t sto_child_slot;
    if (badge == 0) {
        sto_child_slot = nproc_give(&child, sto_ep, SOT_KEEP_BADGE);
    } else {
        sto_child_slot = nproc_give(&child, sto_ep, badge);
    }
    if (sto_child_slot == 0) {
        printf("[orch] spawn_bench(%s): %s STO cap into child failed\n",
               binname, badge == 0 ? "copy" : "mint");
        return -1;
    }

    /* Isolation · a fresh orch-owned "done" EP minted into the bench as argv[2].
     * The bench sot_Sends on it after emitting its JSON; orch sot_Recvs on it
     * (in the SPAWN_BENCH handler) so the bench runs ALONE — orch and the shell
     * stay blocked until it finishes, giving clean (un-preempted) numbers. */
    uint64_t done_ep_slot = 0;
    if (!nm || sot_obj_new(nm, SOT_T_ENDPOINT, 1, &done_ep_slot) != 0) {
        printf("[orch] spawn_bench(%s): done endpoint alloc failed\n", binname);
        return -1;
    }
    sot_cap_t done_child_slot = nproc_give(&child, done_ep_slot, 0);
    if (done_child_slot == 0) {
        printf("[orch] spawn_bench(%s): mint done EP into child failed\n", binname);
        return -1;
    }

    char slot_str[32], done_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)sto_child_slot);
    snprintf(done_str, sizeof(done_str), "%lu", (unsigned long)done_child_slot);
    char *argv[4];
    argv[0] = (char *)binname;
    argv[1] = slot_str;
    argv[2] = done_str;
    argv[3] = NULL;

    err = nproc_launch(&child, 3, argv);
    if (err) {
        printf("[orch] spawn_bench(%s): spawn_process_v failed (err=%d)\n", binname, err);
        return -1;
    }

    if (out_done_ep) *out_done_ep = (sot_cap_t)done_ep_slot;
    printf("[orch] spawn_bench(%s) OK · sto_session_slot=%lu · badge=0x%lx · done_ep=%lu\n",
           binname, (unsigned long)sto_child_slot, (unsigned long)badge,
           (unsigned long)done_ep_slot);
    return 0;
}

/*
 * orch_spawn_mgmtd -- lanza al agente del plano de gestion (sotOs-mgmtd) con la autoridad MINIMA.
 *
 * Tres capacidades, y ninguna otra: lo que `orch_spawn_native` le da a cualquier binario (el EP de sotinit sin badge, el
 * de sotcron con badge de operador, la UART del shell) aca NO se da.  Por eso esta funcion existe aparte en vez de ser otra
 * rama de `wants_uart`: reusar la ruta general habria heredado, por ambiente, justo la escritura que mgmtd no debe tener.
 *
 *   argv[1]  EP hacia orch con badge MGMT_BADGE_ORCH.  Del otro lado esta orch_mgmt_poll(), un despachador SOLO de lectura.
 *   argv[2]  el IOPort 0x2E8..0x2EF (8 puertos), estrechado desde el rango bajo que orch ya tenia con SOT_OBJ_IOPORT_MINT.
 *            El kernel valida el rango en CADA acceso y no deja ensancharlo: mgmtd toca su UART y nada mas.
 *   argv[3]  EP al servidor STO con badge MGMT_BADGE_STO (un observador: el servidor solo tiene dos ramas para ese badge).
 *   argv[4]  identificador de este arranque (el TSC al lanzar), para que el host note que el guest se reinicio.
 *
 * Se imprime `io-authority ports=N` con el mismo formato que `orch_spawn_native`, para que el gate lo cuente: aca N es 8.
 * Devuelve 0 y el EP por el que orch recibe (sin badge, el original) en *out_ep; -1 si algo falla (y entonces no queda un
 * mgmtd a medias: sin UART o sin EP, no se lanza).
 */
int orch_spawn_mgmtd(const void *elf_bytes, unsigned long elf_size, sot_cap_t sto_listen_ep,
                     uint64_t boot_id, int want_write, sot_cap_t *out_ep)
{
    static const char name[] = "sotOs-mgmtd";
    const uint16_t first = 0x2E8, last = 0x2EF;

    if (orch_env_init() != 0) return -1;
    sot_mem_t *nm = orch_native();
    if (!nm) return -1;

    const sot_cap_t lo = orch_io_cap_for_port(first);
    if (lo == 0 || orch_io_cap_for_port(last) != lo) {
        printf("[orch] spawn_native(%s): no hay un cap que cubra 0x%X-0x%X · no se lanza\n", name, first, last);
        return -1;
    }
    uint64_t narrow = 0;
    if (sot_slots_alloc(&nm->slots, &narrow) != 0) return -1;
    if (SOT_OBJ_FN(SOT_OBJ_IOPORT_MINT, lo, narrow, first, last) < 0) {
        (void)sot_slots_free(&nm->slots, narrow);
        printf("[orch] spawn_native(%s): IOPORT_MINT 0x%X-0x%X fallo · no se lanza\n", name, first, last);
        return -1;
    }

    uint64_t ep_slot = 0;
    if (sot_obj_new(nm, SOT_T_ENDPOINT, 1, &ep_slot) != 0) {
        printf("[orch] spawn_native(%s): endpoint alloc failed\n", name);
        return -1;
    }

    nproc_t child;
    if (nproc_configure(&child, name, elf_bytes, elf_size)) return -1;
    if (elf_bytes != NULL)
        printf("[spawn-native] '%s' from bytes · %lu bytes\n", name, elf_size);

    const sot_cap_t ep_child   = nproc_give(&child, ep_slot, MGMT_BADGE_ORCH);
    const sot_cap_t uart_child = nproc_give(&child, narrow, SOT_KEEP_BADGE);
    const sot_cap_t sto_child  = sto_listen_ep ? nproc_give(&child, sto_listen_ep, MGMT_BADGE_STO) : 0;
    /* Fase 6 · la CAPACIDAD DE ESCRITURA: una segunda copia del mismo endpoint con otro badge (MGMT_BADGE_ORCH_W).  Existe solo si el despliegue la pidio; sin ella
     * argv[5] no esta y mgmtd no tiene como producir ese badge (lo estampa el kernel).  Es la misma forma que la lectura: la ausencia del cap es lo que impide escribir. */
    const sot_cap_t ep_w_child = want_write ? nproc_give(&child, ep_slot, MGMT_BADGE_ORCH_W) : 0;
    if (want_write && ep_w_child == 0) {
        printf("[orch] spawn_native(%s): no se pudo dar el EP de escritura · no se lanza\n", name);
        return -1;
    }
    if (ep_child == 0 || uart_child == 0) {
        printf("[orch] spawn_native(%s): no se pudo dar el EP (%lu) o la UART (%lu) · no se lanza\n", name,
               (unsigned long)ep_child, (unsigned long)uart_child);
        return -1;
    }
    /* La cuenta se deriva de lo que REALMENTE se copio, como en orch_spawn_native. */
    printf("[orch] spawn_native(%s): io-authority ports=%u (0x%X-0x%X)\n", name, (unsigned)(last - first + 1), first, last);

    char a1[24], a2[24], a3[24], a4[24], a5[24];
    snprintf(a1, sizeof a1, "%lu", (unsigned long)ep_child);
    snprintf(a2, sizeof a2, "%lu", (unsigned long)uart_child);
    snprintf(a3, sizeof a3, "%lu", (unsigned long)sto_child);
    snprintf(a4, sizeof a4, "%llu", (unsigned long long)boot_id);
    snprintf(a5, sizeof a5, "%lu", (unsigned long)ep_w_child);
    char *argv[7] = { (char *)name, a1, a2, a3, a4, want_write ? a5 : NULL, NULL };
    if (nproc_launch(&child, want_write ? 6 : 5, argv)) {
        printf("[orch] spawn_native(%s): launch failed\n", name);
        return -1;
    }
    printf("[orch] spawn_native(%s) OK · ep=%lu uart=%lu sto=%lu (%s)\n", name,
           (unsigned long)ep_child, (unsigned long)uart_child, (unsigned long)sto_child, want_write ? "lectura + escritura transaccional" : "solo lectura");
    /* El operador tiene que poder AUDITAR al agente: `sotctl process` lee la tabla de procd, y los procesos nativos no se anuncian solos (solo orch
     * los sotboxes y sotinit las unidades), asi que sin esto mgmtd corria sin figurar en ninguna lista.  Se anuncia con sesion 0 (de sistema): el filtro
     * por sesion del atacante (`truth_list_session_processes`: cow_session == 0 => 0 filas) lo sigue escondiendo de lucAs, y daVE contesta
     * SystemProcessInformation con UN proceso, el propio.  Es solo contabilidad: la fila no le da ni le quita nada a mgmtd. */
    {
        const char *pargv[2] = { name, NULL };
        uint32_t pslot = 0, ppid = 0;
        int prc = orch_procd_spawn(0, 0, 1, pargv, PROC_TIER_0, PLEDGE_ALL, 0, "mgmtd", &pslot, &ppid);
        if (prc < 0)
            printf("[orch] mgmtd: procd no lo anuncio (rc=%d) · corre, pero `sotctl process` no lo lista\n", prc);
        else
            printf("[orch] mgmtd: anunciado a procd · slot=%u synthetic_pid=%u (sesion 0: el operador lo ve, el atacante no)\n", pslot, ppid);
    }
    if (out_ep) *out_ep = (sot_cap_t)ep_slot;
    return 0;
}
