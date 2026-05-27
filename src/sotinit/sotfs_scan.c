/* sotOs · sotinit · sotfs scan for F_persistence units · γ · PR 7.
 *
 * Walks a hardcoded list of paths known to be common persistence-install
 * targets (the agent_deception Stage 7 demo plants
 * /etc/systemd/system/backdoor.service + .timer) and seL4_Calls orch's
 * ORCH_OP_F_PERSIST_STAT op to ask whether each path's sotfs inode carries
 * functor_persistence=1.  Tagged hits become stub LOADED units in the
 * sotinit registry with UNIT_FLAG_F_PERSISTENCE set · PR 8 wires the
 * activate-side guard so they never reach procd.
 *
 * Architecture note: sotfs lives as a linked library inside orch's vspace
 * (PR 3 finding · the only ELF that links it).  Asking sotinit to "talk to
 * sotfs" therefore means sotinit→orch IPC, not a separate sotfs daemon.
 * We reuse the same EP audit_ipc captured from argv[3] · no new cap mint
 * needed (the EP already serves AUDIT_APPEND and F_PERSIST_STAT shares the
 * same listen loop).
 *
 * BOOT TIMING GOTCHA (γ scope reduction):
 *
 *   Orch enters an INNER `seL4_Recv(shell_ep)` loop inside its
 *   ORCH_OP_SPAWN_NATIVE handler (sotShell command window) shortly after
 *   sotinit boots.  While that inner loop runs, orch's main listen_ep is
 *   unattended · a seL4_Call from sotinit→orch listen_ep blocks
 *   indefinitely.  Since the agent_deception demo plants the persistence
 *   files at runtime (long AFTER sotinit's boot scan would have looked),
 *   the boot-time scan is observationally a no-op anyway.  γ ships the
 *   IPC plumbing (dispatcher case + op code + reply struct) so the path
 *   is exercisable from a later context (PR 8 activate-side query, or a
 *   δ follow-up that wires a post-shell-quit re-scan) without blocking
 *   sotinit's listen loop here.
 *
 *   The scan therefore prints "deferred" at boot and returns 0.  This is
 *   the same observable outcome the plan expected ("0 units loaded · paths
 *   don't exist yet") · just reached through a non-blocking code path.
 *
 *   For the demo end-to-end story (agent_deception Stage 7 → PR 10), PR 8
 *   wires the activate-side query: each call to sotinit_activate_service
 *   issues an F_PERSIST_STAT IPC for the unit's backing path, and tags
 *   the unit at that point.  By PR 10's runtime, orch has long since left
 *   the inner shell loop · the IPC succeeds.
 *
 * γ scope · hardcoded path list.  Generalized sotfs readdir is a δ
 * follow-up once the underlying sotfs IPC grows a list_dir op for paths
 * outside the existing /tmp-rooted operator namespace.
 *
 * Spec: docs/superpowers/specs/2026-05-27-stage7-gamma-fpersistence.md §PR-7.
 */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <sel4/sel4.h>

#include <sotinit/unit.h>
#include <orch/proto.h>
#include <sotos/audit_ipc.h>

/* The agent_deception Stage 7 demo writes its persistence payload to
 * these two paths.  Keeping the list short and explicit avoids dragging
 * the full sotfs readdir IPC into γ · PR 9 ships an identical list on
 * the sotcron side so the timer-fire guard sees the same set.  Kept
 * non-static + extern-visible so PR 8's activate-side query can reuse
 * the canonical list (sotinit_sotfs_paths[]) rather than re-declaring
 * it in launcher.c. */
const char *sotinit_sotfs_paths[] = {
    "/etc/systemd/system/backdoor.service",
    "/etc/systemd/system/backdoor.timer",
    NULL
};

/* seL4_Call into orch's F_PERSIST_STAT dispatcher.  Returns:
 *   >0  · path resolved + functor_persistence=1 (tag the unit)
 *    0  · path resolved but flag=0, OR path not resolved (no tag)
 *   <0  · IPC unavailable (audit_ep was never set · scan silently skips)
 *
 * Wire format mirrors include/orch/proto.h · 16 MRs of packed path bytes
 * with the op code in the MessageInfo label (matches PHANTOM_RESPONSE /
 * ORCH_OP_SPAWN convention · the AUDIT_APPEND op is the lone exception
 * that stuffs the op into MR(0)).
 *
 * Exposed (non-static) so PR 8's activate-side guard can call it directly
 * from launcher.c without duplicating the marshalling code · same EP, same
 * wire format, just different invocation point. */
int sotinit_f_persist_stat_ipc(const char *path) {
    seL4_CPtr ep = (seL4_CPtr)sotos_audit_get_ep();
    if (ep == 0) return -1;

    char buf[ORCH_F_PERSIST_STAT_PATH_BYTES];
    memset(buf, 0, sizeof(buf));
    strncpy(buf, path, sizeof(buf) - 1);

    for (int i = 0; i < 16; i++) {
        uint64_t w = 0;
        memcpy(&w, &buf[i * 8], sizeof(w));
        seL4_SetMR(i, w);
    }

    seL4_Call(ep, seL4_MessageInfo_new(ORCH_OP_F_PERSIST_STAT, 0, 0, 16));

    int32_t result = (int32_t)(int64_t)seL4_GetMR(0);
    if (result != 0) return 0;       /* not found · benign · no tag */
    return (int)seL4_GetMR(1);       /* functor_persistence byte */
}

int sotinit_sotfs_scan(void) {
    /* See file-header BOOT TIMING GOTCHA.  At sotinit boot, orch is
     * either still in BOOTSTRAP (heavy · STO spawn nested inside) or
     * has already entered the inner sotShell command-window loop where
     * the main listen_ep is unattended.  Either way, a seL4_Call from
     * sotinit→orch's listen_ep would block indefinitely · breaking
     * sotinit's downstream service activation + listen loop.
     *
     * γ scope · log the deferral so smoke / operator triage can see the
     * banner without firing the IPC.  PR 8 wires the activate-side query
     * (per-unit, called from sotinit_activate_service) which runs after
     * orch has left the inner shell loop · IPC succeeds there. */
    printf("[sotinit] sotfs scan · deferred to activate-time · "
           "F_PERSIST_STAT IPC plumbed (PR 8 wires the per-unit query)\n");
    printf("[sotinit] sotfs scan · 0 units loaded (0 F_persistence)\n");
    return 0;
}
