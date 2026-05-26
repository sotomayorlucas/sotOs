/* sotOs · lucas · proc_t snapshot loader · reads procd's SHM via seqlock.
 *
 * Used by every process-introspection handler that needs to lie consistently
 * about another process (kill target, wait4 target, getppid, getsid).
 * Single seqlock loop per call · no IPC on the hot path.
 */
#ifndef LUCAS_PROCD_VIEW_H
#define LUCAS_PROCD_VIEW_H

#include <stdint.h>

typedef struct {
    uint32_t  fake_pid;
    uint32_t  ppid;          /* parent's fake_pid · 0 if no parent (init) */
    uint32_t  pgid;
    uint32_t  sid;
    uint32_t  tier;          /* proc_tier_t cast */
    uint16_t  functor_proc;  /* FPROC_IDENTITY | FPROC_PHANTOM_FORK | FPROC_REVOKED */
    uint8_t   state;         /* proc_state_t cast */
    uint8_t   valid;         /* 0 if slot==0 or SHM unmapped · caller falls back */
} lucas_proc_view_t;

/* Load a slot's snapshot via seqlock. Returns 0 on success (out->valid=1).
 * Returns -1 if slot==0 or g_procd_shm_base==NULL (out->valid=0). */
int lucas_procd_view_load(uint32_t slot, lucas_proc_view_t *out);

/* Linear-scan procd's table by fake_pid. Returns 0 if found (out->valid=1).
 * Returns -1 if not found. Cold path · ~256 iter worst case. */
int lucas_procd_view_by_fake_pid(uint32_t fake_pid, lucas_proc_view_t *out);

#endif
