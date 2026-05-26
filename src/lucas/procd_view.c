/* sotOs · lucas · procd_view · SHM seqlock loader. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <lucas/procd_view.h>

extern void *g_procd_shm_base;  /* set by orch bootstrap; lucas inherits */

static proc_t *proc_t_at_slot(uint32_t slot) {
    if (slot == 0 || g_procd_shm_base == NULL) return NULL;
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_base;
    if (slot >= hdr->table_n) return NULL;
    return (proc_t *)((uint8_t *)g_procd_shm_base + hdr->table_ofs +
                       sizeof(proc_t) * slot);
}

static void view_clear(lucas_proc_view_t *out) {
    memset(out, 0, sizeof(*out));
    out->valid = 0;
}

int lucas_procd_view_load(uint32_t slot, lucas_proc_view_t *out) {
    if (out == NULL) return -1;
    proc_t *p = proc_t_at_slot(slot);
    if (p == NULL) { view_clear(out); return -1; }

    /* Seqlock read · mirror of include/procd/shm.h:32-41 procd_tier_load,
     * but capturing the full snapshot in one consistent pass. */
    for (;;) {
        uint64_t v1 = __atomic_load_n(&p->version, __ATOMIC_ACQUIRE);
        if (v1 & 1ull) { __builtin_ia32_pause(); continue; }
        out->fake_pid     = p->fake_pid;
        out->ppid         = p->ppid;
        out->pgid         = p->pgid;
        out->sid          = p->sid;
        out->tier         = (uint32_t)p->tier;
        out->functor_proc = p->functor_proc;
        out->state        = (uint8_t)p->state;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t v2 = __atomic_load_n(&p->version, __ATOMIC_RELAXED);
        if (v1 == v2) { out->valid = 1; return 0; }
    }
}

int lucas_procd_view_by_fake_pid(uint32_t fake_pid, lucas_proc_view_t *out) {
    if (out == NULL || fake_pid == 0 || g_procd_shm_base == NULL) {
        view_clear(out);
        return -1;
    }
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_base;
    for (uint32_t i = 1; i < hdr->table_n; i++) {
        if (lucas_procd_view_load(i, out) == 0 &&
            out->valid && out->fake_pid == fake_pid &&
            out->state != PROC_STATE_FREE) {
            return 0;
        }
    }
    view_clear(out);
    return -1;
}
