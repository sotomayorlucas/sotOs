/*
 * sotOs · LUCAS L3b-T1 · fork() implementation (shared fault EP model).
 *
 * When a sotBox calls fork():
 *   1. Allocate a new sotbox slot.
 *   2. Build a child sotbox_t (lucas_state_t) cloned from parent.
 *      - Borrowed env pointers (simple/vka/parent_vspace) stay.
 *      - Owned caps (client_tcb/vspace/cnode/fault_ep/ipc_buffer) get
 *        fresh allocations.
 *      - Linux process state (entry_point, brk_*, mmap_high_water,
 *        synthetic_pid, fd_table) copies; synthetic_pid overridden to slot+1.
 *   3. Eager-copy parent's vspace into child via copy_page / copy_region.
 *   4. lucas_client_setup for child: mints a badged copy of the shared fault
 *      EP, installs it in child's CNode, allocates IPC buffer and TCB.
 *   5. Set child's initial registers: copy parent's CURRENT register state
 *      (advance RIP+2 for the child so it resumes AFTER the syscall),
 *      override rax=0 (fork returns 0 in child).
 *   6. Resume child TCB.  Return child_pid to parent IMMEDIATELY.
 *      NO nested fault loop · parent and child are both serviced by
 *      orch_fault_loop concurrently.
 *
 * L3a's SaveCaller / reply_already_sent dance is GONE: the parent's fork()
 * handler in lucas_handle_one_fault writes rax=child_pid, advances RIP, and
 * calls seL4_Reply normally.  orch_fault_loop then picks up whoever faults
 * next (parent or child).
 */

#include <orch/sotbox.h>
#include <orch/arena.h>
#include <orch/pipe.h>
#include <sotos/random.h>
#include <sotos/pidrand.h>   /* C2 #10 · deterministic display_pid (ASLR-independent) */
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/object.h>
#include <vka/capops.h>

#include <procd/proc.h>
#include <procd/shm.h>

/* These are defined in the lucas static library which orch links against. */
extern vka_t *orch_vka(void);
extern int  sotbox_alloc_slot(lucas_state_t *st);
extern void sotbox_free_slot(int slot);
extern int  create_client_vspace(lucas_state_t *st);
extern int  lucas_client_setup(lucas_state_t *st);

/* PR 11 · procd cross-vspace SHM base · captured by orch/main.c from
 * BOOTSTRAP.bs.procd_shm_base.  0 means the cross-vspace mapping has not
 * been wired yet (deferred to PR 14) · in that case we fall back to the
 * legacy lucas_state.tier field which is the authoritative demo-driving
 * tier today. */
extern void *g_procd_shm_base;
extern void *g_procd_shm_ro;   /* procd-readers · orch's RO view of procd's table */

extern int orch_procd_fork(uint32_t parent_slot,
                            uint32_t *out_slot,
                            uint32_t *out_synthetic_pid);

/* Eager copy of a single page from parent vspace to child vspace.
 * Both vaddrs are the SAME (POSIX fork). Returns 0 on success, -1 on error. */
static int copy_page(lucas_state_t *parent, lucas_state_t *child,
                     uintptr_t page_vaddr) {
    seL4_CPtr p_frame = vspace_get_cap(&parent->client_vspace_abs,
                                       (void *)page_vaddr);
    if (!p_frame) return 0;  /* not mapped · skip silently */

    /* Allocate + map a fresh frame in the child at the same vaddr. */
    reservation_t res = vspace_reserve_range_at(&child->client_vspace_abs,
                                                (void *)page_vaddr, 4096,
                                                seL4_ReadWrite, 1);
    if (res.res == NULL) {
        printf("[fork] reserve_at(0x%lx) failed\n", (unsigned long)page_vaddr);
        return -1;
    }
    int err = vspace_new_pages_at_vaddr(&child->client_vspace_abs,
                                        (void *)page_vaddr, 1, 12, res);
    if (err) {
        printf("[fork] new_pages_at(0x%lx) failed err=%d\n",
               (unsigned long)page_vaddr, err);
        vspace_free_reservation(&child->client_vspace_abs, res);
        return -1;
    }
    seL4_CPtr c_frame = vspace_get_cap(&child->client_vspace_abs,
                                       (void *)page_vaddr);
    if (!c_frame) {
        printf("[fork] child get_cap(0x%lx) NULL after map\n",
               (unsigned long)page_vaddr);
        return -1;
    }

    /* Map both frames into orch's own vspace via dup_and_map, memcpy, unmap. */
    void *p_local = sel4utils_dup_and_map(parent->vka, parent->parent_vspace,
                                          p_frame, seL4_PageBits);
    if (!p_local) {
        printf("[fork] dup_and_map parent frame 0x%lx failed\n",
               (unsigned long)page_vaddr);
        return -1;
    }
    void *c_local = sel4utils_dup_and_map(parent->vka, parent->parent_vspace,
                                          c_frame, seL4_PageBits);
    if (!c_local) {
        printf("[fork] dup_and_map child frame 0x%lx failed\n",
               (unsigned long)page_vaddr);
        sel4utils_unmap_dup(parent->vka, parent->parent_vspace,
                            p_local, seL4_PageBits);
        return -1;
    }
    memcpy(c_local, p_local, 4096);
    sel4utils_unmap_dup(parent->vka, parent->parent_vspace,
                        c_local, seL4_PageBits);
    sel4utils_unmap_dup(parent->vka, parent->parent_vspace,
                        p_local, seL4_PageBits);
    return 0;
}

/* Walk a region [base..base+size) page-by-page, copying any mapped pages. */
static int copy_region(lucas_state_t *parent, lucas_state_t *child,
                       uintptr_t base, size_t size, const char *what) {
    uintptr_t start = base & ~0xFFFUL;
    uintptr_t end   = (base + size + 0xFFFUL) & ~0xFFFUL;
    int copied = 0;
    for (uintptr_t p = start; p < end; p += 4096) {
        if (copy_page(parent, child, p) == 0) ++copied;
    }
    printf("[fork]   region %s: 0x%lx..0x%lx · %d pages copied\n",
           what, (unsigned long)start, (unsigned long)end, copied);
    return 0;
}

/* Share a read-only region from parent into child WITHOUT allocating new
 * frame objects.  Uses cap copies of the parent's existing frames.
 * This saves one frame allocation per page — crucial for TEXT which is
 * identical across all busybox instances and never written.
 * Returns 0 (skips non-mapped pages silently). */
/* Returns the number of pages shared (RO cap-copies) so the caller can record
 * the TEXT-owner lifetime dependency only when sharing actually happened. */
static int share_region_ro(lucas_state_t *parent, lucas_state_t *child,
                            uintptr_t base, size_t size, const char *what) {
    uintptr_t start = base & ~0xFFFUL;
    uintptr_t end   = (base + size + 0xFFFUL) & ~0xFFFUL;
    int shared = 0;

    for (uintptr_t p = start; p < end; p += 4096) {
        seL4_CPtr p_frame = vspace_get_cap(&parent->client_vspace_abs,
                                           (void *)p);
        if (!p_frame) continue;  /* not mapped · skip */

        /* Reserve the same vaddr in the child. */
        reservation_t res = vspace_reserve_range_at(&child->client_vspace_abs,
                                                    (void *)p, 4096,
                                                    seL4_CanRead, 1);
        if (res.res == NULL) continue;  /* skip on failure */

        /* Cap-copy the parent's frame cap into a fresh cslot so we can
         * pass it to vspace_map_pages_at_vaddr. */
        seL4_CPtr tmp_cptr;
        if (vka_cspace_alloc(child->vka, &tmp_cptr) != 0) {
            vspace_free_reservation(&child->client_vspace_abs, res);
            continue;
        }
        cspacepath_t src_path, dst_path;
        vka_cspace_make_path(parent->vka, p_frame, &src_path);
        vka_cspace_make_path(child->vka, tmp_cptr, &dst_path);
        if (vka_cnode_copy(&dst_path, &src_path, seL4_CanRead) != 0) {
            vka_cspace_free(child->vka, tmp_cptr);
            vspace_free_reservation(&child->client_vspace_abs, res);
            continue;
        }

        seL4_CPtr caps[1] = { tmp_cptr };
        uintptr_t cookies[1] = { 0 };
        int err = vspace_map_pages_at_vaddr(&child->client_vspace_abs,
                                            caps, cookies,
                                            (void *)p, 1, 12, res);
        if (err != 0) {
            vka_cnode_delete(&dst_path);
            vka_cspace_free(child->vka, tmp_cptr);   /* tmp_cptr was alloc'd from child->vka */
            vspace_free_reservation(&child->client_vspace_abs, res);
            continue;
        }
        /* Don't free tmp_cptr here — the vspace now holds the mapping.
         * cslot is leaked intentionally (child exit cleanup handles this). */
        ++shared;
    }

    printf("[fork]   region %s: 0x%lx..0x%lx · %d pages shared (RO)\n",
           what, (unsigned long)start, (unsigned long)end, shared);
    return shared;
}

/* Storage for child sotBoxes.  We support at most SOTBOX_MAX_SLOTS-1 children
 * (slot 0 always belongs to the first parent from lucas_run_l1). */
static lucas_state_t  child_storage[SOTBOX_MAX_SLOTS - 1];
static bool           child_storage_used[SOTBOX_MAX_SLOTS - 1];

int64_t sotbox_fork(lucas_state_t *parent) {
    /* PR 11 · synth fork policy gate.
     *
     * If the parent is Tier 2 (shadow / synth), skip the seL4 mechanics
     * entirely · no eager-vspace-copy, no TCB allocation.  Procd allocates
     * a "silence" slot whose state stays NASCENT forever and whose seL4 caps
     * stay 0; the malware sees a valid positive synthetic_pid (the synth
     * child's identity) and can attempt to "communicate" with it through
     * the F_proc functor · the operator sees EV_SYNTH_FORK and no new
     * sotbox in sotinfo.
     *
     * Tier-detection · two-source check.  The authoritative demo-driving
     * tier today is lucas_state_t.tier (set by lucas_set_tier(); reflected
     * in F_2 / functor->is_isolated).  We ALSO consult procd's proc_t.tier
     * when the cross-vspace SHM mapping is live (g_procd_shm_base != 0) ·
     * forward-compat for PR 14+ when SHM becomes the source of truth.
     * Either signal triggers the synth path. */
    bool parent_is_tier2 = (parent->tier == 2);

    /* SSH canary-shell exception (Phase B).  An interactive canary shell served
     * over SSH (console_src == SSH_RING, inherited by the whole fork subtree
     * via `*child = *parent`) MUST run its children for real — the attacker
     * has to SEE real `cat /etc/passwd` / `ls` / `id` output streamed back as
     * CHANNEL_DATA, which only a real fork+exec produces.  Containment is
     * still intact: the child inherits tier == 2, so its file writes are
     * silenced-dropped, its network is synth, the fork-bomb quota still counts
     * each fork, and its arena is revoked at reap.  We lift ONLY the
     * "don't really run children" deception for this subtree. */
    bool canary_shell_real_fork =
        (parent->console_src == LUCAS_CONSOLE_SRC_SSH_RING) ||
        parent->console_interactive;   /* local keyboard bbsh too: its applets
                                        * (id/ls/...) must really run so the
                                        * on-screen shell is usable. Same tier-2
                                        * containment as the SSH subtree. */
    if (!parent_is_tier2 && parent->procd_slot != 0 &&
        g_procd_shm_ro != NULL) {
        procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_ro;
        if (hdr->magic == PROCD_SHM_MAGIC &&
            parent->procd_slot < hdr->table_n) {
            proc_t *parent_pt = (proc_t *)((uint8_t *)g_procd_shm_ro +
                                             hdr->table_ofs +
                                             sizeof(proc_t) * parent->procd_slot);
            if (procd_tier_load_bounded(parent_pt, 64) == PROC_TIER_2) {
                parent_is_tier2 = true;   /* additive · never downgrades */
            }
        }
    }

    if (parent_is_tier2 && !canary_shell_real_fork) {
        uint32_t pd_slot = 0, pd_synthetic = 0;
        int rc = orch_procd_fork(parent->procd_slot, &pd_slot, &pd_synthetic);
        if (rc >= 0) {
            printf("[orch] synth fork · child=%u parent_slot=%u (no real TCB)\n",
                   pd_synthetic, parent->procd_slot);
            /* Return synth PID to caller; no real child created. */
            return (int64_t)pd_synthetic;
        }
        printf("[orch] synth fork announce failed rc=%d · falling through to real fork\n",
               rc);
        /* Fall through · the real-fork path will run, which is a safe
         * (if non-ideal) fallback that still creates a child sotbox. */
    }

    /* --- Step 1: find free child storage slot --- */
    int local_idx = -1;
    for (int i = 0; i < SOTBOX_MAX_SLOTS - 1; ++i) {
        if (!child_storage_used[i]) {
            local_idx = i;
            child_storage_used[i] = true;
            break;
        }
    }
    if (local_idx < 0) {
        printf("[fork] no free child_storage\n");
        return -(int64_t)11;  /* -EAGAIN */
    }
    lucas_state_t *child = &child_storage[local_idx];

    /* --- Step 2: shallow-copy parent state, reset owned caps --- */
    *child = *parent;
    /* P2b · arena-backed fork child (closes P2a's B2 leak); acquired after slot alloc. */
    child->arena             = NULL;   /* set below, after sotbox_alloc_slot */
    child->fork_attempts     = 0;      /* do NOT inherit the parent's count (*child=*parent) */
    child->marked_for_teardown            = 0;
    child->parent_slot       = parent->slot_index;
    child->child_storage_idx = local_idx;
    child->text_owner_slot   = -1;     /* set below iff share_region_ro shares TEXT */
    /* child->vka stays the inherited parent value for now; overwritten below
     * (after the arena acquire) before any allocation. */
    /* Reset the procd binding · child must get its own slot via the
     * announce below. If announce fails, procd_slot stays 0 and lucas
     * skips the exit/wait announces, preserving the invariant
     * "procd_slot==0 means no procd binding". */
    child->procd_slot = 0;
    /* Borrowed env (simple, vka, parent_vspace) intentionally kept. */
    child->client_tcb               = 0;
    child->client_vspace            = 0;
    memset(&child->client_vspace_abs,  0, sizeof(child->client_vspace_abs));
    memset(&child->client_vspace_data, 0, sizeof(child->client_vspace_data));
    child->fault_ep                 = 0;
    child->client_cnode             = 0;
    child->client_ipc_buffer_frame  = 0;
    child->exited                   = 0;
    child->exit_code                = 0;
    /* L3b-T1: no SaveCaller fields needed */
    child->reply_already_sent       = 0;
    child->saved_reply_cap          = 0;
    /* L3b-T2: child starts RUNNING; it does not inherit parent's wait state. */
    child->state                    = SOTBOX_STATE_RUNNING;
    child->waiting_reply_cap        = 0;
    child->waiting_for_pid          = 0;
    child->waiting_status_vaddr     = 0;
    /* L3b-T4: child does not inherit pipe-blocking state. */
    child->waiting_pipe             = NULL;
    child->waiting_pipe_buf         = 0;
    child->waiting_pipe_count       = 0;

    /* L3b-T4: bump pipe refcounts for all inherited pipe fds.
     * The shallow copy already replicated the pipe pointer; we need to
     * tell the pipe object that another end is open. */
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (child->fds[i].kind == LUCAS_FD_PIPE_READ && child->fds[i].pipe) {
            lucas_pipe_add_reader(child->fds[i].pipe);
        } else if (child->fds[i].kind == LUCAS_FD_PIPE_WRITE && child->fds[i].pipe) {
            lucas_pipe_add_writer(child->fds[i].pipe);
        }
    }

    /* Register in the slot table so badged fault messages can find it. */
    int slot = sotbox_alloc_slot(child);
    if (slot < 0) {
        printf("[fork] sotbox_alloc_slot failed · table full\n");
        child_storage_used[local_idx] = false;
        return -(int64_t)11;
    }
    child->slot_index = slot;
    child->synthetic_pid   = slot + 1;   /* simple but collision-free for L3b */
    /* OBSD-ζ PID-DISPLAY · child gets a display_pid distinct from the parent
     * (keyed on the child's own synthetic_pid) so the Linux-visible getpid() differs
     * between parent and child · C2 #10 · reproducible-by-design (deterministic
     * · never 0) · SEPARATE PRNG so the ASLR/entropy stream is untouched. */
    child->display_pid = sotos_pid_display((uint32_t)child->synthetic_pid);
    printf("[fork] parent pid=%d → child pid=%d (slot=%d) child_display_pid=%u\n",
           parent->synthetic_pid, child->synthetic_pid, slot,
           (unsigned int)child->display_pid);

    /* P2b · the child's OWN objects (PML4/TCB/copy_page DATA+STACK frames + client-side
     * page-tables) come from a dedicated arena → revoked wholesale at reap. orch's
     * parent-vspace bookkeeping stays on orch_vka() (orch_parent_new_pages is NOT routed —
     * the P2a blocker-1/2 lesson). */
    child->arena = sotbox_arena_acquire();
    if (!child->arena) {
        printf("[fork] no free arena for child · pool exhausted\n");
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)11;  /* -EAGAIN */
    }
    child->vka = &child->arena->vka;   /* overrides the inherited parent vka */
    extern void orch_set_vspace_owner(lucas_state_t *st);
    orch_set_vspace_owner(child);      /* zero-leak · charge child bookkeeping to its window+arena */

    /* --- Step 3: create child vspace (fresh PML4 + ASID) --- */
    if (create_client_vspace(child) != 0) {
        printf("[fork] create_client_vspace failed\n");
        goto fail_child;
    }

    /* vDSO arc · Task 4 · map [vvar][vdso] at SOTOS_VDSO_BASE into the child's
     * fresh vspace (the eager-copy below only touches the low program ranges,
     * not the 128-TiB vDSO window).  The child's stack — copied from the parent
     * — already carries AT_SYSINFO_EHDR pointing here.  Non-fatal. */
    if (lucas_map_vdso(child) != 0)
        printf("[fork] vDSO map failed · child libc uses syscall fallback\n");

    /* --- Step 4: eager-copy memory regions ---
     * We use vspace_get_cap over conservative ranges.  For any page NOT
     * mapped in the parent, copy_page silently skips it (returns 0). */

    /* TEXT + RODATA: first PT_LOAD, typically 0x400000 .. ~0x600000.
     * TEXT is read-only and identical for all busybox instances — share
     * the parent's frames (RO cap copies) instead of allocating new ones.
     * This halves the frame allocation cost of each fork(). */
    int text_shared = share_region_ro(parent, child, 0x400000, 0x200000,
                                      "TEXT+RODATA");
    if (text_shared > 0) {
        /* v1.0-rc1 lifetime fix · record which arena OWNS the frame objects the
         * child now executes from.  The child's caps are RO cap-COPIES derived
         * from the parent's mapped TEXT frames; if the PARENT is itself a sharer
         * (its TEXT is the grandparent's frames) the true owner is transitive —
         * inherit parent->text_owner_slot in that case so the dependency points
         * at the arena that actually backs the frame objects. */
        child->text_owner_slot = (parent->text_owner_slot >= 0)
                               ? parent->text_owner_slot
                               : parent->slot_index;
        printf("[fork]   TEXT lifetime · owner slot=%d pid=%d → sharer slot=%d pid=%d"
               " · vrange 0x%lx..0x%lx · %d pages (RO cap-copies of owner arena)\n",
               child->text_owner_slot,
               (sotbox_get_slot(child->text_owner_slot)
                    ? sotbox_get_slot(child->text_owner_slot)->synthetic_pid : -1),
               child->slot_index, child->synthetic_pid,
               0x400000UL, 0x600000UL, text_shared);
    }
    /* DATA: second PT_LOAD, typically 0x600000 .. ~0x800000.
     * DATA is writable and must be copied (COW semantics). */
    copy_region(parent, child, 0x600000, 0x200000, "DATA");
    /* BRK: heap grown by sbrk/brk */
    if (parent->brk_base != 0 && parent->brk_top > parent->brk_base) {
        copy_region(parent, child, parent->brk_base,
                    parent->brk_top - parent->brk_base, "BRK");
    }
    /* STACK: conservative 16 pages below stack_top (grows down) */
    if (parent->stack_top != 0) {
        uintptr_t stack_base = parent->stack_top - 16 * 4096;
        copy_region(parent, child, stack_base, 16 * 4096, "STACK");
    }
    /* MMAP: anonymous mappings above LUCAS_MMAP_BASE */
    if (parent->mmap_high_water > 0x40000000UL) {
        copy_region(parent, child, 0x40000000UL,
                    parent->mmap_high_water - 0x40000000UL, "MMAP");
    }
    orch_set_vspace_owner(NULL);   /* child bookkeeping done */

    /* --- Step 5: lucas_client_setup for child ---
     * Mints a badged copy of the shared fault EP (badge = child->slot_index+1),
     * installs it in child's CNode, allocates IPC buffer, TCB, configures.
     * Writes initial registers (entry_point / stack_top from shallow copy)
     * but we overwrite them in step 6. */
    if (lucas_client_setup(child) != 0) {
        printf("[fork] lucas_client_setup failed\n");
        goto fail_child;
    }

    /* --- Step 6: set child's register state ---
     * Read the parent's CURRENT registers (while it is paused in the fault
     * handler for the fork() syscall).  The handler has NOT yet advanced
     * RIP by +2, so we must do it ourselves for the child so it resumes
     * AFTER the syscall instruction, matching what the parent will see
     * when orch_fault_loop writes parent's registers back. */
    seL4_UserContext p_regs;
    /* Read ALL 20 fields (rip..r15 + fs_base + gs_base) so the child
     * inherits the parent's TLS base (fs_base).  Without this the child
     * starts with fs_base=0 and any musl %fs: access segfaults at NULL. */
    int rerr = seL4_TCB_ReadRegisters(parent->client_tcb, false, 0,
                                      sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (rerr) {
        printf("[fork] ReadRegisters(parent) failed err=%d\n", rerr);
        goto fail_child;
    }
    /* Child sees rax=0 (fork returns 0 in child), rip advanced past syscall. */
    p_regs.rax = 0;
    p_regs.rip = p_regs.rip + 2;   /* skip `syscall` instruction */
    p_regs.rcx = p_regs.rip;       /* mirror for sysret path */
    p_regs.r11 = p_regs.rflags;
    /* fs_base / gs_base are preserved from parent (TLS shared-memory copy). */

#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-orch_fork:318] tcb=%lu rax=0x%lx rip=0x%lx (fork child)\n",
           (unsigned long)child->client_tcb,
           (unsigned long)p_regs.rax,
           (unsigned long)p_regs.rip);
#endif
    int werr = seL4_TCB_WriteRegisters(child->client_tcb, false, 0,
                                       sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (werr) {
        printf("[fork] WriteRegisters(child) failed err=%d\n", werr);
        goto fail_child;
    }

    /* --- Step 7: resume child and return IMMEDIATELY to parent ---
     * L3b-T1: NO nested fault loop, NO SaveCaller dance.
     * The child is now a live TCB registered in the slot table with its
     * badge set.  orch_fault_loop will pick up its faults next iteration.
     * The parent's fork() handler returns child_pid here; orch_fault_loop
     * writes it into parent's rax and sends seL4_Reply normally. */
    int rerr2 = seL4_TCB_Resume(child->client_tcb);
    if (rerr2) {
        printf("[fork] TCB_Resume(child) failed err=%d\n", rerr2);
        goto fail_child;
    }
    printf("[fork] child resumed (slot=%d pid=%d) · no nested loop · returning to parent\n",
           slot, child->synthetic_pid);

    /* PR 6/7 · shadow-announce the new child to procd so procd owns the
     * proc_t accounting (ppid, pgid, sid, tier, functor binding,
     * pledge) for the freshly forked sotbox.  Orch keeps the eager
     * vspace-copy seL4 mechanics that just executed above · this is
     * announce-only.  PR 7 dropped the PROCD_TAKEOVER_SPAWN gate · the
     * announce is now unconditional.
     *
     * parent_slot is the parent's procd-side slot · cached on
     * lucas_state_t at the spawn announce.  0 (anomaly) means the
     * parent has no procd binding (an announce earlier failed); procd
     * treats 0 as "no parent" and still allocates a valid child slot. */
    {
        extern int orch_procd_fork(uint32_t parent_slot,
                                    uint32_t *out_slot,
                                    uint32_t *out_synthetic_pid);
        uint32_t parent_slot   = parent->procd_slot;
        uint32_t pd_child_slot = 0, pd_child_pid = 0;
        int rc = orch_procd_fork(parent_slot,
                                  &pd_child_slot, &pd_child_pid);
        if (rc < 0) {
            printf("[orch] procd OP_FORK announce failed rc=%d · sotbox still spawned\n",
                   rc);
        } else {
            printf("[orch] procd fork announced child slot=%u synthetic_pid=%u (parent_slot=%u)\n",
                   pd_child_slot, pd_child_pid, parent_slot);
            /* Stash procd_slot on the new lucas_state_t so the child's
             * later exit_group can announce against the right slot. */
            child->procd_slot = pd_child_slot;
        }
    }

    /* P2a · the child's own seL4 objects (fresh vspace/TCB/CNode/IPC frame/
     * fault EP) are built and the child is resumed.  Mark it owned so reap
     * reclaims them.  forked=1: the child's TEXT frames are RO cap-copies of
     * the LIVE parent's frames (share_region_ro above), so sotbox_destroy must
     * tear the child's vspace down WITHOUT freeing the shared frame objects. */
    child->seL4_objects_owned = 1;
    child->forked             = 1;

    /* Return child_pid to parent's fault handler.
     * orch_fault_loop writes this into parent's rax and replies normally.
     * Child and parent are now both live TCBs in the shared-EP table. */
    return (int64_t)child->synthetic_pid;

fail_child:
    /* P2b · every post-acquire failure lands here: revoke the child's arena
     * (else it permanently burns 1 of 8 arenas → pool drain under churn) and
     * release the slot + child_storage index. */
    if (child->arena) { sotbox_arena_revoke(child->arena); child->arena = NULL; }
    extern void orch_vspace_window_release(int slot);
    orch_vspace_window_release(slot);
    sotbox_free_slot(slot);
    child_storage_used[local_idx] = false;
    return -(int64_t)12;  /* -ENOMEM */
}

/* P2b · release the child_storage[] slot a forked child occupies, at its reap.
 * Without this the slot leaks (set true at fork, never cleared on a successful
 * child's exit) → after SOTBOX_MAX_SLOTS-1 lifetime forks every fork -> -EAGAIN. */
void sotbox_fork_release_storage(lucas_state_t *st)
{
    if (st && st->child_storage_idx >= 0 &&
        st->child_storage_idx < (int)(SOTBOX_MAX_SLOTS - 1)) {
        child_storage_used[st->child_storage_idx] = false;
        st->child_storage_idx = -1;
    }
}
