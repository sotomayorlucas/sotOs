/*
 * sotOs · LUCAS L3a · fork() implementation (nested-fault-loop model).
 *
 * When a sotBox calls fork():
 *   1. Allocate a new sotbox slot.
 *   2. Build a child sotbox_t (lucas_state_t) cloned from parent.
 *      - Borrowed env pointers (simple/vka/parent_vspace) stay.
 *      - Owned caps (client_tcb/vspace/cnode/fault_ep/ipc_buffer) get
 *        fresh allocations.
 *      - Linux process state (entry_point, brk_*, mmap_high_water,
 *        fake_pid, fd_table) copies; fake_pid overridden to slot+1.
 *      - Stack vaddrs copy · fresh frames mapped at same client vaddrs
 *        in child vspace (POSIX fork semantics).
 *   3. Eager-copy parent's vspace into child via copy_page / copy_region.
 *   4. lucas_client_setup for child: alloc fault_ep + cnode + ipc_buffer +
 *      TCB, configure, but do NOT write initial registers (we'll do that).
 *   5. Set child's initial registers: copy parent's CURRENT register state
 *      (RIP already at the syscall instruction · the parent fault loop will
 *      advance RIP by +2 after we return · we must pre-advance here so the
 *      child starts AFTER the syscall), then override rax=0 (child return).
 *   6. Resume child via lucas_fault_loop(child) · nested fault loop.
 *      Blocks until child exits.
 *   7. sotbox_record_exit + free slot.  Return child_pid to parent.
 *
 * Parent's fault loop receives child_pid as rax return value.
 */

#include <orch/sotbox.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/object.h>
#include <vka/capops.h>

/* These are defined in the lucas static library which orch links against. */
extern int  sotbox_alloc_slot(lucas_state_t *st);
extern void sotbox_free_slot(int slot);
extern void lucas_fault_loop(lucas_state_t *st);
extern int  create_client_vspace(lucas_state_t *st);
extern int  lucas_client_setup(lucas_state_t *st);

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

/* Storage for child sotBoxes.  We support at most SOTBOX_MAX_SLOTS-1 children
 * (slot 0 always belongs to the first parent from lucas_run_l1). */
static lucas_state_t  child_storage[SOTBOX_MAX_SLOTS - 1];
static bool           child_storage_used[SOTBOX_MAX_SLOTS - 1];

int64_t sotbox_fork(lucas_state_t *parent) {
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

    /* Register in the slot table so badged fault messages can find it. */
    int slot = sotbox_alloc_slot(child);
    if (slot < 0) {
        printf("[fork] sotbox_alloc_slot failed · table full\n");
        child_storage_used[local_idx] = false;
        return -(int64_t)11;
    }
    child->slot_index = slot;
    child->fake_pid   = slot + 1;   /* simple but collision-free for L3a */
    printf("[fork] parent pid=%d → child pid=%d (slot=%d)\n",
           parent->fake_pid, child->fake_pid, slot);

    /* --- Step 3: create child vspace (fresh PML4 + ASID) --- */
    if (create_client_vspace(child) != 0) {
        printf("[fork] create_client_vspace failed\n");
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)12;  /* -ENOMEM */
    }

    /* --- Step 4: eager-copy memory regions ---
     * We use vspace_get_cap over conservative ranges.  For any page NOT
     * mapped in the parent, copy_page silently skips it (returns 0). */

    /* TEXT + RODATA: first PT_LOAD, typically 0x400000 .. ~0x600000 */
    copy_region(parent, child, 0x400000, 0x200000, "TEXT+RODATA");
    /* DATA: second PT_LOAD, typically 0x600000 .. ~0x800000 */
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

    /* --- Step 5: lucas_client_setup for child ---
     * Allocates new fault_ep, cnode, IPC buffer frame, TCB; configures TCB.
     * This also writes initial registers (entry_point / stack_top from the
     * shallow copy), but we will overwrite them immediately after. */
    if (lucas_client_setup(child) != 0) {
        printf("[fork] lucas_client_setup failed\n");
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)12;
    }

    /* --- Step 6: set child's register state ---
     * Read the parent's CURRENT registers (while it is still faulted/paused
     * inside the fault loop handler).  The fault loop has NOT yet advanced
     * RIP by +2, so we must do it ourselves for the child so it resumes
     * AFTER the syscall instruction, matching what the parent will see. */
    seL4_UserContext p_regs;
    int rerr = seL4_TCB_ReadRegisters(parent->client_tcb, false, 0,
                                      18, &p_regs);
    if (rerr) {
        printf("[fork] ReadRegisters(parent) failed err=%d\n", rerr);
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)5;  /* -EIO */
    }
    /* Child sees rax=0 (fork returns 0 in child), rip advanced past syscall. */
    p_regs.rax = 0;
    p_regs.rip = p_regs.rip + 2;   /* skip `syscall` instruction */
    p_regs.rcx = p_regs.rip;       /* mirror for sysret path */
    p_regs.r11 = p_regs.rflags;

    int werr = seL4_TCB_WriteRegisters(child->client_tcb, false, 0,
                                       18, &p_regs);
    if (werr) {
        printf("[fork] WriteRegisters(child) failed err=%d\n", werr);
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)5;
    }

    /* --- Step 7: save the parent's reply cap (before nested fault loop).
     *
     * The seL4 kernel stores ONE implicit reply cap per thread.  Every
     * seL4_Recv overwrites it.  The inner lucas_fault_loop(child) will
     * call seL4_Recv many times (once per child syscall), clobbering the
     * parent's reply cap each time.  If the outer fault loop later calls
     * seL4_Reply it would reply to the LAST child fault (already replied
     * to), not to the parent's fork() fault, leaving the parent hung.
     *
     * Fix: save the current reply cap into a fresh VKA-allocated CSlot
     * NOW (before any child Recvs happen), then after the nested loop the
     * outer fault loop uses seL4_Send(saved_reply_cap) to unblock the
     * parent.  The flag reply_already_sent instructs the outer loop to
     * take that path instead of seL4_Reply.
     */
    {
        seL4_CPtr reply_slot = 0;
        int ae = vka_cspace_alloc(parent->vka, &reply_slot);
        if (ae != 0 || reply_slot == 0) {
            printf("[fork] vka_cspace_alloc for reply cap failed (%d)\n", ae);
            sotbox_free_slot(slot);
            child_storage_used[local_idx] = false;
            return -(int64_t)12;
        }
        cspacepath_t reply_path;
        vka_cspace_make_path(parent->vka, reply_slot, &reply_path);
        int sav = seL4_CNode_SaveCaller(reply_path.root, reply_path.capPtr,
                                         reply_path.capDepth);
        if (sav != seL4_NoError) {
            printf("[fork] seL4_CNode_SaveCaller failed err=%d\n", sav);
            vka_cspace_free(parent->vka, reply_slot);
            sotbox_free_slot(slot);
            child_storage_used[local_idx] = false;
            return -(int64_t)5;
        }
        parent->saved_reply_cap    = reply_slot;
        parent->reply_already_sent = 1;
        printf("[fork] parent reply cap saved (cslot=%lu)\n",
               (unsigned long)reply_slot);
    }

    /* --- Step 8: resume child and enter nested fault loop ---
     * lucas_client_setup left the TCB configured but not resumed.
     * Resume it now, then drop into lucas_fault_loop which blocks until
     * child->exited becomes true. */
    int rerr2 = seL4_TCB_Resume(child->client_tcb);
    if (rerr2) {
        printf("[fork] TCB_Resume(child) failed err=%d\n", rerr2);
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)5;
    }
    printf("[fork] child resumed · entering nested fault loop\n");
    lucas_fault_loop(child);
    printf("[fork] child exited code=%d · returning pid=%d to parent\n",
           child->exit_code, child->fake_pid);

    int64_t child_pid  = (int64_t)child->fake_pid;
    int     child_exit = child->exit_code;

    /* Free slot before recording exit (record_exit doesn't need the slot). */
    sotbox_free_slot(slot);
    child_storage_used[local_idx] = false;

    /* Stash exit so a subsequent wait4(child_pid) can retrieve it. */
    sotbox_record_exit((int)child_pid, child_exit);

    return child_pid;  /* parent sees child PID in rax */
}
