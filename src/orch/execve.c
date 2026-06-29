/*
 * sotOs · LUCAS L3b · execve() implementation.
 *
 * Replaces the calling sotBox's process image with a new ELF.  Same
 * TCB / CSpace / pid identity · fresh vspace, fresh stack, fresh
 * registers.  On success, does NOT return to the caller (the
 * old instructions no longer exist).  On failure, returns -errno
 * to the caller.
 *
 * For L3b, path resolution is limited: only /bin/busybox and /bin/sh
 * are recognised, both mapping to orch's embedded busybox-static.bin.
 * Other paths return -ENOENT.
 */

#include <orch/sotbox.h>
#include <orch/pipe.h>
#include <orch/proto.h>        /* Spec B · ANOMALY_EV_EXEC */
#include <lucas/syscalls.h>
#include <lucas/anomaly.h>    /* Spec B · anomaly_forward_sync / apply_reply_tier */
#include <lucas/shellhook.h>   /* PR 10 · execve argv shell-hook rewrite */
#include <sotos/random.h>
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <sel4/sel4.h>
#include <sel4utils/api.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <cpio/cpio.h>
#include <sotfs/binstore.h>    /* SP2-migración · binstore_lookup/read for busybox re-exec */

extern char _cpio_archive[];
extern char _cpio_archive_end[];

/* From lucas static library. */
extern int  create_client_vspace(lucas_state_t *st);
extern int  lucas_stack_setup(lucas_state_t *st, const char *const argv[],
                               const char *const envp[]);
extern bool lucas_elf_validate(const void *elf_bytes, size_t size);
extern int  lucas_elf_load_into_client(lucas_state_t *st, const void *elf_bytes,
                                        size_t elf_size);
extern uint64_t lucas_elf_entry(const void *elf_bytes);
extern int  lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                         char *buf, size_t buf_size);
extern int  lucas_elf_reload_data(lucas_state_t *st,
                                   const void *elf_bytes, size_t elf_size);

#define LUCAS_EXEC_ARGV_MAX  16
#define LUCAS_EXEC_ENVP_MAX  16
#define LUCAS_EXEC_PATH_MAX  256

/* Read one 64-bit pointer value from the client's vspace at client_vaddr.
 * Uses the same dup_and_map pattern as lucas_copy_cstr_from_client.
 * Returns 0 on success, -1 on EFAULT. */
static int read_client_ptr(lucas_state_t *st, uintptr_t client_vaddr,
                            uint64_t *out_ptr) {
    uintptr_t page_base  = client_vaddr & ~0xFFFUL;
    size_t    off        = (size_t)(client_vaddr - page_base);

    /* Pointer must not straddle a page boundary (char** entries are 8-byte
     * aligned by the ABI; if they do straddle we return EFAULT). */
    if (off + 8 > 4096) {
        printf("[execve] read_client_ptr: pointer straddles page boundary at 0x%lx\n",
               (unsigned long)client_vaddr);
        return -1;
    }

    seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
    if (!frame) {
        printf("[execve] read_client_ptr: no frame at 0x%lx\n",
               (unsigned long)page_base);
        return -1;
    }
    void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                         frame, seL4_PageBits);
    if (!local) {
        printf("[execve] read_client_ptr: dup_and_map failed\n");
        return -1;
    }
    memcpy(out_ptr, (const uint8_t *)local + off, 8);
    sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    return 0;
}

/* Read a NUL-terminated char* array (char **) from client vspace.
 * array_vaddr is the client-side pointer to the first element (char *).
 * Copies each string into string_pool, fills out_argv with local pointers,
 * sets out_argv[n] = NULL, returns the count n on success, -1 on error. */
static int read_cstr_array_from_client(lucas_state_t *st,
                                        uintptr_t array_vaddr,
                                        char *string_pool, size_t pool_size,
                                        const char *out_argv[], int max_count) {
    size_t pool_used = 0;
    int n = 0;

    for (int i = 0; i < max_count; ++i) {
        /* Read the i-th pointer (char *) from the array. */
        uint64_t ptr_val = 0;
        if (read_client_ptr(st, array_vaddr + (uintptr_t)(i * 8), &ptr_val) < 0)
            return -1;

        if (ptr_val == 0) {
            /* NULL terminator of the array. */
            out_argv[n] = NULL;
            return n;
        }

        /* Copy the string at ptr_val into the pool. */
        if (pool_used >= pool_size - 1) {
            printf("[execve] read_cstr_array: pool exhausted at entry %d\n", i);
            return -1;
        }
        char *dst = string_pool + pool_used;
        int slen = lucas_copy_cstr_from_client(st, (uintptr_t)ptr_val,
                                                dst, pool_size - pool_used);
        if (slen < 0) {
            printf("[execve] read_cstr_array: copy_cstr failed at entry %d\n", i);
            return -1;
        }
        out_argv[n] = dst;
        pool_used += (size_t)slen + 1;
        ++n;
    }

    /* Exceeded max_count. */
    printf("[execve] read_cstr_array: exceeded max_count=%d\n", max_count);
    return -1;
}

/* Resolve a path to an ELF image in orch's embedded CPIO archive.
 *
 * L3b-T6: all common busybox applet paths in /bin and /usr/bin map to
 * busybox-static.bin.  Busybox dispatches to the correct applet via argv[0].
 * The list below covers what busybox sh uses for the pipeline demo. */
static bool path_is_busybox_applet(const char *path) {
    /* busybox-static is the single multi-call binary; EVERY executable under
     * the standard bin dirs resolves to it (it dispatches to the right applet
     * via argv[0]). A broad prefix match (vs the old hardcoded strcmp list)
     * means bare recon commands — `uname`/`id`/`whoami`/`ps`/`hostname`/… — work
     * over the canary shell the moment a /bin/<applet> stub exists in the VFS.
     * If a path names a non-applet, busybox itself prints "applet not found"
     * (realistic), so the broad match is safe. The static-VFS PATH-search only
     * resolves stubs that actually exist, so non-stub names never reach here. */
    return strncmp(path, "/bin/", 5)      == 0 ||
           strncmp(path, "/usr/bin/", 9)  == 0 ||
           strncmp(path, "/sbin/", 6)     == 0 ||
           strncmp(path, "/usr/sbin/", 10) == 0;
}

static const void *resolve_path(const char *path, unsigned long *out_size) {
    if (!path_is_busybox_applet(path)) {
        printf("[execve] '%s' not a known busybox applet path\n", path);
        return NULL;
    }
    /* SP2-migración · busybox-static.bin moved CPIO->binstore.  This execve
     * re-exec path is a fourth CPIO-direct fetch the migration spec did not
     * enumerate (alongside sto/SPAWN_NATIVE); route it binstore-first, then
     * CPIO fallback, mirroring spawn_load_elf.  busybox (1.1 MB) is read into
     * the on-demand staging region (orch_spawn_stage · reused, sequential). */
    extern void *orch_spawn_stage(size_t bytes);
    uint64_t bs_off = 0;
    long bs_size = binstore_lookup("busybox-static.bin", &bs_off);
    if (bs_size > 0) {
        void *buf = orch_spawn_stage((size_t)bs_size);
        if (buf) {
            long bn = binstore_read("busybox-static.bin", buf, (size_t)bs_size);
            if (bn == bs_size) {
                *out_size = (unsigned long)bn;
                printf("[spawn] load 'busybox-static.bin' · source=binstore · %ld bytes\n", bn);
                return buf;
            }
            printf("[execve] busybox-static.bin · binstore short read %ld/%ld\n", bn, bs_size);
        }
    }
    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    return cpio_get_file(_cpio_archive, cpio_size, "busybox-static.bin", out_size);
}

/* Track whether the primary sotBox (slot 0) has been loaded with busybox.
 * When a child calls execve for the same binary, we can reuse the existing
 * vspace's TEXT segment (identical) and only reload DATA + new stack.
 *
 * L3b-T6: "in-place restart" optimisation.
 * Since all busybox applets are the same binary (same ELF), execve in
 * a child (post-fork) can avoid allocating a new vspace.  Instead we:
 *   1. Reload only the DATA PT_LOAD segment over existing pages.
 *   2. Allocate a new stack.
 *   3. Reset entry_point + brk.
 * This saves ~512 frame allocations per execve (no new vspace = no new
 * bookkeeping frames + no new ELF load frames for TEXT). */

/* The ELF bytes pointer (in CPIO, read-only) stays valid across execves. */
static const void *g_busybox_elf = NULL;
static unsigned long g_busybox_elf_size = 0;

extern int lucas_elf_reload_data(lucas_state_t *st,
                                  const void *elf_bytes, size_t elf_size);
extern uint64_t lucas_elf_load_end(const void *elf_bytes);

/*
 * sotbox_execve — core implementation called from lucas_sys_execve.
 *
 * path, argv, envp are LOCAL (orch-side) pointers — the handler has
 * already copied them from the client's vspace.
 *
 * Returns LUCAS_EXEC_REPLY_RAW on success (fault loop sends Reply but
 * does NOT write rax/rip — the fresh registers are already installed).
 * Returns -errno on failure (caller is expected to resume the client
 * with a normal error return).
 *
 * L3b-T6 optimisation: if the target is busybox and current vspace already
 * has busybox loaded, skip create_client_vspace + ELF TEXT reload.  Only
 * reload DATA segment and set up new stack.  Saves ~512 frame objects.
 */
int64_t sotbox_execve(lucas_state_t *st, const char *path,
                       const char *const argv[], const char *const envp[]) {
    /* M2 · 'doom' launcher. Typing `doom` in the interactive terminal execs the
     * /bin/doom stub; intercept it (isolated — no real command is "doom"): flag
     * orch to spawn the real Doom (serviced by the same fault loop) and cleanly
     * exit THIS exec'd box via the normal exit path. The live busybox shell
     * stays (it reaps this child); Doom plays, then back to the shell. */
    {
        const char *base = path;
        for (const char *p = path; *p; ++p) if (*p == '/') base = p + 1;
        if (strcmp(base, "doom") == 0) {
            extern int g_doom_request;
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · 'doom' → request orch Doom spawn + exit\n", st->synthetic_pid);
            g_doom_request = 1;
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
        /* DECEPTION · `python`/`python3` → real CPython, contained. Same isolated
         * launcher as doom: record the attacker's argv, flag orch to spawn
         * python3.12-static into a fresh HEAVY arena (>16 MiB → heavy; the regular
         * arena is too small), and exit THIS child. The python box prints to the
         * console (serial → the live window) so the attacker sees the output. A
         * fork-child execve can't swap its own arena (TCB/CNode live in the regular
         * arena), so the doom-style fresh-box spawn is the clean path. */
        if (strcmp(base, "python") == 0 || strcmp(base, "python3") == 0 ||
            strcmp(base, "python3.12") == 0 || strcmp(base, "python2") == 0) {
            extern int  g_python_request;
            extern void orch_record_python_argv(const char *const argv[]);
            extern int64_t lucas_sys_exit_group(lucas_state_t*, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t, uint64_t);
            printf("[execve] pid=%d · 'python' → request orch CPython spawn + exit\n", st->synthetic_pid);
            orch_record_python_argv(argv);
            g_python_request = 1;
            return lucas_sys_exit_group(st, 0, 0, 0, 0, 0, 0);
        }
    }
    unsigned long elf_size = 0;
    const void *elf_bytes = resolve_path(path, &elf_size);
    if (!elf_bytes) {
        printf("[execve] '%s' not found · returning ENOENT\n", path);
        return -(int64_t)2;   /* -ENOENT */
    }

    if (!lucas_elf_validate(elf_bytes, (size_t)elf_size)) {
        printf("[execve] '%s' failed ELF validation\n", path);
        return -(int64_t)8;   /* -ENOEXEC */
    }

    /* Save the ELF pointer for the in-place restart optimisation. */
    if (!g_busybox_elf) {
        g_busybox_elf = elf_bytes;
        g_busybox_elf_size = elf_size;
    }

    printf("[execve] pid=%d replacing image with '%s' (%lu bytes)\n",
           st->synthetic_pid, path, elf_size);

    /* L3b-T6 in-place restart: if the child has a valid vspace (post-fork),
     * reuse it.  Only reload the DATA segment (write-able pages) and
     * allocate a new stack.  TEXT is identical and can stay. */
    bool have_vspace = (st->client_vspace != 0);
    if (have_vspace) {
        printf("[execve] pid=%d in-place restart (reusing vspace)\n", st->synthetic_pid);
        /* Reload DATA segment to reinitialise global variables. */
        if (lucas_elf_reload_data(st, elf_bytes, (size_t)elf_size) != 0) {
            printf("[execve] elf_reload_data failed · falling back to full reload\n");
            have_vspace = false;  /* fall through to full reload */
        } else {
            /* In-place execve: keep brk_top and mmap_high_water as-is.
             * The child's vspace still has the fork-copied parent pages at
             * brk_base..brk_top and 0x40000000..mmap_high_water.  Resetting
             * to base values causes reserve_range_at failures because those
             * pages are already mapped.  By keeping the old high-water marks,
             * the brk/mmap handlers start from where the old pages end and
             * only reserve truly-free addresses.
             *
             * The new busybox image's first brk(0) query returns brk_top
             * (inherited from parent), and malloc grows the heap from there. */
            st->brk_base    = (uintptr_t)lucas_elf_load_end(elf_bytes);
            /* OBSD-ζ HEAP-BASE-RANDOM (kbind-equivalent) · per-execve jitter so
             * a sotbox calling execve() does not get a deterministic brk_base.
             * Mirrors the spawn-side jitter pattern.  1 MiB aligned · max 256 MiB.
             * In-place path: brk_top/mmap_high_water inherited from parent
             * vspace; do NOT reset (existing mapped pages would cause
             * reserve_range_at failures).  Jitter only shifts the reported
             * base for diagnostic visibility · the inherited brk_top still
             * dictates where new brk() pages land. */
            uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
            st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
            printf("[orch] execve slot=%d brk_base jittered by %u MiB -> 0x%lx\n",
                   st->slot_index, (unsigned)heap_jitter_mb,
                   (unsigned long)st->brk_base);
            /* brk_top and mmap_high_water intentionally NOT reset here. */
            st->entry_point = (uintptr_t)lucas_elf_entry(elf_bytes);
        }
    }

    if (!have_vspace) {
        /* Full reload path (first spawn, or in-place failed). */
        st->client_vspace = 0;
        memset(&st->client_vspace_abs,  0, sizeof(st->client_vspace_abs));
        memset(&st->client_vspace_data, 0, sizeof(st->client_vspace_data));
        st->brk_base          = 0;
        st->brk_top           = 0;
        st->mmap_high_water   = 0;
        st->stack_region_top  = 0;   /* γ-0 · clear so stack_setup allocates fresh */

        if (create_client_vspace(st) != 0) {
            printf("[execve] create_client_vspace failed\n");
            return -(int64_t)12;  /* -ENOMEM */
        }

        /* vDSO arc · Task 4 · re-map [vvar][vdso] at SOTOS_VDSO_BASE into the
         * fresh post-execve vspace (non-fatal · libc syscall fallback on miss). */
        if (lucas_map_vdso(st) != 0)
            printf("[execve] vDSO map failed · syscall fallback\n");

        /* Load the new ELF into the fresh vspace. */
        if (lucas_elf_load_into_client(st, elf_bytes, (size_t)elf_size) != 0) {
            printf("[execve] ELF load failed\n");
            return -(int64_t)8;   /* -ENOEXEC */
        }
        st->entry_point     = (uintptr_t)lucas_elf_entry(elf_bytes);
        st->brk_base        = (uintptr_t)lucas_elf_load_end(elf_bytes);
        /* OBSD-ζ HEAP-BASE-RANDOM (kbind-equivalent) · per-execve jitter so
         * a sotbox calling execve() does not get a deterministic brk_base.
         * Mirrors the spawn-side jitter pattern.  1 MiB aligned · max 256 MiB
         * (keeps heap_top < mmap_base 0x40000000). */
        {
            uint32_t heap_jitter_mb = sotos_arc4random_uniform(256);
            st->brk_base += ((uintptr_t)heap_jitter_mb) << 20;
            st->brk_top = st->brk_base;
            printf("[orch] execve slot=%d brk_base jittered by %u MiB -> 0x%lx\n",
                   st->slot_index, (unsigned)heap_jitter_mb,
                   (unsigned long)st->brk_base);
        }
        st->mmap_high_water = 0x40000000UL;
    }

    /* Reset fds to clear any inherited pipe ends (execve semantics:
     * close CLOEXEC fds; for L3b close all non-stdio pipe fds). */
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        lucas_fd_t *e = &st->fds[i];
        if (e->kind == LUCAS_FD_PIPE_READ && e->pipe) {
            lucas_pipe_close_reader(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
        } else if (e->kind == LUCAS_FD_PIPE_WRITE && e->pipe) {
            lucas_pipe_close_writer(e->pipe);
            e->pipe = NULL;
            e->kind = LUCAS_FD_INVALID;
        }
    }

    /* Build the new stack with the new argv/envp. */
    if (lucas_stack_setup(st, argv, envp) != 0) {
        printf("[execve] stack_setup failed\n");
        return -(int64_t)12;  /* -ENOMEM */
    }

    /* Rebind the TCB to the vspace (required even for in-place restart to
     * ensure the ASID binding is current after fork created a new PML4).
     *
     * fault_ep_slot = 1: the badged fault EP was copied into client_cnode[1]
     * by lucas_client_setup.  This matches CLIENT_FAULT_EP_SLOT in client_setup.c.
     * Must pass 1 (not 0) so seL4 keeps delivering faults to orch's shared EP.
     * Passing 0 would unbind the fault EP and cause "cap fault in send phase". */
    seL4_Word cspace_root_data = api_make_guard_skip_word(
        seL4_WordBits - 4);  /* CLIENT_CNODE_BITS = 4 */
    int err = seL4_TCB_SetSpace(st->client_tcb,
                                 1 /* CLIENT_FAULT_EP_SLOT */,
                                 st->client_cnode, cspace_root_data,
                                 st->client_vspace, seL4_NilData);
    if (err) {
        printf("[execve] TCB_SetSpace failed (err=%d)\n", err);
        return -(int64_t)5;   /* -EIO */
    }

    /* Reset registers: new image starts at entry_point with the new stack.
     * rax = 0, rip = entry_point (NOT advanced — the new image starts here
     * directly, not via a syscall return path).
     * rcx = rip mirrors rip for the sysret path (belt-and-suspenders).
     * fs_base = 0: the new image will call arch_prctl to set up its own TLS. */
    seL4_UserContext regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip    = (seL4_Word)st->entry_point;
    regs.rsp    = (seL4_Word)st->stack_top;
    regs.rax    = 0;
    regs.rcx    = (seL4_Word)st->entry_point;
    regs.rflags = 0x202;   /* IF set, reserved bit 1 */
    /* fs_base = 0 · new musl startup will call arch_prctl SET_FS */

#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-orch_execve:337] tcb=%lu rax=0x%lx rip=0x%lx (execve reset)\n",
           (unsigned long)st->client_tcb,
           (unsigned long)regs.rax,
           (unsigned long)regs.rip);
#endif
    err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0,
                                   sizeof(regs)/sizeof(seL4_Word), &regs);
    if (err) {
        printf("[execve] WriteRegisters failed (err=%d)\n", err);
        return -(int64_t)5;
    }

    printf("[execve] pid=%d image replaced · entry=0x%lx stack=0x%lx\n",
           st->synthetic_pid,
           (unsigned long)st->entry_point,
           (unsigned long)st->stack_top);

    /* PR 7 · shadow-announce the image replacement to procd so its proc_t
     * view flips to RUNNING and EV_EXEC_OK lands on the ring.  Procd
     * keeps the same slot · POSIX-correct identity is preserved across
     * the image swap.  Orch retains the seL4 mechanics above (vspace,
     * ELF map, register reset); the announce is informational for
     * procd's accounting + subscribers.
     *
     * procd_slot==0 means "no procd binding" (spawn announce failed or
     * the slot was reset between fork and the image swap · the announce
     * becomes a no-op then, mirroring the OP_EXIT fallback shape). */
    if (st->procd_slot != 0) {
        extern int orch_procd_exec(uint32_t caller_slot);
        int pd_rc = orch_procd_exec(st->procd_slot);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_EXEC announce failed rc=%d · sotbox continues\n",
                   pd_rc);
        }
    }

    /* Return LUCAS_EXEC_REPLY_RAW: the fault loop sends seL4_Reply (unblocking
     * the client's syscall entry) but does NOT overwrite our fresh registers. */
    return LUCAS_EXEC_REPLY_RAW;
}

/*
 * lucas_sys_execve — syscall handler for execve(path, argv, envp) [sysno=59].
 *
 * Reads path string and argv array from client vspace, then delegates to
 * sotbox_execve.  envp is ignored for L3b (busybox doesn't need it for
 * ls/grep).
 */
int64_t lucas_sys_execve(lucas_state_t *st,
                           uint64_t path_vaddr, uint64_t argv_vaddr,
                           uint64_t envp_vaddr,
                           uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)envp_vaddr; (void)_3; (void)_4; (void)_5;

    /* Copy the path string from client vspace. */
    char path[LUCAS_EXEC_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr,
                                     path, sizeof(path)) < 0) {
        printf("[execve] failed to copy path from client\n");
        return -(int64_t)14;  /* -EFAULT */
    }

    /* Read argv array from client vspace. */
    char argv_pool[1024];
    const char *argv_local[LUCAS_EXEC_ARGV_MAX + 1];

    int n_argv = read_cstr_array_from_client(st, (uintptr_t)argv_vaddr,
                                              argv_pool, sizeof(argv_pool),
                                              argv_local, LUCAS_EXEC_ARGV_MAX);
    if (n_argv < 0) {
        printf("[execve] failed to read argv from client\n");
        return -(int64_t)14;  /* -EFAULT */
    }
    argv_local[n_argv] = NULL;

    /* PR 10 · shell-hook · if the target is a shell binary, rewrite
     * argv to source /etc/bashrc + /root/.bashrc before running the
     * intended command.  This runs BEFORE sotbox_execve so the rewritten
     * argv flows through the normal lucas_stack_setup path into the new
     * vspace.  No client-vspace writes; no register patching.
     *
     * The scratch buffer is sized for the worst-case wrapper string
     * ("source /etc/bashrc 2>/dev/null; source /root/.bashrc 2>/dev/null;
     *  exec sh" = ~80 chars) with comfortable headroom.  argv_pool is
     * left untouched so existing argv strings remain valid pointers.
     *
     * Failure modes:
     *   should_apply==0 · non-shell target · skip silently (preserves
     *                     the demo's Python / native ELF execve paths).
     *   apply returns 0 · already-wrapped argv (-c present) · skip.
     *   apply returns -1 · scratch too small · log + continue with
     *                     untouched argv (safer than blocking the
     *                     execve).
     */
    /* SSH canary-shell (Phase B): SKIP the shellhook for the interactive SSH
     * subtree (console_src == SSH_RING, inherited through fork).  busybox is a
     * multi-call binary — every applet the attacker runs (`cat`, `id`, `ls`)
     * is an execve("/bin/busybox", [applet,...]), whose path matches the
     * shellhook whitelist.  Rewriting it to the `. /root/.bashrc; exec sh`
     * wrapper would discard the real applet and the attacker would never see
     * `cat /etc/passwd` output.  The canary-.bashrc installing stays active for
     * the serial demo shell (console_src == SERIAL); over SSH, a working shell
     * that streams real canary content back is the higher-fidelity deception. */
    if (st->console_src != LUCAS_CONSOLE_SRC_SSH_RING &&
        lucas_shellhook_should_apply(path)) {
        static char shellhook_scratch[512];
        int rc = lucas_shellhook_apply(path, argv_local,
                                        LUCAS_EXEC_ARGV_MAX + 1,
                                        shellhook_scratch,
                                        sizeof(shellhook_scratch));
        if (rc < 0) {
            printf("[execve] shellhook apply failed · proceeding with "
                   "original argv\n");
        }
    }

    /* Spec B · exec signal (weight 8).  Forward to the anomaly and
     * apply the reply tier (reply-driven · no callback).  Fires before
     * the image swap so the attempt is scored even if exec later fails. */
    {
        int target = anomaly_forward_sync(st, ANOMALY_EV_EXEC, 0);
        if (target > 0) anomaly_apply_reply_tier(st, target);
    }

    /* For L3b we pass an empty envp — busybox doesn't need it for ls/grep. */
    static const char *envp_empty[] = { NULL };

    return sotbox_execve(st, path,
                          (const char *const *)argv_local,
                          (const char *const *)envp_empty);
}
