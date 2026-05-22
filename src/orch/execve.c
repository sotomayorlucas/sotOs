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
#include <lucas/syscalls.h>
#include <string.h>
#include <stdio.h>
#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <cpio/cpio.h>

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
 * For L3b: /bin/busybox and /bin/sh both map to busybox-static.bin. */
static const void *resolve_path(const char *path, unsigned long *out_size) {
    if (strcmp(path, "/bin/busybox") != 0 &&
        strcmp(path, "/bin/sh")      != 0) {
        return NULL;
    }
    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    return cpio_get_file(_cpio_archive, cpio_size, "busybox-static.bin", out_size);
}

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
 */
int64_t sotbox_execve(lucas_state_t *st, const char *path,
                       const char *const argv[], const char *const envp[]) {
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

    printf("[execve] pid=%d replacing image with '%s' (%lu bytes)\n",
           st->fake_pid, path, elf_size);

    /* Reset the vspace fields so create_client_vspace allocates a fresh one.
     * The old vspace's frames are leaked for L3b (L4 frame tracker will
     * reclaim them). */
    st->client_vspace = 0;
    memset(&st->client_vspace_abs,  0, sizeof(st->client_vspace_abs));
    memset(&st->client_vspace_data, 0, sizeof(st->client_vspace_data));
    st->brk_base          = 0;
    st->brk_top           = 0;
    st->mmap_high_water   = 0;

    if (create_client_vspace(st) != 0) {
        printf("[execve] create_client_vspace failed\n");
        return -(int64_t)12;  /* -ENOMEM */
    }

    /* Load the new ELF into the fresh vspace. */
    if (lucas_elf_load_into_client(st, elf_bytes, (size_t)elf_size) != 0) {
        printf("[execve] ELF load failed\n");
        return -(int64_t)8;   /* -ENOEXEC */
    }
    st->entry_point = (uintptr_t)lucas_elf_entry(elf_bytes);

    /* Build the new stack with the new argv/envp. */
    if (lucas_stack_setup(st, argv, envp) != 0) {
        printf("[execve] stack_setup failed\n");
        return -(int64_t)12;  /* -ENOMEM */
    }

    /* Rebind the TCB to the new vspace.
     * CSpace is UNCHANGED — the badged fault EP the client had in its previous
     * incarnation still lives in client_cnode and works for the new image. */
    int err = seL4_TCB_SetSpace(st->client_tcb,
                                 0 /* fault_ep slot · unchanged (already in CNode) */,
                                 st->client_cnode, seL4_NilData,
                                 st->client_vspace, seL4_NilData);
    if (err) {
        printf("[execve] TCB_SetSpace failed (err=%d)\n", err);
        return -(int64_t)5;   /* -EIO */
    }

    /* Reset registers: new image starts at entry_point with the new stack.
     * rax = 0, rip = entry_point (NOT advanced — the new image starts here
     * directly, not via a syscall return path).
     * rcx = rip mirrors rip for the sysret path (belt-and-suspenders). */
    seL4_UserContext regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip    = (seL4_Word)st->entry_point;
    regs.rsp    = (seL4_Word)st->stack_top;
    regs.rax    = 0;
    regs.rcx    = (seL4_Word)st->entry_point;
    regs.rflags = 0x202;   /* IF set, reserved bit 1 */

    err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs);
    if (err) {
        printf("[execve] WriteRegisters failed (err=%d)\n", err);
        return -(int64_t)5;
    }

    printf("[execve] pid=%d image replaced · entry=0x%lx stack=0x%lx\n",
           st->fake_pid,
           (unsigned long)st->entry_point,
           (unsigned long)st->stack_top);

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

    /* For L3b we pass an empty envp — busybox doesn't need it for ls/grep. */
    static const char *envp_empty[] = { NULL };

    return sotbox_execve(st, path,
                          (const char *const *)argv_local,
                          (const char *const *)envp_empty);
}
