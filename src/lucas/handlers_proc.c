/*
 * sotOs · LUCAS · proc handlers · exit, exit_group, and (in later tasks)
 * getpid, sched_yield, uname, arch_prctl.
 *
 * L1 scope. Other procs go into L2+.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <stdio.h>
#include <string.h>

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

int64_t lucas_sys_exit_group(lucas_state_t *st, uint64_t code,
                              uint64_t _a1, uint64_t _a2, uint64_t _a3,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    printf("[lucas] lucas_sys_exit_group(%lu) · client terminating\n",
           (unsigned long)code);
    st->exited    = 1;
    st->exit_code = (int)code;
    seL4_TCB_Suspend(st->client_tcb);
    /* Return value irrelevant · client is gone. */
    return 0;
}

int64_t lucas_sys_exit(lucas_state_t *st, uint64_t code,
                       uint64_t a1, uint64_t a2, uint64_t a3,
                       uint64_t a4, uint64_t a5) {
    /* exit() and exit_group() are equivalent for single-threaded L1. */
    return lucas_sys_exit_group(st, code, a1, a2, a3, a4, a5);
}

int64_t lucas_sys_arch_prctl(lucas_state_t *st, uint64_t code, uint64_t addr,
                              uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    switch (code) {
        case LX_ARCH_SET_FS: {
            /* seL4 x86_64 provides seL4_TCB_SetTLSBase to set the FS base. */
            int err = seL4_TCB_SetTLSBase(st->client_tcb, addr);
            if (err) {
                printf("[lucas] arch_prctl SET_FS: TCB_SetTLSBase failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            printf("[lucas] arch_prctl SET_FS · base=0x%lx\n", (unsigned long)addr);
            return 0;
        }
        case LX_ARCH_GET_FS:
        case LX_ARCH_SET_GS:
        case LX_ARCH_GET_GS:
        default:
            return -(int64_t)LX_EINVAL;
    }
}

int64_t lucas_sys_uname(lucas_state_t *st, uint64_t buf_vaddr,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    struct lx_utsname utsname;
    memset(&utsname, 0, sizeof(utsname));
    strcpy(utsname.sysname,  "Linux");
    strcpy(utsname.nodename, "linux-host");
    strcpy(utsname.release,  "6.1.0");
    strcpy(utsname.version,  "#1 SMP PREEMPT_DYNAMIC Wed May 21 2026");
    strcpy(utsname.machine,  "x86_64");
    /* domainname stays empty (memset above) */

    /* Copy the struct into the client's vspace at buf_vaddr. Same
     * mechanism handlers_fs.c uses for reading: temporarily map the
     * frame backing buf_vaddr into our vspace and memcpy. T13 used
     * sel4utils_dup_and_map (via vspace_get_cap) since
     * sel4utils_copy_data_to_vspace doesn't exist in our seL4_libs.
     *
     * Implement an inline copy following the same pattern as
     * handlers_fs.c. Since utsname is small (< 4KB), it fits in a
     * single frame in practice. */

    const size_t to_copy = sizeof(utsname);
    const uint8_t *src = (const uint8_t *)&utsname;
    size_t copied = 0;

    while (copied < to_copy) {
        uintptr_t client_addr = buf_vaddr + copied;
        uintptr_t page_base = client_addr & ~0xFFFUL;
        size_t offset_in_page = client_addr - page_base;
        size_t chunk = 0x1000 - offset_in_page;
        if (chunk > (to_copy - copied)) chunk = to_copy - copied;

        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame_cap) {
            printf("[lucas] uname: no frame at client vaddr 0x%lx\n",
                   (unsigned long)page_base);
            return -(int64_t)LX_EFAULT;
        }

        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame_cap, seL4_PageBits);
        if (!local) {
            printf("[lucas] uname: dup_and_map failed\n");
            return -(int64_t)LX_EFAULT;
        }

        memcpy((uint8_t *)local + offset_in_page, src + copied, chunk);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);

        copied += chunk;
    }

    printf("[lucas] uname · returned Linux 6.1.0 / x86_64\n");
    return 0;
}

int64_t lucas_sys_getpid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->fake_pid == 0) st->fake_pid = 1;   /* init pid */
    return (int64_t)st->fake_pid;
}

int64_t lucas_sys_sched_yield(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    seL4_Yield();
    return 0;
}

int64_t lucas_sys_ioctl(lucas_state_t *st, uint64_t fd, uint64_t request,
                         uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)fd; (void)_a3; (void)_a4; (void)_a5;
    switch (request) {
        case LX_TCGETS: {
            struct lx_termios t;
            memset(&t, 0, sizeof(t));
            t.c_iflag = 0x4500;
            t.c_oflag = 0x5;
            t.c_cflag = 0xbf;
            t.c_lflag = 0x8a3b;
            if (lucas_copy_to_client(st, arg, &t, sizeof(t)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCGWINSZ: {
            struct lx_winsize ws = { .ws_row = 24, .ws_col = 80,
                                      .ws_xpixel = 0, .ws_ypixel = 0 };
            if (lucas_copy_to_client(st, arg, &ws, sizeof(ws)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_FIONREAD: {
            uint32_t avail = 0;
            if (lucas_copy_to_client(st, arg, &avail, sizeof(avail)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        default:
            return -(int64_t)25;  /* -ENOTTY */
    }
}

int64_t lucas_sys_rt_sigaction(lucas_state_t *st, uint64_t sig, uint64_t act,
                                uint64_t oact, uint64_t sigsetsize,
                                uint64_t _a4, uint64_t _a5) {
    (void)st; (void)sig; (void)act; (void)oact; (void)sigsetsize;
    (void)_a4; (void)_a5;
    return 0;
}

int64_t lucas_sys_rt_sigprocmask(lucas_state_t *st, uint64_t how, uint64_t set,
                                  uint64_t oset, uint64_t sigsetsize,
                                  uint64_t _a4, uint64_t _a5) {
    (void)st; (void)how; (void)set; (void)oset; (void)sigsetsize;
    (void)_a4; (void)_a5;
    return 0;
}

int64_t lucas_sys_sigaltstack(lucas_state_t *st, uint64_t ss, uint64_t oss,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)ss; (void)oss; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}

int64_t lucas_sys_set_tid_address(lucas_state_t *st, uint64_t tidptr,
                                   uint64_t _a1, uint64_t _a2, uint64_t _a3,
                                   uint64_t _a4, uint64_t _a5) {
    (void)tidptr; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->fake_pid == 0) st->fake_pid = 1;
    return (int64_t)st->fake_pid;
}

struct lx_rlimit { uint64_t rlim_cur, rlim_max; };
struct lx_sysinfo {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram, freeram, sharedram, bufferram;
    uint64_t totalswap, freeswap;
    uint16_t procs;
    char     pad0[6];
    uint64_t totalhigh, freehigh;
    uint32_t mem_unit;
    char     pad1[4];
};

int64_t lucas_sys_prlimit64(lucas_state_t *st, uint64_t pid, uint64_t resource,
                             uint64_t new_lim, uint64_t old_lim,
                             uint64_t _a4, uint64_t _a5) {
    (void)pid; (void)new_lim; (void)_a4; (void)_a5;
    if (!old_lim) return 0;
    struct lx_rlimit r = { ~0UL, ~0UL };
    switch (resource) {
        case 0: r.rlim_cur = 0; break;                                  /* RLIMIT_CPU */
        case 3: r.rlim_cur = 8 * 1024 * 1024; break;                    /* RLIMIT_STACK */
        case 4: r.rlim_cur = 0; break;                                   /* RLIMIT_CORE */
        case 7: r.rlim_cur = 1024; r.rlim_max = 4096; break;            /* RLIMIT_NOFILE */
        default: break;
    }
    return lucas_copy_to_client(st, old_lim, &r, sizeof(r))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_getrlimit(lucas_state_t *st, uint64_t resource, uint64_t rlim,
                             uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    return lucas_sys_prlimit64(st, 0, resource, 0, rlim, _a4, _a5);
}

int64_t lucas_sys_sysinfo(lucas_state_t *st, uint64_t info_vaddr,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_sysinfo si = { 0 };
    si.uptime    = 3600;
    si.totalram  = 2ULL * 1024 * 1024 * 1024;
    si.freeram   = 1ULL * 1024 * 1024 * 1024;
    si.procs     = 16;
    si.mem_unit  = 1;
    return lucas_copy_to_client(st, info_vaddr, &si, sizeof(si))
            ? -(int64_t)LX_EFAULT : 0;
}
