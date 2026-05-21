#include "dispatch.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>
#include <stdio.h>

/* Forward declarations · defined in handlers_*.c (Tasks 13-19). */
int64_t lucas_sys_write       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_read        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_exit        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_exit_group  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_brk         (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_mmap        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_arch_prctl  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_uname       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_getpid      (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_sched_yield (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_open        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_close       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_lseek       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_stat        (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_fstat       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_newfstatat  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_getdents64  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_access      (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_readlink    (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_ioctl       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_rt_sigaction    (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_rt_sigprocmask  (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_sigaltstack     (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_set_tid_address (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_prlimit64       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_getrlimit       (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int64_t lucas_sys_sysinfo         (lucas_state_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* ENOSYS stub · logs which syscall hit it. */
static int64_t sys_enosys(lucas_state_t *st,
                           uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5) {
    (void)st; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    return -(int64_t)LX_ENOSYS;
}

lucas_handler_fn lucas_dispatch(unsigned int sysno) {
    switch (sysno) {
        case LX_SYS_read:         return lucas_sys_read;
        case LX_SYS_write:        return lucas_sys_write;
        case LX_SYS_open:         return lucas_sys_open;
        case LX_SYS_close:        return lucas_sys_close;
        case LX_SYS_lseek:        return lucas_sys_lseek;
        case LX_SYS_stat:         return lucas_sys_stat;
        case LX_SYS_fstat:        return lucas_sys_fstat;
        case LX_SYS_newfstatat:   return lucas_sys_newfstatat;
        case LX_SYS_getdents64:   return lucas_sys_getdents64;
        case LX_SYS_access:       return lucas_sys_access;
        case LX_SYS_readlink:     return lucas_sys_readlink;
        case LX_SYS_ioctl:            return lucas_sys_ioctl;
        case LX_SYS_rt_sigaction:     return lucas_sys_rt_sigaction;
        case LX_SYS_rt_sigprocmask:   return lucas_sys_rt_sigprocmask;
        case LX_SYS_sigaltstack:      return lucas_sys_sigaltstack;
        case LX_SYS_set_tid_address:  return lucas_sys_set_tid_address;
        case LX_SYS_prlimit64:        return lucas_sys_prlimit64;
        case LX_SYS_getrlimit:        return lucas_sys_getrlimit;
        case LX_SYS_sysinfo:          return lucas_sys_sysinfo;
        case LX_SYS_mmap:             return lucas_sys_mmap;
        case LX_SYS_brk:          return lucas_sys_brk;
        case LX_SYS_sched_yield:  return lucas_sys_sched_yield;
        case LX_SYS_getpid:       return lucas_sys_getpid;
        case LX_SYS_exit:         return lucas_sys_exit;
        case LX_SYS_uname:        return lucas_sys_uname;
        case LX_SYS_arch_prctl:   return lucas_sys_arch_prctl;
        case LX_SYS_exit_group:   return lucas_sys_exit_group;
        default:                  return sys_enosys;
    }
}
