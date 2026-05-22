#include <lucas/pledge.h>
#include <lucas/syscalls.h>

uint64_t pledge_category(uint64_t sysno) {
    switch (sysno) {
        /* STDIO */
        case LX_SYS_read:
        case LX_SYS_write:
        case LX_SYS_close:
        case LX_SYS_lseek:
        case LX_SYS_dup:
        case LX_SYS_dup2:
        case LX_SYS_dup3:
        case LX_SYS_pipe:
        case LX_SYS_pipe2:
        case LX_SYS_ioctl:
        case LX_SYS_fcntl:
        case LX_SYS_exit:
        case LX_SYS_exit_group:
        case LX_SYS_writev:
            return PLEDGE_STDIO;

        /* RPATH (read-only path) */
        case LX_SYS_open:
        case LX_SYS_stat:
        case LX_SYS_fstat:
        case LX_SYS_lstat:
        case LX_SYS_newfstatat:
        case LX_SYS_readlink:
        case LX_SYS_access:
        case LX_SYS_getcwd:
        case LX_SYS_getdents64:
            return PLEDGE_RPATH;

        /* WPATH (write-capable path) · mkdir/unlink/rmdir are the markers
         * for Phase 1; write-mode open is handled by the RPATH category
         * because we don't yet inspect open flags in the gate. */

        /* PROC */
        case LX_SYS_fork:
        case LX_SYS_clone:
        case LX_SYS_execve:
        case LX_SYS_wait4:
        case LX_SYS_kill:
        case LX_SYS_tkill:
        case LX_SYS_tgkill:
            return PLEDGE_PROC;

        /* VMINFO */
        case LX_SYS_mmap:
        case LX_SYS_munmap:
        case LX_SYS_brk:
            return PLEDGE_VMINFO;

        /* SETID */
        case LX_SYS_setuid:
        case LX_SYS_setgid:
            return PLEDGE_SETID;

        /* Uncategorised · always allowed during Phase 1 rollout. */
        default:
            return 0;
    }
}
