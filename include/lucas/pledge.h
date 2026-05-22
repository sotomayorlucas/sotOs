#ifndef LUCAS_PLEDGE_H
#define LUCAS_PLEDGE_H

#include <stdint.h>

#define PLEDGE_STDIO   (1ULL << 0)   /* read/write/close/etc */
#define PLEDGE_RPATH   (1ULL << 1)   /* open(O_RDONLY), stat, readlink, getdents */
#define PLEDGE_WPATH   (1ULL << 2)   /* open(O_WRONLY|O_RDWR), unlink, mkdir, rmdir */
#define PLEDGE_INET    (1ULL << 3)   /* socket(AF_INET), connect, bind, sendto */
#define PLEDGE_UNIX    (1ULL << 4)   /* socket(AF_UNIX) */
#define PLEDGE_PROC    (1ULL << 5)   /* fork, execve, wait4 */
#define PLEDGE_SETID   (1ULL << 6)   /* setuid/setgid */
#define PLEDGE_FATTR   (1ULL << 7)   /* chmod, chown, fchmod, fchown */
#define PLEDGE_VMINFO  (1ULL << 8)   /* mmap, mprotect, munmap */
#define PLEDGE_ALL     0xFFFFFFFFFFFFFFFFULL  /* unrestricted · default for all sotBoxes */

/* Common templates */
#define PLEDGE_TEMPLATE_COMPUTE_ONLY   (PLEDGE_STDIO | PLEDGE_RPATH)
#define PLEDGE_TEMPLATE_FILE_RW        (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_WPATH | PLEDGE_FATTR)
#define PLEDGE_TEMPLATE_PIPELINE       (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_PROC | PLEDGE_VMINFO)
#define PLEDGE_TEMPLATE_NETCLIENT      (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_INET)

/* Return the pledge category bitmask for the given Linux syscall number.
 * Returns 0 if the syscall is uncategorised (treated as always allowed
 * to avoid false positives during Phase 1 rollout). */
uint64_t pledge_category(uint64_t sysno);

#endif /* LUCAS_PLEDGE_H */
