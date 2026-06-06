/*
 * sotOs · LUCAS L2 · proc VFS backend.
 *
 * Synthesizes per-pid entries under /proc. In L2 we only support a
 * handful: /proc/self/cmdline, /proc/self/exe (symlink), /proc/self
 * directory listing. More entries arrive in L3 with the orchestrator.
 *
 * IMPORTANT (per spec Section 7.5): /proc/self/maps will be synthesized
 * to look like a credible Linux process map · NOT exposing seL4 frames.
 * That's L3 work; L2 returns ENOENT for /proc/self/maps so we don't
 * fingerprint sotOs accidentally.
 */

#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sotos/pidrand.h>   /* P3 · seed st->display_pid for /self/status Pid */

/* Per-companion state pointer · so the backend can read st->fake_pid. */
typedef struct {
    struct lucas_state *st;
} proc_state_t;

typedef struct {
    int   kind;        /* 1=cmdline, 2=exe, 3=self dir, 4=maps, 5=status, 6=fd dir */
    int64_t inode;
    char  buf[1024];
    size_t buf_len;
    size_t cursor_dir;  /* getdents iterator */
} proc_handle_t;

#define LUCAS_PROC_MAX_OPEN 8
static proc_handle_t proc_pool[LUCAS_PROC_MAX_OPEN];
static proc_state_t  proc_state_singleton;

/* /proc/self/ direct children we expose for getdents.  L0.4 · `fd` is the dir
 * real Linux always synthesizes (one symlink per open fd); its absence was the
 * tell — `ls /proc/self/fd` ENOENT'd. */
static const struct { const char *name; uint8_t type; } proc_self_children[] = {
    { "cmdline", LX_DT_REG },
    { "exe",     LX_DT_LNK },
    { "fd",      LX_DT_DIR },
    { "status",  LX_DT_REG },
    { "stat",    LX_DT_REG },
    { "statm",   LX_DT_REG },
    { "maps",    LX_DT_REG },
    { "environ", LX_DT_REG },
};
#define PROC_SELF_CHILDREN_N (sizeof(proc_self_children)/sizeof(proc_self_children[0]))

/* L0.4 · plausible symlink target for an open fd, mirroring real Linux
 * /proc/<pid>/fd/<n> semantics: stdio → a pts, pipes → pipe:[inode],
 * sockets → socket:[inode], VFS-backed → a generic path under the honey tree.
 * No real host path is ever exposed. */
static const char *proc_fd_link_target(const struct lucas_fd *fd, int fdnum,
                                        char *scratch, size_t scratch_n)
{
    if (!fd) return NULL;
    switch (fd->kind) {
        case LUCAS_FD_STDIO:
            return "/dev/pts/0";
        case LUCAS_FD_PIPE_READ:
        case LUCAS_FD_PIPE_WRITE:
            snprintf(scratch, scratch_n, "pipe:[%d]", 30000 + fdnum);
            return scratch;
        case LUCAS_FD_SOCKET:
            snprintf(scratch, scratch_n, "socket:[%d]", 40000 + fdnum);
            return scratch;
        case LUCAS_FD_EPOLL:
            snprintf(scratch, scratch_n, "anon_inode:[eventpoll]");
            return scratch;
        case LUCAS_FD_NULL:
            return "/dev/null";
        case LUCAS_FD_FB:
            return "/dev/fb0";
        case LUCAS_FD_VFS:
            /* No per-fd path slot is kept; report a plausible generic file. */
            snprintf(scratch, scratch_n, "/var/log/syslog");
            return scratch;
        default:
            return NULL;
    }
}

static int alloc_handle(int kind, proc_handle_t **out) {
    for (size_t i = 0; i < LUCAS_PROC_MAX_OPEN; ++i) {
        if (proc_pool[i].kind == 0) {
            proc_pool[i].kind = kind;
            proc_pool[i].cursor_dir = 0;
            proc_pool[i].buf_len = 0;
            *out = &proc_pool[i];
            return 0;
        }
    }
    return -24;
}

/* L0.4 · the synthetic pids /proc/<pid> exposes: pid 1 (init) + this sotbox's
 * own display_pid (== getpid()/self).  A numeric suffix matching one of these is
 * routed to the per-pid synthetic {stat,status,cmdline}; anything else ENOENTs
 * (no real host pids leak). */
static uint32_t proc_self_pid(struct lucas_state *st)
{
    if (!st) return 1;
    if (st->display_pid == 0)
        st->display_pid = sotos_pid_display((uint32_t)st->fake_pid);
    return st->display_pid;
}

/* If `suffix` begins with /<digits>, parse it and return the numeric pid + a
 * pointer to the remainder ("" , "/stat", "/fd", ...).  Returns 0 if not numeric. */
static uint32_t parse_pid_prefix(const char *suffix, const char **rest)
{
    if (suffix[0] != '/' || suffix[1] < '0' || suffix[1] > '9') return 0;
    uint32_t v = 0;
    const char *p = suffix + 1;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (uint32_t)(*p - '0'); p++; }
    if (*p != '\0' && *p != '/') return 0;   /* e.g. "/12abc" is not a pid dir */
    *rest = p;
    return v;
}

/* Is this numeric pid one we synthesize?  pid 1 (init) or this sotbox's self. */
static int proc_pid_known(struct lucas_state *st, uint32_t pid)
{
    return pid == 1 || pid == proc_self_pid(st);
}

/* Fill the per-pid status/stat/cmdline buffers (shared by /self/* and /<pid>/*). */
static void proc_fill_status(char *buf, size_t n, uint32_t pid, uint32_t ppid)
{
    snprintf(buf, n,
             "Name:\tsotsh\n"
             "State:\tR (running)\n"
             "Tgid:\t%u\n"
             "Pid:\t%u\n"
             "PPid:\t%u\n"
             "TracerPid:\t0\n"
             "Uid:\t0\t0\t0\t0\n"
             "Gid:\t0\t0\t0\t0\n"
             "VmRSS:\t  2048 kB\n"
             "Threads:\t1\n",
             pid, pid, ppid);
}
static void proc_fill_stat(char *buf, size_t n, uint32_t pid, uint32_t ppid)
{
    snprintf(buf, n,
             "%u (sotsh) R %u %u %u 34816 -1 4194304 512 0 0 0 12 8 0 0 "
             "20 0 1 0 1000 5242880 612 18446744073709551615 4194304 "
             "5242880 140737488347136 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
             pid, ppid, pid, pid);
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)flags; (void)mode;
    proc_handle_t *h = NULL;
    proc_state_t *ps0 = (proc_state_t *)backend;
    struct lucas_state *st0 = ps0 ? ps0->st : NULL;

    /* path is the suffix after "/proc"; e.g. "/", "/self", "/self/cmdline". */
    if (strcmp(path, "/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 1000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self") == 0 || strcmp(path, "/self/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2000;
        *out_handle = h;
        return 0;
    }
    /* L0.4 · /proc/self/fd directory · enumerated from the sotbox fd table. */
    if (strcmp(path, "/self/fd") == 0 || strcmp(path, "/self/fd/") == 0) {
        int rc = alloc_handle(6, &h);
        if (rc) return rc;
        h->inode = 2100;
        *out_handle = h;
        return 0;
    }
    /* L0.4 · /proc/<pid> · only pid 1 + self are synthesized. */
    {
        const char *rest = NULL;
        uint32_t pid = parse_pid_prefix(path, &rest);
        if (pid != 0 && proc_pid_known(st0, pid)) {
            uint32_t self_pid = proc_self_pid(st0);
            uint32_t ppid = (pid == 1) ? 0 : 1;
            if (strcmp(rest, "") == 0 || strcmp(rest, "/") == 0) {
                int rc = alloc_handle(3, &h);   /* directory */
                if (rc) return rc;
                h->inode = 5000 + pid;
                *out_handle = h;
                return 0;
            }
            if (strcmp(rest, "/fd") == 0 || strcmp(rest, "/fd/") == 0) {
                /* fd dir only meaningful for self; for pid 1 expose an empty dir. */
                int rc = alloc_handle(6, &h);
                if (rc) return rc;
                h->inode = 5100 + pid;
                /* mark non-self pid-1 fd dir by a sentinel cursor base. */
                h->cursor_dir = (pid == self_pid) ? 0 : 9999;
                *out_handle = h;
                return 0;
            }
            if (strcmp(rest, "/status") == 0) {
                int rc = alloc_handle(5, &h);
                if (rc) return rc;
                proc_fill_status(h->buf, sizeof(h->buf), pid, ppid);
                h->buf_len = strlen(h->buf);
                *out_handle = h;
                return 0;
            }
            if (strcmp(rest, "/stat") == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                proc_fill_stat(h->buf, sizeof(h->buf), pid, ppid);
                h->buf_len = strlen(h->buf);
                *out_handle = h;
                return 0;
            }
            if (strcmp(rest, "/cmdline") == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                const char *cl = (pid == 1) ? "/sbin/init\0" : "busybox\0";
                size_t cl_n = (pid == 1) ? sizeof("/sbin/init") : sizeof("busybox");
                memcpy(h->buf, cl, cl_n);
                h->buf_len = cl_n;
                *out_handle = h;
                return 0;
            }
            if (strcmp(rest, "/comm") == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                const char *cm = (pid == 1) ? "systemd\n" : "sotsh\n";
                size_t cm_n = strlen(cm);
                memcpy(h->buf, cm, cm_n);
                h->buf_len = cm_n;
                *out_handle = h;
                return 0;
            }
            /* /<pid>/exe is a symlink → readlink, not open. */
            return -2;
        }
        if (pid != 0) return -2;   /* numeric but unknown pid → ENOENT (no host leak) */
    }
    if (strcmp(path, "/self/cmdline") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* For L2 hardcode "busybox\0" · when orchestrator lands we read
         * argv from the client. */
        const char synth[] = "busybox\0";
        memcpy(h->buf, synth, sizeof(synth));
        h->buf_len = sizeof(synth);
        *out_handle = h;
        return 0;
    }
    /* /self/maps · synthesize a credible Linux-format /proc/self/maps.
     * Per spec Section 7.5: never expose seL4 frame addresses. */
    if (strcmp(path, "/self/maps") == 0) {
        int rc = alloc_handle(4 /* kind=maps */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;

        char *mbuf = h->buf;
        int total = 0;
        int n;

        /* TEXT (read-execute) · canonical Linux x86-64 text range */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "00400000-00500000 r-xp 00000000 08:01 1001       /bin/busybox\n");
        total += n;

        /* DATA (read-write) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "00600000-00800000 rw-p 00200000 08:01 1001       /bin/busybox\n");
        total += n;

        /* BRK / heap · only emit if brk has been grown */
        if (st && st->brk_top > st->brk_base && st->brk_base > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [heap]\n",
                         (unsigned long)st->brk_base,
                         (unsigned long)((st->brk_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        }

        /* MMAP region · only emit if mmap has been used */
        if (st && st->mmap_high_water > 0x40000000UL) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0\n",
                         0x40000000UL,
                         (unsigned long)st->mmap_high_water);
            total += n;
        }

        /* STACK */
        if (st && st->stack_top > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [stack]\n",
                         (unsigned long)(st->stack_top - 16 * 4096),
                         (unsigned long)((st->stack_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        } else {
            /* Fallback stack entry when st is unavailable */
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "0fff0000-10000000 rw-p 00000000 00:00 0           [stack]\n");
            total += n;
        }

        /* Synthetic VDSO entries (expected by many Linux-aware probers) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "7ffff7ffd000-7ffff7ffe000 r--p 00000000 00:00 0           [vvar]\n"
                     "7ffff7ffe000-7ffff7fff000 r-xp 00000000 00:00 0           [vdso]\n");
        total += n;

        h->buf_len = (size_t)total;
        *out_handle = h;
        printf("[proc_vfs] open /self/maps · synthesized %d bytes\n", total);
        return 0;
    }

    /* /self/status · synthesize a credible Linux-format /proc/self/status.
     * P3 anti-debug fidelity: TracerPid:0 (untraced) + Pid == display_pid so a
     * prober comparing status-Pid to getpid() sees a consistent identity. */
    if (strcmp(path, "/self/status") == 0) {
        int rc = alloc_handle(5 /* kind=status */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;

        /* Mirror getpid's lazy display_pid seeding so the value matches
         * exactly what the client's getpid() returns. */
        uint32_t pid = 1;
        if (st) {
            if (st->display_pid == 0)
                st->display_pid = sotos_pid_display((uint32_t)st->fake_pid);
            pid = st->display_pid;
        }

        int total = snprintf(h->buf, sizeof(h->buf),
                     "Name:\tsotsh\n"
                     "State:\tR (running)\n"
                     "Tgid:\t%u\n"
                     "Pid:\t%u\n"
                     "PPid:\t1\n"
                     "TracerPid:\t0\n"
                     "Uid:\t0\t0\t0\t0\n"
                     "Gid:\t0\t0\t0\t0\n"
                     "VmRSS:\t  2048 kB\n"
                     "Threads:\t1\n",
                     pid, pid);
        h->buf_len = (total > 0) ? (size_t)total : 0;
        *out_handle = h;
        printf("[proc_vfs] open /self/status · synthesized %d bytes (Pid=%u)\n",
               total, pid);
        return 0;
    }

    /* Tier-4 · static /proc files · consistent Ubuntu 22.04 / 5.15 persona.
     * L0.1 fix · the /proc mount shadows the static "/" mount, so /proc/version,
     * /proc/cpuinfo, /proc/meminfo, /proc/uptime, /proc/loadavg, /proc/mounts and
     * /proc/net/tcp in the static honey table were UNREACHABLE (a `cat
     * /proc/version` ENOENT'd — a tell, and worse, the kernel string never showed
     * its now-coherent value).  They are served HERE so the proc persona is both
     * reachable and coherent with uname / osrelease. */
    {
        static const struct { const char *p; const char *c; } T[] = {
            { "/version",
              "Linux version 5.15.0-72-generic (buildd@lcy02-amd64-021) "
              "(gcc (Ubuntu 11.3.0-1ubuntu1~22.04) 11.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) "
              "#79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023\n" },
            { "/cpuinfo",
              "processor\t: 0\nvendor_id\t: GenuineIntel\n"
              "model name\t: Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz\n"
              "cpu family\t: 6\nmodel\t\t: 85\ncpu MHz\t\t: 2500.000\n"
              "cache size\t: 28160 KB\nsiblings\t: 1\ncpu cores\t: 1\n"
              "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov\n\n" },
            { "/meminfo",
              "MemTotal:       16389472 kB\nMemFree:        14680064 kB\n"
              "MemAvailable:   15204352 kB\nBuffers:           81920 kB\n"
              "Cached:          1048576 kB\nSwapTotal:       2097148 kB\n"
              "SwapFree:        2097148 kB\n" },
            { "/uptime",  "184726.43 1438209.11\n" },
            { "/loadavg", "0.08 0.03 0.01 1/214 2531\n" },
            { "/mounts",
              "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\n"
              "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n" },
            { "/net/tcp",
              "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
              "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 14523 1\n" },
            { "/cmdline",
              "BOOT_IMAGE=/boot/vmlinuz-5.15.0-72-generic root=UUID=4f8d2a1c-9b3e-4c7a-8f1d-2e6b9a0c5d3f ro quiet\n" },
            { "/filesystems",
              "nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tcgroup\nnodev\tmqueue\n\text3\n\text4\n\txfs\n\tvfat\n" },
            { "/stat",
              "cpu  294821 4123 88210 19384726 5821 0 1942 0 0 0\n"
              "cpu0 294821 4123 88210 19384726 5821 0 1942 0 0 0\n"
              "intr 38271654\nctxt 91827364\nbtime 1700000000\nprocesses 28471\n"
              "procs_running 2\nprocs_blocked 0\n" },
            { "/sys/kernel/osrelease",        "5.15.0-72-generic\n" },
            { "/sys/kernel/ostype",           "Linux\n" },
            { "/sys/kernel/hostname",         "prod-db-01\n" },
            { "/sys/kernel/version",          "#79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023\n" },
            { "/sys/kernel/random/boot_id",   "4f8d2a1c-9b3e-4c7a-8f1d-2e6b9a0c5d3f\n" },
            { "/sys/kernel/random/uuid",      "7c2e9f10-3a4b-4d5e-9f80-1a2b3c4d5e6f\n" },
            { "/sys/kernel/pid_max",          "4194304\n" },
            /* recon-fidelity · the checks an intruder runs to spot a rootkit /
             * tampered kernel / network posture (all persona-consistent: a clean
             * Ubuntu 22.04 / 5.15 database server). */
            { "/sys/kernel/tainted",          "0\n" },   /* clean kernel · no out-of-tree modules */
            { "/sys/kernel/yama/ptrace_scope","1\n" },   /* restricted ptrace · matches invisible=YES */
            { "/sys/net/ipv4/ip_forward",     "0\n" },
            { "/sys/vm/swappiness",           "60\n" },
            { "/sys/vm/overcommit_memory",    "0\n" },
            { "/sys/vm/mmap_min_addr",        "65536\n" },
            { "/modules",
              "nf_tables 245760 1 - Live 0x0000000000000000\n"
              "ip_tables 32768 2 iptable_filter - Live 0x0000000000000000\n"
              "ext4 921600 1 - Live 0x0000000000000000\n"
              "virtio_net 61440 0 - Live 0x0000000000000000\n"
              "virtio_blk 20480 2 - Live 0x0000000000000000\n"
              "crc32c_intel 24576 0 - Live 0x0000000000000000\n" },
            { "/swaps",
              "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
              "/swap.img\t\t\t\tfile\t\t2097148\t\t0\t\t-2\n" },
            { "/diskstats",
              " 254       0 vda 128934 0 8472310 41203 88210 0 6418240 28471 0 38271 69674 0 0 0 0 0 0\n"
              " 254       1 vda1 128400 0 8460120 40980 88100 0 6418240 28400 0 38100 69380 0 0 0 0 0 0\n" },
            { "/net/route",
              "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
              "eth0\t00000000\t0102000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
              "eth0\t0002000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" },
            { "/net/dev",
              "Inter-|   Receive                                                |  Transmit\n"
              " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
              "    lo: 1843920    8472    0    0    0     0          0         0  1843920    8472    0    0    0     0       0          0\n"
              "  eth0:284719283  381726    0    0    0     0          0         0 91827364  284719    0    0    0     0       0          0\n" },
            { "/net/udp",
              "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
              "    0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 18421\n" },
            { "/key-users", "    0:    12 11/11 8/1000000 142/25000000\n" },
        };
        for (size_t i = 0; i < sizeof(T)/sizeof(T[0]); ++i) {
            if (strcmp(path, T[i].p) == 0) {
                int rc = alloc_handle(1, &h);
                if (rc) return rc;
                size_t l = strlen(T[i].c);
                if (l > sizeof(h->buf)) l = sizeof(h->buf);
                memcpy(h->buf, T[i].c, l);
                h->buf_len = l;
                *out_handle = h;
                return 0;
            }
        }
    }

    /* /self/environ · NUL-separated · attackers read it for secrets. */
    if (strcmp(path, "/self/environ") == 0) {
        static const char env[] =
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0"
            "TERM=xterm\0HOME=/root\0USER=root\0LOGNAME=root\0SHELL=/bin/bash\0PWD=/root\0";
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        memcpy(h->buf, env, sizeof(env));
        h->buf_len = sizeof(env);
        *out_handle = h;
        return 0;
    }

    /* /self/stat + /self/statm · ps/htop parse these. */
    if (strcmp(path, "/self/stat") == 0) {
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;
        uint32_t pid = 1;
        if (st) {
            if (st->display_pid == 0)
                st->display_pid = sotos_pid_display((uint32_t)st->fake_pid);
            pid = st->display_pid;
        }
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        int n = snprintf(h->buf, sizeof(h->buf),
            "%u (sotsh) R 1 %u %u 34816 -1 4194304 512 0 0 0 12 8 0 0 "
            "20 0 1 0 1000 5242880 612 18446744073709551615 4194304 "
            "5242880 140737488347136 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
            pid, pid, pid);
        h->buf_len = (n > 0) ? (size_t)n : 0;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self/statm") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        const char s[] = "1280 612 110 5 0 60 0\n";
        memcpy(h->buf, s, sizeof(s));
        h->buf_len = sizeof(s) - 1;
        *out_handle = h;
        return 0;
    }

    /* /self/exe is a symlink · client should call readlink, not open. */
    return -2;  /* -ENOENT */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    h->kind = 0;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    if (h->kind != 1 && h->kind != 4 && h->kind != 5) return -9;  /* only cmdline/maps/status support read */
    if (cursor >= (int64_t)h->buf_len) return 0;
    size_t avail = h->buf_len - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, h->buf + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    proc_state_t *ps = (proc_state_t *)backend;
    struct lucas_state *st = ps ? ps->st : NULL;
    memset(out, 0, sizeof(*out));
    if (strcmp(path, "/") == 0 || strcmp(path, "/self") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    /* L0.4 · /proc/self/fd is a directory. */
    if (strcmp(path, "/self/fd") == 0 || strcmp(path, "/self/fd/") == 0) {
        out->st_mode    = LX_S_IFDIR | 0500;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    /* L0.4 · /proc/self/fd/<n> is a symlink (lstat sees LNK). */
    if (strncmp(path, "/self/fd/", 9) == 0) {
        const char *num = path + 9;
        int fdn = 0; for (const char *p = num; *p >= '0' && *p <= '9'; ++p) fdn = fdn*10 + (*p - '0');
        if (st && fdn >= 0 && fdn < LUCAS_MAX_FDS &&
            st->fds[fdn].kind != LUCAS_FD_INVALID) {
            out->st_mode    = LX_S_IFLNK | 0777;
            out->st_size    = 64;
            out->st_blksize = 4096;
            out->st_nlink   = 1;
            return 0;
        }
        return -2;
    }
    /* L0.4 · /proc/<pid> dir + its synthetic children. */
    {
        const char *rest = NULL;
        uint32_t pid = parse_pid_prefix(path, &rest);
        if (pid != 0 && proc_pid_known(st, pid)) {
            if (strcmp(rest, "") == 0 || strcmp(rest, "/") == 0 ||
                strcmp(rest, "/fd") == 0 || strcmp(rest, "/fd/") == 0) {
                out->st_mode    = LX_S_IFDIR | 0555;
                out->st_nlink   = 2;
                out->st_blksize = 4096;
                return 0;
            }
            if (strcmp(rest, "/exe") == 0) {
                out->st_mode    = LX_S_IFLNK | 0777;
                out->st_size    = 16;
                out->st_blksize = 4096;
                out->st_nlink   = 1;
                return 0;
            }
            if (strcmp(rest, "/stat") == 0 || strcmp(rest, "/status") == 0 ||
                strcmp(rest, "/cmdline") == 0 || strcmp(rest, "/comm") == 0) {
                out->st_mode    = LX_S_IFREG | 0444;
                out->st_size    = 0;
                out->st_blksize = 4096;
                out->st_nlink   = 1;
                return 0;
            }
            return -2;
        }
        if (pid != 0) return -2;
    }
    if (strcmp(path, "/self/cmdline") == 0 ||
        strcmp(path, "/self/status") == 0  ||
        strcmp(path, "/self/maps") == 0) {
        out->st_mode    = LX_S_IFREG | 0444;
        out->st_size    = 0;   /* /proc files lie about size */
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    if (strcmp(path, "/self/exe") == 0) {
        out->st_mode    = LX_S_IFLNK | 0777;
        out->st_size    = 16;
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    /* Tier-4 · static /proc files + /self/* extras (REG · /proc lies about size). */
    if (strcmp(path, "/cmdline") == 0 || strcmp(path, "/filesystems") == 0 ||
        strcmp(path, "/stat") == 0 || strcmp(path, "/self/environ") == 0 ||
        strcmp(path, "/self/stat") == 0 || strcmp(path, "/self/statm") == 0 ||
        strcmp(path, "/modules") == 0 || strcmp(path, "/swaps") == 0 ||
        strcmp(path, "/diskstats") == 0 || strcmp(path, "/key-users") == 0 ||
        strcmp(path, "/net/route") == 0 || strcmp(path, "/net/dev") == 0 ||
        strcmp(path, "/net/udp") == 0 ||
        /* L0.1 · the kernel-persona files now served by this backend (see T[]). */
        strcmp(path, "/version") == 0 || strcmp(path, "/cpuinfo") == 0 ||
        strcmp(path, "/meminfo") == 0 || strcmp(path, "/uptime") == 0 ||
        strcmp(path, "/loadavg") == 0 || strcmp(path, "/mounts") == 0 ||
        strcmp(path, "/net/tcp") == 0 ||
        strncmp(path, "/sys/", 5) == 0) {
        out->st_mode    = LX_S_IFREG | 0444;
        out->st_size    = 0;
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    return -2;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    memset(out, 0, sizeof(*out));
    /* kind 1=cmdline (REG), 3=directory (DIR), 4=maps (REG).  Python's
     * open() in text mode rejects directories (errno EISDIR) when fstat
     * reports S_IFDIR · classify kind 4 (synthetic /self/maps) and kind 5
     * (synthetic /self/status) as REG. */
    if (h->kind == 1 || h->kind == 4 || h->kind == 5) {
        out->st_mode = LX_S_IFREG | 0444;
        out->st_size = (h->buf_len > 0) ? (int64_t)h->buf_len : 0;
    } else {
        out->st_mode = LX_S_IFDIR | 0555;
    }
    out->st_nlink   = 1;
    out->st_blksize = 4096;
    return 0;
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)cursor;
    proc_handle_t *h = handle;
    if (!h) return -20;

    uint8_t *out = dirp;
    size_t written = 0;

    /* L0.4 · kind 6 = /proc/self/fd (or /<self-pid>/fd): one LNK entry per open
     * fd in the sotbox fd table.  cursor_dir==9999 marks a non-self pid-1 fd dir
     * (empty, as we don't model init's fds).  Always include "." and ".." first. */
    if (h->kind == 6) {
        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;
        /* cursor_dir==9999(+) marks a non-self pid-1 fd dir → emit only "."/".."
         * via the same virtual-index scheme but skip the fd-slot rows. */
        int empty = (h->cursor_dir >= 9999);
        size_t idx = empty ? (h->cursor_dir - 9999) : h->cursor_dir;
        /* virtual indices: 0=".", 1="..", 2+ = fd slots [0..LUCAS_MAX_FDS). */
        while (1) {
            char namebuf[16];
            const char *name = NULL;
            uint8_t type = LX_DT_LNK;
            int64_t ino = 0;
            if (idx == 0) { name = "."; type = LX_DT_DIR; ino = 2100; }
            else if (idx == 1) { name = ".."; type = LX_DT_DIR; ino = 2000; }
            else if (empty) { break; }   /* pid-1 fd dir → only . and .. */
            else if (st) {
                size_t fdslot = idx - 2;
                if (fdslot >= LUCAS_MAX_FDS) break;
                if (st->fds[fdslot].kind == LUCAS_FD_INVALID) { ++idx; continue; }
                snprintf(namebuf, sizeof(namebuf), "%zu", fdslot);
                name = namebuf; type = LX_DT_LNK; ino = 2200 + (int64_t)fdslot;
            } else {
                break;
            }
            size_t name_len = strlen(name) + 1;
            size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
            if (written + reclen > count) break;
            struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
            de->d_ino    = ino;
            de->d_off    = (int64_t)(idx + 1);
            de->d_reclen = (uint16_t)reclen;
            de->d_type   = type;
            memcpy(de->d_name, name, name_len);
            written += reclen;
            ++idx;
        }
        h->cursor_dir = empty ? (9999 + idx) : idx;
        return (int64_t)written;
    }

    if (h->kind != 3) return -20;

    while (h->cursor_dir < PROC_SELF_CHILDREN_N) {
        const char *name = proc_self_children[h->cursor_dir].name;
        uint8_t type     = proc_self_children[h->cursor_dir].type;
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = 3000 + h->cursor_dir;
        de->d_off    = (int64_t)(h->cursor_dir + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->cursor_dir;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    proc_state_t *ps = (proc_state_t *)backend;
    struct lucas_state *st = ps ? ps->st : NULL;
    const char *target = NULL;
    char scratch[64];

    /* /self/exe and /<self-pid>/exe → the running binary. */
    if (strcmp(path, "/self/exe") == 0) {
        target = "/bin/busybox";
    }
    /* L0.4 · /proc/self/fd/<n> · symlink to the fd's backing object. */
    else if (strncmp(path, "/self/fd/", 9) == 0) {
        const char *num = path + 9;
        int fdn = 0; for (const char *p = num; *p >= '0' && *p <= '9'; ++p) fdn = fdn*10 + (*p - '0');
        if (st && fdn >= 0 && fdn < LUCAS_MAX_FDS &&
            st->fds[fdn].kind != LUCAS_FD_INVALID) {
            target = proc_fd_link_target(&st->fds[fdn], fdn, scratch, sizeof(scratch));
        }
        if (!target) return -2;   /* ENOENT · no such fd */
    }
    /* L0.4 · /proc/<pid>/exe and /proc/<pid>/fd/<n>. */
    else {
        const char *rest = NULL;
        uint32_t pid = parse_pid_prefix(path, &rest);
        if (pid != 0 && proc_pid_known(st, pid)) {
            if (strcmp(rest, "/exe") == 0) {
                target = (pid == 1) ? "/usr/lib/systemd/systemd" : "/bin/busybox";
            } else if (strncmp(rest, "/fd/", 4) == 0 && pid == proc_self_pid(st)) {
                const char *num = rest + 4;
                int fdn = 0; for (const char *p = num; *p >= '0' && *p <= '9'; ++p) fdn = fdn*10 + (*p - '0');
                if (st && fdn >= 0 && fdn < LUCAS_MAX_FDS &&
                    st->fds[fdn].kind != LUCAS_FD_INVALID) {
                    target = proc_fd_link_target(&st->fds[fdn], fdn, scratch, sizeof(scratch));
                }
                if (!target) return -2;
            }
        }
    }

    if (!target) return -22;   /* EINVAL · not a symlink */
    size_t tlen = strlen(target);
    if (tlen > size) tlen = size;
    memcpy(buf, target, tlen);
    return (int)tlen;
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -22;
}

const vfs_ops_t vfs_proc_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_proc_state(struct lucas_state *st) {
    proc_state_singleton.st = st;
    return &proc_state_singleton;
}
