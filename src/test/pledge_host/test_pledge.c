/*
 * Host unit test · pledge classification.
 *
 * WHY THIS EXISTS
 * pledge_category() is the map from a syscall number to the bit that gates it,
 * and it had no test.  It categorised 55 of the 210 syscalls dispatch.c
 * handles; the other 155 returned 0, which the gate reads as "not my business"
 * and lets through under ANY mask.  Among them: ptrace, mount, chroot,
 * pivot_root, init_module, bpf, keyctl, the whole setresuid family, unlink,
 * mkdir, rename, chmod, chown.  Four of the thirteen documented bits (FATTR,
 * TTY, UNIX, SOTFS) were never returned at all, so asking for them in a
 * template asked for nothing.
 *
 * A hand-written list of syscalls would drift the same way.  So the totality
 * check READS the two source files: include/lucas/syscalls.h for the
 * name-to-number map, src/lucas/dispatch.c for what is actually dispatched.
 * Adding a syscall to dispatch.c without categorising it fails this test.
 */
#include "lucas/pledge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t pledge_category(uint64_t sysno);
pledge_mask_t pledge_check_args(uint64_t sysno, const uint64_t args[6]);
const char *pledge_class_name(pledge_mask_t single_bit);

static int fails = 0, checks = 0;

static void ck(int cond, const char *what)
{
    checks++;
    if (!cond) { printf("  FAIL · %s\n", what); fails++; }
}

/* ---- name -> number, parsed out of include/lucas/syscalls.h ------------- */
#define MAX_SYS 512
static struct { char name[48]; long num; } g_sys[MAX_SYS];
static int g_nsys;

static long sys_num(const char *name)
{
    for (int i = 0; i < g_nsys; ++i)
        if (strcmp(g_sys[i].name, name) == 0) return g_sys[i].num;
    return -1;
}

static int load_syscalls(const char *root)
{
    char path[512];
    snprintf(path, sizeof path, "%s/include/lucas/syscalls.h", root);
    FILE *f = fopen(path, "r");
    if (!f) { printf("  FATAL · cannot open %s\n", path); return -1; }
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        char name[48]; long num;
        if (sscanf(line, "#define LX_SYS_%47s %ld", name, &num) == 2) {
            /* sscanf %s stops at whitespace, which is what we want */
            if (g_nsys < MAX_SYS) {
                snprintf(g_sys[g_nsys].name, sizeof g_sys[0].name, "%s", name);
                g_sys[g_nsys].num = num;
                g_nsys++;
            }
        }
    }
    fclose(f);
    return 0;
}

/* ---- what dispatch.c actually dispatches -------------------------------- */
#define MAX_DISP 512
static char g_disp[MAX_DISP][48];
static int g_ndisp;

static void disp_add(const char *name)
{
    for (int i = 0; i < g_ndisp; ++i)
        if (strcmp(g_disp[i], name) == 0) return;
    if (g_ndisp < MAX_DISP) snprintf(g_disp[g_ndisp++], 48, "%s", name);
}

static int load_dispatched(const char *root)
{
    char path[512];
    snprintf(path, sizeof path, "%s/src/lucas/dispatch.c", root);
    FILE *f = fopen(path, "r");
    if (!f) { printf("  FATAL · cannot open %s\n", path); return -1; }
    char line[4096];
    while (fgets(line, sizeof line, f)) {
        const char *p = line;
        while ((p = strstr(p, "LX_SYS_")) != NULL) {
            p += 7;
            char name[48]; size_t n = 0;
            while (n < sizeof(name) - 1 &&
                   ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                    (*p >= '0' && *p <= '9') || *p == '_'))
                name[n++] = *p++;
            name[n] = '\0';
            if (n) disp_add(name);
        }
    }
    fclose(f);
    return 0;
}

/* Is `bit` the answer for at least one syscall number in the ABI range? */
static int bit_is_reachable(uint64_t bit)
{
    for (int i = 0; i < g_nsys; ++i)
        if (pledge_category((uint64_t)g_sys[i].num) == bit) return 1;
    /* also try the argument-aware paths for the three that need arguments */
    uint64_t rd[6] = {0,0,0,0,0,0};
    uint64_t wr[6] = {0,1,1,0,0,0};
    long n;
    if ((n = sys_num("open"))   >= 0 && pledge_check_args((uint64_t)n, wr) == bit) return 1;
    if ((n = sys_num("openat")) >= 0 && pledge_check_args((uint64_t)n, wr) == bit) return 1;
    if ((n = sys_num("socket")) >= 0) {
        uint64_t un[6] = {1,0,0,0,0,0};
        if (pledge_check_args((uint64_t)n, un) == bit) return 1;
    }
    if ((n = sys_num("ioctl")) >= 0) {
        uint64_t tty[6] = {0,0x5401,0,0,0,0};
        if (pledge_check_args((uint64_t)n, tty) == bit) return 1;
    }
    (void)rd;
    return 0;
}

static void expect_cat(const char *sysname, uint64_t want, const char *wantname)
{
    char what[160];
    long n = sys_num(sysname);
    if (n < 0) {
        snprintf(what, sizeof what, "LX_SYS_%s exists in syscalls.h", sysname);
        ck(0, what);
        return;
    }
    uint64_t got = pledge_category((uint64_t)n);
    snprintf(what, sizeof what, "%s is gated by %s (got %s)",
             sysname, wantname, pledge_class_name(got));
    ck(got == want, what);
}

int main(int argc, char **argv)
{
    const char *root = (argc > 1) ? argv[1] : ".";

    if (load_syscalls(root) != 0 || load_dispatched(root) != 0) {
        printf("could not read the sources this test reasons about\n");
        return 1;
    }
    printf("pledge · %d syscall numbers, %d dispatched in dispatch.c\n",
           g_nsys, g_ndisp);
    ck(g_nsys  > 150, "syscalls.h parsed");
    ck(g_ndisp > 150, "dispatch.c parsed");

    /* ---- TOTALITY · the regression this file exists for ------------------
     * Every syscall dispatch.c handles must map to a bit.  An uncategorised
     * syscall is not "allowed", it is invisible: it can never trip the gate
     * no matter how narrow the mask. */
    int uncategorised = 0;
    for (int i = 0; i < g_ndisp; ++i) {
        long n = sys_num(g_disp[i]);
        if (n < 0) continue;          /* referenced but not an ABI number */
        if (pledge_category((uint64_t)n) == 0) {
            printf("  UNCATEGORISED · LX_SYS_%s (%ld)\n", g_disp[i], n);
            uncategorised++;
        }
    }
    ck(uncategorised == 0, "every dispatched syscall maps to a pledge bit");

    /* ---- every documented bit is reachable ------------------------------
     * FATTR, TTY and UNIX were defined, documented with syscall lists, and
     * used in templates, while pledge_category() never returned any of them. */
    ck(bit_is_reachable(PLEDGE_STDIO),  "STDIO is reachable");
    ck(bit_is_reachable(PLEDGE_RPATH),  "RPATH is reachable");
    ck(bit_is_reachable(PLEDGE_WPATH),  "WPATH is reachable");
    ck(bit_is_reachable(PLEDGE_INET),   "INET is reachable");
    ck(bit_is_reachable(PLEDGE_UNIX),   "UNIX is reachable");
    ck(bit_is_reachable(PLEDGE_PROC),   "PROC is reachable");
    ck(bit_is_reachable(PLEDGE_EXEC),   "EXEC is reachable");
    ck(bit_is_reachable(PLEDGE_FATTR),  "FATTR is reachable");
    ck(bit_is_reachable(PLEDGE_VMINFO), "VMINFO is reachable");
    ck(bit_is_reachable(PLEDGE_TTY),    "TTY is reachable");
    ck(bit_is_reachable(PLEDGE_LUCAS),  "LUCAS is reachable");
    ck(bit_is_reachable(PLEDGE_SETID),  "SETID is reachable");
    ck(bit_is_reachable(PLEDGE_PRIVOP), "PRIVOP is reachable");
    /* SOTFS is documented as reserved: orch IPC opcodes, not syscalls. */
    ck(!bit_is_reachable(PLEDGE_SOTFS),
       "SOTFS is unreachable, as its comment now states");

    /* ---- the escalation tripwire ---------------------------------------
     * These are the calls a honeypot most wants to hear about, and every one
     * of them used to return 0. */
    expect_cat("ptrace",          PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("mount",           PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("umount2",         PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("chroot",          PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("pivot_root",      PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("init_module",     PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("finit_module",    PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("delete_module",   PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("bpf",             PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("keyctl",          PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("perf_event_open", PLEDGE_PRIVOP, "PRIVOP");
    expect_cat("reboot",          PLEDGE_PRIVOP, "PRIVOP");

    /* the credential family · setuid/setgid alone left the wire walkable */
    expect_cat("setuid",    PLEDGE_SETID, "SETID");
    expect_cat("setgid",    PLEDGE_SETID, "SETID");
    expect_cat("setresuid", PLEDGE_SETID, "SETID");
    expect_cat("setresgid", PLEDGE_SETID, "SETID");
    expect_cat("setreuid",  PLEDGE_SETID, "SETID");
    expect_cat("setregid",  PLEDGE_SETID, "SETID");
    expect_cat("setfsuid",  PLEDGE_SETID, "SETID");
    expect_cat("setfsgid",  PLEDGE_SETID, "SETID");
    expect_cat("setgroups", PLEDGE_SETID, "SETID");

    /* namespace writes · WPATH was documented as covering these and did not */
    expect_cat("unlink",   PLEDGE_WPATH, "WPATH");
    expect_cat("unlinkat", PLEDGE_WPATH, "WPATH");
    expect_cat("mkdir",    PLEDGE_WPATH, "WPATH");
    expect_cat("rmdir",    PLEDGE_WPATH, "WPATH");
    expect_cat("rename",   PLEDGE_WPATH, "WPATH");
    expect_cat("truncate", PLEDGE_WPATH, "WPATH");
    expect_cat("link",     PLEDGE_WPATH, "WPATH");
    expect_cat("symlink",  PLEDGE_WPATH, "WPATH");
    expect_cat("setxattr", PLEDGE_WPATH, "WPATH");

    /* file attributes · FATTR was documented as exactly this and was dead */
    expect_cat("chmod",     PLEDGE_FATTR, "FATTR");
    expect_cat("fchmod",    PLEDGE_FATTR, "FATTR");
    expect_cat("chown",     PLEDGE_FATTR, "FATTR");
    expect_cat("fchown",    PLEDGE_FATTR, "FATTR");
    expect_cat("lchown",    PLEDGE_FATTR, "FATTR");
    expect_cat("utimensat", PLEDGE_FATTR, "FATTR");

    /* the rest of the map, spot-checked */
    expect_cat("read",    PLEDGE_STDIO,  "STDIO");
    expect_cat("stat",    PLEDGE_RPATH,  "RPATH");
    expect_cat("chdir",   PLEDGE_RPATH,  "RPATH");
    expect_cat("connect", PLEDGE_INET,   "INET");
    expect_cat("fork",    PLEDGE_PROC,   "PROC");
    expect_cat("vfork",   PLEDGE_PROC,   "PROC");
    expect_cat("clone3",  PLEDGE_PROC,   "PROC");
    expect_cat("execve",  PLEDGE_EXEC,   "EXEC");
    expect_cat("mmap",    PLEDGE_VMINFO, "VMINFO");
    expect_cat("brk",     PLEDGE_VMINFO, "VMINFO");
    expect_cat("mremap",  PLEDGE_VMINFO, "VMINFO");
    expect_cat("pledge",  PLEDGE_LUCAS,  "LUCAS");
    expect_cat("unveil",  PLEDGE_LUCAS,  "LUCAS");

    /* ---- argument-aware routing ----------------------------------------- */
    {
        long o = sys_num("open"), oa = sys_num("openat"), s = sys_num("socket");
        long sp = sys_num("socketpair"), io = sys_num("ioctl"), cr = sys_num("creat");

        uint64_t rd[6]  = {0, 0 /*O_RDONLY*/, 0, 0, 0, 0};
        uint64_t wr[6]  = {0, 1 /*O_WRONLY*/, 0, 0, 0, 0};
        uint64_t rw[6]  = {0, 2 /*O_RDWR*/,   0, 0, 0, 0};
        ck(pledge_check_args((uint64_t)o, rd) == PLEDGE_RPATH, "open(O_RDONLY) -> RPATH");
        ck(pledge_check_args((uint64_t)o, wr) == PLEDGE_WPATH, "open(O_WRONLY) -> WPATH");
        ck(pledge_check_args((uint64_t)o, rw) == PLEDGE_WPATH, "open(O_RDWR) -> WPATH");

        uint64_t ard[6] = {0, 0, 0 /*O_RDONLY*/, 0, 0, 0};
        uint64_t awr[6] = {0, 0, 1 /*O_WRONLY*/, 0, 0, 0};
        ck(pledge_check_args((uint64_t)oa, ard) == PLEDGE_RPATH, "openat(O_RDONLY) -> RPATH");
        ck(pledge_check_args((uint64_t)oa, awr) == PLEDGE_WPATH, "openat(O_WRONLY) -> WPATH");

        /* creat has no flags argument and is always a write */
        ck(pledge_check_args((uint64_t)cr, rd) == PLEDGE_WPATH, "creat -> WPATH regardless of args");

        uint64_t unix_dom[6] = {1 /*AF_UNIX*/,  1, 0, 0, 0, 0};
        uint64_t inet_dom[6] = {2 /*AF_INET*/,  1, 0, 0, 0, 0};
        uint64_t in6_dom[6]  = {10 /*AF_INET6*/,1, 0, 0, 0, 0};
        ck(pledge_check_args((uint64_t)s,  unix_dom) == PLEDGE_UNIX, "socket(AF_UNIX) -> UNIX");
        ck(pledge_check_args((uint64_t)s,  inet_dom) == PLEDGE_INET, "socket(AF_INET) -> INET");
        ck(pledge_check_args((uint64_t)s,  in6_dom)  == PLEDGE_INET, "socket(AF_INET6) -> INET");
        ck(pledge_check_args((uint64_t)sp, unix_dom) == PLEDGE_UNIX, "socketpair(AF_UNIX) -> UNIX");

        uint64_t tcgets[6]   = {3, 0x5401, 0, 0, 0, 0};
        uint64_t tcsets[6]   = {3, 0x5402, 0, 0, 0, 0};
        uint64_t winsz[6]    = {3, 0x5413, 0, 0, 0, 0};
        uint64_t otherio[6]  = {3, 0x1234, 0, 0, 0, 0};
        ck(pledge_check_args((uint64_t)io, tcgets)  == PLEDGE_TTY,   "ioctl(TCGETS) -> TTY");
        ck(pledge_check_args((uint64_t)io, tcsets)  == PLEDGE_TTY,   "ioctl(TCSETS) -> TTY");
        ck(pledge_check_args((uint64_t)io, winsz)   == PLEDGE_TTY,   "ioctl(TIOCGWINSZ) -> TTY");
        ck(pledge_check_args((uint64_t)io, otherio) == PLEDGE_STDIO, "a non-terminal ioctl stays STDIO");

        /* anything without an argument rule must agree with the plain table */
        long rdn = sys_num("read");
        ck(pledge_check_args((uint64_t)rdn, rd) == pledge_category((uint64_t)rdn),
           "check_args falls through to the table for everything else");
    }

    /* ---- what a template actually denies --------------------------------
     * The point of the whole exercise: T_SHELL is the mask an attacker-facing
     * shell would get, and these are the escalations it now trips on. */
    ck(!(PLEDGE_T_SHELL & PLEDGE_PRIVOP), "T_SHELL denies PRIVOP");
    ck(!(PLEDGE_T_SHELL & PLEDGE_SETID),  "T_SHELL denies SETID");
    ck(!(PLEDGE_T_SHELL & PLEDGE_INET),   "T_SHELL denies INET");
    ck(!(PLEDGE_T_SHELL & PLEDGE_LUCAS),  "T_SHELL denies LUCAS");
    ck( (PLEDGE_T_SHELL & PLEDGE_EXEC),   "T_SHELL grants EXEC");
    ck( (PLEDGE_T_SHELL & PLEDGE_TTY),    "T_SHELL grants TTY");
    /* T_SHELL omits VMINFO, which now gates brk as well as mmap.  Armed as-is
     * it would stop the first heap growth of any program the shell runs, and
     * a denied syscall returns synthetic success rather than an error, so the
     * guest would get 0 back from brk and misbehave in a way that is NOT
     * obviously a pledge problem.  Pinning it here so the gap stays visible. */
    ck(!(PLEDGE_T_SHELL & PLEDGE_VMINFO),
       "T_SHELL still omits VMINFO · NOT safe to arm on a real shell yet");


    /* ---- the mask the SSH honey shell is actually armed with -------------
     * PLEDGE_T_HONEY_SESSION is a deny-list of exactly one bit.  These pin the
     * two properties that make it safe, so widening it stays an evidence
     * question rather than a taste question. */
    ck(PLEDGE_T_HONEY_SESSION != PLEDGE_ALL,
       "the honey session IS pledged (the gate short-circuits on PLEDGE_ALL)");
    ck(!(PLEDGE_T_HONEY_SESSION & PLEDGE_SETID),
       "honey session denies SETID · every credential handler returns 0, so the "
       "guest sees the same value and the denial is invisible");
    /* Everything a measured session used stays granted.  Union over four live
     * SSH sessions: stdio rpath wpath proc exec vminfo tty. */
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_STDIO,  "honey grants STDIO (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_RPATH,  "honey grants RPATH (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_WPATH,  "honey grants WPATH (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_PROC,   "honey grants PROC (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_EXEC,   "honey grants EXEC (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_TTY,    "honey grants TTY (measured)");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_VMINFO,
       "honey grants VMINFO · a denied brk/mmap returns 0, and the Debian "
       "persona's bash is a glibc PIE whose ld-linux mmaps before main()");
    /* Granted for reasons that are NOT 'a session used it'. */
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_PRIVOP,
       "honey grants PRIVOP · handlers_abi.c captures those with argument "
       "detail and -EPERM; the gate would answer 0 instead. Denying is a downgrade");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_FATTR,
       "honey grants FATTR · chmod/chown return a real errno, so denial would "
       "change what the guest sees");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_INET,
       "honey grants INET · a denied socket() returns 0, which is fd 0");
    ck(PLEDGE_T_HONEY_SESSION & PLEDGE_LUCAS,
       "honey grants LUCAS · shm_open returns an fd, so denial hands out fd 0");
    ck(PLEDGE_ALL == ~0ULL, "PLEDGE_ALL grants every bit including PRIVOP");

    /* ---- the two copies of the mask agree -------------------------------
     * spawn.c stores PLEDGE_ALL when a caller requests 0, but procd's
     * accounting copy — the one that reaches the WAL and the operator log —
     * stored the literal 0, which reads as "no mask known". Same spawn, two
     * records, and the one a human reads was the wrong one. */
    ck(pledge_effective(0) == PLEDGE_ALL,
       "a requested 0 means PLEDGE_ALL, the way spawn.c reads it");
    ck(pledge_effective(PLEDGE_T_HONEY_SESSION) == PLEDGE_T_HONEY_SESSION,
       "a real mask passes through unchanged");
    ck(pledge_effective(PLEDGE_ALL) == PLEDGE_ALL, "PLEDGE_ALL passes through");
    ck(pledge_effective(PLEDGE_STDIO) == PLEDGE_STDIO, "a single bit passes through");
    ck(pledge_effective(0) != 0, "the accounting copy is never recorded as 0");
    ck((PLEDGE_ALL & PLEDGE_PRIVOP) != 0, "an unpledged sotBox keeps PRIVOP");

    printf("%d checks · %d failed\n", checks, fails);
    if (fails == 0) printf("\033[1;32mPLEDGE TESTS PASS\033[0m\n");
    return fails ? 1 : 0;
}
