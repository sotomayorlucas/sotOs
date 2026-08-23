/*
 * sotOs · kernel-surface capture probe fixture.
 *
 * A freestanding, no-libc, static x86_64 Linux ELF (ET_EXEC, no PT_INTERP)
 * that makes the privileged calls an attacker reaches for once they believe
 * they are root on the box: load a kernel module, mount a filesystem, chroot,
 * install a BPF program, add a key, rename the host, reboot it.
 *
 * WHY THIS EXISTS.  src/lucas/handlers_abi.c has had a purpose-built capture
 * handler for each of these for a long time — it logs "[abi-capture] … ·
 * -EPERM" and denies the call — but nothing in the tree ever CALLED them, so
 * that whole tier was unexercised: no fixture, no gate, no boot path.  It also
 * turned out to raise nothing (no anomaly event, no sotGuard event), which is
 * what ANOMALY_EV_PRIVOP_ATTEMPT now fixes.  This fixture is what makes both
 * halves observable in a normal headless boot.
 *
 * Every call here is EXPECTED TO FAIL.  A real Linux would refuse most of them
 * even as root inside a container, and sotOs refuses all of them; the probe
 * asserts the refusal is believable (a proper negative errno, not -ENOSYS,
 * which is itself the tell that you are not on a real kernel).
 *
 * reboot() is deliberately last: if a regression ever let it through, the
 * damage is bounded to a VM that was about to exit anyway, and every other
 * result has already been printed.
 *
 * No libc, no PT_INTERP, no relocations.  Build (matches the antidbg recipe):
 *   gcc -no-pie -nostdlib -static -Wl,--build-id=none -O2 -o privop_probe.bin privop_probe.c
 *   strip privop_probe.bin
 *
 * Or via the included Makefile.fixture target.
 */

typedef unsigned long  u64;
typedef long           s64;

/* Raw x86_64 syscall wrappers · clobber list per the Linux x86_64 ABI. */
static inline s64 sc1(s64 n, s64 a1)
{
    s64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1)
                     : "rcx", "r11", "memory");
    return r;
}
static inline s64 sc3(s64 n, s64 a1, s64 a2, s64 a3)
{
    s64 r;
    register s64 rdx __asm__("rdx") = a3;
    __asm__ volatile("syscall" : "=a"(r)
                     : "a"(n), "D"(a1), "S"(a2), "r"(rdx)
                     : "rcx", "r11", "memory");
    return r;
}
static inline s64 sc5(s64 n, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5)
{
    s64 r;
    register s64 rdx __asm__("rdx") = a3;
    register s64 r10 __asm__("r10") = a4;
    register s64 r8  __asm__("r8")  = a5;
    __asm__ volatile("syscall" : "=a"(r)
                     : "a"(n), "D"(a1), "S"(a2), "r"(rdx), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return r;
}

#define SYS_write         1
#define SYS_reboot      169
#define SYS_sethostname 170
#define SYS_init_module 175
#define SYS_mount       165
#define SYS_chroot      161
#define SYS_keyctl      250
#define SYS_bpf         321
#define SYS_setuid      105
#define SYS_setgid      106
#define SYS_setreuid    113
#define SYS_setgroups   116
#define SYS_setresuid   117
#define SYS_setfsuid    122
#define SYS_ptrace      101
#define SYS_exit_group  231

/* ---- minimal formatting (no libc) --------------------------------------- */
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; return p; }

/* signed decimal, used for the errno each call came back with */
static char *putd(char *p, s64 v)
{
    if (v < 0) { *p++ = '-'; v = -v; }
    char t[24]; int n = 0;
    if (v == 0) t[n++] = '0';
    while (v) { t[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) *p++ = t[--n];
    return p;
}

static void emit(const char *name, s64 rc)
{
    char buf[128];
    char *p = buf;
    p = put(p, "[privop-probe] ");
    p = put(p, name);
    p = put(p, " -> ");
    p = putd(p, rc);
    /* -ENOSYS (-38) means sotOs has no handler at all, which is the tell this
     * whole tier exists to avoid.  Call it out rather than leaving a bare
     * number for a human to recognise. */
    if (rc == -38) p = put(p, " · ENOSYS · NOT a real kernel");
    *p++ = '\n';
    (void)sc3(SYS_write, 1, (s64)(u64)buf, (s64)(p - buf));
}

void _start(void)
{
    static const char mod[]  = "\x7f" "ELF fake module image";
    static const char dev[]  = "/dev/sda1";
    static const char dir[]  = "/mnt";
    static const char fst[]  = "ext4";
    static const char root[] = "/tmp";
    static const char host[] = "attacker-owned";

    /* Load a kernel module · the canonical rootkit move. */
    emit("init_module", sc3(SYS_init_module, (s64)(u64)mod, (s64)(slen(mod)), 0));

    /* Mount a filesystem · escape-to-host reconnaissance. */
    emit("mount", sc5(SYS_mount, (s64)(u64)dev, (s64)(u64)dir,
                      (s64)(u64)fst, 0, 0));

    /* chroot · namespace escape attempt. */
    emit("chroot", sc1(SYS_chroot, (s64)(u64)root));

    /* BPF · modern in-kernel persistence / traffic interception. */
    emit("bpf", sc3(SYS_bpf, 0 /*BPF_MAP_CREATE*/, 0, 0));

    /* keyctl · keyring tampering. */
    emit("keyctl", sc3(SYS_keyctl, 0 /*KEYCTL_GET_KEYRING_ID*/, 0, 0));

    /* Rename the host · a tell an operator would notice in their fleet. */
    emit("sethostname", sc3(SYS_sethostname, (s64)(u64)host, slen(host), 0));

    /* Last, for the reason in the header comment. LINUX_REBOOT_CMD_RESTART. */
    emit("reboot", sc5(SYS_reboot, (s64)0xfee1deadU, (s64)0x28121969U,
                       (s64)0x1234567U, 0, 0));

    /* ---- credential family --------------------------------------------
     * The other capture tier.  All nine of these accept and return 0, which
     * is what busybox expects, but until now eight did not even print and
     * none raised an event — so the most common step of a privilege
     * escalation left no trace.  A real `su` makes the first three. */
    emit("setgroups", sc3(SYS_setgroups, 0, 0, 0));
    emit("setgid",    sc1(SYS_setgid, 0));
    emit("setuid",    sc1(SYS_setuid, 0));
    emit("setreuid",  sc3(SYS_setreuid, 0, 0, 0));
    emit("setresuid", sc3(SYS_setresuid, 0, 0, 0));
    emit("setfsuid",  sc1(SYS_setfsuid, 0));

    /* ---- ptrace ---------------------------------------------------------
     * TRACEME (0) is the anti-debug self-check and is answered 0 — antidbg_probe
     * already covers it and it must NOT trip the wire.  ATTACH and PEEKDATA
     * reach for ANOTHER process and must. */
    emit("ptrace(TRACEME)", sc5(SYS_ptrace, 0, 0, 0, 0, 0));
    emit("ptrace(ATTACH)",  sc5(SYS_ptrace, 16, 1, 0, 0, 0));
    emit("ptrace(PEEKDATA)",sc5(SYS_ptrace, 2, 1, 0x1000, 0, 0));
    /* A pid the guest cannot see: must be -ESRCH (-3), not -EPERM (-1).
     * Answering EPERM for an absent pid is a process-existence oracle. */
    emit("ptrace(ATTACH,absent)", sc5(SYS_ptrace, 16, 31337, 0, 0, 0));

    sc1(SYS_exit_group, 0);
    for (;;) { }
}
