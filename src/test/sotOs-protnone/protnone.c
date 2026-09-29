/* sotOs · PROT_NONE symmetry fixture.
 *
 * Asks for PROT_NONE by BOTH routes and reads the page each time:
 *
 *   A · mmap(PROT_NONE)
 *   B · mmap(READ|WRITE) then mprotect(PROT_NONE)
 *
 * On Linux both reads are fatal. In sotOs they used to differ -- mmap installed
 * the page with seL4_CanRead, so it stayed READABLE, while mprotect used
 * NoRights, which the kernel maps to VMKernelOnly and is genuinely inaccessible.
 * A guest measured that divergence in two lines, with no privilege and no
 * timing.
 *
 * WHY IT FORKS.  sotOs does not deliver SIGSEGV to a guest handler -- the fault
 * loop suspends the sotbox with exit code 139 -- so a process that touches the
 * page cannot report anything afterwards. Each read therefore happens in a
 * CHILD, and the parent reports the child's wait status. One fixture, both
 * halves, and the verdict printed by a process that is still alive to print it.
 *
 * WHY IT IS FREESTANDING.  -nostdlib and raw syscalls, so it builds with the
 * plain host gcc. The sibling fixture (sotOs-linux-mmap/mapfixed.c) needs a
 * musl-cross toolchain that this build environment does not have, and a gate
 * that cannot be rebuilt is a gate that quietly stops tracking the code.
 *
 * Build:  make -f Makefile.fixture
 */
typedef unsigned long ulong_;
typedef long          long_;

static inline long_ sc6(long_ n, long_ a, long_ b, long_ c,
                        long_ d, long_ e, long_ f)
{
    long_ r;
    register long_ r10 __asm__("r10") = d;
    register long_ r8  __asm__("r8")  = e;
    register long_ r9  __asm__("r9")  = f;
    __asm__ volatile ("syscall"
                      : "=a"(r)
                      : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                      : "rcx", "r11", "memory");
    return r;
}
#define SYS_write   1
#define SYS_mmap    9
#define SYS_mprotect 10
#define SYS_clone  56
#define SYS_fork   57
#define SYS_exit   60
#define SYS_wait4  61

#define PROT_NONE  0
#define PROT_READ  1
#define PROT_WRITE 2
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20

static void emit(const char *s)
{
    long_ n = 0;
    while (s[n]) ++n;
    (void)sc6(SYS_write, 1, (long_)s, n, 0, 0, 0);
}

static void emit_dec(long_ v)
{
    char b[24];
    int i = (int)sizeof b;
    int neg = 0;
    if (v < 0) { neg = 1; v = -v; }
    b[--i] = '\0';
    if (v == 0) b[--i] = '0';
    while (v > 0) { b[--i] = (char)('0' + (v % 10)); v /= 10; }
    if (neg) b[--i] = '-';
    emit(&b[i]);
}

/* Read one byte from `p` in a CHILD and return the child's raw wait status.
 * `tag` names which probe survived, so a surviving read is attributable.
 * Returns -1 if the fork itself failed.
 *
 * If `own` is non-zero the child maps its OWN page first and ignores `p`. That
 * is the discriminator between two very different faults, and the first version
 * of this fixture could not tell them apart: reading in a child tests the page
 * AFTER fork copied it, and src/orch/fork.c copies every region into the child
 * with seL4_ReadWrite unconditionally (copy_region / copy_page_res), without
 * consulting the parent's per-page rights. So a surviving read might mean mmap
 * never protected the page -- or that it did and fork handed the child a
 * writable copy. Probe C maps inside the child, where no fork copy is involved,
 * and answers that. */
static long_ read_in_child(volatile unsigned char *p, const char *tag, int own)
{
    long_ pid = sc6(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (pid < 0) return -1;
    if (pid == 0) {
        if (own) {
            long_ r = sc6(SYS_mmap, 0, 4096, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (r < 0 && r > -4096) {
                emit("[protnone] FAIL child-mmap rc="); emit_dec(r); emit("\n");
                (void)sc6(SYS_exit, 2, 0, 0, 0, 0, 0);
                for (;;) { }
            }
            emit("[protnone] "); emit(tag); emit("-child-mapped\n");
            p = (volatile unsigned char *)r;
        }
        /* The measured instant.  If PROT_NONE means what it says, the process
         * does not survive this line and the exit below never runs. */
        unsigned char v = *p;
        emit("[protnone] CHILD-SURVIVED "); emit(tag); emit(" v=");
        emit_dec((long_)v);
        emit("\n");
        (void)sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
        for (;;) { }
    }
    long_ status = 0;
    (void)sc6(SYS_wait4, pid, (long_)&status, 0, 0, 0, 0);
    return status;
}

void _start(void)
{
    emit("[protnone] start\n");

    /* A · mmap(PROT_NONE) */
    long_ ra = sc6(SYS_mmap, 0, 4096, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ra < 0 && ra > -4096) {
        emit("[protnone] FAIL mmap-none rc="); emit_dec(ra); emit("\n");
        (void)sc6(SYS_exit, 1, 0, 0, 0, 0, 0);
    }
    emit("[protnone] A-mapped\n");
    long_ sa = read_in_child((volatile unsigned char *)ra, "A", 0);

    /* B · mmap(READ|WRITE) + mprotect(PROT_NONE) · the route that was already
     * correct, kept as the control so "fixing" the divergence by loosening
     * mprotect cannot pass. */
    long_ rb = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rb < 0 && rb > -4096) {
        emit("[protnone] FAIL mmap-rw rc="); emit_dec(rb); emit("\n");
        (void)sc6(SYS_exit, 1, 0, 0, 0, 0, 0);
    }
    /* Deliberately NOT written before mprotect: without PCID the kernel's
     * page-structure invalidation does not flush this vaddr, and a stale TLB
     * entry from an earlier touch could let the read through and make the
     * control flaky. */
    long_ mp = sc6(SYS_mprotect, rb, 4096, PROT_NONE, 0, 0, 0);
    if (mp != 0) {
        emit("[protnone] FAIL mprotect rc="); emit_dec(mp); emit("\n");
        (void)sc6(SYS_exit, 1, 0, 0, 0, 0, 0);
    }
    emit("[protnone] B-mapped\n");
    long_ sb = read_in_child((volatile unsigned char *)rb, "B", 0);

    /* C · the DISCRIMINATOR.  The child maps its own PROT_NONE page, so no fork
     * copy sits between the mapping and the read.
     *
     * A and B both read a page that fork COPIED, and src/orch/fork.c reserves
     * the child's regions with seL4_ReadWrite unconditionally -- it never looks
     * at the parent's per-page rights. So "the child survived" is ambiguous: it
     * could mean mmap never protected the page, or that it did and fork handed
     * over a writable copy. Without C the fixture reports a failure without
     * saying which of two very different faults it found. */
    long_ sc = read_in_child(0, "C", 1);

    /* The three raw wait statuses side by side.  The gate compares them to each
     * other rather than to a constant: what is asserted is that one question
     * gets one answer, not that sotOs picks any particular code for a fault. */
    emit("[protnone] A-status="); emit_dec(sa);
    emit(" B-status=");           emit_dec(sb);
    emit(" C-status=");           emit_dec(sc);
    emit("\n");
    if (sa == sb) emit("[protnone] SYMMETRIC\n");
    else          emit("[protnone] ASYMMETRIC\n");
    /* Named separately because it localises the fault: if C dies and A/B do
     * not, the mapping is right and FORK is losing the protection. */
    if (sc == sa) emit("[protnone] FORK-PRESERVES\n");
    else          emit("[protnone] FORK-LOSES-PROTECTION\n");
    emit("[protnone] done\n");
    (void)sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
    for (;;) { }
}
