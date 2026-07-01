/* vspace_probe.c — sotOs orch window-overflow fixture · bug #6.
 *
 * Raw-syscall, -nostdlib · same build/print convention as leak_probe.c.
 * Maps REGIONS scattered MAP_FIXED anon pages, each at a distinct 2 MiB-aligned
 * vaddr, so each forces sel4utils to allocate a fresh bottom-level client-vspace
 * bookkeeping page in the orchestrator.  Once that sotbox's 2 MiB bookkeeping
 * window (one x86 PT · 512 leaf pages) fills, orch_parent_new_pages degrades to
 * the global-bump + orch_vka() fallback and logs:
 *   [orch] new_pages: slot=N bookkeeping window full · orch_vka fallback
 *
 * REGIONS scattered 2 MiB-spaced MAP_FIXED pages overflow slot 0's 512-leaf
 * (2 MiB) bookkeeping window by a MODEST margin (~50 fallback frames/box · the
 * span needs ~1.4 bookkeeping leaves per region).  The margin is kept small ON
 * PURPOSE: the orch_vka fallback frames are recorded in a single 512-entry pool
 * SHARED across ALL sotboxes, and the persistent boot boxes (canary shell, procd,
 * …) already consume most of it — so an aggressive box would exhaust the pool and
 * the fix would (by design) "degrade to the prior leak (untracked)", which leaks
 * even POST-fix.  A modest per-box overflow stays inside the free pool so the fix
 * fully reclaims it: PRE-fix those frames were neither arena-revoked nor
 * window-counted → a permanent per-overflow root-page leak (root_pages climbs);
 * POST-fix orch_vspace_window_release (box teardown) unmaps + frees every recorded
 * fallback frame and decrements g_root_pages_total → a churn of overflow→reap
 * boxes keeps root_pages flat.
 *
 * Spawned in a loop by the operator command `vspace-churn`; the per-spawn
 * `[stats] ... root_pages=N` heartbeat lets tools/orch-vspace-leak-gate.sh
 * measure the slope across the churn (flat == fixed).
 *
 * Build:
 *   gcc -O2 -no-pie -fno-pic -nostdlib -static -fno-stack-protector \
 *       -Wl,--build-id=none -o vspace_probe.bin vspace_probe.c && strip vspace_probe.bin
 *
 * Serial markers:
 *   [vspace-probe] start regions=<N>
 *   [vspace-probe] done ok=<N> fail=<M>
 */

typedef unsigned long u64;
typedef long          i64;

static i64 sys1(i64 n, i64 a) {
    i64 r;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a)
                         : "rcx", "r11", "memory");
    return r;
}
static i64 sys3(i64 n, i64 a, i64 b, i64 c) {
    i64 r;
    __asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                         : "rcx", "r11", "memory");
    return r;
}
static i64 sys6(i64 n, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6) {
    i64 r;
    register i64 r10 __asm__("r10") = a4;
    register i64 r8  __asm__("r8")  = a5;
    register i64 r9  __asm__("r9")  = a6;
    __asm__ __volatile__("syscall"
                         : "=a"(r)
                         : "a"(n), "D"(a1), "S"(a2), "d"(a3),
                           "r"(r10), "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
    return r;
}

#define SYS_write   1
#define SYS_mmap    9
#define SYS_exit    60

#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define MAP_PRIVATE     0x2
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20

#define REGIONS   400u            /* overflows the 512-leaf window by a MODEST ~50 */
#define VBASE     0x40000000UL    /* LUCAS_MMAP_BASE */
#define VSTEP     0x200000UL      /* 2 MiB · a fresh bottom-level bookkeeping page each */

static int utoa(u64 v, char *p) {
    char t[24]; int n = 0;
    if (!v) { *p = '0'; return 1; }
    while (v) { t[n++] = (char)('0' + v % 10); v /= 10; }
    for (int i = 0; i < n; i++) p[i] = t[n - 1 - i];
    return n;
}
static char *put_s(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *put_u(char *p, u64 v)         { return p + utoa(v, p); }
static void emit(const char *buf, char *end) {
    sys3(SYS_write, 1, (i64)buf, (i64)(end - buf));
}

static char line[96];

void _start(void) {
    char *p;

    p = put_s(line, "[vspace-probe] start regions=");
    p = put_u(p, REGIONS);
    p = put_s(p, "\n");
    emit(line, p);

    u64 ok = 0, fail = 0;
    for (unsigned i = 0; i < REGIONS; i++) {
        u64 va = VBASE + (u64)i * VSTEP;
        i64 r = sys6(SYS_mmap, (i64)va, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r == (i64)va) ok++;
        else fail++;
    }

    p = put_s(line, "[vspace-probe] done ok=");
    p = put_u(p, ok);
    p = put_s(p, " fail=");
    p = put_u(p, fail);
    p = put_s(p, "\n");
    emit(line, p);

    sys1(SYS_exit, 0);
    for (;;) { }
}
