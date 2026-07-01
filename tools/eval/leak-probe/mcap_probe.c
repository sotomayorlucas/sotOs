/* mcap_probe.c — sotOs munmap page-walk cap regression fixture · bug #4.
 *
 * Raw-syscall, -nostdlib · same build/print convention as leak_probe.c.  Runs in
 * its OWN sotbox (a pristine vspace) so the multi-GiB bulk unmap does not trip
 * over another fixture's churned bookkeeping.
 *
 * Build:
 *   gcc -O2 -no-pie -fno-pic -nostdlib -static -fno-stack-protector \
 *       -Wl,--build-id=none -o mcap_probe.bin mcap_probe.c && strip mcap_probe.bin
 *
 * ── #4 · munmap walked a guest-controlled length with no count cap ──────────
 *   mmap one anon RW page at 0x40000000 (the canonical mmap base), then
 *   munmap(0x40000000, 0x1c0000000).  The munmap range clamps to
 *   [0x40000000, LUCAS_SHM_POOL_BASE=0x200000000) ≈ 1.8M pages.  POST-fix the
 *   per-munmap page-walk is capped to start + LUCAS_MUNMAP_MAX_PAGES (65536), so
 *   the recycle finds the one mapped frame, reclaims it, and lucas prints (the
 *   EFFECTIVE end reveals the cap):
 *       [munmap] pid=N · reclaimed 1 frame(s) [0x40000000..0x50000000)
 *   PRE-fix the walk runs the whole clamped span (printed end 0x200000000) and
 *   the ~3.6M-lookup pass freezes the single-threaded orch.  The gate extracts
 *   that end: == 0x50000000 (capped) PASS, 0x200000000 FAIL.
 *
 * Serial markers:
 *   [mcap-probe] start
 *   [mcap-probe] mmap=0x<vaddr> munmap=<rc>
 *   [mcap-probe] DONE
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
#define SYS_munmap  11
#define SYS_exit    60

#define PROT_READ       0x1
#define PROT_WRITE      0x2
#define MAP_PRIVATE     0x2
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20

#define MUNMAP_BASE     0x40000000UL  /* == LUCAS_MMAP_BASE */
#define MUNMAP_LEN      0x1c0000000UL /* base..base+7GiB → clamps to SHM_POOL_BASE */

static int utoa(u64 v, char *p) {
    char t[24]; int n = 0;
    if (!v) { *p = '0'; return 1; }
    while (v) { t[n++] = (char)('0' + v % 10); v /= 10; }
    for (int i = 0; i < n; i++) p[i] = t[n - 1 - i];
    return n;
}
static char *put_s(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *put_u(char *p, u64 v)         { return p + utoa(v, p); }
static char *put_hex(char *p, u64 v) {
    char t[16]; int n = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { int d = (int)(v & 0xf); t[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
    for (int i = 0; i < n; i++) p[i] = t[n - 1 - i];
    return p + n;
}
static char *put_i(char *p, i64 v) {
    if (v < 0) { *p++ = '-'; return put_u(p, (u64)(-v)); }
    return put_u(p, (u64)v);
}
static void emit(const char *buf, char *end) {
    sys3(SYS_write, 1, (i64)buf, (i64)(end - buf));
}

static char line[96];

void _start(void) {
    char *p;

    p = put_s(line, "[mcap-probe] start\n");
    emit(line, p);

    /* One anon RW page at the canonical mmap base so the capped recycle has a
     * frame to reclaim → lucas prints the `[munmap] ... reclaimed ...` line. */
    i64 m = sys6(SYS_mmap, (i64)MUNMAP_BASE, 4096, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    i64 u = sys6(SYS_munmap, (i64)MUNMAP_BASE, (i64)MUNMAP_LEN, 0, 0, 0, 0);
    p = put_s(line, "[mcap-probe] mmap=0x");
    p = put_hex(p, (u64)m);
    p = put_s(p, " munmap=");
    p = put_i(p, u);
    p = put_s(p, "\n");
    emit(line, p);
    /* Reaching here proves the box survived + returned from the multi-GiB munmap
     * (pre-fix it returns too, but only after the ~3.6M-lookup orch freeze). */
    p = put_s(line, "[mcap-probe] DONE\n");
    emit(line, p);

    sys1(SYS_exit, 0);
    for (;;) { }
}
