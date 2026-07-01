/* leak_probe.c — sotOs resource-leak regression fixture · bug #3.
 *
 * Raw-syscall, -nostdlib (no libc) · modeled byte-for-byte on the build/print
 * convention of tools/eval/t5-syscall/ubench.c & fastpath_probe.c.  It issues
 * the directory-fd MAP_PRIVATE mmap trigger the busybox/bbsh canary shell cannot
 * express, so the documented stub tools/mmap-leak-gate.sh could not drive it
 * headless.  (Bug #4 — the munmap page-walk cap — has its OWN fixture,
 * mcap_probe.c, because #3 and #4 both work the 0x40000000 region and must run
 * in SEPARATE sotboxes to avoid corrupting each other's vspace bookkeeping.)
 *
 * Build (raw freestanding · same flags as fastpath_probe.bin):
 *   gcc -O2 -no-pie -fno-pic -nostdlib -static -fno-stack-protector \
 *       -Wl,--build-id=none -o leak_probe.bin leak_probe.c && strip leak_probe.bin
 *
 * ── #3 · file-backed seed-error cslot leak (handlers_mem.c · seed_fail) ──────
 *   fd = open("/", O_RDONLY);            // a DIRECTORY fd (VFS fd, read -> EISDIR)
 *   loop ITERS times: mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
 *   Each call reserves+allocates one frame, the op_read of the directory fails,
 *   and the handler jumps to seed_fail.  PRE-fix seed_fail leaked the frame's
 *   CSLOT (and its reservation) every call → the sotbox's cslot high-watermark
 *   climbs ~1/call.  POST-fix seed_fail unmaps the frame (vka reclaims the cslot
 *   to the arena's cslot free-list) + frees the reservation, so the watermark
 *   stays at the box's tiny steady state.
 *
 *   The leak is read off the box-TEARDOWN revoke diagnostic, which reports the
 *   cslot high-watermark:
 *       [arena] revoke ut=… · reclaimed (+swept K cslots) · … retyped=U …
 *   POST-fix K is small (~the box's setup footprint, a few hundred) for ANY
 *   ITERS; PRE-fix K ≈ ITERS + that footprint.  tools/mmap-leak-gate.sh asserts
 *   the leak_probe box (the one with the highest `retyped`) swept few cslots.
 *
 *   ITERS is deliberately BELOW the arena untyped-exhaustion point: the arena's
 *   utspace_free is a no-op (untyped is reclaimed only by the wholesale revoke),
 *   so EVERY seed_fail consumes one untyped frame regardless of the cslot fix.
 *   Looping to the ~8147-frame ceiling (32 MiB / 4 KiB) would abort the orch on
 *   untyped exhaustion in BOTH the pre- and post-fix trees (masking the cslot
 *   signal), so ITERS=3000 keeps the run well clear of that and lets the box
 *   reap cleanly so its revoke line is emitted.
 *
 * Serial markers (the gate greps these):
 *   [leak-probe] start
 *   [leak-probe] #3 fd=<fd> iters=<N>
 *   [leak-probe] #3 done iters=<N> neg=<N> firstrc=<rc> changed=<N>
 *   [leak-probe] DONE
 * The leak signal is in the orch's own lines: the per-call seed_fail line
 * ([mmap] file-backed · op_read failed …) and the box-teardown [arena] revoke.
 */

typedef unsigned long u64;
typedef long          i64;

/* ── raw syscall stubs (x86_64 · syscall instruction) ───────────────────── */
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
/* mmap needs up to 6 args · r10/r8/r9 carry args 4/5/6. */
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
#define SYS_open    2
#define SYS_mmap    9
#define SYS_exit    60

#define O_RDONLY        0
#define PROT_READ       0x1
#define MAP_PRIVATE     0x2

#define ITERS           3000          /* clear of the ~8147-frame untyped-exhaustion abort */

static int utoa(u64 v, char *p) {
    char t[24]; int n = 0;
    if (!v) { *p = '0'; return 1; }
    while (v) { t[n++] = (char)('0' + v % 10); v /= 10; }
    for (int i = 0; i < n; i++) p[i] = t[n - 1 - i];
    return n;
}
static char *put_s(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *put_u(char *p, u64 v)         { return p + utoa(v, p); }
static char *put_i(char *p, i64 v) {
    if (v < 0) { *p++ = '-'; return put_u(p, (u64)(-v)); }
    return put_u(p, (u64)v);
}
static void emit(const char *buf, char *end) {
    sys3(SYS_write, 1, (i64)buf, (i64)(end - buf));
}

static char line[160];

void _start(void) {
    char *p;

    p = put_s(line, "[leak-probe] start\n");
    emit(line, p);

    /* ── #3 · directory-fd seed-error leak ───────────────────────────────── */
    i64 fd = sys3(SYS_open, (i64)"/", O_RDONLY, 0);
    p = put_s(line, "[leak-probe] #3 fd=");
    p = put_i(p, fd);
    p = put_s(p, " iters=");
    p = put_u(p, ITERS);
    p = put_s(p, "\n");
    emit(line, p);

    i64 neg = 0;          /* calls that returned a negative errno (expected: all) */
    i64 firstrc = 0;      /* the errno of the very first mmap (the EISDIR family) */
    i64 changed = 0;      /* calls whose rc DIFFERS from firstrc (sanity · 0)     */
    if (fd >= 0) {
        for (int i = 0; i < ITERS; i++) {
            /* NULL addr → a fresh climbing vaddr each call → reserve+alloc+seed:
             * the op_read of the directory fd fails → seed_fail (the reclaim under
             * test fires on every iteration). */
            i64 r = sys6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            if (r < 0) neg++;
            if (i == 0) firstrc = r;
            else if (r != firstrc) changed++;
        }
    }
    p = put_s(line, "[leak-probe] #3 done iters=");
    p = put_u(p, ITERS);
    p = put_s(p, " neg=");
    p = put_i(p, neg);
    p = put_s(p, " firstrc=");
    p = put_i(p, firstrc);
    p = put_s(p, " changed=");
    p = put_i(p, changed);
    p = put_s(p, "\n");
    emit(line, p);

    p = put_s(line, "[leak-probe] DONE\n");
    emit(line, p);

    sys1(SYS_exit, 0);
    for (;;) { }
}
