#include "lucas/clock.h"
#include "../../persona/persona.h"  /* el arranque declarado */

void lucas_clock_walltime(uint64_t boot_tsc, uint64_t tsc_per_second,
                          uint64_t epoch_sec, uint64_t now_tsc,
                          int64_t *out_sec, int64_t *out_nsec) {
    if (tsc_per_second == 0 || now_tsc < boot_tsc) {
        *out_sec  = (int64_t)epoch_sec;
        *out_nsec = 0;
        return;
    }
    uint64_t delta = now_tsc - boot_tsc;
    uint64_t secs  = delta / tsc_per_second;
    uint64_t rem   = delta % tsc_per_second;
    *out_sec  = (int64_t)(epoch_sec + secs);
    *out_nsec = (int64_t)((rem * 1000000000ULL) / tsc_per_second);
}

static uint64_t g_boot_tsc = 0;

/* TSC rate.  This was a hardcoded 2500000000 for a long time, with a comment
 * arguing that "being a few % off real-time is not an anti-honeypot tell on its
 * own".  Two things were wrong with that.
 *
 * It was not a few percent.  Measured end-to-end -- a guest `sleep N` timed on
 * the host across four durations -- the fit was
 *
 *     real_elapsed = 0.836 * guest_requested + 0.199 s
 *
 * on a host whose TSC runs at 2.995 GHz.  A guest asking for eight seconds got
 * back in under seven.  Every duration inside the box was short by 16%, in the
 * same direction, forever: `time` on any command, a benchmark, a retry backoff,
 * a TCP RTO.  Nothing needs to compare against an outside clock to notice that
 * two operations whose real cost differs by 20% report the same number.
 *
 * And "a few percent off" was never measured -- it was assumed.  The rate was
 * unverifiable from inside: no boot line reported it, so being wrong looked
 * exactly like being right.  That is the part worth fixing beyond the number.
 *
 * The comment named CPUID 0x15/0x16 as the follow-up.  Worth recording that
 * this does NOT work on the machine this was found on: under Hyper-V (WSL2,
 * which is what QEMU runs inside here) both leaves return zeros, and a
 * calibration that trusted them would have installed 0 Hz -- which
 * lucas_clock_walltime treats as "clock stopped".  Hence the cascade, and hence
 * the source being logged rather than assumed. */
#define LUCAS_TSC_FALLBACK_HZ 2500000000ULL
static uint64_t g_tsc_per_second = LUCAS_TSC_FALLBACK_HZ;
static const char *g_tsc_source  = "fallback (uncalibrated)";
static int      g_tsc_pinned     = 0;   /* an authoritative source answered */

#ifdef SOTOS_DETERMINISM_SEED
/* LOGICAL TIME · every wall/monotonic value in the box derives from this one
 * function, so replacing the host TSC with a counter makes the whole clock
 * reproducible: two runs of the same seed read identical timestamps.
 *
 * It ADVANCES rather than freezing, by a step chosen so a read looks like a
 * millisecond passed.  A frozen clock is not a cheaper approximation of a
 * deterministic one -- code that polls for a deadline would spin forever, and
 * the run being replayed would not be the run that was recorded.
 *
 * Determinism holds because the number of reads is itself deterministic once
 * control flow is (see tools/determinism-gate.sh, which measures exactly that).
 * Anything reading the TSC *without* coming through here -- a guest executing
 * RDTSC directly through the vDSO fast path -- is outside this and stays
 * non-deterministic; trapping that needs CR4.TSD and is not done here. */
static uint64_t g_logical_tsc;
#define LUCAS_LOGICAL_TSC_STEP 2500000ULL   /* 1 ms at the assumed 2.5 GHz */
static inline uint64_t clock_rdtsc(void) {
    g_logical_tsc += LUCAS_LOGICAL_TSC_STEP;
    return g_logical_tsc;
}
#else
static inline uint64_t clock_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
#endif

void lucas_clock_tsc_mult_shift(uint64_t tsc_per_second,
                                uint32_t *mult, uint32_t *shift) {
    /* Pick the largest shift in [0,32] such that
     *   m = (1_000_000_000 << shift) / tsc_per_second
     * still fits in uint32_t.  The vDSO fast-path then computes
     *   ns = (cyc * mult) >> shift
     * with no division and < 1 ppm error for any reasonable TSC rate. */
    if (tsc_per_second == 0) { *mult = 0; *shift = 0; return; }
    uint32_t best_s = 0, best_m = 0;
    for (int s = 0; s <= 32; s++) {
        uint64_t m = (1000000000ULL << s) / tsc_per_second;
        if (m > (uint64_t)0xffffffffu) break;
        best_s = (uint32_t)s;
        best_m = (uint32_t)m;
    }
    *shift = best_s;
    *mult  = best_m;
}

#ifndef SOTOS_DETERMINISM_SEED
static inline void clock_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4]) {
    __asm__ volatile("cpuid"
                     : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                     : "a"(leaf), "c"(sub));
}

/* Sanity band.  Anything outside it is a misread leaf, not a CPU: rejecting it
 * and keeping the fallback is always better than installing a rate that makes
 * the clock stop (0) or race (garbage). */
#define LUCAS_TSC_MIN_HZ   500000000ULL      /* 0.5 GHz */
#define LUCAS_TSC_MAX_HZ 10000000000ULL      /* 10  GHz */

static int clock_tsc_plausible(uint64_t hz) {
    return hz >= LUCAS_TSC_MIN_HZ && hz <= LUCAS_TSC_MAX_HZ;
}

/* Ask the hardware, then the hypervisor, in decreasing order of authority.
 * Returns 0 and leaves the fallback in place if nothing answers credibly. */
static uint64_t clock_calibrate_tsc(const char **src) {
    uint32_t r[4];

    /* CPUID 0x15 · core crystal clock ratio.  Exact where it is populated:
     * TSC = crystal_hz * numerator / denominator. */
    clock_cpuid(0, 0, r);
    uint32_t max_leaf = r[0];
    if (max_leaf >= 0x15) {
        clock_cpuid(0x15, 0, r);
        uint32_t den = r[0], num = r[1], crystal = r[2];
        if (den && num && crystal) {
            uint64_t hz = (uint64_t)crystal * (uint64_t)num / (uint64_t)den;
            if (clock_tsc_plausible(hz)) { *src = "CPUID 0x15 crystal"; return hz; }
        }
    }

    /* CPUID 0x16 · base frequency in MHz.  Coarser (integer MHz, and it is the
     * BASE rate rather than the TSC rate) but on Intel parts the invariant TSC
     * ticks at the base rate, so it is within a few hundred ppm. */
    if (max_leaf >= 0x16) {
        clock_cpuid(0x16, 0, r);
        uint64_t mhz = r[0] & 0xffff;
        if (mhz) {
            uint64_t hz = mhz * 1000000ULL;
            if (clock_tsc_plausible(hz)) { *src = "CPUID 0x16 base MHz"; return hz; }
        }
    }

    /* Hypervisor leaf 0x40000010 · TSC kHz.  KVM and Hyper-V both publish it at
     * the same leaf with the same meaning, which is what makes this worth
     * trying: it is the only one that answered on the host where the 16% error
     * was found.  Gated on the hypervisor-present bit so a bare-metal boot does
     * not execute a reserved leaf. */
    clock_cpuid(1, 0, r);
    if (r[2] & (1u << 31)) {
        clock_cpuid(0x40000000, 0, r);
        if (r[0] >= 0x40000010) {
            clock_cpuid(0x40000010, 0, r);
            uint64_t hz = (uint64_t)r[0] * 1000ULL;
            if (clock_tsc_plausible(hz)) { *src = "hypervisor leaf 0x40000010"; return hz; }
        }
    }
    return 0;
}
#endif /* !SOTOS_DETERMINISM_SEED */

/* Install a rate measured by someone with better instruments than CPUID.
 *
 * The sotKernel kernel calibrates the TSC against the PIT at boot -- a real interval
 * against a real 1.193182 MHz reference -- and publishes the result in the extra
 * bootinfo (SOT_BOOTINFO_HEADER_X86_TSC_FREQ).  Only the root task can read
 * that, and this file must stay free of <sotapi/sotapi.h>: it is linked into host
 * unit tests, and dragging sotKernel headers into a file the tests need is exactly
 * what left eleven TLS 1.3 tests unrun for two releases.  So root reads the
 * chunk and calls in here.
 *
 * The band check is not paranoia about sotKernel.  It is that a rate of 0 makes
 * lucas_clock_walltime report a stopped clock, and this is the one function
 * that can install one. */
void lucas_clock_set_tsc_hz(uint64_t hz, const char *source)
{
#ifdef SOTOS_DETERMINISM_SEED
    /* Replay must not depend on which machine recorded it. */
    (void)hz; (void)source;
#else
    if (hz < 500000000ULL || hz > 10000000000ULL) return;
    g_tsc_per_second = hz;
    g_tsc_source     = source ? source : "external";
    g_tsc_pinned     = 1;
#endif
}

void lucas_clock_init(void) {
#ifndef SOTOS_DETERMINISM_SEED
    /* Under a determinism seed the TSC is a counter stepping by exactly
     * LUCAS_LOGICAL_TSC_STEP per read, defined as 1 ms at 2.5 GHz.  Calibrating
     * against the real CPU there would make replay depend on which machine
     * recorded it, which is the whole thing determinism exists to prevent. */
    if (!g_tsc_pinned) {
        const char *src = 0;
        uint64_t hz = clock_calibrate_tsc(&src);
        if (hz) { g_tsc_per_second = hz; g_tsc_source = src; }
    }
#endif
    /* Anchor the boot TSC AFTER the rate is settled. */
    g_boot_tsc = clock_rdtsc();
}

/* Report what the clock actually runs at.  The 16% error survived because
 * nothing printed the rate: an unverifiable number that is wrong is
 * indistinguishable from one that is right. */
void lucas_clock_report(uint64_t *hz, const char **source) {
    if (hz)     *hz     = g_tsc_per_second;
    if (source) *source = g_tsc_source;
}

void lucas_clock_params(uint64_t *boot_tsc, uint64_t *tsc_per_second) {
    *boot_tsc        = g_boot_tsc;
    *tsc_per_second  = g_tsc_per_second;
}

uint64_t lucas_clock_now_tsc(void) {
    return clock_rdtsc();
}

int64_t lucas_persona_uptime_offset(void) {
    const Persona *pa = persona_active();
    if (!pa) return 0;
    int64_t d = pa->wall_clock - pa->boot_time;
    return d > 0 ? d : 0;   /* el invariante ya lo valida; aqui no se confia */
}

/* La fecha de pared en el arranque.  Fija (LUCAS_CLOCK_EPOCH_SEC) para que los
 * gates sean reproducibles; con red real el stage pasa la hora del host
 * (fw_cfg opt/sotos/epoch), porque TLS valida certificados contra este reloj y
 * los de vida corta (Google, Let's Encrypt) emitidos despues de la fecha fija
 * daban «certificate is not yet valid»: curl a ifconfig.me salia con 60. */
static uint64_t g_epoch_override;
void lucas_clock_set_epoch(uint64_t epoch_sec) { g_epoch_override = epoch_sec; }
uint64_t lucas_clock_epoch(void) {
    return g_epoch_override ? g_epoch_override : LUCAS_CLOCK_EPOCH_SEC;
}

void lucas_now_realtime(int64_t *sec, int64_t *nsec) {
    lucas_clock_walltime(g_boot_tsc, g_tsc_per_second, lucas_clock_epoch(),
                         clock_rdtsc(), sec, nsec);
}

void lucas_now_monotonic(int64_t *sec, int64_t *nsec) {
    /* monotonic since boot = realtime - epoch */
    int64_t s, n;
    lucas_clock_walltime(g_boot_tsc, g_tsc_per_second, 0, clock_rdtsc(), &s, &n);
    *sec = s; *nsec = n;
}
