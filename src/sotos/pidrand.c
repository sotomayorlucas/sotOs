/*
 * sotOs · pidrand · deterministic display-pid generator (C2 #10).
 *
 * Stateless SplitMix64 finalizer over (fixed_seed + synthetic_pid), folded to a
 * plausible non-zero pid range.  No shared mutable state → reproducible across
 * boots and independent of call order.  Crucially, it never reads the global
 * arc4random stream, so the entropy-seeded ASLR draws are completely unchanged.
 */
#include <sotos/pidrand.h>

/* Ventana de pids plausible · el ancho es casi primo para repartir el fold. */
#define SOTOS_PID_LO 1000u
#define SOTOS_PID_SPAN 59000u   /* -> rango [1000, 60000) · nunca 0 */

uint32_t sotos_pid_display_keyed(uint64_t seed, uint32_t synthetic_pid)
{
    uint64_t z = seed + (uint64_t)synthetic_pid;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    return SOTOS_PID_LO + (uint32_t)(z % SOTOS_PID_SPAN);  /* >= 1000 -> nunca 0 */
}
