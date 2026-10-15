#ifndef LUCAS_CLOCK_H
#define LUCAS_CLOCK_H
#include <stdint.h>

/* Boot epoch: 2026-09-15 12:00:00 UTC.  Advanced from the 2026-06-15 anchor,
 * which was itself advanced from 2024-05-21: a stale clock is an anti-honeypot
 * tell, AND real TLS egress verifies server certs against notBefore — a
 * pre-cert clock fails every chain.
 *
 * THIS CONSTANT EXPIRES.  It has now been bumped twice for the same failure,
 * so state the mechanism instead of the date: a server rotates its cert, the
 * new notBefore lands after this epoch, and every verified-TLS path starts
 * failing with "certificate is not yet valid".  Measured on 2026-09-15 with
 * the previous value, 92 days stale: `egress-python` reached example.com,
 * received the real chain and rejected it, and `egress-pip` failed the same
 * way — which reads as "the network is down" and is not.
 *
 * A date literal cannot be right for long.  The durable fix is to source the
 * epoch at boot (RTC) or inject it at build time, keeping a fixed default so
 * the determinism gate still compares two identical builds.  Until then this
 * needs bumping whenever verified egress starts failing.
 *
 * Bumping is safe for tools/vdso-gate.sh: it asserts a FLOOR (>= a plausible
 * 2026 epoch), not equality. */
#define LUCAS_CLOCK_EPOCH_SEC 1789473600ULL

/* Pure: wall-clock = epoch_sec + (now_tsc - boot_tsc) / tsc_per_second.
 * Clamps to epoch when now_tsc < boot_tsc or tsc_per_second == 0. No globals. */
void lucas_clock_walltime(uint64_t boot_tsc, uint64_t tsc_per_second,
                          uint64_t epoch_sec, uint64_t now_tsc,
                          int64_t *out_sec, int64_t *out_nsec);

/* Capture boot_tsc + calibrate tsc_per_second once.  Call at boot. */
void lucas_clock_init(void);

/* ── CUANTO HACE QUE ARRANCO, SEGUN LA PERSONA ────────────────────────────
 *
 * Los hechos declarados traen `boot_time` y `wall_clock`, los invariantes
 * validan que el primero no sea posterior al segundo, y hasta ahora no los
 * proyectaba NADIE: la caja contestaba su encendido real.  `debian-app-01` se
 * declara dos dias arriba y decia «up 0 min, 0 users» — para un servidor de
 * produccion eso es un delator, y eran dos hechos validados que no llegaban a
 * ninguna capa.
 *
 * Lo que se proyecta es la DIFERENCIA (wall_clock - boot_time), no las dos
 * marcas absolutas.  Una duracion no vence; una marca absoluta si, y este
 * archivo ya tiene arriba la historia de una constante de fecha que hubo que
 * bumpear dos veces.  Ademas mover el reloj de pared al 2025 romperia toda
 * verificacion de certificados TLS, que es egress real y funciona.
 *
 * Devuelve 0 si no hay persona puesta, que es lo que habia antes. */
int64_t lucas_persona_uptime_offset(void);

/* Realtime (advancing wall clock) and monotonic (since boot) readers. */
void lucas_now_realtime(int64_t *sec, int64_t *nsec);
void lucas_now_monotonic(int64_t *sec, int64_t *nsec);
void lucas_clock_set_epoch(uint64_t epoch_sec);
uint64_t lucas_clock_epoch(void);

/* Compute the standard clocksource mult/shift for vDSO fast-path:
 *   ns = (cyc * mult) >> shift
 * Picks the LARGEST shift in [0,32] such that mult fits in uint32_t.
 * Pure arithmetic; no seL4 headers; safe to call from host unit tests. */
void lucas_clock_tsc_mult_shift(uint64_t tsc_per_second,
                                uint32_t *mult, uint32_t *shift);

/* Install an externally measured TSC rate (the seL4 kernel PIT calibration,
 * read from extra bootinfo by the root task).  Call BEFORE lucas_clock_init.
 * Ignored under a determinism seed, and rejected outside [0.5, 10] GHz. */
void lucas_clock_set_tsc_hz(uint64_t hz, const char *source);

/* Report the calibrated TSC rate and where it came from (for the boot line).
 * `source` points at a string literal with static lifetime. */
void lucas_clock_report(uint64_t *hz, const char **source);

/* Return the current clock globals used by lucas_now_realtime/monotonic.
 * Orch-side only; used by lucas_vvar_fill to snapshot params at boot. */
void lucas_clock_params(uint64_t *boot_tsc, uint64_t *tsc_per_second);

/* Raw current TSC (rdtsc).  Cheap (~tens of cycles, no VM-exit); used by the
 * orch to bound a busy-pump by a wall-clock deadline (vs a fixed spin count). */
uint64_t lucas_clock_now_tsc(void);

#endif
