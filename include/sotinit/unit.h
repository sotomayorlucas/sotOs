/* sotOs · sotinit · unit registry types.
 *
 * A unit is the systemd-style abstraction the operator activates and the
 * launcher tracks.  PR 1 declares the data layout only · subsequent PRs
 * wire in:
 *   - PR 2 · INI -> unit_t parser and SHM-backed registry array
 *   - PR 3 · launcher (procd OP_SPAWN client) + procd_slot back-link
 *   - PR 4 · After= dependency graph + topological sort
 *   - PR 6 · restart policy + EV_PROC_EXITED drainer
 *
 * Sizing rationale (UNIT_*_MAX):
 *   NAME_MAX=64  · systemd-style "name.service" leaves head-room for our
 *                  longest expected unit names (e.g. "lucas-orch.service").
 *   DESC_MAX=128 · one-line Description= matches typical .service files.
 *   EXEC_MAX=256 · ExecStart= line · enough for argv split + paths.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §4.1.
 */
#ifndef SOTINIT_UNIT_H
#define SOTINIT_UNIT_H

#include <stdint.h>

#define SOTINIT_MAX_UNITS 64
#define SOTINIT_NAME_MAX  64
#define SOTINIT_DESC_MAX  128
#define SOTINIT_EXEC_MAX  256

typedef enum {
    UNIT_KIND_SERVICE = 1,
    UNIT_KIND_TIMER   = 2,
    UNIT_KIND_TARGET  = 3,
} unit_kind_t;

typedef enum {
    UNIT_STATE_LOADED   = 1,
    UNIT_STATE_ACTIVE   = 2,
    UNIT_STATE_FAILED   = 3,
    UNIT_STATE_DISABLED = 4,
} unit_state_t;

typedef struct {
    uint32_t      index;
    unit_kind_t   kind;
    unit_state_t  state;
    char          name[SOTINIT_NAME_MAX];
    char          description[SOTINIT_DESC_MAX];
    char          exec_start[SOTINIT_EXEC_MAX];
    char          on_calendar[64];
    char          timer_unit[64];
    uint32_t      procd_slot;
    uint32_t      restart_policy;
    uint64_t      next_fire_tsc;
    uint64_t      last_fire_tsc;
} unit_t;

/* Plan budget · 700 B is an upper bound.  Char-array fields are 8-aligned
 * which keeps the layout dense; if a future PR grows the trailing 8-byte
 * scalars beyond 4, raise this in lockstep with the actual layout.  See
 * PR 1 self-review note for the live sizeof at PR-land time. */
_Static_assert(sizeof(unit_t) <= 700, "unit_t too large");

/* ── unit registry (PR 2) ─────────────────────────────────────────────────
 *
 * Backing store + lookup API · bounded by SOTINIT_MAX_UNITS.  Today the
 * table lives in sotinit's .bss; a later PR moves it into a 64 KiB SHM
 * region shared read-only with sotcron (spec §4.5).  Call sites depend
 * only on these prototypes so the storage swap is invisible.
 */
unit_t  *sotinit_unit_alloc(void);
unit_t  *sotinit_unit_by_index(uint32_t idx);
unit_t  *sotinit_unit_by_name(const char *name);
unit_t  *sotinit_unit_by_procd_slot(uint32_t slot);
uint32_t sotinit_unit_count(void);
unit_t  *sotinit_unit_table(void);

/* Scan + parse the bundled `/etc/systemd/system/*.{service,timer,target}`
 * candidates · returns the number of units successfully loaded, or a
 * negative value if the source directory is unreachable.  Prints the
 * "[sotinit] N unit files found" + "[sotinit] loaded N units" banners
 * that the smoke gates assert against.
 */
int sotinit_scan_units(const char *dir);

#endif
