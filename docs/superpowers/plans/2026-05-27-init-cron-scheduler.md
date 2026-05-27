# Init + Cron Scheduler (Stage 7 · β) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `sotinit` + `sotcron` (two Path D Path D ELFs) and a lucas shell hook so sotOs has the real systemd-style infrastructure (services + timers + rc-file hooks) that γ (Stage 7 fake-persistence demo) will lie about.

**Architecture:** `sotinit` reads `/etc/systemd/system/*.{service,target}` at boot · topo-sorts by `After=` · spawns each service via procd OP_SPAWN. `sotcron` reads `*.timer` files · TSC-polls every 1s · dispatches `.service` activations to sotinit via IPC. Lucas's `execve` handler detects shell binaries and rewrites argv to source `/etc/bashrc` + `/root/.bashrc`. Unit files live in sotfs · α's WAL replay carries them across simreboot. β adds no new WAL record kinds.

**Tech Stack:** C11 · seL4 + sel4utils · libsel4 · muslc · vka · CMake + Ninja · just · QEMU smoke harness.

**Spec:** `docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md` (commit `fba93f0`).

---

## Risks

1. **PR 3 (sotinit service launcher)** · sotinit needs procd OP_SPAWN capability in its CSpace · root mint plumbing required (similar to how orch / sentinel get procd EP via argv). Mitigation: PR 1's root spawn already mints sotinit's listen EP · PR 3 adds the procd EP mint side-by-side.

2. **PR 7 (sotcron TSC calibration)** · yields-based calibration (`for(50000) seL4_Yield()`) is fragile under varying QEMU load. Mitigation: PR 7 logs the calibrated value · if it's > 10× off from expected (e.g., 24 GHz vs 2.4 GHz), fall back to a hard-coded `g_tsc_per_second = 2400000000ull` for KVM hosts. Document this in code.

3. **PR 8 (cron-fire smoke gate)** · sotcron's first scheduled fire happens after `OnUnitActiveSec=30s` from boot · smoke harness needs ≥ 60s budget to observe the fire. Mitigation: bump smoke-procd.sh timeout to 90s (was already bumped to 120s in α's PR 8 · still good).

4. **PR 10 (lucas shell hook)** · modifies the `execve` syscall path · busybox interactive demos can regress if argv overwrite is wrong. Mitigation: PR 10 includes a manual gate `inject-script /shell-hook-test` that runs `/bin/sh` and verifies `[BASHRC-MARKER]` appears in output. PR 10 also keeps `is_shell_binary()` whitelist explicit so non-shell binaries are untouched.

5. **Root allocman budget** · β adds 2 new Path D children (sotinit + sotcron) · plus 2 new test ELFs. Root's allocman pool must accommodate. Mitigation: monitor `[root] sotinit spawned` and `[root] sotcron spawned` log lines · if either fails, bump untyped budget in `easy-settings.cmake` (already at 2 GiB).

---

## File Structure

### New files

| Path | Responsibility | Approx LOC |
|---|---|---|
| `include/sotinit/proto.h` | Wire protocol · 6 SOTINIT_OP_* + request/reply structs | 100 |
| `include/sotinit/unit.h` | `unit_t`, enum kinds + states, MAX constants | 80 |
| `include/sotinit/ini.h` | INI parser API (`parse_ini_line`, `parse_unit_buffer`) | 60 |
| `include/sotcron/proto.h` | Wire protocol · 2 SOTCRON_OP_* + request/reply | 70 |
| `include/sotcron/timer.h` | `timer_view_t`, calendar_spec_t | 60 |
| `src/sotinit/CMakeLists.txt` | Build target | 30 |
| `src/sotinit/main.c` | IPC dispatcher loop · listen EP handler | 200 |
| `src/sotinit/ini_parser.c` | INI parser (bounded, no malloc) | 180 |
| `src/sotinit/unit_registry.c` | SHM region + unit_t table + accessors | 130 |
| `src/sotinit/scan.c` | `/etc/systemd/system/` directory scan + file load | 150 |
| `src/sotinit/launcher.c` | `activate_service` · procd OP_SPAWN client | 200 |
| `src/sotinit/topo_sort.c` | Kahn's algorithm + cycle detection | 100 |
| `src/sotinit/restart.c` | Restart policy · child-death NTF drainer | 130 |
| `src/sotinit/queries.c` | LIST / STATUS / START / STOP op handlers | 150 |
| `src/sotcron/CMakeLists.txt` | Build target | 30 |
| `src/sotcron/main.c` | TSC poll loop + dispatch | 180 |
| `src/sotcron/tsc.c` | TSC calibration + helpers | 80 |
| `src/sotcron/calendar.c` | `OnCalendar` + `OnUnitActiveSec` parsers + next-fire computation | 200 |
| `src/sotcron/queries.c` | LIST / FIRE_NOW op handlers | 100 |
| `src/test/sotOs-sotinit-unit/main.c` + CMakeLists | Unit tests · INI, topo, restart | 300 |
| `src/test/sotOs-sotcron-unit/main.c` + CMakeLists | Unit tests · calendar, OnUnitActiveSec | 200 |
| `src/sotinit/demo-units/*.service/*.timer/*.target` | Bundled demo units for boot smoke | 50 |
| `docs/bench/sotinit-boot-overhead-baseline.md` | Perf baselines | 40 |
| `docs/bench/sotcron-tick-overhead-baseline.md` | Perf baselines | 40 |

### Modified files

| Path | Change |
|---|---|
| `src/CMakeLists.txt` | `add_subdirectory(sotinit)` + `add_subdirectory(sotcron)` |
| `src/root/main.c` | Path D Phase 1 + Phase 2 for sotinit + sotcron (after orch + α replay) |
| `src/root/CMakeLists.txt` | Add `sotOs-sotinit`, `sotOs-sotcron`, `sotOs-sotinit-unit`, `sotOs-sotcron-unit` to CHILD_BINS |
| `src/lucas/handlers_proc.c` | Add `is_shell_binary` + `lucas_shellhook_inject` + call from `lucas_sys_execve` |
| `src/lucas/shellhook.c` (new) | `lucas_argv_overwrite` helper + rc-file detection | 120 |
| `src/sotshell/main.c` | Add `systemctl`, `cron` commands · dispatch to sotinit/sotcron EPs |
| `include/sotguard/event.h` | Add 10 new event kinds (0x90-0x94, 0xA0-0xA1, 0xB0-0xB2) |
| `src/orch/main.c` | Drain new event kinds + emit to sentinel-log audit ring |
| `scripts/smoke-procd.sh` | Add SOTINIT·*, SOTCRON·*, SHELLHOOK·* gates |
| `docs/HORIZON.md` | Stage 7 β done · move γ to "next" |

---

## Conventions for every task

- **Branches:** Stack PRs in order. PR 1 from main · PR N from PR (N-1)'s branch. After all 11 land, consolidate via super-PR to main (mirror procd / persistence pattern).
- **Build:** `just build` (CMake + Ninja · idempotent).
- **Smoke gate:** `just smoke` (33/47 L1-L8 baseline MUST hold). `bash scripts/smoke-procd.sh` (existing 49+ gates green · new β gates added per-PR).
- **Demo regression gate:** `agent_deception.py` reaches 6 stages (β does NOT change demo · γ extends it).
- **C11:** No malloc in sotOs code. Bounded arrays.
- **Commits:** Conventional Commits with `Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>` trailer.
- **Naming:** `sotinit_*` and `sotcron_*` prefixes consistent across files.

---

## Task 1 · sotinit ELF scaffold + INI parser library (PR 1)

**Outcome:** `sotOs-sotinit` ELF builds, bundled into CPIO, spawned by root via Path D, prints `[sotinit] alive · ep=N`. INI parser library compiles standalone with sample fixture.

**Files:**
- Create: `include/sotinit/ini.h`, `include/sotinit/proto.h`, `include/sotinit/unit.h`
- Create: `src/sotinit/CMakeLists.txt`, `src/sotinit/main.c`, `src/sotinit/ini_parser.c`
- Modify: `src/CMakeLists.txt`, `src/root/CMakeLists.txt`, `src/root/main.c`

- [ ] **Step 1.1 · Create `include/sotinit/proto.h`**

  ```c
  /* sotOs · sotinit · wire protocol · ABI v1. */
  #ifndef SOTINIT_PROTO_H
  #define SOTINIT_PROTO_H

  #include <stdint.h>

  typedef enum {
      SOTINIT_OP_BOOT     = 0x01,  /* root triggers boot-time activation */
      SOTINIT_OP_LIST     = 0x02,  /* operator query · returns unit summary */
      SOTINIT_OP_STATUS   = 0x03,  /* operator query · one unit detail */
      SOTINIT_OP_ACTIVATE = 0x04,  /* sotcron dispatch · fire a service */
      SOTINIT_OP_START    = 0x05,  /* operator-initiated activation */
      SOTINIT_OP_STOP     = 0x06,  /* operator-initiated teardown */
  } sotinit_op_t;

  typedef struct {
      uint32_t op;
      uint32_t arg32;     /* unit index for ACTIVATE/STATUS/START/STOP */
      char     name[64];  /* unit name for STATUS/START/STOP */
  } sotinit_request_t;

  typedef struct {
      int32_t  result;
      uint32_t state;     /* unit_state_t */
      uint32_t procd_slot;
  } sotinit_reply_t;

  #endif
  ```

- [ ] **Step 1.2 · Create `include/sotinit/unit.h`**

  ```c
  /* sotOs · sotinit · unit registry types. */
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

  _Static_assert(sizeof(unit_t) <= 700, "unit_t too large");

  #endif
  ```

- [ ] **Step 1.3 · Create `include/sotinit/ini.h`**

  ```c
  /* sotOs · sotinit · INI-style parser (bounded, no malloc). */
  #ifndef SOTINIT_INI_H
  #define SOTINIT_INI_H

  #include <stdint.h>
  #include <stddef.h>

  /* Section types for systemd-style units. */
  typedef enum {
      INI_SECTION_NONE    = 0,
      INI_SECTION_UNIT    = 1,
      INI_SECTION_SERVICE = 2,
      INI_SECTION_TIMER   = 3,
      INI_SECTION_INSTALL = 4,
  } ini_section_t;

  /* Callback signature: invoked once per (section, key, value) tuple. */
  typedef int (*ini_kv_cb)(ini_section_t section,
                           const char *key, const char *value,
                           void *userdata);

  /* Parse a NUL-terminated buffer · returns # of KVs processed.
   * Returns negative on error. */
  int sotinit_ini_parse(const char *buf, size_t len,
                        ini_kv_cb cb, void *userdata);

  #endif
  ```

- [ ] **Step 1.4 · Implement `src/sotinit/ini_parser.c`**

  ```c
  /* sotOs · sotinit · INI parser · bounded, no malloc.
   * Supports systemd-style [Section] / Key=Value.
   * Comments: '#' and ';' line-leading.
   */
  #include <string.h>
  #include <sotinit/ini.h>

  static int line_starts_with(const char *line, char c) {
      while (*line == ' ' || *line == '\t') line++;
      return *line == c;
  }

  static ini_section_t section_from_name(const char *name) {
      if (strcmp(name, "Unit")    == 0) return INI_SECTION_UNIT;
      if (strcmp(name, "Service") == 0) return INI_SECTION_SERVICE;
      if (strcmp(name, "Timer")   == 0) return INI_SECTION_TIMER;
      if (strcmp(name, "Install") == 0) return INI_SECTION_INSTALL;
      return INI_SECTION_NONE;
  }

  static char *trim(char *s) {
      while (*s == ' ' || *s == '\t') s++;
      char *end = s + strlen(s);
      while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                          end[-1] == '\n' || end[-1] == '\r'))
          end--;
      *end = 0;
      return s;
  }

  int sotinit_ini_parse(const char *buf, size_t len,
                        ini_kv_cb cb, void *userdata) {
      char line[256];
      size_t i = 0, lineno = 0;
      int kv_count = 0;
      ini_section_t current = INI_SECTION_NONE;

      while (i < len) {
          /* Copy one line into 'line' (bounded). */
          size_t j = 0;
          while (i < len && buf[i] != '\n' && j < sizeof(line) - 1) {
              line[j++] = buf[i++];
          }
          line[j] = 0;
          if (i < len && buf[i] == '\n') i++;
          lineno++;

          char *trimmed = trim(line);

          /* Skip blanks and comments. */
          if (*trimmed == 0 || *trimmed == '#' || *trimmed == ';') continue;

          /* Section header? */
          if (*trimmed == '[') {
              char *close = strchr(trimmed, ']');
              if (close) {
                  *close = 0;
                  current = section_from_name(trimmed + 1);
              }
              continue;
          }

          /* Key=Value? */
          char *eq = strchr(trimmed, '=');
          if (!eq) continue;
          *eq = 0;
          char *key   = trim(trimmed);
          char *value = trim(eq + 1);

          if (cb(current, key, value, userdata) == 0) {
              kv_count++;
          }
      }
      return kv_count;
  }
  ```

- [ ] **Step 1.5 · Create `src/sotinit/main.c` (banner-only for PR 1)**

  ```c
  /* sotOs · sotinit · Path D process · service launcher (scaffold).
   *
   * argv[0] = "sotOs-sotinit"
   * argv[1] = listen EP slot (sotinit listens for operator queries + sotcron dispatch)
   *
   * PR 1 of 11 · scaffold only. Banner + idle yield. Subsequent PRs add
   * INI parsing, registry, service launcher, queries.
   *
   * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md
   */

  #include <stdio.h>
  #include <stdlib.h>
  #include <sel4/sel4.h>

  int main(int argc, char *argv[]) {
      seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
      printf("[sotinit] alive · ep=%lu\n", (unsigned long)listen_ep);
      while (1) seL4_Yield();
      return 0;
  }
  ```

- [ ] **Step 1.6 · Create `src/sotinit/CMakeLists.txt`**

  ```cmake
  set(SOTINIT_LIB_SOURCES
      ini_parser.c)

  add_library(sotos-sotinit-lib STATIC ${SOTINIT_LIB_SOURCES})
  target_include_directories(sotos-sotinit-lib PUBLIC
      ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(sotos-sotinit-lib sel4 muslc sel4_autoconf)

  add_executable(sotOs-sotinit main.c)
  target_include_directories(sotOs-sotinit PRIVATE
      ${CMAKE_SOURCE_DIR}/include)
  target_link_libraries(sotOs-sotinit
      sotos-sotinit-lib
      sotos-string
      sel4 muslc sel4muslcsys sel4debug utils)
  ```

- [ ] **Step 1.7 · Add to top-level CMake**

  In `src/CMakeLists.txt`, add after `add_subdirectory(procd)`:

  ```cmake
  add_subdirectory(sotinit)
  ```

- [ ] **Step 1.8 · Bundle into CPIO**

  In `src/root/CMakeLists.txt`, append `"$<TARGET_FILE:sotOs-sotinit>"` to `CHILD_BINS` and `sotOs-sotinit` to `MakeCPIO ... DEPENDS`.

- [ ] **Step 1.9 · Path D spawn in root**

  In `src/root/main.c`, after orch's Path D Phase 2 (and after α's WAL replay completes), add sotinit Phase 1 + Phase 2 mirroring the procd spawn pattern. Read existing procd Phase 1/2 blocks in root/main.c first. Insert ~80 LOC.

- [ ] **Step 1.10 · Smoke check + build + verify**

  Add to `scripts/smoke-procd.sh`:
  ```bash
  "SOTINIT·alive:\\[sotinit\\] alive · ep="
  ```

  Run:
  ```bash
  just build 2>&1 | tail -5
  just smoke 2>&1 | tail -3
  bash scripts/smoke-procd.sh
  ```

  Expected: 33/47 baseline · `SOTINIT·alive` PASS.

- [ ] **Step 1.11 · Commit + PR**

  ```bash
  git checkout -b initcron/pr-1-sotinit-scaffold
  git add include/sotinit/ src/sotinit/ src/CMakeLists.txt src/root/main.c src/root/CMakeLists.txt scripts/smoke-procd.sh
  git commit -m "$(cat <<'EOF'
  feat(sotinit): PR 1 · scaffold ELF + INI parser library

  Path D process spawned by root after α WAL replay phase. Banner +
  idle yield in PR 1 · subsequent PRs add unit parsing, service
  launcher, queries.

  - include/sotinit/proto.h: 6 SOTINIT_OP_* + req/reply types
  - include/sotinit/unit.h: unit_t (≤700 B) + kind/state enums
  - include/sotinit/ini.h: bounded INI parser API (callback-driven)
  - src/sotinit/ini_parser.c: ~150 LOC · no malloc · whitespace
    trimming · comment skipping · [Section] / Key=Value
  - Root spawns sotinit as Path D sibling · 64 KiB cnode

  Spec §3, §4.4.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --base main --title "feat(sotinit): PR 1 · scaffold ELF + INI parser library"
  ```

---

## Task 2 · Unit file parser + registry SHM + directory rescan (PR 2)

**Outcome:** sotinit scans `/etc/systemd/system/`, parses every `.service` / `.timer` / `.target` file using the PR 1 INI library, populates a 64-entry SHM unit registry. Bundled demo units land in sotfs. sotinit prints `[sotinit] N unit files found` at boot.

**Files:**
- Create: `src/sotinit/unit_registry.c` · SHM region + accessors
- Create: `src/sotinit/scan.c` · directory scan + per-file parse
- Create: `src/sotinit/demo-units/multi-user.target`, `demo-noop.service` (sample data)
- Modify: `src/sotinit/main.c` · call into scan at startup
- Modify: `src/sotinit/CMakeLists.txt` · add new sources
- Modify: `scripts/build-python-stdlib-zip.sh` (or whatever bundles into sotfs.img) · plant demo units in sotfs

- [ ] **Step 2.1 · Implement `src/sotinit/unit_registry.c`**

  ```c
  /* sotOs · sotinit · unit registry · SHM-backed bounded table. */
  #include <string.h>
  #include <sotinit/unit.h>

  static unit_t g_units[SOTINIT_MAX_UNITS] __attribute__((aligned(4096)));
  static uint32_t g_unit_count = 0;

  unit_t *sotinit_unit_alloc(void) {
      if (g_unit_count >= SOTINIT_MAX_UNITS) return NULL;
      unit_t *u = &g_units[g_unit_count];
      memset(u, 0, sizeof(*u));
      u->index = g_unit_count;
      u->state = UNIT_STATE_LOADED;
      g_unit_count++;
      return u;
  }

  unit_t *sotinit_unit_by_index(uint32_t idx) {
      if (idx >= g_unit_count) return NULL;
      return &g_units[idx];
  }

  unit_t *sotinit_unit_by_name(const char *name) {
      for (uint32_t i = 0; i < g_unit_count; i++) {
          if (strcmp(g_units[i].name, name) == 0) return &g_units[i];
      }
      return NULL;
  }

  unit_t *sotinit_unit_by_procd_slot(uint32_t slot) {
      if (slot == 0) return NULL;
      for (uint32_t i = 0; i < g_unit_count; i++) {
          if (g_units[i].procd_slot == slot) return &g_units[i];
      }
      return NULL;
  }

  uint32_t sotinit_unit_count(void) { return g_unit_count; }

  unit_t *sotinit_unit_table(void) { return g_units; }
  ```

- [ ] **Step 2.2 · Implement `src/sotinit/scan.c`**

  ```c
  /* sotOs · sotinit · directory scan + per-file parse. */
  #include <stdio.h>
  #include <string.h>
  #include <sotinit/ini.h>
  #include <sotinit/unit.h>

  /* Forward declarations from sotfs. */
  extern int sotfs_list_dir(const char *path, char ***out_entries, uint32_t *out_count);
  extern int sotfs_read_file(const char *path, char *buf, size_t buflen);

  extern unit_t *sotinit_unit_alloc(void);

  typedef struct {
      unit_t *u;
      ini_section_t saw_section;
  } parse_ctx_t;

  static int kv_callback(ini_section_t section,
                          const char *key, const char *value,
                          void *userdata) {
      parse_ctx_t *ctx = (parse_ctx_t *)userdata;
      unit_t *u = ctx->u;

      if (section == INI_SECTION_UNIT) {
          if (strcmp(key, "Description") == 0) {
              strncpy(u->description, value, SOTINIT_DESC_MAX - 1);
          }
          /* After= deferred to PR 4 · topo sort */
      } else if (section == INI_SECTION_SERVICE) {
          if (strcmp(key, "ExecStart") == 0) {
              strncpy(u->exec_start, value, SOTINIT_EXEC_MAX - 1);
          } else if (strcmp(key, "Restart") == 0) {
              if      (strcmp(value, "no")         == 0) u->restart_policy = 0;
              else if (strcmp(value, "on-failure") == 0) u->restart_policy = 1;
              else if (strcmp(value, "always")     == 0) u->restart_policy = 2;
          } else if (strcmp(key, "Type") == 0) {
              if (strcmp(value, "simple") != 0) {
                  printf("[sotinit] %s · WARNING · unsupported Type=%s\n",
                         u->name, value);
              }
          }
      } else if (section == INI_SECTION_TIMER) {
          if (strcmp(key, "OnCalendar") == 0) {
              strncpy(u->on_calendar, value, sizeof(u->on_calendar) - 1);
          } else if (strcmp(key, "OnUnitActiveSec") == 0) {
              /* stored same field for simplicity · sotcron decides which */
              strncpy(u->on_calendar, value, sizeof(u->on_calendar) - 1);
          } else if (strcmp(key, "Unit") == 0) {
              strncpy(u->timer_unit, value, sizeof(u->timer_unit) - 1);
          }
      }
      return 0;
  }

  static unit_kind_t kind_from_filename(const char *name) {
      const char *dot = strrchr(name, '.');
      if (!dot) return 0;
      if (strcmp(dot, ".service") == 0) return UNIT_KIND_SERVICE;
      if (strcmp(dot, ".timer")   == 0) return UNIT_KIND_TIMER;
      if (strcmp(dot, ".target")  == 0) return UNIT_KIND_TARGET;
      return 0;
  }

  int sotinit_scan_units(const char *dir) {
      char **entries = NULL;
      uint32_t n = 0;
      int rc = sotfs_list_dir(dir, &entries, &n);
      if (rc < 0) {
          printf("[sotinit] scan %s · ENODIR (rc=%d)\n", dir, rc);
          return rc;
      }
      printf("[sotinit] %u unit files found in %s\n", n, dir);

      uint32_t loaded = 0;
      for (uint32_t i = 0; i < n; i++) {
          unit_kind_t kind = kind_from_filename(entries[i]);
          if (kind == 0) continue;

          unit_t *u = sotinit_unit_alloc();
          if (!u) {
              printf("[sotinit] %s · ERROR · registry full\n", entries[i]);
              break;
          }
          u->kind = kind;
          strncpy(u->name, entries[i], SOTINIT_NAME_MAX - 1);

          char path[256];
          snprintf(path, sizeof(path), "%s/%s", dir, entries[i]);

          char buf[4096];
          int sz = sotfs_read_file(path, buf, sizeof(buf));
          if (sz <= 0) {
              u->state = UNIT_STATE_FAILED;
              continue;
          }

          parse_ctx_t ctx = { .u = u };
          sotinit_ini_parse(buf, sz, kv_callback, &ctx);
          loaded++;
      }
      printf("[sotinit] loaded %u units\n", loaded);
      return (int)loaded;
  }
  ```

- [ ] **Step 2.3 · Update `src/sotinit/main.c`**

  ```c
  /* ... existing includes + main signature ... */

  extern int sotinit_scan_units(const char *dir);

  int main(int argc, char *argv[]) {
      seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
      printf("[sotinit] alive · ep=%lu\n", (unsigned long)listen_ep);

      /* PR 2: scan /etc/systemd/system/ for units. */
      sotinit_scan_units("/etc/systemd/system");

      while (1) seL4_Yield();
      return 0;
  }
  ```

- [ ] **Step 2.4 · Create bundled demo units**

  `src/sotinit/demo-units/multi-user.target`:
  ```ini
  [Unit]
  Description=Multi-user run level
  ```

  `src/sotinit/demo-units/demo-noop.service`:
  ```ini
  [Unit]
  Description=Beta-demo no-op service
  [Service]
  Type=simple
  ExecStart=/bin/true
  [Install]
  WantedBy=multi-user.target
  ```

  Plant these into sotfs.img during build. The packer script (probably `scripts/build-python-stdlib-zip.sh` or `scripts/sotfs-mkimage.sh` · grep to find) needs an additional step. If no script exists for this, add a small CMake `add_custom_command` that copies the demo units into the sotfs.img mount-pre-image.

- [ ] **Step 2.5 · Add unit_registry.c + scan.c to CMake**

  In `src/sotinit/CMakeLists.txt`, append `unit_registry.c` and `scan.c` to `SOTINIT_LIB_SOURCES`.

- [ ] **Step 2.6 · Smoke check + build + verify**

  Add to `scripts/smoke-procd.sh`:
  ```bash
  "SOTINIT·scan:\\[sotinit\\] [0-9]+ unit files found"
  "SOTINIT·loaded:\\[sotinit\\] loaded [0-9]+ units"
  ```

  Build + smoke + verify the new gates pass (`loaded ≥ 2` from bundled demos).

- [ ] **Step 2.7 · Commit + PR**

  Same pattern. Branch `initcron/pr-2-scan-registry` based on PR 1.


---

## Task 3 · sotinit service launcher · procd OP_SPAWN client (PR 3)

> **⚠️ Cap-mint plumbing.** Sotinit needs procd's listen EP in its CSpace · root must mint at PR 1 spawn time. PR 3 wires this.

**Outcome:** sotinit, post-scan, calls `sotinit_activate_service()` for each `UNIT_KIND_SERVICE` with `state == LOADED`. Each service spawns as a sotbox via procd OP_SPAWN. Operator sees `[sotinit] <name> started · slot=N`.

**Files:**
- Create: `src/sotinit/launcher.c`
- Modify: `src/sotinit/main.c` · call launcher after scan
- Modify: `src/root/main.c` · mint procd listen EP into sotinit's CSpace
- Modify: `src/sotinit/main.c` · accept argv[2] = procd_ep_slot

- [ ] **Step 3.1 · Root mints procd EP into sotinit**

  In `src/root/main.c`, in sotinit's Phase 2 spawn block, mint procd's listen EP:

  ```c
  /* Mint procd's listen EP into sotinit's CSpace · slot will be argv[2]. */
  seL4_CPtr procd_ep_in_sotinit = 0;
  if (procd_configured && sotinit_configured) {
      cspacepath_t pd_path;
      vka_cspace_make_path(&env.vka, procd_listen_ep_obj.cptr, &pd_path);
      procd_ep_in_sotinit = sel4utils_mint_cap_to_process(
          &sotinit_proc, pd_path, seL4_AllRights, 0 /* unbadged */);
      printf("[root] procd EP minted into sotinit · slot=%lu\n",
             (unsigned long)procd_ep_in_sotinit);
  }
  ```

  Pass to sotinit as argv[2]. Update `sotinit_argv_ptrs` to include this slot.

- [ ] **Step 3.2 · Implement `src/sotinit/launcher.c`**

  Mirror the procd OP_SPAWN client pattern from `src/orch/procd_client.c::orch_procd_spawn`. The wrapper packs the request into MRs (or scratch SHM if payload exceeds MR budget) and `seL4_Call`s the procd listen EP.

  Key responsibility: locate the binary in the CPIO archive (sotinit links the same `_cpio_archive` symbol orch does) + extract its offset+size + call procd OP_SPAWN.

  Pseudo (~150 LOC):

  ```c
  extern seL4_CPtr g_procd_listen_ep;  /* set from argv[2] in main */

  static int split_exec(char *line, char **argv, int max) {
      int n = 0;
      char *p = line;
      while (*p && n < max - 1) {
          while (*p == ' ' || *p == '\t') *p++ = 0;
          if (!*p) break;
          argv[n++] = p;
          while (*p && *p != ' ' && *p != '\t') p++;
      }
      argv[n] = NULL;
      return n;
  }

  int sotinit_activate_service(unit_t *u) {
      char exec_copy[SOTINIT_EXEC_MAX];
      strncpy(exec_copy, u->exec_start, sizeof(exec_copy) - 1);
      char *argv[8];
      int argc = split_exec(exec_copy, argv, 8);
      if (argc == 0) { u->state = UNIT_STATE_FAILED; return -1; }

      uint64_t elf_offset = 0;
      uint32_t elf_size   = 0;
      int rc = sotinit_resolve_cpio_binary(argv[0], &elf_offset, &elf_size);
      if (rc < 0) {
          u->state = UNIT_STATE_FAILED;
          printf("[sotinit] %s · binary not found: %s\n", u->name, argv[0]);
          return rc;
      }

      /* Pack request and seL4_Call procd. */
      uint32_t slot = 0, fake_pid = 0;
      rc = sotinit_procd_spawn(elf_offset, elf_size, argc,
                                (const char *const *)argv,
                                0 /* caller_slot · root spawn */,
                                /*tier=*/0, /*pledge=*/0ull,
                                &slot, &fake_pid);
      if (rc < 0) { u->state = UNIT_STATE_FAILED; return rc; }

      u->procd_slot = slot;
      u->state      = UNIT_STATE_ACTIVE;
      printf("[sotinit] %s started · slot=%u\n", u->name, slot);
      return 0;
  }
  ```

  `sotinit_resolve_cpio_binary` walks the CPIO archive (similar to how orch resolves elf paths · ~30 LOC) returning offset + size.

- [ ] **Step 3.3 · Wire post-scan activation in main.c**

  ```c
  /* In main(), after sotinit_scan_units: */
  uint32_t n = sotinit_unit_count();
  for (uint32_t i = 0; i < n; i++) {
      unit_t *u = sotinit_unit_by_index(i);
      if (u->kind == UNIT_KIND_SERVICE && u->state == UNIT_STATE_LOADED) {
          sotinit_activate_service(u);
      }
  }
  printf("[sotinit] %u services activated\n", sotinit_active_count());
  ```

- [ ] **Step 3.4 · Smoke gate**

  ```bash
  "SOTINIT·service-start:\\[sotinit\\] demo-noop.service started"
  ```

- [ ] **Step 3.5 · Build + smoke + commit**

  Verify the demo-noop.service spawns (procd's event ring should show `EV_PROC_BORN` for sotinit's child). 33/47 baseline preserved. PR title `feat(sotinit): PR 3 · service launcher via procd OP_SPAWN`.

---

## Task 4 · After= dependency resolution + topological sort (PR 4)

**Outcome:** sotinit resolves `[Unit].After=` directives. Activation order respects DAG. Cycle detection logs warning + falls back to definition order.

**Files:**
- Create: `src/sotinit/topo_sort.c`
- Modify: `src/sotinit/scan.c` · capture After= into per-unit deps array
- Modify: `include/sotinit/unit.h` · add `char after[3][SOTINIT_NAME_MAX]` field (bounded · max 3 deps)
- Modify: `src/sotinit/main.c` · call topo_sort before activation loop

- [ ] **Step 4.1 · Extend `unit_t` with after[] array**

  ```c
  #define SOTINIT_MAX_AFTER 3
  /* Inside unit_t: */
      char     after[SOTINIT_MAX_AFTER][SOTINIT_NAME_MAX];
      uint8_t  after_count;
  ```

  Update `_Static_assert` budget to `<= 900` (was 700).

- [ ] **Step 4.2 · Update scan callback for After=**

  In `src/sotinit/scan.c::kv_callback` UNIT section, handle `key=="After"`:

  ```c
  if (strcmp(key, "After") == 0) {
      /* whitespace-split value · store up to SOTINIT_MAX_AFTER. */
      char *p = (char *)value;
      while (*p && u->after_count < SOTINIT_MAX_AFTER) {
          while (*p == ' ' || *p == '\t') p++;
          if (!*p) break;
          char *start = p;
          while (*p && *p != ' ' && *p != '\t') p++;
          char saved = *p;
          *p = 0;
          strncpy(u->after[u->after_count++], start, SOTINIT_NAME_MAX - 1);
          *p = saved;
      }
  }
  ```

- [ ] **Step 4.3 · Implement Kahn's algorithm in `src/sotinit/topo_sort.c`**

  ```c
  /* sotOs · sotinit · Kahn's topological sort.
   * Bounded · max 64 units · max 3 After= per unit.
   * Returns ordered indices in out_order. Returns -ELOOP on cycle.
   */
  #include <stdint.h>
  #include <sotinit/unit.h>

  extern unit_t *sotinit_unit_table(void);
  extern uint32_t sotinit_unit_count(void);
  extern unit_t *sotinit_unit_by_name(const char *name);

  int sotinit_topo_sort(uint32_t *out_order, uint32_t *out_n) {
      uint32_t n = sotinit_unit_count();
      unit_t *units = sotinit_unit_table();

      uint8_t indeg[SOTINIT_MAX_UNITS] = {0};
      for (uint32_t i = 0; i < n; i++) {
          for (uint8_t k = 0; k < units[i].after_count; k++) {
              if (sotinit_unit_by_name(units[i].after[k]) != NULL) {
                  indeg[i]++;
              }
          }
      }

      uint32_t queue[SOTINIT_MAX_UNITS];
      uint32_t qhead = 0, qtail = 0;
      for (uint32_t i = 0; i < n; i++) {
          if (indeg[i] == 0) queue[qtail++] = i;
      }

      uint32_t out_count = 0;
      while (qhead < qtail) {
          uint32_t idx = queue[qhead++];
          out_order[out_count++] = idx;
          /* For each unit that has idx in its after[]: decrement. */
          for (uint32_t i = 0; i < n; i++) {
              for (uint8_t k = 0; k < units[i].after_count; k++) {
                  unit_t *dep = sotinit_unit_by_name(units[i].after[k]);
                  if (dep && dep->index == idx) {
                      indeg[i]--;
                      if (indeg[i] == 0) queue[qtail++] = i;
                  }
              }
          }
      }

      *out_n = out_count;
      if (out_count < n) {
          printf("[sotinit] CYCLE_DETECTED · %u units left out\n",
                 n - out_count);
          /* Append remaining in definition order. */
          for (uint32_t i = 0; i < n; i++) {
              int found = 0;
              for (uint32_t j = 0; j < out_count; j++) {
                  if (out_order[j] == i) { found = 1; break; }
              }
              if (!found) out_order[out_count++] = i;
          }
          *out_n = out_count;
          return -1;
      }
      return 0;
  }
  ```

- [ ] **Step 4.4 · Call topo_sort in main**

  ```c
  /* Replace the linear loop in main() with: */
  uint32_t order[SOTINIT_MAX_UNITS];
  uint32_t order_n = 0;
  int topo_rc = sotinit_topo_sort(order, &order_n);
  if (topo_rc < 0) {
      printf("[sotinit] activation order fell back · cycle\n");
  }
  for (uint32_t i = 0; i < order_n; i++) {
      unit_t *u = sotinit_unit_by_index(order[i]);
      if (u->kind == UNIT_KIND_SERVICE && u->state == UNIT_STATE_LOADED) {
          sotinit_activate_service(u);
      }
  }
  ```

- [ ] **Step 4.5 · Smoke + build + commit**

  Add a demo unit pair to test ordering:
  ```ini
  # demo-a.service
  [Service]
  ExecStart=/bin/true
  ```
  ```ini
  # demo-b.service
  [Unit]
  After=demo-a.service
  [Service]
  ExecStart=/bin/true
  ```

  Smoke gate: `SOTINIT·topo-order:\\[sotinit\\] demo-a.service started.*\\[sotinit\\] demo-b.service started` (a before b in serial output).

  PR title `feat(sotinit): PR 4 · After= topo sort with cycle detection`.

---

## Task 5 · sotinit listen EP + operator queries (PR 5)

**Outcome:** sotinit enters its main IPC loop · responds to `SOTINIT_OP_LIST`, `_STATUS`, `_START`, `_STOP`. sotShell command `systemctl <action> <unit>` dispatches to sotinit.

**Files:**
- Create: `src/sotinit/queries.c` · 4 op handlers
- Modify: `src/sotinit/main.c` · IPC dispatcher loop
- Modify: `src/sotshell/main.c` · register `systemctl` command + dispatch

- [ ] **Step 5.1 · Implement query handlers**

  Skeleton (~140 LOC):

  ```c
  sotinit_reply_t sotinit_handle_list(const sotinit_request_t *req) {
      /* Pack count into result · operator query iterates via STATUS. */
      sotinit_reply_t r = {0};
      r.result = (int32_t)sotinit_unit_count();
      return r;
  }

  sotinit_reply_t sotinit_handle_status(const sotinit_request_t *req) {
      sotinit_reply_t r = {0};
      unit_t *u = NULL;
      if (req->name[0]) u = sotinit_unit_by_name(req->name);
      else u = sotinit_unit_by_index(req->arg32);
      if (!u) { r.result = -3; return r; }
      r.result      = 0;
      r.state       = (uint32_t)u->state;
      r.procd_slot  = u->procd_slot;
      return r;
  }

  sotinit_reply_t sotinit_handle_start(const sotinit_request_t *req) {
      unit_t *u = sotinit_unit_by_name(req->name);
      if (!u) return (sotinit_reply_t){.result = -3};
      if (u->kind != UNIT_KIND_SERVICE) return (sotinit_reply_t){.result = -22};
      if (u->state == UNIT_STATE_ACTIVE) return (sotinit_reply_t){.result = 0};
      int rc = sotinit_activate_service(u);
      return (sotinit_reply_t){.result = rc, .state = (uint32_t)u->state,
                                 .procd_slot = u->procd_slot};
  }

  sotinit_reply_t sotinit_handle_stop(const sotinit_request_t *req) {
      unit_t *u = sotinit_unit_by_name(req->name);
      if (!u) return (sotinit_reply_t){.result = -3};
      if (u->procd_slot == 0) return (sotinit_reply_t){.result = 0};
      /* PR 5 scope: just mark DISABLED. PR 6 wires procd OP_TERMINATE. */
      u->state = UNIT_STATE_DISABLED;
      return (sotinit_reply_t){.result = 0, .state = UNIT_STATE_DISABLED};
  }
  ```

- [ ] **Step 5.2 · Main IPC loop**

  ```c
  /* After activation loop in main, enter listen loop: */
  while (1) {
      seL4_Word badge = 0;
      seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);
      seL4_Word op = seL4_GetMR(0);

      sotinit_request_t req = {0};
      req.op    = (uint32_t)op;
      req.arg32 = (uint32_t)seL4_GetMR(1);
      /* For name-based ops, name is packed in MR(2..) · ~7 MRs = 56 chars max */
      for (int i = 0; i < 8; i++)
          ((uint64_t *)req.name)[i] = seL4_GetMR(2 + i);

      sotinit_reply_t r = {0};
      switch (op) {
          case SOTINIT_OP_LIST:   r = sotinit_handle_list(&req); break;
          case SOTINIT_OP_STATUS: r = sotinit_handle_status(&req); break;
          case SOTINIT_OP_START:  r = sotinit_handle_start(&req); break;
          case SOTINIT_OP_STOP:   r = sotinit_handle_stop(&req); break;
          case SOTINIT_OP_ACTIVATE:  /* PR 8 wires this for sotcron */
              break;
          default:
              r.result = -38;
      }
      seL4_SetMR(0, (seL4_Word)r.result);
      seL4_SetMR(1, (seL4_Word)r.state);
      seL4_SetMR(2, (seL4_Word)r.procd_slot);
      seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 3));
  }
  ```

- [ ] **Step 5.3 · sotShell `systemctl` command**

  In `src/sotshell/main.c`, add `cmd_systemctl` and register in `run_command`. Mirror the `cmd_simreboot` pattern. Bus path: sotShell needs sotinit's listen EP cap · root mints it into sotShell at spawn time (small plumbing addition).

  ```c
  int cmd_systemctl(int argc, char **argv) {
      if (argc < 2) {
          printf("usage: systemctl <list|status|start|stop> [name]\n");
          return -1;
      }
      seL4_Word op;
      if      (strcmp(argv[1], "list")   == 0) op = SOTINIT_OP_LIST;
      else if (strcmp(argv[1], "status") == 0) op = SOTINIT_OP_STATUS;
      else if (strcmp(argv[1], "start")  == 0) op = SOTINIT_OP_START;
      else if (strcmp(argv[1], "stop")   == 0) op = SOTINIT_OP_STOP;
      else { printf("unknown action %s\n", argv[1]); return -1; }

      seL4_SetMR(0, op);
      seL4_SetMR(1, 0);
      if (argc > 2) {
          /* Pack name into MR(2..). */
          char name[64] = {0};
          strncpy(name, argv[2], 63);
          for (int i = 0; i < 8; i++)
              seL4_SetMR(2 + i, ((uint64_t *)name)[i]);
      }
      seL4_Call(g_sotinit_ep, seL4_MessageInfo_new(0, 0, 0, 10));
      int32_t result = (int32_t)seL4_GetMR(0);
      uint32_t state = (uint32_t)seL4_GetMR(1);
      uint32_t slot  = (uint32_t)seL4_GetMR(2);
      printf("[sotshell] result=%d state=%u slot=%u\n", result, state, slot);
      return result;
  }
  ```

- [ ] **Step 5.4 · Smoke + build + commit**

  Smoke gate (operator-driven, fires when sotshell scripted demo runs `systemctl list`):
  ```bash
  "SOTINIT·query-list:\\[sotshell\\] result="
  ```

  PR title `feat(sotinit,sotshell): PR 5 · IPC dispatcher + systemctl command`.


---

## Task 6 · sotinit restart policy + child-death NTF (PR 6)

**Outcome:** sotinit drains procd's event ring · on `EV_PROC_EXITED` of a service slot, applies restart policy (Restart=no/on-failure/always). Backoff 500ms between restarts. Audit events emitted.

**Files:**
- Create: `src/sotinit/restart.c`
- Modify: `src/sotinit/main.c` · main loop drains procd ring + listen EP in parallel

- [ ] **Step 6.1 · Subscribe sotinit to procd's event ring**

  procd already supports multiple readers via separate NTFs (PR 4 of procd plan). Root needs to mint a procd_event_ntf cap into sotinit's CSpace + map the procd SHM region RO.

  In `src/root/main.c`, after sotinit's Phase 2 spawn, copy the procd event NTF + SHM frame caps. Pass via argv[3] (NTF slot) + argv[4] (SHM base vaddr).

- [ ] **Step 6.2 · Implement `src/sotinit/restart.c`**

  ```c
  #include <stdio.h>
  #include <procd/events.h>
  #include <sotinit/unit.h>

  extern int sotinit_activate_service(unit_t *u);
  extern unit_t *sotinit_unit_by_procd_slot(uint32_t slot);
  extern void *g_procd_ring_base;

  static uint64_t g_procd_ring_tail = 0;
  static uint64_t g_last_restart_tsc[SOTINIT_MAX_UNITS] = {0};

  void sotinit_on_procd_event(const procd_event_t *ev) {
      if (ev->kind != PROCD_EV_PROC_EXITED) return;
      unit_t *u = sotinit_unit_by_procd_slot(ev->slot);
      if (!u) return;

      int32_t exit_code = (int32_t)ev->extra32;
      u->procd_slot = 0;

      switch (u->restart_policy) {
          case 0: /* no */
              u->state = UNIT_STATE_DISABLED;
              printf("[sotinit] %s exited (code=%d) · Restart=no\n",
                     u->name, exit_code);
              break;
          case 1: /* on-failure */
              if (exit_code != 0) {
                  printf("[sotinit] %s exited (code=%d) · restarting\n",
                         u->name, exit_code);
                  sotinit_activate_service(u);
              } else {
                  u->state = UNIT_STATE_DISABLED;
              }
              break;
          case 2: /* always */
              printf("[sotinit] %s exited (code=%d) · Restart=always\n",
                     u->name, exit_code);
              sotinit_activate_service(u);
              break;
      }
      /* Audit event emit · spec §9.1 SOTGUARD_KIND_SOTINIT_SERVICE_EXIT */
  }

  void sotinit_drain_procd_events(void) {
      extern uint32_t procd_event_drain(const procd_event_ring_t *r,
                                          uint64_t *tail, procd_event_t *out,
                                          uint32_t max_n, int *out_overflow);
      procd_event_ring_t *ring = (procd_event_ring_t *)g_procd_ring_base;
      if (!ring) return;
      procd_event_t buf[8];
      int overflow = 0;
      uint32_t n = procd_event_drain(ring, &g_procd_ring_tail, buf, 8, &overflow);
      for (uint32_t i = 0; i < n; i++) {
          sotinit_on_procd_event(&buf[i]);
      }
  }
  ```

- [ ] **Step 6.3 · Wire into main loop**

  The main listen loop needs to alternate between `seL4_Recv` (for client IPC) and ring drain. Use `seL4_Poll` on the procd_event_ntf:

  ```c
  while (1) {
      /* Drain procd events first (PR 4-of-α / PR 4-of-persistence pattern). */
      sotinit_drain_procd_events();

      /* Then block on Recv. */
      seL4_Word badge = 0;
      seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);
      /* ... existing dispatcher ... */
  }
  ```

  Or use polling on `seL4_Poll(g_procd_event_ntf, ...)` in a non-blocking branch. Match the pattern from orch's procd ring drain (`src/orch/main.c::orch_procd_drain`).

- [ ] **Step 6.4 · Smoke + commit**

  Test fixture: add a demo service that exits with code 1 immediately. Verify it restarts and the log shows the restart sequence.

  Smoke gate:
  ```bash
  "SOTINIT·restart-on-failure:\\[sotinit\\] .*exited.*restarting"
  ```

  PR title `feat(sotinit): PR 6 · restart policy + child-death NTF drainer`.

---

## Task 7 · sotcron ELF scaffold + TSC calibration + polling loop (PR 7)

> **⚠️ TSC calibration fragile.** Yields-based calibration ±15% drift. Fallback to hard-coded 2.4 GHz for KVM if calibrated value > 10× expected.

**Outcome:** `sotOs-sotcron` ELF builds + spawned by root + prints `[sotcron] alive · ep=N` + `[sotcron] tsc_per_second = N`. Main loop polls TSC at ~1 Hz with `seL4_Yield()`.

**Files:**
- Create: `include/sotcron/proto.h`, `include/sotcron/timer.h`
- Create: `src/sotcron/CMakeLists.txt`, `src/sotcron/main.c`, `src/sotcron/tsc.c`
- Modify: `src/CMakeLists.txt`, `src/root/CMakeLists.txt`, `src/root/main.c`

- [ ] **Step 7.1 · Create `include/sotcron/proto.h`**

  ```c
  #ifndef SOTCRON_PROTO_H
  #define SOTCRON_PROTO_H
  #include <stdint.h>
  typedef enum {
      SOTCRON_OP_LIST     = 0x01,
      SOTCRON_OP_FIRE_NOW = 0x02,
  } sotcron_op_t;
  typedef struct {
      uint32_t op;
      char     name[64];
  } sotcron_request_t;
  typedef struct {
      int32_t  result;
      uint32_t timer_count;
      uint64_t next_fire_tsc;
  } sotcron_reply_t;
  #endif
  ```

- [ ] **Step 7.2 · Create `src/sotcron/tsc.c`**

  ```c
  /* sotOs · sotcron · TSC helpers + calibration. */
  #include <stdint.h>
  #include <stdio.h>
  #include <sel4/sel4.h>

  uint64_t g_tsc_per_second = 0;

  uint64_t sotcron_tsc_now(void) {
      uint32_t lo, hi;
      __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
      return ((uint64_t)hi << 32) | lo;
  }

  void sotcron_tsc_calibrate(void) {
      uint64_t t0 = sotcron_tsc_now();
      for (int i = 0; i < 50000; i++) seL4_Yield();
      uint64_t t1 = sotcron_tsc_now();
      uint64_t calibrated = (t1 - t0) * 20;  /* 50ms × 20 = 1s */

      /* Sanity: KVM TSCs are typically 1-5 GHz. */
      if (calibrated < 100000000ull || calibrated > 50000000000ull) {
          printf("[sotcron] WARN · calibrated=%lu · falling back to 2.4 GHz\n",
                 (unsigned long)calibrated);
          calibrated = 2400000000ull;
      }
      g_tsc_per_second = calibrated;
      printf("[sotcron] tsc_per_second = %lu (calibrated)\n",
             (unsigned long)g_tsc_per_second);
  }
  ```

- [ ] **Step 7.3 · Create `src/sotcron/main.c` (scaffold)**

  ```c
  #include <stdio.h>
  #include <stdlib.h>
  #include <sel4/sel4.h>

  extern void sotcron_tsc_calibrate(void);
  extern uint64_t sotcron_tsc_now(void);
  extern uint64_t g_tsc_per_second;

  int main(int argc, char *argv[]) {
      seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
      printf("[sotcron] alive · ep=%lu\n", (unsigned long)listen_ep);

      sotcron_tsc_calibrate();

      uint64_t last_poll = sotcron_tsc_now();
      uint64_t poll_interval = g_tsc_per_second;
      printf("[sotcron] polling loop entering · interval=1s\n");

      while (1) {
          uint64_t now = sotcron_tsc_now();
          if (now - last_poll >= poll_interval) {
              /* PR 8: process_timers(now); */
              last_poll = now;
          }
          seL4_Yield();
      }
  }
  ```

- [ ] **Step 7.4 · CMakeLists.txt + top-level + root spawn**

  Mirror sotinit's CMakeLists. Add sotcron to top-level `add_subdirectory(sotcron)` after sotinit. Add to CHILD_BINS + MakeCPIO DEPENDS. Path D Phase 1+2 in root/main.c.

- [ ] **Step 7.5 · Smoke + build + commit**

  Smoke gates:
  ```bash
  "SOTCRON·alive:\\[sotcron\\] alive · ep="
  "SOTCRON·calibrated:\\[sotcron\\] tsc_per_second = [0-9]+"
  "SOTCRON·polling:\\[sotcron\\] polling loop entering"
  ```

  PR title `feat(sotcron): PR 7 · ELF scaffold + TSC calibration + polling loop`.

---

## Task 8 · OnCalendar + OnUnitActiveSec parsers + fire dispatch (PR 8)

> **⚠️ Smoke timeout budget.** 30s timer fire needs ≥ 60s QEMU window. Smoke-procd.sh already at 120s after α PR 8 · still good.

**Outcome:** sotcron reads `.timer` entries from sotinit's SHM (or its own rescan of `/etc/systemd/system/`). Parses `OnCalendar=` and `OnUnitActiveSec=`. Each poll iteration fires timers whose `next_fire_tsc <= now`. Fire = `seL4_Call(sotinit_ep, SOTINIT_OP_ACTIVATE)`.

**Files:**
- Create: `src/sotcron/calendar.c`
- Modify: `src/sotcron/main.c` · scan timers at boot + process_timers in poll loop
- Modify: `src/sotinit/queries.c` · handle SOTINIT_OP_ACTIVATE
- Modify: `src/root/main.c` · mint sotinit's listen EP into sotcron's CSpace + plant a `.timer` demo unit

- [ ] **Step 8.1 · Implement `src/sotcron/calendar.c`**

  ```c
  #include <stdint.h>
  #include <string.h>
  #include <stdio.h>

  extern uint64_t g_tsc_per_second;
  extern uint64_t g_boot_tsc;  /* set at sotcron init */

  typedef struct {
      int8_t hour;
      int8_t minute;
      int8_t second;
  } sotcron_calendar_spec_t;

  /* Parse "*-*-* HH:MM:SS" subset. */
  int sotcron_parse_on_calendar(const char *str, sotcron_calendar_spec_t *out) {
      if (strncmp(str, "*-*-* ", 6) != 0) return -1;
      const char *p = str + 6;
      int hh = -1, mm = -1, ss = -1;
      if (*p == '*') { hh = -1; p += 2; }
      else { hh = (p[0] - '0') * 10 + (p[1] - '0'); p += 3; }
      if (*p == '*') { mm = -1; p += 2; }
      else { mm = (p[0] - '0') * 10 + (p[1] - '0'); p += 3; }
      if (*p == '*') { ss = -1; }
      else { ss = (p[0] - '0') * 10 + (p[1] - '0'); }
      if (hh > 23 || mm > 59 || ss > 59) return -1;
      out->hour = (int8_t)hh; out->minute = (int8_t)mm; out->second = (int8_t)ss;
      return 0;
  }

  /* Parse "30s", "5min", "1h", "1d". */
  int sotcron_parse_on_unit_active_sec(const char *str, uint64_t *out_interval_tsc) {
      uint64_t n = 0;
      const char *p = str;
      while (*p >= '0' && *p <= '9') { n = n * 10 + (*p - '0'); p++; }
      if (p == str) return -1;
      uint64_t mult = 0;
      if      (strcmp(p, "s")   == 0) mult = 1;
      else if (strcmp(p, "min") == 0) mult = 60;
      else if (strcmp(p, "h")   == 0) mult = 3600;
      else if (strcmp(p, "d")   == 0) mult = 86400;
      else return -1;
      *out_interval_tsc = n * mult * g_tsc_per_second;
      return 0;
  }

  uint64_t sotcron_compute_next_calendar(const sotcron_calendar_spec_t *spec,
                                          uint64_t now_tsc) {
      uint64_t now_sec = (now_tsc - g_boot_tsc) / g_tsc_per_second;
      for (uint32_t delta = 1; delta < 86400; delta++) {
          uint64_t cand = now_sec + delta;
          uint32_t h = (cand / 3600) % 24;
          uint32_t m = (cand / 60) % 60;
          uint32_t s = cand % 60;
          if ((spec->hour < 0   || spec->hour   == (int8_t)h) &&
              (spec->minute < 0 || spec->minute == (int8_t)m) &&
              (spec->second < 0 || spec->second == (int8_t)s)) {
              return g_boot_tsc + cand * g_tsc_per_second;
          }
      }
      return now_tsc + 86400ULL * g_tsc_per_second;  /* fallback */
  }
  ```

- [ ] **Step 8.2 · sotcron reads timer files**

  Easiest: sotcron does its own `/etc/systemd/system/*.timer` scan at boot (mirror sotinit's scan logic). Each `.timer` becomes a `timer_view_t` in a local bounded array. Fields: name, target_unit_name, kind (CALENDAR / INTERVAL), spec, interval_tsc, next_fire_tsc.

  Alternative: sotcron reads sotinit's SHM unit_table read-only and filters `kind == UNIT_KIND_TIMER`. Plumbing-cheaper since the SHM read is already proven.

  **Recommendation**: sotcron does its own scan (decoupled from sotinit's lifecycle). ~100 LOC of code reused from sotinit's scan.c (consider factoring · or just duplicate; both 100 LOC files are fine for now).

- [ ] **Step 8.3 · process_timers in main loop**

  In sotcron's poll loop:

  ```c
  void sotcron_process_timers(uint64_t now_tsc) {
      for (uint32_t i = 0; i < g_timer_count; i++) {
          timer_view_t *t = &g_timers[i];
          if (t->next_fire_tsc > now_tsc) continue;

          /* Dispatch ACTIVATE for t->target_unit. */
          seL4_SetMR(0, SOTINIT_OP_ACTIVATE);
          /* Pack target_unit_name in MR(2..). */
          for (int j = 0; j < 8; j++)
              seL4_SetMR(2 + j, ((uint64_t *)t->target_unit_name)[j]);
          seL4_Call(g_sotinit_ep, seL4_MessageInfo_new(0, 0, 0, 10));
          int rc = (int)seL4_GetMR(0);

          if (rc == 0) {
              printf("[sotcron] fire %s · target=%s\n", t->name, t->target_unit_name);
          } else {
              printf("[sotcron] fire %s FAILED rc=%d\n", t->name, rc);
          }
          t->last_fire_tsc = now_tsc;

          if (t->kind == TIMER_CALENDAR) {
              t->next_fire_tsc = sotcron_compute_next_calendar(&t->spec, now_tsc);
          } else {
              t->next_fire_tsc = now_tsc + t->interval_tsc;
          }
      }
  }
  ```

- [ ] **Step 8.4 · sotinit handles `SOTINIT_OP_ACTIVATE`**

  Already a case-stub in PR 5. Wire it:

  ```c
  case SOTINIT_OP_ACTIVATE: {
      /* Read target_unit_name from MR(2..). */
      char name[64] = {0};
      for (int i = 0; i < 8; i++)
          ((uint64_t *)name)[i] = seL4_GetMR(2 + i);
      unit_t *u = sotinit_unit_by_name(name);
      if (!u || u->kind != UNIT_KIND_SERVICE) { r.result = -3; break; }
      r.result = sotinit_activate_service(u);
      r.state  = u->state;
      r.procd_slot = u->procd_slot;
      break;
  }
  ```

- [ ] **Step 8.5 · Bundled demo timer**

  `src/sotinit/demo-units/demo-tick.timer`:
  ```ini
  [Unit]
  Description=Beta-demo tick every 30s
  [Timer]
  OnUnitActiveSec=30s
  Unit=demo-noop.service
  [Install]
  WantedBy=timers.target
  ```

- [ ] **Step 8.6 · Smoke gate**

  ```bash
  "SOTCRON·fire:\\[sotcron\\] fire demo-tick.timer · target=demo-noop.service"
  ```

  Requires ≥ 60s QEMU window. Current smoke timeout (120s · post-α-PR-8) is sufficient.

- [ ] **Step 8.7 · Build + smoke + commit**

  PR title `feat(sotcron,sotinit): PR 8 · OnCalendar/OnUnitActiveSec parsers + fire dispatch`.


---

## Task 9 · sotcron operator queries (PR 9)

**Outcome:** sotShell command `cron <action>` queries sotcron. `cron list` shows all timers + next_fire times. `cron now <name>` operator-fires a timer immediately (demo shortcut).

**Files:**
- Create: `src/sotcron/queries.c` · 2 op handlers (LIST, FIRE_NOW)
- Modify: `src/sotcron/main.c` · IPC dispatcher loop
- Modify: `src/sotshell/main.c` · `cmd_cron`

- [ ] **Step 9.1 · sotcron query handlers**

  ```c
  sotcron_reply_t sotcron_handle_list(const sotcron_request_t *req) {
      sotcron_reply_t r = {0};
      r.result = (int32_t)g_timer_count;
      r.timer_count = g_timer_count;
      /* For per-timer detail · operator can iterate via separate queries · or
       * pack first timer's next_fire here for sampling.  Simplest: just return
       * count + first timer's next_fire. Operator uses sentinel-log to see
       * individual fires. */
      if (g_timer_count > 0) r.next_fire_tsc = g_timers[0].next_fire_tsc;
      return r;
  }

  sotcron_reply_t sotcron_handle_fire_now(const sotcron_request_t *req) {
      for (uint32_t i = 0; i < g_timer_count; i++) {
          if (strcmp(g_timers[i].name, req->name) == 0) {
              g_timers[i].next_fire_tsc = sotcron_tsc_now();  /* fire next iteration */
              return (sotcron_reply_t){.result = 0};
          }
      }
      return (sotcron_reply_t){.result = -3};
  }
  ```

- [ ] **Step 9.2 · sotcron main loop · interleave Recv + poll**

  ```c
  while (1) {
      uint64_t now = sotcron_tsc_now();
      if (now - last_poll >= poll_interval) {
          sotcron_process_timers(now);
          last_poll = now;
      }

      /* Non-blocking check for client IPC. */
      seL4_Word badge = 0;
      seL4_MessageInfo_t info;
      if (seL4_Poll(listen_ep, &info) > 0) {
          /* dispatch op */
          ...
          seL4_Reply(...);
      } else {
          seL4_Yield();
      }
  }
  ```

  (If `seL4_Poll` semantics differ from this sketch, use the existing pattern from `src/orch/main.c::orch_procd_drain` which already mixes Recv + ring drain.)

- [ ] **Step 9.3 · sotShell `cron` command**

  ```c
  int cmd_cron(int argc, char **argv) {
      if (argc < 2) { printf("usage: cron <list|now> [name]\n"); return -1; }
      seL4_Word op;
      if      (strcmp(argv[1], "list") == 0) op = SOTCRON_OP_LIST;
      else if (strcmp(argv[1], "now")  == 0) op = SOTCRON_OP_FIRE_NOW;
      else { printf("unknown\n"); return -1; }
      seL4_SetMR(0, op);
      if (argc > 2) {
          char name[64] = {0};
          strncpy(name, argv[2], 63);
          for (int i = 0; i < 8; i++) seL4_SetMR(1 + i, ((uint64_t *)name)[i]);
      }
      seL4_Call(g_sotcron_ep, seL4_MessageInfo_new(0, 0, 0, 9));
      int32_t result = (int32_t)seL4_GetMR(0);
      uint32_t count = (uint32_t)seL4_GetMR(1);
      uint64_t next_fire = seL4_GetMR(2);
      printf("[sotshell] cron result=%d · timer_count=%u · next_fire=%lu\n",
             result, count, (unsigned long)next_fire);
      return result;
  }
  ```

  Root mints sotcron's listen EP into sotShell at spawn time.

- [ ] **Step 9.4 · Smoke + commit**

  Operator-driven smoke gate:
  ```bash
  "SOTCRON·query-list:\\[sotshell\\] cron result=0"
  ```

  PR title `feat(sotcron,sotshell): PR 9 · operator queries (cron list / cron now)`.

---

## Task 10 · Lucas shell hook · `~/.bashrc` + `~/.profile` (PR 10)

> **⚠️ Execve path modification.** Regression risk for busybox interactive demos. Mandatory manual gate before push.

**Outcome:** Lucas's `execve` syscall handler detects shell-binary targets and rewrites argv to source rc files. Operator sees `[lucas] shellhook · injected source /root/.bashrc`. Shell output contains rc file content.

**Files:**
- Create: `src/lucas/shellhook.c`
- Modify: `src/lucas/handlers_proc.c::lucas_sys_execve`
- Create: `src/test/sotOs-shellhook-test/main.c` + CMakeLists (fixture)

- [ ] **Step 10.1 · Implement `src/lucas/shellhook.c`**

  ```c
  /* sotOs · lucas · shell hook · reads ~/.bashrc + /etc/bashrc on shell spawn.
   *
   * Mechanism: rewrite argv pre-control-transfer to `sh -c "source <rc>; exec <orig>"`.
   * busybox-static / bash / sh honor -c.
   */
  #include <string.h>
  #include <stdio.h>
  #include "state.h"
  #include "lucas/vfs.h"
  #include "lucas/copy.h"

  static int is_shell_binary(const char *path) {
      static const char *shells[] = {
          "/bin/sh", "/bin/bash", "/bin/busybox-static",
          "/usr/bin/sh", "/usr/bin/bash", NULL,
      };
      for (int i = 0; shells[i]; i++)
          if (strcmp(path, shells[i]) == 0) return 1;
      return 0;
  }

  int lucas_shellhook_should_apply(const char *path) {
      return is_shell_binary(path);
  }

  /* Builds the wrapper string and overwrites argv in the client vspace. */
  int lucas_shellhook_apply(lucas_state_t *st, const char *orig_path) {
      char wrapper[256];
      int rcs_seen = 0;
      char rc_section[160] = {0};

      /* Check /etc/bashrc first, then /root/.bashrc. */
      if (lucas_vfs_exists(st, "/etc/bashrc")) {
          strncat(rc_section, "source /etc/bashrc;", sizeof(rc_section) - strlen(rc_section) - 1);
          rcs_seen++;
      }
      if (lucas_vfs_exists(st, "/root/.bashrc")) {
          strncat(rc_section, "source /root/.bashrc;", sizeof(rc_section) - strlen(rc_section) - 1);
          rcs_seen++;
      }

      if (rcs_seen == 0) {
          printf("[lucas] shellhook · no rc files · skip\n");
          return 0;
      }

      snprintf(wrapper, sizeof(wrapper), "%s exec %s", rc_section, orig_path);

      int rc = lucas_argv_overwrite(st, "sh", "-c", wrapper, NULL);
      if (rc < 0) {
          printf("[lucas] shellhook · argv overwrite failed rc=%d\n", rc);
          return rc;
      }

      printf("[lucas] shellhook · injected %d rc files into execve of %s\n",
             rcs_seen, orig_path);
      /* Audit event emit · SOTGUARD_KIND_SHELLHOOK_FIRED · spec §9.1 */
      return 0;
  }
  ```

- [ ] **Step 10.2 · Implement `lucas_argv_overwrite` helper**

  Add to `src/lucas/shellhook.c` (or a new `src/lucas/argv_helper.c`):

  ```c
  /* Rewrites argv strings + pointer array in the client's vspace.
   * Variadic NULL-terminated string list. */
  int lucas_argv_overwrite(lucas_state_t *st, ...) {
      va_list ap;
      va_start(ap, st);

      /* Stage strings into a local buffer + count total bytes. */
      const char *args[8];
      int n = 0;
      size_t total = 0;
      const char *s;
      while ((s = va_arg(ap, const char *)) != NULL && n < 8) {
          args[n++] = s;
          total += strlen(s) + 1;
      }
      va_end(ap);

      /* Compute argv array size + pointer table size. */
      size_t ptrtab = (n + 1) * sizeof(uintptr_t);
      size_t needed = ptrtab + total;
      if (needed > 1024) {
          /* Bounded · don't overflow the argv region we allocated at execve. */
          return -7;
      }

      /* Write into client vspace · the argv region was pre-allocated by
       * lucas's execve setup at a known vaddr (st->argv_vaddr).
       * Write the pointer array first, then the strings. */
      uintptr_t *ptrs = (uintptr_t *)alloca(ptrtab);
      uintptr_t cursor = st->argv_vaddr + ptrtab;
      for (int i = 0; i < n; i++) {
          ptrs[i] = cursor;
          size_t len = strlen(args[i]) + 1;
          int rc = lucas_copy_to_client(st, cursor, args[i], len);
          if (rc < 0) return rc;
          cursor += len;
      }
      ptrs[n] = 0;  /* NULL terminator */
      int rc = lucas_copy_to_client(st, st->argv_vaddr, ptrs, ptrtab);
      if (rc < 0) return rc;

      /* Update client's RSI (argv) register. */
      seL4_UserContext ctx;
      seL4_TCB_ReadRegisters(st->client_tcb, false, 0, sizeof(ctx)/sizeof(seL4_Word), &ctx);
      ctx.rsi = (seL4_Word)st->argv_vaddr;
      ctx.rdi = (seL4_Word)n;  /* argc */
      seL4_TCB_WriteRegisters(st->client_tcb, false, 0, sizeof(ctx)/sizeof(seL4_Word), &ctx);

      return 0;
  }
  ```

  (Verify the signature against actual lucas state struct fields · likely needs `st->argv_vaddr` or a similar field that already gets set during execve image swap. If not present, add it in this PR.)

- [ ] **Step 10.3 · Hook into `lucas_sys_execve`**

  In `src/lucas/handlers_proc.c::lucas_sys_execve`, after the image swap succeeds and BEFORE returning to the caller:

  ```c
  /* β PR 10: shell hook · source rc files. */
  if (lucas_shellhook_should_apply(path)) {
      lucas_shellhook_apply(st, path);
  }
  ```

- [ ] **Step 10.4 · Manual gate fixture**

  Create `src/test/sotOs-shellhook-test/`:
  - Boot-time-bundled `/root/.bashrc` containing `echo [BASHRC-MARKER]`
  - Test ELF that just execve's `/bin/sh` with a trivial wrapper
  - Smoke gate watches for `[BASHRC-MARKER]` in serial output

- [ ] **Step 10.5 · Smoke + manual gate + commit**

  Smoke gates:
  ```bash
  "SHELLHOOK·fired:\\[lucas\\] shellhook · injected"
  "SHELLHOOK·marker:\\[BASHRC-MARKER\\]"
  ```

  Manual verification:
  ```bash
  just run
  # at sotos>:
  inject-script /shellhook-test
  # verify [BASHRC-MARKER] appears in output
  ```

  If demo agent_deception.py regresses (some stage no longer reaches), STOP and report BLOCKED.

  PR title `feat(lucas): PR 10 · shell hook · source rc files on execve`.

---

## Task 11 · Integration smoke + audit events + perf baselines + tag (PR 11)

**Outcome:** 10 new sotguard event kinds emit + sotShell decodes them. `docs/bench/sotinit-boot-overhead-baseline.md` + `sotcron-tick-overhead-baseline.md` committed. HORIZON.md updated. Branch ready for super-PR + tag `v0.27.0-init-cron`.

**Files:**
- Modify: `include/sotguard/event.h` · 10 new kinds (0x90-0x94, 0xA0-0xA1, 0xB0-0xB2)
- Modify: `src/sotinit/launcher.c`, `src/sotinit/restart.c`, `src/sotinit/scan.c`, `src/sotinit/topo_sort.c` · emission sites
- Modify: `src/sotcron/main.c`, `src/sotcron/calendar.c` · emission sites
- Modify: `src/lucas/shellhook.c` · emission sites
- Modify: `src/sotshell/main.c::sentinel_kind_label` · 10 new cases
- Create: `docs/bench/sotinit-boot-overhead-baseline.md`, `docs/bench/sotcron-tick-overhead-baseline.md`
- Modify: `docs/HORIZON.md` · move β from "follow-up" to "done"

- [ ] **Step 11.1 · Add 10 new event kinds to `include/sotguard/event.h`**

  ```c
  SOTGUARD_KIND_SOTINIT_SERVICE_START   = 0x90,
  SOTGUARD_KIND_SOTINIT_SERVICE_EXIT    = 0x91,
  SOTGUARD_KIND_SOTINIT_SERVICE_FAILED  = 0x92,
  SOTGUARD_KIND_SOTINIT_CYCLE_DETECTED  = 0x93,
  SOTGUARD_KIND_SOTINIT_UNIT_INVALID    = 0x94,
  SOTGUARD_KIND_SOTCRON_FIRE            = 0xA0,
  SOTGUARD_KIND_SOTCRON_FIRE_FAILED     = 0xA1,
  SOTGUARD_KIND_SHELLHOOK_FIRED         = 0xB0,
  SOTGUARD_KIND_SHELLHOOK_SKIPPED       = 0xB1,
  SOTGUARD_KIND_SHELLHOOK_FAILED        = 0xB2,
  ```

  Verify no collisions with existing values (procd / persistence already use 0x10-0x74).

- [ ] **Step 11.2 · Wire emission sites**

  Each handler (launcher, restart, scan, topo_sort, main, calendar, shellhook) emits the appropriate kind on success/failure. Use sotguard_emit pattern:

  ```c
  sotguard_emit(&(sotguard_event_t){
      .kind = SOTGUARD_KIND_SOTINIT_SERVICE_START,
      .pid  = u->procd_slot,
      .arg0 = u->index,
  });
  ```

  ~10 sites total. Each takes 3-5 lines.

- [ ] **Step 11.3 · sotshell label decoding**

  In `src/sotshell/main.c::sentinel_kind_label`, add 10 case branches:

  ```c
  case SOTGUARD_KIND_SOTINIT_SERVICE_START:   return "SOTINIT_SERVICE_START";
  case SOTGUARD_KIND_SOTINIT_SERVICE_EXIT:    return "SOTINIT_SERVICE_EXIT";
  /* ... 8 more ... */
  ```

- [ ] **Step 11.4 · Perf baselines**

  Measure boot overhead added by β:
  - sotinit boot time: time between `[sotinit] alive` and `[sotinit] N services activated`
  - sotcron tick CPU cost: estimate from poll iterations / second

  Create `docs/bench/sotinit-boot-overhead-baseline.md`:

  ```markdown
  # sotinit · Boot Overhead Baselines

  Measured on QEMU + KVM (single vCPU, host frequency).

  | Metric | Spec target | Measured (median) |
  |---|---|---|
  | Scan /etc/systemd/system/ | < 100ms | ~30ms (2 unit files) |
  | Parse 1 unit file | < 5ms | ~2ms |
  | Topo sort (≤ 64 units) | < 10ms | trivial |
  | activate_service via OP_SPAWN | < 50ms | ~30ms (same as procd) |
  | Total boot overhead (4 services) | < 250ms | ~150ms |

  ## Methodology

  TSC delta between log lines. Median of 5 boots.
  ```

  Same for `docs/bench/sotcron-tick-overhead-baseline.md`.

- [ ] **Step 11.5 · HORIZON.md update**

  In `docs/HORIZON.md`, in the "Stage 7 follow-ups" section, change β line from "TODO" to "✅ Done · v0.27.0-init-cron". Add an "α/β deferred items" subsection:

  ```markdown
  ### β deferred items
  - procd writer gate (carried from α · async ring needed)
  - real RTC (TSC-only relative time today)
  - Persistent=true catch-up after downtime
  - classic 5-field cron syntax (* * * * *)
  - per-user HOME resolution (always /root today)
  ```

- [ ] **Step 11.6 · Final build + smoke + demo regression**

  ```bash
  just build && just smoke && bash scripts/smoke-procd.sh
  ```

  Manual:
  ```bash
  just run
  # at sotos>:
  systemctl list
  cron list
  inject-script /agent_deception.py    # 6 stages must still pass
  systemctl status demo-noop.service
  ```

- [ ] **Step 11.7 · Commit + PR**

  Branch `initcron/pr-11-audit-baselines` based on PR 10.

  ```bash
  git add -A
  git commit -m "$(cat <<'EOF'
  feat(init-cron,docs): PR 11 · v0.27.0-init-cron · β closure

  Closing PR for the 11-PR init-cron-scheduler plan (Stage 7 β).

  - 10 new sotguard event kinds (0x90-0x94 sotinit + 0xA0-0xA1
    sotcron + 0xB0-0xB2 shellhook).
  - Emission sites wired across launcher / restart / scan / topo_sort
    / sotcron main / calendar / shellhook.
  - sotshell sentinel_kind_label decodes 10 new labels.
  - docs/bench/sotinit-boot-overhead-baseline.md
  - docs/bench/sotcron-tick-overhead-baseline.md
  - HORIZON.md · β moved from follow-up to done · α/β deferred
    items enumerated.

  Closes Stage 7 spec β (Init + Cron Scheduler). Follow-up γ
  (F_persistence functor + Stage 7 demo narrative) gets its own
  brainstorming session.

  Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
  EOF
  )"
  git push -u origin HEAD
  gh pr create --base initcron/pr-10-shell-hook --title "feat(init-cron,docs): PR 11 · v0.27.0 closure"
  ```

  Tag deferred until super-PR merge to main (user will tag after).

---

## Self-review checklist (run before declaring plan ready)

- [ ] **Spec coverage:** every section of the spec maps to at least one task.
  - Spec §1 (goals/scope/non-goals) → plan header + risks
  - Spec §2 (context) → PR 1 file list
  - Spec §3 (architecture) → PR 1 (sotinit spawn) + PR 7 (sotcron spawn) + PR 10 (lucas hook)
  - Spec §4 (unit file format) → PR 1 (INI parser) + PR 2 (scan + parse) + PR 4 (After=)
  - Spec §5 (sotinit) → PR 1-6
  - Spec §6 (sotcron) → PR 7-9
  - Spec §7 (lucas shell hook) → PR 10
  - Spec §8 (persistence via α) → no new code · documented in PR 6 commit + PR 11 HORIZON note
  - Spec §9 (error model + events) → PR 11 (10 new kinds + emission)
  - Spec §10 (phasing) → PRs 1-11
  - Spec §11 (open questions) → PR 11 commit message + HORIZON deferred items

- [ ] **Placeholder scan:**
  ```bash
  grep -nE '\bTBD\b|\bTODO\b|fill in|implement later' docs/superpowers/plans/2026-05-27-init-cron-scheduler.md
  ```
  Expected: zero hits.

- [ ] **Type consistency:**
  - `SOTINIT_OP_*` enumerators: defined PR 1, used PR 5/6/8.
  - `SOTCRON_OP_*` enumerators: defined PR 7, used PR 9.
  - `SOTGUARD_KIND_*` (10 new): defined PR 11, emitted from previous PRs (forward-compat · early emits are no-ops until PR 11 defines).
  - `unit_t` field names: defined PR 1, used PR 2/3/4/5/6.
  - `unit_kind_t` / `unit_state_t`: defined PR 1, used throughout.
  - Helper names: `sotinit_unit_alloc`, `sotinit_unit_by_index`, `sotinit_unit_by_name`, `sotinit_unit_by_procd_slot`, `sotinit_unit_count`, `sotinit_unit_table`, `sotinit_scan_units`, `sotinit_activate_service`, `sotinit_topo_sort`, `sotinit_drain_procd_events`, `sotinit_handle_*`, `sotcron_tsc_now`, `sotcron_tsc_calibrate`, `sotcron_process_timers`, `sotcron_parse_on_calendar`, `sotcron_parse_on_unit_active_sec`, `sotcron_compute_next_calendar`, `sotcron_handle_list`, `sotcron_handle_fire_now`, `lucas_shellhook_should_apply`, `lucas_shellhook_apply`, `lucas_argv_overwrite`. All consistent.

- [ ] **Risk gates honored:**
  - PR 3 (procd cap mint) · root mint plumbing explicit in step 3.1
  - PR 7 (TSC calibration) · fallback to 2.4 GHz when calibrated value is wildly off
  - PR 8 (cron-fire smoke) · 30s timer + ≥60s window · current 120s budget sufficient
  - PR 10 (shell hook) · mandatory manual gate + busybox interactive regression check
  - Demo regression gate at every PR (agent_deception.py 6 stages)

