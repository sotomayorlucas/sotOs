# SP2-migración Implementation Plan (CPIO → binstore)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Migrate `python3.12-static` (24.4 MB), `busybox-static` (1.1 MB), `sotOs-sto` (116 KB), and `sotOs-shell` (190 KB) out of orch's boot CPIO into the binstore region `[28,60 MiB)`, shrinking `orch.elf` ~25 MB (relieving root's untyped/allocman budget).

**Architecture:** Reuse SP2's binstore + `spawn_load_elf` resolver. **Spec deviation (discovered during planning — see below):** this is NOT purely a build-system change. The 1 MB load buffer can't hold python/busybox, and sto/shell use CPIO-direct spawn paths — so the arc adds (1) an on-demand large-binary staging buffer and (2) routes the sto + `SPAWN_NATIVE` spawn sites through `spawn_load_elf`.

**Tech Stack:** C (seL4/LUCAS), CMake + ninja, bash packer (`build-binstore.sh`, already multi-arg), QEMU boot-gate testing via serial grep, regression-delta criterion.

**Spec:** `docs/superpowers/specs/2026-05-29-tcc-in-sotos-sp2-migracion-design.md`

---

## ⚠ Spec deviations (discovered during planning, from the post-SP2 code)

The spec called migración "mechanical, build-time only, no spawn-call-site changes." The harvested code shows otherwise; this plan corrects course:

1. **Load-buffer blocker.** `spawn_load_elf` reads binstore/sotfs binaries into a fixed `static uint8_t g_spawn_elf_buf[1 MiB]` (`src/orch/main.c:149`). `binstore_read` clamps to the buffer, so python (24.4 MB) and busybox (1.1 MB) would load **truncated** → invalid ELF. **Task 1 adds an on-demand staging buffer** (lazily maps up to 28 MiB from orch's parent vspace, only when a >2 MiB binary is first spawned — so orch's *boot* footprint is unaffected, preserving the migration's whole point).
2. **sto spawn is CPIO-direct.** `sotOs-sto` is fetched via `cpio_get_file("sotOs-sto")` at `src/orch/main.c:507-535`, not `spawn_load_elf`. **Task 3 routes it through `spawn_load_elf`** before removing the CPIO copy.
3. **shell spawn is `SPAWN_NATIVE` (CPIO-only).** `ORCH_OP_SPAWN_NATIVE` (`src/orch/main.c:813`) uses `cpio_get_file` directly. **Task 4 routes its byte-fetch through `spawn_load_elf`** before migrating shell.
4. **Go/no-go risk:** python (24.4 MB) staged from binstore needs ~24 MB of orch untyped at spawn time. The freed CPIO-python frames (~24 MB, no longer mapped after migration) should cover it, but if not, `MIGRAR·python-binstore` fails — that is the explicit checkpoint; halt + report rather than ship broken.

---

## Conventions for every task

- **Build:** `just build`. Fresh image rebuild: `rm -f build/images/sotfs.img && just build`. Use Bash `timeout: 600000` for any build / `bash scripts/smoke-*.sh`.
- **Boot + capture:** `just run-headless timeout=120 log=/tmp/mig.log`.
- **Gate assertion:** add `"label:regex"` to the `CHECKS=(...)` array of `scripts/smoke-l1-l8.sh` or `scripts/smoke-procd.sh`; run `bash scripts/smoke-*.sh` (boots QEMU 120 s, greps). No host unit harness — TDD = add gate → build → boot → confirm fail → implement → confirm pass → commit.
- **Regression-delta success (NOT exit 0** — sandbox can't reach all-green; pre-existing failing gates are documented in `project_sandbox_smoke_baseline`): a task succeeds iff its new gate(s) pass AND no gate that passed on the parent commit now fails. Must-stay-green: `TCC·run-output`, `TCC·trusted-msyscall`, `TCC·from-binstore`, `TCC·emit-elf`, `RUN·sotfs-elf-output`, `SP2·*`, WAL replay, `STRESS·simreboot-10x`.
- Commit on the execution branch with the Co-Authored-By: Claude Opus 4.8 trailer.

---

## Task 1: On-demand large-binary staging buffer in `spawn_load_elf`

**Files:**
- Modify: `src/orch/spawn.c` (add `orch_spawn_stage` near `orch_parent_new_pages` ~line 162)
- Modify: `src/orch/spawn.h` (or the orch-internal header that declares spawn helpers — declare `orch_spawn_stage`)
- Modify: `src/orch/main.c:149-191` (`spawn_load_elf` picks the buffer by size)

- [ ] **Step 1: Add the staging allocator in `src/orch/spawn.c`**

After `orch_parent_new_pages` (ends ~line 213), add:

```c
/* SP2-migración · reusable staging region for loading LARGE binaries from
 * binstore/sotfs.  The CPIO path is zero-copy (pointer into orch's archive),
 * but binstore/sotfs binaries must be read into a contiguous RAM buffer for
 * the ELF loader (elf_newFile needs random access).  python3.12-static is
 * 24.4 MB — far past the 1 MiB static buffer.  We lazily map ORCH_STAGE_MAX
 * bytes from orch's parent vspace ON FIRST USE (i.e. the first >2 MiB spawn,
 * which happens post-boot), so orch's boot footprint is unaffected — the
 * whole point of moving python out of the CPIO.  Reused across spawns
 * (orch is single-threaded · spawns are sequential). */
#define ORCH_STAGE_MAX_BYTES (28u * 1024u * 1024u)   /* >= python3.12-static (24.4 MB) */
static uint8_t *g_stage_base = NULL;

void *orch_spawn_stage(size_t bytes)
{
    if (bytes > ORCH_STAGE_MAX_BYTES) {
        printf("[orch] stage: %zu bytes exceeds ORCH_STAGE_MAX_BYTES (%u)\n",
               bytes, ORCH_STAGE_MAX_BYTES);
        return NULL;
    }
    if (g_stage_base == NULL) {
        size_t npages = ORCH_STAGE_MAX_BYTES / PAGE_SIZE_4K;
        g_stage_base = (uint8_t *)orch_parent_new_pages(NULL, seL4_AllRights,
                                                        npages, seL4_PageBits);
        if (g_stage_base == NULL) {
            printf("[orch] stage: failed to map %zu pages (%u MiB)\n",
                   npages, ORCH_STAGE_MAX_BYTES / (1024 * 1024));
            return NULL;
        }
        printf("[orch] stage: mapped %u MiB staging region @ %p\n",
               ORCH_STAGE_MAX_BYTES / (1024 * 1024), (void *)g_stage_base);
    }
    return g_stage_base;
}
```

- [ ] **Step 2: Declare it for `main.c`**

In the orch-internal spawn header (find with `grep -rn "orch_parent_new_pages\|void \*orch_spawn" src/orch/*.h`; if `orch_parent_new_pages` is `static` and unexported, add a new declaration in the header that `main.c` includes for spawn helpers — e.g. `src/orch/spawn.h`):

```c
/* SP2-migración · staging buffer for loading binaries > the static buffer. */
void *orch_spawn_stage(size_t bytes);
```

- [ ] **Step 3: Use size-based buffer selection in `spawn_load_elf`**

In `src/orch/main.c`, bump the static buffer to 2 MiB and pick the staging buffer for larger binaries. Replace lines 149-191 with:

```c
#define ORCH_SPAWN_ELF_BUF_BYTES (2u * 1024u * 1024u)   /* small binaries + emitted ELFs */
static uint8_t g_spawn_elf_buf[ORCH_SPAWN_ELF_BUF_BYTES];

/* Pick a buffer that fits `need` bytes: the static 2 MiB for small loads,
 * else the on-demand staging region (up to 28 MiB · python). */
static void *spawn_pick_buf(size_t need)
{
    if (need <= sizeof(g_spawn_elf_buf)) return g_spawn_elf_buf;
    return orch_spawn_stage(need);
}

static int spawn_load_elf(const char *name, const void **out_bytes,
                          unsigned long *out_len, const char **out_src)
{
    if (!name || !*name) return -1;

    if (name[0] == '/') {
        /* sotfs writable graph · emitted ELFs are small → static buffer. */
        extern int lucas_sotfs_read_file(const char *path, void *buf, size_t max);
        int n = lucas_sotfs_read_file(name, g_spawn_elf_buf, sizeof(g_spawn_elf_buf));
        if (n > 0) {
            *out_bytes = g_spawn_elf_buf;
            *out_len   = (unsigned long)n;
            *out_src   = "sotfs-graph";
            printf("[spawn] load '%s' · source=sotfs-graph · %d bytes\n", name, n);
            return 0;
        }
        printf("[spawn] load '%s' · sotfs-graph miss (rc=%d)\n", name, n);
        return -1;
    }

    /* binstore: look up the size first, then stage a buffer that fits it. */
    extern long binstore_lookup(const char *name, uint64_t *offset_out);
    uint64_t bs_off = 0;
    long bs_size = binstore_lookup(name, &bs_off);
    if (bs_size > 0) {
        void *buf = spawn_pick_buf((size_t)bs_size);
        if (!buf) {
            printf("[spawn] load '%s' · no staging buffer for %ld bytes\n", name, bs_size);
            return -1;
        }
        long bn = binstore_read(name, buf, (size_t)bs_size);
        if (bn == bs_size) {
            *out_bytes = buf;
            *out_len   = (unsigned long)bn;
            *out_src   = "binstore";
            printf("[spawn] load '%s' · source=binstore · %ld bytes\n", name, bn);
            return 0;
        }
        printf("[spawn] load '%s' · binstore short read %ld/%ld\n", name, bn, bs_size);
        return -1;
    }

    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    unsigned long elf_size  = 0;
    const void *eb = cpio_get_file(_cpio_archive, cpio_size, name, &elf_size);
    if (eb) {
        *out_bytes = eb;
        *out_len   = elf_size;
        *out_src   = "cpio";
        printf("[spawn] load '%s' · source=cpio · %lu bytes\n", name, elf_size);
        return 0;
    }
    return -1;
}
```

(`binstore_lookup` already exists — `include/sotfs/binstore.h`. If its signature differs, adapt; the intent is "get size, stage a fitting buffer, read exactly that many bytes".)

- [ ] **Step 4: Build + boot + confirm no regression (tcc still loads from binstore)**

Run: `just build` (timeout 600000), then `bash scripts/smoke-procd.sh` (timeout 600000).
Expected: `TCC·from-binstore`, `TCC·run-output`, `TCC·emit-elf`, `RUN·sotfs-elf-output` all PASS (tcc 414 KB still loads via the static 2 MiB buffer; emitted ELFs still load). No new gate yet — this is the enabling refactor. No regression vs parent.

- [ ] **Step 5: Commit**

```bash
git add src/orch/spawn.c src/orch/spawn.h src/orch/main.c
git commit -m "feat(migración): on-demand staging buffer for large binstore binaries

spawn_load_elf picks the 2 MiB static buffer for small loads, else lazily
maps up to 28 MiB from orch's parent vspace (only on first >2 MiB spawn, so
boot footprint is unaffected). Unblocks migrating python (24.4 MB)/busybox.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Migrate `busybox-static` + `python3.12-static` into binstore

**Files:**
- Modify: `src/CMakeLists.txt:54` (extend the `build-binstore.sh` invocation)
- Modify: `src/orch/CMakeLists.txt` (remove `${LUCAS_PYTHON_BIN}` + `${LUCAS_BUSYBOX_BIN}` from `ORCH_CHILD_BINS` and `MakeCPIO DEPENDS`)
- Modify: `scripts/smoke-procd.sh` (gates)

- [ ] **Step 1: Add the failing gates**

In `scripts/smoke-procd.sh` `CHECKS=(...)`:

```bash
  # SP2-migración PR2 · python + busybox load from binstore
  "MIGRAR·python-binstore:\\[spawn\\] load 'python3.12-static' · source=binstore"
  "MIGRAR·busybox-binstore:\\[spawn\\] load 'busybox-static.bin' · source=binstore"
```

(Confirm busybox's CPIO/binstore entry name — `basename ${LUCAS_BUSYBOX_BIN}` = `busybox-static.bin` per `src/test/lucas_busybox/CMakeLists.txt`. The boot demo must actually spawn busybox + python for these to fire; if the automated smoke doesn't spawn them, add boot demo commands `python "print(1)"` and a busybox invocation to the `demo_commands` array, OR assert via the existing L2/L11 demo spawns. Verify which fire in the 120 s window.)

- [ ] **Step 2: Run to verify fail**

Run: `just build && bash scripts/smoke-procd.sh` → both MISSING (still CPIO).

- [ ] **Step 3: Extend the binstore packer invocation**

In `src/CMakeLists.txt`, change the binstore packer line (currently `bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}"`) to:

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}"
```

- [ ] **Step 4: Remove the two from orch's CPIO**

In `src/orch/CMakeLists.txt`, delete `"${LUCAS_PYTHON_BIN}"` and `"${LUCAS_BUSYBOX_BIN}"` from both `ORCH_CHILD_BINS` (lines ~10,14) and the `MakeCPIO DEPENDS` list (lines ~52). Keep all fixtures + sotOs-shell + sotOs-sto (migrated later).

- [ ] **Step 5: Build, boot, verify**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh` (timeout 600000).
Expected: `✓ MIGRAR·python-binstore` (`[spawn] load 'python3.12-static' · source=binstore · 24430960 bytes` + the `[orch] stage: mapped 28 MiB` line), `✓ MIGRAR·busybox-binstore`, and the L11/L2 gates that exercise python/busybox stay green. **This is the go/no-go**: if python fails to spawn (untyped budget for the 28 MiB stage), STOP and report. Confirm `orch.elf` shrank: `ls -l build/projects/*/orch/sotOs-lucas-orch` (~25 MB smaller).

- [ ] **Step 6: Measure the allocman/gate bonus**

Run: `bash scripts/smoke-l1-l8.sh`. Note whether any previously-failing deep-boot gates (the `project_sandbox_smoke_baseline` list) now PASS (orch.elf ~25 MB smaller → more untyped at boot). Document the delta in the commit body (do not over-claim).

- [ ] **Step 7: Commit**

```bash
git add src/CMakeLists.txt src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(migración): migrate python + busybox CPIO->binstore (orch.elf -~25 MB)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Migrate `sotOs-sto` (route its spawn through `spawn_load_elf`)

**Files:**
- Modify: `src/orch/main.c:507-535` (sto spawn: `cpio_get_file` → `spawn_load_elf`)
- Modify: `src/CMakeLists.txt:54` (add sto to the packer)
- Modify: `src/orch/CMakeLists.txt` (remove `$<TARGET_FILE:sotOs-sto>`)
- Modify: `scripts/smoke-procd.sh` (gate)

- [ ] **Step 1: Add the failing gate**

```bash
  # SP2-migración PR3 · sto loads from binstore
  "MIGRAR·sto-binstore:\\[spawn\\] load 'sotOs-sto' · source=binstore"
```

- [ ] **Step 2: Verify fail** — `just build && bash scripts/smoke-procd.sh` → MISSING.

- [ ] **Step 3: Route the sto spawn through `spawn_load_elf`**

In `src/orch/main.c`, replace the sto CPIO fetch (lines 510-516, the `cpio_get_file(_cpio_archive, cpio_size, "sotOs-sto", &sto_elf_size)` block) with:

```c
                    const void *sto_elf = NULL;
                    unsigned long sto_elf_size = 0;
                    const char  *sto_src = "?";
                    if (spawn_load_elf("sotOs-sto", &sto_elf, &sto_elf_size, &sto_src) != 0) {
                        printf("[orch] sotOs-sto not found (binstore/CPIO) · real IPC disabled\n");
                    } else {
```

(Keep the existing `} else {` body that calls `orch_spawn_native(...)`. The boot-order is safe: `binstore_selftest` runs at `bootstrap.c:396`, before this sto spawn — so binstore is ready.)

- [ ] **Step 4: Bake sto + remove from CPIO**

`src/CMakeLists.txt:54` packer line → append `"$<TARGET_FILE:sotOs-sto>"`. In `src/orch/CMakeLists.txt`, remove `"$<TARGET_FILE:sotOs-sto>"` from `ORCH_CHILD_BINS` and `sotOs-sto` from `MakeCPIO DEPENDS`.

- [ ] **Step 5: Build, boot, verify**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh`.
Expected: `✓ MIGRAR·sto-binstore`; sto/OCC + WAL replay + `STRESS·simreboot-10x` PASS (sto is load-bearing for sotfs IPC — it MUST still come up). If sto fails to spawn, STOP and report.

- [ ] **Step 6: Commit**

```bash
git add src/orch/main.c src/CMakeLists.txt src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(migración): migrate sotOs-sto CPIO->binstore (route sto spawn through spawn_load_elf)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Migrate `sotOs-shell` (route `SPAWN_NATIVE` through `spawn_load_elf`)

**Files:**
- Modify: `src/orch/main.c:813-822` (`ORCH_OP_SPAWN_NATIVE` byte-fetch → `spawn_load_elf`)
- Modify: `src/CMakeLists.txt:54` (add shell to the packer)
- Modify: `src/orch/CMakeLists.txt` (remove `$<TARGET_FILE:sotOs-shell>`)
- Modify: `scripts/smoke-procd.sh` (gate)

- [ ] **Step 1: Add the failing gate**

```bash
  # SP2-migración PR4 · shell loads from binstore (SPAWN_NATIVE routed via resolver)
  "MIGRAR·shell-binstore:\\[spawn\\] load 'sotOs-shell' · source=binstore"
```

- [ ] **Step 2: Verify fail** — `just build && bash scripts/smoke-procd.sh` → MISSING.

- [ ] **Step 3: Route `SPAWN_NATIVE` byte-fetch through `spawn_load_elf`**

In `src/orch/main.c`, replace the `ORCH_OP_SPAWN_NATIVE` CPIO fetch (lines 813-822) with:

```c
                const void *elf_bytes = NULL;
                unsigned long elf_size = 0;
                const char  *elf_src  = "?";
                if (spawn_load_elf(msg.binname, &elf_bytes, &elf_size, &elf_src) != 0) {
                    printf("[orch] SPAWN_NATIVE '%s' not found (binstore/CPIO)\n", msg.binname);
                    seL4_Reply(seL4_MessageInfo_new(2, 0, 0, 0));
                    break;
                }
```

(`SPAWN_NATIVE` is used for shell — spawned post-bootstrap, so binstore is ready. CPIO-resident SPAWN_NATIVE callers still work via the fallback.)

- [ ] **Step 4: Bake shell + remove from CPIO**

`src/CMakeLists.txt:54` → append `"$<TARGET_FILE:sotOs-shell>"`. `src/orch/CMakeLists.txt` → remove `"$<TARGET_FILE:sotOs-shell>"` from `ORCH_CHILD_BINS` and `sotOs-shell` from `MakeCPIO DEPENDS`. Now binstore holds: tcc, python, busybox, sto, shell = 5 entries (of 16).

- [ ] **Step 5: Build, boot, verify**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh`.
Expected: `✓ MIGRAR·shell-binstore`; the sotShell comes up (`L4·sotshell` gate if it fires; the shell-driven demos run). All must-stay-green gates hold. If the shell doesn't come up, STOP and report (shell is operator-facing). **Fallback per spec §2.2:** if routing SPAWN_NATIVE proves unsafe, revert this task, keep shell in CPIO, document — do not block PR1-3.

- [ ] **Step 6: Commit**

```bash
git add src/orch/main.c src/CMakeLists.txt src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(migración): migrate sotOs-shell CPIO->binstore (route SPAWN_NATIVE through spawn_load_elf)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Closure

**Files:** `docs/HORIZON.md`, `CHANGELOG.md`

- [ ] **Step 1:** Add a HORIZON closure subsection (mirror SP2's): python/busybox/sto/shell migrated to binstore; the staging-buffer mechanism; orch.elf shrink + any allocman/gate bonus measured; binstore now 5 entries. Note the remaining queued arc `v0.34.0-tcc-libc`.
- [ ] **Step 2:** CHANGELOG `v0.33.1-tcc-migración` section.
- [ ] **Step 3:** Final verify: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh` — regression-delta clean.
- [ ] **Step 4:** Commit `docs(migración): HORIZON + CHANGELOG closure · v0.33.1-tcc-migración`.
- [ ] **Step 5:** Super-PR squash to main + tag `v0.33.1-tcc-migración` (controller handles merge+tag; do NOT do it inside the per-task work).

---

## Self-Review · spec coverage

| Spec requirement | Task |
|---|---|
| bake python/busybox/sto/shell into binstore | Tasks 2,3,4 |
| remove from CPIO | Tasks 2,3,4 |
| boot-order verification (sto/shell) | Tasks 3,4 (routed through `spawn_load_elf`) |
| per-binary `source=binstore` gates | Tasks 2,3,4 |
| no image/WAL change | (none of the tasks touch layout.h/WAL) |
| **(deviation) load-buffer for large binaries** | Task 1 |
| closure + tag | Task 5 |

**Deviation note:** Tasks 1, 3, 4 are code changes the spec's "mechanical / no spawn-call-site changes" framing did not anticipate (the 1 MB buffer + the sto/shell CPIO-direct spawn paths). They are load-bearing for the migration and documented above. The python-staging step (Task 2 Step 5) is the explicit go/no-go: if orch lacks untyped for the 28 MiB stage, halt and report.
