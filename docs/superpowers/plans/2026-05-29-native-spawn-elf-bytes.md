# A1 · Native-spawn ELF-from-bytes + migrate sto/shell — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `orch_spawn_native` load the process ELF from its `elf_bytes` argument (it currently ignores it and auto-loads from the CPIO by name), then migrate `sotOs-sto` + `sotOs-shell` out of the CPIO into the binstore region.

**Architecture:** When `elf_bytes != NULL`, build a no-ELF `sel4utils` process config (`config.is_elf = false`), configure the process, then load the ELF manually with `elf_newFile` + `sel4utils_elf_load` into the child vspace and set `child.entry_point` — the **same** parse+load the CPIO path uses (`process.c:548-551`), just fed bytes. Both native-spawn call sites (sto at `main.c:~536`, shell via `ORCH_OP_SPAWN_NATIVE` at `main.c:~839`) already pass `elf_bytes`; switch their byte source from `cpio_get_file` to `spawn_load_elf` (binstore→CPIO) and bake sto/shell into binstore.

**Tech Stack:** C (seL4/sel4utils/vka/LUCAS), CMake + ninja, QEMU boot-gate testing, regression-delta criterion.

**Spec:** `docs/superpowers/specs/2026-05-29-native-spawn-elf-bytes-design.md`

---

## Conventions for every task

- **Build:** `just build` (Bash `timeout: 600000`). Fresh image: `rm -f build/images/sotfs.img && just build`.
- **Boot + gate:** `bash scripts/smoke-procd.sh` (boots QEMU ~120 s, greps `CHECKS=()`). If `build/images/sotfs.img` is write-locked by an operator `just run` QEMU, **do not kill it** — boot a throwaway copy (`cp build/images/sotfs.img /tmp/x.img; boot that; rm`). No host unit harness — tests = build + boot + grep gate.
- **Regression-delta success** (NOT exit 0; pre-existing fails per `project_sandbox_smoke_baseline`). Must-stay-green: `TCC·*`, `LIBC·*`, `RUN·sotfs-elf-output`, `MIGRAR·python-binstore`, `MIGRAR·busybox-binstore`, `SP2·*`, `STRESS·simreboot-10x`, `REPLAY·*`, and the sto/OCC path (sto serves sotfs IPC — `[sto] ... (real IPC)`). A task succeeds iff its new gate(s) pass AND no gate outside the pre-existing-fail list that passed before now fails.
- Commit on the execution branch with the Co-Authored-By: Claude Opus 4.8 trailer.

---

## Task 1: Make `orch_spawn_native` load from `elf_bytes`

**Files:** `src/orch/spawn_native.c` (includes + the config/load block in `orch_spawn_native`, ~lines 92-104); gate in `scripts/smoke-procd.sh`.

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-procd.sh` `CHECKS=(...)`:

```bash
  # A1 PR1 · native spawn loads the ELF from bytes (sto/shell call sites pass non-NULL bytes)
  "NATIVE·sto-from-bytes:\\[spawn-native\\] 'sotOs-sto' from bytes · [0-9]+ bytes · entry=0x"
```

- [ ] **Step 2: Verify it fails** — `just build && bash scripts/smoke-procd.sh` → MISSING (sto still auto-loads from CPIO, no `from bytes` log).

- [ ] **Step 3: Add the ELF headers to `src/orch/spawn_native.c`**

After the existing `#include <sel4utils/process_config.h>` (line 24), add:

```c
#include <sel4utils/elf.h>   /* A1 · sel4utils_elf_load from a byte buffer */
#include <elf/elf.h>         /* A1 · elf_newFile */
```

- [ ] **Step 4: Branch the config + load on `elf_bytes`**

In `src/orch/spawn_native.c`, replace the config-build + configure block (currently lines 92-104):

```c
    /* Configure the child process using orch's simple and VKA.
     * We use a default CNode size (no need for a 14-bit node here). */
    sel4utils_process_config_t config = process_config_default_simple(
        simp, binname, seL4_MaxPrio);
    config = process_config_mcp(config, seL4_MaxPrio);

    sel4utils_process_t child;
    err = sel4utils_configure_process_custom(&child, vka, vs, config);
    if (err) {
        printf("[orch] spawn_native(%s): configure_process_custom failed (err=%d)\n",
               binname, err);
        return -1;
    }
```

with:

```c
    /* Configure the child process using orch's simple and VKA. */
    sel4utils_process_config_t config = process_config_default_simple(
        simp, binname, seL4_MaxPrio);
    config = process_config_mcp(config, seL4_MaxPrio);

    sel4utils_process_t child;

    if (elf_bytes != NULL) {
        /* A1 · load the ELF from the supplied byte buffer (binstore/sotfs)
         * instead of letting sel4utils auto-load it from the CPIO by name.
         * Disable the config's ELF auto-load so configure_process_custom only
         * sets up CNode/fault-EP/vspace/IPC-buffer, then load the segments
         * manually with the SAME elf_newFile + sel4utils_elf_load the CPIO
         * path uses (libsel4utils process.c:548-551). */
        config.is_elf = false;
        err = sel4utils_configure_process_custom(&child, vka, vs, config);
        if (err) {
            printf("[orch] spawn_native(%s): configure_process_custom failed (err=%d)\n",
                   binname, err);
            return -1;
        }
        elf_t elf;
        int eerr = elf_newFile(elf_bytes, (size_t)elf_size, &elf);
        if (eerr) {
            printf("[orch] spawn_native(%s): elf_newFile failed (err=%d)\n", binname, eerr);
            return -1;
        }
        void *entry = sel4utils_elf_load(&child.vspace, vs, vka, vka, &elf);
        if (entry == NULL) {
            printf("[orch] spawn_native(%s): sel4utils_elf_load failed\n", binname);
            return -1;
        }
        child.entry_point = entry;
        printf("[spawn-native] '%s' from bytes · %lu bytes · entry=%p\n",
               binname, elf_size, entry);
    } else {
        /* Legacy path · ELF auto-loaded from the CPIO by image_name=binname. */
        err = sel4utils_configure_process_custom(&child, vka, vs, config);
        if (err) {
            printf("[orch] spawn_native(%s): configure_process_custom failed (err=%d)\n",
                   binname, err);
            return -1;
        }
    }
```

(Everything after this — cap minting, argv build, `sel4utils_spawn_process_v` — is unchanged; `spawn_process_v` uses `child.entry_point`, which the byte path now sets.)

- [ ] **Step 5: Build, boot, verify** — `just build && bash scripts/smoke-procd.sh`. Expected: `✓ NATIVE·sto-from-bytes` (sto's call site passes the CPIO bytes, now loaded via the byte path: `[spawn-native] 'sotOs-sto' from bytes · NNN bytes · entry=0x...`). **sto must still come up + serve sotfs IPC**, and shell must come up (`[spawn-native] 'sotOs-shell' from bytes ...` also appears) — these prove the loader works. No regression vs parent. If sto/shell fail to spawn from the byte path, status=BLOCKED (the loader is wrong).

- [ ] **Step 6: Commit**

```bash
git add src/orch/spawn_native.c scripts/smoke-procd.sh
git commit -m "feat(native-spawn): orch_spawn_native loads ELF from elf_bytes (no-ELF config + sel4utils_elf_load)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Migrate `sotOs-sto` to binstore

**Files:** `src/orch/main.c` (sto spawn block, ~lines 533-560); `src/CMakeLists.txt:66` (packer); `src/orch/CMakeLists.txt` (`ORCH_CHILD_BINS` + `MakeCPIO DEPENDS`); gate in `scripts/smoke-procd.sh`.

- [ ] **Step 1: Add the failing gate**

```bash
  # A1 PR2 · sto bytes sourced from binstore
  "MIGRAR·sto-binstore:\\[spawn\\] load 'sotOs-sto' · source=binstore"
```

- [ ] **Step 2: Verify it fails** — `just build && bash scripts/smoke-procd.sh` → MISSING (sto still via `cpio_get_file`).

- [ ] **Step 3: Route the sto byte-fetch through `spawn_load_elf`**

In `src/orch/main.c`, replace the sto CPIO fetch (lines 533-539):

```c
                    unsigned long cpio_size =
                        (unsigned long)(_cpio_archive_end - _cpio_archive);
                    unsigned long sto_elf_size = 0;
                    const void *sto_elf = cpio_get_file(_cpio_archive, cpio_size,
                                                         "sotOs-sto", &sto_elf_size);
                    if (!sto_elf) {
                        printf("[orch] sotOs-sto not found in CPIO · real IPC disabled\n");
                    } else {
```

with:

```c
                    const void *sto_elf = NULL;
                    unsigned long sto_elf_size = 0;
                    const char  *sto_src = "?";
                    if (spawn_load_elf("sotOs-sto", &sto_elf, &sto_elf_size, &sto_src) != 0) {
                        printf("[orch] sotOs-sto not found (binstore/CPIO) · real IPC disabled\n");
                    } else {
```

(The `} else {` body — `orch_spawn_native("sotOs-sto", sto_elf, sto_elf_size, ...)` + EP badge wiring — is unchanged. `sto_elf` is now binstore bytes; PR1 made `orch_spawn_native` load them.)

- [ ] **Step 4: Bake sto into binstore + remove from CPIO**

- `src/CMakeLists.txt:66` — append `"$<TARGET_FILE:sotOs-sto>"` to the binstore packer command:

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>"
```

- `src/orch/CMakeLists.txt` — remove `"$<TARGET_FILE:sotOs-sto>"` from `ORCH_CHILD_BINS` (line 12) and `sotOs-sto` from the `MakeCPIO ... DEPENDS` list (line 51).

- [ ] **Step 5: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh`. Expected: `✓ MIGRAR·sto-binstore` (`[spawn] load 'sotOs-sto' · source=binstore`) + `✓ NATIVE·sto-from-bytes`; sto serves sotfs IPC (the sto/OCC + `REPLAY·*` + `STRESS·simreboot-10x` gates stay green). **sto is load-bearing** — if it fails to come up from binstore, status=BLOCKED.

- [ ] **Step 6: Commit**

```bash
git add src/orch/main.c src/CMakeLists.txt src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(native-spawn): migrate sotOs-sto CPIO->binstore (via spawn_load_elf + byte loader)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Migrate `sotOs-shell` to binstore

**Files:** `src/orch/main.c` (`ORCH_OP_SPAWN_NATIVE` handler, ~lines 836-845); `src/CMakeLists.txt:66`; `src/orch/CMakeLists.txt`; gate in `scripts/smoke-procd.sh`.

- [ ] **Step 1: Add the failing gate**

```bash
  # A1 PR3 · shell bytes sourced from binstore
  "MIGRAR·shell-binstore:\\[spawn\\] load 'sotOs-shell' · source=binstore"
```

- [ ] **Step 2: Verify it fails** — `just build && bash scripts/smoke-procd.sh` → MISSING.

- [ ] **Step 3: Route the `SPAWN_NATIVE` byte-fetch through `spawn_load_elf`**

In `src/orch/main.c`, replace the `ORCH_OP_SPAWN_NATIVE` CPIO fetch (lines 836-845):

```c
                unsigned long cpio_size =
                    (unsigned long)(_cpio_archive_end - _cpio_archive);
                unsigned long elf_size = 0;
                const void *elf_bytes = cpio_get_file(_cpio_archive, cpio_size,
                                                       msg.binname, &elf_size);
                if (!elf_bytes) {
                    printf("[orch] SPAWN_NATIVE '%s' not found in CPIO\n", msg.binname);
                    seL4_Reply(seL4_MessageInfo_new(2, 0, 0, 0));
                    break;
                }
```

with:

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

(The downstream `printf("[orch] SPAWN_NATIVE ...")` + `orch_spawn_native(msg.binname, elf_bytes, elf_size, ...)` are unchanged.)

- [ ] **Step 4: Bake shell into binstore + remove from CPIO**

- `src/CMakeLists.txt:66` — append `"$<TARGET_FILE:sotOs-shell>"` to the binstore packer command (now: `... ${TCC_BIN} ${LUCAS_PYTHON_BIN} ${LUCAS_BUSYBOX_BIN} $<TARGET_FILE:sotOs-sto> $<TARGET_FILE:sotOs-shell>` — 5 entries of 16).
- `src/orch/CMakeLists.txt` — remove `"$<TARGET_FILE:sotOs-shell>"` from `ORCH_CHILD_BINS` (line 11) and `sotOs-shell` from `MakeCPIO ... DEPENDS` (line 51).

- [ ] **Step 5: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh`. Expected: `✓ MIGRAR·shell-binstore`; the sotShell comes up (the boot demo commands run; `[spawn-native] 'sotOs-shell' from bytes` present). All must-stay-green gates hold. **Fallback (spec §6.3):** if shell can't spawn from binstore, revert THIS task only, keep shell in CPIO, document — sto (PR2) stands.

- [ ] **Step 6: Commit**

```bash
git add src/orch/main.c src/CMakeLists.txt src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(native-spawn): migrate sotOs-shell CPIO->binstore (SPAWN_NATIVE via spawn_load_elf)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Closure

**Files:** `docs/HORIZON.md`, `CHANGELOG.md`

- [ ] **Step 1:** HORIZON closure subsection: `orch_spawn_native` now loads from bytes; sto+shell migrated to binstore (orch.elf −~306 KB); binstore = 5 entries; the deferred SP2-migración tail is closed. Note **A2** (writable on-disk binary store + updatable TCC · reuses this loader) queued.
- [ ] **Step 2:** CHANGELOG `v0.35.0-native-spawn` section.
- [ ] **Step 3:** Final verify: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh` — regression-delta clean; `NATIVE·sto-from-bytes`, `MIGRAR·sto-binstore`, `MIGRAR·shell-binstore` green.
- [ ] **Step 4:** Commit `docs(native-spawn): HORIZON + CHANGELOG closure · v0.35.0-native-spawn`.
- [ ] **Step 5:** Super-PR squash to main + tag `v0.35.0-native-spawn` (controller handles merge+tag).

---

## Self-Review · spec coverage

| Spec requirement (§1.2) | Task |
|---|---|
| (1) byte-aware `orch_spawn_native` | Task 1 |
| (2) migrate sto | Task 2 |
| (3) migrate shell | Task 3 |
| (4) gates | Tasks 1–3 |
| no sel4utils-lib modification | Task 1 (uses public `process_config`/`sel4utils_elf_load`) |
| boot-order safety | binstore ready before sto/shell spawn (post-bootstrap) |
| closure + tag | Task 4 |

**Note:** PR1 is self-proving — both native-spawn call sites already pass non-NULL `elf_bytes` (from `cpio_get_file`), so after PR1 sto + shell immediately use the byte path (bytes still from the CPIO). If they keep working, the loader is correct; PR2/PR3 then only switch the byte *source* to binstore and drop the CPIO copies.
