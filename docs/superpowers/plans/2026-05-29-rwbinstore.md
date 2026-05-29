# A2 · Writable on-disk binary store (rwbinstore) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a writable on-disk binary region (`rwbinstore`) so the operator can install/replace a binary at runtime; it persists across reboot and orch spawns it via the A1 byte loader. TCC becomes "updatable" — a writable `tcc.bin` shadows the read-only binstore copy.

**Architecture:** A new `[80,92 MiB)` region holds binaries written with `virtio_blk_write_sector` (via the existing `vblk_write_block` RMW helper) under a mutable on-disk index (mirrors the read-only `binstore` format). `spawn_load_elf` checks rwbinstore first (writable shadows read-only). A `bininstall <src> <dest>` shell command copies bytes already in the image (binstore/sotfs) into rwbinstore — orch does the copy internally (no bytes over IPC). Persistence is the disk itself (writeback virtio-blk survives simreboot + restart).

**Tech Stack:** C (seL4/LUCAS/virtio-blk), CMake + ninja, QEMU boot-gate testing, regression-delta criterion.

**Spec:** `docs/superpowers/specs/2026-05-29-rwbinstore-design.md`

---

## Conventions for every task

- **Build:** `just build` (Bash `timeout: 600000`). Fresh image: `rm -f build/images/sotfs.img && just build`.
- **Boot + gate:** `bash scripts/smoke-procd.sh` / `bash scripts/smoke-l1-l8.sh`. If `build/images/sotfs.img` is write-locked by an operator `just run` QEMU, **never kill it** — boot a throwaway copy (`cp ... /tmp/x.img; boot; rm`). No host unit harness — tests = build + boot + grep gate.
- **Regression-delta success** (NOT exit 0; pre-existing fails per `project_sandbox_smoke_baseline`). Must-stay-green: `NATIVE·sto-from-bytes`, `MIGRAR·*`, `TCC·*`, `LIBC·*`, `RUN·sotfs-elf-output`, `SP2·*`, `STRESS·simreboot-10x`, `REPLAY·*`.
- Commit on the execution branch with the Co-Authored-By: Claude Opus 4.8 trailer.

---

## Task 1: Grow image to 96 MiB + rwbinstore region + relocate WAL

**Files:** `include/sotfs/layout.h`, `src/CMakeLists.txt`, `scripts/smoke-l1-l8.sh`.

- [ ] **Step 1: Add the failing gate** — in `scripts/smoke-l1-l8.sh` `CHECKS=(...)`:

```bash
  # A2 PR1 · WAL relocated to 92 MiB after image grew to 96 MiB
  "RWBIN·wal-offset:\\[wal\\] init · backend capacity=[0-9]+ bytes · WAL offset=96468992"
```

(96468992 = 92 × 1024 × 1024.)

- [ ] **Step 2: Verify it fails** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh` → MISSING (WAL still at 76 MiB).

- [ ] **Step 3: Update `include/sotfs/layout.h`** — change `SOTFS_IMG_TOTAL_BYTES` + `SOTFS_WAL_OFFSET` and add the rwbinstore region macros (after the sysroot block):

```c
#define SOTFS_IMG_TOTAL_BYTES        (96u * 1024u * 1024u)   /* rwbinstore · grown 80 -> 96 MiB */
```

and after the `SOTFS_SYSROOT_*` lines, before `SOTFS_WAL_OFFSET`:

```c
/* A2 · writable on-disk binary store (rwbinstore) · [80 MiB, 92 MiB). */
#define SOTFS_RWBIN_OFFSET           (80u * 1024u * 1024u)
#define SOTFS_RWBIN_REGION_BYTES     (12u * 1024u * 1024u)
#define SOTFS_RWBIN_HEADER_OFFSET    SOTFS_RWBIN_OFFSET
#define SOTFS_RWBIN_DATA_OFFSET      (SOTFS_RWBIN_OFFSET + 4096u)
```

and change the WAL offset:

```c
#define SOTFS_WAL_OFFSET             (92u * 1024u * 1024u)   /* rwbinstore · moved 76 -> 92 MiB */
```

Update the header comment block to the six-region layout (stdlib / binstore / sysroot / rwbinstore / WAL).

- [ ] **Step 4: CMake truncate 80M → 96M** — in `src/CMakeLists.txt` `add_custom_target(sotfs-img ...)`: `COMMAND truncate -s 96M "${SOTFS_IMG_PATH}"` + update the `COMMENT` to the six-region layout. (No rwbinstore header bake — the backend lazily treats an absent `RWBN` magic as an empty store; see Task 2.)

- [ ] **Step 5: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh` → `✓ RWBIN·wal-offset`; `ls -l build/images/sotfs.img` == 100663296 (96 MiB). Then `bash scripts/smoke-procd.sh`: simreboot 10/10 + REPLAY·* hold over the relocated WAL (VBLK_CAPACITY auto-derives). If simreboot breaks, BLOCKED.

- [ ] **Step 6: Commit**

```bash
git add include/sotfs/layout.h src/CMakeLists.txt scripts/smoke-l1-l8.sh
git commit -m "feat(rwbinstore): grow sotfs.img 80->96 MiB · rwbinstore region [80,92) · WAL->92 MiB

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: rwbinstore format + READ backend (lazy-init, empty-store safe)

**Files:** Create `include/sotfs/rwbinstore.h`, `src/lucas/backends_rwbinstore.c`; Modify `src/lucas/CMakeLists.txt`; gate in `scripts/smoke-l1-l8.sh`.

- [ ] **Step 1: Add the failing gate**

```bash
  # A2 PR2 · rwbinstore backend initializes (empty on a fresh image)
  "RWBIN·ready:\\[rwbinstore\\] ready · [0-9]+ entries"
```

- [ ] **Step 2: Create `include/sotfs/rwbinstore.h`**

```c
#ifndef SOTFS_RWBINSTORE_H
#define SOTFS_RWBINSTORE_H
/*
 * sotOs · writable on-disk binary store (A2).
 * Region [80,92 MiB) of sotfs.img: a mutable indexed archive of binaries
 * written via virtio_blk_write_sector. Mirrors the read-only binstore format
 * but is writable + persisted on disk (the disk IS the persistence). A fresh
 * image has no 'RWBN' magic → treated as an EMPTY store (count=0).
 */
#include <stdint.h>
#include <stddef.h>

#define SOTFS_RWBIN_MAGIC        0x4e425752u   /* "RWBN" on disk (bytes 52 57 42 4e) */
#define SOTFS_RWBIN_VERSION      1u
#define SOTFS_RWBIN_MAX_ENTRIES  16
#define SOTFS_RWBIN_NAME_BYTES   64

typedef struct sotfs_rwbin_entry {
    char     name[SOTFS_RWBIN_NAME_BYTES];
    uint64_t offset;   /* absolute byte offset in sotfs.img */
    uint64_t size;
} sotfs_rwbin_entry_t;

typedef struct sotfs_rwbin_header {
    uint32_t magic;        /* SOTFS_RWBIN_MAGIC */
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
    uint64_t next_free;    /* bump allocator cursor (absolute offset) */
    sotfs_rwbin_entry_t entries[SOTFS_RWBIN_MAX_ENTRIES];
} sotfs_rwbin_header_t;

/* Read up to `cap` bytes of the named binary; returns bytes read or -errno. */
long rwbinstore_read(const char *name, void *buf, size_t cap);
/* Lookup-only: returns size (>0) and writes *offset_out, or -errno. */
long rwbinstore_lookup(const char *name, uint64_t *offset_out);
/* Install/replace a binary: write bytes + persist the index. Returns 0 or -errno. */
int  rwbinstore_write(const char *name, const void *bytes, size_t len);

#endif /* SOTFS_RWBINSTORE_H */
```

- [ ] **Step 3: Create `src/lucas/backends_rwbinstore.c`** (mirror `src/lucas/backends_binstore.c`'s lazy-init + sector-read; ADD empty-store handling)

```c
/*
 * sotOs · LUCAS · rwbinstore backend (A2) · WRITABLE on-disk binary store.
 * Mirrors backends_binstore.c (read path) + adds a write path. A fresh image
 * has no RWBN magic → empty store (count=0), so spawn_load_elf falls through
 * to the read-only binstore cleanly.
 */
#include <sotfs/rwbinstore.h>
#include <sotfs/layout.h>
#include <sotfs/storage_virtio_blk.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static sotfs_rwbin_header_t g_rw;
static int g_rw_init = 0;

static int rwbin_lazy_init(void)
{
    if (g_rw_init) return 0;
    g_rw_init = 1;
    /* Read the header (covers magic+counts+entries) sector-by-sector. */
    _Static_assert(sizeof(sotfs_rwbin_header_t) <= 8u * 512u, "rwbin header fits");
    uint8_t buf[8u * 512u];
    uint64_t base = (uint64_t)SOTFS_RWBIN_HEADER_OFFSET / 512u;
    size_t nsect = (sizeof(g_rw) + 511u) / 512u;
    for (size_t s = 0; s < nsect; ++s) {
        if (virtio_blk_read_sector(base + s, buf + s * 512u) != 0) { g_rw.magic = 0; break; }
    }
    memcpy(&g_rw, buf, sizeof(g_rw));
    if (g_rw.magic != SOTFS_RWBIN_MAGIC) {
        /* Fresh / unpopulated region → empty store. */
        memset(&g_rw, 0, sizeof(g_rw));
        g_rw.magic = SOTFS_RWBIN_MAGIC;
        g_rw.version = SOTFS_RWBIN_VERSION;
        g_rw.count = 0;
        g_rw.next_free = (uint64_t)SOTFS_RWBIN_DATA_OFFSET;
        printf("[rwbinstore] ready · 0 entries (empty · fresh region)\n");
        return 0;
    }
    printf("[rwbinstore] ready · %u entries · next_free=%lu\n",
           g_rw.count, (unsigned long)g_rw.next_free);
    return 0;
}

long rwbinstore_lookup(const char *name, uint64_t *offset_out)
{
    rwbin_lazy_init();
    if (!name) return -22;
    for (uint32_t i = 0; i < g_rw.count; ++i)
        if (strncmp(g_rw.entries[i].name, name, SOTFS_RWBIN_NAME_BYTES) == 0) {
            if (offset_out) *offset_out = g_rw.entries[i].offset;
            return (long)g_rw.entries[i].size;
        }
    return -2; /* ENOENT */
}

long rwbinstore_read(const char *name, void *buf, size_t cap)
{
    if (!buf || cap == 0) return -22;
    uint64_t off = 0;
    long size = rwbinstore_lookup(name, &off);
    if (size < 0) return size;
    uint64_t want = (uint64_t)size; if (want > cap) want = cap;
    uint64_t disk = off; size_t copied = 0; static uint8_t sec[512];
    while (copied < want) {
        uint64_t s = disk / 512u; size_t inner = (size_t)(disk % 512u);
        if (virtio_blk_read_sector(s, sec) != 0) return -5;
        size_t chunk = 512 - inner; if (chunk > want - copied) chunk = want - copied;
        memcpy((uint8_t *)buf + copied, sec + inner, chunk);
        copied += chunk; disk += chunk;
    }
    return (long)copied;
}

/* vblk write helper (sector-aligned RMW) lives in storage_virtio_blk.c. */
extern int vblk_write_block(void *backend, uint64_t offset, const void *buf, size_t len);

int rwbinstore_write(const char *name, const void *bytes, size_t len)
{
    rwbin_lazy_init();
    if (!name || !bytes || len == 0) return -22;

    /* Find an existing entry (replace) or claim a new slot. */
    int idx = -1;
    for (uint32_t i = 0; i < g_rw.count; ++i)
        if (strncmp(g_rw.entries[i].name, name, SOTFS_RWBIN_NAME_BYTES) == 0) { idx = (int)i; break; }
    if (idx < 0) {
        if (g_rw.count >= SOTFS_RWBIN_MAX_ENTRIES) return -28; /* ENOSPC */
        idx = (int)g_rw.count++;
    }

    /* Bump-allocate the bytes (4 KiB-aligned). Replacing leaks the old slot —
     * acceptable for a demo store (12 MiB · a few binaries). */
    uint64_t data_off = (g_rw.next_free + 4095u) & ~((uint64_t)4095u);
    if (data_off + len > (uint64_t)SOTFS_RWBIN_OFFSET + SOTFS_RWBIN_REGION_BYTES)
        return -28; /* ENOSPC */
    if (vblk_write_block(NULL, data_off, bytes, len) < 0) return -5;
    g_rw.next_free = data_off + len;

    memset(g_rw.entries[idx].name, 0, SOTFS_RWBIN_NAME_BYTES);
    strncpy(g_rw.entries[idx].name, name, SOTFS_RWBIN_NAME_BYTES - 1);
    g_rw.entries[idx].offset = data_off;
    g_rw.entries[idx].size   = (uint64_t)len;

    /* Persist the header+table to disk so the index survives reboot. */
    if (vblk_write_block(NULL, (uint64_t)SOTFS_RWBIN_HEADER_OFFSET, &g_rw, sizeof(g_rw)) < 0)
        return -5;
    printf("[rwbinstore] write '%s' · %zu bytes @ off=%lu · count=%u\n",
           name, len, (unsigned long)data_off, g_rw.count);
    return 0;
}
```

(If `vblk_write_block` is `static` in `storage_virtio_blk.c`, expose it in `include/sotfs/storage_virtio_blk.h` — a one-line declaration; it is the same helper the WAL uses.)

- [ ] **Step 4: Register the source** — add `backends_rwbinstore.c` to `src/lucas/CMakeLists.txt` next to `backends_binstore.c`. Call `rwbinstore_lookup`/`read` from orch (non-VFS, like binstore). Trigger lazy-init at boot: add `extern long rwbinstore_lookup(const char*, uint64_t*); rwbinstore_lookup("", NULL);` (or a `rwbinstore_selftest`) in `src/orch/bootstrap.c` right after `binstore_selftest()`.

- [ ] **Step 5: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh` → `✓ RWBIN·ready` (`[rwbinstore] ready · 0 entries (empty · fresh region)`). No regression.

- [ ] **Step 6: Commit** — `git add include/sotfs/rwbinstore.h src/lucas/backends_rwbinstore.c src/lucas/CMakeLists.txt src/orch/bootstrap.c scripts/smoke-l1-l8.sh` + `feat(rwbinstore): backend read + lazy empty-store init`.

---

## Task 3: rwbinstore WRITE self-test

**Files:** `src/lucas/storage_virtio_blk.h` (expose `vblk_write_block` if needed), `src/orch/bootstrap.c` (a boot self-test), gate in `scripts/smoke-l1-l8.sh`.

- [ ] **Step 1: Add the failing gate**

```bash
  # A2 PR3 · rwbinstore write -> read-back round-trip
  "RWBIN·selftest:\\[rwbinstore\\] selftest OK · wrote+read 4 bytes 'RWBT'"
```

- [ ] **Step 2: Verify it fails** — `just build && bash scripts/smoke-l1-l8.sh` → MISSING.

- [ ] **Step 3: Add the self-test** — in `src/orch/bootstrap.c`, after the `rwbinstore_lookup("",NULL)` from Task 2, add (declares the API + does a write→read round-trip with a tiny blob, then verifies):

```c
    /* A2 · rwbinstore write self-test (write a tiny blob, read it back). */
    {
        extern int  rwbinstore_write(const char *name, const void *bytes, size_t len);
        extern long rwbinstore_read(const char *name, void *buf, size_t cap);
        const char blob[4] = { 'R','W','B','T' };
        char rd[4] = {0};
        if (rwbinstore_write("__selftest", blob, 4) == 0 &&
            rwbinstore_read("__selftest", rd, 4) == 4 &&
            memcmp(blob, rd, 4) == 0) {
            printf("[rwbinstore] selftest OK · wrote+read 4 bytes 'RWBT'\n");
        } else {
            printf("[rwbinstore] selftest FAILED\n");
        }
    }
```

- [ ] **Step 4: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh` → `✓ RWBIN·selftest`. (The write persists to the on-disk image; a fresh-image rebuild zeroes it, so the self-test always writes fresh.) No regression; simreboot holds.

- [ ] **Step 5: Commit** — `feat(rwbinstore): write path + boot write/read self-test`.

---

## Task 4: `spawn_load_elf` resolves rwbinstore first

**Files:** `src/orch/main.c` (`spawn_load_elf`), gate in `scripts/smoke-procd.sh`.

- [ ] **Step 1: Add the failing gate** (proven in Task 5 once a binary is installed; here assert the resolver still resolves the existing CPIO/binstore binaries — no regression — and add the rwbinstore branch):

```bash
  # A2 PR4 · resolver checks rwbinstore first (still resolves binstore/CPIO when empty)
  "RWBIN·resolve-order:\\[spawn\\] load 'tcc.bin' · source=binstore"
```

(With rwbinstore empty, `tcc.bin` still resolves from binstore — proving the new branch falls through cleanly. Task 5 flips it to `source=rwbinstore` after install.)

- [ ] **Step 2: Verify current** — `just build && bash scripts/smoke-procd.sh` → `RWBIN·resolve-order` already PASSES (tcc from binstore); this task adds the rwbinstore-first branch without breaking it.

- [ ] **Step 3: Add the rwbinstore branch to `spawn_load_elf`** — in `src/orch/main.c`, in the bare-name path (before the `binstore_read` call), add:

```c
    /* A2 · writable store shadows the read-only binstore. */
    {
        extern long rwbinstore_lookup(const char *name, uint64_t *offset_out);
        extern long rwbinstore_read(const char *name, void *buf, size_t cap);
        uint64_t rw_off = 0;
        long rw_size = rwbinstore_lookup(name, &rw_off);
        if (rw_size > 0) {
            void *buf = spawn_pick_buf((size_t)rw_size);
            if (buf && rwbinstore_read(name, buf, (size_t)rw_size) == rw_size) {
                *out_bytes = buf; *out_len = (unsigned long)rw_size; *out_src = "rwbinstore";
                printf("[spawn] load '%s' · source=rwbinstore · %ld bytes\n", name, rw_size);
                return 0;
            }
        }
    }
```

(`spawn_pick_buf` is the A1/migración buffer selector. This goes just after the `name[0]=='/'` sotfs-graph branch and before the `binstore_lookup`/`binstore_read` block.)

- [ ] **Step 4: Build, boot, verify** — `just build && bash scripts/smoke-procd.sh` → `✓ RWBIN·resolve-order` (tcc still from binstore, rwbinstore empty); all spawns (sto/shell/python/busybox/tcc) regression-safe.

- [ ] **Step 5: Commit** — `feat(rwbinstore): spawn_load_elf resolves rwbinstore first (writable shadows read-only)`.

---

## Task 5: `bininstall` command + updatable-TCC demo

**Files:** `include/orch/proto.h` (new op + req struct), `src/sotshell/main.c` (`cmd_bininstall` + dispatch + demo cmds), `src/orch/main.c` (op handler), gate in `scripts/smoke-procd.sh`.

- [ ] **Step 1: Add the gates**

```bash
  # A2 PR5 · install a binary into rwbinstore and spawn TCC from it (updatable TCC)
  "RWBIN·write-spawn:\\[spawn\\] load 'tcc.bin' · source=rwbinstore"
  "RWBIN·persist-simreboot:\\[rwbinstore\\] ready · [1-9][0-9]* entries"
```

- [ ] **Step 2: Verify they fail** — `just build && bash scripts/smoke-procd.sh` → both MISSING.

- [ ] **Step 3: Proto op + req** — in `include/orch/proto.h`, after the SOTFS ops, add (use the next free op id; the SOTFS ops are 10-15, so 16 is free — verify no collision with `grep '#define ORCH_OP_' include/orch/proto.h`):

```c
#define ORCH_OP_RWBIN_INSTALL 16   /* A2 · copy src (binstore/sotfs) into rwbinstore as dest */
typedef struct orch_rwbin_install_req {
    char src[64];    /* binstore name (bare) or sotfs path ("/...") */
    char dest[64];   /* rwbinstore entry name */
} orch_rwbin_install_req_t;
```

- [ ] **Step 4: `cmd_bininstall`** — in `src/sotshell/main.c`, add (mirror `cmd_plant`):

```c
static int cmd_bininstall(seL4_CPtr orch_ep, const char *args)
{
    /* args: "<src> <dest>" */
    char src[64] = {0}, dest[64] = {0};
    while (*args == ' ') ++args;
    int i = 0; while (*args && *args != ' ' && i < 63) src[i++] = *args++;
    while (*args == ' ') ++args;
    int j = 0; while (*args && *args != ' ' && j < 63) dest[j++] = *args++;
    if (!*src || !*dest) { printf("usage: bininstall <src> <dest>\n"); return -1; }

    orch_rwbin_install_req_t req; memset(&req, 0, sizeof(req));
    strncpy(req.src, src, 63); strncpy(req.dest, dest, 63);
    size_t nw = sizeof(req) / sizeof(seL4_Word);
    seL4_Word *p = (seL4_Word *)&req;
    for (size_t k = 0; k < nw; ++k) seL4_SetMR(k, p[k]);
    seL4_MessageInfo_t r = seL4_Call(orch_ep, seL4_MessageInfo_new(ORCH_OP_RWBIN_INSTALL, 0, 0, nw));
    seL4_Word rc = seL4_MessageInfo_get_label(r);
    printf("sotos> bininstall %s -> %s · %s\n", src, dest, rc == 0 ? "OK" : "FAILED");
    return (int)rc;
}
```

Register in `run_command` (next to other `strcmp(cmd,...)` dispatches): `if (strcmp(cmd, "bininstall") == 0) { return cmd_bininstall(orch_ep, line[i] == ' ' ? line + i + 1 : ""); }`.

- [ ] **Step 5: Orch handler** — in `src/orch/main.c`, in the shell-op dispatch (next to `ORCH_OP_SOTFS_PLANT`), add an `ORCH_OP_RWBIN_INSTALL` case: unpack `orch_rwbin_install_req_t`, read the src bytes into `g_spawn_elf_buf`/staging (`req.src[0]=='/' ? lucas_sotfs_read_file(req.src, ...) : binstore_read(req.src, ...)`), then `rwbinstore_write(req.dest, buf, n)`, reply rc:

```c
                } else if (shell_op == ORCH_OP_RWBIN_INSTALL) {
                    orch_rwbin_install_req_t rq;
                    seL4_Word *d = (seL4_Word *)&rq;
                    for (size_t k = 0; k < sizeof(rq)/sizeof(seL4_Word); ++k) d[k] = seL4_GetMR(k);
                    extern long binstore_lookup(const char *, uint64_t *);
                    extern long binstore_read(const char *, void *, size_t);
                    extern int  rwbinstore_write(const char *, const void *, size_t);
                    long n = -2;
                    if (rq.src[0] == '/') {
                        extern int lucas_sotfs_read_file(const char *, void *, size_t);
                        n = lucas_sotfs_read_file(rq.src, g_spawn_elf_buf, sizeof(g_spawn_elf_buf));
                    } else {
                        n = binstore_read(rq.src, g_spawn_elf_buf, sizeof(g_spawn_elf_buf));
                    }
                    int wrc = (n > 0) ? rwbinstore_write(rq.dest, g_spawn_elf_buf, (size_t)n) : (int)n;
                    seL4_Reply(seL4_MessageInfo_new(wrc == 0 ? 0 : 1, 0, 0, 0));
                    break;
```

(Confirm the exact shell-op dispatch shape at `main.c:1025` and match it; `g_spawn_elf_buf` is the 2 MiB static staging buffer — tcc 424 KB fits. For binaries > 2 MiB use the staging path, but tcc fits.)

- [ ] **Step 6: Demo commands** — in the `demo_commands` array (`src/sotshell/main.c`), before the existing `tcc -run`/emit demos, add:

```c
        /* A2 · install the binstore TCC into the writable store; subsequent
         * tcc spawns resolve it from rwbinstore (updatable TCC). */
        "bininstall tcc.bin tcc.bin",
```

(The existing `tcc /tmp/st-hello.c` demo that follows now spawns `tcc.bin` resolved from rwbinstore → `RWBIN·write-spawn` fires.)

- [ ] **Step 7: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh` → `✓ RWBIN·write-spawn` (`[spawn] load 'tcc.bin' · source=rwbinstore`) and the TCC demo runs (`[st-hello] tcc-run OK` from the rwbinstore TCC). `RWBIN·persist-simreboot`: after the boot's simreboot cascade, `[rwbinstore] ready · 1 entries` appears (the installed tcc.bin survived on disk). All must-stay-green hold.

- [ ] **Step 8: Commit** — `feat(rwbinstore): bininstall command + updatable-TCC demo (TCC runs from the writable store)`.

---

## Task 6: Closure

**Files:** `docs/HORIZON.md`, `CHANGELOG.md`

- [ ] **Step 1:** HORIZON closure: writable rwbinstore region; bininstall; updatable TCC; persistence; the loader pair (A1+A2) complete. Note B (Spec C reaper) + C (demo) queued.
- [ ] **Step 2:** CHANGELOG `v0.36.0-rwbinstore`.
- [ ] **Step 3:** Final verify: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh` — regression-delta clean; `RWBIN·*` green.
- [ ] **Step 4:** Commit `docs(rwbinstore): HORIZON + CHANGELOG closure · v0.36.0-rwbinstore`.
- [ ] **Step 5:** Super-PR squash to main + tag `v0.36.0-rwbinstore` (controller handles merge+tag).

---

## Self-Review · spec coverage

| Spec requirement (§1.2) | Task |
|---|---|
| (1) image 96 MiB + rwbinstore region + WAL move | Task 1 |
| (2) rwbinstore backend (write/read/index) | Tasks 2,3 |
| (3) spawn resolution rwbinstore-first | Task 4 |
| (4) bininstall + updatable TCC | Task 5 |
| (5) gates (write-spawn + persist) | Task 5 |
| empty-store safe / no WAL for binaries / no external upload | Tasks 2 (lazy empty), 3 (disk persistence) |
| closure + tag | Task 6 |

**Notes:** (a) verify `ORCH_OP_RWBIN_INSTALL=16` doesn't collide (`grep '#define ORCH_OP_' include/orch/proto.h`); pick the next free id if it does. (b) `vblk_write_block` may be `static` in `storage_virtio_blk.c` — expose it via the header (one line). (c) replacing a binary leaks its old region slot (bump allocator, no free list) — acceptable for a 12 MiB demo store; documented.
