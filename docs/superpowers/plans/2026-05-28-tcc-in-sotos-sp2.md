# TCC emit-to-sotfs + load/run ELF from sotfs + migrate TCC to binstore (SP2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Grow the sotfs disk image to 64 MiB, add a read-only binary blob region (`binstore`), load/run ELFs from sotfs through a unified resolver, migrate TCC out of the CPIO into `binstore`, and let `tcc -o` emit a standalone ELF that a new `run` command executes from sotfs.

**Architecture:** A new `[28 MiB, 60 MiB)` image region holds binaries baked at build time, read by a sector-read backend mirroring the existing Python-stdlib backend (ADR-010). Orch's `ORCH_OP_SPAWN` handler routes through `spawn_load_elf(name)` which resolves bytes from `binstore` (bare names), the writable DPO graph (`/`-paths), or the CPIO (fallback), then feeds them to the existing ELF loader unchanged. TCC-emitted ELFs are static `_start` executables written to the graph and spawned untrusted.

**Tech Stack:** C (freestanding, seL4/LUCAS ABI), CMake + ninja, bash packer scripts (dd/python3), QEMU virtio-blk, boot-gate testing via serial-log grep.

**Spec:** `docs/superpowers/specs/2026-05-28-tcc-in-sotos-sp2-design.md`

---

## Conventions for every task

- **Build:** `just build` (= `ninja -C build all`). The image target `sotfs-img` runs on every build.
- **Boot + capture:** `just run-headless timeout=120 log=/tmp/sp2.log`
- **Gate assertion:** gates live in `scripts/smoke-l1-l8.sh` (52 baseline gates) and `scripts/smoke-procd.sh` (~60 gates incl. the SP1 TCC gates). A gate is a `"label:extended-regex"` string in the `CHECKS=(...)` array; the harness does `grep -qE "$regex" "$LOG"`. Run with `bash scripts/smoke-l1-l8.sh` / `bash scripts/smoke-procd.sh` (each boots QEMU 120 s and greps).
- **There is no host-side unit harness** — every test is an in-OS boot gate asserted from the serial log. The TDD loop here is: **add the failing gate → build → boot → confirm it FAILs → implement → boot → confirm it PASSes → commit.**
- **Baseline invariant (every PR):** `bash scripts/smoke-l1-l8.sh` and `bash scripts/smoke-procd.sh` both exit 0 (all gates PASS), including the SP1 gates `TCC·run-output` and `TCC·trusted-msyscall`.

---

## Task 1: Grow the sotfs image to 64 MiB and repartition (stdlib / binaries / WAL)

**Files:**
- Modify: `include/sotfs/layout.h` (offsets + new binaries-region macros)
- Modify: `src/CMakeLists.txt:49-56` (truncate 32M → 64M)
- Test: a one-line diagnostic gate in `scripts/smoke-l1-l8.sh` asserting the WAL now initialises at the 60 MiB offset

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-l1-l8.sh`, inside the `CHECKS=(...)` array (after the last existing entry, before the closing `)`), add:

```bash
  # SP2 PR1 · WAL relocated to 60 MiB after image grew to 64 MiB
  "SP2·wal-offset:\\[wal\\] init · backend capacity=[0-9]+ bytes · WAL offset=62914560"
```

(62914560 = 60 × 1024 × 1024.)

- [ ] **Step 2: Run the gate to verify it fails**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh`
Expected: `✗ SP2·wal-offset ... (MISSING)` and overall exit 1 (WAL still at 28 MiB → offset prints 29360128).

- [ ] **Step 3: Update `include/sotfs/layout.h`**

Replace the macro block (lines 21-28, from `#define SOTFS_IMG_TOTAL_BYTES` through `#define SOTFS_WAL_REGION_BYTES`) with:

```c
#define SOTFS_IMG_TOTAL_BYTES        (64u * 1024u * 1024u)   /* SP2 · grown 32 -> 64 MiB */
#define SOTFS_STDLIB_HEADER_OFFSET   0u
#define SOTFS_STDLIB_ZIP_OFFSET      4096u
#define SOTFS_STDLIB_REGION_BYTES    (28u * 1024u * 1024u)
#define SOTFS_STDLIB_MAX_BYTES       (SOTFS_STDLIB_REGION_BYTES - SOTFS_STDLIB_ZIP_OFFSET)
/* SP2 · read-only binary blob region (binstore) · [28 MiB, 60 MiB). */
#define SOTFS_BINARIES_OFFSET        (28u * 1024u * 1024u)
#define SOTFS_BINARIES_REGION_BYTES  (32u * 1024u * 1024u)
#define SOTFS_BINSTORE_HEADER_OFFSET SOTFS_BINARIES_OFFSET
#define SOTFS_BINSTORE_DATA_OFFSET   (SOTFS_BINARIES_OFFSET + 4096u)
#define SOTFS_WAL_OFFSET             (60u * 1024u * 1024u)   /* SP2 · moved 28 -> 60 MiB */
#define SOTFS_WAL_REGION_BYTES       (4u * 1024u * 1024u)
```

Also update the file's header comment block (lines 4-7) to describe the new four-region layout:

```c
 *   [0..4 KiB)        · stdlib header (struct sotfs_stdlib_header)
 *   [4 KiB..28 MiB)   · python312.zip + free space
 *   [28 MiB..60 MiB)  · binary blob region (binstore · SP2)
 *   [60 MiB..64 MiB)  · sotFS WAL region
```

- [ ] **Step 4: Update the CMake image-creation truncate**

In `src/CMakeLists.txt`, change the truncate command inside `add_custom_target(sotfs-img ...)` (currently line 51):

```cmake
    COMMAND truncate -s 64M "${SOTFS_IMG_PATH}"
```

(Drop the `test -f "${SOTFS_IMG_PATH}" ||` guard so an existing 32 MiB image is grown to 64 MiB; `truncate` to a larger size zero-extends and preserves `[0..32 MiB)`.) Update the `COMMENT` string to `"Verifying sotfs.img · 64 MiB layout · [0..28M)=stdlib, [28M..60M)=binstore, [60M..64M)=WAL"`.

- [ ] **Step 5: Build, boot, verify the gate passes**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh`
Expected: `✓ SP2·wal-offset` PASS, and the whole suite exits 0. Also confirm `ls -l build/images/sotfs.img` shows 67108864 bytes.

- [ ] **Step 6: Confirm no persistence regression**

Run: `bash scripts/smoke-procd.sh`
Expected: exit 0. The WAL replay line `[wal] replay applied N records` appears (N may be 0 on the first boot after the move — acceptable; boot-plant re-plants milestone files every boot). All Python/stdlib gates stay green (stdlib region unchanged at `[0..28M)`).

- [ ] **Step 7: Commit**

```bash
git add include/sotfs/layout.h src/CMakeLists.txt scripts/smoke-l1-l8.sh
git commit -m "feat(sp2): grow sotfs.img 32->64 MiB · repartition stdlib/binstore/WAL

WAL moves 28->60 MiB; new [28,60 MiB) binary blob region reserved.
Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Binary blob region (`binstore`) — header, backend, packer, bake TCC

**Files:**
- Create: `include/sotfs/binstore.h`
- Create: `src/lucas/backends_binstore.c`
- Create: `scripts/build-binstore.sh`
- Modify: `src/CMakeLists.txt` (invoke the binstore packer; wire the new source file's build is via the lucas lib — see Step 5)
- Modify: `src/orch/bootstrap.c` (call `binstore_selftest()` at boot)
- Test: `BINSTORE·selftest` gate in `scripts/smoke-l1-l8.sh`

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-l1-l8.sh` `CHECKS=(...)`, add:

```bash
  # SP2 PR2 · binstore region populated + round-trip read of tcc.bin
  "SP2·binstore-selftest:\\[binstore\\] selftest tcc.bin · elf-magic OK · size=423896"
```

- [ ] **Step 2: Run to verify it fails**

Run: `just build && bash scripts/smoke-l1-l8.sh`
Expected: `✗ SP2·binstore-selftest (MISSING)` (no binstore yet).

- [ ] **Step 3: Create `include/sotfs/binstore.h`**

```c
#ifndef SOTFS_BINSTORE_H
#define SOTFS_BINSTORE_H

/*
 * sotOs · sotfs.img binary blob region (binstore · SP2).
 *
 * A read-only, build-time-baked indexed archive of binaries, living in the
 * [28 MiB, 60 MiB) region of sotfs.img (see include/sotfs/layout.h).  Mirrors
 * the python-stdlib backend pattern (ADR-010): a header at the region base
 * plus binaries laid out sector-aligned after it.  Read at runtime via
 * virtio_blk_read_sector.  No DPO-graph involvement · large binaries never
 * enter the in-RAM deception graph.
 *
 * On-disk layout (offsets from include/sotfs/layout.h):
 *   [SOTFS_BINSTORE_HEADER_OFFSET .. +4 KiB)   struct sotfs_binstore_header
 *   [SOTFS_BINSTORE_DATA_OFFSET   .. )         binary bytes, each 4 KiB-aligned
 */

#include <stdint.h>
#include <stddef.h>

#define SOTFS_BINSTORE_MAGIC       0x4e494253u  /* "SBIN" on disk (bytes 53 42 49 4e) */
#define SOTFS_BINSTORE_VERSION     1u
#define SOTFS_BINSTORE_MAX_ENTRIES 16
#define SOTFS_BINSTORE_NAME_BYTES  64

typedef struct sotfs_binstore_entry {
    char     name[SOTFS_BINSTORE_NAME_BYTES];  /* basename of the binary */
    uint64_t offset;   /* absolute byte offset of the bytes in sotfs.img */
    uint64_t size;     /* byte length of the binary */
} sotfs_binstore_entry_t;

typedef struct sotfs_binstore_header {
    uint32_t magic;     /* SOTFS_BINSTORE_MAGIC */
    uint32_t version;   /* SOTFS_BINSTORE_VERSION */
    uint32_t count;     /* number of valid entries */
    uint32_t reserved;
    sotfs_binstore_entry_t entries[SOTFS_BINSTORE_MAX_ENTRIES];
} sotfs_binstore_header_t;

/* Look up a binary by name. Returns size (>0) and writes *offset_out, or a
 * negative errno (-2 ENOENT, -5 EIO). */
long binstore_lookup(const char *name, uint64_t *offset_out);

/* Read up to `cap` bytes of the named binary (from its start) into `buf`.
 * Returns bytes read (>0) or a negative errno. */
long binstore_read(const char *name, void *buf, size_t cap);

/* Boot-time self-test · logs region contents + a round-trip read of tcc.bin. */
void binstore_selftest(void);

#endif /* SOTFS_BINSTORE_H */
```

- [ ] **Step 4: Create `src/lucas/backends_binstore.c`**

```c
/*
 * sotOs · LUCAS · binstore backend (SP2).
 *
 * Reads the read-only binary blob region of sotfs.img via virtio_blk_read_sector,
 * mirroring backends_python_stdlib.c.  orch (single-threaded) calls these
 * functions directly (non-VFS) to load ELF bytes for ORCH_OP_SPAWN.
 */

#include <sotfs/binstore.h>
#include <sotfs/layout.h>
#include <sotfs/storage_virtio_blk.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static sotfs_binstore_header_t g_bs_header;
static int g_bs_initialized = 0;
static int g_bs_ready       = 0;

static int binstore_lazy_init(void)
{
    if (g_bs_initialized) return g_bs_ready ? 0 : -2;
    g_bs_initialized = 1;

    /* Header lives at SOTFS_BINSTORE_HEADER_OFFSET · read enough sectors to
     * cover sizeof(header), then memcpy. */
    _Static_assert(sizeof(sotfs_binstore_header_t) <= 8u * 512u,
                   "binstore header must fit in the sectors we read");
    uint8_t buf[8u * 512u];
    uint64_t base_sector = (uint64_t)SOTFS_BINSTORE_HEADER_OFFSET / 512u;
    size_t   nsect = (sizeof(sotfs_binstore_header_t) + 511u) / 512u;
    for (size_t s = 0; s < nsect; ++s) {
        if (virtio_blk_read_sector(base_sector + s, buf + s * 512u) != 0) {
            printf("[binstore] header read failed · sector=%lu\n",
                   (unsigned long)(base_sector + s));
            return -2;
        }
    }
    memcpy(&g_bs_header, buf, sizeof(g_bs_header));

    if (g_bs_header.magic != SOTFS_BINSTORE_MAGIC) {
        printf("[binstore] header magic mismatch · got 0x%x expected 0x%x · region not populated\n",
               g_bs_header.magic, SOTFS_BINSTORE_MAGIC);
        return -2;
    }
    if (g_bs_header.count == 0 || g_bs_header.count > SOTFS_BINSTORE_MAX_ENTRIES) {
        printf("[binstore] invalid count=%u\n", g_bs_header.count);
        return -2;
    }

    g_bs_ready = 1;
    printf("[binstore] ready · %u entr%s · region@%u\n",
           g_bs_header.count, g_bs_header.count == 1 ? "y" : "ies",
           (unsigned)SOTFS_BINSTORE_HEADER_OFFSET);
    for (uint32_t i = 0; i < g_bs_header.count; ++i) {
        printf("[binstore] entry '%s' · off=%lu size=%lu\n",
               g_bs_header.entries[i].name,
               (unsigned long)g_bs_header.entries[i].offset,
               (unsigned long)g_bs_header.entries[i].size);
    }
    return 0;
}

long binstore_lookup(const char *name, uint64_t *offset_out)
{
    if (binstore_lazy_init() != 0) return -2;
    if (!name) return -22;
    for (uint32_t i = 0; i < g_bs_header.count; ++i) {
        if (strncmp(g_bs_header.entries[i].name, name, SOTFS_BINSTORE_NAME_BYTES) == 0) {
            if (offset_out) *offset_out = g_bs_header.entries[i].offset;
            return (long)g_bs_header.entries[i].size;
        }
    }
    return -2; /* ENOENT */
}

long binstore_read(const char *name, void *buf, size_t cap)
{
    if (!buf || cap == 0) return -22;
    uint64_t off = 0;
    long size = binstore_lookup(name, &off);
    if (size < 0) return size;

    uint64_t want = (uint64_t)size;
    if (want > cap) want = cap;

    uint64_t disk_off = off;
    size_t   copied   = 0;
    static uint8_t sector_buf[512];
    while (copied < want) {
        uint64_t sector    = disk_off / 512u;
        size_t   inner_off = (size_t)(disk_off % 512u);
        if (virtio_blk_read_sector(sector, sector_buf) != 0) {
            printf("[binstore] read '%s' failed · sector=%lu\n",
                   name, (unsigned long)sector);
            return -5; /* EIO */
        }
        size_t chunk = 512 - inner_off;
        if (chunk > want - copied) chunk = want - copied;
        memcpy((uint8_t *)buf + copied, sector_buf + inner_off, chunk);
        copied   += chunk;
        disk_off += chunk;
    }
    return (long)copied;
}

void binstore_selftest(void)
{
    if (binstore_lazy_init() != 0) {
        printf("[binstore] selftest · region not populated\n");
        return;
    }
    uint8_t magic[4];
    long n = binstore_read("tcc.bin", magic, sizeof(magic));
    uint64_t off = 0;
    long size = binstore_lookup("tcc.bin", &off);
    if (n == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
        magic[2] == 'L' && magic[3] == 'F') {
        printf("[binstore] selftest tcc.bin · elf-magic OK · size=%lu\n",
               (unsigned long)size);
    } else {
        printf("[binstore] selftest tcc.bin · FAILED · n=%ld magic=%02x%02x%02x%02x\n",
               n, magic[0], magic[1], magic[2], magic[3]);
    }
}
```

- [ ] **Step 5: Make the new source compile into the lucas library**

`src/lucas/backends_python_stdlib.c` is built as part of the lucas sources. Find the lucas source list (the `add_library`/`target_sources` that lists `backends_python_stdlib.c`):

Run: `grep -rn "backends_python_stdlib.c" src/lucas/CMakeLists.txt`

Add `backends_binstore.c` immediately after `backends_python_stdlib.c` in that same list (same indentation/style).

- [ ] **Step 6: Create `scripts/build-binstore.sh`**

```bash
#!/usr/bin/env bash
# sotOs · bake binaries into the sotfs.img binstore region [28 MiB, 60 MiB).
# Mirror of include/sotfs/layout.h + include/sotfs/binstore.h · keep in sync.
#
# USAGE: bash scripts/build-binstore.sh <sotfs.img> <bin-path> [<bin-path>...]
# Entry name = basename of each <bin-path>.
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <sotfs.img> <bin>..." >&2
    exit 2
fi

IMG="$1"; shift

BIN_OFFSET=$((28 * 1024 * 1024))      # SOTFS_BINSTORE_HEADER_OFFSET
DATA_OFFSET=$((BIN_OFFSET + 4096))    # SOTFS_BINSTORE_DATA_OFFSET (4 KiB-aligned)

names=(); offs=(); sizes=()
cur=$DATA_OFFSET
for bin in "$@"; do
    [ -f "$bin" ] || { echo "[binstore-pack] missing $bin" >&2; exit 1; }
    name="$(basename "$bin")"
    size="$(stat -c %s "$bin")"
    # cur is 4 KiB-aligned · write in 4 KiB blocks (fast; dd handles a short tail).
    dd if="$bin" of="$IMG" bs=4096 seek=$((cur / 4096)) conv=notrunc status=none
    names+=("$name"); offs+=("$cur"); sizes+=("$size")
    cur=$(( (cur + size + 4095) / 4096 * 4096 ))   # advance, 4 KiB-aligned
    echo "[binstore-pack] $name · off=$((offs[-1])) size=$size"
done

python3 - "$IMG" "$BIN_OFFSET" "${#names[@]}" "${names[@]}" "${offs[@]}" "${sizes[@]}" <<'PY'
import struct, sys
img = sys.argv[1]
hdr_off = int(sys.argv[2])
count = int(sys.argv[3])
rest = sys.argv[4:]
names = rest[0:count]
offs  = rest[count:2*count]
sizes = rest[2*count:3*count]

MAGIC = 0x4e494253; VERSION = 1; MAX_ENTRIES = 16; NAME = 64
buf = struct.pack('<IIII', MAGIC, VERSION, count, 0)
for i in range(MAX_ENTRIES):
    if i < count:
        nm = names[i].encode()[:NAME].ljust(NAME, b'\x00')
        buf += nm + struct.pack('<QQ', int(offs[i]), int(sizes[i]))
    else:
        buf += b'\x00' * (NAME + 16)

with open(img, 'r+b') as f:
    f.seek(hdr_off)
    f.write(buf)
print(f"[binstore-pack] wrote header @ {hdr_off} · {count} entr" + ("y" if count == 1 else "ies"))
PY
```

Then: `chmod +x scripts/build-binstore.sh`

- [ ] **Step 7: Wire the packer into the image build**

In `src/CMakeLists.txt`, just after the `set(SOTFS_PACKER ...)` line, add:

```cmake
set(SOTFS_BINSTORE_PACKER "${CMAKE_SOURCE_DIR}/scripts/build-binstore.sh")
```

Inside `add_custom_target(sotfs-img ...)`, add a third `COMMAND` after the stdlib packer line:

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}"
```

(`${TCC_BIN}` is already a global CACHE FILEPATH set by `src/test/tcc-bin/CMakeLists.txt`.)

- [ ] **Step 8: Call the self-test at boot**

In `src/orch/bootstrap.c`, locate the virtio sector-0 block (around line 380-389, the `if (virtio_blk_present()) { ... virtio_blk_read_sector(0, bs_sotfs_sector0) ... }`). Immediately after that closing brace, add:

```c
    /* SP2 PR2 · binstore region self-test (binary blob region round-trip). */
    {
        extern void binstore_selftest(void);
        binstore_selftest();
    }
```

- [ ] **Step 9: Build, boot, verify the gate passes**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh`
Expected: `✓ SP2·binstore-selftest` PASS. Also expect in `/tmp/sp2.log` (capture via `just run-headless timeout=120 log=/tmp/sp2.log` if needed): `[binstore] ready · 1 entry · region@29360128` and `[binstore] entry 'tcc.bin' · off=29364224 size=423896`.

- [ ] **Step 10: Confirm baseline still green**

Run: `bash scripts/smoke-procd.sh`
Expected: exit 0 (TCC still loaded from CPIO in this PR; binstore is read-only diagnostic).

- [ ] **Step 11: Commit**

```bash
git add include/sotfs/binstore.h src/lucas/backends_binstore.c scripts/build-binstore.sh \
        src/CMakeLists.txt src/lucas/CMakeLists.txt src/orch/bootstrap.c scripts/smoke-l1-l8.sh
git commit -m "feat(sp2): binstore region · backend + packer + bake tcc.bin · boot self-test

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Unified `spawn_load_elf` resolver in orch

**Files:**
- Modify: `src/orch/main.c` (add `spawn_load_elf` helper near the `_cpio_archive` externs ~line 137; rewrite the SPAWN-handler lookup block ~line 570-579)
- Test: a diagnostic gate confirming the existing boot demos still resolve via CPIO, and TCC now resolves via binstore

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-procd.sh` `CHECKS=(...)`, add (permissive — matches any binary that the refactored handler resolves via the CPIO fallback; at boot the in-CPIO test fixtures spawned through `ORCH_OP_SPAWN` exercise this path):

```bash
  # SP2 PR3 · unified resolver · existing CPIO spawns still resolve
  "SP2·resolve-cpio:\\[spawn\\] load '[^']+' · source=cpio"
```

(Which boot binaries flow through the `ORCH_OP_SPAWN` handler edited below: confirm with `grep -n "ORCH_OP_SPAWN" src/sotshell/main.c` — the test fixtures and `tcc`/`python` commands use it. At least one in-CPIO fixture spawns at boot, so the permissive `source=cpio` line fires; `tcc.bin` itself now resolves `source=binstore` because the resolver tries binstore first.)

- [ ] **Step 2: Run to verify it fails**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: `✗ SP2·resolve-cpio (MISSING)` (the `[spawn] load ...` line does not exist yet).

- [ ] **Step 3: Add the resolver helper in `src/orch/main.c`**

Just below the externs at line 137-138 (`extern char _cpio_archive[]; extern char _cpio_archive_end[];`), add:

```c
#include <sotfs/binstore.h>

/* SP2 · unified ELF-source resolver.
 *   "/path"   → sotfs writable DPO graph (TCC-emitted ELFs)
 *   "name"    → binstore (migrated binaries) first, else CPIO fallback
 * On success returns 0, sets *out_bytes / *out_len, and *out_src (label).
 * For sotfs/binstore the bytes are read into a static transient buffer that
 * persists through validate+load (orch is single-threaded · safe).  For CPIO
 * *out_bytes points into the archive (no copy). */
#define ORCH_SPAWN_ELF_BUF_BYTES (1u * 1024u * 1024u)   /* covers tcc.bin (414 KiB) + emitted ELFs */
static uint8_t g_spawn_elf_buf[ORCH_SPAWN_ELF_BUF_BYTES];

static int spawn_load_elf(const char *name, const void **out_bytes,
                          unsigned long *out_len, const char **out_src)
{
    if (!name || !*name) return -1;

    if (name[0] == '/') {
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

    long bn = binstore_read(name, g_spawn_elf_buf, sizeof(g_spawn_elf_buf));
    if (bn > 0) {
        *out_bytes = g_spawn_elf_buf;
        *out_len   = (unsigned long)bn;
        *out_src   = "binstore";
        printf("[spawn] load '%s' · source=binstore · %ld bytes\n", name, bn);
        return 0;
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

- [ ] **Step 4: Rewrite the SPAWN-handler lookup block**

In `src/orch/main.c`, replace the CPIO lookup block (lines 570-579, from `unsigned long cpio_size =` through the `if (!elf_bytes) { ... break; }`) with:

```c
                const void *elf_bytes = NULL;
                unsigned long elf_size = 0;
                const char  *elf_src  = "?";
                if (spawn_load_elf(msg.binname, &elf_bytes, &elf_size, &elf_src) != 0) {
                    printf("[orch] SPAWN '%s' not found (binstore/sotfs/CPIO)\n", msg.binname);
                    seL4_Reply(seL4_MessageInfo_new(2, 0, 0, 0));
                    break;
                }
```

(The downstream `sotbox_init(elf_bytes, elf_size, ...)` call at line 593-596 is unchanged — it already takes `const void* + size`.)

- [ ] **Step 5: Build, boot, verify the gate passes**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: `✓ SP2·resolve-cpio` PASS (at least one in-CPIO fixture logged `source=cpio`). Also note `tcc.bin` now prints `[spawn] load 'tcc.bin' · source=binstore` (binstore wins for bare names — the CPIO copy is now redundant; Task 4 removes it).

- [ ] **Step 6: Confirm SP1 TCC gates still green (TCC now from binstore)**

Run: `bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh`
Expected: both exit 0, including `TCC·run-output` and `TCC·trusted-msyscall` — proving TCC loaded from binstore behaves identically to the CPIO copy.

- [ ] **Step 7: Commit**

```bash
git add src/orch/main.c scripts/smoke-procd.sh
git commit -m "feat(sp2): unified spawn_load_elf resolver · binstore -> graph -> CPIO

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Migrate TCC out of the CPIO into binstore

**Files:**
- Modify: `src/orch/CMakeLists.txt` (remove `${TCC_BIN}` from `ORCH_CHILD_BINS` line 45 and from the `MakeCPIO` `DEPENDS` line 65)
- Test: `TCC·from-binstore` gate in `scripts/smoke-procd.sh`

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-procd.sh` `CHECKS=(...)`, add (near the existing SP1 TCC gates at line 396-397):

```bash
  # SP2 PR4 · TCC migrated out of CPIO · loaded from binstore
  "TCC·from-binstore:\\[spawn\\] load 'tcc.bin' · source=binstore"
```

- [ ] **Step 2: Verify it already passes via binstore-first, then prove the CPIO copy is removable**

Run: `bash scripts/smoke-procd.sh`
Expected: `✓ TCC·from-binstore` already PASSes (Task 3's resolver tries binstore first). This task makes the CPIO copy *gone* so binstore is the only source.

- [ ] **Step 3: Remove `${TCC_BIN}` from the orch CPIO**

In `src/orch/CMakeLists.txt`:
- Delete the two comment lines + `"${TCC_BIN}")` at the end of the `set(ORCH_CHILD_BINS ...)` list (the SP1-PR1 block, currently lines 43-45). Make sure the previous list entry (`"${EXECMAP_TEST_BIN}"`) now closes the `set(...)` with `)`.
- Delete `"${TCC_BIN}"` from the `MakeCPIO(orch_archive.o ... DEPENDS ...)` list (currently line 65); ensure the line above it (`"${EXECMAP_TEST_BIN}"`) now closes with `)`.

- [ ] **Step 4: Build, boot, verify TCC still works loaded only from binstore**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: exit 0. `✓ TCC·from-binstore`, `✓ TCC·run-output`, `✓ TCC·trusted-msyscall` all PASS — TCC is now sourced exclusively from binstore (no CPIO copy). Optionally confirm the orch archive shrank: `ls -l build/projects/*/orch/*.cpio 2>/dev/null` or compare orch ELF size before/after (~414 KiB smaller).

- [ ] **Step 5: Confirm full baseline**

Run: `bash scripts/smoke-l1-l8.sh`
Expected: exit 0.

- [ ] **Step 6: Commit**

```bash
git add src/orch/CMakeLists.txt scripts/smoke-procd.sh
git commit -m "feat(sp2): migrate TCC from CPIO into binstore · TCC is now a sotfs binary

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Bump the writable DPO graph capacity for emitted ELFs

**Files:**
- Modify: `include/sotfs/graph.h` (raise `SOTFS_MAX_INODES`, `SOTFS_MAX_EDGES`, `SOTFS_MAX_BLOCKS`)
- Test: a diagnostic gate confirming the boot-planted files all fit at the new capacity (no ENOSPC)

- [ ] **Step 1: Add the failing gate**

The plant of `/agent_deception.py` prints `[plant] /agent_deception.py · 14894 bytes · inode=N`. At 64 blocks the graph is near-full; adding the SP2 emit source + an emitted ELF would ENOSPC. Add a gate asserting the SP2 emit source plants successfully (it is added in Task 6, but reserve the gate now to drive the capacity bump):

In `scripts/smoke-procd.sh` `CHECKS=(...)`, add:

```bash
  # SP2 PR5 · graph capacity bump · emit-source plants without ENOSPC
  "SP2·graph-cap:\\[plant\\] /st-hello-emit.c · [0-9]+ bytes · inode="
```

(The emit source itself is planted in Task 6; this gate stays red until Task 6, but the capacity headroom is the Task-5 deliverable. If you prefer a Task-5-local gate, instead assert a one-time boot log of the graph capacity — see Step 3 alternative.)

- [ ] **Step 2: Update `include/sotfs/graph.h`**

Change the three capacity macros (lines 7-9):

```c
#define SOTFS_MAX_INODES   48  /* SP2 · +8 over 40 · emit-source + emitted ELFs + headroom */
#define SOTFS_MAX_EDGES    96  /* SP2 · +32 over 64 · matches inode headroom */
#define SOTFS_MAX_BLOCKS   256 /* SP2 · 64 -> 256 (128 KiB writable) · room for TCC-emitted ELFs */
```

(BSS impact: graph grows from ~37.5 KiB to ~138 KiB in orch — acceptable.)

- [ ] **Step 3: Add a boot capacity log (Task-5-local proof)**

In `src/lucas/backends_sotfs.c`, in `lazy_init()` right after the graph is initialised (before the plant block at ~line 185), add:

```c
    printf("[sotfs] graph capacity · inodes=%d edges=%d blocks=%d (%d KiB writable)\n",
           SOTFS_MAX_INODES, SOTFS_MAX_EDGES, SOTFS_MAX_BLOCKS,
           (SOTFS_MAX_BLOCKS * SOTFS_BLOCK_SIZE) / 1024);
```

Add a matching gate in `scripts/smoke-l1-l8.sh` `CHECKS=(...)`:

```bash
  # SP2 PR5 · writable graph bumped to 256 blocks
  "SP2·graph-cap:\\[sotfs\\] graph capacity · inodes=48 edges=96 blocks=256"
```

- [ ] **Step 4: Build, boot, verify**

Run: `just build && bash scripts/smoke-l1-l8.sh`
Expected: `✓ SP2·graph-cap` PASS. Confirm the existing plants still succeed: `grep "\[plant\]" /tmp/sp2.log` shows `/runmain.o`, `/st-hello.c`, `/agent_deception.py` all with `inode=N` (no `ENOSPC`).

- [ ] **Step 5: Confirm baseline + simreboot persistence**

Run: `bash scripts/smoke-procd.sh`
Expected: exit 0. The WAL replay at the new capacity holds (more blocks, same replay logic).

- [ ] **Step 6: Commit**

```bash
git add include/sotfs/graph.h src/lucas/backends_sotfs.c scripts/smoke-l1-l8.sh
git commit -m "feat(sp2): bump sotfs graph 64->256 blocks for TCC-emitted ELFs

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: TCC emit-to-file (`tcc -o /tmp/out.elf src.c`) + plant the `_start` emit source

**Files:**
- Modify: `src/lucas/backends_sotfs.c` (plant `/st-hello-emit.c`, a freestanding `_start` source, in the boot-plant block ~line 215)
- Modify: `src/sotshell/main.c` (`cmd_tcc` ~line 1851 — parse `-o` emit mode)
- Modify: `src/sotshell/main.c` (demo_commands array ~line 2924 — add the boot-time emit command)
- Test: `TCC·emit-elf` gate in `scripts/smoke-procd.sh`

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-procd.sh` `CHECKS=(...)`, add:

```bash
  # SP2 PR6 · TCC emits a standalone ELF into the writable graph
  "TCC·emit-elf:\\[spawn\\] load '/tmp/sp2-hello.elf' · source=sotfs-graph · [0-9]+ bytes"
```

(The emitted ELF is read back from the graph by `run` in Task 7; this gate proves a non-empty ELF file landed in the graph. It goes green only after Task 7 wires `run`, so it may stay red until then — that is expected for a stacked plan; Task 6's own proof is the plant gate `SP2·graph-cap` from Task 5 plus the absence of a TCC compile error in the log.)

- [ ] **Step 2: Plant the `_start` emit source at boot**

In `src/lucas/backends_sotfs.c`, after the existing `/st-hello.c` plant (the `lucas_sotfs_plant("/st-hello.c", ...)` call ~line 215), add:

```c
    /* SP2 · freestanding source that DEFINES _start (no crt0) so `tcc -o`
     * emits a valid static EXEC with e_entry=_start (no runmain.o needed,
     * that is a `-run`-only stub).  Planted at sotfs /st-hello-emit.c · the
     * sotbox sees it as /tmp/st-hello-emit.c (sotfs mounts at /tmp). */
    static const char st_hello_emit_c[] =
        "/* st-hello-emit.c · freestanding · defines _start · no libc/crt0. */\n"
        "static long sc3(long n,long a,long b,long c){long r;\n"
        "  __asm__ volatile(\"syscall\":\"=a\"(r):\"a\"(n),\"D\"(a),\"S\"(b),\"d\"(c):\"rcx\",\"r11\",\"memory\");\n"
        "  return r;}\n"
        "void _start(void){ const char m[]=\"[sp2-hello] elf-run OK\\n\";\n"
        "  sc3(1,1,(long)m,sizeof(m)-1);   /* write(1,m,len) */\n"
        "  sc3(60,0,0,0);                  /* exit(0) */\n"
        "}\n";
    lucas_sotfs_plant("/st-hello-emit.c", st_hello_emit_c, sizeof(st_hello_emit_c) - 1);
```

- [ ] **Step 3: Teach `cmd_tcc` the `-o` emit mode**

In `src/sotshell/main.c`, in `cmd_tcc` (line 1851), after the leading-whitespace skip (after the second `if (!*path) { ... }` block, ~line 1862), insert emit-mode parsing and branch the argv build. Replace the fixed `argc/argv` construction (lines 1865-1905) with:

```c
    static orch_spawn_msg_t tcc_msg;
    memset(&tcc_msg, 0, sizeof(tcc_msg));
    strlcpy(tcc_msg.binname, "tcc.bin", ORCH_SPAWN_BINNAME_BYTES);
    tcc_msg.profile      = 0;
    tcc_msg.initial_tier = 0;
    tcc_msg.trusted      = 1;             /* the compiler runs trusted (SP1) */
    tcc_msg.pledge       = (uint64_t)-1;  /* PLEDGE_ALL */

    /* SP2 · emit mode:  tcc -o <out> <src>  →  argv=[tcc,-nostdlib,-o,<out>,<src>]
     * legacy -run mode:  tcc <src>          →  argv=[tcc,-B/tmp,-nostdlib,-run,<src>] */
    const char *tcc_argv[5];
    char out_buf[64];
    if (strncmp(path, "-o ", 3) == 0) {
        const char *p = path + 3;
        while (*p == ' ') ++p;
        /* out token */
        int oi = 0;
        while (*p && *p != ' ' && oi < (int)sizeof(out_buf) - 1) out_buf[oi++] = *p++;
        out_buf[oi] = '\0';
        while (*p == ' ') ++p;             /* p now at <src> */
        if (!*out_buf || !*p) {
            printf("usage: tcc -o <out.elf> <src.c>\n");
            return -1;
        }
        tcc_argv[0] = "tcc"; tcc_argv[1] = "-nostdlib"; tcc_argv[2] = "-o";
        tcc_argv[3] = out_buf; tcc_argv[4] = p;
    } else {
        tcc_argv[0] = "tcc"; tcc_argv[1] = "-B/tmp"; tcc_argv[2] = "-nostdlib";
        tcc_argv[3] = "-run"; tcc_argv[4] = path;
    }
    tcc_msg.argc = 5;

    size_t off = 0;
    int truncated = 0;
    for (int ai = 0; ai < 5; ++ai) {
        size_t l = strlen(tcc_argv[ai]) + 1;
        if (off + l > ORCH_SPAWN_ARGV_BYTES) { truncated = 1; break; }
        memcpy(tcc_msg.argv_pool + off, tcc_argv[ai], l);
        off += l;
    }
    if (truncated) {
        printf("[tcc] WARNING · argv truncated · path too long\n");
        return -1;
    }
```

Leave the MR-marshalling + `seL4_Call` block (lines 1906-1918) unchanged, but update the final success `printf` to report the mode:

```c
    printf("[tcc] spawn OK · trusted tier-0 · argv=[%s,%s,%s,%s,%s]\n",
           tcc_argv[0], tcc_argv[1], tcc_argv[2], tcc_argv[3], tcc_argv[4]);
```

- [ ] **Step 4: Add the boot-time emit command**

In `src/sotshell/main.c`, in the `demo_commands` array (just after the existing `"tcc /tmp/st-hello.c",` entry ~line 2924), add:

```c
        /* SP2 · emit a standalone ELF from the freestanding _start source. */
        "tcc -o /tmp/sp2-hello.elf /tmp/st-hello-emit.c",
```

- [ ] **Step 5: Build, boot, verify the emit ran without a TCC error**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: in `/tmp/sp2.log`, `[tcc] spawn OK · ... argv=[tcc,-nostdlib,-o,/tmp/sp2-hello.elf,/tmp/st-hello-emit.c]` and no `[lucas] elf:` error from the TCC process. The `TCC·emit-elf` gate stays red until Task 7 (which reads the file back); that is expected.

- [ ] **Step 6: Commit**

```bash
git add src/lucas/backends_sotfs.c src/sotshell/main.c scripts/smoke-procd.sh
git commit -m "feat(sp2): tcc -o emit mode + plant freestanding _start emit source

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 7: `run /tmp/x.elf` command + end-to-end emit→run gate

**Files:**
- Modify: `src/sotshell/main.c` (add `cmd_run`; register in `run_command` dispatch ~line 2452)
- Modify: `src/sotshell/main.c` (demo_commands array — add the boot-time `run` command after the emit command)
- Test: `RUN·sotfs-elf-output` gate (and `TCC·emit-elf` from Task 6 goes green) in `scripts/smoke-procd.sh`

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-procd.sh` `CHECKS=(...)`, add:

```bash
  # SP2 PR7 · emitted ELF loads from sotfs graph and executes (untrusted)
  "RUN·sotfs-elf-output:\\[sp2-hello\\] elf-run OK"
```

- [ ] **Step 2: Run to verify it fails**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: `✗ RUN·sotfs-elf-output (MISSING)` (no `run` command yet).

- [ ] **Step 3: Add `cmd_run` in `src/sotshell/main.c`**

Add this function next to `cmd_tcc` (e.g. just after `cmd_tcc` ends ~line 1919):

```c
/* SP2 · run a standalone ELF from sotfs (writable graph) as a NEW UNTRUSTED
 * sotbox.  Emitted ELFs run from their own .text, so their syscalls have RIP
 * inside .text → MSYSCALL does not fire and the sentinel observes them as an
 * ordinary subject (may score + promote).  trusted is reserved for tcc -run. */
static int cmd_run(seL4_CPtr orch_ep, const char *path)
{
    while (*path == ' ') ++path;
    if (!*path || path[0] != '/') {
        printf("usage: run /tmp/<elf> [args...]\n");
        return -1;
    }
    /* Split <path> from any trailing args (args ignored for SP2's argv[0]-only
     * milestone; extra tokens are still packed so future programs see them). */
    char pbuf[64];
    int pi = 0;
    while (path[pi] && path[pi] != ' ' && pi < (int)sizeof(pbuf) - 1) {
        pbuf[pi] = path[pi]; ++pi;
    }
    pbuf[pi] = '\0';

    /* basename for argv[0]. */
    const char *base = pbuf;
    for (const char *q = pbuf; *q; ++q) if (*q == '/') base = q + 1;

    static orch_spawn_msg_t run_msg;
    memset(&run_msg, 0, sizeof(run_msg));
    strlcpy(run_msg.binname, pbuf, ORCH_SPAWN_BINNAME_BYTES);
    run_msg.argc         = 1;
    run_msg.profile      = 0;
    run_msg.initial_tier = 0;
    run_msg.trusted      = 0;             /* observed · NOT pinned */
    run_msg.pledge       = (uint64_t)-1; /* PLEDGE_ALL */

    size_t off = 0;
    size_t l = strlen(base) + 1;
    if (l > ORCH_SPAWN_ARGV_BYTES) { printf("[run] argv too long\n"); return -1; }
    memcpy(run_msg.argv_pool + off, base, l);

    size_t nw = sizeof(run_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&run_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) {
        printf("[run] spawn '%s' failed · rc=%lu\n", pbuf, (unsigned long)rc);
        return 1;
    }
    printf("[run] spawn OK · untrusted · %s\n", pbuf);
    return 0;
}
```

- [ ] **Step 4: Register `run` in the dispatch chain**

In `src/sotshell/main.c`, in `run_command` near the other `strcmp(cmd, ...)` dispatches (the block ~line 2444-2452 and the `tcc` dispatch ~line 2696), add a `run` case in the same style as the `tcc` one:

```c
    if (strcmp(cmd, "run") == 0) {
        const char *rest = (line[i] == ' ') ? line + i + 1 : "";
        return cmd_run(orch_ep, rest);
    }
```

- [ ] **Step 5: Add the boot-time run command**

In the `demo_commands` array, immediately after the Task-6 emit entry, add:

```c
        /* SP2 · run the just-emitted standalone ELF from sotfs (untrusted). */
        "run /tmp/sp2-hello.elf",
```

(Ordering matters: the emit command must run before the run command; the array is executed sequentially.)

- [ ] **Step 6: Build, boot, verify both gates pass**

Run: `just build && bash scripts/smoke-procd.sh`
Expected: `✓ TCC·emit-elf` and `✓ RUN·sotfs-elf-output` both PASS. The log shows the full chain:
```
[tcc] spawn OK · ... -o,/tmp/sp2-hello.elf,/tmp/st-hello-emit.c
[run] spawn OK · untrusted · /tmp/sp2-hello.elf
[spawn] load '/tmp/sp2-hello.elf' · source=sotfs-graph · N bytes
[lucas] elf: valid 64-bit x86_64 EXEC, entry=0x..., phnum=...
[sp2-hello] elf-run OK
```

- [ ] **Step 7: Confirm full baseline (both suites)**

Run: `bash scripts/smoke-l1-l8.sh && bash scripts/smoke-procd.sh`
Expected: both exit 0 — SP1 TCC gates, SP2 gates, and all baseline gates green.

- [ ] **Step 8: Commit**

```bash
git add src/sotshell/main.c scripts/smoke-procd.sh
git commit -m "feat(sp2): run command · load+execute emitted ELF from sotfs (untrusted)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 8: Closure — HORIZON + CHANGELOG + tag

**Files:**
- Modify: `docs/HORIZON.md` (roadmap row + closure subsection)
- Modify: `CHANGELOG.md`

- [ ] **Step 1: HORIZON closure subsection**

In `docs/HORIZON.md`, add a closure subsection mirroring the SP1 format (the "TCC -run in-sotOs arc (SP1)" block near the file end). Cover: image grown 32→64 MiB and repartitioned (stdlib/binstore/WAL); the read-only `binstore` region + backend (`backends_binstore.c`, ADR-010 pattern); the unified `spawn_load_elf` resolver (binstore→graph→CPIO); TCC migrated out of the CPIO into binstore; writable graph 64→256 blocks; `tcc -o` emit + untrusted `run`; gates `BINSTORE·selftest`, `TCC·from-binstore`, `TCC·emit-elf`, `RUN·sotfs-elf-output`. Note queued siblings **SP2-migración** (busybox/CPython/shell/sto → binstore + CPIO shrink; the 32 MiB binstore region is pre-provisioned for CPython) and **SP3** (dev loop). Update the final `*End of HORIZON.md ...*` line's date/summary.

- [ ] **Step 2: CHANGELOG entry**

In `CHANGELOG.md`, add a `v0.33.0-tcc-emit` section (confirm the version vs the queued `v0.33.0-tcc-libc` musl arc — if it would collide, use `v0.34.0-tcc-emit`) summarising the seven feature PRs above.

- [ ] **Step 3: Final full verification**

Run: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh && bash scripts/smoke-procd.sh`
Expected: clean build from a fresh 64 MiB image; both suites exit 0.

- [ ] **Step 4: Commit**

```bash
git add docs/HORIZON.md CHANGELOG.md
git commit -m "docs(sp2): HORIZON + CHANGELOG closure · v0.33.0-tcc-emit

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 5: Super-PR + tag (per the project release workflow)**

Follow the stacked-PR → release-branch super-PR squashed to main → version tag → close+prune workflow. Tag `v0.33.0-tcc-emit` (or `v0.34.0-tcc-emit`).

---

## Self-Review · spec coverage

| Spec requirement (§1.2) | Task |
|---|---|
| (1) grow + repartition image to 64 MiB | Task 1 |
| (2) binstore region + backend + bake | Task 2 |
| (3) unified spawn resolver | Task 3 |
| (4) migrate TCC into binstore | Task 4 |
| (5) writable-graph bump | Task 5 |
| (6) TCC emit-to-file | Task 6 |
| (6) `run` command (untrusted) | Task 7 |
| (7) always-on boot gates | Task 2 (`BINSTORE·selftest`), Task 4 (`TCC·from-binstore`), Task 6/7 (`TCC·emit-elf`, `RUN·sotfs-elf-output`) |
| trust model (`run` untrusted; `trusted` = JIT only) | Task 7 (`run_msg.trusted = 0`) |
| baseline + SP1 TCC gates every PR | Conventions + each task's verify step |
| closure (HORIZON/CHANGELOG/tag) | Task 8 |

**Known stacked-gate note:** `TCC·emit-elf` (added in Task 6) only goes green once Task 7 reads the emitted file back via `run`. This is intentional for a stacked plan — Task 6's local proof is the absence of a TCC compile error + the `/st-hello-emit.c` plant; Task 7 closes the loop. An executor running tasks strictly in order will see it red after Task 6 and green after Task 7.
