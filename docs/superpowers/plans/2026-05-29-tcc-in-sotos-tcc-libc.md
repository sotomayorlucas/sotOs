# v0.34.0-tcc-libc Implementation Plan (musl-linked `tcc -o` emit)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let `tcc -o out.elf src.c` compile a hosted C program (`#include <stdio.h>`, `printf`) linking musl libc — entirely inside sotOs — by delivering a musl sysroot as a real browsable `/usr` filesystem.

**Architecture:** Grow the image to 80 MiB + relocate WAL + add a read-only sysroot region `[60,76 MiB)` holding a serialized musl directory tree (`external/musllibc/include` → `/usr/include`, `libc.a`/crt/`libtcc1.a` → `/usr/lib`). A new directory-tree VFS backend (`backends_sysroot.c`, open/read/stat/getdents) mounts it at `/usr`. `cmd_tcc` becomes a passthrough tokenizer injecting the sysroot search paths + loadability flags. Graph bumped 256→1024 for the larger hosted ELF.

**Tech Stack:** C (seL4/LUCAS VFS backends), CMake + ninja, python3 packer (tree serialization), QEMU boot-gate testing, regression-delta criterion.

**Spec:** `docs/superpowers/specs/2026-05-29-tcc-in-sotos-tcc-libc-design.md`

---

## Conventions for every task

- **Build:** `just build` (Bash `timeout: 600000`). Fresh image: `rm -f build/images/sotfs.img && just build`.
- **Boot + capture:** `just run-headless timeout=120 log=/tmp/libc.log`.
- **Gates:** `"label:regex"` in `CHECKS=(...)` of `scripts/smoke-l1-l8.sh` / `scripts/smoke-procd.sh`; `bash scripts/smoke-*.sh`. TDD = add gate → build → boot → confirm fail → implement → confirm pass → commit.
- **Regression-delta success** (NOT exit 0; pre-existing fails per `project_sandbox_smoke_baseline`). Must-stay-green: `TCC·run-output`, `TCC·trusted-msyscall`, `TCC·from-binstore`, `TCC·emit-elf`, `RUN·sotfs-elf-output`, `SP2·*`, WAL replay, `STRESS·simreboot-10x`, stdlib/Python gates.
- Commit with the Co-Authored-By: Claude Opus 4.8 trailer.
- **musl artifacts:** headers committed at `external/musllibc/include/` (181 .h, 912 KB). `libc.a` + `crt1/crti/crtn.o` are BUILD OUTPUTS at `build/projects/musllibc/build-temp/stage/lib/` — the packer (Task 3) sources them there, so the sysroot target must DEPEND on the `musllibc` build.

---

## Task 1: Grow image to 80 MiB + sysroot region + relocate WAL

**Files:** `include/sotfs/layout.h`, `src/CMakeLists.txt`, `scripts/smoke-l1-l8.sh`

- [ ] **Step 1: Add the failing gate**

In `scripts/smoke-l1-l8.sh` `CHECKS=(...)`:

```bash
  # tcc-libc PR1 · WAL relocated to 76 MiB after image grew to 80 MiB
  "LIBC·wal-offset:\\[wal\\] init · backend capacity=[0-9]+ bytes · WAL offset=79691776"
```

(79691776 = 76 × 1024 × 1024.)

- [ ] **Step 2: Verify fail** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh` → MISSING (WAL still at 60 MiB = 62914560).

- [ ] **Step 3: Update `include/sotfs/layout.h`**

Change `SOTFS_IMG_TOTAL_BYTES` and `SOTFS_WAL_OFFSET`, and add the sysroot region macros. Replace the macro block (the `SOTFS_IMG_TOTAL_BYTES` line through `SOTFS_WAL_REGION_BYTES`) with:

```c
#define SOTFS_IMG_TOTAL_BYTES        (80u * 1024u * 1024u)   /* tcc-libc · grown 64 -> 80 MiB */
#define SOTFS_STDLIB_HEADER_OFFSET   0u
#define SOTFS_STDLIB_ZIP_OFFSET      4096u
#define SOTFS_STDLIB_REGION_BYTES    (28u * 1024u * 1024u)
#define SOTFS_STDLIB_MAX_BYTES       (SOTFS_STDLIB_REGION_BYTES - SOTFS_STDLIB_ZIP_OFFSET)
/* SP2 · read-only binary blob region (binstore) · [28 MiB, 60 MiB). */
#define SOTFS_BINARIES_OFFSET        (28u * 1024u * 1024u)
#define SOTFS_BINARIES_REGION_BYTES  (32u * 1024u * 1024u)
#define SOTFS_BINSTORE_HEADER_OFFSET SOTFS_BINARIES_OFFSET
#define SOTFS_BINSTORE_DATA_OFFSET   (SOTFS_BINARIES_OFFSET + 4096u)
/* tcc-libc · read-only musl sysroot tree · [60 MiB, 76 MiB). */
#define SOTFS_SYSROOT_OFFSET         (60u * 1024u * 1024u)
#define SOTFS_SYSROOT_REGION_BYTES   (16u * 1024u * 1024u)
#define SOTFS_SYSROOT_HEADER_OFFSET  SOTFS_SYSROOT_OFFSET
#define SOTFS_SYSROOT_DATA_OFFSET    (SOTFS_SYSROOT_OFFSET + 64u * 1024u)  /* 64 KiB header+table area */
#define SOTFS_WAL_OFFSET             (76u * 1024u * 1024u)   /* tcc-libc · moved 60 -> 76 MiB */
#define SOTFS_WAL_REGION_BYTES       (4u * 1024u * 1024u)
```

Update the file's header comment block to the new five-region layout (stdlib / binstore / sysroot / WAL).

- [ ] **Step 4: CMake truncate 64M → 80M**

In `src/CMakeLists.txt` `add_custom_target(sotfs-img ...)`, change `truncate -s 64M` → `truncate -s 80M`, and update the `COMMENT` to `"... 80 MiB layout · [0..28M)=stdlib, [28..60M)=binstore, [60..76M)=sysroot, [76..80M)=WAL"`.

- [ ] **Step 5: Build, boot, verify** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-l1-l8.sh`: `✓ LIBC·wal-offset`; `ls -l build/images/sotfs.img` == 83886080 bytes. Then `bash scripts/smoke-procd.sh`: WAL replay + `STRESS·simreboot-10x` PASS over the relocated WAL (VBLK_CAPACITY auto-derives from `SOTFS_IMG_TOTAL_BYTES`). If simreboot fails, STOP/report.

- [ ] **Step 6: Commit**

```bash
git add include/sotfs/layout.h src/CMakeLists.txt scripts/smoke-l1-l8.sh
git commit -m "feat(tcc-libc): grow sotfs.img 64->80 MiB · sysroot region [60,76) · WAL->76 MiB

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Build + commit `libtcc1.a`

**Files:** `src/test/tcc-bin/libtcc1.a` (new, committed), `.gitignore`, `src/test/tcc-bin/VENDOR.md`

- [ ] **Step 1: Build `libtcc1.a` from the pinned TinyCC commit (full `make`)**

Run (the VENDOR.md container recipe — full `make`, which produces `libtcc1.a` + `runmain.o`):

```bash
podman run --rm -v "$PWD/src/test/tcc-bin:/out:Z" docker.io/library/alpine:latest sh -c '
  apk add --no-cache git build-base
  cd /tmp && git clone https://github.com/TinyCC/tinycc tinycc && cd tinycc
  git checkout 3b1fe97a596a7c69e693e962f4fe9b35128b68fd
  ./configure --cpu=x86_64 --extra-cflags="-static -fno-pie" --extra-ldflags="-static -no-pie"
  make -j4
  cp libtcc1.a /out/libtcc1.a
'
```

Expected: `src/test/tcc-bin/libtcc1.a` exists. Verify: `ar t src/test/tcc-bin/libtcc1.a | head` lists `.o` members; `file src/test/tcc-bin/libtcc1.a` → `current ar archive`.

- [ ] **Step 2: Exempt from `.gitignore`** — add a `!src/test/tcc-bin/libtcc1.a` negation rule next to the existing `!...runmain.o` rule (the repo gitignores `*.a`/`*.o` project-wide). Confirm `git status` shows `libtcc1.a` as trackable.

- [ ] **Step 3: Document in VENDOR.md** — append a `libtcc1.a` provenance section (sha256 + size + the full-`make` recipe above), mirroring the existing `runmain.o` section.

- [ ] **Step 4: Commit**

```bash
git add -f src/test/tcc-bin/libtcc1.a
git add .gitignore src/test/tcc-bin/VENDOR.md
git commit -m "feat(tcc-libc): vendor libtcc1.a (full TinyCC make · pinned 3b1fe97) for hosted linking

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Sysroot packer (`scripts/build-sysroot.sh`)

**Files:** Create `scripts/build-sysroot.sh`; Modify `src/CMakeLists.txt` (invoke it + DEPEND on musllibc build); `include/sotfs/sysroot.h` (new — shared format, also used by Task 4).

- [ ] **Step 1: Create `include/sotfs/sysroot.h`** (the on-disk format, shared by packer + backend)

```c
#ifndef SOTFS_SYSROOT_H
#define SOTFS_SYSROOT_H
/*
 * sotOs · musl sysroot region format (tcc-libc).
 * Read-only directory tree baked into sotfs.img [60,76 MiB), mounted at /usr.
 * Header at SOTFS_SYSROOT_HEADER_OFFSET, entry table immediately after, file
 * data 4-KiB-aligned from SOTFS_SYSROOT_DATA_OFFSET.  One entry per directory
 * AND per file; the tree is implicit in the `path` strings (parent = path
 * minus its last component).
 */
#include <stdint.h>

#define SOTFS_SYSROOT_MAGIC        0x52535953u   /* "SYSR" on disk (bytes 53 59 53 52) */
#define SOTFS_SYSROOT_VERSION      1u
#define SOTFS_SYSROOT_MAX_ENTRIES  384            /* 181 headers + ~30 dirs + lib + headroom */
#define SOTFS_SYSROOT_PATH_BYTES   128

#define SOTFS_SYSROOT_TYPE_DIR  0u
#define SOTFS_SYSROOT_TYPE_FILE 1u

typedef struct sotfs_sysroot_entry {
    char     path[SOTFS_SYSROOT_PATH_BYTES];  /* relative to /usr, e.g. "include/sys/stat.h" */
    uint32_t type;                            /* DIR or FILE */
    uint32_t _pad;
    uint64_t offset;                          /* absolute image byte offset (0 for dir) */
    uint64_t size;                            /* file size (0 for dir) */
} sotfs_sysroot_entry_t;   /* 152 bytes */

typedef struct sotfs_sysroot_header {
    uint32_t magic;     /* SOTFS_SYSROOT_MAGIC */
    uint32_t version;
    uint32_t count;     /* number of valid entries */
    uint32_t _pad;
} sotfs_sysroot_header_t;

#endif /* SOTFS_SYSROOT_H */
```

- [ ] **Step 2: Create `scripts/build-sysroot.sh`**

```bash
#!/usr/bin/env bash
# sotOs · bake the musl sysroot tree into sotfs.img [60,76 MiB).
# Mirror of include/sotfs/layout.h + include/sotfs/sysroot.h · keep in sync.
# USAGE: bash scripts/build-sysroot.sh <sotfs.img> <include-dir> <lib-dir>
#   <include-dir> → /usr/include (recursive);  <lib-dir> files → /usr/lib (flat)
set -euo pipefail
[ "$#" -eq 3 ] || { echo "usage: $0 <sotfs.img> <include-dir> <lib-dir>" >&2; exit 2; }
IMG="$1"; INC="$2"; LIB="$3"

python3 - "$IMG" "$INC" "$LIB" <<'PY'
import os, struct, sys
img, inc_dir, lib_dir = sys.argv[1], sys.argv[2], sys.argv[3]

SYSROOT_OFFSET = 60 * 1024 * 1024           # SOTFS_SYSROOT_OFFSET
DATA_OFFSET    = SYSROOT_OFFSET + 64 * 1024 # SOTFS_SYSROOT_DATA_OFFSET
REGION_END     = SYSROOT_OFFSET + 16 * 1024 * 1024
MAGIC, VERSION = 0x52535953, 1
MAX_ENTRIES, NAME = 384, 128
DIR, FILE = 0, 1

entries = []   # (path, type, offset, size)
blobs   = []   # (offset, bytes)
cur = DATA_OFFSET

def add_dir(relpath):
    entries.append((relpath, DIR, 0, 0))

def add_file(relpath, data):
    global cur
    off = cur
    blobs.append((off, data))
    entries.append((relpath, FILE, off, len(data)))
    cur = (off + len(data) + 4095) // 4096 * 4096   # 4 KiB-align next

# /usr/include tree (recursive)
add_dir("include")
for root, dirs, files in os.walk(inc_dir):
    rel = os.path.relpath(root, inc_dir)
    base = "include" if rel == "." else "include/" + rel.replace(os.sep, "/")
    for d in sorted(dirs):
        add_dir(base + "/" + d)
    for f in sorted(files):
        with open(os.path.join(root, f), "rb") as fh:
            add_file(base + "/" + f, fh.read())

# /usr/lib flat (libc.a, crt1.o, crti.o, crtn.o, libtcc1.a)
add_dir("lib")
for f in sorted(os.listdir(lib_dir)):
    p = os.path.join(lib_dir, f)
    if os.path.isfile(p):
        with open(p, "rb") as fh:
            add_file("lib/" + f, fh.read())

assert len(entries) <= MAX_ENTRIES, f"too many entries: {len(entries)} > {MAX_ENTRIES}"
assert cur <= REGION_END, f"sysroot overflows region: {cur} > {REGION_END}"
for p, *_ in entries:
    assert len(p.encode()) < NAME, f"path too long: {p}"

# header + entry table at SYSROOT_OFFSET
hdr = struct.pack('<IIII', MAGIC, VERSION, len(entries), 0)
tbl = b''
for path, typ, off, size in entries:
    tbl += path.encode().ljust(NAME, b'\x00') + struct.pack('<IIQQ', typ, 0, off, size)

with open(img, 'r+b') as fh:
    fh.seek(SYSROOT_OFFSET); fh.write(hdr + tbl)
    for off, data in blobs:
        fh.seek(off); fh.write(data)
print(f"[sysroot-pack] {len(entries)} entries · data ends @ {cur} ({(cur-SYSROOT_OFFSET)//1024} KiB used of 16384)")
PY
```

Then `chmod +x scripts/build-sysroot.sh`.

- [ ] **Step 3: Wire into the build** — in `src/CMakeLists.txt`, after the binstore packer line, add:

```cmake
    COMMAND bash "${CMAKE_SOURCE_DIR}/scripts/build-sysroot.sh" "${SOTFS_IMG_PATH}"
            "${CMAKE_SOURCE_DIR}/external/musllibc/include"
            "${CMAKE_BINARY_DIR}/projects/musllibc/build-temp/stage/lib"
```

Confirm the musllibc lib path: `grep -rn "musllibc" src/CMakeLists.txt settings.cmake` and verify `libc.a`/`crt1.o`/`crti.o`/`crtn.o` land there after a build; if the path differs, use the actual one. **Also copy `libtcc1.a` into that lib dir before packing** (so `/usr/lib/libtcc1.a` exists) — add a `COMMAND ${CMAKE_COMMAND} -E copy "${TCC_BIN_DIR}/libtcc1.a" "<lib-dir>/libtcc1.a"` before the sysroot packer, or pass libtcc1.a's dir. Ensure the `sotfs-img` target DEPENDS on the musllibc build target so the lib artifacts exist first.

- [ ] **Step 4: Build + verify the packer** — `rm -f build/images/sotfs.img && just build` → `[sysroot-pack] N entries · data ends @ ...`. Self-test the bytes: `python3 -c "import struct;f=open('build/images/sotfs.img','rb');f.seek(60*1024*1024);print(struct.unpack('<IIII',f.read(16)))"` → `(0x52535953, 1, N, 0)`.

- [ ] **Step 5: Commit** — `git add scripts/build-sysroot.sh include/sotfs/sysroot.h src/CMakeLists.txt` + `feat(tcc-libc): sysroot packer · bake musl include tree + lib into [60,76)`.

---

## Task 4: Sysroot VFS backend mounted at `/usr`

**Files:** Create `src/lucas/backends_sysroot.c` + its header; Modify `src/lucas/CMakeLists.txt` (add source), `src/lucas/vfs.c` (mount slot 7).

- [ ] **Step 1: Add the failing gate**

```bash
  # tcc-libc PR4 · sysroot backend mounted, header read-back + getdents
  "LIBC·sysroot-ready:\\[sysroot\\] ready · [0-9]+ entries · mounted /usr"
```

- [ ] **Step 2: Verify fail** — `just build && bash scripts/smoke-l1-l8.sh` → MISSING.

- [ ] **Step 3: Create `src/lucas/backends_sysroot.c`** (mirror `backends_python_stdlib.c`; entry table cached; `getdents` by parent-filter)

```c
/*
 * sotOs · LUCAS · musl sysroot VFS backend (tcc-libc).
 * Mounts the read-only musl tree at "/usr": /usr/include/* + /usr/lib/*.
 * Reads the entry table once (lazy-init) and serves open/read/stat/getdents
 * from the baked tree in sotfs.img [60,76 MiB) via virtio_blk_read_sector.
 */
#include <lucas/vfs.h>
#include <sotfs/layout.h>
#include <sotfs/sysroot.h>
#include <sotfs/storage_virtio_blk.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

static sotfs_sysroot_header_t g_hdr;
static sotfs_sysroot_entry_t  g_entries[SOTFS_SYSROOT_MAX_ENTRIES];
static int g_initialized = 0, g_ready = 0;

static int sysroot_lazy_init(void)
{
    if (g_initialized) return g_ready ? 0 : -2;
    g_initialized = 1;

    uint8_t sec[512];
    uint64_t base = (uint64_t)SOTFS_SYSROOT_HEADER_OFFSET / 512u;
    if (virtio_blk_read_sector(base, sec) != 0) return -2;
    memcpy(&g_hdr, sec, sizeof(g_hdr));
    if (g_hdr.magic != SOTFS_SYSROOT_MAGIC) {
        printf("[sysroot] magic mismatch · got 0x%x · region not populated\n", g_hdr.magic);
        return -2;
    }
    if (g_hdr.count == 0 || g_hdr.count > SOTFS_SYSROOT_MAX_ENTRIES) return -2;

    /* Entry table follows the 16-byte header at SOTFS_SYSROOT_HEADER_OFFSET. */
    uint64_t tbl_off  = (uint64_t)SOTFS_SYSROOT_HEADER_OFFSET + sizeof(g_hdr);
    size_t   tbl_size = g_hdr.count * sizeof(sotfs_sysroot_entry_t);
    uint8_t *dst = (uint8_t *)g_entries;
    size_t got = 0;
    while (got < tbl_size) {
        uint64_t off = tbl_off + got;
        if (virtio_blk_read_sector(off / 512u, sec) != 0) return -2;
        size_t inner = (size_t)(off % 512u);
        size_t chunk = 512 - inner;
        if (chunk > tbl_size - got) chunk = tbl_size - got;
        memcpy(dst + got, sec + inner, chunk);
        got += chunk;
    }
    g_ready = 1;
    printf("[sysroot] ready · %u entries · mounted /usr\n", g_hdr.count);
    return 0;
}

/* Strip the leading '/' the VFS layer leaves on the mount-relative suffix. */
static const char *rel(const char *path) { return (path[0] == '/') ? path + 1 : path; }

static const sotfs_sysroot_entry_t *find(const char *relpath)
{
    for (uint32_t i = 0; i < g_hdr.count; ++i)
        if (strncmp(g_entries[i].path, relpath, SOTFS_SYSROOT_PATH_BYTES) == 0)
            return &g_entries[i];
    return NULL;
}

struct sysroot_handle { bool in_use; int entry_idx; };
#define SYSROOT_MAX_HANDLES 16
static struct sysroot_handle g_handles[SYSROOT_MAX_HANDLES];

static int op_open(void *b, const char *path, int flags, uint32_t mode, void **out)
{
    (void)b; (void)flags; (void)mode;
    if (sysroot_lazy_init() != 0) return -2;
    const char *r = rel(path);
    const sotfs_sysroot_entry_t *e = (*r == '\0') ? NULL : find(r);
    if (!e && *r != '\0') return -2;        /* ENOENT */
    int idx = e ? (int)(e - g_entries) : -1; /* -1 = the /usr root dir */
    for (int i = 0; i < SYSROOT_MAX_HANDLES; ++i)
        if (!g_handles[i].in_use) {
            g_handles[i].in_use = true; g_handles[i].entry_idx = idx;
            *out = &g_handles[i]; return 0;
        }
    return -24; /* EMFILE */
}

static int op_close(void *b, void *h)
{ (void)b; if (h) ((struct sysroot_handle *)h)->in_use = false; return 0; }

static int64_t op_read(void *b, void *h, void *buf, size_t count, int64_t cursor)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use || hd->entry_idx < 0) return -9;
    const sotfs_sysroot_entry_t *e = &g_entries[hd->entry_idx];
    if (e->type != SOTFS_SYSROOT_TYPE_FILE) return -21; /* EISDIR */
    if (cursor < 0) return -22;
    if ((uint64_t)cursor >= e->size) return 0;
    uint64_t remaining = e->size - (uint64_t)cursor;
    if ((uint64_t)count > remaining) count = (size_t)remaining;
    uint64_t disk = e->offset + (uint64_t)cursor;
    size_t copied = 0; static uint8_t sec[512];
    while (copied < count) {
        uint64_t s = disk / 512u; size_t inner = (size_t)(disk % 512u);
        if (virtio_blk_read_sector(s, sec) != 0) return -5;
        size_t chunk = 512 - inner;
        if (chunk > count - copied) chunk = count - copied;
        memcpy((uint8_t *)buf + copied, sec + inner, chunk);
        copied += chunk; disk += chunk;
    }
    return (int64_t)copied;
}

static void fill_stat(const sotfs_sysroot_entry_t *e, struct lx_stat *out)
{
    memset(out, 0, sizeof(*out));
    if (!e || e->type == SOTFS_SYSROOT_TYPE_DIR) {
        out->st_mode = LX_S_IFDIR | 0555; out->st_nlink = 2;
    } else {
        out->st_mode = LX_S_IFREG | 0444; out->st_size = (int64_t)e->size;
        out->st_blocks = ((int64_t)e->size + 511) / 512; out->st_nlink = 1;
    }
    out->st_blksize = 4096; out->st_dev = 7; out->st_ino = 1;
}

static int op_stat(void *b, const char *path, struct lx_stat *out)
{
    (void)b;
    if (sysroot_lazy_init() != 0) return -2;
    const char *r = rel(path);
    if (*r == '\0') { fill_stat(NULL, out); return 0; }   /* /usr root */
    const sotfs_sysroot_entry_t *e = find(r);
    if (!e) return -2;
    fill_stat(e, out); return 0;
}

static int op_fstat(void *b, void *h, struct lx_stat *out)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use) return -9;
    fill_stat(hd->entry_idx < 0 ? NULL : &g_entries[hd->entry_idx], out);
    return 0;
}

/* getdents: list entries whose parent dir == the open dir's relpath. */
static int64_t op_getdents(void *b, void *h, void *dirp, size_t count, int64_t *cursor)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use || !cursor) return -22;
    const char *dir = (hd->entry_idx < 0) ? "" : g_entries[hd->entry_idx].path;
    size_t dirlen = strlen(dir);

    uint8_t *out = (uint8_t *)dirp; size_t written = 0;
    /* *cursor walks the entry table; we emit children of `dir` only. */
    while (*cursor < (int64_t)g_hdr.count) {
        const sotfs_sysroot_entry_t *e = &g_entries[*cursor];
        (*cursor)++;
        const char *p = e->path;
        /* child iff p starts with dir + "/" and has no further '/' after. */
        if (dirlen) {
            if (strncmp(p, dir, dirlen) != 0 || p[dirlen] != '/') continue;
            p += dirlen + 1;
        }
        if (*p == '\0' || strchr(p, '/')) continue;   /* skip self / grandchildren */
        size_t name_len = strlen(p) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~(size_t)7;
        if (written + reclen > count) { if (written == 0) return -22; (*cursor)--; break; }
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino = (uint64_t)(*cursor); de->d_off = *cursor; de->d_reclen = (uint16_t)reclen;
        de->d_type = (e->type == SOTFS_SYSROOT_TYPE_DIR) ? LX_DT_DIR : LX_DT_REG;
        memcpy(de->d_name, p, name_len);
        written += reclen;
    }
    return (int64_t)written;
}

static const vfs_ops_t sysroot_ops = {
    .open = op_open, .close = op_close, .read = op_read, .write = NULL,
    .stat = op_stat, .fstat = op_fstat, .getdents = op_getdents, .readlink = NULL,
};

vfs_mount_t lucas_sysroot_mount(void)
{
    memset(g_handles, 0, sizeof(g_handles));
    return (vfs_mount_t){ .prefix = "/usr", .ops = &sysroot_ops, .backend_state = (void *)1 };
}
```

Add a header `include/lucas/backends_sysroot.h` declaring `vfs_mount_t lucas_sysroot_mount(void);` (mirror `backends_python_stdlib.h`).

- [ ] **Step 4: Register the source + mount** — add `backends_sysroot.c` to `src/lucas/CMakeLists.txt` (next to `backends_python_stdlib.c`). In `src/lucas/vfs.c` `vfs_install_defaults`, add slot 7 after the `/install/lib` slot:

```c
    /* tcc-libc · /usr musl sysroot (slot 7). */
    st->mount_table[7] = lucas_sysroot_mount();
    printf("[vfs] /usr mount installed (tcc-libc · musl sysroot)\n");
```

(Confirm `mount_table[]` has ≥8 slots; if sized 7, bump its array size.)

- [ ] **Step 5: Build, boot, verify** — `just build && bash scripts/smoke-l1-l8.sh`: `✓ LIBC·sysroot-ready` (`[sysroot] ready · N entries · mounted /usr`). Optionally add to the gate a read-back assertion of `/usr/include/stdio.h` size via an operator `cat`/`stat` if the demo exercises it.

- [ ] **Step 6: Commit** — `git add src/lucas/backends_sysroot.c include/lucas/backends_sysroot.h src/lucas/CMakeLists.txt src/lucas/vfs.c` + `feat(tcc-libc): sysroot VFS backend (open/read/stat/getdents) mounted at /usr`.

---

## Task 5: Bump writable graph 256 → 1024 blocks

**Files:** `include/sotfs/graph.h`, `scripts/smoke-l1-l8.sh`

- [ ] **Step 1: Add gate**

```bash
  "LIBC·graph-cap:\\[sotfs\\] graph capacity · inodes=64 edges=128 blocks=1024"
```

- [ ] **Step 2: Verify fail** (current line prints `... blocks=256`).
- [ ] **Step 3: Edit `include/sotfs/graph.h`**:

```c
#define SOTFS_MAX_INODES   64   /* tcc-libc · +16 · hosted emitted ELFs + headroom */
#define SOTFS_MAX_EDGES    128  /* tcc-libc · +32 */
#define SOTFS_MAX_BLOCKS   1024 /* tcc-libc · 256 -> 1024 (512 KiB writable) · hosted ELFs */
```

(The capacity log line already exists from SP2 PR5 in `backends_sotfs.c` lazy_init — it prints these macros; update the gate value to match.)

- [ ] **Step 4: Build, boot, verify** — `✓ LIBC·graph-cap`; boot plants + `STRESS·simreboot-10x` hold (orch BSS +~400 KiB).
- [ ] **Step 5: Commit** — `feat(tcc-libc): bump sotfs graph 256->1024 blocks for hosted emitted ELFs`.

---

## Task 6: `cmd_tcc` passthrough + sysroot/loadability flag injection

**Files:** `src/sotshell/main.c` (`cmd_tcc`, lines 1852-1931)

- [ ] **Step 1: Rewrite `cmd_tcc` as a tokenizer**

Replace the body (after the leading-whitespace skip) so it splits the operator line into tokens and builds argv = `["tcc","-I/usr/include","-B/usr/lib","-static", <operator tokens...>]`:

```c
    static orch_spawn_msg_t tcc_msg;
    memset(&tcc_msg, 0, sizeof(tcc_msg));
    strlcpy(tcc_msg.binname, "tcc.bin", ORCH_SPAWN_BINNAME_BYTES);
    tcc_msg.profile = 0; tcc_msg.initial_tier = 0;
    tcc_msg.trusted = 1;             /* the compiler runs trusted (SP1) */
    tcc_msg.pledge  = (uint64_t)-1;

    /* tcc-libc · passthrough: inject the musl sysroot search paths + the flags
     * that guarantee a loadable static non-PIE EXEC (the L1 loader rejects
     * PT_INTERP · SP2 PR7), then forward the operator's own tokens.  Hosted is
     * the default (operator's source can #include <stdio.h> + link musl);
     * freestanding = the operator passes -nostdlib (the -I is then unused). */
    #define TCC_MAX_ARGV 24
    const char *argv[TCC_MAX_ARGV];
    int argc = 0;
    argv[argc++] = "tcc";
    argv[argc++] = "-I/usr/include";
    argv[argc++] = "-B/usr/lib";
    argv[argc++] = "-static";
    /* tokenize the operator's line in-place (whitespace-split). */
    static char linebuf[256];
    strlcpy(linebuf, path, sizeof(linebuf));
    char *p = linebuf;
    while (*p && argc < TCC_MAX_ARGV) {
        while (*p == ' ') *p++ = '\0';
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ') ++p;
    }
    tcc_msg.argc = argc;

    size_t off = 0; int truncated = 0;
    for (int i = 0; i < argc; ++i) {
        size_t l = strlen(argv[i]) + 1;
        if (off + l > ORCH_SPAWN_ARGV_BYTES) { truncated = 1; break; }
        memcpy(tcc_msg.argv_pool + off, argv[i], l);
        off += l;
    }
    if (truncated) { printf("[tcc] WARNING · argv truncated\n"); return -1; }

    size_t nw = sizeof(tcc_msg) / sizeof(seL4_Word);
    seL4_Word *src = (seL4_Word *)&tcc_msg;
    for (size_t i = 0; i < nw; ++i) seL4_SetMR(i, src[i]);
    seL4_MessageInfo_t reply = seL4_Call(orch_ep, seL4_MessageInfo_new(ORCH_OP_SPAWN, 0, 0, nw));
    seL4_Word rc = seL4_MessageInfo_get_label(reply);
    if (rc != 0) { printf("[tcc] spawn failed · rc=%lu\n", (unsigned long)rc); return 1; }
    printf("[tcc] spawn OK · trusted tier-0 · argc=%d\n", argc);
    return 0;
```

Note: `-run` passes through (operator types `tcc -run /tmp/x.c`); the injected `-static`/`-I` are harmless for `-run`. If `-run` + `-static` conflict in TinyCC, special-case: if any token == `-run`, drop the injected `-static`. Verify at Task 7.

- [ ] **Step 2: Build, boot, verify NO regression** — `just build && bash scripts/smoke-procd.sh`: SP2 `TCC·emit-elf`, `RUN·sotfs-elf-output`, `TCC·run-output`, `TCC·trusted-msyscall` still PASS (freestanding `tcc -nostdlib -o ...` and `tcc -run` still work through the tokenizer). The SP2 boot demo commands may need updating if they relied on the old fixed parsing — check `demo_commands`.
- [ ] **Step 3: Commit** — `feat(tcc-libc): cmd_tcc passthrough · inject -I/usr/include -B/usr/lib -static`.

---

## Task 7: Hosted milestone (`printf` hello → emit → run)

**Files:** `src/lucas/backends_sotfs.c` (plant `/hello-libc.c`), `src/sotshell/main.c` (`demo_commands`), `scripts/smoke-procd.sh` (gates)

- [ ] **Step 1: Add the gates**

```bash
  "LIBC·emit:\\[spawn\\] load '/tmp/hello-libc.elf' · source=sotfs-graph · [0-9]+ bytes"
  "LIBC·run-output:\\[sp2-libc\\] hello from musl printf"
```

- [ ] **Step 2: Plant the hosted source** — in `src/lucas/backends_sotfs.c`, after the `/st-hello-emit.c` plant, add:

```c
    /* tcc-libc · hosted milestone source: real libc (#include <stdio.h>). */
    static const char hello_libc_c[] =
        "#include <stdio.h>\n"
        "int main(void){ printf(\"[sp2-libc] hello from musl printf\\n\"); return 0; }\n";
    lucas_sotfs_plant("/hello-libc.c", hello_libc_c, sizeof(hello_libc_c) - 1);
```

- [ ] **Step 3: Boot demo** — in `demo_commands`, after the SP2 emit/run entries:

```c
        "tcc -o /tmp/hello-libc.elf /tmp/hello-libc.c",
        "run /tmp/hello-libc.elf",
```

- [ ] **Step 4: Build, boot, verify the full hosted loop** — `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh`: `✓ LIBC·emit` + `✓ LIBC·run-output` (`[sp2-libc] hello from musl printf`). If the link fails (undefined symbol), check `/usr/lib/libtcc1.a` is present + reachable (`-B/usr/lib`); if a musl-startup syscall ENOSYS appears, add the stub (low risk — CPython already exercises the surface). If TinyCC can't find a header, verify the sysroot backend resolves `/usr/include/stdio.h` (Task 4 `getdents`/read-back).
- [ ] **Step 5: Commit** — `feat(tcc-libc): hosted printf milestone · emit musl-linked ELF + run`.

---

## Task 8: Closure

**Files:** `docs/HORIZON.md`, `CHANGELOG.md`

- [ ] **Step 1:** HORIZON closure subsection (80 MiB image, sysroot region + `/usr` backend, libtcc1.a, cmd_tcc passthrough, graph 1024, hosted milestone). Mark the in-OS dev environment arc complete through hosted compilation.
- [ ] **Step 2:** CHANGELOG `v0.34.0-tcc-libc` section.
- [ ] **Step 3:** Final verify: `rm -f build/images/sotfs.img && just build && bash scripts/smoke-procd.sh && bash scripts/smoke-l1-l8.sh` — regression-delta clean; all `LIBC·*` + SP1/SP2 gates green.
- [ ] **Step 4:** Commit `docs(tcc-libc): HORIZON + CHANGELOG closure · v0.34.0-tcc-libc`.
- [ ] **Step 5:** Super-PR squash to main + tag `v0.34.0-tcc-libc` (controller handles merge+tag).

---

## Self-Review · spec coverage

| Spec requirement (§1.2) | Task |
|---|---|
| (1) grow image 80 MiB + sysroot region + WAL move | Task 1 |
| (2) bake musl sysroot tree | Task 3 |
| (3) sysroot VFS backend (open/read/stat/getdents) | Task 4 |
| (4) build + commit + bake libtcc1.a | Task 2 (build/commit), Task 3 (bake) |
| (5) cmd_tcc passthrough + injected flags | Task 6 |
| (6) writable-graph bump | Task 5 |
| (7) hosted milestone + gates | Task 7 |
| static-only / loadable ELF | Task 6 (injected -static) |
| risks (musl startup syscalls, libtcc1.a, image/WAL) | Tasks 1, 7 |

**Verification notes for the executor:** confirm the musllibc lib-output path (Task 3 Step 3) and the `mount_table[]` slot count (Task 4 Step 4) against the actual tree before relying on them; both are flagged inline. The hosted link (Task 7) is the integration crux — if a helper symbol or musl-startup syscall is missing, it surfaces there with a clear error.
