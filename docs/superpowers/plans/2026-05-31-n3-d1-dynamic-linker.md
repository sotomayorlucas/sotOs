# N3 / D1 · Dynamic ELF Loader Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a dynamically-linked-against-musl binary end-to-end on sotOs (kernel loads the PIE + the `ld-musl` interpreter at distinct bases, sets the auxv, jumps to `ld-musl`, which relocates and runs the binary), proving the dynamic-loading path.

**Architecture:** sotOs loads ONLY static ELFs today (`elf_loader.c` rejects `PT_INTERP`; `elf_segments.c` uses `sel4utils_elf_load` which maps 1-to-1 at file vaddrs). For dynamic ELFs we add a **custom base-relocating segment loader** (`sel4utils_elf_load` cannot place a PIE at a chosen base — it maps at the file's vaddrs and asserts entry `<4 GB`). The loader maps the main PIE at `LUCAS_DYN_BIN_BASE`, fetches `ld-musl-x86_64.so.1` from the binstore and maps it at `LUCAS_DYN_INTERP_BASE`, completes the auxv (`AT_PHDR`/`AT_BASE`/`AT_ENTRY`), and sets the client RIP to the interpreter's entry. `ld-musl` (run in-guest via LUCAS syscalls — `arch_prctl`/`brk`/`mmap`/`mprotect`, all already supported) relocates itself + the binary and jumps to the binary. No extra `.so` is mmap'd (for musl the interpreter IS libc), so file-backed mmap is NOT needed for D1.

**Tech Stack:** C, seL4 (libsel4utils vspace/vka), the LUCAS L1 loader (`src/lucas`), the orch spawn path (`src/orch`), the binstore image region (`scripts/build-binstore.sh`), the musl-cross toolchain (`/tmp/x86_64-linux-musl-cross`), verification by QEMU boot-eyeball (`LC_ALL=C grep -a` on the serial log).

**Base address map (client vspace, all 2 MiB-aligned, chosen to avoid the stack ≈`0x0FF00000`, the mmap region `0x40000000`, and non-PIE text `0x400000`):**
- `LUCAS_DYN_BIN_BASE    = 0x100000000` (4 GiB) — main PIE binary
- `LUCAS_DYN_INTERP_BASE = 0x140000000` (5 GiB) — `ld-musl` interpreter (span ≈ 0x297000)
- dynamic brk base       = `0x180000000` (6 GiB) — above both regions

**Verification reality (read before executing):**
- This is kernel/loader code. There is no host unit-test harness for vspace mapping; the real test is an **integrated QEMU boot** that loads `hello_dyn.bin` and prints the gate string. Tasks 1–7 build incrementally; **Task 8 is the integrated boot gate.** Per-task "verify" steps are compile checks; correctness is proven only at Task 8.
- **QEMU write-lock constraint (operator):** the operator's QEMU may hold the `sotfs.img` write lock. NEVER `pkill` it. Boot the verification instance to a SEPARATE serial-log path and, if a lock conflict appears, ask the operator to exit — do not kill.
- **Serial grep gotcha:** serial logs trip the UTF-8 locale → plain `grep` is silently empty. ALWAYS `LC_ALL=C grep -a`.
- **`*.bin` fixtures** are git-ignored by default — commit with `git add -f`.
- Judge the boot by **regression-delta vs the parent commit**, not absolute green (deep boot gates don't all fire in this environment).

---

## File Structure

| File | Responsibility | Change |
|------|----------------|--------|
| `src/lucas/state.h` | per-sotbox loader state | ADD dynamic-load fields (`is_dynamic`, `bin_base`, `interp_base`, `bin_phdr_vaddr`, `bin_phnum`, `bin_phent`, `bin_entry_vaddr`) |
| `src/lucas/elf_loader.h` | ELF parse/load API | ADD `lucas_elf_is_dynamic`, `lucas_elf_get_interp`, header-field getters, `lucas_elf_load_at_base` |
| `src/lucas/elf_loader.c` | ELF validate/parse | STOP rejecting `PT_INTERP`; implement the new getters |
| `src/lucas/elf_segments.c` | segment→vspace mapping | ADD `lucas_elf_load_at_base` (custom base-relocating loader, mirrors `lucas_elf_reload_data`) |
| `src/lucas/lucas_l1.c` | load orchestration | ADD dynamic dispatch: base-load binary, fetch+base-load interp, set entry + auxv state |
| `src/lucas/stack_setup.c` | initial-stack auxv | POPULATE real `AT_PHDR`/`AT_PHNUM`/`AT_PHENT`/`AT_ENTRY`/`AT_BASE` from `st` (currently static placeholders) |
| `src/CMakeLists.txt` | image packing | ADD `ld-musl-x86_64.so.1` + `hello_dyn.bin` to the binstore packer args |
| `src/sotshell/main.c` | demo commands | ADD a `hello-dyn` command that spawns `hello_dyn.bin` |

Interp bytes are fetched from the **binstore** with the proven `binstore_lookup`→`orch_spawn_stage`→`binstore_read` pattern (`src/orch/execve.c:181`). Order matters: load the main binary's segments FIRST (copies its bytes into the client vspace), capture its header fields, THEN stage+read the interp (the staging buffer is reused/sequential, so reading the interp clobbers the main binary's staged bytes — which is safe once its segments are mapped).

---

## Task 1: Dynamic-load state fields

**Files:**
- Modify: `src/lucas/state.h` (near the existing `entry_point` / `brk_base` fields)

- [ ] **Step 1: Add the fields to `struct lucas_state`**

Find the line `uintptr_t   entry_point;        /* RIP at start */` (state.h:124) and add, immediately after it:

```c
    /* N3/D1 · dynamic ELF loading.  When is_dynamic, the binary is a PIE
     * loaded at bin_base and its interpreter (ld-musl) at interp_base; the
     * client RIP is the interpreter's entry, and the auxv carries the binary's
     * program-header / entry addresses so ld-musl can relocate + hand off. */
    bool        is_dynamic;         /* binary has PT_INTERP */
    uintptr_t   bin_base;           /* load base of the main PIE */
    uintptr_t   interp_base;        /* load base of ld-musl */
    uintptr_t   bin_phdr_vaddr;     /* AT_PHDR: bin_base + e_phoff */
    uint16_t    bin_phnum;          /* AT_PHNUM */
    uint16_t    bin_phent;          /* AT_PHENT */
    uintptr_t   bin_entry_vaddr;    /* AT_ENTRY: bin_base + binary e_entry */
```

- [ ] **Step 2: Verify it compiles in isolation**

Run: `grep -n "is_dynamic\|bin_base\|interp_base" src/lucas/state.h`
Expected: the new fields are present. (`<stdbool.h>`/`<stdint.h>` are already included in state.h — confirm with `grep -n "stdbool\|stdint" src/lucas/state.h`; if either is missing, add the include.)

- [ ] **Step 3: Commit**

```bash
git add src/lucas/state.h
git commit -m "feat(lucas): D1 dynamic-load state fields"
```

---

## Task 2: ELF parse helpers + accept PT_INTERP

**Files:**
- Modify: `src/lucas/elf_loader.h`
- Modify: `src/lucas/elf_loader.c`

- [ ] **Step 1: Declare the new API in `elf_loader.h`**

After the existing `uint64_t lucas_elf_load_end(const void *elf_bytes);` declaration, add:

```c
/* True if the ELF has a PT_INTERP segment (dynamically linked). */
bool lucas_elf_is_dynamic(const void *elf_bytes);

/* Copy the PT_INTERP path into out (NUL-terminated, bounded by out_sz).
 * Returns true if a PT_INTERP was found and copied. */
bool lucas_elf_get_interp(const void *elf_bytes, size_t size,
                          char *out, size_t out_sz);

/* Program-header table accessors (for building the auxv). */
uint64_t lucas_elf_phoff(const void *elf_bytes);
uint16_t lucas_elf_phnum(const void *elf_bytes);
uint16_t lucas_elf_phentsize(const void *elf_bytes);

/* Forward decl already present below for struct lucas_state. */
/* Load every PT_LOAD of a validated ELF at (base + p_vaddr) into the client
 * vspace.  For ET_DYN/PIE, base is the chosen load base; for ET_EXEC pass
 * base=0.  Zero-fills BSS (memsz>filesz).  Returns 0 on success. */
int lucas_elf_load_at_base(struct lucas_state *st, const void *elf_bytes,
                           size_t elf_size, uint64_t base);
```

- [ ] **Step 2: Implement the getters in `elf_loader.c`**

Add these functions (after `lucas_elf_entry`):

```c
bool lucas_elf_is_dynamic(const void *elf_bytes) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i)
        if (ph[i].p_type == LUCAS_PT_INTERP) return true;
    return false;
}

bool lucas_elf_get_interp(const void *elf_bytes, size_t size,
                          char *out, size_t out_sz) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != LUCAS_PT_INTERP) continue;
        uint64_t off = ph[i].p_offset, fsz = ph[i].p_filesz;
        if (fsz == 0 || off > (uint64_t)size || fsz > (uint64_t)size - off)
            return false;
        size_t n = (size_t)fsz;
        if (n > out_sz - 1) n = out_sz - 1;
        memcpy(out, (const uint8_t *)elf_bytes + off, n);
        out[n] = '\0';
        return true;
    }
    return false;
}

uint64_t lucas_elf_phoff(const void *elf_bytes) {
    return ((const lucas_elf64_ehdr_t *)elf_bytes)->e_phoff;
}
uint16_t lucas_elf_phnum(const void *elf_bytes) {
    return ((const lucas_elf64_ehdr_t *)elf_bytes)->e_phnum;
}
uint16_t lucas_elf_phentsize(const void *elf_bytes) {
    return ((const lucas_elf64_ehdr_t *)elf_bytes)->e_phentsize;
}
```

- [ ] **Step 3: Stop rejecting PT_INTERP in `lucas_elf_validate`**

Replace the PT_INTERP rejection block (elf_loader.c:46-69, the `for` loop that logs `PT_INTERP detected` and `return false`) with:

```c
    /* PT_INTERP (dynamic ELF): D1 supports this via the base-relocating
     * loader + ld-musl interpreter.  Validation no longer rejects it; the
     * dynamic-vs-static decision is made in lucas_run_l1 via
     * lucas_elf_is_dynamic(). */
```

(Delete the whole `const lucas_elf64_phdr_t *ph = ...; for (...) { if (PT_INTERP) {...} }` block. Keep everything after it — the final "valid 64-bit x86_64" printf + `return true;`.)

- [ ] **Step 4: Verify compile**

Run: `cd build && cmake --build . --target lucas 2>&1 | LC_ALL=C grep -a -i "error\|elf_loader" | head`
Expected: no compile errors referencing elf_loader.

- [ ] **Step 5: Commit**

```bash
git add src/lucas/elf_loader.h src/lucas/elf_loader.c
git commit -m "feat(lucas): D1 accept PT_INTERP + ELF phdr/interp accessors"
```

---

## Task 3: Custom base-relocating segment loader

**Files:**
- Modify: `src/lucas/elf_segments.c`

This mirrors the proven page-walk in `lucas_elf_reload_data` (same file) but ALLOCATES new pages at `base + p_vaddr` (via a reservation) instead of rewriting existing ones, and copies via `sel4utils_dup_and_map`.

- [ ] **Step 1: Add the includes needed for reservations**

At the top of `elf_segments.c`, the file already includes `<sel4utils/vspace.h>`, `<sel4utils/mapping.h>`, `<vspace/vspace.h>`. Confirm with:

Run: `grep -n "vspace/vspace.h\|sel4utils/mapping.h" src/lucas/elf_segments.c`
Expected: both present (no change needed; if `<vka/object.h>` is absent and the build complains later, add it).

- [ ] **Step 2: Implement `lucas_elf_load_at_base`**

Append to `elf_segments.c`:

```c
/*
 * N3/D1 · lucas_elf_load_at_base — map every PT_LOAD of elf_bytes at
 * (base + p_vaddr) into st->client_vspace_abs.
 *
 * sel4utils_elf_load maps 1-to-1 at the file vaddrs and asserts entry<4GB, so
 * it cannot place a PIE at a chosen base.  This loader reserves each segment's
 * page range at base+vaddr, allocates frames there, then copies file bytes via
 * a temporary loader-side mapping (sel4utils_dup_and_map).  seL4 hands out
 * zero'd frames, so BSS (memsz>filesz) needs no explicit zeroing.
 *
 * Rights: pages are mapped seL4_AllRights for D1 simplicity; ld-musl mprotects
 * text to R-X at runtime.  (Tightening load-time rights is a D2/D3 item.)
 */
int lucas_elf_load_at_base(struct lucas_state *st, const void *elf_bytes,
                           size_t elf_size, uint64_t base)
{
    (void)elf_size;
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);

    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != LUCAS_PT_LOAD) continue;

        uint64_t seg_vaddr = base + ph[i].p_vaddr;
        uint64_t filesz    = ph[i].p_filesz;
        uint64_t memsz     = ph[i].p_memsz;
        const uint8_t *src = (const uint8_t *)elf_bytes + ph[i].p_offset;

        uintptr_t page_base = (uintptr_t)(seg_vaddr & ~0xFFFUL);
        uintptr_t seg_end   = (uintptr_t)((seg_vaddr + memsz + 0xFFFUL) & ~0xFFFUL);
        size_t    res_size  = (size_t)(seg_end - page_base);

        printf("[lucas] dyn seg %u · vaddr=0x%lx filesz=%lu memsz=%lu pages=%zu\n",
               i, (unsigned long)seg_vaddr, (unsigned long)filesz,
               (unsigned long)memsz, res_size / 4096);

        /* Reserve the page range at the fixed base. */
        reservation_t res = vspace_reserve_range_at(
            &st->client_vspace_abs, (void *)page_base, res_size,
            seL4_AllRights, 1 /* cacheable */);
        if (res.res == NULL) {
            printf("[lucas] dyn seg %u · reserve_range_at(0x%lx,%zu) failed\n",
                   i, (unsigned long)page_base, res_size);
            return -1;
        }

        for (uintptr_t pv = page_base; pv < seg_end; pv += 4096) {
            int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                (void *)pv, 1, seL4_PageBits, res);
            if (err) {
                printf("[lucas] dyn seg %u · new_pages_at_vaddr(0x%lx) err=%d\n",
                       i, (unsigned long)pv, err);
                return -1;
            }

            seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)pv);
            if (!frame) {
                printf("[lucas] dyn seg %u · no frame at 0x%lx\n",
                       i, (unsigned long)pv);
                return -1;
            }
            void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                                frame, seL4_PageBits);
            if (!local) {
                printf("[lucas] dyn seg %u · dup_and_map(0x%lx) failed\n",
                       i, (unsigned long)pv);
                return -1;
            }

            /* Copy the file-backed portion of this page (BSS is already 0). */
            if (pv < seg_vaddr + filesz && pv + 4096 > seg_vaddr) {
                uintptr_t cstart = (pv < seg_vaddr) ? (uintptr_t)seg_vaddr : pv;
                uintptr_t cend   = (pv + 4096 > seg_vaddr + filesz)
                                   ? (uintptr_t)(seg_vaddr + filesz) : pv + 4096;
                size_t off_in_page = cstart - pv;
                size_t off_in_file = cstart - (uintptr_t)seg_vaddr;
                size_t len         = cend - cstart;
                memcpy((uint8_t *)local + off_in_page, src + off_in_file, len);
            }

            sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        }
    }
    printf("[lucas] dyn load complete · base=0x%lx\n", (unsigned long)base);
    return 0;
}
```

- [ ] **Step 3: Verify compile**

Run: `cd build && cmake --build . --target lucas 2>&1 | LC_ALL=C grep -a -i "error\|load_at_base\|reserve_range\|dup_and_map" | head`
Expected: no errors. If `vspace_reserve_range_at` / `vspace_new_pages_at_vaddr` / `sel4utils_dup_and_map` / `sel4utils_unmap_dup` are reported undeclared, add the matching include (`<vspace/vspace.h>` declares the first two; `<sel4utils/mapping.h>` declares the dup helpers — both should already be present from Step 1).

- [ ] **Step 4: Commit**

```bash
git add src/lucas/elf_segments.c
git commit -m "feat(lucas): D1 base-relocating PIE segment loader"
```

---

## Task 4: Dynamic dispatch in the load orchestration

**Files:**
- Modify: `src/lucas/lucas_l1.c`

- [ ] **Step 1: Add the base constants + interp-fetch decl near the top of `lucas_l1.c`**

After the existing `extern` declarations (`sotbox_free_slot`, around line 28), add:

```c
/* N3/D1 · dynamic-load base addresses (client vspace, 2 MiB-aligned).
 * Chosen above the stack (~0x0FF00000), mmap region (0x40000000), and
 * non-PIE text (0x400000) to avoid collisions. */
#define LUCAS_DYN_BIN_BASE     0x100000000UL   /* 4 GiB */
#define LUCAS_DYN_INTERP_BASE  0x140000000UL   /* 5 GiB */
#define LUCAS_DYN_BRK_BASE     0x180000000UL   /* 6 GiB */

/* Interp bytes come from the binstore (mirrors execve.c busybox fetch). */
extern void *orch_spawn_stage(size_t bytes);
extern long  binstore_lookup(const char *name, uint64_t *offset_out);
extern long  binstore_read(const char *name, void *buf, size_t cap);
```

- [ ] **Step 2: Replace the load block in `lucas_run_l1` with a static/dynamic branch**

Find this block (lucas_l1.c:97-109):

```c
    st.entry_point = lucas_elf_entry(elf_bytes);

    if (create_client_vspace(&st) != 0) {
        printf("[lucas] client vspace setup failed · halting\n");
        return -1;
    }

    if (lucas_elf_load_into_client(&st, elf_bytes, elf_size) != 0) {
        printf("[lucas] segment mapping failed · halting\n");
        return -1;
    }
    printf("[lucas] all segments mapped · entry=0x%lx\n",
           (unsigned long)st.entry_point);
```

Replace it with:

```c
    st.is_dynamic = lucas_elf_is_dynamic(elf_bytes);

    if (create_client_vspace(&st) != 0) {
        printf("[lucas] client vspace setup failed · halting\n");
        return -1;
    }

    if (!st.is_dynamic) {
        /* Static ET_EXEC: unchanged path (sel4utils_elf_load, fixed vaddrs). */
        st.entry_point = lucas_elf_entry(elf_bytes);
        if (lucas_elf_load_into_client(&st, elf_bytes, elf_size) != 0) {
            printf("[lucas] segment mapping failed · halting\n");
            return -1;
        }
    } else {
        /* Dynamic PIE: load the binary at BIN_BASE, then ld-musl at
         * INTERP_BASE, then jump to ld-musl's entry. */
        char interp[128] = {0};
        if (!lucas_elf_get_interp(elf_bytes, (size_t)elf_size,
                                  interp, sizeof(interp))) {
            printf("[lucas] dynamic ELF but no PT_INTERP path · halting\n");
            return -1;
        }
        printf("[lucas] dynamic ELF · interp='%s'\n", interp);

        /* 1. Load the main binary at BIN_BASE and capture its phdr/entry
         *    BEFORE re-staging clobbers elf_bytes. */
        if (lucas_elf_load_at_base(&st, elf_bytes, elf_size,
                                   LUCAS_DYN_BIN_BASE) != 0) {
            printf("[lucas] binary base-load failed · halting\n");
            return -1;
        }
        st.bin_base        = LUCAS_DYN_BIN_BASE;
        st.bin_phdr_vaddr  = LUCAS_DYN_BIN_BASE + lucas_elf_phoff(elf_bytes);
        st.bin_phnum       = lucas_elf_phnum(elf_bytes);
        st.bin_phent       = lucas_elf_phentsize(elf_bytes);
        st.bin_entry_vaddr = LUCAS_DYN_BIN_BASE + lucas_elf_entry(elf_bytes);

        /* 2. Fetch ld-musl from the binstore by its basename.  The INTERP
         *    path is an absolute "/lib/..." string; the binstore is keyed by
         *    basename, so strip the directory. */
        const char *base = interp;
        for (const char *p = interp; *p; ++p) if (*p == '/') base = p + 1;
        uint64_t ld_off = 0;
        long ld_size = binstore_lookup(base, &ld_off);
        if (ld_size <= 0) {
            printf("[lucas] interp '%s' not in binstore · halting\n", base);
            return -1;
        }
        void *ld_buf = orch_spawn_stage((size_t)ld_size);
        if (!ld_buf || binstore_read(base, ld_buf, (size_t)ld_size) != ld_size) {
            printf("[lucas] interp '%s' binstore read failed · halting\n", base);
            return -1;
        }
        if (!lucas_elf_validate(ld_buf, (size_t)ld_size)) {
            printf("[lucas] interp failed ELF validation · halting\n");
            return -1;
        }

        /* 3. Load ld-musl at INTERP_BASE and set the entry to its entrypoint. */
        if (lucas_elf_load_at_base(&st, ld_buf, (size_t)ld_size,
                                   LUCAS_DYN_INTERP_BASE) != 0) {
            printf("[lucas] interp base-load failed · halting\n");
            return -1;
        }
        st.interp_base = LUCAS_DYN_INTERP_BASE;
        st.entry_point = LUCAS_DYN_INTERP_BASE + lucas_elf_entry(ld_buf);
        st.brk_base    = LUCAS_DYN_BRK_BASE;
        printf("[lucas] dynamic ready · bin_base=0x%lx interp_base=0x%lx "
               "entry=0x%lx phdr=0x%lx phnum=%u\n",
               (unsigned long)st.bin_base, (unsigned long)st.interp_base,
               (unsigned long)st.entry_point, (unsigned long)st.bin_phdr_vaddr,
               st.bin_phnum);
    }

    printf("[lucas] all segments mapped · entry=0x%lx\n",
           (unsigned long)st.entry_point);
```

- [ ] **Step 3: Verify compile**

Run: `cd build && cmake --build . --target lucas 2>&1 | LC_ALL=C grep -a -i "error\|lucas_l1\|binstore\|load_at_base" | head`
Expected: no errors. If `binstore_lookup`/`binstore_read`/`orch_spawn_stage` are undeclared at link time, confirm the `extern` decls in Step 1 match the real signatures (`grep -n "binstore_lookup\|binstore_read" include/sotfs/binstore.h`).

- [ ] **Step 4: Commit**

```bash
git add src/lucas/lucas_l1.c
git commit -m "feat(lucas): D1 dynamic load dispatch (binary+interp at bases)"
```

---

## Task 5: Real auxv (AT_PHDR / AT_PHNUM / AT_PHENT / AT_ENTRY / AT_BASE)

**Files:**
- Modify: `src/lucas/stack_setup.c`

The auxv block currently uses static placeholders (stack_setup.c:243-249). It also lacks `AT_PHNUM`/`AT_PHENT`, which `ld-musl` reads from the aux vector to locate the binary's program headers.

- [ ] **Step 1: Add the two missing auxv type constants**

After `#define LX_AT_PHDR     3` (stack_setup.c:38), add:

```c
#define LX_AT_PHENT    4
#define LX_AT_PHNUM    5
```

- [ ] **Step 2: Replace the placeholder auxv values with real ones**

Replace the block (stack_setup.c:243-249):

```c
    const uint64_t phdr_vaddr  = 0x400000ULL + 0x40ULL; /* typical non-PIE */
    const uint64_t base_vaddr  = 0;                      /* static = no interp */
    const uint64_t entry_vaddr = (uint64_t)st->entry_point;
```

with:

```c
    /* D1 · dynamic binaries carry real phdr/base/entry from the loaded PIE +
     * interpreter; static binaries keep the informational defaults
     * (AT_BASE=0 = "no interpreter"). */
    const uint64_t phdr_vaddr  = st->is_dynamic
                                 ? (uint64_t)st->bin_phdr_vaddr
                                 : 0x400000ULL + 0x40ULL;
    const uint64_t base_vaddr  = st->is_dynamic ? (uint64_t)st->interp_base : 0;
    const uint64_t entry_vaddr = st->is_dynamic
                                 ? (uint64_t)st->bin_entry_vaddr
                                 : (uint64_t)st->entry_point;
    const uint64_t phnum_val   = st->is_dynamic ? (uint64_t)st->bin_phnum : 0;
    const uint64_t phent_val   = st->is_dynamic
                                 ? (uint64_t)st->bin_phent
                                 : sizeof(lucas_elf64_phdr_t);
```

Note: `entry_vaddr` here is `AT_ENTRY` (the BINARY's entry), which is correct — for dynamic loads the client RIP (`st->entry_point`, set in Task 4) points at the interpreter, while `AT_ENTRY` must point at the binary so `ld-musl` knows where to hand off.

- [ ] **Step 3: Add `lucas_elf64_phdr_t` visibility + write the new auxv pairs**

The `sizeof(lucas_elf64_phdr_t)` in Step 2 requires `elf_loader.h`. Confirm/add at the top of `stack_setup.c`:

Run: `grep -n "elf_loader.h" src/lucas/stack_setup.c`
If absent, add `#include "elf_loader.h"` after `#include "stack_setup.h"`.

Then, in the auxv-writing section, just after the `AT_PHDR` pair is written (after stack_setup.c:279, the block ending the `LX_AT_PHDR` write), add the `AT_PHNUM` and `AT_PHENT` pairs:

```c
    /* auxv AT_PHNUM pair (number of program headers). */
    val = phnum_val;
    err = sel4utils_stack_write(st->parent_vspace, &st->client_vspace_abs,
                                st->vka, &val, 8, &sp);
    if (err) return err;
    val = LX_AT_PHNUM;
    err = sel4utils_stack_write(st->parent_vspace, &st->client_vspace_abs,
                                st->vka, &val, 8, &sp);
    if (err) return err;

    /* auxv AT_PHENT pair (size of one program header). */
    val = phent_val;
    err = sel4utils_stack_write(st->parent_vspace, &st->client_vspace_abs,
                                st->vka, &val, 8, &sp);
    if (err) return err;
    val = LX_AT_PHENT;
    err = sel4utils_stack_write(st->parent_vspace, &st->client_vspace_abs,
                                st->vka, &val, 8, &sp);
    if (err) return err;
```

- [ ] **Step 4: Fix the stack-alignment qword count**

The alignment math (stack_setup.c:202) assumes a fixed auxv size: `size_t total_qwords = (size_t)(argc + envc) + 19;`. We added TWO auxv pairs (4 qwords). Update it to:

```c
    size_t total_qwords = (size_t)(argc + envc) + 23;  /* +4 for AT_PHNUM/AT_PHENT pairs */
```

(The comment block above it enumerates the qwords; add the two new pairs to that comment so the count stays self-documenting. The exact value matters only for 16-byte RSP alignment — Task 8 logs a WARNING if RSP is misaligned.)

- [ ] **Step 5: Update the auxv debug printf**

Replace the existing auxv printf (stack_setup.c:281-284) to include phnum:

```c
    printf("[lucas] auxv: AT_BASE=0x%lx AT_PHDR=0x%lx AT_ENTRY=0x%lx phnum=%lu\n",
           (unsigned long)base_vaddr, (unsigned long)phdr_vaddr,
           (unsigned long)entry_vaddr, (unsigned long)phnum_val);
```

- [ ] **Step 6: Verify compile**

Run: `cd build && cmake --build . --target lucas 2>&1 | LC_ALL=C grep -a -i "error\|stack_setup" | head`
Expected: no errors.

- [ ] **Step 7: Commit**

```bash
git add src/lucas/stack_setup.c
git commit -m "feat(lucas): D1 real auxv (AT_PHDR/PHNUM/PHENT/ENTRY/BASE)"
```

---

## Task 6: Package ld-musl + hello_dyn into the image

**Files:**
- Modify: `src/CMakeLists.txt`
- Verify committed: `src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1`, `src/test/sotOs-hello-dyn/hello_dyn.bin`

- [ ] **Step 1: Confirm the artifacts are present and committed**

Run: `ls -l src/test/sotOs-hello-dyn/ && git ls-files src/test/sotOs-hello-dyn/`
Expected: `hello_dyn.bin` (≈7568 B) and `ld-musl-x86_64.so.1` (≈750584 B) both listed by `git ls-files`. If a `.bin` is NOT tracked, run `git add -f src/test/sotOs-hello-dyn/hello_dyn.bin src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1`.

- [ ] **Step 2: Add CMake paths for the two artifacts**

In `src/CMakeLists.txt`, near the other artifact path vars (after `set(SOTFS_BINSTORE_PACKER ...)`, line ~43), add:

```cmake
# N3/D1 · dynamic-linker fixtures baked into the binstore.
set(LUCAS_LD_MUSL "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1")
set(LUCAS_HELLO_DYN "${CMAKE_SOURCE_DIR}/src/test/sotOs-hello-dyn/hello_dyn.bin")
```

- [ ] **Step 3: Append the two artifacts to the binstore packer invocation**

Find the binstore packer COMMAND (src/CMakeLists.txt:67):

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>" "$<TARGET_FILE:sotOs-shell>"
```

Append the two paths (now 7 entries; binstore MAX_ENTRIES=16, region is 32 MiB — fits):

```cmake
    COMMAND bash "${SOTFS_BINSTORE_PACKER}" "${SOTFS_IMG_PATH}" "${TCC_BIN}" "${LUCAS_PYTHON_BIN}" "${LUCAS_BUSYBOX_BIN}" "$<TARGET_FILE:sotOs-sto>" "$<TARGET_FILE:sotOs-shell>" "${LUCAS_LD_MUSL}" "${LUCAS_HELLO_DYN}"
```

- [ ] **Step 4: Rebuild the image and verify both entries packed**

Run: `cd build && cmake --build . --target sotfs-img 2>&1 | LC_ALL=C grep -a "binstore-pack"`
Expected: lines including `ld-musl-x86_64.so.1 · off=... size=750584` and `hello_dyn.bin · off=... size=7568`, and a final `wrote header @ ... · 7 entries`. Confirm the largest `off+size` stays below 60 MiB (binstore end): the region starts at 28 MiB and the total of all 7 binaries must fit in 32 MiB.

- [ ] **Step 5: Commit**

```bash
git add src/CMakeLists.txt
git add -f src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1 src/test/sotOs-hello-dyn/hello_dyn.bin
git commit -m "feat(build): D1 bake ld-musl + hello_dyn into the binstore"
```

---

## Task 7: `hello-dyn` shell command

**Files:**
- Modify: `src/sotshell/main.c`

Model this on the existing `egress-probe` command (`cmd_egress_probe` + dispatch). Find it first to copy the exact spawn idiom.

- [ ] **Step 1: Read the existing fixture-spawn idiom**

Run: `LC_ALL=C grep -n "cmd_egress_probe\|egress_probe.bin\|initial_tier\|trusted\|egress-probe" src/sotshell/main.c`
Expected: a `cmd_egress_probe` function that spawns `egress_probe.bin` and a dispatch entry mapping the string `egress-probe` to it.

- [ ] **Step 2: Add `cmd_hello_dyn`**

Mirroring `cmd_egress_probe` but with binname `hello_dyn.bin` and DEFAULT tier (no egress, no trusted — this is a normal sandboxed binary), add a `cmd_hello_dyn` function. Use the SAME spawn call `cmd_egress_probe` uses (e.g. the orch spawn-by-binstore-name entry point), substituting the binary name. Concretely, copy `cmd_egress_probe`'s body, rename to `cmd_hello_dyn`, change the binary name string to `"hello_dyn.bin"`, and drop the `initial_tier=3`/`trusted=1` overrides so it spawns as an ordinary sotbox.

- [ ] **Step 3: Wire the dispatch**

In the command-dispatch table/if-chain where `"egress-probe"` is matched, add a sibling branch matching `"hello-dyn"` → `cmd_hello_dyn(...)` (same argument shape as the egress-probe call).

- [ ] **Step 4: Verify compile**

Run: `cd build && cmake --build . --target sotOs-shell 2>&1 | LC_ALL=C grep -a -i "error\|hello_dyn\|cmd_hello" | head`
Expected: no errors.

- [ ] **Step 5: Commit**

```bash
git add src/sotshell/main.c
git commit -m "feat(sotshell): D1 hello-dyn command (spawn hello_dyn.bin)"
```

---

## Task 8: Integrated boot — the D1 gate

**Files:** none (verification only)

This is the real test. `hello_dyn.c` prints `[hello-dyn] dynamic musl OK`. A clean run proves the dynamic-load path.

- [ ] **Step 1: Full build (orch + image)**

Run: `cd build && cmake --build . -j4 2>&1 | LC_ALL=C grep -a -i "error" | head`
Expected: no errors. (If the operator's QEMU holds the image write-lock and the `sotfs-img` target fails to write, ask the operator to exit QEMU — do NOT pkill.)

- [ ] **Step 2: Boot headless to a known serial-log path, running `hello-dyn`**

Use the project's existing headless-boot recipe (the same one used for prior gates — check `justfile` for `run-headless` / `run` and how a command is injected at boot; the egress-probe verification used an injected command). Boot to `/tmp/d1.log`. Example shape (adjust to the real recipe):

Run: `just run-headless > /tmp/d1.log 2>&1` (or the equivalent that injects the `hello-dyn` command), then wait for POWEROFF.

- [ ] **Step 3: Check the gate + the loader trace**

Run: `LC_ALL=C grep -a "hello-dyn\|dyn seg\|dynamic ready\|auxv:\|interp=" /tmp/d1.log`
Expected (success): `[lucas] dynamic ELF · interp='/lib/ld-musl-x86_64.so.1'`, `[lucas] dyn seg ...` lines for BOTH the binary and ld-musl, `[lucas] dynamic ready · bin_base=0x100000000 interp_base=0x140000000 ...`, and finally `[hello-dyn] dynamic musl OK`.

- [ ] **Step 4: Triage any fault**

Run: `LC_ALL=C grep -a "fault\|UnknownSyscall\|VMFault\|SIGSEGV\|halting" /tmp/d1.log`
Expected (success): no client fault, clean POWEROFF.

Likely failure modes and where to look:
- **`reserve_range_at ... failed`** → base collides with an existing reservation or is unmappable; adjust `LUCAS_DYN_BIN_BASE`/`LUCAS_DYN_INTERP_BASE` (Task 4 Step 1).
- **`UnknownSyscall`** during ld-musl startup → add the syscall to the LUCAS dispatch (this is the expected incremental ABI work; `arch_prctl`/`brk`/`mmap`/`mprotect`/`set_tid_address` are already supported — a new one like `rseq` or `readlinkat` may surface).
- **VMFault near `0x140...` or `0x100...`** → auxv `AT_BASE`/`AT_PHDR`/`AT_ENTRY` wrong (Task 5) or a segment not mapped (Task 3); cross-check the `auxv:` and `dyn seg` log lines against the bases.
- **POWEROFF but no `[hello-dyn]` line** → ld-musl relocated but the binary's `_start`/`main` didn't reach the write; re-check `AT_ENTRY = bin_base + e_entry`.

- [ ] **Step 5: Regression-delta check vs parent**

Run: `LC_ALL=C grep -a "fault\|POWEROFF\|tls-probe\|wayland\|DHCP" /tmp/d1.log | tail -40`
Expected: the prior gates (TLS app-data, wayland, DHCP) still fire; root faults unchanged vs the parent commit. The D1 change must not regress the existing boot.

- [ ] **Step 6: Final commit (if any triage edits were made)**

```bash
git add -A && git commit -m "fix(lucas): D1 boot triage — <specific fix>"
```

(If the gate passed with no triage edits, skip — Tasks 1–7 are already committed.)

---

## Self-Review (against the spec)

**Spec coverage:**
- Spec §"Vendor the runtime + package the test binary" → Task 6. ✔
- Spec §"elf_loader.c — accept dynamic ELFs / load at PIE base" → Tasks 2 + 3 (the spec assumed reuse of the static path; corrected to a custom base loader). ✔
- Spec §"stack_setup.c — complete the MS-M3 auxv" → Task 5 (also adds AT_PHNUM/AT_PHENT, which the spec's prose implied via "AT_PHNUM/AT_PHENT" but the existing code lacked). ✔
- Spec §"Entry point = interp_base + interp e_entry" → Task 4 Step 2 (`st.entry_point = INTERP_BASE + lucas_elf_entry(ld_buf)`). ✔
- Spec §"Gate: `[hello-dyn] dynamic musl OK`" → Task 8. ✔
- Spec §"Reading the interp file at load time (VFS risk)" → resolved via the binstore (not VFS): the binstore is already initialized when `lucas_run_l1` runs (busybox execve uses it), avoiding the "VFS installed after load" ordering problem. ✔
- Spec §"Base selection + 2 MiB alignment, no overlap with stack/mmap/brk" → Task 4 base map. ✔
- Spec non-goal "no file-backed mmap for D1" → honored (musl interp IS libc; only two ELFs, both kernel-loaded). ✔

**Placeholder scan:** No TBD/TODO; every code step has complete code except Task 7 Steps 2–3 (which intentionally say "mirror `cmd_egress_probe`" because the exact spawn signature must be read from the live file — Step 1 reads it first). This is a deliberate "match the existing idiom" instruction, not a placeholder.

**Type consistency:** `is_dynamic`/`bin_base`/`interp_base`/`bin_phdr_vaddr`/`bin_phnum`/`bin_phent`/`bin_entry_vaddr` (Task 1) are used identically in Tasks 4 and 5. `lucas_elf_load_at_base(st, bytes, size, base)` signature matches between Task 2 (decl), Task 3 (def), Task 4 (calls). `lucas_elf_phoff/phnum/phentsize` match between Task 2 and Task 4.

**Known risk carried into execution:** the exact `reservation_t` field/return convention of `vspace_reserve_range_at` (`.res == NULL` on failure) and `sel4utils_dup_and_map`/`sel4utils_unmap_dup` signatures are taken from `lucas_elf_reload_data` (same file, known-working) and sel4utils `load_segment`. If a signature differs at compile time, mirror the in-tree caller exactly.
