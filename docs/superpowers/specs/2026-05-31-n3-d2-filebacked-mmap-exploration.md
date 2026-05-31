# N3 / D2 · file-backed mmap for multi-lib dynamic binaries — design exploration

> **Status**: PRE-BRAINSTORM exploration (output of the `d2-filebacked-mmap-design` workflow,
> 2026-05-31). NOT an approved design — the implementation gate stays closed until the operator
> picks a direction. This doc preserves the design-space map; the final spec follows the brainstorm.

## Problem

D1 shipped a kernel-preloaded dynamic PIE: the LUCAS loader base-loads the PIE at `0x100000000`
+ ld-musl at `0x140000000`, fills auxv, jumps to ld-musl. This worked because **for musl the
interpreter IS libc** — the only `DT_NEEDED` was `libc.so` == the already-loaded ld-musl. So D1
needed **zero** runtime file-backed mmap.

**D2** = binaries that `DT_NEEDED` *extra* `.so`s beyond libc (eventually libssl/libcrypto). At
runtime, for each extra lib, ld-musl does: `openat(path)` → `fstat` → `mmap(PROT_READ|EXEC,
MAP_PRIVATE, fd, p_offset)` for R-X text → `mmap(PROT_READ|WRITE, …)` (or `MAP_ANONYMOUS` for bss)
for RW data → `mprotect` to tighten → `close`. **D2's crux: serve those `.so` bytes AND populate
the mmap'd pages from the file** — i.e. complete file-backed mmap, or sidestep it by kernel-preload.

## Current state (de-risks D2 substantially)

- A **partial file-backed mmap already exists**: `lucas_mmap_file_backed` (`handlers_mem.c:98-288`),
  reached from `lucas_sys_mmap` when `MAP_ANONYMOUS` is clear (`:293-296`). It is ~70% there: picks
  a vaddr (honors `MAP_FIXED`/hint), applies W^X + MPK execute-only (`:148-186,263-278`),
  reserves+allocates frames (`vspace_reserve_range_at` + `vspace_new_pages_at_vaddr`), and **eagerly
  seeds each page** via the backend `op_read(state, handle, local, want, offset+page_start)` through
  a `dup_and_map` window (`:218-261`).
- **Already done / non-blocking**: `open`/`fstat`/`close` fully wired for VFS fds (`handlers_fs.c`);
  `mprotect` actually re-maps frame caps with new seL4 rights page-by-page (`handlers_proc.c:1181-1250`);
  the MSYSCALL text check already whitelists the whole `[BIN_BASE,BRK_BASE)` window for dynamic boxes
  (`fault_loop.c:190-201`).
- **Two scary presumed blockers evaporate on inspection**: (a) the backend `op_read` offset is
  **stateless** (`backends_sysroot.c:90-101` computes `disk = e->offset + cursor`, no stored cursor)
  → no cursor-race for parallel offset reads, no need for a `pread64` backend op; (b) `mprotect`
  already remaps for real, so ld-musl's R-X/R-W tighten takes effect.
- **Gaps**: (1) hard **1 MiB per-call cap** (`:101-107`); (2) `MAP_SHARED` rejected (fine — musl uses
  `MAP_PRIVATE` for libs); (3) **munmap is a leaking stub** (`:456-462`); (4) no per-frame metadata
  (file vs anon, fd, offset) for clean munmap/mprotect-reload.
- **Backing store**: binstore `[28..60MiB)` is a flat basename index (16-entry, no tree, read by the
  kernel loader non-VFS). sysroot `[60..76MiB)` is a real **path-indexed tree** (384-entry, mounted
  `/usr`, serves open/read/stat/getdents) but today holds only **static** libs (libc.a, crt*.o,
  libtcc1.a) — NO `.so`. The `/lib` mount is a placeholder that ENOENTs (`vfs.c:124-128`).

## Approaches

**A — Eager kernel preload of every DT_NEEDED .so (extend the D1 loader).** Parse the PIE's
`DT_NEEDED`, kernel-load each lib at a fixed base like D1 does for ld-musl. **Trap**: unmodified
ld-musl *still* `open()`+`mmap()`s each `DT_NEEDED` (no "already loaded" fast path), so preloading
alone doesn't stop the mmap — you'd have to fork/patch musl (against the D1 "vendor unmodified
ld-musl" decision) or service open/mmap anyway (→ collapses into B). Also makes the kernel a partial
ELF linker (transitive deps, base allocation) and doesn't generalize to `dlopen`.

**B — Complete the runtime file-backed mmap (let unmodified ld-musl drive).** Finish
`lucas_mmap_file_backed`: lift the 1 MiB cap, add minimal file-backed frame metadata so munmap/
mprotect are correct (and stop the leak), confirm allocman headroom, point ld-musl's search at a
byte-serving store. **Pros**: unmodified vendored ld-musl (no fork); generalizes to dlopen +
transitive chains (the real long-term substrate for libssl bait); ~70% built on the same proven
reserve+alloc+seed pattern. **Cons**: eager seeding = one frame/page up-front (~150 pages for a
600 KB lib → confirm pool headroom); munmap metadata work; multi-segment reservation; **the mmap'd
.so lands in `LUCAS_MMAP_BASE`, NOT the `[BIN_BASE,BRK_BASE)` whitelist → must verify it doesn't
trip the OUTSIDE-TEXT detector**.

**C — Hybrid (RECOMMENDED).** Keep D1 exactly as-is (libc==ld-musl preloaded). Complete file-backed
mmap (B's work) **only for the genuinely-extra `.so`**. Resolve the extra lib via the **sysroot tree**
(`/usr/lib/*.so`, a packer change) + alias `/lib`→`/usr/lib` (or `DT_RUNPATH=/usr/lib` on the
fixture). Keeps the largest/most-fragile lib (libc) on the verified D1 path; exercises the new
runtime path with exactly **one small `.so`** for the gate. Decision-reversible: scales to B if easy,
falls back to working D1 if hard.

## Recommendation

**Approach C.** The narrow, concrete D2 engineering: lift the 1 MiB cap; add minimal file-backed
frame metadata (munmap/mprotect correctness + stop the leak); confirm allocman headroom for
~150-page libs; decide `/lib` vs `/usr/lib` resolution; and **confirm/extend the MSYSCALL
OUTSIDE-TEXT detector** for the mmap region (the one genuinely-new correctness + deception risk).

## Smallest D2 gate

A trivial PIE (musl-cross, like the D1 fixture) that calls **one** symbol from **one** extra `.so`
beyond libc. Cleanest: a hand-built minimal `libonefn.so` (ET_DYN, 2 PT_LOAD: R-X text + RW data)
exporting `int d2_probe(void){return 0x0D2;}`; main does `write(1, ok if d2_probe()==0xD2)`. Pack the
`.so` into sysroot `/usr/lib`, resolve via `/lib` alias or `DT_RUNPATH`. Gate: serial line proving
the call into the runtime-mmap'd `.so` returned the expected value + clean POWEROFF + 0 dynamic-box
faults + regression-delta 0 vs the D1 parent. Exercises exactly one
`open+fstat+mmap(R-X,PRIVATE)+mmap(RW)+mprotect+close` cycle — no transitive chains, no dlopen.

## Open questions for the operator (the brainstorm agenda)

1. **Approach**: confirm C (hybrid) vs B (full runtime mmap now) vs A (kernel preload)?
2. **Backing store**: sysroot `/usr/lib/*.so` (recommended — path tree + stateless op_read already
   consumed by file-backed mmap) vs binstore (flat) vs a new `/lib` region?
3. **Library search resolution**: alias `/lib`→`/usr/lib` in `vfs_resolve` (mirror V-HONEY-ALIAS) vs
   `DT_RUNPATH=/usr/lib` on the fixture vs hardcode `/usr/lib`?
4. **Eager vs lazy mmap**: keep eager full-seed (simple, ~150 frames/lib) vs lazy page-fault
   population (defers cost, needs a VMFault handler carrying fd+offset)? Eager is the lower-risk D2.
5. **munmap / frame metadata**: how much of the deferred munmap work is in-scope (accept-the-leak is
   fine for a one-shot gate, not for dlopen/dlclose bait)?
6. **MSYSCALL / deception**: file-backed libs land in `LUCAS_MMAP_BASE`, outside the
   `[BIN_BASE,BRK_BASE)` whitelist. Confirm ld-musl-relocated `.so` code won't trip OUTSIDE-TEXT, and
   decide whether file-backed-exec mmaps join the legit-text set — and what that means for
   distinguishing real lib code from injected shellcode (the deception story).
7. **Gate scope**: synthetic minimal `.so` (fastest, isolates the mechanism) vs a real toolchain
   two-lib binary; is `dlopen` in scope for D2 or strictly load-time `DT_NEEDED`?
