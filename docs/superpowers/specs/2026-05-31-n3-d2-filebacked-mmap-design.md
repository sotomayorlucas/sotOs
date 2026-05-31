# N3 / D2 · file-backed mmap — multi-lib dynamic binaries · design

> **Status**: design (operator-approved direction, 2026-05-31). Decisions captured from the
> brainstorm: **Approach B** (complete runtime file-backed mmap; unmodified ld-musl drives) ·
> **real `-lm`/libm.so gate** · **keep the mmap region as a deception signal** (do NOT whitelist
> file-backed exec mmaps as text). Builds on D1 (SHIPPED). Branch: continues on `sotnet-egress-n1`
> or a fresh `n3-d2-filebacked-mmap` off main. Pre-brainstorm exploration:
> `2026-05-31-n3-d2-filebacked-mmap-exploration.md`.

## Goal

A dynamically-linked PIE that `DT_NEEDED`s **one extra shared object beyond libc** (musl `libm.so`)
runs end-to-end and prints a gate line proving a call into the **runtime-mmap'd** library returned
the right value. This proves the file-backed-mmap path: ld-musl, at runtime, `openat`s + `mmap`s
libm.so itself and relocates it. D1 needed no file-backed mmap (libc == the kernel-preloaded
ld-musl); D2 is the first lib that ld-musl must load through real `mmap(fd)`.

## Approach (B · unmodified ld-musl drives runtime mmap)

Keep D1 exactly as-is: the kernel base-loads the PIE + ld-musl and jumps to ld-musl. For each extra
`DT_NEEDED`, **unmodified ld-musl** performs (Linux x86_64 musl):
`openat(AT_FDCWD, "/lib/libm.so...", O_RDONLY)` → `fstat` → `mmap(hint, filesz, PROT_READ|PROT_EXEC,
MAP_PRIVATE, fd, p_offset)` for the R-X text PT_LOAD → `mmap(.., PROT_READ|PROT_WRITE, MAP_PRIVATE,
fd, p_offset)` (+ a separate `MAP_ANONYMOUS` page for the bss tail where memsz>filesz) for the RW
data PT_LOAD → `mprotect` to tighten → `close`. We do NOT fork/patch musl. We make sotOs serve the
file bytes and populate the mmap'd pages. (Open/fstat/close + mprotect are already complete;
file-backed mmap is ~70% built in `lucas_mmap_file_backed`, `handlers_mem.c:98-288`.)

## Components / changes

### 1. Complete `lucas_mmap_file_backed` (`src/lucas/handlers_mem.c`)
The scaffold already: picks a vaddr (honors MAP_FIXED/hint), applies W^X + MPK execute-only,
reserves+allocates frames (`vspace_reserve_range_at` + `vspace_new_pages_at_vaddr`), and **eagerly
seeds** each page via `fde->mount->ops->read(state, handle, local, want, offset+page_start)` through
a `dup_and_map` window. Required changes:
- **Lift the 1 MiB per-call cap** (`:101-107`). musl's libm.so text/data segments are small
  (tens of KiB) but the cap must not reject a legitimate `.so` segment. Replace the hard
  `-ENOMEM` with a sane ceiling (e.g. 16 MiB) sized to the allocman headroom (see §5).
- **Keep MAP_PRIVATE-only** (`:119-122`, already correct — musl uses MAP_PRIVATE for libs).
- **bss tail**: when ld-musl maps the data segment, the `memsz>filesz` remainder is a separate
  `MAP_ANONYMOUS` mmap in musl — already served by the anonymous path (seL4 zero-frames). Confirm
  the file-backed call seeds exactly `filesz` bytes and leaves the rest zero.
- **File-backed frame metadata** (minimal): record, per mapped vaddr range, that it is file-backed
  (so `mprotect`'s existing per-frame remap stays correct and a future `munmap` can free). For the
  D2 gate, a leaking `munmap` is acceptable (one-shot, no dlclose) — but add at least enough
  bookkeeping that `mprotect` on these pages works. (Full munmap reclaim is deferred · note it.)

### 2. Backing store — pack libm.so into the sysroot (`build-sysroot.sh` + `src/CMakeLists.txt`)
The sysroot `[60..76MiB)` is a path-indexed tree mounted at `/usr`, serving open/read/stat with a
**stateless-offset `op_read`** (exactly what file-backed mmap calls). It holds only static libs
today. Add `libm.so` (from the musl-cross toolchain, same source as the D1 ld-musl) at
`/usr/lib/libm.so...`. Entry budget (384) + region (16 MiB) have headroom.

### 3. Library search resolution — alias `/lib` → `/usr/lib` (`src/lucas/vfs.c`)
ld-musl's default search + the D1 INTERP path use `/lib`; the `/lib` mount is a placeholder that
ENOENTs (`vfs.c:124-128`). Add a `/lib` → sysroot `/usr/lib` alias in `vfs_resolve` (mirror the
existing V-HONEY-ALIAS pattern, `vfs.c:56-66`) so `openat("/lib/libm.so...")` resolves to the
packed sysroot file. (Alternative — `DT_RUNPATH=/usr/lib` on the fixture — kept as fallback.)

### 4. MSYSCALL / deception — keep the signal, make it AUDIT-ONLY for dynamic boxes (`fault_loop.c`)
Per the operator's choice, file-backed lib code is **NOT** whitelisted as text. It lands in the
`LUCAS_MMAP_BASE` (0x40000000) region — outside the `[BIN_BASE,BRK_BASE)` window D1 whitelisted —
so when libm code issues a syscall it **trips OUTSIDE-TEXT**, which is the desired deception signal
(real adversary libs running from mmap'd pages are recorded). **Critical correctness constraint**:
the untrusted OUTSIDE-TEXT path does a **blocking mid-fault `seL4_Call` to the sentinel** (`fault_loop.c:210-223`)
— the exact mechanism that hung D1's `arch_prctl`. For a **dynamic** box this would hang on the
first libm syscall. So: for `st->is_dynamic`, take the **audit-only** branch (log + sotGuard event,
single-fire, NO blocking Call) — identical to the existing trusted-box handling (`:193-209`) — then
CONTINUE dispatching the syscall. Net: the deception signal is recorded (operator sees lib code
syscalling from outside the PIE text), the box does not hang, and genuine injected shellcode in the
anonymous-mmap/heap/stack regions still trips the same audit signal. (This is the one genuinely-new
correctness risk the exploration flagged; this resolves it in line with the operator's deception
choice.)

### 5. Frame budget (confirm, not change)
Eager seeding allocates one frame/page up-front. libm.so is small (~tens of pages); plus D1's
PIE+ld-musl (~150 pages for ld-musl). Confirm the static allocman pool has headroom before lifting
the cap; if tight, the lift ceiling in §1 bounds it. Log the page count per file-backed mmap.

### 6. Fixture (`src/test/sotOs-hello-dyn2/`)
A musl-cross PIE linking `-lm`, calling one libm function whose result is verifiable without libm
internals leaking (e.g. `(int)lrint(sqrt(170.0)) == 13`, or `(int)pow(2,10) == 1024`). Prints
`[hello-dyn2] libm OK` on the expected value, `libm FAIL` otherwise. Build `libm.so` + the binary
with the toolchain at `/tmp/x86_64-linux-musl-cross` (re-fetch if gone). Pack libm.so to sysroot
`/usr/lib`, the binary to the binstore (like hello_dyn). Add a `hello-dyn2` sotshell command +
demo_commands entry (ordinary sotbox · Tier-0 · untrusted · PLEDGE_ALL).

## Gate (D2)

`[hello-dyn2] libm OK` on the serial; clean POWEROFF; **0 dynamic-box faults**; regression-delta 0
vs the D1 parent (DHCP/TLS/wayland/hello-dyn gates all still green). The boot log shows ld-musl
`openat`+`mmap` of `/lib/libm.so...`, the file-backed seed (`[mmap-file] ... N pages`), and an
audit-only OUTSIDE-TEXT line for the libm call (the recorded deception signal) — NOT a hang.
Verify by boot-eyeball (`LC_ALL=C grep -a`).

## Non-goals (D2)

- No full munmap reclaim (accept the leak for the one-shot gate · note it).
- No `dlopen`/`dlclose` (load-time `DT_NEEDED` only).
- No transitive chains (libssl→libcrypto) — that is D3, once one extra `.so` works.
- No whitelisting file-backed exec mmaps as text (operator chose to keep the deception signal).

## Risks / open items for impl

- **musl `.so` mmap exact sequence**: confirm against the real ld-musl whether it maps the whole
  file once (PROT_READ) then mprotects per-segment, vs separate per-PT_LOAD mmaps — the seed logic
  must match what ld-musl actually requests (instrument the first run's open/mmap/mprotect args).
- **MAP_FIXED multi-segment**: ld-musl reserves a range then maps segments into it; the current
  single-hint path (`:128-139`) must not collide adjacent segment mmaps. Verify or add range
  reservation.
- **The audit-only OUTSIDE-TEXT change** must be gated strictly on `st->is_dynamic` so static-box
  deception behavior is unchanged (no regression to the sentinel/promotion tests).
- **libm.so symbol versioning / GNU hash**: ensure the musl-cross libm.so is plain musl (no glibc
  versioning) so ld-musl relocates it cleanly (same provenance as the D1 ld-musl).
