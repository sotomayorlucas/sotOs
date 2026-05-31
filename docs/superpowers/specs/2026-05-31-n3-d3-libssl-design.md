# N3 / D3 · Run a libssl/libcrypto-linked binary (the honeypot bait) · design

> **Status**: design (operator-approved, 2026-05-31). Decisions from the brainstorm:
> **D3b-DIRECT** — lazy file-backed mmap AND real OpenSSL in ONE spec (not decomposed) · bait =
> **real OpenSSL** (musl-built libssl.so.3 + libcrypto.so.3 extracted from an Alpine apk). Builds on
> D1+D2 (shipped). Exploration: the `d3-libssl-design-exploration` workflow (2026-05-31). Branch:
> continues on `sotnet-egress-n1` or a fresh `n3-d3-libssl` off main.

## Goal

A binary **dynamically linked against OpenSSL** (`DT_NEEDED` libssl.so.3 → libcrypto.so.3 → libc.so)
runs on sotOs and exercises a real crypto primitive (RNG + a digest), proving sotOs can host the
dynamically-linked-OpenSSL tools that real adversaries use. First gate is **offline** (no network):
`OPENSSL_init_crypto` + `RAND_bytes` + an `EVP` SHA-256 → a serial line. (A TLS handshake over the
wire is a D3-follow-on, once the lib loads + RNG works.)

## Why this needs new work (the measured constraint)

D2's file-backed mmap is **eager**: it reserves a `.so`'s whole span and allocates+seeds a real
frame for every page up front. Because shared-object PT_LOADs are **2 MiB-aligned**, even the 7 KB
`libonefn.so` already eager-seeds **~513 pages**. The seL4 static allocman pool
(`ORCH_ALLOCMAN_POOL_BYTES`, `src/orch/bootstrap.c`) and the file-backed mmap cap
(`LUCAS_MMAP_FILE_MAX`, `handlers_mem.c`) are the **same 16 MiB ceiling**. A real `libcrypto.so`
(~4–5 MB) + `libssl.so` + libc, co-resident with 2 MiB inter-segment gaps, **cannot fit eagerly**.
So **lazy file-backed mmap is a prerequisite**, not an optimization.

Two corrections from the dig: **`getrandom` already exists** (`handlers_proc.c:940`), and the
musl-cross toolchain ships **no** OpenSSL — D3b sources the `.so`s from an Alpine apk.

## Architecture (two layers, one spec; implement + verify in this order for attributability)

### Layer 1 — Lazy file-backed mmap (kernel/MMU; prove FIRST)

`lucas_mmap_file_backed` (`handlers_mem.c`) currently does reserve→alloc→seed eagerly. Add a **lazy
path** for file-backed `MAP_PRIVATE` mappings at or above a threshold (e.g. > 64 KiB; keep D2's
eager path for tiny mappings to avoid disturbing the proven case):

1. **Lazy-region table** in `lucas_state` — a fixed array `lazy_regions[LUCAS_MAX_LAZY_REGIONS]`
   (8; musl rarely has >3 `DT_NEEDED`), each `{ uintptr_t vstart, vend; int fd; uint64_t file_off;
   uint64_t file_len; seL4_CapRights_t rights; bool in_use; }`. `file_len` is the byte length that
   maps real file content (bytes past it are the POSIX zero tail).
2. **Lazy reserve** — for the lazy path: `vspace_reserve_range_at(span)` to claim the address range
   **without** `vspace_new_pages_at_vaddr` (no frames). Register a lazy region. Return `chosen_vaddr`.
3. **VMFault backing handler** — in `fault_loop.c`, in the non-syscall VMFault path (after
   `ReadRegisters`, **before** the `g_vm_fault_cap` decrement): if `st->is_dynamic` and the fault
   address (`mr1`) lands in a registered lazy region, **back it**: allocate ONE frame, map it at the
   page (own reservation or `vspace_new_pages_at_vaddr` for that page), seed it via the existing
   `dup_and_map` + `op_read(fd, file_off + (page - vstart))` pattern (zero the tail past `file_len`),
   map with the region's rights, `seL4_Reply` to resume, and return **without decrementing
   `g_vm_fault_cap`** (else libcrypto's first faults would suspend the box). If not a lazy fault,
   fall through to the existing suspend logic unchanged. Gate the whole check on `st->is_dynamic` so
   the static/trusted hot path is untouched.
4. **MAP_FIXED overlay onto a lazy span** (the trickiest interaction): when musl `MAP_FIXED`-overlays
   a segment onto a lazily-reserved span, the D2 overlay branch (`handlers_mem.c:209`) sees no frame
   (`vspace_get_cap` → CapNull) and would fall to fresh reserve (which fails — the lazy reservation
   owns the range). **Resolution**: in the file-backed mmap path, detect MAP_FIXED targeting an
   existing lazy region and **eagerly seed just the overlaid pages** into that region (allocate+seed
   those pages now, mark them backed), with the overlay's rights. The overlaid range is small (the
   RW data segment), so eager-seeding it is cheap and correct.

### Layer 2 — Real OpenSSL (userspace/ABI; layer on proven Layer 1)

5. **Source the libs** — extract musl-built `libcrypto.so.3` + `libssl.so.3` (and their SONAME
   symlinks) from an Alpine `apk` (Alpine is musl-built). Vendor under `src/test/sotOs-hello-ssl/`
   and pack into the sysroot `/usr/lib` (the packer bakes `lib/*` flat; the 16 MiB sysroot **image
   region** has headroom — distinct from the runtime allocman pool). Resolve the SONAME the binary
   requests (`libssl.so.3` etc.) — the `/lib`→sysroot alias already routes `/lib/<x>`.
6. **The bait fixture** `hello_ssl.bin` — a musl-cross PIE linking `-lssl -lcrypto` that does
   `OPENSSL_init_crypto(...)`, `RAND_bytes(buf, 16)`, and an `EVP` SHA-256 of a known input, then
   prints `[hello-ssl] libcrypto OK <hex-prefix>` (verifiable digest) on success. No network.
7. **Syscall gaps — reactive** (matches the project's boot-and-eyeball discipline): boot, watch for
   `UnknownSyscall`/ENOSYS via the `sys_enosys` stub + `lucas_last_enosys_sysno`, and fill each gap.
   `getrandom` is present. Likely candidates: `getauxval`/AT_RANDOM (already in auxv from D1),
   `clock_gettime` (present), possibly `madvise`/`mremap`, `sysinfo`, or config-file `openat` of
   `/etc/ssl/openssl.cnf` (which can ENOENT harmlessly — OpenSSL tolerates a missing config). Fill
   only what blocks the gate.

## Components / files

| File | Change |
|------|--------|
| `src/lucas/state.h` | ADD `lazy_regions[LUCAS_MAX_LAZY_REGIONS]` + the region struct |
| `src/lucas/handlers_mem.c` | ADD lazy path to `lucas_mmap_file_backed`; MAP_FIXED-overlay-onto-lazy seeding; a `lucas_lazy_back_page(st, vaddr)` helper reused by the fault handler |
| `src/lucas/fault_loop.c` | ADD the lazy-backing hook in the VMFault path (is_dynamic-gated, no fault-cap decrement on a lazy hit) |
| `src/test/sotOs-hello-ssl/` | CREATE: `hello_ssl.c`+`hello_ssl.bin`, vendored `libssl.so.3`+`libcrypto.so.3`(+symlinks), `Makefile.fixture`, `README.md` |
| `src/CMakeLists.txt` | Pack the OpenSSL `.so`s → sysroot `/usr/lib`; `hello_ssl.bin` → binstore |
| `src/sotshell/main.c` | ADD `hello-ssl` command + demo entry |
| `src/lucas/dispatch.c` + handlers | Fill any syscall gaps surfaced reactively at boot |

## Gate (D3)

`[hello-ssl] libcrypto OK <hex>` on the serial (the digest prefix proves a real crypto op ran), with
fault-handler log lines showing **lazy page backing** (frames seeded on-demand, NOT the whole multi-MB
span up front), measured allocman headroom proving the eager cost was avoided, clean POWEROFF, 0
unexpected dynamic-box faults beyond the lazy seeds, and regression-delta 0 vs the D1/D2 gates.

## Risks / open items

- **Hot-path safety**: the lazy hook is in the fault loop — a bug can hang/crash any sotbox. Gate
  strictly on `st->is_dynamic` + a registered region; never touch `g_vm_fault_cap` on a lazy hit.
- **musl ABI match**: the Alpine OpenSSL `.so`s are built against Alpine's musl; our interpreter is
  the musl.cc `ld-musl`. musl has no symbol versioning, so this is normally fine, but a musl
  major-version skew could break relocation — verify the Alpine musl version is close to musl.cc's;
  if it breaks, build OpenSSL from source with the musl-cross toolchain (fallback).
- **OpenSSL startup variance** (the D3b-DIRECT risk the operator accepted): RNG seeding, config
  parse, atexit, arena `mmap`/`madvise`. Reactive ENOSYS-fill + a missing-config ENOENT tolerance
  handle most; budget for 1–2 syscall additions.
- **MAP_FIXED-overlay-onto-lazy**: the one subtle correctness case — covered by eager-seeding the
  overlaid pages (§4).
- **Implementation order**: build + boot-verify Layer 1 (lazy mmap) on a libonefn-forced-lazy or a
  synthetic large `.so` BEFORE adding OpenSSL, so a Layer-1 bug is caught without OpenSSL noise —
  even though the final gate is OpenSSL (one spec, ordered tasks).

## Non-goals (D3 first gate)

- No TLS handshake over the wire (offline crypto only · a follow-on once the lib loads).
- No `dlopen` (load-time `DT_NEEDED` only).
- No munmap reclaim of lazy regions (accept the reservation persists · no dlclose).
- No making the mmap region part of the MSYSCALL text whitelist (audit-only-for-dynamic stays · the
  deception signal is kept, per D2).
