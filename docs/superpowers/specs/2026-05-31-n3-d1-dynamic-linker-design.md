# N3 / D1 · dynamic ELF loading — first cut: a trivial dynamic-musl binary runs · design

> **Status**: designed + de-risked + artifacts ready (toolchain/runtime/test-binary).
> The intricate loader implementation is the next step (best done with fresh context).
> Authored autonomously (operator-approved D1→D2→D3 run; external musl vendoring greenlit).
> Branch: continues on `sotnet-egress-n1` (or a fresh `n3-dynamic-linker` off main).

## Goal (D1, the foundation of the dynamic-linker epic)

A **dynamically-linked-against-musl** binary runs end-to-end on sotOs and prints its
output — proving the dynamic-loading path. sotOs today runs ONLY static ELFs
(`elf_loader.c` rejects `PT_INTERP`). D1 opens dynamic loading; D2 = bigger/multi-lib
binaries; D3 = `libssl`/`libcrypto` → real dynamic network tools (the honeypot bait).

## Approach (real ld-musl as the interpreter · NOT an in-OS loader)

Do it the way Linux does: the kernel loads BOTH the main binary and the interpreter
(`/lib/ld-musl-x86_64.so.1`), sets the auxv, and jumps to **the interpreter's** entry.
`ld-musl` (running in-guest, via LUCAS syscalls) then relocates everything and jumps to
the binary. We do NOT reimplement the loader — the loader IS musl's `ld-musl`. The
codebase already has the scaffolds for this: `stack_setup.c` has `AT_BASE`/`AT_PHDR`/
`AT_ENTRY` "MS-M3 prep" (today `AT_BASE=0` for static); `elf_loader.c` captures the
`PT_INTERP` path; `handlers_mem.c` has a partial file-backed mmap (MS-M5).

## KEY FINDING (de-risks D1): a libc-only musl binary needs NO file-backed mmap

For musl, the interpreter IS libc — a single file `ld-musl-x86_64.so.1` (the vendored
Alpine/musl-cross `libc.so`, **750584 bytes, ET_DYN PIE**, 2 PT_LOAD segments:
`R-X` text `0x92c38` @off 0; `RW` data filesz `0x934`/memsz `0x3580` @vaddr `0x293b80`;
p_align `0x200000`). The test binary `hello_dyn.bin` is also PIE; `DT_NEEDED = libc.so`.

So the full path for D1 is: the kernel loads the binary + the interp (both via the
**existing segment-load path**, just at PIE bases), sets the auxv, jumps to ld-musl.
ld-musl relocates itself + the binary, sees `DT_NEEDED libc.so` is **already loaded**
(it's the interp = itself), and jumps to the binary's entry. **No additional `.so` is
mmap'd → the file-backed-mmap crux is NOT needed for D1.** (It IS needed for D2/D3,
where binaries load extra libs like libssl — deferred.)

## Components / changes (D1)

1. **Vendor the runtime + package the test binary.** Expose `ld-musl-x86_64.so.1`
   (the 733 KB libc.so, in `src/test/sotOs-hello-dyn/`) in the image at the path the
   binary's INTERP requests: **`/lib/ld-musl-x86_64.so.1`** (via the sysroot region /
   VFS). Package `hello_dyn.bin` like the other fixtures (orch CPIO or binstore).
   *(Decide the exact storage region during impl — the sysroot-pack at `/lib` is the
   natural home; confirm the VFS resolves `/lib/...`.)*
2. **`src/lucas/elf_loader.c` — accept dynamic ELFs.** Stop rejecting `PT_INTERP`.
   Load the main binary's `PT_LOAD`s at a base (PIE → non-zero base). Then open the
   interp path (already captured into `interp_path`) from the VFS and load ITS
   `PT_LOAD`s at a non-overlapping `interp_base` (respect p_align `0x200000` → 2 MiB-
   aligned bases). Zero-fill bss (memsz>filesz) for the RW segment. This reuses the
   static-segment-load logic, applied to two ELFs at bases.
3. **`src/lucas/stack_setup.c` — complete the MS-M3 auxv.** Set `AT_PHDR =
   binary_base + e_phoff`, `AT_PHNUM = e_phnum`, `AT_PHENT = e_phentsize`,
   `AT_ENTRY = binary_base + binary e_entry`, `AT_BASE = interp_base`, keep
   `AT_RANDOM`. (Today these are static placeholders.)
4. **Entry point = `interp_base + interp e_entry`** (jump to ld-musl, not the binary).
   Wire this through the spawn/start path (`spawn.c`/`spawn_native.c` / wherever the
   client RIP is set).

## Gate (D1)

`hello_dyn` (dynamic musl) runs and prints `[hello-dyn] dynamic musl OK`, no fault,
clean POWEROFF. Likely runtime syscalls ld-musl uses at startup: `arch_prctl`
(ARCH_SET_FS for TLS · supported), `brk`/anonymous `mmap` (supported), `mprotect`
(supported), `set_tid_address`/`rseq` (supported), `readv`/`write`. Any missing one
surfaces as an UnknownSyscall fault → add it (this is the incremental ABI work). Verify
by boot-eyeball (`LC_ALL=C grep -a`).

## Risks / open items for impl

- **Base selection + 2 MiB alignment** for the two PIE loads (binary + interp) — must
  not overlap each other, the stack (`LUCAS_INITIAL_STACK`), the mmap region
  (`LUCAS_MMAP_BASE = 0x40000000`), or brk. Pick bases deliberately.
- **Reading the interp file at load time** — `elf_loader` runs in orch; it must read
  `/lib/ld-musl-x86_64.so.1` via the VFS (the same backend the binstore/sysroot uses).
  Confirm the read path works from the loader context.
- **TLS**: ld-musl sets up TLS via `arch_prctl`; confirm the guest FS base is honored.
- ld-musl may probe via syscalls we stub differently (e.g., it reads its own phdrs from
  `AT_PHDR`/`AT_BASE` — make sure those are exact).

## Artifacts ready (committed)

- `src/test/sotOs-hello-dyn/hello_dyn.c` + `hello_dyn.bin` (dynamic musl test binary).
- `src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1` (the vendored dynamic runtime, 733 KB).
- `Makefile.fixture` (rebuild with the musl-cross toolchain · `MUSL_CROSS=…`).
- The musl-cross toolchain is at `/tmp/x86_64-linux-musl-cross` (musl.cc · NOT committed;
  re-fetch with `wget https://musl.cc/x86_64-linux-musl-cross.tgz` if gone).

## Non-goals (D1)

- No file-backed mmap of extra `.so`s (D2/D3 · libssl etc.).
- No glibc (musl only — small, raw-syscall, matches LUCAS + the existing sysroot).
- No `dlopen`/lazy binding beyond what a trivial libc-only PIE exercises.
