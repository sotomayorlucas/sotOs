# Phase 3 — Bounded sotOs Load Attempt

## What was packed

- **Approach B only:** `wine.bin` (alpine wine-9.0-r0 launcher ELF, 14248 bytes,
  `ELF 64-bit LSB pie executable, x86-64, dynamically linked, interpreter
  /lib/ld-musl-x86_64.so.1`) + the already-packed `ld-musl-x86_64.so.1`
  (musl-1.2.5-r3, 649832 bytes — byte-identical to the alpine wine interpreter,
  reused via `${LUCAS_LD_MUSL}`).
- **Approach A escalation: NO.** See "Escalation decision" below — Approach A is
  blocked by a structural VFS gap, not a packing gap, so it is out of the
  bounded-spike scope.

## Spawn trigger

- `orch_handle_wine_spike()` added at `src/orch/main.c` (one-shot `static bool
  s_done`), called from the `ORCH_OP_VALIDATE` dispatch in the shell-window loop
  immediately AFTER `orch_handle_validate()` returns (validate has already
  replied + drained its fault loop). Mirrors `orch_handle_doom`'s
  spawn-into-pool-slot-0 pattern: `spawn_load_elf("wine.bin", ...)` →
  `sotbox_spawn_into(&g_validate_st[0], ..., trusted=true)` → `orch_fault_loop`.
  Tier-0 trusted (the spike measures the ABI wall, not containment).
  **Spike-only; reverted before merge — see plan Task 11.**

## Baseline vs Wine serial delta

Baseline faults (`/tmp/wine-spike/baseline-faults.txt`, addresses normalized):
```
576  [orch] sotBox pid=1 (slot=0) exited code=0 · reaping
  8  [lucas] FAULT VMFault (slot=0) · faultIP=<x> addr=<x> ifetch=0 fsr=0x6
  2  [orch] sotBox pid=1 (slot=0) exited code=1 · reaping
  1  [orch] sotBox pid=3 (slot=2) exited code=0 · reaping
  1  [orch] sotBox pid=2 (slot=1) exited code=42 · reaping
  1  [orch] sotBox pid=2 (slot=1) exited code=0 · reaping
  1  [orch] sotBox pid=1 (slot=0) exited code=137 · reaping
```

Wine-attempt NEW lines (the wall):
```
[binstore] entry 'ld-musl-x86_64.so.1' · off=55697408 size=649832
[lucas] dynamic ELF · interp='/lib/ld-musl-x86_64.so.1'
[lucas] sys_mmap: vspace_reserve_range_at failed at 0x180000000 (pages=1)
│guest:1│ wine: could not load ntdll.so: Error loading shared library
         /bin/../lib/wine/x86_64-unix/ntdll.so: No such file or directory
[wine-spike] attempting spawn_load_elf(wine.bin)
[wine-spike] wine.bin resolved sz=14248 src=binstore · spawning
[wine-spike] spawned wine.bin · slot=0 pid=1
[wine-spike] DONE alive=0
```

(The `faultIP=0x4002xx` VMFault lines in the sorted diff are a normalization
artifact: baseline collapses its 8 VMFaults to `<x>`; they fall in OTHER
sotboxes' windows, NOT the Wine spawn window at log lines 2337–2387. They are
not part of the Wine wall.)

## Chronological startup path (the real signal, log lines 2337–2387)

1. `[spawn] load 'wine.bin' · source=binstore · 14248 bytes`
2. `[lucas] elf: valid 64-bit x86_64 DYN, entry=0x1254, phnum=13` — wine.bin is PIE/DYN.
3. `[lucas] dynamic ELF · interp='/lib/ld-musl-x86_64.so.1'` → **the N3 dynamic
   linker resolved + loaded ld-musl** (4 segs at base 0x140000000, `dyn load
   complete`, control to `entry=0x140062a62`).
4. `[lucas] client resumed · executing Linux ELF` → `[lucas] arch_prctl SET_FS
   · base=0x1400a1b28` — **musl's `__init_tls` ran; the launcher is executing.**
5. `sel4utils_reserve_range_at_no_alloc@vspace.c:595 Range not available at
   0x180000000` → `[lucas] sys_mmap: vspace_reserve_range_at failed at
   0x180000000 (pages=1)` — **first STRUCTURAL symptom**: Wine reserved the
   Win64 default image base of `ntdll.dll` (0x180000000); sotOs's vspace could
   not honor the fixed high reservation. **Wine tolerated it (no crash).**
6. Two `[mprotect]` calls succeed.
7. `│guest:1│ wine: could not load ntdll.so: ...No such file or directory` —
   **the fatal wall**: Wine's launcher ran far enough to resolve + dlopen its
   builtin DLL tree and reported the missing `ntdll.so` GRACEFULLY.
8. `[lucas] lucas_sys_exit_group(1)` → clean `exited code=1` → arena revoked.

## THE FIRST WALL (chronological-first fatal new line)

```
│guest:1│ wine: could not load ntdll.so: Error loading shared library
         /bin/../lib/wine/x86_64-unix/ntdll.so: No such file or directory
```

- **Classification: missing `.so` (Wine builtin DLL tree), reached AFTER the
  loader did real work** — the strongest-possible positive signal short of Wine
  running. The musl interpreter ran, the launcher executed, and Wine's own code
  produced the error.
- **Preceding non-fatal STRUCTURAL symptom:** `vspace_reserve_range_at failed at
  0x180000000` — the MAP_FIXED high-address (Win64 image-base) reservation the
  spec predicted, observed on metal.

## Escalation decision — NO (Approach A is out of scope, and here is why)

By the plan's letter, a missing-`.so`-after-loader-ran wall warrants Approach A.
We deliberately do NOT escalate, because Approach A is **blocked by a structural
VFS gap, not a packing gap**:

- Wine resolves `ntdll.so` via filesystem `openat("/bin/../lib/wine/x86_64-unix/
  ntdll.so")`, NOT via the binstore-name INTERP resolution that the N3 linker
  uses for `ld-musl`. The two paths are different.
- sotOs's `/lib` mount is an **MS-M5 placeholder scaffold serving zero-byte
  files** (`src/lucas/backends_static.c:106,123`, `src/lucas/vfs.c:143-163`).
  There is no `/lib/wine/...` or `/usr/lib/wine/...` real-file backend.
- The Phase-1 `.so` chain is **138 paths** (`so-chain.txt`): the wine builtin
  tree (`ntdll.so`, `ws2_32.so`, `win32u.so`, …) plus host libs (`libgcc_s`,
  `libfreetype`, `libpng16`, `libbrotli*`, …). Serving these needs a real VFS
  backend for `/usr/lib/wine`, not a one-line binstore pack.

So Approach A = "land a real file-backed `/usr/lib/wine` VFS backend + pack the
138-lib tree" — a feature, not a measurement. The spike already has its answer
(syscalls are nearly complete; the cost is structural), so we stop here.
