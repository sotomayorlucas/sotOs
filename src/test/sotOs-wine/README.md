# sotOs-wine — Phase-3 staging (wine-spike, Approach B)

Local-only staging for the v2 wine-spike bounded load attempt. **The binaries
are gitignored and never committed** (large + license-encumbered); this file
records exactly how to re-stage them.

## Provenance

- Image: `wine-spike:3.20` — built by `scripts/wine-spike/phase1-characterize.sh`
  (alpine:3.20 + `apk add wine strace`; wine-9.0-r0, musl-1.2.5-r3).
- `wine.bin` ← container `/usr/bin/wine` (resolved via
  `readlink -f "$(command -v wine)"` → `/usr/bin/wine`, a real ELF, not a script):
  - `file`: ELF 64-bit LSB pie executable, x86-64, dynamically linked,
    interpreter `/lib/ld-musl-x86_64.so.1`,
    BuildID d5b60b1fe5e7e453f6b8766c6d1c952dbd03109f, stripped. 14248 bytes.
  - `readelf -d`: single `NEEDED: libc.musl-x86_64.so.1` (alpine alias of ld-musl).
- `ld-musl-x86_64.so.1` ← container `/lib/ld-musl-x86_64.so.1`:
  - sha256 `19738ba9…4b66` — **byte-identical** to the already-packed
    `src/test/sotOs-hello-dyn/ld-musl-x86_64.so.1`, so the binstore pack reuses
    the existing entry and only `wine.bin` is added (see `src/CMakeLists.txt`).

## Re-stage

```bash
scripts/wine-spike/phase1-characterize.sh   # builds wine-spike:3.20 if absent
CID=$(podman create wine-spike:3.20)
podman cp "$CID:/usr/bin/wine" src/test/sotOs-wine/wine.bin
podman cp "$CID:/lib/ld-musl-x86_64.so.1" src/test/sotOs-wine/ld-musl-x86_64.so.1
podman rm "$CID"
```
