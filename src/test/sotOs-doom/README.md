# sotOs-doom — Phase 1a: headless doomgeneric static build

Doom running on sotOs as a sandboxed sotbox process. Phase 1a is headless:
doomgeneric ticks 200 frames of the title-screen demo loop and writes each
ARGB frame to `/dev/fb0` (handled by a later task).

## Prerequisites

**musl-cross toolchain** — must exist at `/tmp/x86_64-linux-musl-cross`:

```sh
curl -L https://musl.cc/x86_64-linux-musl-cross.tgz | tar -xz -C /tmp
```

## Two-command rebuild

```sh
bash fetch-doomgeneric.sh   # vendors ozkl/doomgeneric into external/doomgeneric/
make -f Makefile.fixture    # compiles doom.bin (static musl ELF, ~500 KB)
```

`doom.bin` is a static-pie Linux ELF containing the full doomgeneric engine
plus the sotOs shim (`doomgeneric_sotos.c`). It is gitignored by default
(matches `*.bin`); it is committed prebuilt alongside `freedoom1.wad` via
`git add -f` in a later task.

## Files

| File | Purpose |
|------|---------|
| `doomgeneric_sotos.c` | sotOs platform shim — 5 DG_* callbacks + main |
| `Makefile.fixture` | static-musl build recipe |
| `fetch-doomgeneric.sh` | vendors ozkl/doomgeneric into `external/doomgeneric/` |

## Notes

- `external/doomgeneric/` is gitignored — run `fetch-doomgeneric.sh` to re-vendor.
- The build excludes all upstream platform files (xlib, sdl, allegro, emscripten, linuxvt, soso, sosox, win) and their SDL/allegro sound backends to avoid missing-header failures.
- `doom.bin` will segfault on a plain Linux host (it expects `/dev/fb0` and `/freedoom1.wad` via the sotOs kernel). This is expected — run it only inside sotOs.
