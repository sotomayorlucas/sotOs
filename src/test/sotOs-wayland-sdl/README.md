# v2.3-M3 · real SDL2 software rendering over real Wayland (no EGL)

`sdlspike.c` is an **unmodified** real SDL2 app. Against sotOs's honest Wayland
compositor it does software rendering over `wl_shm` — `SDL_RENDERER_SOFTWARE`
**and** the `SDL_GetWindowSurface` framebuffer API — with **no EGL/GL/Mesa**.

This was the v2.3-M3 milestone: SDL2's wayland backend ships no native wl_shm
software framebuffer (software surfaces route through a GL texture → EGL), so we
added one to the SDL **library** (not the app):
`patches/sdl2/0002-wayland-shm-framebuffer.patch` — a native
`Wayland_CreateWindowFramebuffer`/`Update`/`Destroy` trio (wl_shm pool + buffer,
mirroring SDL_waylandmouse.c's cursor path), registered in the wayland device.
With `SDL_FRAMEBUFFER_ACCELERATION=0`, SDL routes to that driver hook.

OS-side enablers (committed):
- `src/orch/shm_pool.h` — `ORCH_SHM_MAX_FRAMES` 16→1024 (a 64 KiB pool can't
  hold a window framebuffer; 4 MiB/pool covers up to the 1280×720 output).
- `src/orch/shm_pool.c` — per-pool guest-vaddr stride (a client with >1 live
  pool, e.g. two windows, no longer collides at `LUCAS_SHM_POOL_BASE`).
- `src/wayland-compositor/main.c` — `wl_shm_pool.destroy/resize`,
  `wl_buffer.destroy`, `xdg_wm_base.destroy` no-op acks (a real toolkit destroys
  the pool right after creating its buffer; an EPROTO there errors the client's
  wl_display and hangs it).

## Reproduce (spike harness — not committed; needs /tmp/wlspike artifacts)

1. Build SDL 2.30.9 in `alpine:3.20` with `patches/sdl2/0001` (dynapi off) +
   `patches/sdl2/0002` (wl_shm fb), `-DSDL_WAYLAND=ON -DSDL_X11=OFF
   -DSDL_VIDEO_VULKAN=OFF`, strip-debug; stage into `/tmp/wlspike/libs/` with the
   wayland/xkb closure (libwayland-client/cursor/egl, libxkbcommon, libffi) +
   Alpine `ld-musl-x86_64.so.1` + xkeyboard-config → `/tmp/wlspike/xkbshare`.
2. Compile `sdlspike.c` against `sdl2-dev` → `/tmp/wlspike/sdlspike.bin`.
3. Re-instate the SPIKE-TEMP harness (CMake: `LUCAS_LD_MUSL` → Alpine ld, add
   `sdlspike.bin` to the binstore packer, stage the libs into the sysroot lib,
   pass `/tmp/wlspike/xkbshare` as the sysroot packer's 4th arg; sotShell:
   `cmd_sdlspike` + a `"sdlspike"` entry in `demo_commands[]` before `bbsh`).
4. `rm build/images/sotfs.img && just build && just run-headless`.

## Expected (verified green, zero faults)

```
[sdlspike] SDL_Init(VIDEO) OK
[sdlspike] video driver = wayland
[wl-compositor] commit surf=9 buf=15 320x240 ... px0=0x007e5a21   (×3)
[sdlspike] renderer: rendered 3 frames via wl_shm · RENDERER PATH GREEN
[wl-compositor] commit surf=16 buf=22 256x256 ... px0=0x00215a7e  (×3)
[sdlspike] surface: rendered 3 frames via wl_shm · SURFACE PATH GREEN
[sdlspike] quit OK · exit clean · FULL PATH GREEN
```

## Known limits (follow-ups)

- The orch shm pool is not freed on `DestroyWindowFramebuffer` (bounded by
  `ORCH_SHM_MAX_POOLS=4`; the spike uses 2/boot). Same class as the documented
  L13 "pool free/destroy" carry-over; proper fix needs pool↔buffer refcounting.
- A committed gate needs the SDL libs + spike committed as fixtures (like
  `doomsdl.bin`) and a single in-tree `ld-musl` shared by all dynamic fixtures
  (the Alpine ld already loads them — verified by the green real-vfs gate in
  every spike boot — but making it the default is a separate decision).
