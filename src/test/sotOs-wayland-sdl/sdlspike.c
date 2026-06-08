/* sotOs Wayland-M3 spike · a REAL unmodified SDL2 app over the real Wayland
 * backend, SOFTWARE rendering via wl_shm (NO EGL/GL):
 *   win A: SDL_CreateRenderer(SOFTWARE) → clear+present (the user's criterion)
 *   win B: SDL_GetWindowSurface → fill + SDL_UpdateWindowSurface
 * Both drive the sotOs wl_shm CreateWindowFramebuffer patch. (A window can have
 * EITHER a renderer OR a surface, not both — hence two windows.) */
#include <SDL2/SDL.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SAY(s) write(1, s, sizeof(s)-1)
static void sayz(const char *s){ if(s) write(1, s, strlen(s)); }   /* runtime strings */

int main(void) {
    setenv("XDG_RUNTIME_DIR", "/run/user/1000", 1);
    setenv("WAYLAND_DISPLAY", "wayland-0", 1);
    setenv("SDL_VIDEODRIVER", "wayland", 1);
    /* M3 · force the wl_shm software framebuffer (no GL texture FB → no EGL). */
    setenv("SDL_FRAMEBUFFER_ACCELERATION", "0", 1);
    SAY("[sdlspike] start · real SDL2 over wayland (software / wl_shm)\n");

    if (SDL_Init(SDL_INIT_VIDEO) != 0) {
        SAY("[sdlspike] SDL_Init FAIL: "); sayz(SDL_GetError()); SAY("\n"); return 1;
    }
    SAY("[sdlspike] SDL_Init(VIDEO) OK\n");
    { const char *d = SDL_GetCurrentVideoDriver();
      SAY("[sdlspike] video driver = "); SAY(d ? d : "(null)"); SAY("\n"); }

    /* ---- Window A · SDL_RENDERER_SOFTWARE (presents via wl_shm) ---- */
    SDL_Window *winA = SDL_CreateWindow("sotos-sdl-renderer", SDL_WINDOWPOS_UNDEFINED,
                                        SDL_WINDOWPOS_UNDEFINED, 320, 240, 0);
    if (!winA) { SAY("[sdlspike] CreateWindow A FAIL: "); sayz(SDL_GetError()); SAY("\n"); SDL_Quit(); return 1; }
    SDL_Renderer *ren = SDL_CreateRenderer(winA, -1, SDL_RENDERER_SOFTWARE);
    if (!ren) { SAY("[sdlspike] CreateRenderer(SOFTWARE) FAIL: "); sayz(SDL_GetError()); SAY("\n"); SDL_Quit(); return 1; }
    SAY("[sdlspike] CreateRenderer(SOFTWARE) OK\n");
    for (int i = 0; i < 3; ++i) {
        SDL_SetRenderDrawColor(ren, 0x7E, 0x5A, 0x21, 0xFF);   /* sotOS brown */
        SDL_RenderClear(ren);
        SDL_RenderPresent(ren);
        SDL_PumpEvents();
        SDL_Delay(16);
    }
    SAY("[sdlspike] renderer: rendered 3 frames via wl_shm · RENDERER PATH GREEN\n");
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(winA);

    /* ---- Window B · SDL_GetWindowSurface (direct wl_shm framebuffer) ---- */
    SDL_Window *winB = SDL_CreateWindow("sotos-sdl-surface", SDL_WINDOWPOS_UNDEFINED,
                                        SDL_WINDOWPOS_UNDEFINED, 256, 256, 0);
    if (!winB) { SAY("[sdlspike] CreateWindow B FAIL: "); sayz(SDL_GetError()); SAY("\n"); SDL_Quit(); return 1; }
    SDL_Surface *surf = SDL_GetWindowSurface(winB);
    if (!surf) { SAY("[sdlspike] GetWindowSurface FAIL: "); sayz(SDL_GetError()); SAY("\n"); SDL_Quit(); return 1; }
    SAY("[sdlspike] GetWindowSurface OK (wl_shm framebuffer)\n");
    for (int i = 0; i < 3; ++i) {
        SDL_FillRect(surf, NULL, SDL_MapRGB(surf->format, 0x21, 0x5A, 0x7E));
        if (SDL_UpdateWindowSurface(winB) != 0) {
            SAY("[sdlspike] UpdateWindowSurface FAIL: "); sayz(SDL_GetError()); SAY("\n"); SDL_Quit(); return 1;
        }
        SDL_PumpEvents();
        SDL_Delay(16);
    }
    SAY("[sdlspike] surface: rendered 3 frames via wl_shm · SURFACE PATH GREEN\n");
    SDL_DestroyWindow(winB);

    SDL_Quit();
    SAY("[sdlspike] quit OK · exit clean · FULL PATH GREEN\n");
    return 0;
}
