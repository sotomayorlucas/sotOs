/* sotOs platform shim for doomgeneric (Phase 1a · headless render-verified).
 * Implements the 5 DG_* callbacks. Present = write the ARGB frame to /dev/fb0;
 * LUCAS's /dev/fb0 handler (a later task) hashes + dumps it. No input in 1a. */
#include "doomgeneric.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/time.h>

static int g_fb = -1;
#define DOOM_MAX_FRAMES 200
static int g_frames = 0;

void DG_Init(void) {
    g_fb = open("/dev/fb0", O_WRONLY);
    if (g_fb < 0) fprintf(stderr, "[doom-shim] /dev/fb0 open failed\n");
}
void DG_DrawFrame(void) {
    if (g_fb >= 0)
        write(g_fb, DG_ScreenBuffer, (size_t)DOOMGENERIC_RESX * DOOMGENERIC_RESY * 4);
}
int DG_GetKey(int* pressed, unsigned char* key) { (void)pressed; (void)key; return 0; }
void DG_SetWindowTitle(const char* title) { (void)title; }
uint32_t DG_GetTicksMs(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}
void DG_SleepMs(uint32_t ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L }; nanosleep(&ts, NULL);
}
int main(int argc, char** argv) {
    (void)argc; (void)argv;
    char* av[] = { "doom", "-iwad", "/freedoom1.wad", NULL };
    doomgeneric_Create(3, av);
    for (g_frames = 0; g_frames < DOOM_MAX_FRAMES; ++g_frames) doomgeneric_Tick();
    printf("[doom-shim] %d frames ticked · exiting\n", g_frames);
    return 0;
}
