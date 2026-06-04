#ifndef ORCH_VIRTIO_GPU_H
#define ORCH_VIRTIO_GPU_H
#include <stdint.h>
/* Probe + set up scanout 0 backed by an internal framebuffer.
 * Returns 0 on success (interactive display available), -1 if no device
 * (headless boot — caller skips the whole interactive path). */
int      gpu_init(void);
/* The shared drawing surface (BGRX, stride bytes/row). NULL before gpu_init. */
uint8_t *gpu_fb(int *w, int *h, int *stride);
/* Transfer the dirty rect to host + flush to the display. */
void     gpu_flush(int x, int y, int w, int h);
#endif
