/*
 * fbcon.c -- text on a linear 32-bit framebuffer (GRUB / UEFI GOP), no scrolling: when the page is full it is cleared and the
 * text starts again at the top ("\f" does that on demand).  Written for readable results on a machine with no serial port, not
 * for speed: the framebuffer is mapped uncached, so a glyph costs 128 stores (x scale^2).  One CPU writes; the kernel runs this
 * console with a single CPU online (cpus=1) or under the console's own ordering.
 */
#include <stdint.h>

#include "fbcon.h"
#include "memmap.h"
#include "paging.h"
#include "font8x16.h"
#include "../../kassert.h"
#include "../../kprintf.h"

int fbcon_ready;
static volatile uint8_t *fb;
static unsigned scale, cols, rows, cx, cy;

static void
fb_clear(void)
{
	for (unsigned y = 0; y < fbinfo.height; y++) {
		volatile uint32_t *line = (volatile uint32_t *)(fb + (uint64_t)y * fbinfo.pitch);

		for (unsigned x = 0; x < fbinfo.width; x++)
			line[x] = 0;
	}
	cx = cy = 0;
}

static void
fb_glyph(unsigned col, unsigned row, char ch)
{
	const unsigned char *g = font8x16[(unsigned char)ch >= 32 && (unsigned char)ch < 127 ? (unsigned char)ch - 32 : '?' - 32];
	uint32_t px[8 * 4];

	for (unsigned gy = 0; gy < 16; gy++) {
		for (unsigned gx = 0; gx < 8; gx++) {
			uint32_t c = (g[gy] & (0x80 >> gx)) ? 0x00E8E8E8u : 0u;

			for (unsigned k = 0; k < scale; k++)
				px[gx * scale + k] = c;
		}
		for (unsigned k = 0; k < scale; k++) {
			volatile uint32_t *dst = (volatile uint32_t *)(fb + (uint64_t)(row * 16 * scale + gy * scale + k) * fbinfo.pitch + (uint64_t)col * 8 * scale * 4);

			for (unsigned x = 0; x < 8 * scale; x++)
				dst[x] = px[x];
		}
	}
}

void
fbcon_putc(char c)
{
	if (!fbcon_ready || c == '\r')
		return;
	if (c == '\f') {
		fb_clear();
		return;
	}
	if (c == '\n') {
		cx = 0;
		cy++;					/* may be == rows: the page is cleared when the NEXT character needs a row, so a final newline leaves the text */
		return;
	}
	if (c == '\t') {
		do
			fbcon_putc(' ');
		while (cx % 8 != 0 && cx != 0);
		return;
	}
	if (cx >= cols) {
		cx = 0;
		cy++;
	}
	if (cy >= rows)
		fb_clear();
	fb_glyph(cx++, cy, c);
}

/* what console_putc saw before the framebuffer was mapped */
extern char console_early[];
extern unsigned console_early_n;

static void
fb_setup(volatile uint8_t *base)
{
	fb = base;
	scale = fbinfo.width / 800 > 0 ? fbinfo.width / 800 : 1;
	if (scale > 4)
		scale = 4;
	cols = fbinfo.width / (8 * scale);
	rows = fbinfo.height / (16 * scale);
}

/* Before the kernel's own page tables: if the framebuffer is in the first 4 GiB the boot identity map reaches it, so the first messages (and
 * a panic in the early boot) are visible.  It is mapped write-back there, which is only right if the firmware's MTRRs say otherwise: if the
 * screen shows nothing until fbcon_init, that is why.  Above 4 GiB nothing can be shown this early. */
void
fbcon_early(void)
{
#ifdef MUT_FBCON_OFF
	return;
#endif
	if (!fbinfo.valid || fbinfo.addr + (uint64_t)fbinfo.pitch * fbinfo.height > 0x100000000ULL)
		return;
	fb_setup((volatile uint8_t *)fbinfo.addr);
	fb_clear();
	fbcon_ready = 1;
	for (unsigned i = 0; i < console_early_n; i++)
		fbcon_putc(console_early[i]);
}

void
fbcon_init(void)
{
#ifdef MUT_FBCON_OFF
	return;
#endif
	if (!fbinfo.valid)
		return;
	if (fbcon_ready) {			/* already showing text through the boot map: move to the uncached mapping, keep what is on screen */
		fb = paging_map_mmio_range(fbinfo.addr, (uint64_t)fbinfo.pitch * fbinfo.height);
		kprintf("fbcon: %ux%u at %lx, text scale %u, %u x %u; early output worked, now through the uncached mapping\n", fbinfo.width, fbinfo.height, fbinfo.addr, scale, cols, rows);
		return;
	}
	fb_setup(paging_map_mmio_range(fbinfo.addr, (uint64_t)fbinfo.pitch * fbinfo.height));
	fb_clear();
	fbcon_ready = 1;
	for (unsigned i = 0; i < console_early_n; i++)
		fbcon_putc(console_early[i]);
	kprintf("fbcon: %ux%u at %lx, text scale %u, %u x %u (no early output: framebuffer above 4 GiB or none before paging)\n", fbinfo.width, fbinfo.height, fbinfo.addr, scale, cols, rows);
}
