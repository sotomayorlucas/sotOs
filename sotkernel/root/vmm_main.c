/*
 * vmm_main.c -- the monitor as the root task of a test kernel: what tools/qemu_test.sh boots.
 *
 * The monitor (vmm_monitor.c) is given what it works with.  Here the one who gives it is a root task: the kernel's boot info says how
 * fast the TSC runs, the guest's memory is cut from the root Untyped, the VM is asked for through the root task's device-memory
 * capability, and the guest's images are part of this binary (vmm_blobs.S, paths from tools/build_vmm.sh).  Nothing of the monitor is
 * in this file but the three string functions it calls, which a program with a C library would get from there.
 */
#include "vmm.h"

#define UT		SOT_ROOT_UNTYPED_SLOT
#define S_ARENA		10
#define S_RAM		11
#define S_ROM_ARENA	12
#define S_ROM		13

extern const uint8_t linux_img[], linux_img_end[], initrd_img[], initrd_img_end[], bios_img[], bios_img_end[];

void *memset(void *d, int c, size_t n) { uint8_t *p = d; while (n--) *p++ = (uint8_t)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { uint8_t *p = d; const uint8_t *q = s; while (n--) *p++ = *q++; return d; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

static void
die(const char *why, int64_t v)
{
	sot_puts("vmm: ");
	sot_puts(why);
	sot_puts(" ");
	sot_puthex((uint64_t)v);
	sot_puts("\n");
	sot_exit(1);
}

static int64_t arena(uint64_t dst, uint64_t pages) { return sot_obj(SOT_OBJ_ARENA, UT, pages, dst, 0); }
static int64_t frame(uint64_t arena_slot, uint64_t pages, uint64_t dst) { return sot_obj(SOT_OBJ_RETYPE, arena_slot, SOT_T_FRAME, pages, dst); }

void
_start_c(const struct sot_bootinfo *bi)
{
	struct vmm_boot b;
	int64_t r;

	if (bi->magic != SOT_BOOTINFO_MAGIC)
		die("bad boot info", 0);
	memset(&b, 0, sizeof(b));
	b.tsc_hz = bi->tsc_hz;
	b.vm = SOT_ROOT_DEVMEM_SLOT;			/* there is no VM object yet: the module answers to whoever holds device memory */
	b.kernel = linux_img;		b.kernel_len = (uint64_t)(linux_img_end - linux_img);
	b.initrd = initrd_img;		b.initrd_len = (uint64_t)(initrd_img_end - initrd_img);
	b.firmware = bios_img;		b.firmware_len = (uint64_t)(bios_img_end - bios_img);

	if ((r = arena(S_ARENA, VMM_RAM_FRAME_PAGES + 16)) <= 0)
		die("arena for the guest RAM", r);
	if ((r = frame(S_ARENA, VMM_RAM_FRAME_PAGES, S_RAM)) != 0)
		die("frame for the guest RAM", r);
	b.ram_frame = S_RAM;
#ifdef VMM_MODE_BIOS
	if (b.firmware_len != 0 && b.firmware_len <= VMM_ROM_MAX) {	/* an image the monitor will refuse gets no Frame: the monitor says why */
		uint64_t pages = VMM_ROM_PAGES(b.firmware_len);

		if ((r = arena(S_ROM_ARENA, pages + 4)) <= 0 || (r = frame(S_ROM_ARENA, pages, S_ROM)) != 0)
			die("the ROM frame", r);
		b.rom_frame = S_ROM;
	}
#endif
	vmm_run(&b);
}
