/*
 * sotk_root.c -- the root task's entry on sotKernel.
 *
 * The kernel enters the root task with rdi = struct sot_bootinfo and its authority in SOT_ROOT_* slots.  seL4 programs expect a
 * seL4_BootInfo and capabilities at fixed slots (seL4_CapInitThread*).  This builds both, then jumps to the real seL4 entry
 * (_sel4_start -> __sel4_start_root -> main), which sets up TLS, the C library and the allocators exactly as on seL4.
 *
 * Untypeds: one RAM "untyped" (a budget over the kernel's memory pool) and no device untypeds -- device memory is asked for by
 * physical address, and the kernel decides what may be named.
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sotk/abi.h>

#define NSMALL 3				/* the root's own allocator spends these; a used untyped cannot be copied, so orch never gets them */
#define NRAM (NSMALL + 12)			/* ...and twelve large ones: root spends a few of them too; orch takes eight as arenas and keeps the rest */
#define NSLOTS_FIRST_FREE (16 + NRAM + 1)	/* 0..15 initial caps, 16.. the RAM untypeds, then the device-memory right */

static char bi_pages[2 * 4096] __attribute__((aligned(4096)));	/* the bootinfo page and the extra-info page after it */
static seL4_IPCBuffer root_ipcbuf __attribute__((aligned(4096)));

extern void _sel4_start(void);
void sotk_root_entry(const struct sot_bootinfo *kbi);

static void
copy_slot(seL4_Word dst, seL4_Word src)
{
    struct sot_cnode_op co = { SOT_CNODE_SELF, dst, SOT_CNODE_SELF, src, 15, SOT_KEEP_BADGE };

    (void)sotk_obj4(SOT_OBJ_CNODE_COPY, (seL4_Word)&co, 0, 0, 0);
}

static void
drop_slot(seL4_Word slot)
{
    struct sot_cnode_op co = { SOT_CNODE_SELF, slot, 0, 0, 0, 0 };

    (void)sotk_obj4(SOT_OBJ_CNODE_DELETE, (seL4_Word)&co, 0, 0, 0);
}

static void
dummy_slot(seL4_Word dst)
{
    (void)sotk_obj4(SOT_OBJ_DUMMY, dst, 0, 0, 0);
}

static unsigned
ilog2(seL4_Word v)
{
    unsigned n = 0;

    while (v > 1) {
        v >>= 1;
        n++;
    }
    return n;
}

void
sotk_root_entry(const struct sot_bootinfo *kbi)
{
    seL4_BootInfo *bi = (seL4_BootInfo *)bi_pages;
    seL4_BootInfoHeader *h = (seL4_BootInfoHeader *)(bi_pages + 4096);
    seL4_Word tcb_arena_slot = kbi->root_slots - 1;		/* scratch (the last slot, outside `empty`): an arena for the root's own TCB object */

    /* the IPC buffer and this space's policy: seL4 lets a space map writable+executable pages */
    (void)sotk_obj4(SOT_OBJ_SET_IPCBUF, (seL4_Word)&root_ipcbuf, 0, 0, 0);
    (void)sotk_obj4(SOT_OBJ_VS_ALLOW_WX, SOT_ROOT_VSPACE_SLOT, 1, 0, 0);

    /* the fixed slots */
    copy_slot(seL4_CapInitThreadCNode, SOT_ROOT_CNODE_SLOT);
    copy_slot(seL4_CapInitThreadVSpace, SOT_ROOT_VSPACE_SLOT);
    copy_slot(seL4_CapIRQControl, SOT_ROOT_IRQCTL_SLOT);
    copy_slot(seL4_CapIOPortControl, SOT_ROOT_IOPORT_SLOT);
    dummy_slot(seL4_CapASIDControl);
    dummy_slot(seL4_CapInitThreadASIDPool);
    dummy_slot(seL4_CapIOSpace);
    dummy_slot(seL4_CapBootInfoFrame);
    dummy_slot(seL4_CapInitThreadIPCBuffer);
    dummy_slot(seL4_CapDomain);
    /* split the memory pool into untypeds the way seL4 hands out its own: a few small, the rest large */
    {
        seL4_Word total = kbi->pool_pages, small = total / 16, large = (total - NSMALL * small) / (NRAM - NSMALL);

        for (unsigned i = 0; i < NRAM; i++) {
            seL4_Word pages = i < NSMALL ? small : large;

            (void)sotk_obj4(SOT_OBJ_UT_SPLIT, SOT_ROOT_UNTYPED_SLOT, pages, 16 + i, 0);
            bi->untypedList[i].paddr = kbi->pool_paddr;
            bi->untypedList[i].sizeBits = (seL4_Uint8)(ilog2(pages) + 12);
            bi->untypedList[i].isDevice = 0;
        }
    }
    copy_slot(16 + NRAM, SOT_ROOT_DEVMEM_SLOT);
    /* the kernel's slots are moved, not shared: a slot left behind would look free to seL4's allocators */
    for (seL4_Word sl = SOT_ROOT_IOPORT_SLOT; sl <= SOT_ROOT_VSPACE_SLOT; sl++) {
        drop_slot(sl);
    }
    /* InitThreadTCB: a TCB object that names this very thread, in a small arena of its own */
    if (sotk_obj4(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, 2, tcb_arena_slot, 0) > 0 &&
        sotk_obj4(SOT_OBJ_RETYPE, tcb_arena_slot, SOT_T_TCB, 1, seL4_CapInitThreadTCB) == 0) {
        (void)sotk_obj4(SOT_OBJ_TCB_BIND_SELF, seL4_CapInitThreadTCB, 0, 0, 0);
    }

    bi->extraLen = 4096;
    bi->nodeID = 0;
    bi->numNodes = 1;
    bi->numIOPTLevels = 0;
    bi->ipcBuffer = &root_ipcbuf;
    bi->empty.start = NSLOTS_FIRST_FREE;
    bi->empty.end = kbi->root_slots - 1;
    bi->initThreadCNodeSizeBits = ilog2(kbi->root_slots);
    bi->untyped.start = 16;
    bi->untyped.end = 16 + NRAM + 1;
    bi->untypedList[NRAM].paddr = 0;			/* the right to name device memory, presented as one device untyped */
    bi->untypedList[NRAM].sizeBits = 47;
    bi->untypedList[NRAM].isDevice = 1;

    /* extra bootinfo: the TSC frequency in MHz, as seL4 publishes it (orch reads it from here) */
    h->id = SEL4_BOOTINFO_HEADER_X86_TSC_FREQ;
    h->len = sizeof(*h) + 8;
    *(seL4_Uint32 *)(h + 1) = (seL4_Uint32)(kbi->tsc_hz / 1000000);
    h = (seL4_BootInfoHeader *)((char *)h + h->len);
    h->id = SEL4_BOOTINFO_HEADER_PADDING;
    h->len = 4096 - (seL4_Word)((char *)h - (bi_pages + 4096));

    asm volatile("mov %0, %%rdi\n jmp _sel4_start" : : "r"(bi) : "rdi");
    __builtin_unreachable();
}
