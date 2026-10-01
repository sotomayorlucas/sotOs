/* utspace_sotk.c -- see allocman/utspace/sotk.h */
#include <autoconf.h>
#include <sotapi/sotapi.h>
#include <sotk/abi.h>
#include <allocman/allocman.h>
#include <allocman/utspace/sotk.h>

#ifndef SOTK_ARENA_PAGES
#define SOTK_ARENA_PAGES 1024		/* what a new arena is made of when the request is smaller */
#endif
#ifndef SOTK_VSPACE_PAGES
#define SOTK_VSPACE_PAGES 512		/* header, PML4 and the pool of page tables of one address space */
#endif

#define K(op, a, b, c, d) ((long)sotk_obj4((op), (sot_word_t)(a), (sot_word_t)(b), (sot_word_t)(c), (sot_word_t)(d)))

static void dbg_hex(const char *what, sot_word_t a, sot_word_t b, long c)
{
    char buf[128];
    int n = 0;
    sot_word_t vals[3] = { a, b, (sot_word_t)c };

    while (*what && n < 60) {
        buf[n++] = *what++;
    }
    for (int v = 0; v < 3; v++) {
        buf[n++] = ' ';
        buf[n++] = '0';
        buf[n++] = 'x';
        for (int sh = 28; sh >= 0; sh -= 4) {
            buf[n++] = "0123456789abcdef"[(vals[v] >> sh) & 15];
        }
    }
    buf[n++] = '\n';
    register sot_word_t rax asm("rax") = 1;
    register sot_word_t rdi asm("rdi") = (sot_word_t)buf;
    register sot_word_t rsi asm("rsi") = (sot_word_t)n;

    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
}

void utspace_sotk_create(utspace_sotk_t *ut)
{
    ut->nbudget = ut->narena = 0;
    ut->devmem = 0;
}

int _utspace_sotk_add_uts(struct allocman *alloc, void *utspace, size_t num, const cspacepath_t *uts, size_t *size_bits,
                          uintptr_t *paddr, int utType)
{
    utspace_sotk_t *ut = utspace;

    (void)alloc; (void)size_bits; (void)paddr;
    for (size_t i = 0; i < num; i++) {
        sot_cap_t c = uts[i].capPtr;

        if (utType == ALLOCMAN_UT_DEV || utType == ALLOCMAN_UT_DEV_MEM) {
            ut->devmem = c;
        } else if (K(SOT_OBJ_UT_INFO, c, 0, 0, 0) >= 0) {
            if (ut->nbudget == SOTK_UT_MAX) {
                return 1;
            }
            ut->budget[ut->nbudget++] = c;
        } else {
            if (ut->narena == SOTK_UT_MAX) {
                return 1;
            }
            ut->arena[ut->narena++] = c;
        }
    }
    return 0;
}

/* sotKernel object type and size in pages for a legacy object; 0 = unsupported. */
static int map_type(sot_word_t type, size_t size_bits, sot_word_t *sot_type, sot_word_t *pages)
{
    *pages = 1;
    switch (type) {
    case sot_TCBObject: *sot_type = SOT_T_TCB; return 1;
    case sot_EndpointObject: *sot_type = SOT_T_ENDPOINT; return 1;
    case sot_NotificationObject: *sot_type = SOT_T_NOTIFICATION; return 1;
    case sot_CapTableObject: {
        /* size_bits is the size in memory in the legacy layout (16-byte slots); a slot here is 32 bytes */
        sot_word_t radix = size_bits - sot_SlotBits;

        *sot_type = SOT_T_CNODE;
        *pages = (((sot_word_t)1 << radix) * 32 + 4095) / 4096;
        return 1;
    }
    case sot_X86_4K: *sot_type = SOT_T_FRAME; return 1;
    case sot_X86_LargePageObject: *sot_type = SOT_T_FRAME; *pages = 512; return 1;
    case sot_X86_PageTableObject:
    case sot_X86_PageDirectoryObject:
    case sot_X86_PDPTObject: *sot_type = SOT_T_FRAME; return 1;	/* placeholders: never mapped, the kernel builds tables itself */
    case sot_X64_PML4Object: *sot_type = SOT_T_VSPACE; *pages = SOTK_VSPACE_PAGES; return 1;
    default: return 0;
    }
}

static sot_cap_t grow(struct allocman *alloc, utspace_sotk_t *ut, sot_word_t pages)
{
    cspacepath_t slot;
    sot_word_t want = pages > SOTK_ARENA_PAGES ? pages : SOTK_ARENA_PAGES;

    if (ut->narena == SOTK_UT_MAX || allocman_cspace_alloc(alloc, &slot) != 0) {
        return 0;
    }
    for (unsigned b = 0; b < ut->nbudget; b++) {
        for (sot_word_t n = want; n >= pages; n = n > pages ? (n / 2 > pages ? n / 2 : pages) : 0) {
            if (K(SOT_OBJ_ARENA, ut->budget[b], n, slot.capPtr, 0) > 0) {
                ut->arena[ut->narena++] = slot.capPtr;
                return slot.capPtr;
            }
            if (n == pages) {
                break;
            }
        }
    }
    allocman_cspace_free(alloc, &slot);
    return 0;
}

sot_word_t _utspace_sotk_alloc(struct allocman *alloc, void *utspace, size_t size_bits, sot_word_t type,
                              const cspacepath_t *slot, uintptr_t paddr, bool canBeDev, int *error)
{
    utspace_sotk_t *ut = utspace;
    sot_word_t sot_type, pages;

    (void)canBeDev;
    *error = 1;
    if (paddr != ALLOCMAN_NO_PADDR) {			/* a frame at a physical address: device memory */
        if (ut->devmem == 0 || type != sot_X86_4K || K(SOT_OBJ_DEVFRAME, ut->devmem, paddr, 1, slot->capPtr) < 0) {
            return 0;
        }
        *error = 0;
        return slot->capPtr + 1;
    }
    if (type == sot_UntypedObject) {			/* an untyped of 2^size_bits bytes: an arena of that many pages */
        sot_word_t np = size_bits > 12 ? ((sot_word_t)1 << (size_bits - 12)) : 1;

        for (unsigned b = 0; b < ut->nbudget; b++) {
            if (K(SOT_OBJ_ARENA, ut->budget[b], np, slot->capPtr, 0) > 0) {
                *error = 0;
                return slot->capPtr + 1;
            }
        }
        return 0;
    }
    if (!map_type(type, size_bits, &sot_type, &pages)) {
        dbg_hex("utspace_sotk: unsupported object type/size_bits", type, size_bits, 0);
        return 0;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        for (unsigned a = ut->narena; a-- > 0;) {		/* newest first: it has the room */
            long rc = K(SOT_OBJ_RETYPE, ut->arena[a], sot_type, pages, slot->capPtr);

            if (rc == 0) {
                if (sot_type == SOT_T_VSPACE) {
                    K(SOT_OBJ_VS_ALLOW_WX, slot->capPtr, 1, 0, 0);	/* legacy code maps writable+executable pages */
                }
                *error = 0;
                return slot->capPtr + 1;
            }
            if (rc != -SOT_ENOMEM) {
                dbg_hex("utspace_sotk: retype failed: slot/slottype/rc", slot->capPtr, (sot_word_t)K(SOT_OBJ_SLOT_TYPE, slot->capPtr, 0, 0, 0), rc);
                dbg_hex("   arena/arenatype/narena", ut->arena[a], (sot_word_t)K(SOT_OBJ_SLOT_TYPE, ut->arena[a], 0, 0, 0), ut->narena);
                return 0;
            }
        }
        if (attempt == 0 && grow(alloc, ut, pages) == 0) {
            break;
        }
    }
    return 0;
}

void _utspace_sotk_free(struct allocman *alloc, void *utspace, sot_word_t cookie, size_t size_bits)
{
    /* The object's memory stays in its arena until the arena dies (a process's objects go with the process). */
    (void)alloc; (void)utspace; (void)cookie; (void)size_bits;
}

uintptr_t _utspace_sotk_paddr(void *utspace, sot_word_t cookie, size_t size_bits)
{
    long rc;

    (void)utspace; (void)size_bits;
    rc = K(SOT_OBJ_FRAME_ADDR, cookie - 1, 0, 0, 0);
    return rc < 0 ? 0 : (uintptr_t)rc;
}
