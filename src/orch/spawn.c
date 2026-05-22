/*
 * sotOs · orchestrator · sotbox_spawn entry.
 *
 * For L3a, sotbox_spawn is a thin wrapper around the existing
 * lucas_run_l1 from the sotOs-lucas static library.  It accepts the
 * ELF bytes (already located in orch's CPIO by the caller) and an
 * argv array, builds the seL4 environment from orch_vka()/etc., and
 * calls lucas_run_l1.
 *
 * lucas_run_l1 blocks the calling thread in the fault loop until the
 * client exits.  Multi-sotBox concurrency (T7+) introduces a multi-
 * client fault loop.  For now (L3a-T6) one sotBox at a time is fine.
 *
 * The orchestrator is a child process spawned by sel4utils, NOT the
 * root task.  It does NOT have a bootinfo frame.  Its CSpace is laid
 * out per the sel4utils enum:
 *   SEL4UTILS_CNODE_SLOT      = 1 (root CNode)
 *   SEL4UTILS_ENDPOINT_SLOT   = 2 (listen EP)
 *   SEL4UTILS_PD_SLOT         = 3 (own VSpace root / PML4)
 *   SEL4UTILS_ASID_POOL_SLOT  = 4 (ASID pool delegated from root)
 *   SEL4UTILS_TCB_SLOT        = 5 (own TCB)
 *   SEL4UTILS_FIRST_FREE      = 8 (start of allocman's free range)
 *
 * The orch allocman pool is 64 KiB.  We must NOT call
 * sel4utils_bootstrap_vspace_leaky (it creates many paging-structure
 * objects and exhausts the metadata pool).  Instead we build a
 * minimal orch_vspace_t whose new_pages directly allocates frames
 * from the VKA and maps them into orch's own PML4 via sel4utils_map_page.
 * This consumes just ~10 allocman entries per frame, keeping metadata
 * usage well within 64 KiB for the ~30 frames a typical LUCAS L2 run
 * needs for bookkeeping.
 */

#include <orch/sotbox.h>
#include <orch/proto.h>
#include <stdio.h>
#include <string.h>
#include <sel4/sel4.h>
#include <simple/simple.h>
#include <sel4utils/vspace.h>
#include <sel4utils/vspace_internal.h>
#include <sel4utils/process.h>   /* SEL4UTILS_* slot constants */
#include <sel4utils/mapping.h>   /* sel4utils_map_page */
#include <vka/vka.h>
#include <vka/object.h>
#include <vspace/vspace.h>
#include <lucas_l1.h>   /* from sotOs-lucas PUBLIC include dir (src/lucas/) */

/* From bootstrap.c. */
extern vka_t *orch_vka(void);

/* ---------------------------------------------------------------------------
 * Minimal simple_t for orch (child process · no bootinfo).
 *
 * The orchestrator's CSpace was built by sel4utils_configure_process_custom
 * with 14 bits.  sel4utils always places caps at the fixed offsets defined
 * in SEL4UTILS_* above.
 *
 * The only simple callback that lucas_run_l1 actually invokes:
 *   init_cap(seL4_CapInitThreadASIDPool) → SEL4UTILS_ASID_POOL_SLOT = 4
 * ---------------------------------------------------------------------------*/

static seL4_CPtr orch_simple_init_cap(void *data, seL4_CPtr cap_pos)
{
    (void)data;
    switch (cap_pos) {
        case seL4_CapInitThreadASIDPool:  return SEL4UTILS_ASID_POOL_SLOT;
        case seL4_CapInitThreadVSpace:    return SEL4UTILS_PD_SLOT;
        case seL4_CapInitThreadCNode:     return SEL4UTILS_CNODE_SLOT;
        case seL4_CapInitThreadTCB:       return SEL4UTILS_TCB_SLOT;
        default:                          return cap_pos;
    }
}

static seL4_Error orch_simple_asid_assign(void *data, seL4_CPtr vspace)
{
    (void)data;
    return seL4_X86_ASIDPool_Assign(SEL4UTILS_ASID_POOL_SLOT, vspace);
}

static int      orch_simple_cap_count(void *d)    { (void)d; return 0; }
static seL4_CPtr orch_simple_nth_cap(void *d, int n) { (void)d; (void)n; return seL4_CapNull; }
static uint8_t  orch_simple_cnode_size(void *d)   { (void)d; return 14; }
static int      orch_simple_untyped_count(void *d){ (void)d; return 0; }
static seL4_CPtr orch_simple_nth_untyped(void *d, int n, size_t *sb, uintptr_t *pa, bool *dev)
    { (void)d; (void)n; (void)sb; (void)pa; (void)dev; return seL4_CapNull; }
static int      orch_simple_userimage_count(void *d) { (void)d; return 0; }
static seL4_CPtr orch_simple_nth_userimage(void *d, int n) { (void)d; (void)n; return seL4_CapNull; }
static int      orch_simple_core_count(void *d)  { (void)d; return 1; }
static void     orch_simple_print(void *d)        { (void)d; }

static void orch_simple_init(simple_t *s)
{
    memset(s, 0, sizeof(*s));
    s->data            = NULL;
    s->init_cap        = orch_simple_init_cap;
    s->ASID_assign     = orch_simple_asid_assign;
    s->cap_count       = orch_simple_cap_count;
    s->nth_cap         = orch_simple_nth_cap;
    s->cnode_size      = orch_simple_cnode_size;
    s->untyped_count   = orch_simple_untyped_count;
    s->nth_untyped     = orch_simple_nth_untyped;
    s->userimage_count = orch_simple_userimage_count;
    s->nth_userimage   = orch_simple_nth_userimage;
    s->core_count      = orch_simple_core_count;
    s->print           = orch_simple_print;
}

/* ---------------------------------------------------------------------------
 * Minimal vspace_t for orch (parent_vspace passed to lucas_run_l1).
 *
 * lucas_run_l1 uses parent_vspace in two ways:
 *
 *   (A) new_pages — called by sel4utils_get_vspace to allocate the bookkeeping
 *       tree for the client vspace.  We bump-allocate frames from orch_vka()
 *       and map them into orch's PML4 (slot SEL4UTILS_PD_SLOT=3).
 *
 *   (B) map_pages / unmap_pages — called by sel4utils_elf_load (via
 *       load_segment in libsel4utils/src/elf.c) to temporarily map each
 *       client page into the loader (=orch) address space so the ELF data
 *       can be memcpy'd.  The caller already has a valid frame cap in orch's
 *       CSpace; we just need to map it at a temporary vaddr and return that.
 *       unmap_pages with VSPACE_PRESERVE = NULL just unmaps without freeing.
 *
 * The bump range is 32 MB starting at 0x20000000 (well above orch's image
 * which is loaded at 0x400000-0x9e8000, and below the LUCAS mmap base
 * at 0x40000000).  32 MB = 8192 pages which is more than enough.
 *
 * We share the same bump allocator for (A) and (B).  Temporary loader
 * pages from (B) are never freed from the bump; they are just unmapped and
 * the vaddr is reused by the next call (we reset the bump back after each
 * unmap).  Because elf.c does exactly one map/unmap at a time we only ever
 * need one "active" loader slot.
 * ---------------------------------------------------------------------------*/

#define ORCH_PARENT_VSPACE_BASE  0x20000000UL
#define ORCH_PARENT_VSPACE_LIMIT 0x22000000UL   /* 32 MiB range */

static uintptr_t g_parent_vspace_bump = ORCH_PARENT_VSPACE_BASE;

/* One-slot loader-page tracking (elf.c uses at most one at a time). */
#define LOADER_SLOTS 4
static struct {
    uintptr_t  vaddr;
    seL4_CPtr  cap;
    bool       active;
} g_loader_pages[LOADER_SLOTS];

/* ---------------------------------------------------------------------------
 * orch_parent_new_pages — (A) allocate frames owned by orch and map them.
 * ---------------------------------------------------------------------------*/
static void *orch_parent_new_pages(vspace_t *vs, seL4_CapRights_t rights,
                                    size_t num_pages, size_t size_bits)
{
    (void)vs; (void)rights;
    if (size_bits != seL4_PageBits) {
        printf("[orch] orch_parent_new_pages: unsupported size_bits=%zu\n", size_bits);
        return NULL;
    }

    uintptr_t vaddr = g_parent_vspace_bump;
    uintptr_t end   = vaddr + num_pages * (1ul << size_bits);
    if (end > ORCH_PARENT_VSPACE_LIMIT) {
        printf("[orch] orch_parent_new_pages: bump range exhausted\n");
        return NULL;
    }
    g_parent_vspace_bump = end;

    vka_t *vka = orch_vka();
    for (size_t i = 0; i < num_pages; ++i) {
        uintptr_t page_vaddr = vaddr + i * PAGE_SIZE_4K;

        vka_object_t frame;
        int err = vka_alloc_frame(vka, size_bits, &frame);
        if (err) {
            printf("[orch] orch_parent_new_pages: vka_alloc_frame failed (err=%d)\n", err);
            return NULL;
        }

        /* Map the frame into orch's PML4 at page_vaddr.
         * sel4utils_map_page allocates and installs any missing
         * PDPT/PD/PT structures automatically. */
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS];
        int npaging = VSPACE_MAP_PAGING_OBJECTS;
        err = sel4utils_map_page(vka,
                                  SEL4UTILS_PD_SLOT,
                                  frame.cptr,
                                  (void *)page_vaddr,
                                  seL4_AllRights,
                                  1 /* cacheable */,
                                  paging, &npaging);
        if (err) {
            printf("[orch] orch_parent_new_pages: sel4utils_map_page @0x%lx failed (err=%d)\n",
                   page_vaddr, err);
            return NULL;
        }

        /* Zero the newly mapped page so bookkeeping structs are clean. */
        memset((void *)page_vaddr, 0, PAGE_SIZE_4K);
    }

    return (void *)vaddr;
}

/* ---------------------------------------------------------------------------
 * orch_parent_map_pages — (B) map caller-provided caps into orch's address space.
 *
 * Called by load_segment in libsel4utils/src/elf.c:
 *   vspace_map_pages(loader_vspace, &loader_frame_cap.capPtr, NULL,
 *                    seL4_AllRights, 1, seL4_PageBits, 1);
 *
 * The caps[] array contains already-valid frame caps in orch's CSpace.
 * We allocate a virtual address from our bump range, map each cap there,
 * record the vaddr→cap pair in g_loader_pages, and return the base vaddr.
 * ---------------------------------------------------------------------------*/
static void *orch_parent_map_pages(vspace_t *vs, seL4_CPtr caps[],
                                    uintptr_t cookies[], seL4_CapRights_t rights,
                                    size_t num_pages, size_t size_bits, int cacheable)
{
    (void)vs; (void)cookies;
    if (size_bits != seL4_PageBits) {
        printf("[orch] orch_parent_map_pages: unsupported size_bits=%zu\n", size_bits);
        return NULL;
    }

    uintptr_t vaddr = g_parent_vspace_bump;
    uintptr_t end   = vaddr + num_pages * (1ul << size_bits);
    if (end > ORCH_PARENT_VSPACE_LIMIT) {
        printf("[orch] orch_parent_map_pages: bump range exhausted\n");
        return NULL;
    }
    g_parent_vspace_bump = end;

    vka_t *vka = orch_vka();
    for (size_t i = 0; i < num_pages; ++i) {
        uintptr_t page_vaddr = vaddr + i * PAGE_SIZE_4K;
        seL4_CPtr cap = caps[i];

        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS];
        int npaging = VSPACE_MAP_PAGING_OBJECTS;
        int err = sel4utils_map_page(vka,
                                      SEL4UTILS_PD_SLOT,
                                      cap,
                                      (void *)page_vaddr,
                                      rights,
                                      cacheable,
                                      paging, &npaging);
        if (err) {
            printf("[orch] orch_parent_map_pages: sel4utils_map_page @0x%lx cap=%lu failed (err=%d)\n",
                   page_vaddr, (unsigned long)cap, err);
            return NULL;
        }

        /* Record vaddr→cap so unmap_pages can call seL4_X86_Page_Unmap. */
        bool recorded = false;
        for (int s = 0; s < LOADER_SLOTS; ++s) {
            if (!g_loader_pages[s].active) {
                g_loader_pages[s].vaddr  = page_vaddr;
                g_loader_pages[s].cap    = cap;
                g_loader_pages[s].active = true;
                recorded = true;
                break;
            }
        }
        if (!recorded) {
            printf("[orch] orch_parent_map_pages: loader slot table full!\n");
            /* Still mapped; caller will unmap and we just won't find it in the table. */
        }
    }

    return (void *)vaddr;
}

/* ---------------------------------------------------------------------------
 * orch_parent_get_cap — return the cap used to map a given loader vaddr.
 *
 * Called by sel4utils_unmap_dup (via vspace_get_cap) before unmapping
 * so it can delete the cap copy after the unmap.
 * ---------------------------------------------------------------------------*/
static seL4_CPtr orch_parent_get_cap(vspace_t *vs, void *vaddr_p)
{
    (void)vs;
    uintptr_t vaddr = (uintptr_t)vaddr_p;
    for (int s = 0; s < LOADER_SLOTS; ++s) {
        if (g_loader_pages[s].active && g_loader_pages[s].vaddr == vaddr) {
            return g_loader_pages[s].cap;
        }
    }
    return seL4_CapNull;
}

/* ---------------------------------------------------------------------------
 * orch_parent_unmap_pages — (B) unmap previously-mapped loader pages.
 *
 * Called by load_segment immediately after the memcpy:
 *   vspace_unmap_pages(loader_vspace, loader_vaddr, 1, seL4_PageBits, VSPACE_PRESERVE);
 *
 * VSPACE_PRESERVE (= NULL vka) means: unmap but do NOT free the frame or cslot.
 * The caller (elf.c) frees the cslot separately with vka_cnode_delete.
 *
 * We roll the bump pointer back by num_pages pages so the virtual address
 * range is immediately reusable.  This is safe because elf.c does exactly
 * one map/unmap pair at a time.
 * ---------------------------------------------------------------------------*/
static void orch_parent_unmap_pages(vspace_t *vs, void *vaddr_p,
                                     size_t num_pages, size_t size_bits, vka_t *free_vka)
{
    (void)vs; (void)free_vka; /* VSPACE_PRESERVE — do not free */
    uintptr_t base = (uintptr_t)vaddr_p;

    for (size_t i = 0; i < num_pages; ++i) {
        uintptr_t page_vaddr = base + i * (1ul << size_bits);

        /* Find the cap for this vaddr. */
        seL4_CPtr cap = seL4_CapNull;
        for (int s = 0; s < LOADER_SLOTS; ++s) {
            if (g_loader_pages[s].active && g_loader_pages[s].vaddr == page_vaddr) {
                cap = g_loader_pages[s].cap;
                g_loader_pages[s].active = false;
                break;
            }
        }

        if (cap != seL4_CapNull) {
            seL4_X86_Page_Unmap(cap);
        } else {
            printf("[orch] orch_parent_unmap_pages: cap not found for vaddr=0x%lx\n", page_vaddr);
        }
    }

    /* Roll the bump pointer back so the range is reusable. */
    uintptr_t unmap_size = num_pages * (1ul << size_bits);
    if (g_parent_vspace_bump >= base + unmap_size &&
        g_parent_vspace_bump == base + unmap_size) {
        g_parent_vspace_bump = base;
    }
}

/* ---------------------------------------------------------------------------
 * Environment singletons — lazily initialised once.
 * ---------------------------------------------------------------------------*/

static simple_t   g_simple;
static vspace_t   g_parent_vspace;   /* minimal vspace; only new_pages is used */
static int        g_env_initialised = 0;

static int orch_env_init(void) {
    if (g_env_initialised) return 0;

    orch_simple_init(&g_simple);

    /* Build a minimal vspace_t that implements new_pages, map_pages, and
     * unmap_pages.  lucas_run_l1 uses parent_vspace in two ways:
     *   (A) new_pages  — allocate bookkeeping memory for the client vspace.
     *   (B) map_pages / unmap_pages — temporarily map client frames into orch
     *       during ELF loading so load_segment can memcpy segment data.
     * All other vspace methods remain NULL. */
    memset(&g_parent_vspace, 0, sizeof(g_parent_vspace));
    g_parent_vspace.new_pages   = orch_parent_new_pages;
    g_parent_vspace.map_pages   = orch_parent_map_pages;
    g_parent_vspace.unmap_pages = orch_parent_unmap_pages;
    g_parent_vspace.get_cap     = orch_parent_get_cap;

    g_env_initialised = 1;
    printf("[orch] env_init: simple + parent_vspace ready\n");
    return 0;
}

/* ---------------------------------------------------------------------------
 * sotbox_spawn — public entry point called by SPAWN handler in main.c.
 * ---------------------------------------------------------------------------*/

int sotbox_spawn(const void *elf_bytes, unsigned long elf_size,
                  const char *const argv[]) {
    if (orch_env_init() != 0) return -1;
    return lucas_run_l1(&g_simple, orch_vka(), &g_parent_vspace,
                         elf_bytes, elf_size, argv);
}
