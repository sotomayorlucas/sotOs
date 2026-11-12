/* sot/spawn.h · start a sotOs child from an ELF image (M4). Replaces sotutils_configure_process_custom + sotutils_spawn_process_v,
 * in the same two phases so callers keep their shape: configure (objects, image, IPC buffer, stack, CSpace slots 1..7), then give
 * the child its capabilities with sot_cs_give, then launch (argv, auxv, entry, resume).
 *
 * Address layout in the child, above its image: IPC buffer page, one guard page, then the stack (stack_pages pages; launch writes
 * argv/env/auxv into the top SOT_SPAWN_WINDOW pages).  What the kernel wants: a CNode of N slots is (N * 32 + 4095) / 4096 pages,
 * a VSpace is 512 pages. */
#ifndef SOT_SPAWN_H
#define SOT_SPAWN_H

#include <sot/load.h>
#include <sot/cspace.h>
#include <sot/stack.h>

#define SOT_SPAWN_VS_PAGES	512
#define SOT_SPAWN_WINDOW	2
#define SOT_SPAWN_MAXPH		64

struct sot_spawn_cfg {
	uint64_t	vs_pages;		/* pages of the VSpace's table pool; 0 = SOT_SPAWN_VS_PAGES (what sotOs children get) */
	uint64_t	cs_slots;		/* slots in the child's CNode (a power of two, >= SOT_CS_FIRST_FREE) */
	uint64_t	stack_pages;		/* SOT_SPAWN_WINDOW .. 64 */
	uint64_t	prio;
	uint64_t	asid_src;		/* our slot copied into the child's slot 4 (transitional: the ASID pool capability orch uses), 0 = none */
	uint64_t	fault_src;		/* our slot of the endpoint its faults go to, 0 = none */
	unsigned	elf_flags;		/* SOT_ELF_* */
	uint64_t	scratch_va;		/* a page-aligned address of ours that is free, for staging pages */
	uint64_t	*frames, *fva;		/* room for the image's frames (see sot_elf_load) */
	uint64_t	frames_cap;
	uint64_t	nframes;		/* out: pages of the image loaded */
};

/* Phase 1.  0 on success; -1 and nothing leaked on failure. */
static inline int
sot_spawn_configure(sot_mem_t *m, sot_proc_t *p, sot_va_range_t *va_storage, size_t va_cap, const uint8_t *img, size_t len,
    struct sot_spawn_cfg *c)
{
	struct sot_elf_plan plan;
	uint64_t end = 0, ipc_va, stack_lo, ipc_slot[1], stack_slots[64];
	uint64_t cn_pages = (c->cs_slots * 32 + 4095) / 4096;

	if (c->stack_pages < SOT_SPAWN_WINDOW || c->stack_pages > 64 || c->cs_slots < SOT_CS_FIRST_FREE)
		return -1;
	if (sot_elf_parse_flags(img, len, &plan, c->elf_flags) != 0)
		return -1;
	if (sot_proc_create_sized(m, p, cn_pages, c->vs_pages ? c->vs_pages : SOT_SPAWN_VS_PAGES, va_storage, va_cap) != 0)
		return -1;
	if (c->elf_flags & SOT_ELF_ALLOW_WX)
		(void)SOT_OBJ_FN(SOT_OBJ_VS_ALLOW_WX, p->vspace, 1, 0, 0);
	if (sot_elf_load(m, p, img, &plan, c->scratch_va, c->frames, c->fva, c->frames_cap, &c->nframes) != 0)
		goto fail;
	for (unsigned s = 0; s < plan.nseg; s++) {
		uint64_t e = plan.seg[s].va + plan.seg[s].pages * SOT_VA_PAGE;

		if (e > end)
			end = e;
	}
	ipc_va = end;
	stack_lo = ipc_va + 2 * SOT_VA_PAGE;			/* one guard page between the two */
	if (sot_proc_map_new(m, p, ipc_va, 1, SOT_R | SOT_W, ipc_slot) != 0)
		goto fail_elf;
	if (sot_proc_map_new(m, p, stack_lo, c->stack_pages, SOT_R | SOT_W, stack_slots) != 0)
		goto fail_ipc;
	if (sot_cs_init(p, c->cs_slots, c->fault_src, c->asid_src) != 0)
		goto fail_stack;
	p->entry = plan.entry;
	p->ipcbuf_va = ipc_va;
	p->stack_pages = c->stack_pages;
	p->stack_top = stack_lo + c->stack_pages * SOT_VA_PAGE;
	p->img = img;
	p->img_len = len;
	p->fault_src = c->fault_src;
	p->win[0] = stack_slots[c->stack_pages - 2];
	p->win[1] = stack_slots[c->stack_pages - 1];
	return 0;
fail_stack:
	sot_proc_unmap_frames(m, p, stack_lo, c->stack_pages, stack_slots);
fail_ipc:
	sot_proc_unmap_frames(m, p, ipc_va, 1, ipc_slot);
fail_elf:
	sot_elf_unload(m, p, &plan, c->frames, c->fva, c->nframes);
fail:
	sot_proc_destroy(m, p);
	return -1;
}

/* Phase 2: argv/env/auxv onto the stack, then configure the thread and (if `resume`) start it. 0 or -1. */
static inline int
sot_spawn_launch(sot_mem_t *m, sot_proc_t *p, uint64_t scratch_va, uint64_t prio, int argc, const char *const *argv, int envc,
    const char *const *envp, int resume)
{
	uint8_t win[SOT_SPAWN_WINDOW * 4096];
	uint8_t ph[SOT_SPAWN_MAXPH * 56];
	struct sot_auxv aux[2];
	uint64_t sp, phoff, phnum;
	const uint8_t *img = p->img;

	for (size_t i = 0; i < sizeof win; i++)
		win[i] = 0;
	phoff = sot_elf_u64(img + 32);
	phnum = sot_elf_u16(img + 56);
	if (phnum > SOT_SPAWN_MAXPH || phoff > p->img_len || phnum * 56 > p->img_len - phoff)
		return -1;
	for (uint64_t i = 0; i < phnum * 56; i++)
		ph[i] = img[phoff + i];
	for (uint64_t i = 0; i < phnum; i++)			/* musl would relocate everything after a PT_PHDR it finds: make it a PT_NULL */
		if (sot_elf_u32(ph + i * 56) == 6)
			ph[i * 56] = ph[i * 56 + 1] = ph[i * 56 + 2] = ph[i * 56 + 3] = 0;
	aux[0].type = SOT_AT_IPC_BUFFER_PTR; aux[0].val = p->ipcbuf_va;
	aux[1].type = SOT_AT_TCB;            aux[1].val = SOT_CS_TCB;
	if (sot_stack_build(win, sizeof win, p->stack_top, argc, argv, envc, envp, ph, phnum * 56, 56, aux, 2, &sp) != 0)
		return -1;
	for (int w = 0; w < SOT_SPAWN_WINDOW; w++) {
		uint64_t tmp;
		uint8_t *dst;

		if (sot_slots_alloc(&m->slots, &tmp) != 0)
			return -1;
		if (SOT_OBJ_FN(SOT_OBJ_COPY, p->win[w], tmp, SOT_R | SOT_W, 0) < 0 ||
		    SOT_OBJ_FN(SOT_OBJ_MAP, tmp, scratch_va, SOT_R | SOT_W, SOT_CNODE_SELF) < 0) {
			(void)SOT_OBJ_FN(SOT_OBJ_DELETE, tmp, 0, 0, 0);		/* harmless if the copy never happened */
			(void)sot_slots_free(&m->slots, tmp);
			return -1;
		}
		dst = SOT_FRAME_PTR(scratch_va);
		for (size_t i = 0; i < 4096; i++)
			dst[i] = win[(size_t)w * 4096 + i];
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, scratch_va, SOT_CNODE_SELF, 0, 0);
		sot_frame_drop(m, tmp);
	}
	return sot_proc_start2(p, p->entry, sp, prio, p->fault_src ? SOT_CS_FAULT_EP : 0, p->ipcbuf_va, resume);
}

#endif
