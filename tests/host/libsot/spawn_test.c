/* L0: sot_spawn_configure + sot_cs_give + sot_spawn_launch against a content-keeping kernel model.
 * Every kernel call that can fail is failed in turn (configure must leak nothing); the successful run is read back from the child's
 * point of view: image bytes, bss, IPC buffer, guard page, the stack the C runtime would parse, CSpace slots, the TCB start. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define MAXS 1024
#define NPG 256
static uint8_t pg[NPG][4096];
static int npg;
static int live[MAXS], kind[MAXS], pgi[MAXS], mapped[MAXS];
static uint64_t va_of[MAXS], vs_of[MAXS], rt_of[MAXS];
static int calls, fail_at;
static struct sot_tcb_cfg cfg;
static int resumed, wx_allowed;
static uint64_t cs_src[MAXS], cs_rights[MAXS], cs_badge[MAXS];
static int cs_live[MAXS];

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	int inject = op == SOT_OBJ_RETYPE2 || op == SOT_OBJ_MAP || op == SOT_OBJ_COPY || op == SOT_OBJ_CNODE_COPY;

	if (inject && fail_at && ++calls == fail_at)
		return -1;
	switch (op) {
	case SOT_OBJ_RETYPE2: {
		struct sot_retype *r = (struct sot_retype *)a;
		assert(r->dst_cnode == SOT_CNODE_SELF && r->dst_idx < MAXS && !live[r->dst_idx]);
		live[r->dst_idx] = 1; kind[r->dst_idx] = (int)r->type;
		if (r->type == SOT_T_FRAME) {
			assert(r->pages == 1 && npg < NPG);
			pgi[r->dst_idx] = npg;
			memset(pg[npg++], 0, 4096);
		}
		return 0;
	}
	case SOT_OBJ_COPY:
		assert(a < MAXS && live[a] && kind[a] == SOT_T_FRAME && b < MAXS && !live[b]);
		live[b] = 1; kind[b] = SOT_T_FRAME; pgi[b] = pgi[a]; rt_of[b] = c;
		return 0;
	case SOT_OBJ_CNODE_COPY: {
		struct sot_cnode_op *o = (struct sot_cnode_op *)a;
		assert(live[o->dst_cnode] && kind[o->dst_cnode] == SOT_T_CNODE && o->src_cnode == SOT_CNODE_SELF);
		assert(!cs_live[o->dst_idx]);
		cs_live[o->dst_idx] = 1; cs_src[o->dst_idx] = o->src_idx; cs_rights[o->dst_idx] = o->rights; cs_badge[o->dst_idx] = o->badge;
		return 0;
	}
	case SOT_OBJ_MAP:
		assert(a < MAXS && live[a] && kind[a] == SOT_T_FRAME && !mapped[a]);
		assert(d == SOT_CNODE_SELF || (live[d] && kind[d] == SOT_T_VSPACE));
		for (int i = 0; i < MAXS; i++)
			assert(!(mapped[i] && va_of[i] == b && vs_of[i] == d));	/* the kernel refuses an occupied address */
		if (d != SOT_CNODE_SELF && (c & SOT_W) && (c & SOT_X))
			assert(wx_allowed);
		mapped[a] = 1; va_of[a] = b; vs_of[a] = d; rt_of[a] = c;
		return 0;
	case SOT_OBJ_UNMAP:
		for (int i = 0; i < MAXS; i++)
			if (mapped[i] && va_of[i] == a && vs_of[i] == b)
				mapped[i] = 0;
		return 0;
	case SOT_OBJ_DELETE:
		if (a >= MAXS || !live[a])
			return -1;
		assert(!mapped[a]);
		if (kind[a] == SOT_T_CNODE)
			memset(cs_live, 0, sizeof cs_live);	/* a CNode takes its capabilities with it */
		live[a] = 0;
		return 0;
	case SOT_OBJ_VS_ALLOW_WX:
		wx_allowed = (int)b;
		return 0;
	case SOT_OBJ_TCB_CONFIGURE:
		cfg = *(struct sot_tcb_cfg *)b;
		return 0;
	case SOT_OBJ_TCB_RESUME:
		resumed = 1;
		return 0;
	}
	return -1;
}

static uint8_t *
frame_ptr(uint64_t va)
{
	for (int i = 0; i < MAXS; i++)
		if (mapped[i] && va_of[i] == va && vs_of[i] == SOT_CNODE_SELF)
			return pg[pgi[i]];
	assert(!"scratch not mapped");
	return 0;
}

#define SOT_OBJ_FN model
#define SOT_FRAME_PTR(va) frame_ptr(va)
#include <sot/spawn.h>

static int count(const int *v) { int n = 0; for (int i = 0; i < MAXS; i++) n += v[i]; return n; }

static const uint8_t *
child_byte(uint64_t vs, uint64_t va)		/* the byte the child sees at va, or NULL if unmapped */
{
	for (int i = 0; i < MAXS; i++)
		if (mapped[i] && vs_of[i] == vs && va >= va_of[i] && va < va_of[i] + 4096)
			return &pg[pgi[i]][va - va_of[i]];
	return 0;
}

static uint64_t child_u64(uint64_t vs, uint64_t va)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) {
		const uint8_t *b = child_byte(vs, va + (uint64_t)i);
		assert(b);
		v |= (uint64_t)*b << (8 * i);
	}
	return v;
}

static void p16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void p32(uint8_t *p, uint32_t v) { p16(p, v); p16(p + 2, v >> 16); }
static void p64(uint8_t *p, uint64_t v) { p32(p, v); p32(p + 4, v >> 32); }

int main(void)
{
	static uint8_t img[1024];
	static char longarg[5001];
	const char *argv[] = { "orch", "8", "x", longarg }, *envp[] = { "K=v" };
	int succeeded = 0;

	memcpy(img, "\x7f" "ELF", 4);
	img[4] = 2; img[5] = 1; img[6] = 1;
	p16(img + 16, 2); p16(img + 18, 62); p64(img + 24, 0x401010); p64(img + 32, 64); p16(img + 54, 56); p16(img + 56, 3);
	p32(img + 64, 1); p32(img + 68, 5); p64(img + 72, 0x100); p64(img + 80, 0x401000); p64(img + 96, 0x200); p64(img + 104, 0x200);
	p32(img + 120, 1); p32(img + 124, 6); p64(img + 128, 0x300); p64(img + 136, 0x402000); p64(img + 152, 0x80); p64(img + 160, 0x1800);
	p32(img + 176, 6); p32(img + 180, 4); p64(img + 184, 64); p64(img + 192, 0x400040);	/* a PT_PHDR: musl must see PT_NULL instead */
	memset(longarg, 'q', sizeof longarg - 1);						/* spills across both window pages */
	for (int i = 0; i < 0x200; i++) img[0x100 + i] = 0xC0 + (i & 7);
	for (int i = 0; i < 0x80; i++) img[0x300 + i] = 0x70 + (i & 3);

	for (int f = 1; f < 80 && !succeeded; f++) {			/* f-th injectable call fails; the first f that never fires is the success run */
		uint64_t fl[MAXS], frames[8], fva[8];
		sot_va_range_t mr[8], pr[16];
		sot_mem_t m;
		sot_proc_t p;
		struct sot_spawn_cfg c;
		int rc;

		memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped); memset(cs_live, 0, sizeof cs_live);
		npg = 0; calls = 0; fail_at = f; resumed = 0; wx_allowed = 0;
		sot_slots_init(&m.slots, 10, 10 + 400, fl, MAXS);
		sot_vareserve_init(&m.va, mr, 8);
		m.ut = 3;
		memset(&c, 0, sizeof c);
		c.cs_slots = 1024; c.stack_pages = 4; c.prio = 10; c.fault_src = 55; c.asid_src = 66; c.scratch_va = 0x7000000;
		c.frames = frames; c.fva = fva; c.frames_cap = 8;
		rc = sot_spawn_configure(&m, &p, pr, 16, img, sizeof img, &c);
		if (rc != 0) {					/* every failure point: nothing may survive */
			assert(f > 0);
			assert(count(live) == 0 && count(mapped) == 0 && count(cs_live) == 0);
			assert(sot_slots_live(&m.slots) == 0 && m.va.n == 0 && p.va.n == 0);
			continue;
		}
		succeeded = 1;
		fail_at = 0;						/* injection covers configure only */
		assert(f > 20);						/* the barrier really walked past every failure point */
		/* image: text, data with in-page offset zero, bss, in the CHILD's space only */
		assert(*child_byte(p.vspace, 0x401000) == 0xC0 && *child_byte(p.vspace, 0x4011ff) == 0xC0 + (0x1ff & 7));
		assert(*child_byte(p.vspace, 0x402000) == 0x70 && *child_byte(p.vspace, 0x402100) == 0 && child_byte(p.vspace, 0x403000));
		assert(c.nframes == 3);
		/* IPC buffer right after the image, a guard page, then the stack */
		assert(p.ipcbuf_va == 0x404000 && child_byte(p.vspace, p.ipcbuf_va) && !child_byte(p.vspace, p.ipcbuf_va + 4096));
		assert(p.stack_top == 0x404000 + 2 * 4096 + 4 * 4096 && child_byte(p.vspace, p.stack_top - 1) && !child_byte(p.vspace, p.stack_top));
		assert(cs_live[SOT_CS_CNODE] && cs_live[SOT_CS_FAULT_EP] && cs_live[SOT_CS_VSPACE] && cs_live[SOT_CS_TCB] && cs_live[SOT_CS_ASID] && cs_src[SOT_CS_ASID] == 66);
		/* parent gives it two capabilities: they land at 8 and 9, the numbers argv will carry */
		assert(sot_cs_give(&p, 70, SOT_W, 7) == 8 && sot_cs_give(&p, 71, SOT_R, SOT_KEEP_BADGE) == 9);
		assert(!resumed);
		assert(sot_spawn_launch(&m, &p, c.scratch_va, 10, 4, argv, 1, envp, 0) == 0);
		assert(!resumed && cfg.entry == 0x401010 && cfg.ipcbuf == 0x404000 && cfg.fault == SOT_CS_FAULT_EP && cfg.cnode == p.cnode && cfg.vspace == p.vspace);
		assert(sot_proc_start2(&p, p.entry, cfg.sp, 10, SOT_CS_FAULT_EP, p.ipcbuf_va, 1) == 0 && resumed);
		/* the stack as the C runtime reads it */
		uint64_t sp = cfg.sp;
		assert((sp & 15) == 0 && sp < p.stack_top && sp >= p.stack_top - 2 * 4096);
		assert(child_u64(p.vspace, sp) == 4);
		for (int i = 0; i < 4; i++) {
			uint64_t a = child_u64(p.vspace, sp + 8 + 8 * (uint64_t)i);
			for (size_t k = 0; k <= strlen(argv[i]); k++)
				assert(*child_byte(p.vspace, a + k) == (uint8_t)argv[i][k]);
		}
		assert(child_u64(p.vspace, sp + 8 + 32) == 0);
		uint64_t e = sp + 8 + 40, a = e + 16;
		assert(*child_byte(p.vspace, child_u64(p.vspace, e)) == 'K' && child_u64(p.vspace, e + 8) == 0);
		int saw_ipc = 0, saw_tcb = 0, saw_phdr = 0;
		for (; child_u64(p.vspace, a) != 0; a += 16) {
			uint64_t t = child_u64(p.vspace, a), v = child_u64(p.vspace, a + 8);
			if (t == SOT_AT_IPC_BUFFER_PTR) saw_ipc = (v == 0x404000);
			if (t == SOT_AT_TCB) saw_tcb = (v == SOT_CS_TCB);
			if (t == SOT_AT_PHDR)
				saw_phdr = (*child_byte(p.vspace, v) == 1 && *child_byte(p.vspace, v + 112) == 0);	/* PT_LOAD first; the PT_PHDR became PT_NULL */
		}
		assert(saw_ipc && saw_tcb && saw_phdr);
		/* the staging mappings are gone: nothing of ours stays mapped at the scratch address */
		assert(!child_byte(SOT_CNODE_SELF, c.scratch_va));
	}
	assert(succeeded);
	{							/* a W+X segment: refused by default, accepted (and the VSpace told) with the opt-in */
		uint64_t fl[MAXS], frames[8], fva[8];
		sot_va_range_t mr[8], pr[16];
		sot_mem_t m;
		sot_proc_t p;
		struct sot_spawn_cfg c;

		p32(img + 124, 7);					/* data segment becomes RWX */
		for (int opt = 0; opt < 2; opt++) {
			memset(live, 0, sizeof live); memset(mapped, 0, sizeof mapped); memset(cs_live, 0, sizeof cs_live);
			npg = 0; calls = 0; fail_at = 0; wx_allowed = 0;
			sot_slots_init(&m.slots, 10, 10 + 400, fl, MAXS);
			sot_vareserve_init(&m.va, mr, 8);
			m.ut = 3;
			memset(&c, 0, sizeof c);
			c.cs_slots = 1024; c.stack_pages = 4; c.prio = 10; c.scratch_va = 0x7000000;
			c.frames = frames; c.fva = fva; c.frames_cap = 8;
			c.elf_flags = opt ? SOT_ELF_ALLOW_WX : 0;
			if (opt) {
				assert(sot_spawn_configure(&m, &p, pr, 16, img, sizeof img, &c) == 0 && wx_allowed == 1);
			} else {
				assert(sot_spawn_configure(&m, &p, pr, 16, img, sizeof img, &c) == -1);
				assert(count(live) == 0 && wx_allowed == 0);	/* refused before any object exists */
			}
		}
	}
	printf("spawn_test: ok\n");
	return 0;
}
