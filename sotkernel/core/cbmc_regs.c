/*
 * cbmc_regs.c -- L1 for regcheck.h (K4): what the kernel accepts from user space as registers can be loaded in ring 0.
 *
 * Fully symbolic (every 64-bit value of every field), no bound: these are straight-line functions, so this is a proof for all
 * inputs, not "up to N".  What it proves, for anything regs_user_ok / fs_base_ok / gs_base_ok accept:
 *   - rip and rsp are canonical user addresses: sysret/iret to them cannot #GP in ring 0, and never lands in the kernel half;
 *   - both bases are canonical: wrfsbase / wrmsr at the next switch cannot #GP in ring 0 (the GS-base panic);
 *   - rflags has IF on and no bit outside the arithmetic flags: IOPL 0, no TF, NT, RF, VM, AC, DF, ID;
 *   - every other register is passed through untouched (the check is not an editor);
 * and the other way: a register set that is plainly fine (user rip/rsp, user or zero bases) is never refused.
 * MUT_REGS_GS_ANY and MUT_REGS_RFLAGS_ALL must be rejected (tools/check_cbmc_regs.sh).
 */
#include <stdint.h>

#include "arch/x86_64/regcheck.h"

uint64_t nondet_u64(void);

static int
canonical(uint64_t a)
{
	return ((int64_t)a >> 47) == 0 || ((int64_t)a >> 47) == -1;
}

int
main(void)
{
	struct sot_regs rg, in;
	uint64_t *w = (uint64_t *)&rg;

	for (unsigned i = 0; i < sizeof(rg) / sizeof(uint64_t); i++)
		w[i] = nondet_u64();
	in = rg;
	if (regs_user_ok(&rg)) {
		__CPROVER_assert(canonical(rg.rip) && rg.rip >= USER_BASE && rg.rip <= USER_TOP, "rip: a canonical user address");
		__CPROVER_assert(canonical(rg.rsp) && rg.rsp >= USER_BASE && rg.rsp <= USER_TOP, "rsp: a canonical user address");
		__CPROVER_assert(canonical(rg.fs_base), "fs base: canonical (wrfsbase cannot #GP)");
		__CPROVER_assert(canonical(rg.gs_base), "gs base: canonical (wrmsr KERNEL_GS_BASE cannot #GP)");
		__CPROVER_assert((rg.rflags & 0x200) != 0, "rflags: IF on");
		__CPROVER_assert((rg.rflags & ~(RFLAGS_USER_KEEP | RFLAGS_USER_SET)) == 0, "rflags: no privileged or control bit");
		__CPROVER_assert(rg.rax == in.rax && rg.rcx == in.rcx && rg.r11 == in.r11 && rg.rdi == in.rdi && rg.rip == in.rip &&
		    rg.rsp == in.rsp && rg.fs_base == in.fs_base && rg.gs_base == in.gs_base, "only rflags is edited");
	}
	if (in.rip >= USER_BASE && in.rip <= USER_TOP && in.rsp >= USER_BASE && in.rsp <= USER_TOP &&
	    (in.fs_base == 0 || (in.fs_base >= USER_BASE && in.fs_base <= USER_TOP)) && in.gs_base <= USER_TOP) {
		struct sot_regs again = in;

		__CPROVER_assert(regs_user_ok(&again), "a plainly valid register set is accepted");
	}
	{
		uint64_t b = nondet_u64();

		if (fs_base_ok(b))
			__CPROVER_assert(canonical(b) && (b == 0 || b >= USER_BASE), "TCB_CONFIGURE/SET_TLS: the fs base is canonical");
		if (gs_base_ok(b))
			__CPROVER_assert(canonical(b), "the gs base is canonical");
	}
	return 0;
}
