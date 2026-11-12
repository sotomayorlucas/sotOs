/* L0: the child's CSpace convention and sot_cs_give's slot accounting, against a model CNode. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sotk/abi.h>

#define NS 32
static uint64_t src_of[NS], rights_of[NS], badge_of[NS];
static int live[NS];
static int fail_next;

static int64_t
model(uint64_t op, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	(void)b; (void)c; (void)d;
	assert(op == SOT_OBJ_CNODE_COPY);
	struct sot_cnode_op *o = (struct sot_cnode_op *)a;
	assert(o->dst_cnode == 900 && o->src_cnode == SOT_CNODE_SELF);		/* into the child, from us */
	if (fail_next) { fail_next = 0; return -1; }
	assert(o->dst_idx < NS && !live[o->dst_idx]);				/* the kernel refuses an occupied slot */
	live[o->dst_idx] = 1; src_of[o->dst_idx] = o->src_idx; rights_of[o->dst_idx] = o->rights; badge_of[o->dst_idx] = o->badge;
	return 0;
}

#define SOT_OBJ_FN model
#include <sot/cspace.h>

int main(void)
{
	sot_proc_t p;

	memset(&p, 0, sizeof p);
	p.cnode = 900; p.vspace = 901; p.tcb = 902;
	assert(sot_cs_init(&p, NS, 55, 66) == 0);
	assert(live[SOT_CS_CNODE] && src_of[SOT_CS_CNODE] == 900);
	assert(live[SOT_CS_FAULT_EP] && src_of[SOT_CS_FAULT_EP] == 55 && rights_of[SOT_CS_FAULT_EP] == SOT_W);	/* it can only SEND its faults */
	assert(live[SOT_CS_VSPACE] && src_of[SOT_CS_VSPACE] == 901);
	assert(live[SOT_CS_TCB] && src_of[SOT_CS_TCB] == 902);
	assert(!live[SOT_CS_NULL] && !live[SOT_CS_SC] && !live[SOT_CS_REPLY]);
	assert(live[SOT_CS_ASID] && src_of[SOT_CS_ASID] == 66);			/* the transitional ASID capability */
	assert(sot_cs_give(&p, 70, SOT_R, 9) == SOT_CS_FIRST_FREE);		/* the first gift is slot 8: children rely on it */
	assert(sot_cs_give(&p, 71, SOT_W, SOT_KEEP_BADGE) == SOT_CS_FIRST_FREE + 1);
	assert(badge_of[8] == 9 && rights_of[8] == SOT_R && src_of[9] == 71 && badge_of[9] == SOT_KEEP_BADGE);
	fail_next = 1;
	assert(sot_cs_give(&p, 72, SOT_R, 0) == 0);				/* a refusal burns no slot */
	assert(sot_cs_give(&p, 72, SOT_R, 0) == SOT_CS_FIRST_FREE + 2);
	while (p.next_slot < NS)
		assert(sot_cs_give(&p, 73, SOT_R, 0) != 0);
	assert(sot_cs_give(&p, 73, SOT_R, 0) == 0);				/* full */

	memset(live, 0, sizeof live); memset(&p, 0, sizeof p);
	p.cnode = 900; p.vspace = 901; p.tcb = 902;
	assert(sot_cs_init(&p, NS, 0, 0) == 0 && !live[SOT_CS_FAULT_EP] && !live[SOT_CS_ASID]);		/* no fault endpoint: slot 2 stays empty */
	printf("cspace_test: ok\n");
	return 0;
}
