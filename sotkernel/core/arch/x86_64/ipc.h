/*
 * ipc.h -- synchronous IPC and notifications (roadmap F3).
 *
 * Message words travel in registers: rsi, rdx, r8, r9.  Syscall ABI: rax = number, rdi = capability slot.
 * On return rax = status (0 ok, negative errno), rdi = the sender's badge (recv), rsi/rdx/r8/r9 = the words.
 * A waiting thread is named by (id, generation): when it dies the name goes stale and is skipped, never
 * delivered to.  Queues hold names, not pointers.
 */
#ifndef SOTK_IPC_H
#define SOTK_IPC_H

#include <stdint.h>

#include "sched.h"

#define SYS_CALL	7	/* send words, block for the reply */
#define SYS_RECV	8	/* block for a message */
#define SYS_REPLY	9	/* answer the caller this thread last received from */
#define SYS_SEND	10	/* send words, do not wait */
#define SYS_SIGNAL	11	/* notification: OR the cap's badge into the word, wake a waiter */
#define SYS_WAIT	12	/* notification: take the word, block while it is zero */
#define SYS_KILL	13	/* end the thread a THREAD capability names */

#define MAX_EP		16
#define MAX_NF		16
#define CS_SLOTS	64

enum cap_type { CS_NONE = 0, CS_EP, CS_NF, CS_THREAD, CS_UNTYPED, CS_ARENA, CS_OBJ };

struct cap_slot {
	uint8_t		type;
	uint32_t	obj;		/* endpoint / notification id, or thread id */
	uint32_t	gen;		/* THREAD caps: the generation they name */
	uint64_t	badge;
	uint64_t	cid;		/* CS_OBJ: the kern.c capability id; CS_ARENA: the epoch the slot was made in */
};

struct cspace {
	struct cap_slot slot[CS_SLOTS];
};

/* Fault delivery: kind 1 = syscall of an intercepted thread, 2 = exception.  NULL = the thread has no handler (or it is gone). */
struct trapframe *ipc_fault(struct trapframe *, struct tcb *cur, uint64_t kind, uint64_t a, uint64_t b);

void		*obj_payload(uint64_t cid, unsigned type, unsigned rights);	/* objs.c: NULL unless the capability resolves */
void		ipc_reset(void);				/* forget every endpoint and notification (between scenarios) */
struct trapframe *ipc_syscall(struct trapframe *, struct tcb *cur);	/* SYS_CALL .. SYS_KILL */

#endif /* SOTK_IPC_H */
