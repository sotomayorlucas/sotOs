/* Host unit · procd's SPAWN records its parent as a pid, like FORK and CLONE do (src/procd/handlers_lifecycle.c).
 *
 * The request names the caller by its SLOT in the table; the child's ppid is a synthetic PID, because that is what WAIT looks children
 * up by and what the child-exit event is addressed to.  The two numbers are equal until a slot is reused, so the case here first makes a
 * parent whose slot and pid differ, and then checks the thing that breaks when a slot is stored: the parent cannot reap its child.
 *
 * -DMUT_SPAWN_PPID_IS_SLOT brings the defect back: the test must die. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <procd/proto.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <procd/events.h>

void procd_table_init(void *shm_base);
proc_t *procd_table_get(uint32_t slot);
procd_reply_t procd_handle_spawn(const procd_request_t *req);
procd_reply_t procd_handle_exit(const procd_request_t *req);
procd_reply_t procd_handle_wait(const procd_request_t *req);

int g_wal_attached;							/* no WAL here: the logged seqlock end is a plain one */
int sotfs_wal_log_procd_mut(const void *rec) { (void)rec; return 0; }
static procd_event_ring_t ring;
static uint32_t sigchld_to, sigchld_n;
procd_event_ring_t *procd_shm_ring(void) { return &ring; }
void procd_event_publish(procd_event_ring_t *r, uint32_t kind, uint32_t a, uint32_t b) { (void)r; (void)b; if (kind == PROCD_EV_SIGCHLD) { sigchld_to = a; sigchld_n++; } }

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { fprintf(stderr, "[procd-spawn-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

static proc_t *
spawn(uint32_t caller_slot)
{
	procd_request_t q;
	procd_reply_t r;

	memset(&q, 0, sizeof(q));
	q.caller_slot = caller_slot;
	r = procd_handle_spawn(&q);
	CHECK(r.result >= 0);
	return procd_table_get(r.out_slot);
}

static int
quit(proc_t *p, int code)
{
	procd_request_t q;

	memset(&q, 0, sizeof(q));
	q.caller_slot = p->slot;
	q.exit.exit_status = code;
	return procd_handle_exit(&q).result;
}

static procd_reply_t
wait_any(proc_t *p, int which)
{
	procd_request_t q;

	memset(&q, 0, sizeof(q));
	q.caller_slot = p->slot;
	q.wait.which = which;
	q.wait.options = 1;						/* WNOHANG */
	return procd_handle_wait(&q);
}

int
main(void)
{
	static uint8_t shm[PROCD_SHM_BYTES];
	proc_t *a, *b, *parent, *child, *orphan;
	uint32_t a_slot;

	if (!freopen("/dev/null", "w", stdout))				/* the handlers narrate every call */
		return 2;
	procd_table_init(shm);

	a = spawn(0);							/* spawned by nobody: the root's children say 0 */
	b = spawn(0);
	CHECK(a && b && a->ppid == 0 && b->ppid == 0);
	CHECK(a->slot == a->synthetic_pid);				/* a fresh table: the two numbers coincide, which is how the defect hid */

	a_slot = a->slot;						/* a exits and is reaped by pid: its slot goes back to the pool */
	CHECK(quit(a, 0) >= 0);
	CHECK(wait_any(b, (int)a->synthetic_pid).result > 0);
	parent = spawn(0);
	CHECK(parent && parent->slot == a_slot && parent->synthetic_pid != parent->slot);	/* the slot is reused, the pid is new */

	child = spawn(parent->slot);
	CHECK(child && child->ppid == parent->synthetic_pid);		/* the parent, by pid */
	CHECK(child->ppid != parent->slot);

	sigchld_n = 0;							/* the child exits: the event goes to the parent's pid, and the parent reaps it */
	CHECK(quit(child, 7) >= 0);
	CHECK(sigchld_n == 1 && sigchld_to == parent->synthetic_pid);
	{
		uint32_t cpid = child->synthetic_pid;
		procd_reply_t r = wait_any(parent, 0);

		CHECK(r.result == (int32_t)cpid);
	}
	CHECK(wait_any(parent, 0).result == 0);				/* and only once */

	/* a caller slot that names nobody (out of range, or free) is not a parent: the child is the root's */
	orphan = spawn(100000);
	CHECK(orphan && orphan->ppid == 0);
	orphan = spawn(200);
	CHECK(orphan && orphan->ppid == 0);

	fprintf(stderr, "[procd-spawn-unit] %lu checks passed\n", checks);
	return 0;
}
