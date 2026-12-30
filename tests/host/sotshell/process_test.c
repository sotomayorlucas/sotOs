/* Compile real process commands; mock only the orchestrator endpoint. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include <lucas/pledge.h>
#include "commands_files.h"
#include "commands_process.h"

enum { ENDPOINT = 52, MR_COUNT = 256 };
static sot_word_t mrs[MR_COUNT];
struct exchange {
	sot_word_t op, label;
	size_t request_bytes, reply_bytes;
	unsigned char request[sizeof(mrs)], reply[sizeof(mrs)];
};
static struct exchange queue[2];
static unsigned queued, consumed;

sot_word_t
sot_GetMR(int i)
{
	assert(i >= 0 && i < MR_COUNT);
	return mrs[i];
}

void
sot_SetMR(int i, sot_word_t value)
{
	assert(i >= 0 && i < MR_COUNT);
	mrs[i] = value;
}

sot_MessageInfo_t
sot_Call(sot_cap_t endpoint, sot_MessageInfo_t info)
{
	assert(endpoint == ENDPOINT && consumed < queued);
	const struct exchange *e = &queue[consumed++];
	assert(info.label == e->op);
	assert(info.length * sizeof(sot_word_t) == e->request_bytes);
	assert(memcmp(mrs, e->request, e->request_bytes) == 0);
	memset(mrs, 0xa5, sizeof(mrs));
	memcpy(mrs, e->reply, e->reply_bytes);
	return sot_MessageInfo_new(
	    e->label, 0, 0, e->reply_bytes / sizeof(sot_word_t));
}

static void
expect(sot_word_t op,
    const void *request,
    size_t request_bytes,
    const void *reply,
    size_t reply_bytes,
    sot_word_t label)
{
	assert(queued < 2);
	struct exchange *e = &queue[queued++];
	memset(e, 0, sizeof(*e));
	e->op = op;
	e->label = label;
	e->request_bytes = request_bytes;
	e->reply_bytes = reply_bytes;
	if (request_bytes)
		memcpy(e->request, request, request_bytes);
	if (reply_bytes)
		memcpy(e->reply, reply, reply_bytes);
}

static void
check_complete(int result, int wanted)
{
	assert(result == wanted && consumed == queued);
	queued = consumed = 0;
}

static void
command(const char *line, int wanted)
{
	char name[32];
	size_t n = strcspn(line, " ");
	if (n > 31)
		n = 31;
	memcpy(name, line, n);
	name[n] = '\0';
	int status = -999;
	assert(sotshell_process_dispatch(ENDPOINT, name, line, &status));
	check_complete(status, wanted);
}

static void
spawn(const char *binary,
    int trusted,
    uint64_t pledge,
    int rc,
    unsigned argc,
    const char *const argv[])
{
	orch_spawn_msg_t request = {0};
	assert(strlen(binary) < sizeof(request.binname));
	strcpy(request.binname, binary);
	request.trusted = trusted;
	request.pledge = pledge;
	request.argc = argc;
	size_t offset = 0;
	for (unsigned i = 0; i < argc; i++) {
		size_t length = strlen(argv[i]) + 1;
		assert(offset + length <= sizeof(request.argv_pool));
		memcpy(request.argv_pool + offset, argv[i], length);
		offset += length;
	}
	expect(ORCH_OP_SPAWN, &request, sizeof(request), NULL, 0, rc);
}

static void
test_controls(void)
{
	puts("-- unknown --");
	int status = 123;
	assert(!sotshell_process_dispatch(
	    ENDPOINT, "listing", "listing", &status));
	assert(
	    !sotshell_process_dispatch(ENDPOINT, "clear", "clear 7", &status));
	assert(!sotshell_process_dispatch(
	    ENDPOINT, "inject-script", "inject-script", &status));
	assert(status == 123 && queued == consumed);
	puts("-- controls --");
	sot_word_t victim[] = {(sot_word_t)-7};
	expect(ORCH_OP_KILL, victim, sizeof(victim), NULL, 0, 3);
	command("kill -7", -1);
	victim[0] = 19;
	expect(ORCH_OP_KILL, victim, sizeof(victim), NULL, 0, 0);
	command("kill 19", 0);
	victim[0] = 0;
	expect(ORCH_OP_KILL, victim, sizeof(victim), NULL, 0, 3);
	command("kill", -1);
	sot_word_t policy[] = {(sot_word_t)-7, 2};
	expect(ORCH_OP_PROMOTE_TIER, policy, sizeof(policy), NULL, 0, 0);
	command("promote -7 2", 0);
	policy[0] = 0;
	policy[1] = 0;
	expect(ORCH_OP_PROMOTE_TIER, policy, sizeof(policy), NULL, 0, 9);
	command("promote nonsense", 9);
	policy[0] = 15;
	policy[1] = 1;
	expect(ORCH_OP_PROMOTE_TIER, policy, sizeof(policy), NULL, 0, 0);
	command("silence 15", 0);
	policy[1] = 2;
	expect(ORCH_OP_PROMOTE_TIER, policy, sizeof(policy), NULL, 0, 0);
	command("synth 15", 0);
	expect(ORCH_OP_BBSH, NULL, 0, NULL, 0, 3);
	command("bbsh", 3);
	expect(ORCH_OP_BBSH, NULL, 0, NULL, 0, 0);
	command("shell", 0);
	expect(ORCH_OP_BBSH_TRUSTED, NULL, 0, NULL, 0, 3);
	command("shell x--trustedy", 3);
	expect(ORCH_OP_BBSH_AUTO, NULL, 0, NULL, 0, 9);
	command("bbsh-auto", 0);
	sot_word_t from = 0;
	orch_status_reply_t reply = {0};
	reply.entry_count = 2;
	reply.total = 2;
	reply.entries[0].synthetic_pid = 7;
	reply.entries[0].display_pid = 5678;
	reply.entries[0].slot_index = -2;
	reply.entries[0].state = 4;
	reply.entries[0].exit_code = 17;
	reply.entries[1].synthetic_pid = 8;
	reply.entries[1].display_pid = 6789;
	reply.entries[1].slot_index = 0;
	reply.entries[1].state = 18;
	reply.entries[1].tier = 2;
	reply.entries[1].resource_open_fds = 3;
	expect(ORCH_OP_QUERY_STATUS,
	    &from,
	    sizeof(from),
	    &reply,
	    sizeof(reply),
	    99);
	command("sotinfo", 0);
	expect(ORCH_OP_QUERY_STATUS,
	    &from,
	    sizeof(from),
	    &reply,
	    sizeof(reply),
	    99);
	command("list", 0);
	expect(ORCH_OP_QUERY_STATUS, &from, sizeof(from), NULL, 0, 99);
	command("list", 0);
	/* more boxes than fit in one answer: the second page starts where the
	 * first one ended */
	reply.total = 3;
	expect(ORCH_OP_QUERY_STATUS,
	    &from,
	    sizeof(from),
	    &reply,
	    sizeof(reply),
	    0);
	from = 2;
	reply.entry_count = 1;
	reply.entries[0].synthetic_pid = 9;
	expect(ORCH_OP_QUERY_STATUS,
	    &from,
	    sizeof(from),
	    &reply,
	    sizeof(reply),
	    0);
	command("list", 0);
}

static void
test_launches(void)
{
	command("tcc", -1);
	command("run relative", -1);
	const char *run_args[] = {"program"};
	spawn("/tmp/program", 0, PLEDGE_ALL, 0, 1, run_args);
	command("run /tmp/program ignored arguments", 0);
	spawn("/tmp/program", 0, PLEDGE_ALL, 7, 1, run_args);
	command("run /tmp/program", 1);
	const char *tcc_args[] = {
	    "tcc", "-I/usr/include", "-B/usr/lib", "-static", "/tmp/a.c"};
	spawn("tcc.bin", 1, PLEDGE_ALL, 0, 5, tcc_args);
	command("tcc /tmp/a.c", 0);
	const char *jit_args[] = {
	    "tcc", "-I/usr/include", "-B/usr/lib", "-run", "/tmp/a.c"};
	spawn("tcc.bin", 1, PLEDGE_ALL, 9, 5, jit_args);
	command("tcc -run /tmp/a.c", 1);
	const char *py_args[] = {"python3", "-c", "print(1)"};
	spawn("python3.12-static", 0, PLEDGE_T_PYTHON_SANDBOX, 0, 3, py_args);
	command("python --pledge=T_PYTHON_SANDBOX \"print(1)\"", 0);
	spawn(
	    "python3.12-static", 0, PLEDGE_STDIO | PLEDGE_RPATH, 9, 3, py_args);
	command("python --pledge \"stdio rpath\" \"print(1)\"", 0);
	spawn("python3.12-static", 0, PLEDGE_ALL, 0, 3, py_args);
	command("python-extra \"print(1)\"", 0);
	command("python --pledge invalid \"print(1)\"", 1);
	command("python --pledge \"unclosed", 1);
	command("python \"\"", -1);
	const char *fallback[] = {"sh", "-c", "cd '/' 2>/dev/null; python3 -V"};
	spawn("busybox-static.bin", 0, PLEDGE_ALL, 0, 3, fallback);
	command("python3 -V", 0);
	int status;
	assert(sotshell_files_dispatch(ENDPOINT, "cd", "/tmp", &status) &&
	    status == 0);
	const char *exec_args[] = {
	    "sh", "-c", "cd '/tmp' 2>/dev/null; echo alive"};
	spawn("busybox-static.bin", 0, PLEDGE_ALL, 0, 3, exec_args);
	check_complete(sotshell_process_exec(ENDPOINT, "  echo alive"), 0);
	spawn("busybox-static.bin", 0, PLEDGE_ALL, 7, 3, exec_args);
	check_complete(sotshell_process_exec(ENDPOINT, "echo alive"), 1);
	check_complete(sotshell_process_exec(ENDPOINT, "  "), 0);
	char long_line[ORCH_SPAWN_ARGV_BYTES + 1];
	memset(long_line, 'x', sizeof(long_line) - 1);
	long_line[sizeof(long_line) - 1] = '\0';
	check_complete(sotshell_process_exec(ENDPOINT, long_line), -1);
}

static void
test_script_paths(void)
{
	command("inject-script   ", -1);
	orch_sotfs_path_req_t request = {0};
	strcpy(request.path, "/script.py");
	orch_sotfs_cat_reply_t reply = {0};
	reply.rc = -2;
	expect(ORCH_OP_SOTFS_CAT,
	    &request,
	    sizeof(request),
	    &reply,
	    sizeof(reply),
	    0);
	command("inject-script /script.py", 1);
	reply.rc = 0;
	expect(ORCH_OP_SOTFS_CAT,
	    &request,
	    sizeof(request),
	    &reply,
	    sizeof(reply),
	    99);
	const char *args[] = {"python3", "/tmp/script.py"};
	spawn("python3.12-static", 0, PLEDGE_ALL, 0, 2, args);
	command("inject-script /script.py", 0);
	strcpy(request.path, "/tmp/script.py");
	expect(ORCH_OP_SOTFS_CAT,
	    &request,
	    sizeof(request),
	    &reply,
	    sizeof(reply),
	    99);
	spawn("python3.12-static", 0, PLEDGE_ALL, 9, 2, args);
	command("inject-script /tmp/script.py", 1);
}

int
main(void)
{
	test_controls();
	test_launches();
	test_script_paths();
	puts("process commands: PASS");
	return 0;
}
