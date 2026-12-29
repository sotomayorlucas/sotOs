/* Guest fixture launches. The table states each binary, argv and policy;
 * a successful spawn is not a fixture verdict. Guest evidence decides that.
 *
 * Wayland and execmap fixtures intentionally run trusted. Stage7 and canary
 * clients start at Tier-2; anomaly/ransom fixtures start at Tier-0 so the
 * monitor must derive their transitions from observed operations. */
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include <sotos/string.h>
#include "commands_fixtures.h"
#include "command_catalog.h"
#include "spawn.h"

struct fixture_launch {
	enum sotshell_command_id id;
	orch_spawn_msg_t request;
	const char *before;
	const char *success;
	/* Internal format string, optionally containing %lu. */
	const char *failure;
	int failure_status;
};

static const struct fixture_launch launches[] = {
    {
	.id = SHELL_CMD_PROCD_FORK_TEST,
	.request = {.binname = "procd_fork_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "procd_fork_test\000"},
	.before = "",
	.success = "[procd-fork-test] spawn OK · fork+wait4 in flight\n",
	.failure = "[procd-fork-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PROCD_PG_TEST,
	.request = {.binname = "procd_pg_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "procd_pg_test\000"},
	.before = "",
	.success = "[procd-pg-test] spawn OK · setsid+getpgid in flight\n",
	.failure = "[procd-pg-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PROCD_PTHREAD_TEST,
	.request = {.binname = "pthread_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "pthread_test\000"},
	.before = "",
	.success =
	    "[procd-pthread-test] spawn OK · clone(CLONE_VM|CLONE_THREAD) in flight\n",
	.failure = "[procd-pthread-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PROCD_COND_TEST,
	.request = {.binname = "procd_cond_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "procd_cond_test\000"},
	.before = "",
	.success =
	    "[procd-cond-test] spawn OK · 3-waiter FUTEX_WAIT_BITSET in flight\n",
	.failure = "[procd-cond-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_TLS_PROBE,
	.request = {.binname = "tls_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "tls_probe\000"},
	.before = "",
	.success = "[tls-probe] spawn OK · BearSSL TLS handshake in flight\n",
	.failure = "[tls-probe] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_WAYLAND_CONNECT,
	.request = {.binname = "wayland_connect.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "wayland_connect\000"},
	.before = "",
	.success =
	    "[wayland-connect] spawn OK · AF_UNIX route probe in flight\n",
	.failure = "[wayland-connect] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_WAYLAND_SYNC,
	.request = {.binname = "wayland_sync.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "wayland_sync\000"},
	.before = "",
	.success =
	    "[wayland-sync] spawn OK · wl_display.sync probe in flight\n",
	.failure = "[wayland-sync] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_WAYLAND_INFO,
	.request = {.binname = "wayland_info.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "wayland_info\000"},
	.before = "",
	.success = "[wayland-info] spawn OK · wl_registry probe in flight\n",
	.failure = "[wayland-info] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_FORK_BOMB,
	.request = {.binname = "fork_bomb.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "fork_bomb\000"},
	.before = "",
	.success = "[fork-bomb] spawn fork_bomb.bin rc=0\n",
	.failure = "[fork-bomb] spawn fork_bomb.bin rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_ANTIDBG,
	.request = {.binname = "antidbg_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "antidbg_probe\000"},
	.before = "",
	.success = "[antidbg] spawn antidbg_probe.bin rc=0\n",
	.failure = "[antidbg] spawn antidbg_probe.bin rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PRIVOP,
	.request = {.binname = "privop_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "privop_probe\000"},
	.before = "",
	.success = "[privop] spawn privop_probe.bin rc=0\n",
	.failure = "[privop] spawn privop_probe.bin rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_TIER_REREAD,
	.request = {.binname = "tier_reread.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "tier_reread\000"},
	.before = "",
	.success = "[tier-reread] spawn tier_reread.bin rc=0\n",
	.failure = "[tier-reread] spawn tier_reread.bin rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_WL_SHM,
	.request = {.binname = "wl_shm.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "wl_shm\000"},
	.before = "",
	.success =
	    "[wl-shm] spawn OK · wl_shm zero-copy pixel client in flight\n",
	.failure = "[wl-shm] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_WL_CAPTURE,
	.request = {.binname = "wl_capture_client.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 2,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "wl_capture_client\000"},
	.before = "",
	.success =
	    "[wl-capture] spawn OK · Tier-2 hostile capture client in flight\n",
	.failure = "[wl-capture] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_EGRESS_PROBE,
	.request = {.binname = "egress_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 3,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "egress_probe\000"},
	.before = "",
	.success =
	    "[egress-probe] spawn OK · Tier-0e real-egress probe in flight\n",
	.failure = "[egress-probe] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_CANARY_SERVICE,
	.request = {.binname = "canary_service.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 3,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "canary_service\000"},
	.before = "",
	.success =
	    "[canary-svc] spawn OK · Tier-0e canary-service listening :80\n",
	.failure = "[canary-svc] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_CANARY_READ,
	.request = {.binname = "canary_read.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 2,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "canary_read\000"},
	.before = "",
	.success =
	    "[canary-read] spawn OK · Tier-2 sotbox reading /etc/passwd via canary VFS\n",
	.failure = "[canary-read] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_SYNTH_FORK,
	.request = {.binname = "synth_fork.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 2,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "synth_fork\000"},
	.before = "",
	.success =
	    "[synth-fork] spawn OK · Tier-2 sotbox forking (phantom fork)\n",
	.failure = "[synth-fork] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_HELLO_DYN,
	.request = {.binname = "hello_dyn.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "hello_dyn\000"},
	.before = "",
	.success = "[hello-dyn] spawn OK · dynamic-musl probe in flight\n",
	.failure = "[hello-dyn] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_HELLO_DYN2,
	.request = {.binname = "hello_dyn2.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "hello_dyn2\000"},
	.before = "",
	.success =
	    "[hello-dyn2] spawn OK · multi-lib dynamic probe in flight\n",
	.failure = "[hello-dyn2] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_HELLO_SSL,
	.request = {.binname = "hello_ssl.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "hello_ssl\000"},
	.before = "",
	.success =
	    "[hello-ssl] spawn OK · OpenSSL bait in flight (lazy-mmap libcrypto)\n",
	.failure = "[hello-ssl] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_REAL_VFS,
	.request = {.binname = "vfsprobe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "vfsprobe\000"},
	.before = "",
	.success = "[real-vfs] spawn OK · real-tree probe in flight\n",
	.failure = "[real-vfs] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_SDLSPIKE,
	.request = {.binname = "sdlspike.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "sdlspike\000"},
	.before = "",
	.success =
	    "[sdlspike] spawn OK · SDL2 sw/wl_shm over wayland in flight\n",
	.failure = "[sdlspike] spawn failed\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PROCD_ROBUST_TEST,
	.request = {.binname = "procd_robust_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "procd_robust_test\000"},
	.before = "",
	.success =
	    "[procd-robust-test] spawn OK · set_robust_list(2) announces in flight\n",
	.failure = "[procd-robust-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_SHELLHOOK_TEST,
	.request = {.binname = "shellhook_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "shellhook_test\000"},
	.before = "",
	.success =
	    "[shellhook-test] spawn OK · execve(/bin/sh) shellhook in flight\n",
	.failure = "[shellhook-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_STAGE7_DEMO,
	.request = {.binname = "stage7_demo.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 2,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "stage7_demo\000"},
	.before = "",
	.success =
	    "[stage7-c] spawn OK · Tier-2 sotbox writing to crontab/bashrc/.service/.timer\n",
	.failure = "[stage7-c] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_SYSCALL_TEST,
	.request = {.binname = "syscall_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "syscall_test\000"},
	.before = "",
	.success =
	    "[syscall-test] spawn OK · validating unlink/iov/madvise/console\n",
	.failure = "[syscall-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_UBENCH,
	.request = {.binname = "ubench.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "ubench\000"},
	.before = "",
	.success =
	    "[ubench] spawn rc=0 (T5 · raw getpid latency · fault->IPC->lucAs)\n",
	.failure =
	    "[ubench] spawn rc=%lu (T5 · raw getpid latency · fault->IPC->lucAs)\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_UBENCH_LIBC,
	.request = {.binname = "ubench_libc.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "ubench_libc\000"},
	.before = "",
	.success =
	    "[orch] ubench-libc spawn rc=0 (Task8 · libc clock_gettime via vDSO)\n",
	.failure =
	    "[orch] ubench-libc spawn rc=%lu (Task8 · libc clock_gettime via vDSO)\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_VDSO_PROBE,
	.request = {.binname = "vdso_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "vdso_probe\000"},
	.before = "",
	.success =
	    "[orch] vdso-probe spawn rc=0 (Task5·F1 · ELF parse + clock_gettime call)\n",
	.failure =
	    "[orch] vdso-probe spawn rc=%lu (Task5·F1 · ELF parse + clock_gettime call)\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_FASTPATH_PROBE,
	.request = {.binname = "fastpath_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "fastpath_probe\000"},
	.before = "",
	.success =
	    "[orch] fastpath-probe spawn rc=0 (Task9 · sched_yield fast-path gate)\n",
	.failure =
	    "[orch] fastpath-probe spawn rc=%lu (Task9 · sched_yield fast-path gate)\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_LEAK_PROBE,
	.request = {.binname = "leak_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "leak_probe\000"},
	.before = "",
	.success =
	    "[orch] leak-probe (qa · #3 mmap-seed cslot-leak) spawn rc=0\n",
	.failure =
	    "[orch] leak-probe (qa · #3 mmap-seed cslot-leak) spawn rc=%lu\n",
	.failure_status = -1,
    },
    {
	.id = SHELL_CMD_MCAP_PROBE,
	.request = {.binname = "mcap_probe.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "mcap_probe\000"},
	.before = "",
	.success =
	    "[orch] mcap-probe (qa · #4 munmap page-walk cap) spawn rc=0\n",
	.failure =
	    "[orch] mcap-probe (qa · #4 munmap page-walk cap) spawn rc=%lu\n",
	.failure_status = -1,
    },
    {
	.id = SHELL_CMD_ANOMALY_TEST,
	.request = {.binname = "anomaly_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "anomaly_test\000"},
	.before = "",
	.success =
	    "[anomaly-test] spawn OK · driving score cred+writes+unlink-burst (T1→T2)\n",
	.failure = "[anomaly-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_RANSOMWARE_DEMO,
	.request = {.binname = "ransom_demo.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "ransom_demo\000"},
	.before = "",
	.success =
	    "[ransom] spawn OK · staging documents + encrypted twins, then draining\n",
	.failure = "[ransom] spawn failed · rc=%lu\n",
	.failure_status = -1,
    },
    {
	.id = SHELL_CMD_EXECMAP_TEST,
	.request = {.binname = "execmap_test.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 1,
	    .pledge = UINT64_MAX,
	    .argv_pool = "execmap_test\000"},
	.before = "",
	.success =
	    "[execmap-test] spawn OK · trusted · mmap RWX + execute in writable page\n",
	.failure = "[execmap-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_PROCD_EXEC_TEST,
	.request = {.binname = "busybox-static.bin",
	    .argc = 3,
	    .profile = 0,
	    .initial_tier = 0,
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "sh\000-c\000ls /\000"},
	.before = "",
	.success =
	    "[procd-exec-test] spawn OK · busybox sh -c 'ls /' · execve in flight\n",
	.failure = "[procd-exec-test] spawn failed · rc=%lu\n",
	.failure_status = 0,
    },
    {
	.id = SHELL_CMD_SANDBOX_TELLS,
	.request = {.binname = "sandbox_tells.bin",
	    .argc = 1,
	    .profile = 0,
	    .initial_tier = 0, /* untrusted: the real syscall surface */
	    .trusted = 0,
	    .pledge = UINT64_MAX,
	    .argv_pool = "sandbox_tells\000"},
	.before = "",
	.success = "[sandbox-tells] spawn sandbox_tells.bin rc=0\n",
	.failure = "[sandbox-tells] spawn sandbox_tells.bin rc=%lu\n",
	.failure_status = 0,
    },
};

/* Fixed campaign bounds. Churn/soak stop on spawn failure; vspace churn keeps
 * issuing requests. UDP submits one datagram fixture and preserves its result. */
#define CHURN_M 250
#define SOAK_N 300
#define VSPACE_CHURN_N 30

static int
cmd_churn(sot_cap_t orch_ep)
{
	static orch_spawn_msg_t ch_msg;
	for (int i = 1; i <= CHURN_M; i++) {
		memset(&ch_msg, 0, sizeof(ch_msg));
		const char *ch_argv[] = {"hello"};
		strlcpy(ch_msg.binname,
		    "hello-linux.bin",
		    ORCH_SPAWN_BINNAME_BYTES);
		ch_msg.argc = 1;
		ch_msg.profile = 0;
		ch_msg.initial_tier = 0;
		ch_msg.trusted = 1;
		ch_msg.pledge = (uint64_t)-1; /* PLEDGE_ALL */
		size_t l = strlen(ch_argv[0]) + 1;
		memcpy(ch_msg.argv_pool, ch_argv[0], l);
		sot_word_t rc = sotshell_spawn(orch_ep, &ch_msg);
		printf("[churn] iter %d/%d spawn=%s rc=%ld\n",
		    i,
		    CHURN_M,
		    rc == 0 ? "OK" : "FAIL",
		    (long)rc);
		if (rc != 0) {
			printf(
			    "[churn] STOP at iter %d · rc=%ld (exhaustion point K)\n",
			    i,
			    (long)rc);
			return 0;
		}
	}
	printf("[churn] %d/%d spawn OK · survived\n", CHURN_M, CHURN_M);
	return 0;
}

static int
cmd_soak(sot_cap_t orch_ep)
{
	static orch_spawn_msg_t s_msg;
	printf(
	    "[soak] start · %d iterations (SCALED PROXY · not literal 24h)\n",
	    SOAK_N);
	for (int i = 1; i <= SOAK_N; i++) {
		memset(&s_msg, 0, sizeof(s_msg));
		const char *s_argv[] = {"hello"};
		strlcpy(
		    s_msg.binname, "hello-linux.bin", ORCH_SPAWN_BINNAME_BYTES);
		s_msg.argc = 1;
		s_msg.profile = 0;
		s_msg.initial_tier = 0;
		s_msg.trusted = 1;
		s_msg.pledge = (uint64_t)-1; /* PLEDGE_ALL */
		size_t l = strlen(s_argv[0]) + 1;
		memcpy(s_msg.argv_pool, s_argv[0], l);
		long rc = (long)sotshell_spawn(orch_ep, &s_msg);
		if ((i % 50) == 0)
			printf("[soak] iter %d/%d rc=%ld\n", i, SOAK_N, rc);
		if (rc != 0) {
			printf("[soak] STOP at iter %d · rc=%ld (exhaustion)\n",
			    i,
			    rc);
			return 0;
		}
	}
	printf("[soak] %d/%d survived\n", SOAK_N, SOAK_N);
	return 0;
}

static int
cmd_spawn_named(
    sot_cap_t orch_ep, const char *binname, const char *argv0, const char *tag)
{
	static orch_spawn_msg_t qp_msg;
	memset(&qp_msg, 0, sizeof(qp_msg));
	strlcpy(qp_msg.binname, binname, ORCH_SPAWN_BINNAME_BYTES);
	qp_msg.argc = 1;
	qp_msg.profile = 0;
	qp_msg.initial_tier = 0;
	qp_msg.pledge = (uint64_t)-1; /* PLEDGE_ALL */
	size_t l = strlen(argv0) + 1;
	memcpy(qp_msg.argv_pool, argv0, l);
	sot_word_t rc = sotshell_spawn(orch_ep, &qp_msg);
	printf("[orch] %s spawn rc=%lu\n", tag, (unsigned long)rc);
	return rc == 0 ? 0 : -1;
}

static int
cmd_vspace_churn(sot_cap_t orch_ep)
{
	printf("[vspace-churn] start n=%d\n", VSPACE_CHURN_N);
	for (int i = 1; i <= VSPACE_CHURN_N; i++)
		cmd_spawn_named(orch_ep,
		    "vspace_probe.bin",
		    "vspace_probe",
		    "vspace-probe (qa · #6 window-overflow)");
	printf("[vspace-churn] end n=%d\n", VSPACE_CHURN_N);
	return 0;
}

static int
cmd_udp_send(sot_cap_t orch_ep)
{
	int rc = cmd_spawn_named(orch_ep,
	    "udp_send.bin",
	    "udp_send",
	    "udp-send (sotNet-β-4 · un datagrama)");
	if (rc == 0)
		printf(
		    "[udp-send] spawned · one datagram through the sotnet stack\n");
	return rc;
}

struct fixture_loop {
	enum sotshell_command_id id;
	int (*run)(sot_cap_t);
};

static const struct fixture_loop loops[] = {
    {SHELL_CMD_CHURN, cmd_churn},
    {SHELL_CMD_SOAK, cmd_soak},
    {SHELL_CMD_VSPACE_CHURN, cmd_vspace_churn},
    {SHELL_CMD_UDP_SEND, cmd_udp_send},
};

bool
sotshell_fixtures_dispatch(sot_cap_t orch_ep, const char *name, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	for (size_t i = 0; i < sizeof(launches) / sizeof(launches[0]); i++) {
		const struct fixture_launch *launch = &launches[i];
		if (id != launch->id)
			continue;
		printf("%s", launch->before);
		sot_word_t result = sotshell_spawn(orch_ep, &launch->request);
		if (result == 0) {
			printf("%s", launch->success);
			*status = 0;
		} else {
			printf(launch->failure, (unsigned long)result);
			*status = launch->failure_status;
		}
		return true;
	}
	for (size_t i = 0; i < sizeof(loops) / sizeof(loops[0]); i++) {
		if (id == loops[i].id) {
			*status = loops[i].run(orch_ep);
			return true;
		}
	}
	return false;
}
