#include <sot/ipc.h>
/* DNS containment and an explicit HTTPS egress command. The DNS scenario
 * exercises only the local canary; HTTPS requires live connectivity. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"

static int
egress_dns_run(orch_demo_context_t *demo,
    const char *const argv[],
    int tier,
    bool trusted,
    const char *label)
{
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load("dnsprobe.bin", &e, &s, &sr) != 0 &&
	    orch_program_load("dnsprobe", &e, &s, &sr) != 0) {
		printf("[egress-dns] reload 'dnsprobe' failed (%s) · ABORT\n",
		    label);
		return -1;
	}
	if (demo->used[0]) {
		printf("[egress-dns] pool slot 0 busy · ABORT\n");
		return -1;
	}
	lucas_state_t *bx = orch_demo_acquire("dnsprobe");
	if (!bx)
		return -1;
	int rc = sotbox_spawn_into(bx,
	    e,
	    s,
	    argv,
	    /*initial_tier=*/tier,
	    /*pledge=*/0,
	    /*trusted=*/trusted);
	if (rc != 0) {
		printf("[egress-dns] spawn (%s) rc=%d · ABORT\n", label, rc);
		return -1;
	}
	demo->used[0] = true;
	orch_fault_loop(
	    orch_get_fault_ep()); /* run THIS dnsprobe to completion */
	demo->used[0] = false;
	return 0;
}

void
orch_handle_egress_dns(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-dns] handler START\n");
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("dnsprobe.bin", &elf, &sz, &src) != 0 &&
	    orch_program_load("dnsprobe", &elf, &sz, &src) != 0) {
		printf(
		    "[egress-dns] 'dnsprobe' not found in binstore/sotfs/CPIO · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[egress-dns] dnsprobe found via %s · %lu bytes\n", src, sz);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run the sequence below */

	/* Tier-2 canary DNS is hermetic and completes without Internet access. */
	/* Keep this name in sotnet/dns.c. A name outside the canary table
	 * falls through to real DNS forwarding. No trailing dot is needed here:
	 * dnsprobe encodes labels and dns_parse_qname reconstructs the dotted name. */
	static const char *const A_CANARY[] = {
	    "dnsprobe", "cdn-edge-telemetry.net", NULL};
	printf(
	    "[egress-dns] === Tier-2 dnsprobe cdn-edge-telemetry.net (canary synth) ===\n");
	(void)egress_dns_run(demo,
	    A_CANARY,
	    /*tier=*/2,
	    /*trusted=*/false,
	    "cdn-edge-telemetry.net (Tier-2 canary synth)");

	/* Real forwarding is excluded from this boot scenario: without
	 * connectivity its polling window can starve concurrent inbound services. */

	printf("[egress-dns] handler DONE\n");
}

void
orch_handle_egress_http(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-http] handler START\n");
	const void *e = NULL;
	unsigned long s = 0;
	const char *sr = "?";
	if (orch_program_load("busybox-static.bin", &e, &s, &sr) != 0 &&
	    orch_program_load("busybox", &e, &s, &sr) != 0) {
		printf(
		    "[egress-http] 'busybox' not found in binstore · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	printf("[egress-http] busybox found via %s · %lu bytes\n", sr, s);
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-http] pool slot 0 busy · ABORT\n");
		return;
	}
	/* Full real TLS WITH certificate verification: the real ca-certificates bundle
	 * is served read-only at /etc/ssl/cert.pem (backends_cacert.c), so busybox
	 * wget's openssl s_client helper (-verify_return_error) verifies the real
	 * example.com chain against a real trust store — no --no-check-certificate. */
	static const char *const WGET[] = {
	    "wget", "-q", "-O", "-", "https://example.com", NULL};
	printf(
	    "[egress-http] === Tier-0e busybox wget https://example.com (REAL egress · TLS) ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_http");
	if (!bx)
		return;
	int rc = sotbox_spawn_into(bx,
	    e,
	    s,
	    WGET,
	    /*initial_tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-http] spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep()); /* run the wget to completion */
	demo->used[0] = false;
	printf("[egress-http] handler DONE\n");
}
