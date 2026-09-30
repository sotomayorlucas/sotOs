#include <sot/ipc.h>
/* Native operator network commands; request/reply contracts stay local. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include <sotos/string.h>
#include <net-synth/response_profiles.h>
#include "commands_network.h"
#include "command_catalog.h"

static int
cmd_sotnet(sot_cap_t orch_ep)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_QUERY_NET_FLOWS;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	orch_net_flows_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t len = _len_info;
	size_t nwords = sizeof(reply) / sizeof(sot_word_t);
	if (len > nwords)
		len = nwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < len; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> sotnet · %u active flows\n", reply.flow_count);
	if (reply.flow_count == 0) {
		printf("  (no flows)\n");
	} else {
		for (uint32_t i = 0;
		     i < reply.flow_count && i < SOTNET_MAX_FLOWS;
		     ++i) {
			const sotnet_flow_entry_t *f = &reply.flows[i];
			printf(
			    "  pid=%u %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u · out=%u in=%u\n",
			    f->pid,
			    f->src_ip & 0xFF,
			    (f->src_ip >> 8) & 0xFF,
			    (f->src_ip >> 16) & 0xFF,
			    (f->src_ip >> 24) & 0xFF,
			    ((f->src_port & 0xFF) << 8) |
				((f->src_port >> 8) & 0xFF),
			    f->dst_ip & 0xFF,
			    (f->dst_ip >> 8) & 0xFF,
			    (f->dst_ip >> 16) & 0xFF,
			    (f->dst_ip >> 24) & 0xFF,
			    ((f->dst_port & 0xFF) << 8) |
				((f->dst_port >> 8) & 0xFF),
			    f->bytes_out,
			    f->bytes_in);
		}
	}
	return 0;
}

static int
cmd_dns_list(sot_cap_t orch_ep)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_DNS_LIST;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	orch_dns_list_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t len = _len_info;
	size_t nwords = sizeof(reply) / sizeof(sot_word_t);
	if (len > nwords)
		len = nwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < len; ++i)
		dst[i] = sot_msg_get(&_m, i);

	printf("sotos> dns list · %u canary domains\n", reply.entry_count);
	for (uint32_t i = 0; i < reply.entry_count && i < ORCH_DNS_MAX_ENTRIES;
	     ++i) {
		const dns_list_entry_t *e = &reply.entries[i];
		printf("  %-40s → %u.%u.%u.%u\n",
		    e->domain,
		    e->ip_be & 0xFF,
		    (e->ip_be >> 8) & 0xFF,
		    (e->ip_be >> 16) & 0xFF,
		    (e->ip_be >> 24) & 0xFF);
	}
	return 0;
}

static int
cmd_dns_install(sot_cap_t orch_ep, const char *domain, const char *ip_str)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	uint32_t a, b, c, d;
	if (sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
		printf(
		    "[sotshell] dns install · bad IP format · expected A.B.C.D\n");
		return -1;
	}
	uint32_t ip_be = a | (b << 8) | (c << 16) | (d << 24);

	/* Pack domain into 8 MRs (64 chars · 8 bytes each). */
	char buf[64];
	memset(buf, 0, sizeof(buf));
	strncpy(buf, domain, sizeof(buf) - 1);
	for (size_t i = 0; i < 8; ++i) {
		sot_word_t w = 0;
		memcpy(&w, buf + i * 8, 8);
		sot_msg_init(&_m, 0);
		sot_msg_set(&_m, i, (uint64_t)(w));
	}
	sot_msg_set(&_m, 8, (uint64_t)((sot_word_t)ip_be));
	_m.label = ORCH_OP_DNS_INSTALL;
	_m.len = 9;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("[sotshell] dns install · %s → %u.%u.%u.%u OK\n",
		    domain,
		    a,
		    b,
		    c,
		    d);
	} else {
		printf("[sotshell] dns install · failed rc=%lu (table full?)\n",
		    (unsigned long)rc);
	}
	return 0;
}

static int
cmd_dns_lookup(sot_cap_t orch_ep, const char *domain)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	if (!domain || domain[0] == '\0') {
		printf("usage: dns lookup <domain>\n");
		return -1;
	}
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_DNS_LIST;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	orch_dns_list_reply_t reply;
	memset(&reply, 0, sizeof(reply));
	size_t len = _len_info;
	size_t nwords = sizeof(reply) / sizeof(sot_word_t);
	if (len > nwords)
		len = nwords;
	sot_word_t *dst = (sot_word_t *)&reply;
	for (size_t i = 0; i < len; ++i)
		dst[i] = sot_msg_get(&_m, i);

	for (uint32_t i = 0; i < reply.entry_count && i < ORCH_DNS_MAX_ENTRIES;
	     ++i) {
		const dns_list_entry_t *e = &reply.entries[i];
		if (strcmp(e->domain, domain) == 0) {
			uint32_t ip = e->ip_be;
			printf(
			    "[dns] HIT · %s → %u.%u.%u.%u (CANARY · tripwire armed)\n",
			    domain,
			    ip & 0xFF,
			    (ip >> 8) & 0xFF,
			    (ip >> 16) & 0xFF,
			    (ip >> 24) & 0xFF);
			printf(
			    "[dns-audit] pid=. operator-lookup canary-hit %s → %u.%u.%u.%u\n",
			    domain,
			    ip & 0xFF,
			    (ip >> 8) & 0xFF,
			    (ip >> 16) & 0xFF,
			    (ip >> 24) & 0xFF);
			return 0;
		}
	}
	printf("[dns] MISS · %s not in canary table\n", domain);
	return 0;
}

static int
cmd_synth_trigger(sot_cap_t orch_ep, const char *ip_str, const char *port_str)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	uint32_t a, b, c, d;
	if (!ip_str || sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
		printf(
		    "[synth-trigger] usage: synth-trigger <a.b.c.d> <port>\n");
		return -1;
	}
	uint32_t port = port_str ? (uint32_t)atoi(port_str) : 0;
	if (port == 0 || port > 65535) {
		printf("[synth-trigger] bad port · expected 1-65535\n");
		return -1;
	}
	uint32_t ip_be = a | (b << 8) | (c << 16) | (d << 24);
	/* Port in network byte order (big-endian) packed into low 16 bits. */
	uint16_t port_be =
	    (uint16_t)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

	sot_msg_init(&_m, 0);

	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)ip_be));
	sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)port_be));
	_m.label = ORCH_OP_SYNTH_TRIGGER;
	_m.len = 2;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf(
		    "[synth-trigger] orch acknowledged · dst=%u.%u.%u.%u:%u\n",
		    a,
		    b,
		    c,
		    d,
		    port);
	} else {
		printf("[synth-trigger] orch NAK rc=%lu\n", (unsigned long)rc);
	}
	return 0;
}

static int
cmd_synth_install(sot_cap_t orch_ep,
    const char *ip_str,
    const char *port_str,
    const char *response_profile_str)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	uint32_t a, b, c, d;
	if (!ip_str || sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
		printf(
		    "[synth-install] usage: synth-install <a.b.c.d> <port> <response_profile>\n");
		return -1;
	}
	uint32_t port = port_str ? (uint32_t)atoi(port_str) : 0;
	if (port == 0 || port > 65535) {
		printf("[synth-install] bad port · expected 1-65535\n");
		return -1;
	}
	response_profile_kind_t kind =
	    response_profile_name_to_kind(response_profile_str);
	if (kind == RESPONSE_PROFILE_UNKNOWN) {
		printf(
		    "[synth-install] unknown response_profile '%s' · expected c2-ack|updater|dns|bank|supply\n",
		    response_profile_str ? response_profile_str : "(null)");
		return -1;
	}
	uint32_t ip_be = a | (b << 8) | (c << 16) | (d << 24);
	uint16_t port_be =
	    (uint16_t)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

	sot_msg_init(&_m, 0);

	sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)ip_be));
	sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)port_be));
	sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)kind));
	_m.label = ORCH_OP_SYNTH_INSTALL;
	_m.len = 3;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf(
		    "[synth-install] installed · dst=%u.%u.%u.%u:%u response_profile=%s\n",
		    a,
		    b,
		    c,
		    d,
		    port,
		    response_profile_str);
	} else {
		printf("[synth-install] orch NAK rc=%lu\n", (unsigned long)rc);
	}
	return 0;
}

static int
cmd_synth_queue(sot_cap_t orch_ep)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_info = 0, _len_info = 0;
	sot_msg_init(&_m, 0);
	_m.label = ORCH_OP_SYNTH_QUEUE_DUMP;
	_m.len = 0;
	sot_msg_call(orch_ep, &_m);
	_lbl_info = _m.label; _len_info = _m.len;
	sot_word_t rc = _lbl_info;
	if (rc == 0) {
		printf("[synth-queue] orch dumped pending_recv table\n");
	} else {
		printf("[synth-queue] orch NAK rc=%lu\n", (unsigned long)rc);
	}
	return 0;
}

static int
sotnet_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;
	return cmd_sotnet(orch_ep);
}

static int
dns_from_args(sot_cap_t orch_ep, const char *input)
{
	/* `dns list` or `dns install <domain> <ip>` or `dns lookup <domain>` */
	const char *args = input;
	while (*args == ' ')
		args++;
	if (strncmp(args, "list", 4) == 0 &&
	    (args[4] == '\0' || args[4] == ' ')) {
		return cmd_dns_list(orch_ep);
	}
	/* Derive both prefix comparison and argument offset from the literal;
	 * a mismatched offset would turn part of the verb into the domain. */
	if (strncmp(args, "install ", sizeof("install ") - 1) == 0) {
		const char *domain = args + sizeof("install ") - 1;
		const char *space = strchr(domain, ' ');
		if (!space) {
			printf("usage: dns install <domain> <ip>\n");
			return -1;
		}
		char domain_buf[64];
		size_t dlen = (size_t)(space - domain);
		if (dlen >= sizeof(domain_buf))
			dlen = sizeof(domain_buf) - 1;
		memcpy(domain_buf, domain, dlen);
		domain_buf[dlen] = '\0';
		const char *ip_str = space + 1;
		return cmd_dns_install(orch_ep, domain_buf, ip_str);
	}

	if (strncmp(args, "lookup ", sizeof("lookup ") - 1) == 0) {
		const char *domain = args + sizeof("lookup ") - 1;
		while (*domain == ' ')
			domain++;
		if (*domain == '\0') {
			printf("usage: dns lookup <domain>\n");
			return -1;
		}
		return cmd_dns_lookup(orch_ep, domain);
	}
	printf(
	    "usage: dns list  |  dns install <domain> <ip>  |  dns lookup <domain>\n");
	return -1;
}

static int
synth_trigger_from_args(sot_cap_t orch_ep, const char *input)
{
	/* synth-trigger <a.b.c.d> <port> */
	const char *rest = input;
	while (*rest == ' ')
		rest++;
	const char *sp = strchr(rest, ' ');
	if (!sp) {
		printf(
		    "[synth-trigger] usage: synth-trigger <a.b.c.d> <port>\n");
		return -1;
	}
	char ip_buf[32];
	size_t iplen = (size_t)(sp - rest);
	if (iplen >= sizeof(ip_buf))
		iplen = sizeof(ip_buf) - 1;
	memcpy(ip_buf, rest, iplen);
	ip_buf[iplen] = '\0';
	const char *port_str = sp + 1;
	while (*port_str == ' ')
		port_str++;
	return cmd_synth_trigger(orch_ep, ip_buf, port_str);
}

static int
synth_install_from_args(sot_cap_t orch_ep, const char *input)
{
	/* synth-install <a.b.c.d> <port> <response_profile> */
	const char *rest = input;
	while (*rest == ' ')
		rest++;
	char ip_buf[32], port_buf[16];
	const char *sp1 = strchr(rest, ' ');
	if (!sp1) {
		printf(
		    "[synth-install] usage: synth-install <a.b.c.d> <port> <response_profile>\n");
		return -1;
	}
	size_t iplen = (size_t)(sp1 - rest);
	if (iplen >= sizeof(ip_buf))
		iplen = sizeof(ip_buf) - 1;
	memcpy(ip_buf, rest, iplen);
	ip_buf[iplen] = '\0';
	const char *p2 = sp1 + 1;
	while (*p2 == ' ')
		p2++;
	const char *sp2 = strchr(p2, ' ');
	if (!sp2) {
		printf(
		    "[synth-install] usage: synth-install <a.b.c.d> <port> <response_profile>\n");
		return -1;
	}
	size_t plen = (size_t)(sp2 - p2);
	if (plen >= sizeof(port_buf))
		plen = sizeof(port_buf) - 1;
	memcpy(port_buf, p2, plen);
	port_buf[plen] = '\0';
	const char *response_profile = sp2 + 1;
	while (*response_profile == ' ')
		response_profile++;
	return cmd_synth_install(orch_ep, ip_buf, port_buf, response_profile);
}

static int
synth_queue_from_args(sot_cap_t orch_ep, const char *input)
{
	(void)input;

	return cmd_synth_queue(orch_ep);
}

struct command_entry {
	enum sotshell_command_id id;
	int (*run)(sot_cap_t, const char *);
};

static const struct command_entry commands[] = {
    {SHELL_CMD_SOTNET, sotnet_from_args},
    {SHELL_CMD_DNS, dns_from_args},
    {SHELL_CMD_SYNTH_TRIGGER, synth_trigger_from_args},
    {SHELL_CMD_SYNTH_INSTALL, synth_install_from_args},
    {SHELL_CMD_SYNTH_QUEUE, synth_queue_from_args},
};

bool
sotshell_network_dispatch(
    sot_cap_t orch_ep, const char *name, const char *args, int *status)
{
	enum sotshell_command_id id = sotshell_catalog_find(name);

	for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
		if (id == commands[i].id) {
			*status = commands[i].run(orch_ep, args);
			return true;
		}
	}
	return false;
}
