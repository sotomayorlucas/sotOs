/* Real network/observation commands, deterministic IPC and console boundaries. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <orch/proto.h>
#include <sotguard/event.h>
#include "commands_network.h"
#include "commands_observe.h"
#include "console.h"

static seL4_Word mrs[256];
static const char *mode;
static unsigned calls, reads, yields;

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 256);
	return mrs[i];
}
void
seL4_SetMR(int i, seL4_Word value)
{
	assert(i >= 0 && i < 256);
	mrs[i] = value;
}
void
seL4_Yield(void)
{
	yields++;
}
bool
sotshell_console_keyboard_active(void)
{
	return strcmp(mode, "keyboard") == 0;
}
bool
sotshell_console_f12_pending(void)
{
	return strcmp(mode, "f12") == 0;
}
int
sotshell_console_getchar(void)
{
	return ++reads == 1 ? 0 : 'q';
}

static seL4_MessageInfo_t
reply(const void *data, size_t size)
{
	memset(mrs, 0, sizeof(mrs));
	if (size)
		memcpy(mrs, data, size);
	return seL4_MessageInfo_new(strcmp(mode, "empty") == 0 ? 37 : 0,
	    0,
	    0,
	    size / sizeof(seL4_Word));
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep == 54 && info.length <= 120 && ++calls < 15);
	printf("@IPC %lu %lu",
	    (unsigned long)info.label,
	    (unsigned long)info.length);
	for (size_t i = 0; i < info.length; ++i)
		printf(" %016lx", (unsigned long)mrs[i]);
	putchar('\n');
	if (strcmp(mode, "empty") == 0)
		return reply(NULL, 0);
	switch (info.label) {
	case ORCH_OP_DNS_LIST: {
		orch_dns_list_reply_t r = {0};
		r.entry_count = 1;
		strcpy(r.entries[0].domain, "refactor.invalid");
		r.entries[0].ip_be = 0x2c0200c0;
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_QUERY_NET_FLOWS: {
		orch_net_flows_reply_t r = {0};
		r.flow_count = 1;
		r.flows[0].pid = 7;
		r.flows[0].src_ip = 0x010200c0;
		r.flows[0].dst_ip = 0x2c0200c0;
		r.flows[0].src_port = 0x1600;
		r.flows[0].dst_port = 0xbb01;
		r.flows[0].bytes_in = 11;
		r.flows[0].bytes_out = 22;
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_QUERY_ANOMALY_LOG: {
		orch_anomaly_log_reply_t r = {0};
		r.count = 2;
		r.entries[0].pid = 7;
		r.entries[0].display_pid = 4567;
		r.entries[0].kind = ANOMALY_EV_DNS_HIT;
		r.entries[0].seq = 1;
		r.entries[1].pid = 7;
		r.entries[1].display_pid = 4567;
		r.entries[1].kind = ANOMALY_EV_PLEDGE_VIOLATION;
		r.entries[1].seq = 2;
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_QUERY_TRACE_RING: {
		orch_trace_reply_t r = {0};
		r.count = 3;
		r.total = 9;
		r.entries[0] = (orch_trace_entry_t){.seq = 30,
		    .pid = 7,
		    .kind = SG_EV_LIFECYCLE_STATE,
		    .a = 0,
		    .b = 4};
		r.entries[1] = (orch_trace_entry_t){.seq = 20,
		    .pid = 7,
		    .kind = SG_EV_TIER_ASSIGN,
		    .a = 0,
		    .b = 2};
		r.entries[2] = (orch_trace_entry_t){.seq = 10,
		    .pid = 7,
		    .kind = SG_EV_SYSCALL_ENTER,
		    .a = 1,
		    .b = 2};
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_QUERY_TRACE_PAYLOAD:
	case ORCH_OP_QUERY_TRACE_GRAPH: {
		uint32_t offset = mrs[1] & 0x7fffffff;
		orch_trace_payload_reply_t r = {0};
		r.conn_id = mrs[0];
		r.found = 1;
		r.total_len = 20;
		r.dropped = 3;
		assert(offset == 0 || offset == 16);
		r.page_len = offset == 0 ? 16 : 4;
		memset(r.page, (mrs[1] & 0x80000000) ? 'B' : 'A', r.page_len);
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_TPM_PCRS: {
		orch_tpm_pcrs_reply_t r = {.available = 1};
		memset(r.pcr8, 8, 32);
		memset(r.pcr9, 9, 32);
		memset(r.pcr10, 10, 32);
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_TPM_QUOTE: {
		orch_tpm_quote_reply_t r = {
		    .available = 1, .sig_len = 3, .sig = {0xaa, 0xbb, 0xcc}};
		return reply(&r, sizeof(r));
	}
	case ORCH_OP_DUMP_HEAP: {
		orch_dump_heap_reply_t r = {
		    .bytes_dumped = 4, .brk_base = 4096, .brk_top = 4100};
		return reply(&r, sizeof(r));
	}
	default:
		return reply(NULL, 0);
	}
}

int
main(int argc, char *argv[])
{
	assert(argc == 4);
	mode = argv[1];
	int status = 1234;
	bool found = sotshell_network_dispatch(54, argv[2], argv[3], &status);
	if (!found)
		found =
		    sotshell_observe_dispatch(54, argv[2], argv[3], &status);
	printf("@RESULT found=%d status=%d calls=%u reads=%u yields=%u\n",
	    found,
	    status,
	    calls,
	    reads,
	    yields);
	return 0;
}
