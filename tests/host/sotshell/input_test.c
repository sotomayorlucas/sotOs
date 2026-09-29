/* Real parser/glob/readline stack; substitute only polling and VFS IPC. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <orch/proto.h>
#include "parser.h"
#include "glob.h"
#include "readline.h"
#include "history.h"

static seL4_Word mrs[512];
static unsigned calls, yields, consumed, input_length;
static unsigned char input[8192];
static int fixture;

static void
hex(const char *s)
{
	if (!s) {
		printf("-");
		return;
	}
	for (; *s; s++)
		printf("%02x", (unsigned char)*s);
}

seL4_Word
seL4_GetMR(int i)
{
	assert(i >= 0 && i < 512);
	return mrs[i];
}

void
seL4_SetMR(int i, seL4_Word v)
{
	assert(i >= 0 && i < 512);
	mrs[i] = v;
}

void
seL4_Yield(void)
{
	yields++;
}

seL4_MessageInfo_t
seL4_Call(seL4_CPtr ep, seL4_MessageInfo_t info)
{
	assert(ep == 54 || ep == 0);
	assert(info.label == ORCH_OP_SOTFS_LS);
	assert(
	    info.length == sizeof(orch_sotfs_path_req_t) / sizeof(seL4_Word));
	orch_sotfs_path_req_t req;
	memcpy(&req, mrs, sizeof(req));
	assert(memchr(req.path, 0, sizeof(req.path)));
	orch_sotfs_path_req_t expected = {0};
	strcpy(expected.path, req.path);
	assert(memcmp(&req, &expected, sizeof(req)) == 0);
	printf("@LS ep=%llu path=", (unsigned long long)ep);
	hex(req.path);
	puts("");
	calls++;
	orch_sotfs_ls_reply_t reply = {0};
	const char *names[] = {
	    "alpha.txt", "beta.txt", "other.bin", "nested", ".hidden"};
	reply.entry_count = 5;
	for (int i = 0; i < 5; i++) {
		strcpy(reply.entries[i].name, names[i]);
		reply.entries[i].kind = i == 3 ? 2 : 1;
	}
	if (fixture == 1)
		reply.entry_count = 0;
	if (fixture == 2 || fixture == 3) {
		reply.entry_count = ORCH_SOTFS_LS_MAX_ENTRIES + 3;
		for (unsigned i = 0; i < ORCH_SOTFS_LS_MAX_ENTRIES; i++) {
			memset(reply.entries[i].name,
			    'x',
			    sizeof(reply.entries[i].name));
			if (fixture == 2)
				reply.entries[i].name[31] = 0;
		}
	}
	if (fixture == 3)
		memset(&reply, 0xff, sizeof(reply));
	memcpy(mrs, &reply, sizeof(reply));
	size_t words = sizeof(reply) / sizeof(seL4_Word);
	return seL4_MessageInfo_new(37,
	    0,
	    0,
	    fixture == 4       ? 0
		: fixture == 5 ? 1
			       : words + (fixture == 6));
}

static int
poll_byte(void)
{
	assert(consumed < input_length);
	return input[consumed++];
}

static void
enumerate_word(unsigned code, unsigned length, const char *alphabet, char *out)
{
	unsigned radix = (unsigned)strlen(alphabet);
	for (unsigned i = 0; i < length; i++) {
		out[i] = alphabet[code % radix];
		code /= radix;
	}
	out[length] = 0;
}

static void
matcher_corpus(void)
{
	char pattern[6], name[6];
	unsigned pattern_count = 1;
	assert(!glob_match(NULL, "") && !glob_match("", NULL));
	for (unsigned plen = 0; plen <= 5; plen++, pattern_count *= 4) {
		for (unsigned p = 0; p < pattern_count; p++) {
			enumerate_word(p, plen, "ab*?", pattern);
			for (unsigned nlen = 0; nlen <= 5; nlen++) {
				for (unsigned n = 0; n < (1u << nlen); n++) {
					enumerate_word(n, nlen, "ab", name);
					putchar(
					    '0' + glob_match(pattern, name));
				}
			}
		}
	}
	puts("");
}

int
main(int argc, char **argv)
{
	assert(argc == 5);
	const char *mode = argv[1], *text = argv[4];
	fixture = atoi(argv[2]);
	size_t capacity = (size_t)atoi(argv[3]);
	if (!strcmp(mode, "match")) {
		matcher_corpus();
		return 0;
	}
	if (!strcmp(mode, "stress")) {
		char pattern[130], name[1025];
		for (unsigned i = 0; i < 64; i++) {
			pattern[i * 2] = '*';
			pattern[i * 2 + 1] = 'a';
		}
		pattern[128] = 'b';
		pattern[129] = 0;
		memset(name, 'a', sizeof(name) - 1);
		name[1024] = 0;
		assert(!glob_match(pattern, name));
		name[1023] = 'b';
		assert(glob_match(pattern, name));
		puts("matcher stress: PASS");
		return 0;
	}
	if (!strcmp(mode, "parse")) {
		struct parsed_pipeline p;
		sotshell_parser_init(capacity ? 54 : 0);
		int rc = sotshell_parse(text, &p);
		printf("@PARSE rc=%d cmds=%d pipes=%d expand=%d pool=%zu\n",
		    rc,
		    p.n_cmds,
		    p.has_pipes_or_redir,
		    p.has_glob_or_quote,
		    p.token_pool_used);
		if (rc == 0) {
			for (int i = 0; i < p.n_cmds; i++) {
				printf("@CMD %d argc=%d append=%d in=",
				    i,
				    p.cmds[i].argc,
				    p.cmds[i].stdout_append);
				hex(p.cmds[i].stdin_path);
				printf(" out=");
				hex(p.cmds[i].stdout_path);
				puts("");
				for (int j = 0; j < p.cmds[i].argc; j++) {
					char *s = p.cmds[i].argv[j];
					assert(s >= p.token_pool &&
					    s < p.token_pool +
						    p.token_pool_used);
					printf("@ARG offset=%td text=",
					    s - p.token_pool);
					hex(s);
					puts("");
				}
				assert(p.cmds[i].argv[p.cmds[i].argc] == NULL);
			}
			printf("@EXPANDED ");
			hex(p.expanded_line);
			puts("");
		}
	} else if (!strcmp(mode, "glob")) {
		assert(capacity <= 8192);
		char *buf = malloc(capacity ? capacity : 1);
		assert(buf);
		struct glob_result result;
		int rc = glob_expand(text, 54, &result, buf, capacity);
		printf("@GLOB rc=%d matches=%d\n", rc, result.n_matches);
		for (int i = 0; i < result.n_matches; i++) {
			assert(result.out_paths[i] >= buf &&
			    result.out_paths[i] < buf + capacity);
			printf("@PATH ");
			hex(result.out_paths[i]);
			puts("");
		}
		free(buf);
	} else {
		assert(!strcmp(mode, "readline"));
		assert(capacity <= 8192 && strlen(text) % 2 == 0);
		input_length = strlen(text) / 2;
		assert(input_length <= sizeof(input));
		for (unsigned i = 0; i < input_length; i++) {
			unsigned value;
			assert(sscanf(text + i * 2, "%2x", &value) == 1);
			input[i] = value;
		}
		history_add("alpha");
		history_add("beta longer");
		sotshell_readline_init(fixture == 7 ? NULL : poll_byte, 54);
		char *buf = malloc(capacity ? capacity : 1);
		assert(buf);
		memset(buf, 0xcc, capacity ? capacity : 1);
		int rc = sotshell_readline(buf, capacity);
		printf("\n@LINE rc=%d consumed=%u yields=%u text=",
		    rc,
		    consumed,
		    yields);
		if (rc >= 0) {
			assert((size_t)rc < capacity);
			assert(buf[rc] == 0);
			hex(buf);
		}
		puts("");
		char latest[128];
		history_reset();
		assert(history_prev(latest, sizeof(latest)) >= 0);
		printf("@HISTORY ");
		hex(latest);
		puts("");
		free(buf);
	}
	printf("@CALLS %u\n", calls);
	return 0;
}
