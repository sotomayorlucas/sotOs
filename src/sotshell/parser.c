/* Bounded operator-line parser. Tokens live in the caller's pipeline.
 * Syntax recognition is separate from the executor's supported operations. */
#include "parser.h"
#include "glob.h"
#include <string.h>
#include <stdio.h>

/* Borrowed endpoint for directory queries during glob expansion. */
static sot_cap_t parser_orch_ep;

void
sotshell_parser_init(sot_cap_t orch_ep)
{
	parser_orch_ep = orch_ep;
}

/* Token kinds */
enum tok_kind {
	TK_WORD = 0,
	TK_PIPE, /* | */
	TK_REDIR_IN, /* < */
	TK_REDIR_OUT, /* > */
	TK_APPEND, /* >> */
	TK_REDIR_ERR, /* 2> shares the stdout destination. */
};

#define MAX_TOKENS 64

struct token {
	enum tok_kind kind;
	char *text; /* for TK_WORD only · points into token_pool */
};

/* Copy a token into caller-owned storage; NULL means the pool is full. */
static char *
pool_strdup(struct parsed_pipeline *p, const char *s, size_t n)
{
	if (p->token_pool_used + n + 1 > sizeof(p->token_pool))
		return NULL;
	char *dst = p->token_pool + p->token_pool_used;
	memcpy(dst, s, n);
	dst[n] = '\0';
	p->token_pool_used += n + 1;
	return dst;
}

/* Operators are recognized before words, including 2> inside a word. */
static size_t
scan_operator(const char *text, enum tok_kind *kind)
{
	switch (*text) {
	case '|':
		*kind = TK_PIPE;
		return 1;
	case '<':
		*kind = TK_REDIR_IN;
		return 1;
	case '>':
		*kind = text[1] == '>' ? TK_APPEND : TK_REDIR_OUT;
		return text[1] == '>' ? 2 : 1;
	case '2':
		if (text[1] == '>') {
			*kind = TK_REDIR_ERR;
			return 2;
		}
		break;
	}
	return 0;
}

/* A successful glob consumes the word even when token/pool space runs out.
 * Preserve that partial-expansion rule; literal insertion instead reports an
 * error when the pool is full. Quotes have already been removed here. */
static int
append_glob(const char *word,
    struct parsed_pipeline *pipeline,
    struct token *tokens,
    int *count,
    int capacity)
{
	if (!parser_orch_ep || !strpbrk(word, "*?"))
		return 0;
	pipeline->has_glob_or_quote = 1;
	struct glob_result result;
	char scratch[MAX_GLOB_EXPANSIONS * MAX_GLOB_PATH_LEN];
	if (glob_expand(
		word, parser_orch_ep, &result, scratch, sizeof(scratch)) <= 0)
		return 0;
	for (int i = 0; i < result.n_matches && *count < capacity; i++) {
		char *text = pool_strdup(
		    pipeline, result.out_paths[i], strlen(result.out_paths[i]));
		if (!text)
			break;
		tokens[*count].kind = TK_WORD;
		tokens[*count].text = text;
		(*count)++;
	}
	return 1;
}

/* Quotes concatenate runs; unmatched quotes consume to end of input.
 * Returns the number of tokens, or -1 for a token/pool limit. */
static int
tokenize(const char *line,
    struct parsed_pipeline *pipeline,
    struct token *toks,
    int max_toks,
    int *had_quote_out)
{
	int n = 0;
	int had_quote = 0;
	const char *p = line;
	char buf[MAX_TOKEN_LEN];

	while (*p) {
		/* Skip whitespace. */
		while (*p == ' ' || *p == '\t')
			p++;
		if (!*p)
			break;

		if (n >= max_toks)
			return -1;

		enum tok_kind kind;
		size_t width = scan_operator(p, &kind);
		if (width) {
			toks[n].kind = kind;
			toks[n].text = NULL;
			n++;
			p += width;
			continue;
		}

		/* Word token · accumulate until unquoted whitespace or operator. */
		size_t bp = 0;
		while (*p && bp < sizeof(buf) - 1) {
			char c = *p;
			if (c == ' ' || c == '\t')
				break;
			if (scan_operator(p, &kind))
				break;

			if (c == '\'' || c == '"') {
				/* Quoted run: consume until matching quote. */
				char q = c;
				had_quote = 1;
				p++; /* skip opening quote */
				while (*p && *p != q && bp < sizeof(buf) - 1) {
					buf[bp++] = *p++;
				}
				if (*p == q)
					p++; /* skip closing quote */
				continue;
			}

			buf[bp++] = c;
			p++;
		}
		buf[bp] = '\0';

		if (bp == 0)
			continue; /* Empty quoted words are discarded. */

		if (append_glob(buf, pipeline, toks, &n, max_toks))
			continue;

		char *t = pool_strdup(pipeline, buf, bp);
		if (!t)
			return -1;
		toks[n].kind = TK_WORD;
		toks[n].text = t;
		n++;
	}

	if (had_quote_out)
		*had_quote_out = had_quote;
	return n;
}

/* assemble_cmds — walk tokens, populate pipeline->cmds[]. */
/* Returns 0 on success, -1 on error. */
static int
assemble_cmds(struct token *toks, int n_toks, struct parsed_pipeline *pipeline)
{
	pipeline->n_cmds = 1;
	pipeline->cmds[0].argc = 0;
	pipeline->cmds[0].stdin_path = NULL;
	pipeline->cmds[0].stdout_path = NULL;
	pipeline->cmds[0].stdout_append = 0;

	int ci = 0;
	int i = 0;
	while (i < n_toks) {
		struct token *t = &toks[i];
		switch (t->kind) {
		case TK_WORD:
			if (pipeline->cmds[ci].argc >= MAX_ARGV - 1)
				return -1;
			pipeline->cmds[ci].argv[pipeline->cmds[ci].argc++] =
			    t->text;
			pipeline->cmds[ci].argv[pipeline->cmds[ci].argc] = NULL;
			i++;
			break;
		case TK_PIPE:
			pipeline->has_pipes_or_redir = 1;
			if (ci + 1 >= MAX_PIPELINE_COMMANDS)
				return -1;
			ci++;
			pipeline->cmds[ci].argc = 0;
			pipeline->cmds[ci].stdin_path = NULL;
			pipeline->cmds[ci].stdout_path = NULL;
			pipeline->cmds[ci].stdout_append = 0;
			pipeline->n_cmds = ci + 1;
			i++;
			break;
		case TK_REDIR_IN:
		case TK_REDIR_OUT:
		case TK_REDIR_ERR:
		case TK_APPEND:
			pipeline->has_pipes_or_redir = 1;
			if (i + 1 >= n_toks || toks[i + 1].kind != TK_WORD)
				return -1;
			if (t->kind == TK_REDIR_IN) {
				pipeline->cmds[ci].stdin_path =
				    toks[i + 1].text;
			} else {
				pipeline->cmds[ci].stdout_path =
				    toks[i + 1].text;
				pipeline->cmds[ci].stdout_append =
				    t->kind == TK_APPEND;
			}
			i += 2;
			break;
		}
	}
	return 0;
}

/* rebuild_expanded_line — concat all argv tokens of cmd[0] with */
/* single spaces.  Used to fall through to legacy dispatch when the */
/* pipeline is just one command with no pipes/redir. */
static void
rebuild_expanded_line(struct parsed_pipeline *p)
{
	size_t pos = 0;
	for (int i = 0; i < p->cmds[0].argc; ++i) {
		const char *w = p->cmds[0].argv[i];
		size_t wlen = strlen(w);
		if (i > 0) {
			if (pos + 1 >= sizeof(p->expanded_line))
				break;
			p->expanded_line[pos++] = ' ';
		}
		if (pos + wlen >= sizeof(p->expanded_line))
			break;
		memcpy(p->expanded_line + pos, w, wlen);
		pos += wlen;
	}
	if (pos >= sizeof(p->expanded_line))
		pos = sizeof(p->expanded_line) - 1;
	p->expanded_line[pos] = '\0';
}

/* dbg_log_tokens — emit [parser] line with token summary */
static void
dbg_log_tokens(struct token *toks, int n_toks, struct parsed_pipeline *p)
{
	printf("[parser] tokens=[");
	for (int i = 0; i < n_toks; ++i) {
		if (i)
			printf(",");
		switch (toks[i].kind) {
		case TK_WORD:
			printf("%s", toks[i].text);
			break;
		case TK_PIPE:
			printf("|");
			break;
		case TK_REDIR_IN:
			printf("<");
			break;
		case TK_REDIR_OUT:
			printf(">");
			break;
		case TK_APPEND:
			printf(">>");
			break;
		case TK_REDIR_ERR:
			printf("2>");
			break;
		}
	}
	printf("] n_cmds=%d", p->n_cmds);
	if (p->cmds[0].stdout_path) {
		printf(" redir_out=%s", p->cmds[0].stdout_path);
	}
	if (p->cmds[0].stdin_path) {
		printf(" redir_in=%s", p->cmds[0].stdin_path);
	}
	printf("\n");
}

/* sotshell_parse — public API */
int
sotshell_parse(const char *line, struct parsed_pipeline *out)
{
	if (!line || !out)
		return -1;
	memset(out, 0, sizeof(*out));

	struct token toks[MAX_TOKENS];
	int had_quote = 0;
	int n = tokenize(line, out, toks, MAX_TOKENS, &had_quote);
	if (n < 0)
		return -1;
	if (n == 0) {
		out->n_cmds = 0;
		out->expanded_line[0] = '\0';
		return 0;
	}
	if (had_quote)
		out->has_glob_or_quote = 1;

	if (assemble_cmds(toks, n, out) < 0)
		return -1;

	/* Keep diagnostics for operators and expanded/quoted input. */
	if (out->has_pipes_or_redir || out->has_glob_or_quote) {
		dbg_log_tokens(toks, n, out);
	}

	rebuild_expanded_line(out);
	return 0;
}
