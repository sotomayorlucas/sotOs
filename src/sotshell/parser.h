/* Bounded operator-line representation. Parsing describes syntax; execute.c
 * decides which operations are supported. Result strings live in token_pool;
 * parsing also uses temporary stack storage and does not allocate on the heap. */
#ifndef SOTSHELL_PARSER_H
#define SOTSHELL_PARSER_H

#include <stddef.h>
#include <sotapi/sotapi.h>

#define MAX_PIPELINE_COMMANDS 4
#define MAX_ARGV 16
#define MAX_TOKEN_LEN 128
#define MAX_LINE_LEN 512

struct cmd {
	int argc;
	char *argv[MAX_ARGV]; /* points into pipeline.token_pool */
	const char *stdin_path; /* NULL if no redir */
	const char *stdout_path; /* NULL if no redir */
	int stdout_append; /* 1 for >>, 0 for > */
};

struct parsed_pipeline {
	int n_cmds;
	struct cmd cmds[MAX_PIPELINE_COMMANDS];
	int has_pipes_or_redir; /* 1 if pipeline non-trivial */
	int has_glob_or_quote; /* 1 if any glob/quote was processed */

	/* Internal storage: tokens packed into pool, argv[] points into it. */
	char token_pool[MAX_LINE_LEN * 4]; /* room for glob expansions */
	size_t token_pool_used;

	/* First command's argv joined with spaces, without quoting/escaping.
     * Stops before a word that does not fit; may leave a trailing space. */
	char expanded_line[MAX_LINE_LEN];
};

/* Borrow the glob endpoint at startup; zero leaves wildcard tokens literal.
 * Initialization and parsing are serialized by the operator console. */
void sotshell_parser_init(sot_cap_t orch_ep);

/*
 * Parse a borrowed NUL-terminated input. Returns 0 on success, -1 on invalid
 * arguments or exhausted syntax/storage limits. On error out may be partial;
 * do not execute it. On success an empty input has n_cmds == 0. Do not copy
 * out by value and expect its interior pointers to follow the copy.
 *
 * Tokenization rules:
 *  - Single/double quotes concatenate runs into a word and are removed.
 *    Empty quoted words disappear; unmatched quotes consume to end of input.
 *  - No variable expansion, no escape sequences.
 *  - Operators recognised: |, >, <, >>, 2> (2> is consumed but stderr is
 *    treated identically to stdout). Empty pipeline commands are accepted.
 *  - With an endpoint, * and ? expand even when originally quoted.
 *  - Long words split at MAX_TOKEN_LEN - 1. Expansion can retain a partial
 *    match list at token/pool limits. These are existing compatibility rules.
 */
int sotshell_parse(const char *line, struct parsed_pipeline *out);

#endif /* SOTSHELL_PARSER_H */
