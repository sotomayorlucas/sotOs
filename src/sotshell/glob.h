/*
 * Wildcard expansion against one sotFS directory via ORCH_OP_SOTFS_LS.
 * Supports '*' and '?' only; no character classes or recursive directories.
 *
 * Bounded: MAX_GLOB_EXPANSIONS expansions per call.  Result paths
 * are written into a caller-supplied buffer (no malloc).
 */
#ifndef SOTSHELL_GLOB_H
#define SOTSHELL_GLOB_H

#include <stddef.h>
#include <sotapi/sotapi.h>

#define MAX_GLOB_EXPANSIONS 32
#define MAX_GLOB_PATH_LEN 128

struct glob_result {
	int n_matches;
	/* Caller-allocated output buffer is filled with up to n_matches
     * NUL-terminated path strings.  out_paths[i] points into out_buf. */
	char *out_paths[MAX_GLOB_EXPANSIONS];
};

/*
 * glob_expand — expand a pattern containing * or ?
 *
 * pattern    : input (e.g. "/tmp/canary-*.txt" or "*.log")
 * orch_ep    : orchestrator endpoint cap for VFS LS IPC
 * result     : output structure populated by callee
 * buf, bufsz : storage for matched paths (NUL-terminated, packed)
 *
 * All arguments are borrowed. Pattern must be NUL-terminated; result paths
 * point into buf until the caller changes it. Returns 1..MAX_GLOB_EXPANSIONS
 * on success, -1 on invalid arguments or insufficient space for a literal.
 * Without wildcards, or without a path that fits, returns the original pattern
 * as one result. A full buffer can retain a partial list in directory order.
 *
 * Only the last component is matched. Patterns without '/' scan /tmp,
 * independently of the operator cwd. The current IPC reply limits listings
 * to 16 entries; no pagination or sorting is performed. The endpoint must be
 * available for wildcard queries; the parser skips glob when its endpoint is 0.
 */
int glob_expand(const char *pattern,
    sot_cap_t orch_ep,
    struct glob_result *result,
    char *buf,
    size_t bufsz);

/*
 * glob_match — pure helper: does `name` match shell wildcard `pattern`?
 * Borrowed NUL-terminated strings; NULL returns 0. Returns 1 on match, 0
 * otherwise. No I/O or allocation; constant stack space, no recursion.
 */
int glob_match(const char *pattern, const char *name);

#endif /* SOTSHELL_GLOB_H */
