/* Program bytes for native launches, sotBoxes, and operator installation. */
#ifndef ORCH_PROGRAM_IMAGE_H
#define ORCH_PROGRAM_IMAGE_H

/* Resolve an absolute sotFS path or a bare archive name. Bare names search
 * writable binstore, read-only binstore, then CPIO. Returns 0 on success,
 * -1 on failure; all three non-NULL output arguments are unchanged on failure.
 * This retrieves bytes; ELF validation belongs to the consuming loader.
 *
 * Ownership stays with the provider. CPIO bytes live for the process lifetime.
 * The private 2 MiB buffer may be overwritten by the next load/install attempt,
 * including one that fails. Larger images borrow orch_spawn_stage(), also used
 * by execve and the dynamic interpreter. Consume those bytes before any other
 * staging user writes to them; do not free, retain, or queue this borrow.
 * Source labels are immutable process-lifetime strings.
 */
int orch_program_load(const char *name,
    const void **out_bytes,
    unsigned long *out_size,
    const char **out_source);

/* Copy an absolute sotFS path or read-only binstore name to the writable store.
 * Names intentionally do not resolve through writable binstore or CPIO.
 * Arguments must be non-NULL. Returns the write status, or -1 if nothing could
 * be read; out_bytes records the read result even when installation fails.
 * Preserves positive short reads and the 2 MiB sotFS prefix limit. No ELF
 * validation or atomic replacement guarantee is added by this helper.
 */
int orch_program_install(
    const char *source, const char *destination, long *out_bytes);

#endif
