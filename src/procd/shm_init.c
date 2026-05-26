/* sotOs · procd · SHM region initialization.
 *
 * PR 3: the 1 MiB region is a static .bss buffer.  Visible only to procd
 *       itself · sufficient for header dump + slot allocator unit tests.
 * PR 4: promotes to a frame-backed mapping shared RO with subscribers
 *       (orch / sentinel / lucas / sotfs / sotnet / phantom).
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md §5.2 / §5.5.
 */
#include <stdint.h>
#include <procd/proc.h>
#include <procd/shm.h>

static uint8_t g_shm_buf[PROCD_SHM_BYTES] __attribute__((aligned(4096)));

extern void procd_table_init(void *shm_base);

void *procd_shm_init(void) {
    procd_table_init(g_shm_buf);
    return g_shm_buf;
}
