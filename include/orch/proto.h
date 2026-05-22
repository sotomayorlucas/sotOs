/* sotOs · lucas-orchestrator IPC protocol.
 *
 * Root sends BOOTSTRAP once at startup with cap-delegation info.
 * Root (until L4 · later: sotShell or clients) sends SPAWN to create
 * a sotBox from an ELF.  sotBoxes send themselves FORK / EXECVE /
 * WAIT4 via their fault EP and the orchestrator handles them in the
 * fault loop (in-band; see fault_loop.c).
 *
 * This header carries the OUT-OF-BAND orchestrator API.
 */

#ifndef SOTOS_ORCH_PROTO_H
#define SOTOS_ORCH_PROTO_H

#include <stdint.h>

#define ORCH_OP_BOOTSTRAP    1
#define ORCH_OP_SPAWN        2
#define ORCH_OP_SHUTDOWN     3

#define ORCH_MAX_DELEGATED_UNTYPEDS  32

/* Sent by root in MR(0..N) as the payload of an ORCH_OP_BOOTSTRAP message.
 * T3 populates the fields with real untyped descriptors from root's
 * bootinfo. */
typedef struct orch_bootstrap_info {
    uint32_t  untyped_count;
    uint32_t  pad0;
    uint64_t  cnode_slot_first;
    uint64_t  ut_size_bits[ORCH_MAX_DELEGATED_UNTYPEDS];
    uint64_t  ut_paddr    [ORCH_MAX_DELEGATED_UNTYPEDS];
    uint64_t  ut_is_device[ORCH_MAX_DELEGATED_UNTYPEDS];
} orch_bootstrap_info_t;

/* L3b-T6: ORCH_OP_SPAWN payload carrying binary name + argv.
 *
 * Layout:
 *   binname[64]        — null-padded CPIO filename of the ELF to spawn
 *   argc (uint32_t)    — number of argv strings (not including NULL terminator)
 *   pad0 (uint32_t)    — padding for alignment
 *   argv_pool[384]     — sequential null-terminated argv strings
 *
 * Total = 64 + 8 + 384 = 456 bytes = 57 seL4 words (fits in 120 MR limit).
 */
#define ORCH_SPAWN_BINNAME_BYTES  64
#define ORCH_SPAWN_ARGV_BYTES     384   /* 48 words · room for several argv strings */

typedef struct orch_spawn_msg {
    char     binname[ORCH_SPAWN_BINNAME_BYTES];
    uint32_t argc;
    uint32_t pad0;
    char     argv_pool[ORCH_SPAWN_ARGV_BYTES];  /* sequential null-terminated strings */
} orch_spawn_msg_t;  /* total = 64 + 8 + 384 = 456 bytes = 57 words */

#endif
