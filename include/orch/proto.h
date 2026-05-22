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

#define ORCH_OP_BOOTSTRAP     1
#define ORCH_OP_SPAWN         2
#define ORCH_OP_SHUTDOWN      3
#define ORCH_OP_QUERY_STATUS  4
/* L4-T3: spawn a native (non-Linux) seL4 process from orch's CPIO.
 * Payload: orch_spawn_msg_t (same struct as SPAWN · only binname used).
 * Orch mints its listen EP into the child's CSpace (child reads it via
 * argv[1] per the sotos_spawn_child convention). */
#define ORCH_OP_SPAWN_NATIVE  5

#define ORCH_STATUS_MAX_ENTRIES 8

typedef struct orch_status_entry {
    int     slot_index;       /* -1 = unused slot · -2 = zombie marker */
    int     fake_pid;
    int     exit_code;
    int     state;            /* sotbox_state_t value */
    int     tier;             /* 0 / 1 / 2 (per spec) · L4 always 0 */
    char    name[28];         /* program name (binname or empty) */
} orch_status_entry_t;        /* 5*4 + 28 = 48 bytes */

typedef struct orch_status_reply {
    uint32_t entry_count;
    uint32_t pad0;
    orch_status_entry_t entries[ORCH_STATUS_MAX_ENTRIES];
} orch_status_reply_t;        /* 8 + 8*48 = 392 bytes = 49 words */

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
 *   profile (uint32_t) — lucas_profile_t: 0=ALPINE (default) 1=UBUNTU
 *   argv_pool[384]     — sequential null-terminated argv strings
 *
 * Total = 64 + 8 + 384 = 456 bytes = 57 seL4 words (fits in 120 MR limit).
 * profile reuses the former pad0 slot so the struct size is unchanged.
 */
#define ORCH_SPAWN_BINNAME_BYTES  64
#define ORCH_SPAWN_ARGV_BYTES     384   /* 48 words · room for several argv strings */

typedef struct orch_spawn_msg {
    char     binname[ORCH_SPAWN_BINNAME_BYTES];
    uint32_t argc;
    uint32_t profile;  /* lucas_profile_t · 0=ALPINE 1=UBUNTU */
    char     argv_pool[ORCH_SPAWN_ARGV_BYTES];  /* sequential null-terminated strings */
} orch_spawn_msg_t;  /* total = 64 + 8 + 384 = 456 bytes = 57 words (unchanged) */

#endif
