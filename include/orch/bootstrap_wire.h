/* sotOs · the BOOTSTRAP wire format.
 *
 * Split out of <orch/proto.h> because it needs seL4_MsgMaxLength and proto.h is
 * included by translation units with no seL4 headers. The struct's history and
 * what its silent truncation cost are documented over ORCH_OP_BOOTSTRAP_TAIL
 * there; this file is only the arithmetic and the guard.
 *
 * The guard is the point. A struct that outgrows one message does not fail --
 * the kernel delivers the first seL4_MsgMaxLength words and the sender's extra
 * seL4_SetMR calls land in the IPC buffer's own tail. The next field appended
 * past the limit must be a build error, not three zeros. */
#ifndef SOTOS_ORCH_BOOTSTRAP_WIRE_H
#define SOTOS_ORCH_BOOTSTRAP_WIRE_H

#include <sel4/sel4.h>
#include <orch/proto.h>

#define ORCH_BS_WORDS      (sizeof(orch_bootstrap_info_t) / sizeof(seL4_Word))
#define ORCH_BS_HEAD_WORDS ((size_t)seL4_MsgMaxLength)
#define ORCH_BS_TAIL_WORDS (ORCH_BS_WORDS > ORCH_BS_HEAD_WORDS                             ? ORCH_BS_WORDS - ORCH_BS_HEAD_WORDS : (size_t)0)

_Static_assert(ORCH_BS_TAIL_WORDS + 1 <= (size_t)seL4_MsgMaxLength,
               "orch_bootstrap_info_t overflows TWO messages · add a third chunk");

#endif /* SOTOS_ORCH_BOOTSTRAP_WIRE_H */
