/*
 * sotOs · lucas-orchestrator process · IPC dispatch loop.
 *
 * argv[0] = elf name ("sotOs-lucas-orch")
 * argv[1] = badged-EP cap (set by sotos_spawn_child via
 *           sel4utils_mint_cap_to_process) · this is the EP we listen on
 *           for orchestrator API calls from root (and later from sotBoxes
 *           if we add IPC capabilities to them).
 *
 * T2 scaffolds the loop with BOOTSTRAP / SPAWN / SHUTDOWN handlers.
 * T3 will populate the BOOTSTRAP payload with real cap delegation
 * info; T6 wires SPAWN to call into the sotOs-lucas library.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <orch/proto.h>
#include <cpio/cpio.h>

extern int orch_bootstrap_init(const orch_bootstrap_info_t *bs);
extern int sotbox_init(const void *elf_bytes, unsigned long elf_size,
                        const char *const argv[]);
extern void orch_fault_loop(seL4_CPtr shared_ep);
extern seL4_CPtr orch_get_fault_ep(void);
extern void sotbox_reset_primary(void);   /* reset after fault_loop returns */

extern char _cpio_archive[];
extern char _cpio_archive_end[];

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("[orch] FATAL · expected argv[1]=listen_ep · got argc=%d\n", argc);
        return 1;
    }
    seL4_CPtr listen_ep = (seL4_CPtr)atol(argv[1]);
    if (listen_ep == 0) {
        printf("[orch] FATAL · invalid listen EP slot '%s'\n", argv[1]);
        return 1;
    }
    printf("[orch] alive · listening on EP slot=%lu\n", (unsigned long)listen_ep);

    bool bootstrapped = false;

    while (1) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);
        seL4_Word op  = seL4_MessageInfo_get_label(info);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        switch (op) {
            case ORCH_OP_BOOTSTRAP: {
                orch_bootstrap_info_t bs;
                memset(&bs, 0, sizeof(bs));
                size_t nwords = sizeof(bs) / sizeof(seL4_Word);
                if (len > nwords) len = nwords;
                seL4_Word *dst = (seL4_Word *)&bs;
                for (size_t i = 0; i < len; ++i) {
                    dst[i] = seL4_GetMR(i);
                }
                printf("[orch] BOOTSTRAP · %u untypeds (first slot=%lu)\n",
                       bs.untyped_count, (unsigned long)bs.cnode_slot_first);
                /* Dump the first few for sanity. */
                uint32_t dump = bs.untyped_count < 5 ? bs.untyped_count : 5;
                for (uint32_t i = 0; i < dump; ++i) {
                    printf("[orch]   ut[%u]: size=%lu paddr=0x%lx is_dev=%lu\n",
                           i,
                           (unsigned long)bs.ut_size_bits[i],
                           (unsigned long)bs.ut_paddr[i],
                           (unsigned long)bs.ut_is_device[i]);
                }
                int rc = orch_bootstrap_init(&bs);
                if (rc != 0) {
                    printf("[orch] orch_bootstrap_init failed (rc=%d)\n", rc);
                } else {
                    bootstrapped = true;
                }
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                break;
            }
            case ORCH_OP_SPAWN: {
                if (!bootstrapped) {
                    printf("[orch] SPAWN before BOOTSTRAP · NAK\n");
                    seL4_Reply(seL4_MessageInfo_new(1, 0, 0, 0));
                    break;
                }
                /* L3b-T6: MR(0..N) carry an orch_spawn_msg_t struct with
                 * binname + argc + packed argv pool. */
                orch_spawn_msg_t msg;
                memset(&msg, 0, sizeof(msg));
                {
                    size_t nwords = sizeof(msg) / sizeof(seL4_Word);
                    if (len > nwords) len = nwords;
                    seL4_Word *dst = (seL4_Word *)&msg;
                    for (size_t i = 0; i < len; ++i) dst[i] = seL4_GetMR(i);
                }
                msg.binname[ORCH_SPAWN_BINNAME_BYTES - 1] = '\0';

                /* Unpack argv from pool: each string is null-terminated,
                 * stored sequentially.  We support up to 16 argv entries. */
                const char *spawn_argv[16];
                {
                    size_t off = 0;
                    int n = 0;
                    while (n < (int)msg.argc && n < 15) {
                        spawn_argv[n] = msg.argv_pool + off;
                        size_t slen = 0;
                        while (off + slen < ORCH_SPAWN_ARGV_BYTES &&
                               msg.argv_pool[off + slen] != '\0') {
                            ++slen;
                        }
                        off += slen + 1;
                        if (off > ORCH_SPAWN_ARGV_BYTES) break;
                        ++n;
                    }
                    spawn_argv[n] = NULL;
                    /* If no argv was sent (old-style short message), fall back
                     * to just the binname. */
                    if (n == 0) {
                        spawn_argv[0] = msg.binname;
                        spawn_argv[1] = NULL;
                    }
                }

                unsigned long cpio_size =
                    (unsigned long)(_cpio_archive_end - _cpio_archive);
                unsigned long elf_size = 0;
                const void *elf_bytes = cpio_get_file(_cpio_archive, cpio_size,
                                                       msg.binname, &elf_size);
                if (!elf_bytes) {
                    printf("[orch] SPAWN '%s' not found in CPIO\n", msg.binname);
                    seL4_Reply(seL4_MessageInfo_new(2, 0, 0, 0));
                    break;
                }
                printf("[orch] SPAWN '%s' · %lu bytes · argc=%u argv[0]=%s\n",
                       msg.binname, elf_size, msg.argc,
                       spawn_argv[0] ? spawn_argv[0] : "(null)");

                int rc = sotbox_init(elf_bytes, elf_size, spawn_argv);
                printf("[orch] SPAWN '%s' sotbox_init rc=%d\n", msg.binname, rc);

                /* Reply to root BEFORE entering the fault loop (root is
                 * blocked on IPC waiting for our reply; we must reply before
                 * we block in orch_fault_loop). */
                seL4_Reply(seL4_MessageInfo_new(rc != 0 ? 1 : 0, 0, 0, 0));

                if (rc == 0) {
                    /* Enter the shared fault EP loop for all sotBoxes. */
                    printf("[orch] sotbox_init done · entering shared fault loop\n");
                    orch_fault_loop(orch_get_fault_ep());
                    printf("[orch] orch_fault_loop returned · all sotBoxes done\n");
                    /* Reset primary state so the next ORCH_OP_SPAWN works. */
                    sotbox_reset_primary();
                }
                break;
            }
            case ORCH_OP_SHUTDOWN: {
                printf("[orch] SHUTDOWN received · halting\n");
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                return 0;
            }
            default: {
                printf("[orch] unknown op=%lu · NAK\n", (unsigned long)op);
                seL4_Reply(seL4_MessageInfo_new(1, 0, 0, 0));
                break;
            }
        }
    }
}
