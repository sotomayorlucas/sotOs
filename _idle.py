import io
BS = chr(92); NL = BS + "n"

# ---------- proto.h ----------
p = "include/orch/proto.h"
s = io.open(p, encoding="utf-8", newline="").read()
a = "#define BADGE_PRINCIPAL_SOTCRON 0xA00E"
assert s.count(a) == 1
s = s.replace(a, a + '''

/* \u00a75e \u00b7 ROOT IS A PRINCIPAL TOO, and it has to be, for a reason that is not
 * symmetry. orch's dispatcher told "no message" from "a message" by reading the
 * LABEL, and seL4 does not clear the label on an empty seL4_NBRecv: the kernel's
 * doNBRecvFailedTransfer sets ONLY the badge register to 0 and leaves the
 * message-info register stale (kernel/src/kernel/thread.c:300). The loop
 * survived on an accident -- seL4_Reply overwrites that register, and most
 * replies carry label 0. A handler that replies with a non-zero label (the
 * refusal below does, and so does every `if (!bootstrapped)` guard) leaves a
 * stale non-zero label behind, and the next empty NBRecv re-dispatches that op
 * with stale message registers.
 *
 * The badge IS cleared by the kernel, so it is the sound half -- but only once
 * no legitimate sender uses badge 0. Root minting itself a badged copy is what
 * makes badge 0 mean "nothing arrived" and nothing else. */
#define BADGE_PRINCIPAL_ROOT    0xA00F''')
io.open(p, "w", encoding="utf-8", newline="").write(s)

# ---------- root: a badged copy for its OWN calls ----------
p = "src/root/main.c"
s = io.open(p, encoding="utf-8", newline="").read()
old = """    } else {
        printf("[root] orchestrator EP=%lu\n", (unsigned long)orch_ep);
    }"""
new = """    } else {
        printf("[root] orchestrator EP=%lu\n", (unsigned long)orch_ep);
    }

    /* \u00a75e \u00b7 root calls orch on a BADGED copy, and mints from the original.
     *
     * Two reasons, and the second is the load-bearing one. Root was the last
     * holder whose messages arrived with badge 0, which made badge 0 mean two
     * different things at the receiver -- "root is asking" and "nothing arrived"
     * -- and orch's idle detector had to fall back on the message LABEL, which
     * seL4 does not clear on an empty NBRecv. With root badged, badge 0 means
     * exactly one thing.
     *
     * The mint has to go the other way round: seL4 refuses to re-badge an
     * endpoint cap that already carries a badge, so orch_ep must stay the
     * unbadged original for the mints into anomaly/synth/procd/sotinit/sotcron
     * below, and root's own calls go through the copy. */
    seL4_CPtr orch_ep_root = orch_ep;
    if (orch_ep != 0) {
        cspacepath_t src, dst;
        vka_cspace_make_path(&env.vka, orch_ep, &src);
        if (vka_cspace_alloc_path(&env.vka, &dst) == 0 &&
            vka_cnode_mint(&dst, &src, seL4_AllRights,
                           BADGE_PRINCIPAL_ROOT) == 0) {
            orch_ep_root = dst.capPtr;
            printf("[root] orch EP badged for root's own calls \u00b7 slot=%lu badge=0x%x\n",
                   (unsigned long)orch_ep_root, BADGE_PRINCIPAL_ROOT);
        } else {
            printf("[root] orch EP badge mint FAILED \u00b7 root's calls stay unbadged \u00b7 "
                   "orch cannot tell them from an empty NBRecv\n");
        }
    }"""
assert s.count(old) == 1, ("orchep", s.count(old))
s = s.replace(old, new.replace("\u00b7", "\u00b7"))
n = s.count("seL4_Call(orch_ep,")
assert n == 15, n
s = s.replace("seL4_Call(orch_ep,", "seL4_Call(orch_ep_root,")
io.open(p, "w", encoding="utf-8", newline="").write(s)
print("ok root, call sites:", n)
