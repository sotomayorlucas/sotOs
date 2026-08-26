/* sotOs · the compositor's cap-transfer contract (§5f).
 *
 * WHY THIS EXISTS. orch holds the compositor's PML4 with seL4_AllRights, which
 * is the power to map anything anywhere in its address space. seL4 x86 offers no
 * narrower form -- X86PageMap takes the vspace ROOT -- so the only fix is to
 * change WHO maps: orch sends a frame CAP over the endpoint it already holds and
 * the compositor maps it into its own vspace. Authority then travels as a
 * specific object instead of a key to the whole address space.
 *
 * HOW A CONTROL MESSAGE IS TOLD APART FROM CLIENT TRAFFIC, and why it is not a
 * badge. The same endpoint carries forwarded Wayland wire frames, whose words
 * come from an untrusted guest. A guest that could make its wire frame look like
 * a control message would be handing itself a mapping. The discriminator is the
 * EXTRA-CAP COUNT, which the kernel sets from the sender's MessageInfo and which
 * no payload can forge: orch's wire forward (lucas_wayland_forward_ex) always
 * builds extraCaps=0, and a control message always carries exactly one cap. A
 * badge would have been weaker here, not stronger -- orch is the only sender, so
 * a badge could only separate orch's own message classes, and §5e's rule is that
 * a badge names a principal.
 *
 * THE SLOT MAP IS STATIC ON PURPOSE. A bump cursor over received caps would be a
 * slot-exhaustion vector a hostile client can drive: pools are created and
 * destroyed on its request, and nothing returns the slots. Each pool id owns a
 * fixed, disjoint window instead, so a pool's frames land in the same slots every
 * time and teardown is implicit -- reusing pool id 2 reuses exactly pool 2's
 * slots. Nothing to leak and nothing to run out of.
 */
#ifndef SOTOS_ORCH_WL_CTL_H
#define SOTOS_ORCH_WL_CTL_H

/* One cap per message · MR0 is the op. */
#define WL_CTL_POOL_FRAME   1   /* MR1=pool_id MR2=index MR3=nframes · cap: RO frame */
#define WL_CTL_SCANOUT      2   /* MR1=index MR2=npages · cap: RW framebuffer page  */

/* Compositor address space. The pool base and 4 MiB stride are the ones orch
 * already used when IT did the mapping, so nothing downstream of the mapping
 * changes -- the compositor blits from the same vaddrs as before. */
#define WL_POOL_VA_BASE     0x60000000UL
#define WL_POOL_VA_STRIDE   0x00400000UL          /* 1024 pages · = ORCH_SHM_MAX_FRAMES */
#define WL_SCANOUT_VA       0x71000000UL
#define WL_POOL_VA(id)      (WL_POOL_VA_BASE + (uintptr_t)(id) * WL_POOL_VA_STRIDE)

/* Compositor CSpace. 13 bits = 8192 slots, set by root when it configures the
 * process. Sized so a pool window is the FULL ORCH_SHM_MAX_FRAMES: at 12 bits
 * the windows would have to be 512 and a pool above 2 MiB would arrive half
 * mapped, which is the kind of partial state that reads as working. */
#define WL_CNODE_BITS       13
#define WL_MAX_POOLS        4                     /* = ORCH_SHM_MAX_POOLS */
#define WL_POOL_SLOTS       1024                  /* = ORCH_SHM_MAX_FRAMES */
#define WL_RECV_SLOT        11                    /* landing slot · last of root's */
#define WL_BUMP_SLOT_FIRST  12                    /* paging structures the compositor retypes */
#define WL_BUMP_SLOT_END    1024
#define WL_POOL_SLOT_BASE   1024
#define WL_POOL_SLOT(id, i) (WL_POOL_SLOT_BASE + (id) * WL_POOL_SLOTS + (i))
#define WL_SCANOUT_SLOT_BASE (WL_POOL_SLOT_BASE + WL_MAX_POOLS * WL_POOL_SLOTS)  /* 5120 */
#define WL_SCANOUT_SLOTS    1024                  /* 4 MiB · 1280x800x4 is 1000 pages */

#endif /* SOTOS_ORCH_WL_CTL_H */
