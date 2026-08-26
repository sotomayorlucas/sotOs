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

/* Compositor CSpace. The DEFAULT 12 bits = 4096 slots, and that is a measured
 * constraint rather than a preference: raising it to 13 aborted root during the
 * NEXT process spawn with sel4utils' "VSPACE RECURSION ON MALLOC" guard. Root's
 * allocator sits on a cliff here -- the same one that starved sotOs-shell when
 * untypeds were taken from it for this process -- and 128 KiB more of CNode is
 * enough to go over it. Living inside 4096 slots is cheaper than moving root's
 * cliff, and the cost is bounded and stated below.
 *
 * The map is static and disjoint, so a hostile client cannot drive it: pool id N
 * always lands in pool N's slots. Nothing to leak, nothing to exhaust.
 *
 *   12 ..  255   bump      · paging structures the compositor retypes (~12 used)
 *  256 .. 1279   scanout   · 1024 pages = 4 MiB · 1280x800x4 is 1000 pages
 * 1280 .. 4095   pools     · 4 windows of 704 pages = 2.75 MiB each
 *
 * THE COST, stated because a partial mapping reads as working: orch allows a
 * pool of up to ORCH_SHM_MAX_FRAMES (4 MiB) and a window here holds 704 pages.
 * A pool above 2.75 MiB is REFUSED WHOLE, not mapped half -- the caller then
 * forwards create_pool raw and the compositor tracks it as unmappable, which is
 * a path that already existed. Measured, the largest pool a real client asked
 * for is 250 pages (gtk3-demo, 1000 KiB), so the headroom is ~2.8x. */
#define WL_CNODE_BITS       12
#define WL_MAX_POOLS        4                     /* = ORCH_SHM_MAX_POOLS */
#define WL_RECV_SLOT        11                    /* landing slot · last of root's */
#define WL_BUMP_SLOT_FIRST  12
#define WL_BUMP_SLOT_END    256
#define WL_SCANOUT_SLOT_BASE 256
#define WL_SCANOUT_SLOTS    1024
#define WL_POOL_SLOT_BASE   (WL_SCANOUT_SLOT_BASE + WL_SCANOUT_SLOTS)   /* 1280 */
#define WL_POOL_SLOTS       704
#define WL_POOL_SLOT(id, i) (WL_POOL_SLOT_BASE + (id) * WL_POOL_SLOTS + (i))

#endif /* SOTOS_ORCH_WL_CTL_H */
