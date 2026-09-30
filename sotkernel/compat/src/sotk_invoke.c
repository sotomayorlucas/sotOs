/*
 * sotk_invoke.c -- seL4 kernel-object invocations, decoded in user space.
 *
 * libsel4's generated stubs (seL4_CNode_Copy, seL4_TCB_Configure, seL4_X86_Page_Map, ...) marshal their arguments into MRs and
 * capabilities in the IPC buffer and `Call` the object's capability.  sotKernel answers such a Call on anything but an endpoint
 * with -ENOTEP (see syscalls_syscall.h); the runtime then lands here, reads the message exactly as seL4's kernel would, does
 * the equivalent with sotKernel's native SOT_SYS_OBJ operations, and writes the reply (label = error, MRs = results).
 *
 * Nothing here is authority: every native operation checks the capabilities the caller really holds.
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sel4/invocation.h>
#include <sotk/abi.h>

static void dbg3(const char *what, seL4_Word a, seL4_Word b, seL4_Word c)
{
    char buf[128];
    int n = 0;
    seL4_Word vals[3] = { a, b, c };

    while (*what && n < 60) {
        buf[n++] = *what++;
    }
    for (int v = 0; v < 3; v++) {
        buf[n++] = ' ';
        buf[n++] = '0';
        buf[n++] = 'x';
        for (int sh = 36; sh >= 0; sh -= 4) {
            buf[n++] = "0123456789abcdef"[(vals[v] >> sh) & 15];
        }
    }
    buf[n++] = '\n';
    register seL4_Word rax asm("rax") = 1;
    register seL4_Word rdi asm("rdi") = (seL4_Word)buf;
    register seL4_Word rsi asm("rsi") = (seL4_Word)n;

    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
}

#define K(op, a, b, c, d) ((long)sotk_obj4((op), (seL4_Word)(a), (seL4_Word)(b), (seL4_Word)(c), (seL4_Word)(d)))

static seL4_Word
err_of(long rc)
{
    if (rc >= 0) {
        return seL4_NoError;
    }
    switch (-rc) {
    case SOT_ENOMEM:
        return seL4_NotEnoughMemory;
    case SOT_EEXIST:
        return seL4_DeleteFirst;
    case SOT_EPERM:
    case SOT_EBUSY:
        return seL4_IllegalOperation;
    case SOT_EFAULT:
    case SOT_ENOENT:
        return seL4_InvalidArgument;
    default:
        return seL4_InvalidCapability;
    }
}

/* seL4 CapRights (bit 0 write, 1 read, 2 grant, 3 grant-reply) to sotKernel rights (R=1, W=2, X=4, GRANT=8).  Frames may
 * always be executable: seL4 controls that with a mapping attribute, not a right. */
static seL4_Word
rights_of(seL4_Word w)
{
    seL4_Word r = SOT_X;

    if (w & 1) {
        r |= SOT_W;
    }
    if (w & 2) {
        r |= SOT_R;
    }
    if (w & 4) {
        r |= SOT_GRANT;
    }
    return r;
}

/* seL4 priorities are 0..255 (sotOs uses up to 254); sotKernel has 1..20, order preserved. */
static seL4_Word
prio_of(seL4_Word p)
{
    return 1 + (p > 254 ? 254 : p) * 19 / 254;
}

static seL4_Word
result(seL4_Word err, seL4_Word len)
{
    return seL4_MessageInfo_new(err, 0, 0, len).words[0];
}

static seL4_Word
mr(unsigned i, seL4_Word m0, seL4_Word m1, seL4_Word m2)
{
    return i == 0 ? m0 : i == 1 ? m1 : i == 2 ? m2 : seL4_GetMR(i);  /* MR3 is the decoder's own m3 (see sotk_invoke) */
}

static seL4_Word
cnode_copy(seL4_Word dst_root, seL4_Word dst_idx, seL4_Word src_root, seL4_Word src_idx, seL4_Word rights, seL4_Word badge)
{
    struct sot_cnode_op co = { dst_root, dst_idx, src_root, src_idx, rights, badge };

    return err_of(K(SOT_OBJ_CNODE_COPY, &co, 0, 0, 0));
}

static seL4_Word
cnode_delete(seL4_Word root, seL4_Word idx)
{
    struct sot_cnode_op co = { root, idx, 0, 0, 0, 0 };

    return err_of(K(SOT_OBJ_CNODE_DELETE, &co, 0, 0, 0));
}

static seL4_Word
tcb_cfg(seL4_Word tcb, struct sot_tcb_cfg *cfg)
{
    return err_of(K(SOT_OBJ_TCB_CONFIGURE, tcb, cfg, 0, 0));
}

seL4_Word
sotk_invoke(seL4_Word dest, seL4_Word info, seL4_Word *pm0, seL4_Word *pm1, seL4_Word *pm2, seL4_Word *pm3)
{
    seL4_MessageInfo_t tag = { .words = { info } };
    seL4_Word label = seL4_MessageInfo_get_label(tag);
    seL4_Word m0 = *pm0, m1 = *pm1, m2 = *pm2, m3 = *pm3;
    seL4_Word cap0 = seL4_GetCap(0), cap1 = seL4_GetCap(1), cap2 = seL4_GetCap(2);
    seL4_Word err = seL4_IllegalOperation, len = 0;

    switch (label) {
    /* ---- memory objects ---- */
    case UntypedRetype: {
        /* type m0, size_bits m1, node_index m2, node_depth m3, node_offset MR4, num_objects MR5; the root CNode is cap0.  The
         * destination CNode is the root itself when node_depth is 0, else the CNode capability at node_index.  sotKernel's
         * objects are whole pages, so a small seL4 object costs a page. */
        seL4_Word type = m0, bits = m1, num = seL4_GetMR(5), first = seL4_GetMR(4);
        seL4_Word sot_type = 0, pages = 1, dcn = (m3 == 0) ? cap0 : m2;

        switch (type) {
        case seL4_TCBObject: sot_type = SOT_T_TCB; break;
        case seL4_EndpointObject: sot_type = SOT_T_ENDPOINT; break;
        case seL4_NotificationObject: sot_type = SOT_T_NOTIFICATION; break;
        case seL4_CapTableObject:
            sot_type = SOT_T_CNODE;
            pages = (((seL4_Word)1 << bits) * 32 + 4095) / 4096;		/* a slot is 32 bytes here */
            break;
        case seL4_X86_4K: sot_type = SOT_T_FRAME; break;
        case seL4_X86_LargePageObject: sot_type = SOT_T_FRAME; pages = 512; break;
        case seL4_X86_PageTableObject:
        case seL4_X86_PageDirectoryObject:
        case seL4_X86_PDPTObject:
            sot_type = SOT_T_FRAME;						/* placeholders: the kernel builds the tables itself */
            break;
        case seL4_X64_PML4Object: sot_type = SOT_T_VSPACE; pages = 512; break;
        default: break;
        }
        err = seL4_IllegalOperation;
        if (sot_type != 0 && num >= 1 && num <= 4096) {
            err = seL4_NoError;
            for (seL4_Word i = 0; i < num && err == seL4_NoError; i++) {
                struct sot_retype rt = { dest, sot_type, pages, dcn, first + i };

                err = err_of(K(SOT_OBJ_RETYPE2, &rt, 0, 0, 0));
            }
            if (err == seL4_NoError && sot_type == SOT_T_VSPACE) {
                for (seL4_Word i = 0; i < num; i++) {
                    (void)K(SOT_OBJ_VS_ALLOW_WX, first + i, 1, 0, 0);	/* seL4 lets a space map writable+executable pages */
                }
            }
        }
        break;
    }

    /* ---- capability spaces ---- */
    case CNodeCopy:
    case CNodeMint:
        /* dest_index m0, dest_depth m1, src_index m2, src_depth m3, rights MR4, badge MR5 (Mint) */
        err = cnode_copy(dest, m0, cap0, m2, rights_of(seL4_GetMR(4)), label == CNodeMint ? seL4_GetMR(5) : SOT_KEEP_BADGE);
        break;
    case CNodeMove:
    case CNodeMutate:
        err = cnode_copy(dest, m0, cap0, m2, SOT_R | SOT_W | SOT_X | SOT_GRANT, label == CNodeMutate ? seL4_GetMR(4) : SOT_KEEP_BADGE);
        if (err == seL4_NoError) {
            err = cnode_delete(cap0, m2);
        }
        break;
    case CNodeDelete:
        err = cnode_delete(dest, m0);
        break;
    case CNodeRevoke: {
        struct sot_cnode_op co = { dest, m0, 0, 0, 0, 0 };

        /* revoke on an untyped (a budget, or an arena made as one) destroys everything made from it: the kernel does that */
        err = err_of(K(SOT_OBJ_CNODE_REVOKE, &co, 0, 0, 0));
        if (err != seL4_NoError) {
            dbg3("sotk: CNode_Revoke failed: dest/slot/type", dest, m0, K(SOT_OBJ_SLOT_TYPE, m0, 0, 0, 0));
        }
        break;
    }
    case CNodeCancelBadgedSends:
        err = seL4_NoError;
        break;
    case CNodeSaveCaller:
        err = err_of(K(SOT_OBJ_SAVE_CALLER, m0, 0, 0, 0));
        if (err != seL4_NoError) {
            dbg3("sotk: SaveCaller failed: slot/slottype/err", m0, K(SOT_OBJ_SLOT_TYPE, m0, 0, 0, 0), err);
        }
        break;

    /* ---- threads ---- */
    case TCBConfigure:
    case TCBSetSpace: {
        struct sot_tcb_cfg cfg = { .mask = SOT_CFG_SPACE, .cnode = cap0, .vspace = cap1, .fault = m0, .flags = SOT_TCB_SEL4FAULT };

        if (label == TCBConfigure) {
            cfg.mask |= SOT_CFG_IPCBUF;
            cfg.ipcbuf = m3;
        }
        err = tcb_cfg(dest, &cfg);
        (void)cap2;
        break;
    }
    case TCBSetPriority:
    case TCBSetSchedParams: {
        struct sot_tcb_cfg cfg = { .mask = SOT_CFG_PRIO, .prio = prio_of(label == TCBSetPriority ? m0 : m1) };

        err = tcb_cfg(dest, &cfg);
        break;
    }
    case TCBSetMCPriority:
        err = seL4_NoError;
        break;
    case TCBSetIPCBuffer: {
        struct sot_tcb_cfg cfg = { .mask = SOT_CFG_IPCBUF, .ipcbuf = m0 };

        err = tcb_cfg(dest, &cfg);
        break;
    }
    case TCBSetTLSBase: {
        struct sot_tcb_cfg cfg = { .mask = SOT_CFG_TLS, .tls = m0 };

        err = tcb_cfg(dest, &cfg);
        break;
    }
    case TCBSetFlags: {
        long rc = K(SOT_OBJ_TCB_FLAGS, dest, m0 & ~8UL, m1 & ~8UL, 0);	/* bit 8 (seL4 fault layout) is ours, not the client's */

        err = err_of(rc);
        if (rc >= 0) {
            *pm0 = (seL4_Word)rc & ~8UL;
            len = 1;
        }
        break;
    }
    case TCBSuspend:
        err = err_of(K(SOT_OBJ_TCB_SUSPEND, dest, 0, 0, 0));
        break;
    case TCBResume:
        err = err_of(K(SOT_OBJ_TCB_RESUME, dest, 0, 0, 0));
        break;
    case TCBReadRegisters: {
        /* MR0: suspend_source | arch flags << 8; MR1: count.  Reply MRs, in order: rip rsp rflags rax rbx rcx rdx rsi rdi rbp
         * r8..r15 fs_base gs_base (seL4_UserContext). */
        struct sot_regs rg;
        seL4_Word out[20], count = m1 > 20 ? 20 : m1;

        if (m0 & 1) {
            (void)K(SOT_OBJ_TCB_SUSPEND, dest, 0, 0, 0);
        }
        err = err_of(K(SOT_OBJ_REGS_READ, dest, &rg, 0, 0));
        if (err != seL4_NoError) {
            break;
        }
        out[0] = rg.rip; out[1] = rg.rsp; out[2] = rg.rflags; out[3] = rg.rax; out[4] = rg.rbx; out[5] = rg.rcx;
        out[6] = rg.rdx; out[7] = rg.rsi; out[8] = rg.rdi; out[9] = rg.rbp; out[10] = rg.r8; out[11] = rg.r9;
        out[12] = rg.r10; out[13] = rg.r11; out[14] = rg.r12; out[15] = rg.r13; out[16] = rg.r14; out[17] = rg.r15;
        out[18] = rg.fs_base; out[19] = rg.gs_base;
        *pm0 = out[0];
        *pm1 = out[1];
        *pm2 = out[2];
        *pm3 = out[3];
        for (seL4_Word i = 4; i < count; i++) {
            seL4_SetMR(i, out[i]);
        }
        len = count;
        break;
    }
    case TCBWriteRegisters: {
        /* MR0: resume | arch flags << 8; MR1: count; MR2 rip; MR3 rsp; MR4.. rflags rax rbx rcx rdx rsi rdi rbp r8..r15 fs gs */
        struct sot_regs rg;
        seL4_Word in[22], count = m1 > 20 ? 20 : m1;

        err = err_of(K(SOT_OBJ_REGS_READ, dest, &rg, 0, 0));	/* registers not supplied stay as they are */
        if (err != seL4_NoError) {
            break;
        }
        for (seL4_Word i = 2; i < count + 2 && i < 22; i++) {
            in[i] = i == 3 ? m3 : mr(i, m0, m1, m2);
        }
        if (count > 0) { rg.rip = in[2]; }
        if (count > 1) { rg.rsp = in[3]; }
        if (count > 2) { rg.rflags = in[4]; }
        if (count > 3) { rg.rax = in[5]; }
        if (count > 4) { rg.rbx = in[6]; }
        if (count > 5) { rg.rcx = in[7]; }
        if (count > 6) { rg.rdx = in[8]; }
        if (count > 7) { rg.rsi = in[9]; }
        if (count > 8) { rg.rdi = in[10]; }
        if (count > 9) { rg.rbp = in[11]; }
        if (count > 10) { rg.r8 = in[12]; }
        if (count > 11) { rg.r9 = in[13]; }
        if (count > 12) { rg.r10 = in[14]; }
        if (count > 13) { rg.r11 = in[15]; }
        if (count > 14) { rg.r12 = in[16]; }
        if (count > 15) { rg.r13 = in[17]; }
        if (count > 16) { rg.r14 = in[18]; }
        if (count > 17) { rg.r15 = in[19]; }
        if (count > 18) { rg.fs_base = in[20]; }
        if (count > 19) { rg.gs_base = in[21]; }
        err = err_of(K(SOT_OBJ_REGS_WRITE, dest, &rg, 0, 0));
        if (err == seL4_NoError && (m0 & 1)) {
            err = err_of(K(SOT_OBJ_TCB_RESUME, dest, 0, 0, 0));
        }
        break;
    }

    /* ---- memory ---- */
    case X86PageMap: {
        seL4_Word rw = m1, attr = m2, prot = 0;

        if (rw & 2) {
            prot |= SOT_R;
        }
        if (rw & 1) {
            prot |= SOT_W | SOT_R;
        }
        if (!(attr & seL4_X86_ExecuteNever)) {
            prot |= SOT_X;
        }
        if (!(prot & SOT_R)) {
            prot |= SOT_R;
        }
        {
            long rc = K(SOT_OBJ_MAP, dest, m0, prot | SOT_MAP_REMAP, cap0);

            err = err_of(rc);
            if (rc < 0) {
                dbg3("sotk: Page_Map failed: frame/vspace/rc", dest, cap0, (seL4_Word)rc);
                dbg3("      frameslot/vslot/va,prot", K(SOT_OBJ_SLOT_TYPE, dest, 0, 0, 0), K(SOT_OBJ_SLOT_TYPE, cap0, 0, 0, 0), m0 ^ (prot << 56));
            }
        }
        break;
    }
    case X86PageUnmap:
        err = err_of(K(SOT_OBJ_UNMAP_FRAME, dest, 0, 0, 0));
        break;
    case X86PageGetAddress: {
        long rc = K(SOT_OBJ_FRAME_ADDR, dest, 0, 0, 0);

        err = err_of(rc);
        if (rc >= 0) {
            *pm0 = (seL4_Word)rc;
            len = 1;
        }
        break;
    }
    /* Page tables are the kernel's business here: a mapping never fails for lack of one, so these have nothing to do. */
    case X86PageTableMap:
    case X86PageTableUnmap:
    case X86PageDirectoryMap:
    case X86PageDirectoryUnmap:
    case X86PDPTMap:
    case X86PDPTUnmap:
    case X86ASIDPoolAssign:
        err = seL4_NoError;
        break;

    /* ---- I/O ---- */
    case X86IOPortIn8:
    case X86IOPortIn16:
    case X86IOPortIn32: {
        seL4_Word size = label == X86IOPortIn8 ? 1 : label == X86IOPortIn16 ? 2 : 4;
        long rc = K(SOT_OBJ_IOPORT_IN, dest, m0 & 0xFFFF, size, 0);

        err = err_of(rc);
        if (rc >= 0) {
            *pm0 = (seL4_Word)rc;
            len = 1;
        }
        break;
    }
    case X86IOPortOut8:
    case X86IOPortOut16:
    case X86IOPortOut32: {
        seL4_Word size = label == X86IOPortOut8 ? 1 : label == X86IOPortOut16 ? 2 : 4;

        err = err_of(K(SOT_OBJ_IOPORT_OUT, dest, m0 & 0xFFFF, size, m1));
        break;
    }
    case X86IOPortControlIssue: {
        /* first m0, last m1, index m2, depth m3; the destination CNode is cap0 */
        struct sot_issue is = { SOT_ISSUE_IOPORT, dest, cap0, m2, m0, m1 };

        err = err_of(K(SOT_OBJ_ISSUE, &is, 0, 0, 0));
        break;
    }
    case IRQIssueIRQHandler: {
        /* irq m0, index m1, depth m2; destination CNode cap0 */
        struct sot_issue is = { SOT_ISSUE_IRQ, dest, cap0, m1, m0 & 0xFF, 0 };

        err = err_of(K(SOT_OBJ_ISSUE, &is, 0, 0, 0));
        break;
    }
    case X86IRQIssueIRQHandlerIOAPIC: {
        /* index m0, depth m1, ioapic m2, pin m3, level MR4, polarity MR5 (1 = active high), vector MR6; destination CNode cap0 */
        seL4_Word pin = m3, level = seL4_GetMR(4), high = seL4_GetMR(5);
        struct sot_issue is = { SOT_ISSUE_IRQ, dest, cap0, m0, (pin & 0xFF) | (level ? 1u << 8 : 0) | (high ? 0 : 1u << 9), 0 };

        err = err_of(K(SOT_OBJ_ISSUE, &is, 0, 0, 0));
        break;
    }
    case IRQSetIRQHandler:
        err = err_of(K(SOT_OBJ_IRQ_SET, dest, cap0, 0, 0));
        break;
    case IRQAckIRQ:
        err = err_of(K(SOT_OBJ_IRQ_ACK, dest, 0, 0, 0));
        break;
    case IRQClearIRQHandler:
        err = err_of(K(SOT_OBJ_IRQ_CLEAR, dest, 0, 0, 0));
        break;

    default:
        err = seL4_IllegalOperation;
        break;
    }
    return result(err, len);
}
