/*
 * sotk_invoke.c -- legacy kernel-object invocations, decoded in user space.
 *
 * libsotapi's generated stubs (sot_CNode_Copy, sot_TCB_Configure, sot_X86_Page_Map, ...) marshal their arguments into MRs and
 * capabilities in the IPC buffer and `Call` the object's capability.  sotKernel answers such a Call on anything but an endpoint
 * with -ENOTEP (see syscalls_syscall.h); the runtime then lands here, reads the message exactly as the legacy kernel would, does
 * the equivalent with sotKernel's native SOT_SYS_OBJ operations, and writes the reply (label = error, MRs = results).
 *
 * Nothing here is authority: every native operation checks the capabilities the caller really holds.
 */
#include <autoconf.h>
#include <sotapi/sotapi.h>
#include <sotapi/invocation.h>
#include <sotk/abi.h>

static void dbg3(const char *what, sot_word_t a, sot_word_t b, sot_word_t c)
{
    char buf[128];
    int n = 0;
    sot_word_t vals[3] = { a, b, c };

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
    register sot_word_t rax asm("rax") = 1;
    register sot_word_t rdi asm("rdi") = (sot_word_t)buf;
    register sot_word_t rsi asm("rsi") = (sot_word_t)n;

    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
}

#define K(op, a, b, c, d) ((long)sotk_obj4((op), (sot_word_t)(a), (sot_word_t)(b), (sot_word_t)(c), (sot_word_t)(d)))

static sot_word_t
err_of(long rc)
{
    if (rc >= 0) {
        return sot_NoError;
    }
    switch (-rc) {
    case SOT_ENOMEM:
        return sot_NotEnoughMemory;
    case SOT_EEXIST:
        return sot_DeleteFirst;
    case SOT_EPERM:
    case SOT_EBUSY:
        return sot_IllegalOperation;
    case SOT_EFAULT:
    case SOT_ENOENT:
        return sot_InvalidArgument;
    default:
        return sot_InvalidCapability;
    }
}

/* Legacy CapRights (bit 0 write, 1 read, 2 grant, 3 grant-reply) to sotKernel rights (R=1, W=2, X=4, GRANT=8).  Frames may
 * always be executable: the legacy API controls that with a mapping attribute, not a right. */
static sot_word_t
rights_of(sot_word_t w)
{
    sot_word_t r = SOT_X;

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

/* Legacy priorities are 0..255 (sotOs uses up to 254); sotKernel has 1..20, order preserved. */
static sot_word_t
prio_of(sot_word_t p)
{
    return 1 + (p > 254 ? 254 : p) * 19 / 254;
}

static sot_word_t
result(sot_word_t err, sot_word_t len)
{
    return sot_MessageInfo_new(err, 0, 0, len).words[0];
}

static sot_word_t
mr(unsigned i, sot_word_t m0, sot_word_t m1, sot_word_t m2)
{
    return i == 0 ? m0 : i == 1 ? m1 : i == 2 ? m2 : sot_GetMR(i);  /* MR3 is the decoder's own m3 (see sotk_invoke) */
}

static sot_word_t
cnode_copy(sot_word_t dst_root, sot_word_t dst_idx, sot_word_t src_root, sot_word_t src_idx, sot_word_t rights, sot_word_t badge)
{
    struct sot_cnode_op co = { dst_root, dst_idx, src_root, src_idx, rights, badge };

    return err_of(K(SOT_OBJ_CNODE_COPY, &co, 0, 0, 0));
}

static sot_word_t
cnode_delete(sot_word_t root, sot_word_t idx)
{
    struct sot_cnode_op co = { root, idx, 0, 0, 0, 0 };

    return err_of(K(SOT_OBJ_CNODE_DELETE, &co, 0, 0, 0));
}

static sot_word_t
tcb_cfg(sot_word_t tcb, struct sot_tcb_cfg *cfg)
{
    return err_of(K(SOT_OBJ_TCB_CONFIGURE, tcb, cfg, 0, 0));
}

sot_word_t
sotk_invoke(sot_word_t dest, sot_word_t info, sot_word_t *pm0, sot_word_t *pm1, sot_word_t *pm2, sot_word_t *pm3)
{
    sot_MessageInfo_t tag = { .words = { info } };
    sot_word_t label = sot_MessageInfo_get_label(tag);
    sot_word_t m0 = *pm0, m1 = *pm1, m2 = *pm2, m3 = *pm3;
    sot_word_t cap0 = sot_GetCap(0), cap1 = sot_GetCap(1), cap2 = sot_GetCap(2);
    sot_word_t err = sot_IllegalOperation, len = 0;

    switch (label) {
    /* ---- memory objects ---- */
    case UntypedRetype: {
        /* type m0, size_bits m1, node_index m2, node_depth m3, node_offset MR4, num_objects MR5; the root CNode is cap0.  The
         * destination CNode is the root itself when node_depth is 0, else the CNode capability at node_index.  sotKernel's
         * objects are whole pages, so a small legacy object costs a page. */
        sot_word_t type = m0, bits = m1, num = sot_GetMR(5), first = sot_GetMR(4);
        sot_word_t sot_type = 0, pages = 1, dcn = (m3 == 0) ? cap0 : m2;

        switch (type) {
        case sot_TCBObject: sot_type = SOT_T_TCB; break;
        case sot_EndpointObject: sot_type = SOT_T_ENDPOINT; break;
        case sot_NotificationObject: sot_type = SOT_T_NOTIFICATION; break;
        case sot_CapTableObject:
            sot_type = SOT_T_CNODE;
            pages = (((sot_word_t)1 << bits) * 32 + 4095) / 4096;		/* a slot is 32 bytes here */
            break;
        case sot_X86_4K: sot_type = SOT_T_FRAME; break;
        case sot_X86_LargePageObject: sot_type = SOT_T_FRAME; pages = 512; break;
        case sot_X86_PageTableObject:
        case sot_X86_PageDirectoryObject:
        case sot_X86_PDPTObject:
            sot_type = SOT_T_FRAME;						/* placeholders: the kernel builds the tables itself */
            break;
        case sot_X64_PML4Object: sot_type = SOT_T_VSPACE; pages = 512; break;
        default: break;
        }
        err = sot_IllegalOperation;
        if (sot_type != 0 && num >= 1 && num <= 4096) {
            err = sot_NoError;
            for (sot_word_t i = 0; i < num && err == sot_NoError; i++) {
                struct sot_retype rt = { dest, sot_type, pages, dcn, first + i };

                err = err_of(K(SOT_OBJ_RETYPE2, &rt, 0, 0, 0));
            }
            if (err == sot_NoError && sot_type == SOT_T_VSPACE) {
                for (sot_word_t i = 0; i < num; i++) {
                    (void)K(SOT_OBJ_VS_ALLOW_WX, first + i, 1, 0, 0);	/* legacy code maps writable+executable pages */
                }
            }
        }
        break;
    }

    /* ---- capability spaces ---- */
    case CNodeCopy:
    case CNodeMint:
        /* dest_index m0, dest_depth m1, src_index m2, src_depth m3, rights MR4, badge MR5 (Mint) */
        err = cnode_copy(dest, m0, cap0, m2, rights_of(sot_GetMR(4)), label == CNodeMint ? sot_GetMR(5) : SOT_KEEP_BADGE);
        break;
    case CNodeMove:
    case CNodeMutate:
        err = cnode_copy(dest, m0, cap0, m2, SOT_R | SOT_W | SOT_X | SOT_GRANT, label == CNodeMutate ? sot_GetMR(4) : SOT_KEEP_BADGE);
        if (err == sot_NoError) {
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
        if (err != sot_NoError) {
            dbg3("sotk: CNode_Revoke failed: dest/slot/type", dest, m0, K(SOT_OBJ_SLOT_TYPE, m0, 0, 0, 0));
        }
        break;
    }
    case CNodeCancelBadgedSends:
        err = sot_NoError;
        break;
    case CNodeSaveCaller:
        err = err_of(K(SOT_OBJ_SAVE_CALLER, m0, 0, 0, 0));
        if (err != sot_NoError) {
            dbg3("sotk: SaveCaller failed: slot/slottype/err", m0, K(SOT_OBJ_SLOT_TYPE, m0, 0, 0, 0), err);
        }
        break;

    /* ---- threads ---- */
    case TCBConfigure:
    case TCBSetSpace: {
        struct sot_tcb_cfg cfg = { .mask = SOT_CFG_SPACE, .cnode = cap0, .vspace = cap1, .fault = m0, .flags = SOT_TCB_SOTFAULT };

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
        err = sot_NoError;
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
        long rc = K(SOT_OBJ_TCB_FLAGS, dest, m0 & ~8UL, m1 & ~8UL, 0);	/* bit 8 (the fault-layout flag) is ours, not the client's */

        err = err_of(rc);
        if (rc >= 0) {
            *pm0 = (sot_word_t)rc & ~8UL;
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
         * r8..r15 fs_base gs_base (sot_UserContext). */
        struct sot_regs rg;
        sot_word_t out[20], count = m1 > 20 ? 20 : m1;

        if (m0 & 1) {
            (void)K(SOT_OBJ_TCB_SUSPEND, dest, 0, 0, 0);
        }
        err = err_of(K(SOT_OBJ_REGS_READ, dest, &rg, 0, 0));
        if (err != sot_NoError) {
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
        for (sot_word_t i = 4; i < count; i++) {
            sot_SetMR(i, out[i]);
        }
        len = count;
        break;
    }
    case TCBWriteRegisters: {
        /* MR0: resume | arch flags << 8; MR1: count; MR2 rip; MR3 rsp; MR4.. rflags rax rbx rcx rdx rsi rdi rbp r8..r15 fs gs */
        struct sot_regs rg;
        sot_word_t in[22], count = m1 > 20 ? 20 : m1;

        err = err_of(K(SOT_OBJ_REGS_READ, dest, &rg, 0, 0));	/* registers not supplied stay as they are */
        if (err != sot_NoError) {
            break;
        }
        for (sot_word_t i = 2; i < count + 2 && i < 22; i++) {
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
        if (err == sot_NoError && (m0 & 1)) {
            err = err_of(K(SOT_OBJ_TCB_RESUME, dest, 0, 0, 0));
        }
        break;
    }

    /* ---- memory ---- */
    case X86PageMap: {
        sot_word_t rw = m1, attr = m2, prot = 0;

        if (rw & 2) {
            prot |= SOT_R;
        }
        if (rw & 1) {
            prot |= SOT_W | SOT_R;
        }
        if (!(attr & sot_X86_ExecuteNever)) {
            prot |= SOT_X;
        }
        if (!(prot & SOT_R)) {
            prot |= SOT_R;
        }
        {
            long rc = K(SOT_OBJ_MAP, dest, m0, prot | SOT_MAP_REMAP, cap0);

            err = err_of(rc);
            if (rc < 0) {
                dbg3("sotk: Page_Map failed: frame/vspace/rc", dest, cap0, (sot_word_t)rc);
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
            *pm0 = (sot_word_t)rc;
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
        err = sot_NoError;
        break;

    /* ---- I/O ---- */
    case X86IOPortIn8:
    case X86IOPortIn16:
    case X86IOPortIn32: {
        sot_word_t size = label == X86IOPortIn8 ? 1 : label == X86IOPortIn16 ? 2 : 4;
        long rc = K(SOT_OBJ_IOPORT_IN, dest, m0 & 0xFFFF, size, 0);

        err = err_of(rc);
        if (rc >= 0) {
            *pm0 = (sot_word_t)rc;
            len = 1;
        }
        break;
    }
    case X86IOPortOut8:
    case X86IOPortOut16:
    case X86IOPortOut32: {
        sot_word_t size = label == X86IOPortOut8 ? 1 : label == X86IOPortOut16 ? 2 : 4;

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
        sot_word_t pin = m3, level = sot_GetMR(4), high = sot_GetMR(5);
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
        err = sot_IllegalOperation;
        break;
    }
    return result(err, len);
}
