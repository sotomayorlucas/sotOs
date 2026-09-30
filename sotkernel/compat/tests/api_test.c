/*
 * api_test.c -- libsel4's own stubs (seL4_CNode_Copy, seL4_TCB_Configure, seL4_Call, ...) running against sotKernel through
 * the decoder in src/sotk_invoke.c.  Exit code = number of failed checks.
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sotk/abi.h>

void *sotk_make_tls(char *block, unsigned long size);

static unsigned failures, checks;

static void
say(const char *s)
{
    unsigned long n = 0;

    while (s[n]) {
        n++;
    }
    register seL4_Word rax asm("rax") = 1;
    register seL4_Word rdi asm("rdi") = (seL4_Word)s;
    register seL4_Word rsi asm("rsi") = n;

    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
}

static void
hex(seL4_Word v)
{
    char b[19] = "0x";
    int n = 2;

    for (int sh = 60; sh >= 0; sh -= 4) {
        b[n++] = "0123456789abcdef"[(v >> sh) & 15];
    }
    b[n] = 0;
    say(b);
}

#define CHECK(what, got, want) check(what, (seL4_Word)(got), (seL4_Word)(want))

static void
check(const char *what, seL4_Word got, seL4_Word want)
{
    checks++;
    if (got != want) {
        failures++;
        say("api: FAILED: ");
        say(what);
        say(" got ");
        hex(got);
        say(" want ");
        hex(want);
        say("\n");
    }
}

#define ROOT_CNODE seL4_CapInitThreadCNode
#define ROOT_VSPACE seL4_CapInitThreadVSpace
#define UT_ARENA 20
#define RETYPE(type, bits, slot) seL4_Untyped_Retype(UT_ARENA, (type), (bits), ROOT_CNODE, 0, 0, (slot), 1)

static char child_stack[8192] __attribute__((aligned(16)));
static char child_tls[4096] __attribute__((aligned(64)));
static seL4_IPCBuffer child_ipcbuf __attribute__((aligned(4096)));
static volatile seL4_Word nb_mode;
static volatile seL4_Word child_saw_label, child_saw_len, child_saw_mr3, child_saw_mr4, child_saw_mr5, child_badge, child_slot40;

#define EP 21
#define EP_BADGED 22
#define TCB 23

static void
child_entry(seL4_Word arg)
{
    seL4_Word badge;
    seL4_MessageInfo_t tag;

    (void)arg;
    seL4_SetIPCBuffer(&child_ipcbuf);
    seL4_SetCapReceivePath(ROOT_CNODE, 40, 64);
    for (;;) {
        if (nb_mode) {			/* poll like orch does: NBRecv until a message is there */
            do {
                tag = seL4_NBRecv(EP, &badge);
                if (badge == 0) {
                    seL4_Yield();
                }
            } while (badge == 0);
        } else {
            tag = seL4_Recv(EP, &badge);
        }
        child_saw_label = seL4_MessageInfo_get_label(tag);
        child_saw_len = seL4_MessageInfo_get_length(tag);
        child_saw_mr3 = seL4_GetMR(3);
        child_saw_mr4 = seL4_GetMR(4);
        child_saw_mr5 = seL4_GetMR(5);
        child_badge = badge;
        child_slot40 = seL4_MessageInfo_get_extraCaps(tag);
        seL4_SetMR(0, 100);
        seL4_SetMR(1, 101);
        seL4_SetMR(2, 102);
        seL4_SetMR(3, 103);
        seL4_SetMR(4, 104);
        seL4_Reply(seL4_MessageInfo_new(9, 0, 0, 5));
    }
}

int
main(void)
{
    seL4_UserContext ctx;
    seL4_MessageInfo_t tag;
    seL4_Word va = 0x10000000;
    volatile seL4_Word *page = (volatile seL4_Word *)va;

    say("api: start\n");
    CHECK("arena", sotk_obj4(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, 128, UT_ARENA, 0) > 0, 1);

    /* memory objects through Untyped_Retype */
    CHECK("retype endpoint", RETYPE(seL4_EndpointObject, 0, EP), seL4_NoError);
    CHECK("retype tcb", RETYPE(seL4_TCBObject, 0, TCB), seL4_NoError);
    CHECK("retype 4K frame", RETYPE(seL4_X86_4K, 12, 25), seL4_NoError);
    CHECK("retype 4K frame", RETYPE(seL4_X86_4K, 12, 26), seL4_NoError);
    CHECK("retype cnode radix 8", RETYPE(seL4_CapTableObject, 8, 27), seL4_NoError);
    CHECK("retype into an occupied slot", RETYPE(seL4_EndpointObject, 0, EP), seL4_DeleteFirst == 0 ? 0 : seL4_InvalidCapability);

    /* capability spaces */
    CHECK("mint a badged endpoint", seL4_CNode_Mint(ROOT_CNODE, EP_BADGED, 64, ROOT_CNODE, EP, 64, seL4_AllRights, 7), seL4_NoError);
    CHECK("copy into a slot in use", seL4_CNode_Copy(ROOT_CNODE, EP_BADGED, 64, ROOT_CNODE, EP, 64, seL4_AllRights), seL4_InvalidCapability);
    CHECK("copy a frame read-only", seL4_CNode_Copy(ROOT_CNODE, 28, 64, ROOT_CNODE, 25, 64, seL4_CanRead), seL4_NoError);
    CHECK("move it", seL4_CNode_Move(ROOT_CNODE, 29, 64, ROOT_CNODE, 28, 64), seL4_NoError);
    CHECK("the old slot is empty", seL4_CNode_Delete(ROOT_CNODE, 28, 64), seL4_InvalidCapability);
    CHECK("delete the moved one", seL4_CNode_Delete(ROOT_CNODE, 29, 64), seL4_NoError);

    /* pages */
    CHECK("map a frame", seL4_X86_Page_Map(25, ROOT_VSPACE, va, seL4_ReadWrite, seL4_X86_Default_VMAttributes), seL4_NoError);
    *page = 0xC0FFEE;
    CHECK("the mapping works", *page, 0xC0FFEE);
    CHECK("map again over it", seL4_X86_Page_Map(26, ROOT_VSPACE, va, seL4_ReadWrite, seL4_X86_Default_VMAttributes), seL4_DeleteFirst);
    {
        seL4_X86_Page_GetAddress_t a = seL4_X86_Page_GetAddress(25);

        CHECK("get address ok", a.error, seL4_NoError);
        CHECK("get address is page aligned and non-zero", a.paddr != 0 && (a.paddr & 0xFFF) == 0, 1);
    }
    CHECK("unmap", seL4_X86_Page_Unmap(25), seL4_NoError);
    CHECK("map it elsewhere", seL4_X86_Page_Map(25, ROOT_VSPACE, va + 0x10000, seL4_ReadWrite, seL4_X86_Default_VMAttributes), seL4_NoError);
    CHECK("the contents moved with it", *(volatile seL4_Word *)(va + 0x10000), 0xC0FFEE);

    /* a thread, configured and started only through libsel4 calls */
    CHECK("thread ipc buffer set", sotk_make_tls(child_tls, sizeof(child_tls)) != 0, 1);
    CHECK("configure", seL4_TCB_Configure(TCB, 0, ROOT_CNODE, 0, ROOT_VSPACE, 0, (seL4_Word)&child_ipcbuf, 0), seL4_NoError);
    CHECK("set priority", seL4_TCB_SetPriority(TCB, seL4_CapInitThreadTCB == 1 ? TCB : TCB, 100), seL4_NoError);
    seL4_Word tls = (seL4_Word)sotk_make_tls(child_tls, sizeof(child_tls));

    CHECK("set tls", seL4_TCB_SetTLSBase(TCB, tls), seL4_NoError);
    for (unsigned i = 0; i < sizeof(ctx) / sizeof(seL4_Word); i++) {
        ((seL4_Word *)&ctx)[i] = 0;
    }
    ctx.rip = (seL4_Word)child_entry;
    ctx.rsp = (seL4_Word)child_stack + sizeof(child_stack) - 8;
    ctx.rdi = 1234;
    ctx.fs_base = tls;					/* a full register set (20 words) carries the thread pointer too */
    CHECK("write registers and resume", seL4_TCB_WriteRegisters(TCB, 1, 0, 20, &ctx), seL4_NoError);

    /* IPC with words in the buffer and a capability travelling */
    seL4_SetMR(0, 10);
    seL4_SetMR(1, 11);
    seL4_SetMR(2, 12);
    seL4_SetMR(3, 13);
    seL4_SetMR(4, 14);
    seL4_SetMR(5, 15);
    seL4_SetCap(0, 27);					/* the cnode capability travels */
    tag = seL4_Call(EP_BADGED, seL4_MessageInfo_new(5, 0, 1, 6));
    CHECK("reply label", seL4_MessageInfo_get_label(tag), 9);
    CHECK("reply length", seL4_MessageInfo_get_length(tag), 5);
    CHECK("reply MR0", seL4_GetMR(0), 100);
    CHECK("reply MR3", seL4_GetMR(3), 103);
    CHECK("reply MR4", seL4_GetMR(4), 104);
    CHECK("child saw the label", child_saw_label, 5);
    CHECK("child saw six words", child_saw_len, 6);
    CHECK("child saw MR3", child_saw_mr3, 13);
    CHECK("child saw MR4", child_saw_mr4, 14);
    CHECK("child saw MR5", child_saw_mr5, 15);
    CHECK("child saw the badge", child_badge, 7);
    CHECK("one capability arrived", child_slot40, 1);
    CHECK("...as a working capability in slot 40", seL4_CNode_Delete(ROOT_CNODE, 40, 64), seL4_NoError);

    /* exactly four words: the last one is MR3 (in the buffer here, in a register in seL4) */
    seL4_SetMR(0, 70);
    seL4_SetMR(1, 71);
    seL4_SetMR(2, 72);
    seL4_SetMR(3, 73);
    tag = seL4_Call(EP_BADGED, seL4_MessageInfo_new(4, 0, 0, 4));
    CHECK("length-4 message: child saw MR3", child_saw_mr3, 73);
    CHECK("length-4 message: child saw its length", child_saw_len, 4);

    /* the same, received by polling (NBRecv), as orch does */
    nb_mode = 1;
    seL4_Yield();
    seL4_SetMR(0, 80);
    seL4_SetMR(1, 81);
    seL4_SetMR(2, 82);
    seL4_SetMR(3, 83);
    seL4_SetMR(4, 84);
    tag = seL4_Call(EP_BADGED, seL4_MessageInfo_new(7, 0, 0, 5));
    CHECK("NBRecv: child saw MR3", child_saw_mr3, 83);
    CHECK("NBRecv: child saw MR4", child_saw_mr4, 84);

    /* the child is stopped, its registers read, then it goes on */
    CHECK("suspend", seL4_TCB_Suspend(TCB), seL4_NoError);
    CHECK("read its registers", seL4_TCB_ReadRegisters(TCB, 0, 0, 20, &ctx), seL4_NoError);
    CHECK("rip is in the child", ctx.rip >= (seL4_Word)child_entry && ctx.rip < (seL4_Word)child_entry + 512, 1);
    CHECK("resume", seL4_TCB_Resume(TCB), seL4_NoError);
    seL4_SetMR(0, 1);
    tag = seL4_Call(EP_BADGED, seL4_MessageInfo_new(6, 0, 0, 1));
    CHECK("the child still answers after being stopped", seL4_MessageInfo_get_label(tag), 9);

    /* ports */
    CHECK("issue an IO port capability", seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0x3f8, 0x3ff, ROOT_CNODE, 60, 64), seL4_NoError);
    {
        seL4_X86_IOPort_In8_t in = seL4_X86_IOPort_In8(60, 0x3fd);

        CHECK("read the serial line status", in.error, seL4_NoError);
        CHECK("...it is idle", in.result & 0x60, 0x60);
        CHECK("outside the range is refused", seL4_X86_IOPort_In8(60, 0x60).error != seL4_NoError, 1);
    }

    say("api: ");
    hex(checks);
    say(" checks, ");
    hex(failures);
    say(" failed\n");
    return (int)failures;
}
