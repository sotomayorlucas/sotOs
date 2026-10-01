/*
 * api_test.c -- libsotapi's own stubs (sot_CNode_Copy, sot_TCB_Configure, sot_Call, ...) running against sotKernel through
 * the decoder in src/sotk_invoke.c.  Exit code = number of failed checks.
 */
#include <autoconf.h>
#include <sotapi/sotapi.h>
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
    register sot_word_t rax asm("rax") = 1;
    register sot_word_t rdi asm("rdi") = (sot_word_t)s;
    register sot_word_t rsi asm("rsi") = n;

    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
}

static void
hex(sot_word_t v)
{
    char b[19] = "0x";
    int n = 2;

    for (int sh = 60; sh >= 0; sh -= 4) {
        b[n++] = "0123456789abcdef"[(v >> sh) & 15];
    }
    b[n] = 0;
    say(b);
}

#define CHECK(what, got, want) check(what, (sot_word_t)(got), (sot_word_t)(want))

static void
check(const char *what, sot_word_t got, sot_word_t want)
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

#define ROOT_CNODE sot_CapInitThreadCNode
#define ROOT_VSPACE sot_CapInitThreadVSpace
#define UT_ARENA 20
#define RETYPE(type, bits, slot) sot_Untyped_Retype(UT_ARENA, (type), (bits), ROOT_CNODE, 0, 0, (slot), 1)

static char child_stack[8192] __attribute__((aligned(16)));
static char child_tls[4096] __attribute__((aligned(64)));
static sot_IPCBuffer child_ipcbuf __attribute__((aligned(4096)));
static volatile sot_word_t nb_mode;
static volatile sot_word_t child_saw_label, child_saw_len, child_saw_mr3, child_saw_mr4, child_saw_mr5, child_badge, child_slot40;

#define EP 21
#define EP_BADGED 22
#define TCB 23

static void
child_entry(sot_word_t arg)
{
    sot_word_t badge;
    sot_MessageInfo_t tag;

    (void)arg;
    sot_SetIPCBuffer(&child_ipcbuf);
    sot_SetCapReceivePath(ROOT_CNODE, 40, 64);
    for (;;) {
        if (nb_mode) {			/* poll like orch does: NBRecv until a message is there */
            do {
                tag = sot_NBRecv(EP, &badge);
                if (badge == 0) {
                    sot_Yield();
                }
            } while (badge == 0);
        } else {
            tag = sot_Recv(EP, &badge);
        }
        child_saw_label = sot_MessageInfo_get_label(tag);
        child_saw_len = sot_MessageInfo_get_length(tag);
        child_saw_mr3 = sot_GetMR(3);
        child_saw_mr4 = sot_GetMR(4);
        child_saw_mr5 = sot_GetMR(5);
        child_badge = badge;
        child_slot40 = sot_MessageInfo_get_extraCaps(tag);
        sot_SetMR(0, 100);
        sot_SetMR(1, 101);
        sot_SetMR(2, 102);
        sot_SetMR(3, 103);
        sot_SetMR(4, 104);
        sot_Reply(sot_MessageInfo_new(9, 0, 0, 5));
    }
}

int
main(void)
{
    sot_UserContext ctx;
    sot_MessageInfo_t tag;
    sot_word_t va = 0x10000000;
    volatile sot_word_t *page = (volatile sot_word_t *)va;

    say("api: start\n");
    CHECK("arena", sotk_obj4(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, 128, UT_ARENA, 0) > 0, 1);

    /* memory objects through Untyped_Retype */
    CHECK("retype endpoint", RETYPE(sot_EndpointObject, 0, EP), sot_NoError);
    CHECK("retype tcb", RETYPE(sot_TCBObject, 0, TCB), sot_NoError);
    CHECK("retype 4K frame", RETYPE(sot_X86_4K, 12, 25), sot_NoError);
    CHECK("retype 4K frame", RETYPE(sot_X86_4K, 12, 26), sot_NoError);
    CHECK("retype cnode radix 8", RETYPE(sot_CapTableObject, 8, 27), sot_NoError);
    CHECK("retype into an occupied slot", RETYPE(sot_EndpointObject, 0, EP), sot_DeleteFirst == 0 ? 0 : sot_InvalidCapability);

    /* capability spaces */
    CHECK("mint a badged endpoint", sot_CNode_Mint(ROOT_CNODE, EP_BADGED, 64, ROOT_CNODE, EP, 64, sot_AllRights, 7), sot_NoError);
    CHECK("copy into a slot in use", sot_CNode_Copy(ROOT_CNODE, EP_BADGED, 64, ROOT_CNODE, EP, 64, sot_AllRights), sot_InvalidCapability);
    CHECK("copy a frame read-only", sot_CNode_Copy(ROOT_CNODE, 28, 64, ROOT_CNODE, 25, 64, sot_CanRead), sot_NoError);
    CHECK("move it", sot_CNode_Move(ROOT_CNODE, 29, 64, ROOT_CNODE, 28, 64), sot_NoError);
    CHECK("the old slot is empty", sot_CNode_Delete(ROOT_CNODE, 28, 64), sot_InvalidCapability);
    CHECK("delete the moved one", sot_CNode_Delete(ROOT_CNODE, 29, 64), sot_NoError);

    /* pages */
    CHECK("map a frame", sot_X86_Page_Map(25, ROOT_VSPACE, va, sot_ReadWrite, sot_X86_Default_VMAttributes), sot_NoError);
    *page = 0xC0FFEE;
    CHECK("the mapping works", *page, 0xC0FFEE);
    CHECK("map again over it", sot_X86_Page_Map(26, ROOT_VSPACE, va, sot_ReadWrite, sot_X86_Default_VMAttributes), sot_DeleteFirst);
    {
        sot_X86_Page_GetAddress_t a = sot_X86_Page_GetAddress(25);

        CHECK("get address ok", a.error, sot_NoError);
        CHECK("get address is page aligned and non-zero", a.paddr != 0 && (a.paddr & 0xFFF) == 0, 1);
    }
    CHECK("unmap", sot_X86_Page_Unmap(25), sot_NoError);
    CHECK("map it elsewhere", sot_X86_Page_Map(25, ROOT_VSPACE, va + 0x10000, sot_ReadWrite, sot_X86_Default_VMAttributes), sot_NoError);
    CHECK("the contents moved with it", *(volatile sot_word_t *)(va + 0x10000), 0xC0FFEE);

    /* a thread, configured and started only through libsotapi calls */
    CHECK("thread ipc buffer set", sotk_make_tls(child_tls, sizeof(child_tls)) != 0, 1);
    CHECK("configure", sot_TCB_Configure(TCB, 0, ROOT_CNODE, 0, ROOT_VSPACE, 0, (sot_word_t)&child_ipcbuf, 0), sot_NoError);
    CHECK("set priority", sot_TCB_SetPriority(TCB, sot_CapInitThreadTCB == 1 ? TCB : TCB, 100), sot_NoError);
    sot_word_t tls = (sot_word_t)sotk_make_tls(child_tls, sizeof(child_tls));

    CHECK("set tls", sot_TCB_SetTLSBase(TCB, tls), sot_NoError);
    for (unsigned i = 0; i < sizeof(ctx) / sizeof(sot_word_t); i++) {
        ((sot_word_t *)&ctx)[i] = 0;
    }
    ctx.rip = (sot_word_t)child_entry;
    ctx.rsp = (sot_word_t)child_stack + sizeof(child_stack) - 8;
    ctx.rdi = 1234;
    ctx.fs_base = tls;					/* a full register set (20 words) carries the thread pointer too */
    CHECK("write registers and resume", sot_TCB_WriteRegisters(TCB, 1, 0, 20, &ctx), sot_NoError);

    /* IPC with words in the buffer and a capability travelling */
    sot_SetMR(0, 10);
    sot_SetMR(1, 11);
    sot_SetMR(2, 12);
    sot_SetMR(3, 13);
    sot_SetMR(4, 14);
    sot_SetMR(5, 15);
    sot_SetCap(0, 27);					/* the cnode capability travels */
    tag = sot_Call(EP_BADGED, sot_MessageInfo_new(5, 0, 1, 6));
    CHECK("reply label", sot_MessageInfo_get_label(tag), 9);
    CHECK("reply length", sot_MessageInfo_get_length(tag), 5);
    CHECK("reply MR0", sot_GetMR(0), 100);
    CHECK("reply MR3", sot_GetMR(3), 103);
    CHECK("reply MR4", sot_GetMR(4), 104);
    CHECK("child saw the label", child_saw_label, 5);
    CHECK("child saw six words", child_saw_len, 6);
    CHECK("child saw MR3", child_saw_mr3, 13);
    CHECK("child saw MR4", child_saw_mr4, 14);
    CHECK("child saw MR5", child_saw_mr5, 15);
    CHECK("child saw the badge", child_badge, 7);
    CHECK("one capability arrived", child_slot40, 1);
    CHECK("...as a working capability in slot 40", sot_CNode_Delete(ROOT_CNODE, 40, 64), sot_NoError);

    /* exactly four words: the last one is MR3 (in the buffer here, in a register in the legacy API) */
    sot_SetMR(0, 70);
    sot_SetMR(1, 71);
    sot_SetMR(2, 72);
    sot_SetMR(3, 73);
    tag = sot_Call(EP_BADGED, sot_MessageInfo_new(4, 0, 0, 4));
    CHECK("length-4 message: child saw MR3", child_saw_mr3, 73);
    CHECK("length-4 message: child saw its length", child_saw_len, 4);

    /* the same, received by polling (NBRecv), as orch does */
    nb_mode = 1;
    sot_Yield();
    sot_SetMR(0, 80);
    sot_SetMR(1, 81);
    sot_SetMR(2, 82);
    sot_SetMR(3, 83);
    sot_SetMR(4, 84);
    tag = sot_Call(EP_BADGED, sot_MessageInfo_new(7, 0, 0, 5));
    CHECK("NBRecv: child saw MR3", child_saw_mr3, 83);
    CHECK("NBRecv: child saw MR4", child_saw_mr4, 84);

    /* the child is stopped, its registers read, then it goes on */
    CHECK("suspend", sot_TCB_Suspend(TCB), sot_NoError);
    CHECK("read its registers", sot_TCB_ReadRegisters(TCB, 0, 0, 20, &ctx), sot_NoError);
    CHECK("rip is in the child", ctx.rip >= (sot_word_t)child_entry && ctx.rip < (sot_word_t)child_entry + 512, 1);
    CHECK("resume", sot_TCB_Resume(TCB), sot_NoError);
    sot_SetMR(0, 1);
    tag = sot_Call(EP_BADGED, sot_MessageInfo_new(6, 0, 0, 1));
    CHECK("the child still answers after being stopped", sot_MessageInfo_get_label(tag), 9);

    /* ports */
    CHECK("issue an IO port capability", sot_X86_IOPortControl_Issue(sot_CapIOPortControl, 0x3f8, 0x3ff, ROOT_CNODE, 60, 64), sot_NoError);
    {
        sot_X86_IOPort_In8_t in = sot_X86_IOPort_In8(60, 0x3fd);

        CHECK("read the serial line status", in.error, sot_NoError);
        CHECK("...it is idle", in.result & 0x60, 0x60);
        CHECK("outside the range is refused", sot_X86_IOPort_In8(60, 0x60).error != sot_NoError, 1);
    }

    say("api: ");
    hex(checks);
    say(" checks, ");
    hex(failures);
    say(" failed\n");
    return (int)failures;
}
