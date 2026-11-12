/* daVE · SEH de x64 · sehtest.exe · __try/__except/__finally de C como los arma el compilador: .seh_handler __C_specific_handler y
 * una SCOPE_TABLE en .xdata (mingw no tiene la sintaxis __try; esta es la forma de sus macros __try1/__except1 de excpt.h, con
 * etiquetas propias para poder usarla mas de una vez).  Cada caso imprime OK o FALLA y al final el veredicto. */
#include <windows.h>
#include <stdio.h>

#define TRY_EXCEPT(id, filter) __asm__ __volatile__ ( \
    ".l_s" #id ":\n\t.seh_handler __C_specific_handler, @except\n\t.seh_handlerdata\n\t.long 1\n" \
    "\t.rva .l_s" #id ", .l_e" #id ", " #filter ", .l_e" #id "\n\t.text\n")
#define TRY_FINALLY(id, fin) __asm__ __volatile__ ( \
    ".l_s" #id ":\n\t.seh_handler __C_specific_handler, @unwind\n\t.seh_handlerdata\n\t.long 1\n" \
    "\t.rva .l_s" #id ", .l_e" #id ", " #fin "\n\t.long 0\n\t.text\n")
#define TRY_END(id) __asm__ __volatile__ ("\tnop\n.l_e" #id ": nop\n")

static volatile int g_fail, g_filter_hits, g_finally, g_order;
static volatile DWORD g_code; static volatile ULONG_PTR g_p0, g_p1;
static void check(const char *what, int ok) { printf("sehtest: %-58s %s\n", what, ok ? "OK" : "FALLA"); if (!ok) g_fail++; }

LONG filter_exec(EXCEPTION_POINTERS *ep, ULONG64 frame)
{
    (void)frame;
    g_filter_hits++; g_code = ep->ExceptionRecord->ExceptionCode;
    if (ep->ExceptionRecord->NumberParameters >= 2) { g_p0 = ep->ExceptionRecord->ExceptionInformation[0]; g_p1 = ep->ExceptionRecord->ExceptionInformation[1]; }
    return EXCEPTION_EXECUTE_HANDLER;
}
LONG filter_continue(EXCEPTION_POINTERS *ep, ULONG64 frame) { (void)frame; g_filter_hits++; g_code = ep->ExceptionRecord->ExceptionCode; return EXCEPTION_CONTINUE_EXECUTION; }
void finally_mark(BOOLEAN abnormal, ULONG64 frame) { (void)frame; g_finally = abnormal ? 2 : 1; g_order = g_filter_hits ? 2 : 1; }

__attribute__((noinline)) static void deep2(volatile int *p) { *p = 42; }                       /* el fault, dos marcos abajo */
__attribute__((noinline)) static void deep1(volatile int *p) { deep2(p); __asm__ volatile(""); }

__attribute__((noinline)) static int case_av(void)
{
    volatile int reached = 0;
    TRY_EXCEPT(1, filter_exec);
    deep1((volatile int *)0x10);
    reached = 1;
    TRY_END(1);
    return reached;
}
__attribute__((noinline)) static int case_raise(void)
{
    volatile int reached = 0;
    TRY_EXCEPT(2, filter_exec);
    ULONG_PTR args[2] = { 0x1234, 0x5678 };
    RaiseException(0xE0000001, 0, 2, args);
    reached = 1;
    TRY_END(2);
    return reached;
}
__attribute__((noinline)) static int case_continue(void)
{
    volatile int after = 0;
    TRY_EXCEPT(3, filter_continue);
    RaiseException(0xE0000002, 0, 0, NULL);
    after = 1;                                         /* CONTINUE_EXECUTION: RaiseException VUELVE y se llega aca */
    TRY_END(3);
    return after;
}
__attribute__((noinline)) static void mid_with_finally(void)
{
    TRY_FINALLY(4, finally_mark);
    deep1((volatile int *)0x20);
    TRY_END(4);
}
__attribute__((noinline)) static int case_finally(void)
{
    volatile int reached = 0;
    TRY_EXCEPT(5, filter_exec);
    mid_with_finally();
    reached = 1;
    TRY_END(5);
    return reached;
}
__attribute__((noinline)) static int walk_stack(void)
{
    CONTEXT ctx; RtlCaptureContext(&ctx);
    HMODULE self = GetModuleHandleA(NULL);
    int frames = 0, in_exe = 0;
    for (; frames < 32 && ctx.Rip; ++frames) {
        DWORD64 base = 0; PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
        if (base == (DWORD64)self) in_exe++;
        if (!f) break;
        void *data; DWORD64 frame;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, f, &ctx, &data, &frame, NULL);
    }
    printf("sehtest: caminata · %d marcos, %d en el .exe\n", frames, in_exe);
    return in_exe;
}
__attribute__((noinline)) static int walk1(void) { int r = walk_stack(); __asm__ volatile(""); return r; }

int main(void)
{
    g_filter_hits = 0;
    int r = case_av();
    check("access violation dos marcos abajo, atrapado por __except", r == 0 && g_filter_hits == 1 && g_code == 0xC0000005);
    g_filter_hits = 0; g_p0 = g_p1 = 0;
    r = case_raise();
    check("RaiseException con parametros, atrapada", r == 0 && g_code == 0xE0000001 && g_p0 == 0x1234 && g_p1 == 0x5678);
    g_filter_hits = 0;
    r = case_continue();
    check("filtro CONTINUE_EXECUTION: RaiseException vuelve", r == 1 && g_filter_hits == 1 && g_code == 0xE0000002);
    g_filter_hits = 0; g_finally = 0; g_order = 0;
    r = case_finally();
    check("__finally de un marco intermedio corre en el unwind", r == 0 && g_finally == 2);
    check("y corre DESPUES del filtro y ANTES de volver al __except", g_order == 2);
    check("caminata de pila con RtlCaptureContext/RtlVirtualUnwind", walk1() >= 3);
    printf("sehtest: veredicto %s (%d fallas)\n", g_fail ? "FALLA" : "OK", g_fail);
    return g_fail;
}
