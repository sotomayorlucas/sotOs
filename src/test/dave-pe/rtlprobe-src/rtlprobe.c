/*
 * daVE · rtlprobe.exe · la superficie de ntdll que kernelbase usa, medida por el camino REAL de un programa: la API publica de
 * kernel32/msvcrt (que reenvia o llama a ntdll), no la llamada directa a ntdll que hacen los oraculos.  mingw-w64 con su CRT.
 * Cada prueba imprime «rtlprobe: OK <nombre>» o «rtlprobe: FALLA <nombre> · <detalle>», y al final «rtlprobe: FIN <ok>/<total>».
 */
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int n_ok, n_tot;
static void res(int ok, const char *name, const char *why) { n_tot++; if (ok) n_ok++; printf("rtlprobe: %s %s%s%s\n", ok ? "OK" : "FALLA", name, ok ? "" : " · ", ok ? "" : why); }

static volatile LONG tp_hits, tp_wait_hits, tp_timer_hits, qu_hits, rw_hits, tq_hits;
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_WORK w) { (void)i; (void)w; InterlockedAdd(&tp_hits, (LONG)(LONG_PTR)ctx); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_TIMER t) { (void)i; (void)ctx; (void)t; InterlockedIncrement(&tp_timer_hits); }
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; if (r == WAIT_OBJECT_0) InterlockedIncrement(&tp_wait_hits); SetEvent((HANDLE)ctx); }
static DWORD WINAPI qu_cb(LPVOID ctx) { InterlockedIncrement(&qu_hits); SetEvent((HANDLE)ctx); return 0; }
static void CALLBACK rw_cb(PVOID ctx, BOOLEAN timedout) { if (!timedout) InterlockedIncrement(&rw_hits); SetEvent((HANDLE)ctx); }
static void CALLBACK tq_cb(PVOID ctx, BOOLEAN fired) { (void)fired; InterlockedIncrement(&tq_hits); SetEvent((HANDLE)ctx); }

static jmp_buf jb;
static void jump_back(void) { longjmp(jb, 42); }

typedef struct { SLIST_ENTRY e; int v; } __attribute__((aligned(16))) item_t;

int main(void)
{
    char why[200];
    /* setjmp/longjmp · msvcrt los toma de ntdll */
    { volatile int stage = 0; int r = setjmp(jb);
      if (r == 0) { stage = 1; jump_back(); }
      snprintf(why, sizeof why, "r=%d stage=%d", r, stage); res(r == 42 && stage == 1, "setjmp/longjmp", why); }
    /* EncodePointer/DecodePointer · kernel32 → ntdll.RtlEncodePointer */
    { void *p = (void *)&n_ok, *e = EncodePointer(p), *d = DecodePointer(e);
      snprintf(why, sizeof why, "p=%p e=%p d=%p", p, e, d); res(d == p && e != p, "EncodePointer", why); }
    /* SList · kernel32 → ntdll.RtlInterlocked*SList */
    { static SLIST_HEADER h __attribute__((aligned(16))); static item_t it[3];
      InitializeSListHead(&h);
      for (int i = 0; i < 3; ++i) { it[i].v = i; InterlockedPushEntrySList(&h, &it[i].e); }
      USHORT depth = QueryDepthSList(&h);
      item_t *top = (item_t *)InterlockedPopEntrySList(&h);
      PSLIST_ENTRY rest = InterlockedFlushSList(&h);
      snprintf(why, sizeof why, "depth=%u top=%d rest=%p after=%u", depth, top ? top->v : -1, (void *)rest, QueryDepthSList(&h));
      res(depth == 3 && top && top->v == 2 && rest == &it[1].e && QueryDepthSList(&h) == 0, "SList", why); }
    /* SetLastError · kernel32 → ntdll.RtlRestoreLastWin32Error */
    { SetLastError(1234); DWORD e = GetLastError(); snprintf(why, sizeof why, "%lu", e); res(e == 1234, "SetLastError", why); }
    /* el directorio actual */
    { wchar_t was[MAX_PATH], now[MAX_PATH];
      DWORD a = GetCurrentDirectoryW(MAX_PATH, was);
      BOOL s1 = SetCurrentDirectoryW(L"C:\\Windows");
      DWORD b = GetCurrentDirectoryW(MAX_PATH, now);
      SetLastError(0);
      BOOL s2 = SetCurrentDirectoryW(L"C:\\NoExisteEsto");
      DWORD e2 = GetLastError();
      snprintf(why, sizeof why, "antes=%ls (%lu) set=%d ahora=%ls (%lu) malo=%d err=%lu", was, a, s1, now, b, s2, e2);
      res(a > 0 && s1 && !wcscmp(now, L"C:\\Windows") && !s2 && (e2 == 2 || e2 == 3), "CurrentDirectory", why);
      SetCurrentDirectoryW(was); }
    /* SearchPath · RtlDosSearchPath_U */
    { wchar_t out[MAX_PATH]; wchar_t *fp = 0;
      DWORD n = SearchPathW(NULL, L"whoami", L".exe", MAX_PATH, out, &fp);
      snprintf(why, sizeof why, "n=%lu %ls", n, n ? out : L"");
      res(n > 0 && !_wcsicmp(out, L"C:\\Windows\\system32\\whoami.exe"), "SearchPath", why); }
    /* atomos globales · NtAddAtom/NtFindAtom/NtQueryInformationAtom/NtDeleteAtom */
    { ATOM a = GlobalAddAtomW(L"sotos-probe"), f = GlobalFindAtomW(L"SOTOS-PROBE");
      wchar_t nm[64] = { 0 }; UINT l = GlobalGetAtomNameW(a, nm, 64);
      ATOM d = GlobalDeleteAtom(a);
      snprintf(why, sizeof why, "a=%#x f=%#x nombre=%ls (%u) borrar=%u", a, f, nm, l, d);
      res(a >= 0xC000 && f == a && l == 11 && !wcscmp(nm, L"sotos-probe") && d == 0, "GlobalAtom", why); }
    /* FormatMessage del sistema · RtlFindMessage sobre la tabla de mensajes de kernelbase */
    { wchar_t msg[256] = { 0 };
      DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 2, 0, msg, 256, NULL);
      snprintf(why, sizeof why, "n=%lu err=%lu", n, GetLastError());
      if (n) printf("rtlprobe: · mensaje 2 = %ls", msg);
      res(n > 0, "FormatMessage", why); }
    /* hashes de ntdll · los que advapi32 y crypt32 reenvian */
    { HMODULE nt = GetModuleHandleW(L"ntdll.dll");
      void (WINAPI *init)(void *) = (void *)GetProcAddress(nt, "MD5Init");
      void (WINAPI *upd)(void *, const unsigned char *, unsigned) = (void *)GetProcAddress(nt, "MD5Update");
      void (WINAPI *fin)(void *) = (void *)GetProcAddress(nt, "MD5Final");
      unsigned char ctx[104]; char hex[33] = { 0 };
      if (init && upd && fin) { init(ctx); upd(ctx, (const unsigned char *)"abc", 3); fin(ctx); for (int i = 0; i < 16; ++i) sprintf(hex + 2 * i, "%02x", ctx[88 + i]); }
      res(!strcmp(hex, "900150983cd24fb0d6963f7d28e17f72"), "MD5", hex); }
    /* LZNT1 · ida y vuelta */
    { HMODULE nt = GetModuleHandleW(L"ntdll.dll");
      LONG (WINAPI *cmp)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID) = (void *)GetProcAddress(nt, "RtlCompressBuffer");
      LONG (WINAPI *dec)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG) = (void *)GetProcAddress(nt, "RtlDecompressBuffer");
      static unsigned char a[8000], c[9000], b[8000]; ULONG fc = 0, fd = 0; LONG s1 = -1, s2 = -1;
      for (int i = 0; i < 8000; ++i) a[i] = (unsigned char)("sotOs daVE "[i % 11]);
      if (cmp && dec) { s1 = cmp(2, a, 8000, c, sizeof c, 4096, &fc, b); s2 = dec(2, b, sizeof b, c, fc, &fd); }
      snprintf(why, sizeof why, "comp=%#lx %lu dec=%#lx %lu", s1, fc, s2, fd);
      res(!s1 && !s2 && fc < 8000 && fd == 8000 && !memcmp(a, b, 8000), "LZNT1", why); }
    /* semaforos */
    { HANDLE s = CreateSemaphoreW(NULL, 0, 2, NULL); LONG prev = -1;
      BOOL r = ReleaseSemaphore(s, 1, &prev); DWORD w = WaitForSingleObject(s, 0), w2 = WaitForSingleObject(s, 0);
      snprintf(why, sizeof why, "rel=%d prev=%ld w=%lu w2=%lu", r, prev, w, w2);
      res(s && r && prev == 0 && w == WAIT_OBJECT_0 && w2 == WAIT_TIMEOUT, "Semaphore", why); CloseHandle(s); }
    /* la maquina · IsWow64Process2 y GetProductInfo */
    { USHORT pm = 0xFFFF, nm = 0; BOOL ok = IsWow64Process2(GetCurrentProcess(), &pm, &nm); DWORD pt = 0;
      BOOL pi = GetProductInfo(10, 0, 0, 0, &pt);
      snprintf(why, sizeof why, "wow=%d proc=%#x nativa=%#x producto=%d %#lx", ok, pm, nm, pi, pt);
      res(ok && pm == 0 && nm == 0x8664 && pi && pt == 0x30, "Wow64/Producto", why); }
    /* EL POOL DE HILOS · Tp* por la API de Vista y la vieja de Windows 2000 */
    { PTP_WORK w = CreateThreadpoolWork(work_cb, (PVOID)5, NULL);
      for (int i = 0; i < 4; ++i) SubmitThreadpoolWork(w);
      WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w);
      snprintf(why, sizeof why, "hits=%ld", tp_hits); res(w && tp_hits == 20, "ThreadpoolWork", why); }
    { PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, NULL); FILETIME due; ULARGE_INTEGER u; u.QuadPart = (ULONGLONG)-200000; /* 20 ms */
      due.dwLowDateTime = u.LowPart; due.dwHighDateTime = u.HighPart;
      SetThreadpoolTimer(t, &due, 0, 0); BOOL set = IsThreadpoolTimerSet(t);
      for (int i = 0; i < 100 && !tp_timer_hits; ++i) Sleep(10);
      WaitForThreadpoolTimerCallbacks(t, FALSE); CloseThreadpoolTimer(t);
      snprintf(why, sizeof why, "set=%d hits=%ld", set, tp_timer_hits); res(set && tp_timer_hits == 1, "ThreadpoolTimer", why); }
    { HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL);
      PTP_WAIT w = CreateThreadpoolWait(wait_cb, done, NULL);
      SetThreadpoolWait(w, ev, NULL); SetEvent(ev);
      DWORD r = WaitForSingleObject(done, 2000);
      WaitForThreadpoolWaitCallbacks(w, FALSE); CloseThreadpoolWait(w);
      snprintf(why, sizeof why, "espera=%lu hits=%ld", r, tp_wait_hits); res(r == WAIT_OBJECT_0 && tp_wait_hits == 1, "ThreadpoolWait", why);
      CloseHandle(ev); CloseHandle(done); }
    { HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
      BOOL q = QueueUserWorkItem(qu_cb, done, WT_EXECUTEDEFAULT); DWORD r = WaitForSingleObject(done, 2000);
      snprintf(why, sizeof why, "q=%d espera=%lu hits=%ld", q, r, qu_hits); res(q && r == WAIT_OBJECT_0 && qu_hits == 1, "QueueUserWorkItem", why); CloseHandle(done); }
    { HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL), wh = NULL;
      BOOL ok = RegisterWaitForSingleObject(&wh, ev, rw_cb, done, INFINITE, WT_EXECUTEONLYONCE);
      SetEvent(ev); DWORD r = WaitForSingleObject(done, 2000); BOOL un = UnregisterWaitEx(wh, INVALID_HANDLE_VALUE);
      snprintf(why, sizeof why, "reg=%d espera=%lu hits=%ld unreg=%d", ok, r, rw_hits, un); res(ok && r == WAIT_OBJECT_0 && rw_hits == 1 && un, "RegisterWait", why);
      CloseHandle(ev); CloseHandle(done); }
    { HANDLE q = CreateTimerQueue(), t = NULL, done = CreateEventW(NULL, FALSE, FALSE, NULL);
      BOOL ok = CreateTimerQueueTimer(&t, q, tq_cb, done, 20, 0, WT_EXECUTEDEFAULT); DWORD r = WaitForSingleObject(done, 2000);
      BOOL del = DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE);
      snprintf(why, sizeof why, "cola=%p ok=%d espera=%lu hits=%ld borrar=%d", q, ok, r, tq_hits, del); res(q && ok && r == WAIT_OBJECT_0 && tq_hits == 1 && del, "TimerQueue", why);
      CloseHandle(done); }
    printf("rtlprobe: FIN %d/%d\n", n_ok, n_tot);
    return n_ok == n_tot ? 0 : 1;
}
