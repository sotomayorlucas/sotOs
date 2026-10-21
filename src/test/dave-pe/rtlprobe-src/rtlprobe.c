/*
 * daVE · rtlprobe.exe · la superficie de ntdll que kernelbase usa, medida por el camino REAL de un programa: la API publica de
 * kernel32/msvcrt (que reenvia o llama a ntdll), no la llamada directa a ntdll que hacen los oraculos.  mingw-w64 con su CRT.
 * Cada prueba imprime «rtlprobe: OK <nombre>» o «rtlprobe: FALLA <nombre> · <detalle>», y al final «rtlprobe: FIN <ok>/<total>».
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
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


typedef BOOL (WINAPI *init_ctx_fn)(void *, DWORD, CONTEXT **, DWORD *);
typedef BOOL (WINAPI *copy_ctx_fn)(CONTEXT *, DWORD, CONTEXT *);
typedef PVOID (WINAPI *resolve_dl_fn)(HMODULE, const void *, void *, void *, void *, ULONG);
typedef BOOL (WINAPI *apiset_fn)(const char *);
typedef struct { DWORD Attributes, DllNameRVA, ModuleHandleRVA, ImportAddressTableRVA, ImportNameTableRVA, Bound, Unload, Stamp; } dl_desc_t;
static dl_desc_t dl_desc; static HMODULE dl_hmod; static ULONGLONG dl_iat[1], dl_int[2];
static char dl_name[] = "kernel32.dll"; static struct { WORD hint; char name[16]; } dl_ibn = { 0, "GetTickCount" };
static FARPROC k32(const char *n) { return GetProcAddress(GetModuleHandleW(L"kernel32.dll"), n); }
static FARPROC kb(const char *n) { FARPROC f = GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), n); return f ? f : k32(n); }
static int sid_eq(PSID a, PSID b) { return a && b && EqualSid(a, b); }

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
    /* EL TOKEN DEL HILO · sin impersonar no hay (ERROR_NO_TOKEN); ImpersonateSelf le da una copia de impersonacion; RevertToSelf la quita */
    { HANDLE t = NULL; BOOL a = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t); DWORD e = GetLastError();
      BOOL is = ImpersonateSelf(SecurityImpersonation); HANDLE t2 = NULL; BOOL b = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t2);
      TOKEN_TYPE ty = 0; SECURITY_IMPERSONATION_LEVEL lv = 0; DWORD rl = 0;
      if (b) { GetTokenInformation(t2, TokenType, &ty, sizeof ty, &rl); GetTokenInformation(t2, TokenImpersonationLevel, &lv, sizeof lv, &rl); CloseHandle(t2); }
      BOOL rv = RevertToSelf(); HANDLE t3 = NULL; BOOL c = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t3);
      snprintf(why, sizeof why, "sin=%d/%lu imp=%d con=%d tipo=%d nivel=%d revert=%d despues=%d", a, e, is, b, ty, lv, rv, c);
      res(!a && e == ERROR_NO_TOKEN && is && b && ty == TokenImpersonation && lv == SecurityImpersonation && rv && !c, "TokenDelHilo", why); }
    /* EL CONTEXTO EXTENDIDO · InitializeContext mide y arma; sin XState, kernelbase reintenta sin CONTEXT_XSTATE y mide el legado (122
     * con buffer NULL, como Windows en una CPU sin AVX); CopyContext copia por banderas */
    { init_ctx_fn ic = (init_ctx_fn)kb("InitializeContext"); copy_ctx_fn cc = (copy_ctx_fn)kb("CopyContext");
      DWORD len = 0; BOOL a = ic && ic(NULL, CONTEXT_ALL, NULL, &len); DWORD e = GetLastError();
      static BYTE buf[0x600], buf2[0x600]; CONTEXT *c = NULL, *d = NULL; DWORD l2 = sizeof buf, l3 = sizeof buf2;
      BOOL b = ic && ic(buf, CONTEXT_ALL, &c, &l2), b2 = ic && ic(buf2, CONTEXT_CONTROL, &d, &l3);
      DWORD lx = 0; BOOL x = ic && ic(NULL, CONTEXT_ALL | CONTEXT_XSTATE, NULL, &lx); DWORD ex = GetLastError();
      BOOL cp = FALSE;
      if (b && b2 && cc) { c->Rip = 0x1234; c->Rax = 0x99; d->Rax = 0x55; cp = cc(d, CONTEXT_CONTROL, c); }
      snprintf(why, sizeof why, "medir=%d/%lu len=%#lx armar=%d flags=%#lx xstate=%d/%lu copiar=%d rip=%#llx rax=%#llx", a, e, len, b,
               c ? c->ContextFlags : 0, x, ex, cp, d ? d->Rip : 0, d ? d->Rax : 0);
      res(!a && e == ERROR_INSUFFICIENT_BUFFER && len == 0x4D0 + 0x20 + 7 && b && c->ContextFlags == CONTEXT_ALL && !x && ex == ERROR_INSUFFICIENT_BUFFER &&
          cp && d->Rip == 0x1234 && d->Rax == 0x55, "InitializeContext/CopyContext", why); }
    /* LOS CONTEXTOS DE ACTIVACION · sin manifiesto el activo es NULL; un manifiesto de verdad crea uno que se activa y se consulta; un
     * archivo que no es manifiesto no genera contexto; ninguna seccion se encuentra */
    { HANDLE cur = (HANDLE)1; BOOL g = GetCurrentActCtx(&cur);
      ACTCTXW ac = { sizeof ac }; ac.lpSource = L"C:\\no\\existe.manifest"; HANDLE bad = CreateActCtxW(&ac); DWORD eb = GetLastError();
      WCHAR me[MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH); ac.lpSource = me; HANDLE nom = CreateActCtxW(&ac); DWORD en = GetLastError();
      WCHAR man[MAX_PATH]; GetTempPathW(MAX_PATH, man); wcscat(man, L"rtlprobe.manifest");
      static const char X[] = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
                              "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
                              "<assemblyIdentity type=\"win32\" name=\"Sonda.Rtl\" version=\"1.0.0.0\" processorArchitecture=\"amd64\"/>\r\n</assembly>\r\n";
      HANDLE fh = CreateFileW(man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD wr = 0;
      if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, X, sizeof X - 1, &wr, NULL); CloseHandle(fh); }
      ac.lpSource = man; HANDLE h = CreateActCtxW(&ac);
      ULONG_PTR ck = 0; BOOL act = h != INVALID_HANDLE_VALUE && ActivateActCtx(h, &ck); HANDLE now = NULL; GetCurrentActCtx(&now);
      ACTCTX_SECTION_KEYED_DATA kd = { sizeof kd }; BOOL f = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"comctl32.dll", &kd);
      DWORD ef = GetLastError();
      ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION rl = { 0 }; SIZE_T got = 0;
      BOOL q = h != INVALID_HANDLE_VALUE && QueryActCtxW(0, h, NULL, RunlevelInformationInActivationContext, &rl, sizeof rl, &got);
      BOOL de = act && DeactivateActCtx(0, ck);
      if (now) ReleaseActCtx(now);
      if (h != INVALID_HANDLE_VALUE) ReleaseActCtx(h);
      if (nom != INVALID_HANDLE_VALUE) ReleaseActCtx(nom);
      DeleteFileW(man);
      snprintf(why, sizeof why, "activo=%d/%p falta=%p/%lu noman=%p/%lu crear=%p activar=%d ahora=%d buscar=%d/%lu query=%d/%u desactivar=%d", g, cur,
               bad, eb, nom, en, h, act, now == h, f, ef, q, (unsigned)got, de);
      res(g && !cur && bad == INVALID_HANDLE_VALUE && eb == ERROR_PATH_NOT_FOUND && nom == INVALID_HANDLE_VALUE && en == ERROR_SXS_CANT_GEN_ACTCTX &&
          h != INVALID_HANDLE_VALUE && act && now == h && !f && ef == ERROR_SXS_KEY_NOT_FOUND && q && got == sizeof rl && de, "ActCtx", why); }
    /* EL MONTON POR DENTRO · LFH activo (sin depurador), HeapWalk ve el bloque, GlobalHandle encuentra el handle de un bloque movible */
    { ULONG compat = 0; SIZE_T rl = 0; BOOL q = HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &compat, sizeof compat, &rl);
      void *p = HeapAlloc(GetProcessHeap(), 0, 1000); PROCESS_HEAP_ENTRY e = { 0 }; int n = 0, seen = 0;
      while (n < 100000 && HeapWalk(GetProcessHeap(), &e)) { ++n; if (e.lpData == p && e.cbData == 1000 && (e.wFlags & PROCESS_HEAP_ENTRY_BUSY)) seen = 1; }
      DWORD we = GetLastError(); HeapFree(GetProcessHeap(), 0, p);
      HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 100); void *gp = hg ? GlobalLock(hg) : NULL; HGLOBAL back = gp ? GlobalHandle(gp) : NULL;
      if (gp) GlobalUnlock(hg);
      if (hg) GlobalFree(hg);
      snprintf(why, sizeof why, "compat=%d/%lu walk=%d visto=%d fin=%lu global=%p lock=%p handle=%p", q, compat, n, seen, we, hg, gp, back);
      res(q && compat == 2 && seen && we == ERROR_NO_MORE_ITEMS && hg && gp && gp != (void *)hg && back == hg, "Heap", why); }
    /* LOS OBJETOS DE SEGURIDAD PRIVADOS · dueño del token, DACL por defecto del token; un hijo hereda la ACE OI del padre, traducida */
    { HANDLE tk = NULL; OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tk);
      GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0xF };
      PSECURITY_DESCRIPTOR sd = NULL; BOOL a = CreatePrivateObjectSecurity(NULL, NULL, &sd, FALSE, tk, &gm);
      PSID own = NULL; BOOL od; BOOL dp = FALSE, dd; PACL dacl = NULL;
      if (a) { GetSecurityDescriptorOwner(sd, &own, &od); GetSecurityDescriptorDacl(sd, &dp, &dacl, &dd); }
      BYTE ub[128]; DWORD rl = 0; GetTokenInformation(tk, TokenUser, ub, sizeof ub, &rl);
      BYTE pa[256]; SECURITY_DESCRIPTOR psd; SID_IDENTIFIER_AUTHORITY wa = SECURITY_WORLD_SID_AUTHORITY; PSID world = NULL;
      AllocateAndInitializeSid(&wa, 1, 0, 0, 0, 0, 0, 0, 0, 0, &world);
      InitializeAcl((PACL)pa, sizeof pa, ACL_REVISION); AddAccessAllowedAceEx((PACL)pa, ACL_REVISION, OBJECT_INHERIT_ACE, GENERIC_READ, world);
      InitializeSecurityDescriptor(&psd, SECURITY_DESCRIPTOR_REVISION); SetSecurityDescriptorDacl(&psd, TRUE, (PACL)pa, FALSE);
      SetSecurityDescriptorOwner(&psd, ((TOKEN_USER *)ub)->User.Sid, FALSE);
      PSECURITY_DESCRIPTOR ch = NULL; BOOL b = CreatePrivateObjectSecurity(&psd, NULL, &ch, FALSE, tk, &gm);
      BOOL cp = FALSE, cd; PACL cacl = NULL; ACCESS_ALLOWED_ACE *ace = NULL;
      if (b) { GetSecurityDescriptorDacl(ch, &cp, &cacl, &cd); if (cacl && cacl->AceCount) GetAce(cacl, 0, (void **)&ace); }
      snprintf(why, sizeof why, "crear=%d dueño=%d dacl=%d/%d hijo=%d aces=%d flags=%#x mask=%#lx", a, sid_eq(own, ((TOKEN_USER *)ub)->User.Sid), dp,
               dacl ? dacl->AceCount : -1, b, cacl ? cacl->AceCount : -1, ace ? ace->Header.AceFlags : 0xFF, ace ? ace->Mask : 0);
      res(a && sid_eq(own, ((TOKEN_USER *)ub)->User.Sid) && dp && dacl && dacl->AceCount == 3 && b && cacl && cacl->AceCount == 1 && ace &&
          ace->Header.AceFlags == INHERITED_ACE && ace->Mask == 0x1 && sid_eq(&ace->SidStart, world), "PrivateObjectSecurity", why);
      if (sd) DestroyPrivateObjectSecurity(&sd);
      if (ch) DestroyPrivateObjectSecurity(&ch);
      FreeSid(world); CloseHandle(tk); }
    /* LAS ACE DE OBJETO · ACL de revision DS, tipo 5 con el GUID del tipo de objeto */
    { BYTE ab[256]; GUID g = { 0xbf967aba, 0x0de6, 0x11d0, { 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2 } };
      SID_IDENTIFIER_AUTHORITY wa = SECURITY_WORLD_SID_AUTHORITY; PSID world = NULL; AllocateAndInitializeSid(&wa, 1, 0, 0, 0, 0, 0, 0, 0, 0, &world);
      BOOL i = InitializeAcl((PACL)ab, sizeof ab, ACL_REVISION_DS);
      BYTE ab2[64]; InitializeAcl((PACL)ab2, sizeof ab2, ACL_REVISION);
      BOOL lo = AddAccessAllowedObjectAce((PACL)ab2, ACL_REVISION, 0, 0x10, &g, NULL, world); DWORD el = GetLastError();   /* ACL no-DS */
      BOOL a = AddAccessAllowedObjectAce((PACL)ab, ACL_REVISION_DS, 0, 0x10, &g, NULL, world);
      ACCESS_ALLOWED_OBJECT_ACE *ace = NULL; if (a) GetAce((PACL)ab, 0, (void **)&ace);
      snprintf(why, sizeof why, "init=%d rev2=%d/%lu add=%d tipo=%d tam=%d flags=%#lx guid=%d", i, lo, el, a, ace ? ace->Header.AceType : -1,
               ace ? ace->Header.AceSize : -1, ace ? ace->Flags : 0, ace ? !memcmp(&ace->ObjectType, &g, 16) : 0);
      res(i && !lo && a && ace && ace->Header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE && ace->Header.AceSize == 12 + 16 + 12 &&
          ace->Flags == ACE_OBJECT_TYPE_PRESENT && !memcmp(&ace->ObjectType, &g, 16), "ObjectAce", why); FreeSid(world); }
    /* NORMALIZACION · NFD separa la tilde, NFC la junta, NFKC deshace los anchos completos */
    { WCHAR d[32], c[32], k[32]; int nd = NormalizeString(NormalizationD, L"Caf\u00e9", -1, d, 32);
      int nc = NormalizeString(NormalizationC, d, -1, c, 32); int nk = NormalizeString(NormalizationKC, L"\uff46\uff55\uff4c\uff4c\ufb01", -1, k, 32);
      BOOL isn = IsNormalizedString(NormalizationC, L"Cafe\u0301", 5);
      snprintf(why, sizeof why, "nfd=%d %04x,%04x nfc=%d %04x nfkc=%d %ls esC=%d", nd, nd > 4 ? d[3] : 0, nd > 4 ? d[4] : 0, nc, nc > 3 ? c[3] : 0, nk, nk > 0 ? k : L"", isn);
      res(nd == 6 && d[3] == 'e' && d[4] == 0x301 && nc == 5 && c[3] == 0xe9 && nk == 7 && !wcscmp(k, L"fullfi") && !isn, "NormalizeString", why); }
    /* IDN · punycode de ida y vuelta (RFC 3492: bücher → bcher-kva) */
    { WCHAR a[64], u[64]; int na = IdnToAscii(0, L"b\u00fccher.example", -1, a, 64), nu = na > 0 ? IdnToUnicode(0, a, -1, u, 64) : 0;
      int nm = IdnToAscii(0, L"Ma\u00f1ana.com", -1, a + 32, 32);
      snprintf(why, sizeof why, "ascii=%d %ls unicode=%d manana=%d %ls", na, na > 0 ? a : L"", nu, nm, nm > 0 ? a + 32 : L"");
      res(na > 0 && !wcscmp(a, L"xn--bcher-kva.example") && nu > 0 && !wcscmp(u, L"b\u00fccher.example") && nm > 0 && !wcscmp(a + 32, L"xn--maana-pta.com"),
          "Idn", why); }
    /* LA CARGA DIFERIDA · un descriptor armado sobre la imagen propia: carga kernel32, resuelve GetTickCount y lo escribe en el IAT */
    { HMODULE base = GetModuleHandleW(NULL); resolve_dl_fn rd = (resolve_dl_fn)kb("ResolveDelayLoadedAPI");
      #define RVA(x) ((DWORD)((BYTE *)(x) - (BYTE *)base))
      dl_desc.Attributes = 1; dl_desc.DllNameRVA = RVA(dl_name); dl_desc.ModuleHandleRVA = RVA(&dl_hmod);
      dl_desc.ImportAddressTableRVA = RVA(dl_iat); dl_desc.ImportNameTableRVA = RVA(dl_int); dl_int[0] = RVA(&dl_ibn);
      void *r = rd ? rd(base, &dl_desc, NULL, NULL, &dl_iat[0], 0) : NULL; FARPROC want = k32("GetTickCount");
      snprintf(why, sizeof why, "fn=%p r=%p quiero=%p iat=%#llx hmod=%p", (void *)rd, r, (void *)want, dl_iat[0], (void *)dl_hmod);
      res(rd && r == (void *)want && dl_iat[0] == (ULONGLONG)want && dl_hmod == GetModuleHandleW(L"kernel32.dll"), "DelayLoad", why); }
    /* LOS CONJUNTOS DE API · un contrato core esta, uno inventado no */
    { apiset_fn ai = (apiset_fn)kb("IsApiSetImplemented");
      BOOL a = ai && ai("api-ms-win-core-file-l1-2-0"), b = ai && ai("api-ms-win-core-inventado"), c = ai && ai("cualquier-cosa");
      snprintf(why, sizeof why, "fn=%p core=%d inventado=%d otro=%d", (void *)ai, a, b, c); res(ai && a && !b && !c, "IsApiSetImplemented", why); }
    /* LA PILA · CaptureStackBackTrace devuelve la vuelta a main primero y sigue hacia el arranque del CRT */
    { void *fr[16]; DWORD h = 0; USHORT n = CaptureStackBackTrace(0, 16, fr, &h);
      BYTE *b = (BYTE *)GetModuleHandleW(NULL); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
      int in = n > 0 && (BYTE *)fr[0] >= b && (BYTE *)fr[0] < b + nt->OptionalHeader.SizeOfImage;
      DWORD sum = 0; for (USHORT i = 0; i < n; ++i) sum += (DWORD)(ULONG_PTR)fr[i];
      snprintf(why, sizeof why, "n=%u [0]=%p en_exe=%d hash=%d", n, n ? fr[0] : NULL, in, h == sum);
      res(n >= 2 && in && h == sum, "CaptureStackBackTrace", why); }
    /* WOW64 en un proceso de 64 bits · no hay redireccion que apagar */
    { PVOID old = NULL; BOOL a = Wow64DisableWow64FsRedirection(&old); DWORD e = GetLastError();
      snprintf(why, sizeof why, "apagar=%d err=%lu", a, e); res(!a && e == ERROR_INVALID_FUNCTION, "Wow64FsRedirection", why); }
    /* EL PROPIO EJECUTABLE · existe en la ruta que dice GetModuleFileName, se lee entero (MZ, y su tamaño es el de la imagen en disco: la
     * cabecera dice donde termina la ultima seccion) y no se puede abrir para escribir porque esta mapeado */
    { WCHAR me[MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH);
      HANDLE f = CreateFileW(me, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); DWORD eo = GetLastError();
      BYTE hd[2] = { 0 }; DWORD got = 0, sz = 0; BOOL rd = FALSE;
      if (f != INVALID_HANDLE_VALUE) { rd = ReadFile(f, hd, 2, &got, NULL); sz = GetFileSize(f, NULL); CloseHandle(f); }
      BYTE *b = (BYTE *)GetModuleHandleW(NULL); IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
      IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nt); DWORD end = 0;
      for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) if (sh[i].PointerToRawData + sh[i].SizeOfRawData > end) end = sh[i].PointerToRawData + sh[i].SizeOfRawData;
      HANDLE w = CreateFileW(me, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); DWORD ew = GetLastError();
      if (w != INVALID_HANDLE_VALUE) CloseHandle(w);
      snprintf(why, sizeof why, "abrir=%d/%lu leer=%d %c%c tam=%lu fin_secciones=%lu escribir=%d/%lu", f != INVALID_HANDLE_VALUE, eo, rd, hd[0], hd[1],
               sz, end, w != INVALID_HANDLE_VALUE, ew);
      res(f != INVALID_HANDLE_VALUE && rd && got == 2 && hd[0] == 'M' && hd[1] == 'Z' && sz >= end && w == INVALID_HANDLE_VALUE &&
          ew == ERROR_SHARING_VIOLATION, "PropioExe", why); }
    /* ── ETAPA 4 · las syscalls que eran el stub de la tabla 26100 ── */
    /* TIMERS · SetWaitableTimer arma, la espera vuelve al vencer, CancelWaitableTimer desarma */
    { HANDLE t = CreateWaitableTimerW(NULL, TRUE, NULL); LARGE_INTEGER due; due.QuadPart = -300000;   /* 30 ms */
      BOOL s1 = SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE); DWORD w1 = WaitForSingleObject(t, 3000);
      due.QuadPart = -600000000LL; BOOL s2 = SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE); BOOL cn = CancelWaitableTimer(t);
      DWORD w2 = WaitForSingleObject(t, 0);
      snprintf(why, sizeof why, "set=%d espera=%lu rearmar=%d cancelar=%d espera2=%lu", s1, w1, s2, cn, w2);
      res(t && s1 && w1 == WAIT_OBJECT_0 && s2 && cn && w2 == WAIT_TIMEOUT, "WaitableTimer", why); CloseHandle(t); }
    /* JOBS · un .exe lanzado desde el Explorador no esta en un job; asignarse lo mete; la contabilidad lo cuenta */
    { BOOL in0 = TRUE; BOOL q0 = IsProcessInJob(GetCurrentProcess(), NULL, &in0);
      HANDLE j = CreateJobObjectW(NULL, NULL); BOOL as = AssignProcessToJobObject(j, GetCurrentProcess());
      BOOL in1 = FALSE; IsProcessInJob(GetCurrentProcess(), j, &in1);
      JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc; memset(&acc, 0, sizeof acc);
      BOOL qa = QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &acc, sizeof acc, NULL);
      snprintf(why, sizeof why, "antes=%d/%d asignar=%d despues=%d cont=%d procesos=%lu activos=%lu", q0, in0, as, in1, qa, acc.TotalProcesses, acc.ActiveProcesses);
      res(q0 && !in0 && j && as && in1 && qa && acc.TotalProcesses == 1 && acc.ActiveProcesses == 1, "Jobs", why); }
    /* ACCESSCHECK · con una ACE que permite a Usuarios leer: concede la lectura y niega la escritura; una ACE que niega a Todos gana */
    { GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
      BYTE sdb[256]; SECURITY_DESCRIPTOR *sd = (SECURITY_DESCRIPTOR *)sdb; InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
      BYTE ab[128]; PACL acl = (PACL)ab; InitializeAcl(acl, sizeof ab, ACL_REVISION);
      SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY, wa = SECURITY_WORLD_SID_AUTHORITY; PSID users = NULL, world = NULL;
      AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &users);
      AllocateAndInitializeSid(&wa, 1, 0, 0, 0, 0, 0, 0, 0, 0, &world);
      AddAccessAllowedAce(acl, ACL_REVISION, FILE_GENERIC_READ, users);
      SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE); SetSecurityDescriptorOwner(sd, world, FALSE); SetSecurityDescriptorGroup(sd, world, FALSE);
      ImpersonateSelf(SecurityImpersonation); HANDLE tk = NULL; OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tk);
      BYTE ps[64]; DWORD psl = sizeof ps, gr = 0, gw = 0; BOOL st1 = FALSE, st2 = TRUE;
      BOOL a1 = AccessCheck(sd, tk, GENERIC_READ, &gm, (PPRIVILEGE_SET)ps, &psl, &gr, &st1);
      psl = sizeof ps; BOOL a2 = AccessCheck(sd, tk, GENERIC_WRITE, &gm, (PPRIVILEGE_SET)ps, &psl, &gw, &st2);
      BYTE ab2[128]; PACL acl2 = (PACL)ab2; InitializeAcl(acl2, sizeof ab2, ACL_REVISION);
      AddAccessDeniedAce(acl2, ACL_REVISION, FILE_READ_DATA, world); AddAccessAllowedAce(acl2, ACL_REVISION, FILE_GENERIC_READ, users);
      SetSecurityDescriptorDacl(sd, TRUE, acl2, FALSE); DWORD g3 = 0; BOOL st3 = TRUE; psl = sizeof ps;
      BOOL a3 = AccessCheck(sd, tk, GENERIC_READ, &gm, (PPRIVILEGE_SET)ps, &psl, &g3, &st3);
      PRIVILEGE_SET pv = { 1, PRIVILEGE_SET_ALL_NECESSARY }; LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &pv.Privilege[0].Luid);
      BOOL hp = FALSE; BOOL pc = PrivilegeCheck(tk, &pv, &hp);
      RevertToSelf(); if (tk) CloseHandle(tk);
      snprintf(why, sizeof why, "leer=%d/%d/%#lx escribir=%d/%d negada=%d/%d privilegio=%d/%d", a1, st1, gr, a2, st2, a3, st3, pc, hp);
      res(a1 && st1 && gr == FILE_GENERIC_READ && a2 && !st2 && a3 && !st3 && pc && hp, "AccessCheck/PrivilegeCheck", why);
      FreeSid(users); FreeSid(world); }
    { LUID a, b; BOOL ok = AllocateLocallyUniqueId(&a) && AllocateLocallyUniqueId(&b);
      BYTE sd[512]; DWORD need = 0; BOOL gs = GetKernelObjectSecurity(GetCurrentProcess(), OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd, sizeof sd, &need);
      PSID own = NULL; BOOL od; if (gs) GetSecurityDescriptorOwner(sd, &own, &od);
      snprintf(why, sizeof why, "luid=%lu,%lu seg=%d dueño=%d", a.LowPart, b.LowPart, gs, own != NULL);
      res(ok && b.LowPart == a.LowPart + 1 && a.LowPart > 0x10000 && gs && own, "LUID/KernelObjectSecurity", why); }
    /* ARCHIVOS Y REGISTRO */
    { WCHAR p[MAX_PATH]; GetTempPathW(MAX_PATH, p); wcscat(p, L"rtlprobe.lock");
      HANDLE f = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD wr = 0; WriteFile(f, "abcdefgh", 8, &wr, NULL);
      BOOL lk = LockFile(f, 0, 0, 4, 0), ul = UnlockFile(f, 0, 0, 4, 0); BOOL ce = CancelIoEx(f, NULL); DWORD ece = GetLastError();
      CloseHandle(f); DeleteFileW(p);
      HKEY k = NULL; RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); LONG sv = RegSaveKeyW(k, L"C:\\Users\\Public\\x.hiv", NULL); if (k) RegCloseKey(k);
      snprintf(why, sizeof why, "lock=%d unlock=%d cancelioex=%d/%lu regsave=%ld", lk, ul, ce, ece, sv);
      res(lk && ul && !ce && ece == ERROR_NOT_FOUND && sv == ERROR_PRIVILEGE_NOT_HELD, "LockFile/CancelIoEx/RegSaveKey", why); }
    /* EL CONTEXTO DEL HILO · DR0-3 en cero; un DR0 que el programa pone vuelve tal cual (virtual) */
    { CONTEXT c0; memset(&c0, 0, sizeof c0); c0.ContextFlags = CONTEXT_DEBUG_REGISTERS | CONTEXT_CONTROL; BOOL g0 = GetThreadContext(GetCurrentThread(), &c0);
      CONTEXT c1; memset(&c1, 0, sizeof c1); c1.ContextFlags = CONTEXT_DEBUG_REGISTERS; c1.Dr0 = 0x401000; c1.Dr7 = 1;
      BOOL s1 = SetThreadContext(GetCurrentThread(), &c1);
      CONTEXT c2; memset(&c2, 0, sizeof c2); c2.ContextFlags = CONTEXT_DEBUG_REGISTERS; BOOL g2 = GetThreadContext(GetCurrentThread(), &c2);
      c1.Dr0 = 0; c1.Dr7 = 0; SetThreadContext(GetCurrentThread(), &c1);
      snprintf(why, sizeof why, "get=%d dr0=%llx rip=%llx rsp=%llx set=%d get2=%d dr0=%llx dr7=%llx", g0, c0.Dr0, c0.Rip, c0.Rsp, s1, g2, c2.Dr0, c2.Dr7);
      res(g0 && !c0.Dr0 && !c0.Dr7 && c0.Rip && c0.Rsp && s1 && g2 && c2.Dr0 == 0x401000 && c2.Dr7 == 1, "Get/SetThreadContext", why); }
    /* ENERGIA Y EJECUCION · un escritorio enchufado y sin bateria; el estado anterior vuelve */
    { SYSTEM_POWER_STATUS ps; BOOL p = GetSystemPowerStatus(&ps);
      EXECUTION_STATE e1 = SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED), e2 = SetThreadExecutionState(ES_CONTINUOUS);
      HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), ev2 = CreateEventW(NULL, FALSE, TRUE, NULL); DWORD sw = SignalObjectAndWait(ev, ev2, 1000, FALSE);
      DWORD after = WaitForSingleObject(ev, 0);
      snprintf(why, sizeof why, "energia=%d ac=%u bateria=%#x exec=%#lx/%#lx signal&wait=%lu señalado=%lu", p, ps.ACLineStatus, ps.BatteryFlag, e1, e2, sw, after);
      res(p && ps.ACLineStatus == 1 && (ps.BatteryFlag & 128) && e2 == (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) && sw == WAIT_OBJECT_0 && after == WAIT_OBJECT_0,
          "Power/ExecutionState/SignalObjectAndWait", why); CloseHandle(ev); CloseHandle(ev2); }
    printf("rtlprobe: FIN %d/%d\n", n_ok, n_tot);
    return n_ok == n_tot ? 0 : 1;
}
