/*
 * daVE · evadeprobe.exe · lo que una muestra evasiva pregunta ANTES de decidir si corre, por la API publica (kernel32/advapi32/ntdll)
 * y sin interfaz grafica.  Son las comprobaciones de las baterias publicas (pafish, al-khaser) que no necesitan user32: depurador,
 * maquina chica, encendida hace poco, nombres de sandbox, zona horaria que no cuadra con el idioma, relojes acelerados, herramientas
 * de analisis corriendo, DLL de sandbox cargadas, rastros de VM en registro y disco, ninguna actividad de usuario, Wine.
 *
 * Cada una imprime «evadeprobe: LIMPIO <nombre>» o «evadeprobe: DELATA <nombre> · <detalle>», y al final «evadeprobe: FIN <limpias>/<total>».
 * Bajo la politica «sandbox limpio» de daVE tienen que salir todas limpias: cada DELATA es una razon por la que una muestra real no se
 * hubiera detonado.  mingw-w64 con su CRT; codigo propio (no copiado de ninguna bateria).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <intrin.h>
#include <math.h>
#include <stdlib.h>

static int n_ok, n_tot;
static void res(int clean, const char *name, const char *why)
{ n_tot++; if (clean) n_ok++; printf("evadeprobe: %s %s%s%s\n", clean ? "LIMPIO" : "DELATA", name, clean ? "" : " · ", clean ? "" : why); }

typedef LONG (NTAPI *nqip_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *nqsi_fn)(ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *rgv_fn)(OSVERSIONINFOW *);

static int reg_exists(HKEY root, const char *path)
{ HKEY k; if (RegOpenKeyExA(root, path, 0, KEY_READ, &k) == ERROR_SUCCESS) { RegCloseKey(k); return 1; } return 0; }

static int file_exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }

static int ieq_any(const wchar_t *s, const wchar_t *const *list)
{ for (int i = 0; list[i]; ++i) if (!_wcsicmp(s, list[i])) return 1; return 0; }

static int count_files(const wchar_t *dir)
{
    wchar_t pat[MAX_PATH]; _snwprintf(pat, MAX_PATH, L"%ls\\*", dir);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do { if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) ++n; } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

int main(void)
{
    char why[256];
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    nqip_fn nqip = (nqip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    nqsi_fn nqsi = (nqsi_fn)GetProcAddress(nt, "NtQuerySystemInformation");

    /* ── el depurador ── */
    res(!IsDebuggerPresent(), "IsDebuggerPresent", "dice que hay depurador");
    { BOOL r = FALSE; BOOL ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &r);
      snprintf(why, sizeof why, "ok=%d remoto=%d", ok, r); res(ok && !r, "CheckRemoteDebuggerPresent", why); }
    if (nqip) {
        ULONG_PTR port = 1; LONG s1 = nqip(GetCurrentProcess(), 7, &port, sizeof port, NULL);            /* ProcessDebugPort */
        HANDLE obj = (HANDLE)1; LONG s2 = nqip(GetCurrentProcess(), 30, &obj, sizeof obj, NULL);          /* ProcessDebugObjectHandle */
        ULONG flags = 0; LONG s3 = nqip(GetCurrentProcess(), 31, &flags, sizeof flags, NULL);            /* ProcessDebugFlags */
        snprintf(why, sizeof why, "port=%#lx/%#lx objeto=%#lx/%p flags=%#lx/%lu", (unsigned long)s1, (unsigned long)port,
                 (unsigned long)s2, obj, (unsigned long)s3, flags);
        res(s1 == 0 && port == 0 && s2 == (LONG)0xC0000353 && s3 == 0 && flags == 1, "NtQueryInformationProcess(debug)", why);
    }
    { unsigned char *peb = (unsigned char *)__readgsqword(0x60);
      ULONG ngf = *(ULONG *)(peb + 0xBC);
      snprintf(why, sizeof why, "NtGlobalFlag=%#lx", ngf); res((ngf & 0x70) == 0, "PEB.NtGlobalFlag", why);
      /* las banderas del monton: Flags (+0x70) = HEAP_GROWABLE (2) y ForceFlags (+0x74) = 0 en un proceso sin depurador.  Un handle
       * de monton que ni se puede leer es peor que unas banderas raras: se mira primero si esta mapeado. */
      unsigned char *heap = *(unsigned char **)(peb + 0x30);
      MEMORY_BASIC_INFORMATION mbi; SIZE_T q = VirtualQuery(heap, &mbi, sizeof mbi);
      if (!q || mbi.State != MEM_COMMIT) { snprintf(why, sizeof why, "PEB.ProcessHeap=%p no esta mapeado", heap); res(0, "Heap.Flags", why); }
      else { ULONG fl = *(ULONG *)(heap + 0x70), ff = *(ULONG *)(heap + 0x74);
             snprintf(why, sizeof why, "Flags=%#lx ForceFlags=%#lx", fl, ff); res((fl & ~2u) == 0 && ff == 0, "Heap.Flags", why); } }
    { CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      BOOL ok = GetThreadContext(GetCurrentThread(), &c);
      snprintf(why, sizeof why, "ok=%d err=%lu DR0..3=%llx %llx %llx %llx DR7=%llx", ok, ok ? 0 : GetLastError(), c.Dr0, c.Dr1, c.Dr2, c.Dr3, c.Dr7);
      res(ok && !c.Dr0 && !c.Dr1 && !c.Dr2 && !c.Dr3 && !(c.Dr7 & 0xFF), "GetThreadContext(DR0-3)", why); }
    if (nqsi) {
        struct { BOOLEAN enabled, not_present; } kd = { 1, 0 }; LONG s = nqsi(35, &kd, sizeof kd, NULL);   /* SystemKernelDebuggerInformation */
        snprintf(why, sizeof why, "st=%#lx habilitado=%d ausente=%d", (unsigned long)s, kd.enabled, kd.not_present);
        res(s == 0 && !kd.enabled && kd.not_present, "SystemKernelDebuggerInformation", why);
    }

    /* ── la maquina ── */
    { ULONGLONG up = GetTickCount64() / 60000ull; snprintf(why, sizeof why, "%llu min", up); res(up >= 20, "Uptime >= 20 min", why); }
    { SYSTEM_INFO si; GetSystemInfo(&si); MEMORYSTATUSEX ms = { sizeof ms }; GlobalMemoryStatusEx(&ms);
      snprintf(why, sizeof why, "cpu=%lu ram=%llu MiB", si.dwNumberOfProcessors, ms.ullTotalPhys >> 20);
      res(si.dwNumberOfProcessors >= 2, "CPU >= 2", why); res(ms.ullTotalPhys >= (4ull << 30) - (256ull << 20), "RAM >= 4 GiB", why); }
    { ULARGE_INTEGER fa, tot, fr; BOOL ok = GetDiskFreeSpaceExW(L"C:\\", &fa, &tot, &fr);
      snprintf(why, sizeof why, "ok=%d total=%llu GiB libre=%llu GiB", ok, tot.QuadPart >> 30, fr.QuadPart >> 30);
      res(ok && tot.QuadPart >= (60ull << 30), "Disco >= 60 GiB", why); }

    /* ── la identidad ── */
    { static const wchar_t *const BAD[] = { L"sandbox", L"malware", L"virus", L"sample", L"test", L"john", L"user", L"currentuser",
                                            L"vmware", L"cuckoo", L"analysis", L"maltest", L"admin", L"administrator", L"tester", L"emily", NULL };
      wchar_t u[128] = L"", c[128] = L""; DWORD nu = 128, nc = 128;
      GetUserNameW(u, &nu); GetComputerNameW(c, &nc);
      snprintf(why, sizeof why, "usuario=%ls maquina=%ls", u, c);
      res(u[0] && !ieq_any(u, BAD), "Usuario no de sandbox", why);
      /* WIN-XXXXXXXX es el nombre que Windows inventa en una instalacion desatendida (servidores, imagenes de sandbox); un escritorio
       * de Windows 11 se llama DESKTOP-XXXXXXX */
      res(c[0] && !ieq_any(c, BAD) && _wcsnicmp(c, L"SANDBOX", 7) != 0 && _wcsnicmp(c, L"WIN-", 4) != 0, "Maquina no de sandbox", why); }
    { wchar_t loc[LOCALE_NAME_MAX_LENGTH] = L""; GetUserDefaultLocaleName(loc, LOCALE_NAME_MAX_LENGTH);
      TIME_ZONE_INFORMATION tz; DWORD z = GetTimeZoneInformation(&tz);
      /* un idioma de America con la zona en UTC es el sello de una sandbox (las corren en UTC); Mexico es UTC-6 */
      int americas = !_wcsnicmp(loc + 2, L"-MX", 3) || !_wcsnicmp(loc + 2, L"-US", 3) || !_wcsnicmp(loc + 2, L"-AR", 3) || !_wcsnicmp(loc + 2, L"-CO", 3);
      snprintf(why, sizeof why, "idioma=%ls bias=%ld min zona=%ls (%lu)", loc, tz.Bias, tz.StandardName, z);
      res(!(americas && tz.Bias == 0), "Zona horaria coherente con el idioma", why); }
    { rgv_fn rgv = (rgv_fn)GetProcAddress(nt, "RtlGetVersion"); OSVERSIONINFOW v = { sizeof v }; if (rgv) rgv(&v);
      char cb[16] = ""; DWORD t, n = sizeof cb;
      RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", RRF_RT_REG_SZ, &t, cb, &n);
      snprintf(why, sizeof why, "RtlGetVersion=%lu registro=%s", v.dwBuildNumber, cb);
      res(v.dwBuildNumber && (unsigned long)atol(cb) == v.dwBuildNumber, "Version del kernel = la del registro", why); }

    /* ── los relojes ── */
    { LARGE_INTEGER f, q0, q1; QueryPerformanceFrequency(&f); FILETIME a0, a1;
      ULONGLONG t0 = GetTickCount64(); QueryPerformanceCounter(&q0); GetSystemTimeAsFileTime(&a0);
      Sleep(1500);
      ULONGLONG t1 = GetTickCount64(); QueryPerformanceCounter(&q1); GetSystemTimeAsFileTime(&a1);
      double dtk = (double)(t1 - t0), dq = (double)(q1.QuadPart - q0.QuadPart) * 1000.0 / (double)f.QuadPart;
      double ds = (double)((((ULONGLONG)a1.dwHighDateTime << 32) | a1.dwLowDateTime) - (((ULONGLONG)a0.dwHighDateTime << 32) | a0.dwLowDateTime)) / 10000.0;
      snprintf(why, sizeof why, "Sleep(1500): tick=%.0f qpc=%.0f sistema=%.0f ms", dtk, dq, ds);
      res(dtk >= 1400 && dq >= 1400 && ds >= 1400 && dtk < 3000 && dq < 3000 && ds < 3000 && fabs(dq - dtk) < 250 && fabs(ds - dq) < 250,
          "Sleep no acelerado y relojes de acuerdo", why); }

    /* ── lo que corre ── */
    { static const wchar_t *const TOOLS[] = { L"wireshark.exe", L"procmon.exe", L"procmon64.exe", L"procexp.exe", L"procexp64.exe", L"x64dbg.exe",
          L"x32dbg.exe", L"ollydbg.exe", L"idaq.exe", L"idaq64.exe", L"ida64.exe", L"windbg.exe", L"fiddler.exe", L"tcpview.exe", L"autoruns.exe",
          L"vboxservice.exe", L"vboxtray.exe", L"vmtoolsd.exe", L"vmwaretray.exe", L"qemu-ga.exe", L"prl_tools.exe", L"joeboxserver.exe",
          L"sandboxiedcomlaunch.exe", L"apimonitor-x64.exe", L"pestudio.exe", L"processhacker.exe", NULL };
      HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W pe = { sizeof pe }; int n = 0; char hit[128] = "";
      if (s != INVALID_HANDLE_VALUE && Process32FirstW(s, &pe)) do { ++n; if (ieq_any(pe.szExeFile, TOOLS) && !hit[0]) snprintf(hit, sizeof hit, "%ls", pe.szExeFile); } while (Process32NextW(s, &pe));
      if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
      snprintf(why, sizeof why, "%d procesos · herramienta=%s", n, hit[0] ? hit : "-");
      res(!hit[0], "Ninguna herramienta de analisis corriendo", why);
      res(n >= 40, "Procesos >= 40 (un escritorio real)", why); }
    { static const char *const DLLS[] = { "SbieDll.dll", "api_log.dll", "dir_watch.dll", "pstorec.dll", "vmcheck.dll", "wpespy.dll",
                                          "cmdvrt64.dll", "cuckoomon.dll", "snxhk64.dll", "avghookx.dll", NULL };
      const char *hit = NULL; for (int i = 0; DLLS[i]; ++i) if (GetModuleHandleA(DLLS[i])) { hit = DLLS[i]; break; }
      snprintf(why, sizeof why, "cargada=%s", hit ? hit : "-"); res(!hit, "Ninguna DLL de sandbox cargada", why); }

    /* ── los rastros de VM ── */
    { static const char *const KEYS[] = { "HARDWARE\\ACPI\\DSDT\\VBOX__", "HARDWARE\\ACPI\\FADT\\VBOX__", "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
          "SOFTWARE\\VMware, Inc.\\VMware Tools", "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest", "SYSTEM\\CurrentControlSet\\Services\\vmhgfs",
          "SYSTEM\\CurrentControlSet\\Services\\QEMU-GA", "SOFTWARE\\Wine", NULL };
      const char *hit = NULL; for (int i = 0; KEYS[i]; ++i) if (reg_exists(HKEY_LOCAL_MACHINE, KEYS[i])) { hit = KEYS[i]; break; }
      if (!hit && reg_exists(HKEY_CURRENT_USER, "Software\\Wine")) hit = "HKCU\\Software\\Wine";
      snprintf(why, sizeof why, "clave=%s", hit ? hit : "-"); res(!hit, "Ninguna clave de VM o Wine", why); }
    { char bios[256] = ""; DWORD t, n = sizeof bios;
      RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System", "SystemBiosVersion", RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ, &t, bios, &n);
      for (DWORD i = 0; i + 1 < n; ++i) if (!bios[i]) bios[i] = ' ';
      int bad = strstr(bios, "VBOX") || strstr(bios, "QEMU") || strstr(bios, "BOCHS") || strstr(bios, "VMware") || strstr(bios, "Xen") || strstr(bios, "SeaBIOS");
      snprintf(why, sizeof why, "SystemBiosVersion=%s", bios); res(!bad, "BIOS sin VM", why); }
    { static const char *const FILES[] = { "C:\\Windows\\System32\\drivers\\VBoxMouse.sys", "C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
          "C:\\Windows\\System32\\drivers\\vmmouse.sys", "C:\\Windows\\System32\\drivers\\vmhgfs.sys", "C:\\Windows\\System32\\vboxservice.exe",
          "C:\\Program Files\\qemu-ga\\qemu-ga.exe", "C:\\Windows\\System32\\drivers\\vioscsi.sys", "C:\\Windows\\System32\\drivers\\balloon.sys", NULL };
      const char *hit = NULL; for (int i = 0; FILES[i]; ++i) if (file_exists(FILES[i])) { hit = FILES[i]; break; }
      snprintf(why, sizeof why, "archivo=%s", hit ? hit : "-"); res(!hit, "Ningun archivo de VM", why); }
    { void *wv = (void *)GetProcAddress(nt, "wine_get_version"), *wh = (void *)GetProcAddress(nt, "wine_get_host_version");
      snprintf(why, sizeof why, "wine_get_version=%p wine_get_host_version=%p", wv, wh); res(!wv && !wh, "Sin exportaciones de Wine", why); }

    /* ── la actividad de un usuario ── */
    { wchar_t ap[MAX_PATH] = L"", rp[MAX_PATH], dp[MAX_PATH]; GetEnvironmentVariableW(L"APPDATA", ap, MAX_PATH);
      wchar_t up[MAX_PATH] = L""; GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH);
      _snwprintf(rp, MAX_PATH, L"%ls\\Microsoft\\Windows\\Recent", ap); _snwprintf(dp, MAX_PATH, L"%ls\\Desktop", up);
      int nr = count_files(rp), nd = count_files(dp);
      snprintf(why, sizeof why, "recientes=%d (%ls) escritorio=%d", nr, rp, nd);
      res(nr >= 10, "Archivos recientes >= 10", why); res(nd >= 2, "Escritorio con archivos", why); }

    printf("evadeprobe: FIN %d/%d\n", n_ok, n_tot);
    return n_ok == n_tot ? 0 : 1;
}
