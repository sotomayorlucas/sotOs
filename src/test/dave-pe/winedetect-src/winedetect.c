/* daVE · K2 · winedetect.exe · lo que una muestra hace para saber si corre bajo Wine.
 *
 * Cada comprobacion imprime OK (no se ve Wine) o DETECTADO, y al final el veredicto.  Las pruebas son las de los kits de
 * evasion de siempre: las exportaciones de Wine en ntdll y kernel32, las claves de registro de Wine, el texto «Wine» en la
 * memoria de los modulos cargados, el stub DOS, el recurso de version de kernel32, el nombre de perfil de hardware y las
 * variables de entorno WINE*.  El patron se arma en tiempo de ejecucion para que el propio .exe no lo contenga como
 * literal, y el modulo propio se saltea al barrer la memoria. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_det;
static void check(const char *what, int detected, const char *detail)
{
    printf("winedetect: %-44s %s%s%s\n", what, detected ? "DETECTADO" : "OK", detail && *detail ? " · " : "", detail ? detail : "");
    g_det += detected;
}

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
typedef struct LDRE { LIST_ENTRY Load, Mem, Init; PVOID Base, Entry; ULONG Size; US Full, BaseName; } LDRE;

int main(void)
{
    char W[5] = { 0 }, w[5] = { 0 };
    W[0] = 'W'; W[1] = 'i'; W[2] = 'n'; W[3] = 'e';
    for (int i = 0; i < 4; ++i) w[i] = (char)(W[i] | 0x20);
    HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll");
    char name[64];
    /* Sin los modulos, GetProcAddress(NULL, …) busca en el .exe y daria OK FALSOS · eso es un fallo, no un «limpio». */
    if (!nt || !k32) {
        printf("winedetect: GetModuleHandleA fallo (ntdll=%p kernel32=%p, error %lu) · sin modulos no hay veredicto\n",
               (void *)nt, (void *)k32, (unsigned long)GetLastError());
        printf("winedetect: veredicto ERROR\n");
        return 99;
    }
    printf("winedetect: ntdll en %p · kernel32 en %p\n", (void *)nt, (void *)k32);

    /* 1 · exportaciones de Wine */
    snprintf(name, sizeof name, "%s_get_version", w);
    check("ntdll!wine_get_version", GetProcAddress(nt, name) != NULL, "");
    snprintf(name, sizeof name, "%s_get_build_id", w);
    check("ntdll!wine_get_build_id", GetProcAddress(nt, name) != NULL, "");
    snprintf(name, sizeof name, "%s_get_host_version", w);
    check("ntdll!wine_get_host_version", GetProcAddress(nt, name) != NULL, "");
    snprintf(name, sizeof name, "__%s_dbg_output", w);
    check("ntdll!__wine_dbg_output", GetProcAddress(nt, name) != NULL, "");
    snprintf(name, sizeof name, "%s_get_unix_file_name", w);
    check("kernel32!wine_get_unix_file_name", GetProcAddress(k32, name) != NULL, "");

    /* 2 · registro */
    HKEY h;
    snprintf(name, sizeof name, "Software\\%s", W);
    LONG r1 = RegOpenKeyExA(HKEY_CURRENT_USER, name, 0, KEY_READ, &h); if (!r1) RegCloseKey(h);
    LONG r2 = RegOpenKeyExA(HKEY_LOCAL_MACHINE, name, 0, KEY_READ, &h); if (!r2) RegCloseKey(h);
    check("HKCU/HKLM\\Software\\Wine", r1 == 0 || r2 == 0, "");

    /* 3 · entorno */
    char ev[64]; int envhit = 0;
    const char *vars[] = { "PREFIX", "DEBUG", "LOADER", "SERVER", "USERNAME", "DLLOVERRIDES" };
    for (int i = 0; i < 6; ++i) {
        char v[32]; snprintf(v, sizeof v, "%c%c%c%c%s", 'W', 'I', 'N', 'E', vars[i]);
        if (GetEnvironmentVariableA(v, ev, sizeof ev)) envhit++;
    }
    check("variables de entorno WINE*", envhit != 0, "");

    /* 4 · el texto en la memoria de los modulos cargados (lista del PEB) · ASCII y UTF-16 */
    PBYTE peb = (PBYTE)__readgsqword(0x60);
    PBYTE ldr = *(PBYTE *)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10), *e = head->Flink;
    HMODULE self = GetModuleHandleA(NULL);
    int mods = 0, memhit = 0; char where[160] = "";
    for (; e != head && mods < 64; e = e->Flink, ++mods) {
        LDRE *m = (LDRE *)e;
        if (m->Base == (PVOID)self) continue;
        PBYTE b = (PBYTE)m->Base; ULONG n = m->Size;
        for (ULONG i = 0; i + 8 <= n; ++i) {
            if ((b[i] == 'W' || b[i] == 'w') && !memcmp(b + i + 1, W + 1, 3) && (b[i] == 'W' ? 1 : 1)) {
                memhit++; if (!where[0]) snprintf(where, sizeof where, "%ls+0x%lx", m->BaseName.Buffer, (unsigned long)i); }
            else if ((b[i] == 'W' || b[i] == 'w') && !b[i + 1] && b[i + 2] == 'i' && !b[i + 3] && b[i + 4] == 'n' && !b[i + 5] && b[i + 6] == 'e' && !b[i + 7]) {
                memhit++; if (!where[0]) snprintf(where, sizeof where, "%ls+0x%lx (UTF-16)", m->BaseName.Buffer, (unsigned long)i); }
        }
    }
    char det[200]; snprintf(det, sizeof det, "%d modulos barridos%s%s", mods, memhit ? " · primero en " : "", where);
    check("«Wine» en la memoria de los modulos", memhit != 0, det);

    /* 5 · el stub DOS de kernel32 */
    check("stub DOS de kernel32 es el de Microsoft", memcmp((PBYTE)k32 + 0x4E, "This program cannot be run in DOS mode", 38) != 0, "");

    /* 6 · el recurso de version de kernel32 */
    HRSRC rs = FindResourceA(k32, MAKEINTRESOURCEA(1), MAKEINTRESOURCEA(16));
    int msft = 0;
    if (rs) {
        PBYTE vb = (PBYTE)LockResource(LoadResource(k32, rs)); DWORD vn = SizeofResource(k32, rs);
        static const WCHAR M[] = L"Microsoft Corporation";
        for (DWORD i = 0; vb && i + sizeof(M) - 2 <= vn; i += 2) if (!memcmp(vb + i, M, sizeof(M) - 2)) { msft = 1; break; }
    }
    check("version de kernel32: Microsoft Corporation", !msft, rs ? "" : "sin recurso");

    /* 7 · el perfil de hardware */
    HW_PROFILE_INFOA hp; memset(&hp, 0, sizeof hp);
    BOOL okp = GetCurrentHwProfileA(&hp);
    check("GetCurrentHwProfileA", !okp || strstr(hp.szHwProfileName, W) != NULL, okp ? hp.szHwProfileName : "fallo");

    printf("winedetect: veredicto %s (%d detecciones)\n", g_det ? "WINE" : "LIMPIO", g_det);
    return g_det;
}
