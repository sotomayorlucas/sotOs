/* daVE · user32.dll MINIMO · codigo propio.
 *
 * La user32 de Wine arrastra gdi32 y win32u (ventanas, mensajes, dibujo).  Un programa de CONSOLA casi siempre importa de user32
 * solo un punado de funciones de cadenas y recursos —whoami.exe de Windows: LoadStringW, CharLowerW, CharUpperW— y para eso basta
 * esto, sobre kernel32.  LoadStringW pasa por FindResourceW/LoadResource, asi que la redireccion MUI del cargador de recursos de
 * ntdll (los textos en <dir>\<idioma>\<nombre>.mui) le llega sola.  Lo que no esta aca se ata al stub NOT_IMPLEMENTED y el cargador
 * lo nombra: una muestra con ventanas lo pide y queda medido.
 *
 * LIMITE DICHO: una user32 de verdad exporta ~1.200 funciones; una muestra que cuente exportaciones lo ve. */
#include <windows.h>

/* LoadStringW · RT_STRING agrupa los textos de a 16: el bloque id/16+1, cada uno con su largo delante (WCHAR) y sin cero final.
 * Con cchBufferMax == 0 devuelve en *buffer un PUNTERO de solo lectura al texto (y el largo), como Windows. */
int WINAPI LoadStringW(HINSTANCE inst, UINT id, LPWSTR buffer, int max)
{
    if (!buffer) return 0;
    HRSRC rs = FindResourceW(inst, MAKEINTRESOURCEW((LOWORD(id) >> 4) + 1), (LPCWSTR)RT_STRING);
    const WCHAR *p = rs ? (const WCHAR *)LockResource(LoadResource(inst, rs)) : NULL;
    if (!p) { if (max > 0) buffer[0] = 0; SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND); return 0; }
    for (UINT i = 0; i < (id & 0x0F); ++i) p += *p + 1;
    int len = *p++;
    if (max == 0) { *(const WCHAR **)buffer = p; return len; }
    if (len > max - 1) len = max - 1;
    for (int i = 0; i < len; ++i) buffer[i] = p[i];
    buffer[len] = 0;
    return len;
}

int WINAPI LoadStringA(HINSTANCE inst, UINT id, LPSTR buffer, int max)
{
    const WCHAR *p = NULL;
    if (!buffer || max <= 0) return 0;
    int n = LoadStringW(inst, id, (LPWSTR)&p, 0);
    if (n <= 0 || !p) { buffer[0] = 0; return 0; }
    int m = WideCharToMultiByte(CP_ACP, 0, p, n, buffer, max - 1, NULL, NULL);
    buffer[m] = 0;
    return m;
}

static void map_case(WCHAR *s, DWORD n, DWORD flag) { if (n) LCMapStringW(LOCALE_INVARIANT, flag, s, (int)n, s, (int)n); }

/* CharLowerW/CharUpperW · si el argumento cabe en 16 bits es UN caracter (se devuelve convertido en el mismo puntero), si no, una
 * cadena que se convierte en sitio. */
LPWSTR WINAPI CharLowerW(LPWSTR s)
{
    if (!((ULONG_PTR)s >> 16)) { WCHAR c = (WCHAR)(ULONG_PTR)s; map_case(&c, 1, LCMAP_LOWERCASE); return (LPWSTR)(ULONG_PTR)c; }
    map_case(s, lstrlenW(s), LCMAP_LOWERCASE); return s;
}
LPWSTR WINAPI CharUpperW(LPWSTR s)
{
    if (!((ULONG_PTR)s >> 16)) { WCHAR c = (WCHAR)(ULONG_PTR)s; map_case(&c, 1, LCMAP_UPPERCASE); return (LPWSTR)(ULONG_PTR)c; }
    map_case(s, lstrlenW(s), LCMAP_UPPERCASE); return s;
}
DWORD WINAPI CharLowerBuffW(LPWSTR s, DWORD n) { if (!s) return 0; map_case(s, n, LCMAP_LOWERCASE); return n; }
DWORD WINAPI CharUpperBuffW(LPWSTR s, DWORD n) { if (!s) return 0; map_case(s, n, LCMAP_UPPERCASE); return n; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) { (void)inst; (void)reason; (void)reserved; return TRUE; }
