/* daVE · K1/K3 · k1hello.exe · un programa de consola NORMAL.
 *
 * Al reves que hwident.exe (sin CRT, solo ntdll), este se compila como se
 * compila cualquier programa: mingw-w64 con su CRT, importando kernel32 y
 * msvcrt.  Es la prueba de que daVE corre un .exe de toolchain sin que nadie
 * lo haya pensado para daVE: printf de msvcrt, WriteConsoleW y GetConsoleMode
 * de kernel32 (la consola como dispositivo, K3), y dos consultas de identidad
 * que una muestra hace en su primer segundo. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    printf("k1hello: printf de msvcrt · argc=%d · argv[0]=%s\n", argc, argc > 0 ? argv[0] : "?");

    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    BOOL con = GetConsoleMode(out, &mode);
    printf("k1hello: GetConsoleMode=%d modo=0x%lx\n", (int)con, (unsigned long)mode);

    static const WCHAR w[] = L"k1hello: WriteConsoleW \u00f1and\u00fa\n";
    DWORD wrote = 0;
    BOOL okw = WriteConsoleW(out, w, (DWORD)(sizeof(w) / sizeof(w[0]) - 1), &wrote, NULL);
    printf("k1hello: WriteConsoleW=%d escribio=%lu\n", (int)okw, (unsigned long)wrote);

    WCHAR name[64]; DWORD n = 64;
    if (GetComputerNameW(name, &n)) printf("k1hello: equipo=%ls\n", name);
    else printf("k1hello: GetComputerNameW fallo %lu\n", (unsigned long)GetLastError());

    char buf[128];
    DWORD m = GetEnvironmentVariableA("USERNAME", buf, sizeof(buf));
    printf("k1hello: USERNAME=%s\n", m ? buf : "(no esta)");

    OSVERSIONINFOW v; memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    GetVersionExW(&v);
    printf("k1hello: version %lu.%lu.%lu\n", (unsigned long)v.dwMajorVersion, (unsigned long)v.dwMinorVersion, (unsigned long)v.dwBuildNumber);

    /* La persona · idioma de UI y paginas de codigos (es-MX: 0x080A, ANSI 1252, OEM 850, medidos en la instalacion) */
    printf("k1hello: idioma 0x%04x · locale 0x%04lx · ACP %u · OEM %u\n", (unsigned)GetUserDefaultUILanguage(),
           (unsigned long)GetUserDefaultLCID(), GetACP(), GetOEMCP());

    printf("k1hello: FIN\n");
    return 0;
}
