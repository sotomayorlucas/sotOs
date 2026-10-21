/* Sonda diferencial de los comodines de NT.
 *
 * Wine no tiene una RtlIsNameInExpression que se pueda llamar (FsRtlIsNameInExpression de ntoskrnl.exe es un stub, y la de ntdll no se exporta): su regla
 * de comodines vive en la enumeracion de directorios.  Asi que la sonda pregunta lo que importa de verdad: se le da un UNIVERSO de nombres (`N <nombre-hex>`) y
 * patrones (`P <patron-hex>`), y por cada patron escribe QUE NOMBRES del universo devuelve una enumeracion de directorio filtrada por ese patron.
 *
 * Se compila dos veces: para Windows (mingw, bajo wine: crea los archivos de verdad y llama a NtQueryDirectoryFile) y para el host (el universo se filtra con
 * dave_name_in_expression, que es exactamente lo que hara NtQueryDirectoryFile de daVE).  `N` y `P` salen en hex; la respuesta es una lista de nombres en hex
 * separados por coma, o `_` si no devolvio ninguno. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#include <windows.h>
#include <winternl.h>
#include <fcntl.h>
#include <io.h>
typedef NTSTATUS (WINAPI *qdir_fn)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG, BOOLEAN, PUNICODE_STRING, BOOLEAN);
#else
#include "wintree.h"
#endif

static int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static size_t unhex(const char *h, char *out)
{
    size_t n = 0;
    if (!strcmp(h, "_")) { out[0] = 0; return 0; }
    for (; h[0] && h[1]; h += 2) out[n++] = (char)((hexval(h[0]) << 4) | hexval(h[1]));
    out[n] = 0;
    return n;
}
static void puthex(const char *s, size_t n)
{
    if (!n) { fputs("_", stdout); return; }
    for (size_t i = 0; i < n; ++i) printf("%02x", (unsigned char)s[i]);
}

#define MAXN 1024
static char names[MAXN][64];
static size_t nlen[MAXN];
static int nn;

int main(void)
{
    char line[1024];
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    qdir_fn NtQueryDirectoryFile_ = (qdir_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryDirectoryFile");
    HANDLE dir = INVALID_HANDLE_VALUE;
    char tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    { char sfx[40]; snprintf(sfx, sizeof(sfx), "wctest%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount()); strcat(tmp, sfx); }
    CreateDirectoryA(tmp, NULL);
    int made = 0;
#endif
    while (fgets(line, sizeof(line), stdin)) {
        char tag[4], hx[600];
        if (sscanf(line, "%3s %599s", tag, hx) != 2) continue;
        char buf[300];
        size_t l = unhex(hx, buf);
        if (tag[0] == 'N') {
            if (nn < MAXN) { memcpy(names[nn], buf, l + 1); nlen[nn] = l; ++nn; }
#ifdef _WIN32
            if (strcmp(buf, ".") && strcmp(buf, "..")) {     /* esos dos los trae el directorio, no se crean */
                char path[MAX_PATH + 80];
                snprintf(path, sizeof(path), "%s\\%s", tmp, buf);
                HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (f != INVALID_HANDLE_VALUE) { CloseHandle(f); ++made; }
            }
#endif
        } else if (tag[0] == 'P') {
#ifdef _WIN32
            /* El patron se fija en la PRIMERA llamada de un handle y despues se ignora (en NT y en Wine): un handle nuevo por patron. */
            dir = CreateFileA(tmp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (dir == INVALID_HANDLE_VALUE) { fprintf(stderr, "sin directorio\n"); return 3; }
            WCHAR wp[300];
            for (size_t i = 0; i <= l; ++i) wp[i] = (unsigned char)buf[i];
            UNICODE_STRING up = { (USHORT)(l * 2), (USHORT)(l * 2 + 2), wp };
            static char out[65536];
            IO_STATUS_BLOCK iosb;
            int first = 1, any = 0;
            NTSTATUS st = NtQueryDirectoryFile_(dir, NULL, NULL, NULL, &iosb, out, sizeof(out), 12 /* FileNamesInformation */, FALSE, &up, TRUE);
            while (st == 0) {
                char *p = out;
                for (;;) {
                    ULONG next = *(ULONG *)p, nl = *(ULONG *)(p + 8) / 2;
                    WCHAR *w = (WCHAR *)(p + 12);
                    char nm[300];
                    for (ULONG i = 0; i < nl && i < 299; ++i) nm[i] = (char)w[i];
                    if (!first) fputs(",", stdout);
                    puthex(nm, nl); first = 0; any = 1;
                    if (!next) break;
                    p += next;
                }
                st = NtQueryDirectoryFile_(dir, NULL, NULL, NULL, &iosb, out, sizeof(out), 12, FALSE, NULL, FALSE);
            }
            CloseHandle(dir);
            if (!any) fputs("_", stdout);
            fputs("\n", stdout);
#else
            /* `.` y `..` son entradas de un directorio de verdad y NTFS las enumera, asi que el universo las trae. */
            char eu[300];
            memcpy(eu, buf, l + 1);
            for (size_t i = 0; eu[i]; ++i) if (eu[i] >= 'a' && eu[i] <= 'z') eu[i] = (char)(eu[i] - 32);   /* NtQueryDirectoryFile mayuscula el patron */
            int first = 1, any = 0;
            for (int i = 0; i < nn; ++i)
                if (dave_name_in_expression(eu, names[i], 1)) {
                    if (!first) fputs(",", stdout);
                    puthex(names[i], nlen[i]); first = 0; any = 1;
                }
            if (!any) fputs("_", stdout);
            fputs("\n", stdout);
#endif
            fflush(stdout);
        }
    }
#ifdef _WIN32
    /* Se limpia lo creado: el directorio de prueba no debe sobrevivir a la sonda. */
    for (int i = 0; i < nn; ++i) {
        char path[MAX_PATH + 80];
        snprintf(path, sizeof(path), "%s\\%s", tmp, names[i]);
        DeleteFileA(path);
    }
    RemoveDirectoryA(tmp);
#endif
    return 0;
}
