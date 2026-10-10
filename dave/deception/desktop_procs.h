/*
 * daVE · LOS PROCESOS DE UN ESCRITORIO · lo que la politica «maquina-normal» pone delante del proceso propio en
 * NtQuerySystemInformation(SystemProcessInformation)
 *
 * Una muestra cuenta los procesos (menos de ~40 = sandbox) y busca herramientas por nombre.  La caja corre UNO, y esa es la verdad;
 * con la politica limpia la lista es la de un Windows 11 24H2 con sesion abierta: el arbol de arranque (System, smss, csrss, wininit,
 * services, lsass, winlogon), los svchost de los servicios, Defender, y en la sesion 1 el shell (explorer y sus hosts), Edge, Teams y
 * OneDrive.  Los pids son multiplos de 4 (NT reparte los ids de cliente de cuatro en cuatro) y cada padre existe en la lista salvo
 * los que en Windows tampoco: smss hijo (548, 632) y userinit (5404), que terminan despues de arrancar a sus hijos.
 *
 * NO esta medida contra una instalacion: es la forma de una (nombres, padres, sesiones, cantidades), dicho para que nadie la cite como
 * medida.  Abrir uno de estos pids (NtOpenProcess) no funciona: son nombres en una lista, no procesos — un limite anotado.
 */
#ifndef DAVE_DECEPTION_DESKTOP_PROCS_H
#define DAVE_DECEPTION_DESKTOP_PROCS_H
#include <stdint.h>

typedef struct {
    const char *name;        /* "" = System Idle Process (NT no le da nombre) */
    uint32_t pid, ppid;
    uint16_t threads;
    uint8_t  session;
    uint16_t start_s;        /* segundos despues del arranque */
} dave_desktop_proc_t;

#define DAVE_DESKTOP_EXPLORER_PID 5520u

static const dave_desktop_proc_t DAVE_DESKTOP_PROCS[] = {
    { "",                              0,    0,  8, 0,   0 },
    { "System",                        4,    0, 196, 0,  0 },
    { "Registry",                     92,    4,  4, 0,   0 },
    { "smss.exe",                    388,    4,  2, 0,   1 },
    { "csrss.exe",                   560,  548, 12, 0,   3 },
    { "wininit.exe",                 640,  548,  1, 0,   3 },
    { "csrss.exe",                   652,  632, 14, 1,   3 },
    { "services.exe",                772,  640,  9, 0,   4 },
    { "lsass.exe",                   788,  640, 10, 0,   4 },
    { "winlogon.exe",                860,  632,  5, 1,   4 },
    { "svchost.exe",                 952,  772, 18, 0,   5 },
    { "fontdrvhost.exe",             976,  640,  5, 0,   5 },
    { "fontdrvhost.exe",             984,  860,  5, 1,   5 },
    { "svchost.exe",                1036,  772, 12, 0,   5 },
    { "svchost.exe",                1092,  772,  7, 0,   5 },
    { "dwm.exe",                    1172,  860, 19, 1,   5 },
    { "svchost.exe",                1236,  772,  3, 0,   6 },
    { "svchost.exe",                1288,  772,  6, 0,   6 },
    { "svchost.exe",                1344,  772,  4, 0,   6 },
    { "svchost.exe",                1400,  772, 10, 0,   6 },
    { "svchost.exe",                1424,  772,  7, 0,   6 },
    { "svchost.exe",                1512,  772,  5, 0,   6 },
    { "svchost.exe",                1564,  772,  8, 0,   6 },
    { "Memory Compression",         1636,    4, 42, 0,   6 },
    { "svchost.exe",                1700,  772, 15, 0,   6 },
    { "svchost.exe",                1752,  772,  4, 0,   7 },
    { "svchost.exe",                1820,  772,  9, 0,   7 },
    { "svchost.exe",                1888,  772,  6, 0,   7 },
    { "svchost.exe",                1956,  772, 11, 0,   7 },
    { "svchost.exe",                2008,  772,  3, 0,   7 },
    { "svchost.exe",                2116,  772,  7, 0,   7 },
    { "svchost.exe",                2180,  772,  5, 0,   8 },
    { "spoolsv.exe",                2248,  772,  8, 0,   8 },
    { "svchost.exe",                2336,  772, 12, 0,   8 },
    { "svchost.exe",                2408,  772,  6, 0,   8 },
    { "svchost.exe",                2496,  772,  4, 0,   8 },
    { "MsMpEng.exe",                2588,  772, 31, 0,   9 },
    { "svchost.exe",                2640,  772,  9, 0,   9 },
    { "svchost.exe",                2716,  772,  3, 0,   9 },
    { "svchost.exe",                2780,  772,  7, 0,   9 },
    { "svchost.exe",                2852,  772,  5, 0,  10 },
    { "WmiPrvSE.exe",               2924,  952, 11, 0,  10 },
    { "svchost.exe",                3012,  772,  8, 0,  10 },
    { "svchost.exe",                3088,  772,  4, 0,  11 },
    { "AggregatorHost.exe",         3164, 2852,  4, 0,  11 },
    { "SearchIndexer.exe",          3240,  772, 17, 0,  12 },
    { "svchost.exe",                3332,  772,  6, 0,  12 },
    { "NisSrv.exe",                 3408,  772,  4, 0,  14 },
    { "SecurityHealthService.exe",  3496,  772,  9, 0,  16 },
    { "svchost.exe",                3572,  772,  7, 0,  18 },
    { "MoUsoCoreWorker.exe",        3660,  952,  6, 0,  40 },
    { "svchost.exe",                3744,  772,  5, 0,  20 },
    /* ── la sesion 1 · el usuario ── */
    { "sihost.exe",                 4912, 1036, 11, 1,  21 },
    { "svchost.exe",                4964,  772,  9, 1,  21 },
    { "taskhostw.exe",              5040, 1036, 10, 1,  21 },
    { "ctfmon.exe",                 5196, 1288, 12, 1,  22 },
    { "explorer.exe",               5520, 5404, 78, 1,  22 },
    { "StartMenuExperienceHost.exe",5888,  952, 21, 1,  23 },
    { "SearchHost.exe",             6024,  952, 44, 1,  23 },
    { "RuntimeBroker.exe",          6140,  952,  6, 1,  23 },
    { "RuntimeBroker.exe",          6312,  952,  9, 1,  24 },
    { "ShellExperienceHost.exe",    6488,  952, 18, 1,  24 },
    { "TextInputHost.exe",          6604,  952, 15, 1,  24 },
    { "dllhost.exe",                6712,  952,  5, 1,  25 },
    { "SecurityHealthSystray.exe",  6848, 5520,  2, 1,  26 },
    { "OneDrive.exe",               6964, 5520, 24, 1,  27 },
    { "Widgets.exe",                7092,  952, 13, 1,  28 },
    { "RuntimeBroker.exe",          7180,  952,  4, 1,  28 },
    { "PhoneExperienceHost.exe",    7344,  952, 20, 1,  30 },
    { "smartscreen.exe",            7488,  952,  8, 1,  31 },
    { "ms-teams.exe",               7612, 5520, 38, 1,  45 },
    { "msedge.exe",                 7836, 5520, 49, 1, 300 },
    { "msedge.exe",                 7904, 7836,  8, 1, 300 },
    { "msedge.exe",                 7952, 7836, 19, 1, 301 },
    { "msedge.exe",                 8020, 7836, 13, 1, 301 },
    { "msedge.exe",                 8136, 7836, 18, 1, 302 },
    { "msedge.exe",                 8312, 7836, 17, 1, 340 },
    { "ApplicationFrameHost.exe",   8504,  952,  4, 1, 900 },
    { "SystemSettings.exe",         8640,  952, 16, 1, 900 },
    { "audiodg.exe",                8780, 2116,  5, 0, 950 },
};
#define DAVE_DESKTOP_N ((unsigned)(sizeof(DAVE_DESKTOP_PROCS) / sizeof(DAVE_DESKTOP_PROCS[0])))

#endif
