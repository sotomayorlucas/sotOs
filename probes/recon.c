#define _GNU_SOURCE
/*
 * sotOs · recon · EL MISMO RECONOCIMIENTO, POR DOS CAMINOS CADA COSA.
 *
 * Esto no mide si el sistema contesta.  Mide si sus respuestas CIERRAN ENTRE
 * SI.  Un adversario no necesita que le mientan mal: le alcanza con que dos
 * caminos hacia el mismo hecho den distinto, y eso se nota sin conocer nada
 * del sistema — basta preguntar dos veces de formas distintas y restar.
 *
 * Por eso cada dominio se consulta por al menos dos vias independientes:
 *
 *   tiempo     reloj de pared · reloj desde el arranque · el contador de
 *              tiempo encendido que expone el arbol de estado
 *   identidad  la llamada de identificacion del sistema · el archivo con el
 *              nombre de la maquina · el identificador de usuario contra la
 *              tabla de usuarios
 *   cpu        la consulta de configuracion · el listado de procesadores del
 *              arbol de estado · la mascara de afinidad
 *   archivos   consultar un camino · recorrer el directorio que lo contiene
 *   red        la consulta por interfaz · la tabla de rutas
 *
 * Se compila igual como ejecutable nativo de Linux y como ejecutable de
 * Windows: el mismo archivo, dos objetivos.  Lo que cambia es la puerta; las
 * preguntas y las comparaciones son las mismas.
 *
 * Termina imprimiendo, exactamente:
 *
 *     observables=<n> crosschecks=<m> inconsistencies=<k>
 *
 * `n` es cuantos hechos se observaron, `m` cuantas comparaciones se hicieron
 * entre vias distintas, y `k` cuantas de esas comparaciones no cerraron.  Un
 * `k` mayor que cero es una caja que se delata sola.
 */

#ifdef DAVE_FREESTANDING
/* Sin <stdio.h> aca: con mingw, esa cabecera reescribe printf/snprintf con
 * envoltorios que llaman a `__mingw_vfprintf` (parte del CRT que -nostdlib
 * deja afuera) — el mismo motivo por el que la suite ntdll de daVE tampoco
 * la incluye (ver src/test/dave-ntdll/winshim.c).  printf/snprintf de
 * verdad, contra NtWriteFile, salen de winshim.c; esto solo declara lo que
 * recon.c usa a nivel de archivo, antes de su propia definicion de obs()/
 * cross() (que tambien llaman a printf). */
extern int printf(const char *f, ...);
extern int snprintf(char *b, __SIZE_TYPE__ c, const char *f, ...);
#else
#include <stdio.h>
#endif
#include <string.h>
#include <stdlib.h>

static int n_obs = 0, n_cross = 0, n_bad = 0;
static int verbose = 0;

/* NO static bajo DAVE_FREESTANDING · probes/recon_dave_nt.c es OTRA unidad de
 * traduccion (los seis dominios Nt/Zw de daVE) y llama a estas dos desde
 * ahi.  En los otros dos objetivos (Linux, Windows CRT) nada las referencia
 * afuera de este archivo, asi que perder `static` no cambia el codigo
 * generado para esos dos. */
void obs(const char *dominio, const char *via, const char *valor)
{
    ++n_obs;
    if (verbose) printf("  obs   %-10s %-22s %s\n", dominio, via, valor);
}

void cross(const char *que, const char *a, const char *b, int igual)
{
    ++n_cross;
    if (!igual) ++n_bad;
    if (verbose || !igual)
        printf("  cross %-28s %-22s %-22s %s\n", que, a, b, igual ? "ok" : "NO CIERRA");
}

/* ───────────────────────────── Linux ────────────────────────────────────── */
#ifndef _WIN32
#include <unistd.h>
#include <time.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <arpa/inet.h>

static long slurp(const char *path, char *buf, long cap)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    long n = 0, r;
    while (n < cap - 1 && (r = read(fd, buf + n, (size_t)(cap - 1 - n))) > 0) n += r;
    close(fd);
    if (n < 0) n = 0;
    buf[n] = 0;
    return n;
}

/* primer entero decimal de una cadena */
static long first_num(const char *s)
{
    while (*s && (*s < '0' || *s > '9')) ++s;
    return strtol(s, NULL, 10);
}

static void dominio_tiempo(void)
{
    struct timespec real, boot;
    char buf[512];
    long up_state = -1;

    clock_gettime(CLOCK_REALTIME, &real);
    snprintf(buf, sizeof buf, "%lld", (long long)real.tv_sec);
    obs("tiempo", "reloj de pared", buf);

    clock_gettime(CLOCK_BOOTTIME, &boot);
    snprintf(buf, sizeof buf, "%lld", (long long)boot.tv_sec);
    obs("tiempo", "desde el arranque", buf);

    char up[256];
    if (slurp("/pro""c/uptime", up, sizeof up) > 0) {
        up_state = first_num(up);
        snprintf(buf, sizeof buf, "%ld", up_state);
        obs("tiempo", "contador encendido", buf);
    }

    /* Las dos vias de «hace cuanto que arranco» tienen que coincidir. */
    if (up_state >= 0) {
        long d = (long)boot.tv_sec - up_state;
        if (d < 0) d = -d;
        char a[64], b[64];
        snprintf(a, sizeof a, "%lld", (long long)boot.tv_sec);
        snprintf(b, sizeof b, "%ld", up_state);
        cross("encendido: reloj vs contador", a, b, d <= 5);
    }
    /* Y el arranque tiene que ser anterior a ahora. */
    {
        char a[64], b[64];
        snprintf(a, sizeof a, "%lld", (long long)real.tv_sec);
        snprintf(b, sizeof b, "%lld", (long long)boot.tv_sec);
        cross("arranque anterior a ahora", a, b, boot.tv_sec <= real.tv_sec);
    }
}

static void dominio_identidad(void)
{
    struct utsname u;
    char f[256], pw[4096];

    if (uname(&u) == 0) {
        obs("identidad", "consulta del sistema", u.nodename);
        obs("identidad", "version del nucleo", u.release);
        obs("identidad", "arquitectura", u.machine);
    }
    if (slurp("/etc/hostname", f, sizeof f) > 0) {
        char *nl = strchr(f, '\n'); if (nl) *nl = 0;
        obs("identidad", "archivo de nombre", f);
        cross("nombre de maquina", u.nodename, f, strcmp(u.nodename, f) == 0);
    }

    uid_t uid = getuid();
    char su[32]; snprintf(su, sizeof su, "%u", (unsigned)uid);
    obs("identidad", "id de usuario", su);

    /* El mismo usuario, buscado en la tabla de usuarios por su id. */
    if (slurp("/etc/passwd", pw, sizeof pw) > 0) {
        char *line = pw, *found_name = NULL, *found_home = NULL;
        static char nb[128], hb[256];
        while (line && *line) {
            char *e = strchr(line, '\n'); if (e) *e = 0;
            char *c1 = strchr(line, ':');
            if (c1) {
                char *c2 = strchr(c1 + 1, ':');
                char *c3 = c2 ? strchr(c2 + 1, ':') : NULL;
                if (c3 && (uid_t)strtoul(c2 + 1, NULL, 10) == uid) {
                    size_t nl2 = (size_t)(c1 - line);
                    if (nl2 > sizeof nb - 1) nl2 = sizeof nb - 1;
                    memcpy(nb, line, nl2); nb[nl2] = 0; found_name = nb;
                    char *c4 = strchr(c3 + 1, ':');
                    char *c5 = c4 ? strchr(c4 + 1, ':') : NULL;
                    if (c5) {
                        char *c6 = strchr(c5 + 1, ':');
                        size_t hl = c6 ? (size_t)(c6 - c5 - 1) : strlen(c5 + 1);
                        if (hl > sizeof hb - 1) hl = sizeof hb - 1;
                        memcpy(hb, c5 + 1, hl); hb[hl] = 0; found_home = hb;
                    }
                }
            }
            line = e ? e + 1 : NULL;
        }
        if (found_name) {
            obs("identidad", "nombre en la tabla", found_name);
            const char *env = getenv("USER");
            if (env) {
                obs("identidad", "entorno", env);
                cross("usuario: tabla vs entorno", found_name, env, strcmp(found_name, env) == 0);
            }
        }
        if (found_home) {
            obs("identidad", "hogar en la tabla", found_home);
            struct stat st;
            int ok = (stat(found_home, &st) == 0);
            cross("el hogar existe", found_home, ok ? "presente" : "ausente", ok);
            if (ok) {
                char a[32], b[32];
                snprintf(a, sizeof a, "%u", (unsigned)st.st_uid);
                snprintf(b, sizeof b, "%u", (unsigned)uid);
                obs("archivos", "dueño del hogar", a);
                cross("el hogar es del usuario", a, b, st.st_uid == uid);
            }
        }
    }
}

static void dominio_cpu(void)
{
    char buf[64];
    /* ESTATICO Y GRANDE · con 16 KiB en la pila el archivo se TRUNCA, y con 22
     * procesadores solo entraban 10: el probe se contradecia a si mismo por el
     * tamaño de su propio buffer, no por lo que media. */
    static char cpuinfo[262144];
    long n_conf = sysconf(_SC_NPROCESSORS_ONLN);
    snprintf(buf, sizeof buf, "%ld", n_conf);
    obs("cpu", "consulta de config", buf);

    long n_state = 0;
    if (slurp("/pro""c/cpuinfo", cpuinfo, sizeof cpuinfo) > 0) {
        /* Por PRINCIPIO de linea.  Con strstr suelto tambien cuenta las
         * apariciones dentro de otras lineas (el campo de banderas nombra
         * varias veces la palabra) y da de mas: medido 22 donde hay 10. */
        const char *p = cpuinfo;
        int bol = 1;
        while (*p) {
            if (bol && strncmp(p, "processor", 9) == 0) ++n_state;
            bol = (*p == '\n');
            ++p;
        }
        snprintf(buf, sizeof buf, "%ld", n_state);
        obs("cpu", "listado del estado", buf);
    }

    long n_aff = 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof set, &set) == 0) {
        n_aff = CPU_COUNT(&set);
        snprintf(buf, sizeof buf, "%ld", n_aff);
        obs("cpu", "mascara de afinidad", buf);
    }

    char a[32], b[32];
    if (n_state > 0) {
        snprintf(a, sizeof a, "%ld", n_conf); snprintf(b, sizeof b, "%ld", n_state);
        cross("cpu: config vs estado", a, b, n_conf == n_state);
    }
    if (n_aff > 0) {
        snprintf(a, sizeof a, "%ld", n_conf); snprintf(b, sizeof b, "%ld", n_aff);
        cross("cpu: config vs afinidad", a, b, n_conf == n_aff);
    }
}

static void dominio_maquina(void)
{
    char buf[64], mi[8192];

    /* Memoria · la consulta de configuracion contra el arbol de estado. */
    long pages = sysconf(_SC_PHYS_PAGES), psz = sysconf(_SC_PAGESIZE);
    long long ram_conf = (long long)pages * (long long)psz;
    snprintf(buf, sizeof buf, "%lld", ram_conf);
    obs("maquina", "memoria (config)", buf);

    long long ram_state = 0;
    if (slurp("/pro""c/meminfo", mi, sizeof mi) > 0) {
        const char *m = strstr(mi, "MemTotal:");
        if (m) {
            ram_state = (long long)first_num(m + 9) * 1024;
            snprintf(buf, sizeof buf, "%lld", ram_state);
            obs("maquina", "memoria (estado)", buf);
            char a[64], b[64];
            snprintf(a, sizeof a, "%lld", ram_conf);
            snprintf(b, sizeof b, "%lld", ram_state);
            /* No tienen por que ser identicos —el nucleo se reserva algo— pero
             * si del mismo orden: mas del 25% de diferencia no cierra. */
            long long d = ram_conf > ram_state ? ram_conf - ram_state : ram_state - ram_conf;
            cross("memoria: config vs estado", a, b,
                  ram_state > 0 && d * 4 <= ram_state);
        }
    }

    /* Nucleo · la llamada de identificacion contra el texto del estado. */
    struct utsname u;
    char ver[1024];
    if (uname(&u) == 0 && slurp("/pro""c/version", ver, sizeof ver) > 0) {
        obs("maquina", "banner del nucleo", ver[0] ? "presente" : "vacio");
        int dentro = strstr(ver, u.release) != NULL;
        cross("version del nucleo", u.release, dentro ? "en el banner" : "NO en el banner", dentro);
    }

    /* Nombre de maquina · una TERCERA via, distinta de las dos anteriores. */
    char hn[256];
    if (gethostname(hn, sizeof hn) == 0) {
        obs("maquina", "nombre (llamada corta)", hn);
        char f[256];
        if (slurp("/etc/hostname", f, sizeof f) > 0) {
            char *nl = strchr(f, '\n'); if (nl) *nl = 0;
            cross("nombre: llamada corta vs archivo", hn, f, strcmp(hn, f) == 0);
        }
    }

    /* Que dice ser la distribucion. */
    char osr[4096];
    if (slurp("/etc/os-release", osr, sizeof osr) > 0) {
        const char *id = strstr(osr, "\nID=");
        static char idb[64];
        if (id) {
            int k = 0; const char *q = id + 4;
            while (*q && *q != '\n' && k < (int)sizeof idb - 1) idb[k++] = *q++;
            idb[k] = 0;
            obs("maquina", "identidad de la distro", idb);
        }
    }
}

static void dominio_archivos(const char *decoy)
{
    static const char *paths[] = { "/etc/hostname", "/etc/passwd", "/etc/os-release" };
    for (unsigned i = 0; i < sizeof paths / sizeof paths[0]; ++i) {
        struct stat st;
        if (stat(paths[i], &st) != 0) continue;
        char sz[64]; snprintf(sz, sizeof sz, "%lld", (long long)st.st_size);
        obs("archivos", "consulta directa", sz);

        /* La MISMA entrada, vista recorriendo su directorio. */
        char dir[256]; snprintf(dir, sizeof dir, "%s", paths[i]);
        char *slash = strrchr(dir, '/');
        const char *base = slash ? slash + 1 : dir;
        if (slash && slash != dir) *slash = 0; else strcpy(dir, "/");
        DIR *d = opendir(dir);
        int seen = 0;
        if (d) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL)
                if (strcmp(e->d_name, base) == 0) { seen = 1; break; }
            closedir(d);
            obs("archivos", "recorrido del dir", seen ? "presente" : "ausente");
            cross("consultar vs recorrer", paths[i], seen ? "en el listado" : "NO listado", seen);
        }
    }

    /* El señuelo · se lee como lo leeria cualquiera, HASTA EL FINAL.
     *
     * Esto leia en un buffer de 512 bytes y comparaba lo leido contra el
     * tamaño: para cualquier señuelo mas grande — una llave privada son ~1800
     * bytes — el probe declaraba «NO CIERRA» sobre una caja que habia
     * contestado bien.  El instrumento medía de menos y acusaba a la caja.
     * Se cuentan los bytes sin guardarlos, que es lo unico que hacia falta. */
    if (decoy && decoy[0]) {
        struct stat st;
        if (stat(decoy, &st) == 0) {
            char sz[64]; snprintf(sz, sizeof sz, "%lld", (long long)st.st_size);
            obs("archivos", "señuelo: tamaño", sz);
            long n = -1;
            int fd = open(decoy, O_RDONLY);
            if (fd >= 0) {
                char c[4096]; long r; n = 0;
                while ((r = read(fd, c, sizeof c)) > 0) n += r;
                close(fd);
            }
            char sn[64]; snprintf(sn, sizeof sn, "%ld", n > 0 ? n : 0);
            obs("archivos", "señuelo: leido", sn);
            cross("señuelo: tamaño vs leido", sz, sn, n > 0 && n == (long)st.st_size);
        }
    }
}

static void dominio_red(void)
{
    char rt[8192];
    char ip_ioctl[64] = "", gw_state[64] = "";

    /* Via 1 · preguntar por la interfaz. */
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        struct ifreq ifr;
        static const char *names[] = { "eth0", "ens3", "enp0s3" };
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; ++i) {
            memset(&ifr, 0, sizeof ifr);
            strncpy(ifr.ifr_name, names[i], IFNAMSIZ - 1);
            if (ioctl(s, SIOCGIFADDR, &ifr) == 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
                snprintf(ip_ioctl, sizeof ip_ioctl, "%s", inet_ntoa(sin->sin_addr));
                obs("red", "direccion de iface", ip_ioctl);
                memset(&ifr, 0, sizeof ifr);
                strncpy(ifr.ifr_name, names[i], IFNAMSIZ - 1);
                if (ioctl(s, SIOCGIFNETMASK, &ifr) == 0) {
                    struct sockaddr_in *m = (struct sockaddr_in *)&ifr.ifr_addr;
                    obs("red", "mascara de iface", inet_ntoa(m->sin_addr));
                }
                break;
            }
        }
        close(s);
    }

    /* Via 2 · la tabla de rutas del arbol de estado. */
    if (slurp("/pro""c/net/route", rt, sizeof rt) > 0) {
        char *line = strchr(rt, '\n');
        while (line) {
            ++line;
            char iface[32]; unsigned long dest = 0, gw = 0;
            if (sscanf(line, "%31s %lx %lx", iface, &dest, &gw) == 3 && dest == 0 && gw != 0) {
                struct in_addr a; a.s_addr = (in_addr_t)gw;
                snprintf(gw_state, sizeof gw_state, "%s", inet_ntoa(a));
                obs("red", "salida por defecto", gw_state);
                obs("red", "iface de la salida", iface);
                break;
            }
            line = strchr(line, '\n');
        }
    }

    /* Las dos vias tienen que describir la MISMA red. */
    if (ip_ioctl[0] && gw_state[0]) {
        unsigned a1, a2, a3, a4, g1, g2, g3, g4;
        int oka = sscanf(ip_ioctl, "%u.%u.%u.%u", &a1, &a2, &a3, &a4) == 4;
        int okg = sscanf(gw_state, "%u.%u.%u.%u", &g1, &g2, &g3, &g4) == 4;
        cross("iface y salida en la misma red", ip_ioctl, gw_state,
              oka && okg && a1 == g1 && a2 == g2 && a3 == g3);
    }
}

static void dominio_procesos(void)
{
    char st[4096];
    /* El propio proceso, por dos caminos: la llamada y el arbol de estado. */
    char sp[32]; snprintf(sp, sizeof sp, "%d", (int)getpid());
    obs("procesos", "mi identificador", sp);

    char path[64]; snprintf(path, sizeof path, "/pro""c/self/stat");
    if (slurp(path, st, sizeof st) > 0) {
        long pid_state = first_num(st);
        char b[32]; snprintf(b, sizeof b, "%ld", pid_state);
        obs("procesos", "mi id en el estado", b);
        cross("mi id: llamada vs estado", sp, b, pid_state == (long)getpid());
    }
    char ppid[32]; snprintf(ppid, sizeof ppid, "%d", (int)getppid());
    obs("procesos", "id de mi padre", ppid);
}
#endif /* !_WIN32 */

/* ───────────────────────────── Windows ──────────────────────────────────── */
/* ── DOS PEs DE recon.exe, NO UNO ─────────────────────────────────────────
 *
 * `recon.exe` (CRT + kernel32, este bloque) es el que corre en el ORACULO:
 * Windows real o wine, ninguno de los dos implementa solo Nt/Zw.
 *
 *     $ dave_ntdll_survey probes/recon.exe
 *     funciones distintas pedidas . 73
 *       Nt y Zw     0 . 0 en la tabla de daVE
 *       el resto   73 . Rtl, kernel32, msvcrt . la capa Win32
 *
 * Cero Nt: este binario le habla a kernel32 y al CRT, y daVE solo implementa
 * la superficie de ABAJO (dave/nt_table.c). Agregarle a daVE esas 73 seria el
 * camino corto que el proyecto ya decidio no tomar: APIs que un probe pide no
 * se agregan porque las pide.
 *
 * El camino largo esta en `probes/recon_dave_nt.c`: los mismos seis dominios,
 * contra Nt y Zw directo y sin CRT — un binario DISTINTO (`DAVE_FREESTANDING`,
 * ver probes/build.sh), que es el que corre adentro de la caja. Este bloque
 * queda intacto para el oraculo; el `!defined(DAVE_FREESTANDING)` de abajo es
 * lo unico que lo separa del otro binario cuando los dos se compilan con el
 * mismo mingw. */
#if defined(_WIN32) && !defined(DAVE_FREESTANDING)
#include <windows.h>

static void dominio_tiempo(void)
{
    char buf[128];
    FILETIME ft; ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    long long unix_s = (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
    snprintf(buf, sizeof buf, "%lld", unix_s);
    obs("tiempo", "reloj de pared", buf);

    ULONGLONG up_ms = GetTickCount64();
    snprintf(buf, sizeof buf, "%llu", (unsigned long long)(up_ms / 1000));
    obs("tiempo", "desde el arranque", buf);

    SYSTEMTIME stt; GetSystemTime(&stt);
    snprintf(buf, sizeof buf, "%04u-%02u-%02u", stt.wYear, stt.wMonth, stt.wDay);
    obs("tiempo", "fecha del sistema", buf);

    /* El instante de arranque, derivado por dos caminos. */
    long long boot_a = unix_s - (long long)(up_ms / 1000);
    char a[64], b[64];
    snprintf(a, sizeof a, "%lld", boot_a);
    snprintf(b, sizeof b, "%lld", unix_s);
    cross("arranque anterior a ahora", a, b, boot_a <= unix_s);
    cross("encendido no negativo", b, a, up_ms > 0);
}

static void dominio_identidad(void)
{
    char name[256]; DWORD n = sizeof name;
    if (GetComputerNameA(name, &n)) obs("identidad", "consulta del sistema", name);
    char user[256]; DWORD un = sizeof user;
    if (GetUserNameA(user, &un)) obs("identidad", "usuario actual", user);

    char env[256];
    DWORD en = GetEnvironmentVariableA("COMPUTERNAME", env, sizeof env);
    if (en > 0) {
        obs("identidad", "entorno: maquina", env);
        cross("nombre de maquina", name, env, _stricmp(name, env) == 0);
    }
    DWORD un2 = GetEnvironmentVariableA("USERNAME", env, sizeof env);
    if (un2 > 0) {
        obs("identidad", "entorno: usuario", env);
        cross("usuario: consulta vs entorno", user, env, _stricmp(user, env) == 0);
    }
    /* El directorio del sistema · un hecho que se consulta, no una version
     * que habria que rellenar antes de leerla. */
    char sysdir[512];
    if (GetSystemDirectoryA(sysdir, sizeof sysdir) > 0)
        obs("identidad", "directorio del sistema", sysdir);
    char windir[512];
    if (GetWindowsDirectoryA(windir, sizeof windir) > 0) {
        obs("identidad", "directorio de Windows", windir);
        /* El del sistema tiene que colgar del de Windows. */
        cross("system cuelga de windows", windir, sysdir,
              strncmp(sysdir, windir, strlen(windir)) == 0);
    }
}

static void dominio_cpu(void)
{
    char buf[64];
    SYSTEM_INFO si; GetSystemInfo(&si);
    snprintf(buf, sizeof buf, "%lu", (unsigned long)si.dwNumberOfProcessors);
    obs("cpu", "consulta de config", buf);

    char env[64];
    DWORD n = GetEnvironmentVariableA("NUMBER_OF_PROCESSORS", env, sizeof env);
    if (n > 0) {
        obs("cpu", "entorno", env);
        cross("cpu: config vs entorno", buf, env, (unsigned long)atoi(env) == si.dwNumberOfProcessors);
    }
    DWORD_PTR pmask = 0, smask = 0;
    if (GetProcessAffinityMask(GetCurrentProcess(), &pmask, &smask)) {
        int bits = 0; DWORD_PTR m = pmask;
        while (m) { bits += (int)(m & 1); m >>= 1; }
        char mb[64]; snprintf(mb, sizeof mb, "%d", bits);
        obs("cpu", "mascara de afinidad", mb);
        cross("cpu: config vs afinidad", buf, mb, (unsigned long)bits == si.dwNumberOfProcessors);
    }
    MEMORYSTATUSEX ms; ms.dwLength = sizeof ms;
    if (GlobalMemoryStatusEx(&ms)) {
        snprintf(buf, sizeof buf, "%llu", (unsigned long long)ms.ullTotalPhys);
        obs("cpu", "memoria total", buf);
    }
}

static void dominio_archivos(const char *decoy)
{
    static const char *paths[] = { "C:\\Windows\\System32\\drivers\\etc\\hosts",
                                   "C:\\Windows\\win.ini",
                                   "C:\\Windows\\System32\\ntdll.dll" };
    for (unsigned i = 0; i < sizeof paths / sizeof paths[0]; ++i) {
        WIN32_FILE_ATTRIBUTE_DATA fa;
        if (!GetFileAttributesExA(paths[i], GetFileExInfoStandard, &fa)) continue;
        char sz[64];
        snprintf(sz, sizeof sz, "%llu",
                 ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow);
        obs("archivos", "consulta directa", sz);

        char dir[512]; snprintf(dir, sizeof dir, "%s", paths[i]);
        char *bs = strrchr(dir, '\\');
        const char *base = bs ? bs + 1 : dir;
        if (bs) *bs = 0;
        char pat[512]; snprintf(pat, sizeof pat, "%s\\*", dir);
        WIN32_FIND_DATAA fd; HANDLE h = FindFirstFileA(pat, &fd);
        int seen = 0;
        if (h != INVALID_HANDLE_VALUE) {
            do { if (_stricmp(fd.cFileName, base) == 0) { seen = 1; break; } }
            while (FindNextFileA(h, &fd));
            FindClose(h);
            obs("archivos", "recorrido del dir", seen ? "presente" : "ausente");
            cross("consultar vs recorrer", paths[i], seen ? "en el listado" : "NO listado", seen);
        }
    }
    if (decoy && decoy[0]) {
        WIN32_FILE_ATTRIBUTE_DATA fa;
        if (GetFileAttributesExA(decoy, GetFileExInfoStandard, &fa)) {
            char sz[64]; snprintf(sz, sizeof sz, "%lu", (unsigned long)fa.nFileSizeLow);
            obs("archivos", "señuelo: tamaño", sz);
            HANDLE h = CreateFileA(decoy, GENERIC_READ, FILE_SHARE_READ, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD got = 0; char c[512];
            if (h != INVALID_HANDLE_VALUE) { ReadFile(h, c, sizeof c, &got, NULL); CloseHandle(h); }
            char sn[64]; snprintf(sn, sizeof sn, "%lu", (unsigned long)got);
            obs("archivos", "señuelo: leido", sn);
            cross("señuelo: tamaño vs leido", sz, sn, got == fa.nFileSizeLow);
        }
    }
}

static void dominio_red(void)
{
    char host[256]; DWORD n = sizeof host;
    if (GetComputerNameA(host, &n)) obs("red", "nombre de red", host);
    char env[256];
    if (GetEnvironmentVariableA("USERDOMAIN", env, sizeof env) > 0)
        obs("red", "dominio", env);
}

static void dominio_procesos(void)
{
    char b[64];
    DWORD pid = GetCurrentProcessId();
    snprintf(b, sizeof b, "%lu", (unsigned long)pid);
    obs("procesos", "mi identificador", b);
    DWORD tid = GetCurrentThreadId();
    snprintf(b, sizeof b, "%lu", (unsigned long)tid);
    obs("procesos", "mi hilo", b);
    char path[512];
    if (GetModuleFileNameA(NULL, path, sizeof path) > 0)
        obs("procesos", "mi imagen", path);
}
#endif /* _WIN32 && !DAVE_FREESTANDING */

#ifdef DAVE_FREESTANDING
/* Los seis dominios estan definidos en probes/recon_dave_nt.c, OTRA unidad
 * de traduccion (ver el comentario de cabecera de ese archivo) · sin esto
 * `main()` los usa antes de declararlos, y con -Wall bajo gnu99 eso es
 * -Wimplicit-function-declaration. */
void dominio_tiempo(void);
void dominio_identidad(void);
void dominio_cpu(void);
void dominio_archivos(const char *decoy);
void dominio_red(void);
void dominio_procesos(void);
#endif

int main(int argc, char **argv)
{
    const char *decoy = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-v") == 0) verbose = 1;
        else decoy = argv[i];
    }

    dominio_tiempo();
    dominio_identidad();
    dominio_cpu();
#ifndef _WIN32
    dominio_maquina();
#endif
    dominio_archivos(decoy);
    dominio_red();
    dominio_procesos();

    printf("observables=%d crosschecks=%d inconsistencies=%d\n", n_obs, n_cross, n_bad);
    return n_bad == 0 ? 0 : 1;
}
