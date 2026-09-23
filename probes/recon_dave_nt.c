/*
 * sotOs · recon · LA MITAD WINDOWS, CONTRA Nt Y Zw DIRECTO · SIN CRT.
 *
 * recon.c deja escrito por que la version normal de `recon.exe` (CRT +
 * kernel32, ver `#ifdef _WIN32` en recon.c) no corre bajo daVE: pide 73
 * funciones Win32 distintas y daVE implementa la capa de ABAJO, Nt y Zw —
 * cero de esas 73 estan en su tabla (dave/nt_table.c).  Cerrarlo agregandole
 * a daVE esas 73 seria lo que el proyecto ya decidio NO hacer: APIs que un
 * probe consume no se agregan porque un probe las pida.
 *
 * Este archivo es el camino largo: los seis dominios de recon.c, reescritos
 * para pedir DIRECTO las Nt* que daVE ya tiene, sin pasar por kernel32 y sin
 * CRT.  Se enlaza junto con `src/test/dave-ntdll/winshim.c` — que YA es
 * exactamente esto (arranque, printf, todo contra Nt* nada mas) — pero para
 * SU suite, no para recon. El runtime que de verdad se enlaza aca es
 * `probes/recon_dave_rt.c`, un recorte propio con solo lo que recon.c y este
 * archivo usan (ver su cabecera: enlazar winshim.c entero traia importes de
 * Rtl* que dave/nt_table.c no tiene, y un PE con un import sin resolver no
 * carga aunque nada lo llame). No se toca winshim.c en ningun caso: esto es
 * OTRO probe, como pedia el comentario que dejo esto pendiente, no una
 * funcion mas ahi adentro.
 *
 * LO QUE SE MIDE Y LO QUE NO (honesto, no silencioso)
 *
 *   tiempo      SOLIDO · NtQuerySystemTime, NtGetTickCount y
 *               SystemTimeOfDayInformation son tres vias independientes.
 *   cpu         SOLIDO · SystemBasicInformation (dos campos del MISMO
 *               llamado, como GetSystemInfo/GetProcessAffinityMask en la
 *               mitad CRT) contra NtQueryInformationProcess por separado.
 *   procesos    SOLIDO · el TEB (dato de proceso, sin syscall) contra
 *               NtQueryInformationProcess (syscall real).
 *   archivos    PARCIAL · dave/fs/store.c arranca VACIO (no siembra
 *               hosts/win.ini/ntdll.dll, igual que sotfs no trae binarios de
 *               regalo) asi que en vez de preguntar por rutas fijas que no
 *               van a estar, este dominio CREA su propio archivo y lo mide
 *               por las dos vias que quedan sin arriesgar una enumeracion de
 *               directorio sobre un namespace que Hito 4 todavia no tiene
 *               (dave/nt/file.c: "no esta el Object Manager").
 *   identidad   MINIMO A PROPOSITO · sin bloque de entorno (winshim.c,
 *               ds_GetEnvironmentVariableA lo dice: "daVE NO TIENE BLOQUE")
 *               y sin LSA no hay SEGUNDA via para nombre de maquina o
 *               usuario todavia.  Se deja la consulta de registro sola —
 *               NtOpenKey + NtQueryValueKey contra ComputerName — que hoy
 *               no encuentra nada (dave/reg/store.c tambien arranca vacio)
 *               pero es real: el dia que el registro tenga semillas, esto
 *               empieza a contestar sin tocarse.
 *   red         VACIO A PROPOSITO · ninguna de las dos vias de arriba
 *               existe todavia bajo daVE.  Queda la funcion, sin observables,
 *               en vez de inventar una tercera via que no hay.
 *
 * Nada de esto INVENTA una respuesta para cerrar un hueco: un observable que
 * no se puede armar sin fabricar datos, no se arma.  Es la misma regla que
 * "archivos" ya seguia en la mitad CRT con GetFileAttributesExA. */
#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winternl.h>
#include <stdarg.h>

/* ── lo que aporta recon_dave_rt.c, declarado (no definido) aca ──────────
 * Son funciones GLOBALES corrientes ahi, sin cabecera propia — declararlas
 * es lo unico que hace falta para usarlas desde esta otra unidad de
 * traduccion.  wcslen usa WCHAR == unsigned short, lo mismo que ahi. */
extern int    snprintf(char *b, size_t c, const char *f, ...);
extern void  *memset(void *d, int c, size_t n);
extern size_t wcslen(const unsigned short *s);

/* ── obs()/cross() de recon.c · mismo contrato, un solo binario ─────────── */
extern void obs(const char *dominio, const char *via, const char *valor);
extern void cross(const char *que, const char *a, const char *b, int igual);

/* ═══════════════════════════ utilidades locales ═══════════════════════════
 * Nada de esto llama a Nt* · son conversiones puras, no hace falta Rtl (que
 * de cualquier forma daVE no tiene: dave/nt_table.c no expone ni una Rtl*). */

static void ascii_to_wcs(WCHAR *dst, const char *src, int cap)
{
    int i = 0;
    for (; src[i] && i < cap - 1; ++i) dst[i] = (WCHAR)(unsigned char)src[i];
    dst[i] = 0;
}

static void wcs_to_ascii(char *dst, const WCHAR *src, int src_chars, int cap)
{
    int i = 0;
    for (; i < src_chars && i < cap - 1; ++i) {
        WCHAR c = src[i];
        dst[i] = (c < 128) ? (char)c : '?';
    }
    dst[i] = 0;
}

static int popcount_ptr(ULONG_PTR m)
{
    int n = 0;
    while (m) { n += (int)(m & 1); m >>= 1; }
    return n;
}

static void init_us(UNICODE_STRING *us, WCHAR *buf)
{
    size_t n = wcslen(buf);
    us->Buffer = buf;
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)(us->Length + sizeof(WCHAR));
}

/* ═══════════════════════════════ tiempo ════════════════════════════════ */
/* 1601→1970 en unidades de 100ns · la MISMA constante que usa cualquier
 * conversion de FILETIME, verificable a mano: 369 años, con sus bisiestos. */
#define RX_EPOCH_DIFF_100NS 116444736000000000ULL

void dominio_tiempo(void)
{
    char buf[64];
    LARGE_INTEGER now;
    NTSTATUS s_now = NtQuerySystemTime(&now);
    long long unix_s = -1;
    if (s_now >= 0) {
        unix_s = (long long)(((ULONGLONG)now.QuadPart - RX_EPOCH_DIFF_100NS) / 10000000ULL);
        snprintf(buf, sizeof buf, "%lld", unix_s);
        obs("tiempo", "reloj de pared (NtQuerySystemTime)", buf);
    }

    ULONG ticks_ms = NtGetTickCount();
    long ticks_s = (long)(ticks_ms / 1000u);
    snprintf(buf, sizeof buf, "%ld", ticks_s);
    obs("tiempo", "desde el arranque (NtGetTickCount)", buf);

    SYSTEM_TIMEOFDAY_INFORMATION tod;
    memset(&tod, 0, sizeof tod);
    NTSTATUS s_tod = NtQuerySystemInformation(SystemTimeOfDayInformation, &tod, sizeof tod, NULL);
    long long up_state = -1;
    if (s_tod >= 0) {
        up_state = (long long)(((ULONGLONG)tod.SystemTime.QuadPart -
                                 (ULONGLONG)tod.BootTime.QuadPart) / 10000000ULL);
        snprintf(buf, sizeof buf, "%lld", up_state);
        obs("tiempo", "encendido (SystemTimeOfDayInformation)", buf);
    }

    if (up_state >= 0) {
        long long d = (long long)ticks_s - up_state;
        if (d < 0) d = -d;
        char a[32], b[32];
        snprintf(a, sizeof a, "%ld", ticks_s);
        snprintf(b, sizeof b, "%lld", up_state);
        cross("encendido: contador vs arbol del sistema", a, b, d <= 5);
    }
    if (s_now >= 0 && s_tod >= 0) {
        long long boot_from_tod = (long long)(((ULONGLONG)tod.BootTime.QuadPart -
                                                 RX_EPOCH_DIFF_100NS) / 10000000ULL);
        char a[32], b[32];
        snprintf(a, sizeof a, "%lld", unix_s);
        snprintf(b, sizeof b, "%lld", boot_from_tod);
        cross("arranque anterior a ahora", a, b, boot_from_tod <= unix_s);
    }
}

/* ════════════════════════════════ cpu ═════════════════════════════════ */
void dominio_cpu(void)
{
    char buf[32];
    SYSTEM_BASIC_INFORMATION sbi;
    memset(&sbi, 0, sizeof sbi);
    NTSTATUS s1 = NtQuerySystemInformation(SystemBasicInformation, &sbi, sizeof sbi, NULL);
    int n_conf = -1, n_mask_sys = -1;
    if (s1 >= 0) {
        n_conf = (int)sbi.NumberOfProcessors;
        snprintf(buf, sizeof buf, "%d", n_conf);
        obs("cpu", "consulta de config (SystemBasicInformation)", buf);

        n_mask_sys = popcount_ptr(sbi.ActiveProcessorsAffinityMask);
        snprintf(buf, sizeof buf, "%d", n_mask_sys);
        obs("cpu", "mascara activa (mismo llamado)", buf);
    }

    PROCESS_BASIC_INFORMATION pbi;
    memset(&pbi, 0, sizeof pbi);
    NTSTATUS s2 = NtQueryInformationProcess(NtCurrentProcess(), ProcessBasicInformation,
                                             &pbi, sizeof pbi, NULL);
    int n_mask_proc = -1;
    if (s2 >= 0) {
        n_mask_proc = popcount_ptr(pbi.AffinityMask);
        snprintf(buf, sizeof buf, "%d", n_mask_proc);
        obs("cpu", "afinidad del proceso (NtQueryInformationProcess)", buf);
    }

    if (n_conf >= 0 && n_mask_sys >= 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", n_conf); snprintf(b, sizeof b, "%d", n_mask_sys);
        cross("cpu: config vs mascara activa", a, b, n_conf == n_mask_sys);
    }
    if (n_conf >= 0 && n_mask_proc >= 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", n_conf); snprintf(b, sizeof b, "%d", n_mask_proc);
        cross("cpu: config vs afinidad del proceso", a, b, n_conf == n_mask_proc);
    }
}

/* ═════════════════════════════ archivos ════════════════════════════════ */
void dominio_archivos(const char *decoy)
{
    /* El senuelo llega por argv en la mitad CRT · el arranque de daVE
     * (winshim.c: mainCRTStartup) todavia no reenvia argumentos de linea de
     * comando, asi que no hay nada que hacer con el aca. Ver el comentario
     * de cabecera. */
    (void)decoy;

    WCHAR namebuf[32];
    ascii_to_wcs(namebuf, "recon_probe.tmp", 32);
    UNICODE_STRING us;
    init_us(&us, namebuf);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);

    static const char PAYLOAD[] = "sotOs recon probe\n";
    HANDLE h = NULL;
    IO_STATUS_BLOCK iosb;
    NTSTATUS s = NtCreateFile(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
                               FILE_ATTRIBUTE_NORMAL, 0, FILE_SUPERSEDE,
                               FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (s < 0 || !h) return;
    LARGE_INTEGER off; off.QuadPart = 0;
    NtWriteFile(h, NULL, NULL, NULL, &iosb, PAYLOAD, (ULONG)(sizeof PAYLOAD - 1), &off, NULL);
    NtClose(h);

    /* Via 1 · el tamano declarado por la consulta de atributos. */
    FILE_NETWORK_OPEN_INFORMATION fi;
    memset(&fi, 0, sizeof fi);
    s = NtQueryFullAttributesFile(&oa, &fi);
    if (s < 0) return;
    char sz[32];
    snprintf(sz, sizeof sz, "%lld", (long long)fi.EndOfFile.QuadPart);
    obs("archivos", "consulta directa (tamaño)", sz);

    /* Via 2 · lo que efectivamente entrega una lectura completa · la MISMA
     * comparacion que "señuelo: tamaño vs leido" hace en la mitad Linux y en
     * la mitad CRT, aca con el archivo propio en vez de un señuelo externo. */
    h = NULL;
    s = NtCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                      FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (s >= 0 && h) {
        char rbuf[256];
        off.QuadPart = 0;
        NTSTATUS rs = NtReadFile(h, NULL, NULL, NULL, &iosb, rbuf, sizeof rbuf, &off, NULL);
        NtClose(h);
        long got = (rs >= 0) ? (long)iosb.Information : 0;
        char sn[32];
        snprintf(sn, sizeof sn, "%ld", got);
        obs("archivos", "leido completo", sn);
        cross("archivo propio: tamaño vs leido", sz, sn,
              got == (long)fi.EndOfFile.QuadPart);
    }
}

/* ═══════════════════════════════ identidad ═════════════════════════════ */
/* NtOpenKey + NtQueryValueKey contra el registro que daVE ya implementa
 * (dave/nt/reg.c) · sin Rtl, arma la UNICODE_STRING a mano.  dave/reg/store.c
 * arranca vacio (no hay ComputerName sembrado) asi que esto hoy no encuentra
 * nada — y esta escrito para no fabricar un nombre si no lo encuentra. */
static int rx_registry_computer_name(char *out, int cap)
{
    WCHAR keypath[96], valname[16];
    ascii_to_wcs(keypath,
        "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
        96);
    ascii_to_wcs(valname, "ComputerName", 16);

    UNICODE_STRING us_key, us_val;
    init_us(&us_key, keypath);
    init_us(&us_val, valname);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us_key, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE hk = NULL;
    if (NtOpenKey(&hk, KEY_QUERY_VALUE, &oa) < 0 || !hk) return 0;

    unsigned char vbuf[256];
    ULONG got = 0;
    NTSTATUS s = NtQueryValueKey(hk, &us_val, KeyValuePartialInformation, vbuf, sizeof vbuf, &got);
    NtClose(hk);
    if (s < 0) return 0;

    KEY_VALUE_PARTIAL_INFORMATION *kv = (KEY_VALUE_PARTIAL_INFORMATION *)vbuf;
    wcs_to_ascii(out, (const WCHAR *)kv->Data, (int)(kv->DataLength / sizeof(WCHAR)), cap);
    return out[0] != 0;
}

void dominio_identidad(void)
{
    char name[64];
    if (rx_registry_computer_name(name, sizeof name))
        obs("identidad", "consulta del sistema (registro)", name);
    /* Sin observable no es un fallo del probe: es que dave/reg/store.c
     * arranca vacio, exactamente lo mismo que dave/fs/store.c para
     * "archivos" arriba. Ver el comentario de cabecera del archivo. */
}

/* ═════════════════════════════════ red ═════════════════════════════════ */
void dominio_red(void)
{
    /* Ninguna via de red (interfaz, tabla de rutas) esta en dave/nt_table.c
     * todavia · una tercera via inventada seria peor que no tener ninguna.
     * Queda la funcion, vacia y dicha, en vez de borrada en silencio. */
}

/* ═══════════════════════════════ procesos ═══════════════════════════════ */
void dominio_procesos(void)
{
    char b[24];
    /* Via 1 · el TEB, dato de proceso · sin syscall. */
    CLIENT_ID cid = NtCurrentTeb()->ClientId;
    unsigned long pid_teb = (unsigned long)(ULONG_PTR)cid.UniqueProcess;
    snprintf(b, sizeof b, "%lu", pid_teb);
    obs("procesos", "mi identificador (TEB)", b);

    unsigned long tid_teb = (unsigned long)(ULONG_PTR)cid.UniqueThread;
    snprintf(b, sizeof b, "%lu", tid_teb);
    obs("procesos", "mi hilo (TEB)", b);

    /* Via 2 · NtQueryInformationProcess, syscall real, independiente del TEB. */
    PROCESS_BASIC_INFORMATION pbi;
    memset(&pbi, 0, sizeof pbi);
    NTSTATUS s = NtQueryInformationProcess(NtCurrentProcess(), ProcessBasicInformation,
                                            &pbi, sizeof pbi, NULL);
    if (s >= 0) {
        unsigned long pid_nt = (unsigned long)pbi.UniqueProcessId;
        snprintf(b, sizeof b, "%lu", pid_nt);
        obs("procesos", "mi identificador (NtQueryInformationProcess)", b);

        char a[24], c[24];
        snprintf(a, sizeof a, "%lu", pid_teb);
        snprintf(c, sizeof c, "%lu", pid_nt);
        cross("mi id: TEB vs NtQueryInformationProcess", a, c, pid_teb == pid_nt);

        unsigned long ppid = (unsigned long)pbi.InheritedFromUniqueProcessId;
        snprintf(b, sizeof b, "%lu", ppid);
        obs("procesos", "id de mi padre", b);
    }
}

/* recon.c llama a estos seis nombres sin verlos: `main()` esta compilado en
 * la MISMA unidad de traduccion que el `#elif defined(DAVE_FREESTANDING)` de
 * recon.c, que es el que de verdad los invoca.  Estos prototipos existen
 * solo para que -Wmissing-prototypes (si algun dia se prende) no se queje;
 * hoy no hace falta declararlos porque recon.c no los prototipa tampoco. */
