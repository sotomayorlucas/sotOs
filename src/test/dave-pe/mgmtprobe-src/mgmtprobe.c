/*
 * mgmtprobe.exe -- lo que una muestra de Windows puede averiguar de los PUERTOS SERIE de la maquina, y de los procesos que corren.
 *
 * Es la sonda del criterio de salida de la Fase 2 del plano de gestion (docs/management-plane.md §4.6): el canal de control es una UART
 * en COM4 (0x2E8) y un proceso dentro del guest (mgmtd); NINGUNA personalidad puede verlos.  Esta es la parte de daVE.  Un PE REAL de mingw-w64
 * (sin CRT, solo ntdll) que pregunta por todos los lados por los que Windows se entera de un puerto serie:
 *
 *   - el registro: HARDWARE\DEVICEMAP\SERIALCOMM (la lista de puertos), Services\Serial (el driver), Enum\ACPI\PNP0501 (el dispositivo)
 *   - el espacio de nombres: \??\COM1..4 (lo que resuelve CreateFile("\\.\COM4")) y \Device\Serial0..3
 *   - SystemProcessInformation: los nombres de imagen de los procesos
 *
 * Cada pregunta imprime su ESTADO NT.  La prueba compara dos cosas, ninguna de las cuales depende de que daVE modele un puerto serie:
 *   1. COM4 y Serial3 contestan LO MISMO que COM9 y Serial9, que no existen en ninguna maquina: el canal de control no se distingue de la nada;
 *   2. la salida es identica con y sin el canal habilitado en el host (tools/mgmt-invisibility-gate.sh arranca la VM de las dos maneras).
 */
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;
typedef struct { union { NTSTATUS Status; void *Pointer; } u; unsigned long long Information; } IO_STATUS_BLOCK;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING;
typedef struct { ULONG Length; void *RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OBJECT_ATTRIBUTES;

extern NTSTATUS NtWriteFile(void *, void *, void *, void *, IO_STATUS_BLOCK *, const void *, ULONG, void *, void *);
extern NTSTATUS NtTerminateProcess(void *, NTSTATUS);
extern NTSTATUS NtOpenKey(void **, ULONG, OBJECT_ATTRIBUTES *);
extern NTSTATUS NtOpenFile(void **, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
extern NTSTATUS NtClose(void *);
extern NTSTATUS NtQuerySystemInformation(int, void *, ULONG, ULONG *);

static void *stdout_handle(void) {
    unsigned char *teb;
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
    unsigned char *peb = *(unsigned char **)(teb + 0x60);
    unsigned char *params = *(unsigned char **)(peb + 0x20);
    return *(void **)(params + 0x28);
}
static void *con;
static void put(const char *s, unsigned long n) { IO_STATUS_BLOCK iosb; NtWriteFile(con, 0, 0, 0, &iosb, s, n, 0, 0); }
static unsigned long len(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }
static void puts_(const char *s) { put(s, len(s)); }
/* Una linea = UNA escritura: si se escribiera en pedazos, el drenaje de sottrace (otro hilo de orch, que tambien imprime en COM1) podia
 * meter su linea en el medio de la nuestra y la comparacion entre dos arranques fallaba por ruido, no por un cambio real. */
static char ln[256];
static unsigned lnn;
static void l_reset(void) { lnn = 0; }
static void l_s(const char *s) { while (*s && lnn < sizeof ln - 4) ln[lnn++] = *s++; }
static void l_hex(unsigned long v) {
    static const char d[] = "0123456789ABCDEF";
    l_s("0x");
    for (int i = 0; i < 8; i++) { if (lnn < sizeof ln - 4) ln[lnn++] = d[(v >> (28 - 4 * i)) & 15]; }
}
static void l_flush(void) { ln[lnn++] = '\r'; ln[lnn++] = '\n'; put(ln, lnn); lnn = 0; }

static void ustr(UNICODE_STRING *u, WCHAR *buf, const char *s) {
    unsigned n = 0;
    while (s[n]) { buf[n] = (WCHAR)(unsigned char)s[n]; n++; }
    buf[n] = 0;
    u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)(n * 2 + 2); u->Buffer = buf;
}
static void oa_init(OBJECT_ATTRIBUTES *oa, UNICODE_STRING *n) {
    oa->Length = sizeof *oa; oa->RootDirectory = 0; oa->ObjectName = n; oa->Attributes = 0x40; oa->SecurityDescriptor = 0; oa->SecurityQualityOfService = 0;
}

static void key(const char *path, const char *label) {
    UNICODE_STRING n; WCHAR b[160]; OBJECT_ATTRIBUTES oa; void *h = 0;
    ustr(&n, b, path); oa_init(&oa, &n);
    NTSTATUS st = NtOpenKey(&h, 0x20019, &oa);
    l_reset(); l_s("daVE/mgmtprobe: "); l_s(label); l_s(" = "); l_hex((unsigned long)st); l_flush();
    if (st == 0) NtClose(h);
}
static void file(const char *path, const char *label) {
    UNICODE_STRING n; WCHAR b[160]; OBJECT_ATTRIBUTES oa; void *h = 0; IO_STATUS_BLOCK iosb;
    ustr(&n, b, path); oa_init(&oa, &n);
    NTSTATUS st = NtOpenFile(&h, 0x80100080 /* FILE_READ_ATTRIBUTES | SYNCHRONIZE */, &oa, &iosb, 7, 0x20);
    l_reset(); l_s("daVE/mgmtprobe: "); l_s(label); l_s(" = "); l_hex((unsigned long)st); l_flush();
    if (st == 0) NtClose(h);
}

/* SystemProcessInformation (5): una lista de SYSTEM_PROCESS_INFORMATION encadenada por NextEntryOffset; ImageName en el offset 0x38. */
static void processes(void) {
    static unsigned char buf[16384];
    ULONG rl = 0;
    NTSTATUS st = NtQuerySystemInformation(5, buf, sizeof buf, &rl);
    l_reset(); l_s("daVE/mgmtprobe: SystemProcessInformation = "); l_hex((unsigned long)st); l_flush();
    if (st != 0) return;
    unsigned char *p = buf; unsigned n = 0;
    for (;;) {
        UNICODE_STRING *img = (UNICODE_STRING *)(p + 0x38);
        char nm[64]; unsigned m = 0;
        for (unsigned i = 0; img->Buffer && i < img->Length / 2 && m < 60; i++) { WCHAR c = img->Buffer[i]; nm[m++] = (c >= 32 && c < 127) ? (char)c : '?'; }
        nm[m] = 0;
        l_reset(); l_s("daVE/mgmtprobe: process["); l_hex(n); l_s("] = \""); l_s(nm); l_s("\""); l_flush();
        ULONG next = *(ULONG *)p;
        n++;
        if (next == 0 || n >= 64) break;
        p += next;
    }
}

void mgmtprobe(void) {
    con = stdout_handle();
    key("\\Registry\\Machine\\HARDWARE\\DEVICEMAP\\SERIALCOMM", "key SERIALCOMM");
    key("\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Serial", "key Services\\Serial");
    key("\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum\\ACPI\\PNP0501", "key Enum\\ACPI\\PNP0501");
    file("\\??\\COM1", "file COM1"); file("\\??\\COM2", "file COM2"); file("\\??\\COM3", "file COM3");
    file("\\??\\COM4", "file COM4");                       /* el canal de control (0x2E8) */
    file("\\??\\COM9", "file COM9");                       /* el testigo: no existe en ninguna maquina */
    file("\\Device\\Serial0", "file Serial0"); file("\\Device\\Serial1", "file Serial1"); file("\\Device\\Serial2", "file Serial2");
    file("\\Device\\Serial3", "file Serial3");             /* el canal de control */
    file("\\Device\\Serial9", "file Serial9");             /* el testigo */
    processes();
    l_reset(); l_s("daVE/mgmtprobe: done"); l_flush();
    NtTerminateProcess((void *)-1, 0);
    for (;;) { }
}
