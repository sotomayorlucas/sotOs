/*
 * hwident.exe -- the registry values a sample reads to learn what firmware it runs on: HKLM\HARDWARE\DESCRIPTION\System\SystemBiosVersion
 * and \Identifier.  A real mingw-w64 PE32+ (no CRT, ntdll only), run by daVE under each deception policy: the truth says "QEMU", the
 * "clean sandbox" policy says what an ordinary PC says.
 */
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;
typedef struct { union { NTSTATUS Status; void *Pointer; } u; unsigned long long Information; } IO_STATUS_BLOCK;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING;
typedef struct { ULONG Length; void *RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OBJECT_ATTRIBUTES;
typedef struct { ULONG TitleIndex; ULONG Type; ULONG DataLength; unsigned char Data[256]; } KEY_VALUE_PARTIAL;

extern NTSTATUS NtWriteFile(void *, void *, void *, void *, IO_STATUS_BLOCK *, const void *, ULONG, void *, void *);
extern NTSTATUS NtTerminateProcess(void *, NTSTATUS);
extern NTSTATUS NtOpenKey(void **, ULONG, OBJECT_ATTRIBUTES *);
extern NTSTATUS NtQueryValueKey(void *, UNICODE_STRING *, int, void *, ULONG, ULONG *);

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

static void ustr(UNICODE_STRING *u, WCHAR *buf, const char *s) {
    unsigned n = 0;
    while (s[n]) { buf[n] = (WCHAR)(unsigned char)s[n]; n++; }
    buf[n] = 0;
    u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)(n * 2 + 2); u->Buffer = buf;
}

static void show(void *key, const char *name) {
    UNICODE_STRING vn; WCHAR nb[64];
    static KEY_VALUE_PARTIAL kv;
    ULONG rl = 0; char out[130]; unsigned m = 0;
    ustr(&vn, nb, name);
    NTSTATUS st = NtQueryValueKey(key, &vn, 2 /* KeyValuePartialInformation */, &kv, sizeof(kv), &rl);
    puts_("daVE/hwident: "); puts_(name); puts_(" = ");
    if (st != 0) { puts_("(not found)\r\n"); return; }
    for (unsigned i = 0; i + 1 < kv.DataLength && m < 120; i += 2) {      /* UTF-16 -> ASCII; a multi-sz's empty tail prints nothing */
        if (kv.Data[i] == 0 && kv.Data[i + 1] == 0) break;
        out[m++] = (kv.Data[i + 1] == 0 && kv.Data[i] >= 32 && kv.Data[i] < 127) ? (char)kv.Data[i] : '?';
    }
    out[m] = 0;
    puts_("\""); puts_(out); puts_("\"\r\n");
}

void hwident(void) {
    UNICODE_STRING kn; WCHAR kb[128]; OBJECT_ATTRIBUTES oa; void *key = 0;
    con = stdout_handle();
    ustr(&kn, kb, "\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System");
    oa.Length = sizeof oa; oa.RootDirectory = 0; oa.ObjectName = &kn; oa.Attributes = 0x40; oa.SecurityDescriptor = 0; oa.SecurityQualityOfService = 0;
    if (NtOpenKey(&key, 0x20019 /* KEY_READ */, &oa) != 0) puts_("daVE/hwident: cannot open HARDWARE\\DESCRIPTION\\System\r\n");
    else { show(key, "SystemBiosVersion"); show(key, "Identifier"); }
    NtTerminateProcess((void *)-1, 0);
    for (;;) { }
}
