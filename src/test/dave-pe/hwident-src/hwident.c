/*
 * hwident.exe -- the registry values a sample reads to learn what firmware it runs on: HKLM\HARDWARE\DESCRIPTION\System\SystemBiosVersion
 * and \Identifier, and the SMBIOS table behind GetSystemFirmwareTable('RSMB') -- where WMI's Win32_BIOS and Win32_ComputerSystem come
 * from -- plus the network adapter under Control\Class\{4d36e972-...} and NetworkCards, which names the NIC's maker.  A real mingw-w64 PE32+ (no CRT, ntdll only), run by daVE under each deception policy: the registry truth says "QEMU", the
 * "clean sandbox" policy says what an ordinary PC says, and the firmware table describes that same ordinary PC.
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
extern NTSTATUS NtQuerySystemInformation(int, void *, ULONG, ULONG *);
extern NTSTATUS NtQueryInformationThread(void *, int, void *, ULONG, ULONG *);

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

static void show(void *key, const char *name, const char *label) {
    UNICODE_STRING vn; WCHAR nb[64];
    static KEY_VALUE_PARTIAL kv;
    ULONG rl = 0; char out[130]; unsigned m = 0;
    ustr(&vn, nb, name);
    NTSTATUS st = NtQueryValueKey(key, &vn, 2 /* KeyValuePartialInformation */, &kv, sizeof(kv), &rl);
    puts_("daVE/hwident: "); puts_(label); puts_(" = ");
    if (st != 0) { puts_("(not found)\r\n"); return; }
    for (unsigned i = 0; i + 1 < kv.DataLength && m < 120; i += 2) {      /* UTF-16 -> ASCII; a multi-sz's empty tail prints nothing */
        if (kv.Data[i] == 0 && kv.Data[i + 1] == 0) break;
        out[m++] = (kv.Data[i + 1] == 0 && kv.Data[i] >= 32 && kv.Data[i] < 127) ? (char)kv.Data[i] : '?';
    }
    out[m] = 0;
    puts_("\""); puts_(out); puts_("\"\r\n");
}

/* SYSTEM_FIRMWARE_TABLE_INFORMATION: ProviderSignature(4) Action(4) TableID(4) TableBufferLength(4) TableBuffer[] ;
 * for 'RSMB' the buffer is a RawSMBIOSData: Used20(1) Major(1) Minor(1) DmiRevision(1) Length(4) then the structure table. */
static void firmware(void) {
    static unsigned char q[16 + 8 + 1024];
    ULONG rl = 0;
    unsigned i;

    for (i = 0; i < sizeof q; i++) q[i] = 0;
    { ULONG rsmb = 0x52534D42u;                   /* 'RSMB' as the C multi-character constant Windows uses */
      q[0] = (unsigned char)rsmb; q[1] = (unsigned char)(rsmb >> 8); q[2] = (unsigned char)(rsmb >> 16); q[3] = (unsigned char)(rsmb >> 24); }
    q[4] = 1;                                     /* Action: get */
    NTSTATUS st = NtQuerySystemInformation(76 /* SystemFirmwareTableInformation */, q, sizeof q, &rl);
    puts_("daVE/hwident: RSMB = ");
    if (st != 0) { puts_("(not available)\r\n"); return; }
    {
        unsigned char *raw = q + 16;              /* RawSMBIOSData */
        unsigned len = (unsigned)raw[4] | ((unsigned)raw[5] << 8);
        unsigned char *t = raw + 8, *end = t + len;
        char out[200]; unsigned m = 0;
        /* walk to the type 1 (System Information) structure and print manufacturer + product (its strings 1 and 2) */
        while (t + 4 <= end) {
            unsigned char type = t[0], hl = t[1];
            unsigned char *str = t + hl;
            if (type == 1) {
                unsigned char want1 = t[4], want2 = t[5], n = 1;
                char *s1 = 0, *s2 = 0;
                while (str < end && *str) {
                    if (n == want1) s1 = (char *)str;
                    if (n == want2) s2 = (char *)str;
                    while (str < end && *str) str++;
                    str++; n++;
                }
                for (unsigned k = 0; s1 && s1[k] && m < 90; k++) out[m++] = s1[k];
                out[m++] = ' ';
                for (unsigned k = 0; s2 && s2[k] && m < 180; k++) out[m++] = s2[k];
                out[m] = 0;
                puts_("\""); puts_(out); puts_("\"\r\n");
                return;
            }
            while (str + 1 < end && !(str[0] == 0 && str[1] == 0)) str++;
            t = str + 2;
        }
        puts_("(no system structure)\r\n");
    }
}

static void putu(unsigned long long v, int hex) {
    char b[24]; int n = 0;
    do { unsigned d = (unsigned)(hex ? v & 15 : v % 10); b[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v = hex ? v >> 4 : v / 10; } while (v);
    char o[24]; for (int i = 0; i < n; ++i) o[i] = b[n - 1 - i];
    if (hex) puts_("0x");
    put(o, (unsigned long)n);
}
/* HOW MANY PROCESSORS, BY EVERY DOOR A SAMPLE USES: NtQuerySystemInformation(SystemBasicInformation) count and affinity mask, the PEB's
 * NumberOfProcessors (+0xB8), KUSER_SHARED_DATA's ActiveProcessorCount (0x7FFE03C0), the thread's affinity, and the environment's
 * NUMBER_OF_PROCESSORS.  The "clean" policy used to rewrite only the first one to 8 while the other doors kept saying 1. */
static void cpu(void) {
    unsigned char sbi[64]; ULONG rl = 0; int i;
    for (i = 0; i < 64; ++i) sbi[i] = 0;
    NtQuerySystemInformation(0, sbi, 64, &rl);
    unsigned n_sbi = sbi[56];
    unsigned long long m_sbi = *(unsigned long long *)(sbi + 48);
    unsigned char *teb; __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
    unsigned char *peb = *(unsigned char **)(teb + 0x60);
    unsigned n_peb = *(ULONG *)(peb + 0xB8);
    unsigned n_kus = *(volatile ULONG *)0x7FFE03C0ull;
    unsigned long long m_thr = 0; unsigned char tbi[48]; for (i = 0; i < 48; ++i) tbi[i] = 0;
    if (NtQueryInformationThread((void *)-2, 0 /* ThreadBasicInformation */, tbi, 48, &rl) == 0) m_thr = *(unsigned long long *)(tbi + 32);
    unsigned n_env = 0;
    { unsigned char *params = *(unsigned char **)(peb + 0x20);
      WCHAR *e = *(WCHAR **)(params + 0x80);
      static const char K[] = "NUMBER_OF_PROCESSORS=";
      while (e && *e) {
          int k = 0; while (K[k] && e[k] == (WCHAR)K[k]) ++k;
          if (!K[k]) { for (WCHAR *d = e + k; *d >= '0' && *d <= '9'; ++d) n_env = n_env * 10 + (unsigned)(*d - '0'); break; }
          while (*e) ++e; ++e;
      } }
    unsigned long long want = n_sbi >= 64 ? ~0ull : ((1ull << n_sbi) - 1);
    int ok = n_sbi && n_peb == n_sbi && n_kus == n_sbi && n_env == n_sbi && m_sbi == want && m_thr == want;
    puts_("daVE/hwident: CPU sbi="); putu(n_sbi, 0); puts_(" mask="); putu(m_sbi, 1);
    puts_(" peb="); putu(n_peb, 0); puts_(" kuser="); putu(n_kus, 0); puts_(" thread="); putu(m_thr, 1);
    puts_(" env="); putu(n_env, 0); puts_(ok ? " · coherente\r\n" : " · INCOHERENTE\r\n");
}

/* HOW MUCH MEMORY, BY EVERY DOOR: SystemBasicInformation (NumberOfPhysicalPages and the page range), KUSER_SHARED_DATA (+0x2e8) and
 * SystemPerformanceInformation (AvailablePages, CommittedPages, CommitLimit) -- what GlobalMemoryStatusEx is built from.  They all
 * said 0: "this machine has no RAM". */
/* The memory modules the firmware table lists (SMBIOS type 17): their sizes in MiB, added up · what Win32_PhysicalMemory shows. */
static unsigned long long smbios_mem_mib(unsigned *mods) {
    static unsigned char q[16 + 8 + 2048];
    ULONG rl = 0; unsigned i; unsigned long long sum = 0; *mods = 0;
    for (i = 0; i < sizeof q; i++) q[i] = 0;
    q[0] = 'B'; q[1] = 'M'; q[2] = 'S'; q[3] = 'R';      /* 'RSMB' as the multi-character constant, little-endian */
    q[4] = 1;
    if (NtQuerySystemInformation(76, q, sizeof q, &rl) != 0) return 0;
    unsigned char *raw = q + 16, *t = raw + 8;
    unsigned len = (unsigned)raw[4] | ((unsigned)raw[5] << 8);
    unsigned char *end = t + len;
    while (t + 4 <= end) {
        if (t[0] == 17 && t[1] >= 0x20) {
            unsigned sz = (unsigned)t[12] | ((unsigned)t[13] << 8);
            if (sz == 0x7FFF) sz = *(ULONG *)(t + 0x1C);
            else if (sz & 0x8000) sz = (sz & 0x7FFF) / 1024;   /* KB granularity */
            if (sz) { sum += sz; ++*mods; }
        }
        if (t[0] == 127) break;
        unsigned char *str = t + t[1];
        while (str + 1 < end && !(str[0] == 0 && str[1] == 0)) str++;
        t = str + 2;
    }
    return sum;
}

static void mem(void) {
    unsigned char sbi[64], spi[312]; ULONG rl = 0; int i;
    for (i = 0; i < 64; ++i) sbi[i] = 0;
    for (i = 0; i < 312; ++i) spi[i] = 0;
    NtQuerySystemInformation(0, sbi, 64, &rl);
    NtQuerySystemInformation(2 /* SystemPerformanceInformation */, spi, 312, &rl);
    ULONG np = *(ULONG *)(sbi + 12), lo = *(ULONG *)(sbi + 16), hi = *(ULONG *)(sbi + 20);
    ULONG kus = *(volatile ULONG *)0x7FFE02E8ull;
    ULONG av = *(ULONG *)(spi + 44), com = *(ULONG *)(spi + 48), lim = *(ULONG *)(spi + 52);
    unsigned mods = 0; unsigned long long smb = smbios_mem_mib(&mods);
    int ok = np && kus == np && lo == 1 && hi >= np - 1 && av && av < np && com + av == np && lim >= np && smb == ((unsigned long long)np >> 8);
    puts_("daVE/hwident: MEM pages="); putu(np, 0); puts_(" MiB="); putu((unsigned long long)np >> 8, 0);
    puts_(" kuser="); putu(kus, 0); puts_(" lo="); putu(lo, 0); puts_(" hi="); putu(hi, 1);
    puts_(" avail="); putu(av, 0); puts_(" commit="); putu(com, 0); puts_(" limit="); putu(lim, 0);
    puts_(" smbios="); putu(smb, 0); puts_("MiB/"); putu(mods, 0);
    puts_(ok ? " · coherente\r\n" : " · INCOHERENTE\r\n");
}

void hwident(void) {
    UNICODE_STRING kn; WCHAR kb[128]; OBJECT_ATTRIBUTES oa; void *key = 0;
    con = stdout_handle();
    ustr(&kn, kb, "\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System");
    oa.Length = sizeof oa; oa.RootDirectory = 0; oa.ObjectName = &kn; oa.Attributes = 0x40; oa.SecurityDescriptor = 0; oa.SecurityQualityOfService = 0;
    if (NtOpenKey(&key, 0x20019 /* KEY_READ */, &oa) != 0) puts_("daVE/hwident: cannot open HARDWARE\\DESCRIPTION\\System\r\n");
    else { show(key, "SystemBiosVersion", "System.BiosVersion"); show(key, "Identifier", "System.Identifier"); }
    { void *dk = 0;
      ustr(&kn, kb, "\\Registry\\Machine\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0");
      oa.ObjectName = &kn;
      if (NtOpenKey(&dk, 0x20019, &oa) != 0) puts_("daVE/hwident: Disk = (no key)\r\n");
      else show(dk, "Identifier", "Disk.Identifier"); }
    /* the network adapter: the class key is where a sample reads the NIC's maker, and NetworkCards is the inventory
     * GetAdaptersInfo walks.  "Red Hat VirtIO Ethernet Adapter" is a VM in one line. */
    { void *nk = 0;
      ustr(&kn, kb, "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\0000");
      oa.ObjectName = &kn;
      if (NtOpenKey(&nk, 0x20019, &oa) != 0) puts_("daVE/hwident: NIC.DriverDesc = (no key)\r\n");
      else { show(nk, "DriverDesc", "NIC.DriverDesc"); show(nk, "ComponentId", "NIC.ComponentId");
             show(nk, "NetworkAddress", "NIC.MAC"); } }
    { void *ck = 0;
      ustr(&kn, kb, "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\1");
      oa.ObjectName = &kn;
      if (NtOpenKey(&ck, 0x20019, &oa) != 0) puts_("daVE/hwident: Card.Description = (no key)\r\n");
      else show(ck, "Description", "Card.Description"); }
    firmware();
    cpu();
    mem();
    NtTerminateProcess((void *)-1, 0);
    for (;;) { }
}
