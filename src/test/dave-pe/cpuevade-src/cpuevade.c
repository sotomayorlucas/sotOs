/*
 * cpuevade.exe -- what evasive malware asks the CPU before it decides to run, as a real mingw-w64 PE32+ (no CRT, ntdll only):
 *
 *   1. CPUID leaf 1, ECX bit 31:  "is there a hypervisor?"
 *   2. CPUID leaf 0x40000000:     the hypervisor's name ("KVMKVMKVM", "Microsoft Hv", "VMwareVMware", "XenVMMXenVMM", "VBoxVBoxVBox")
 *   3. RDTSC; RDTSC:              the cost of reading the clock (tens of ticks on metal)
 *   4. RDTSC; CPUID; RDTSC:       CPUID makes a VM exit: ~100-250 ticks on metal, thousands under a hypervisor.  The classic timing check.
 *
 * It prints what it saw and a verdict.  Under the same sotKernel on QEMU/KVM, run with the CPU hiding off (cpuid_raw=1 and no virtual TSC) it
 * says VM; with it on it says BARE METAL.  What changes between runs is not the binary but what the machine answers.
 */
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned long long u64;
typedef unsigned int u32;
typedef struct { union { NTSTATUS Status; void *Pointer; } u; unsigned long long Information; } IO_STATUS_BLOCK;

extern NTSTATUS NtWriteFile(void *FileHandle, void *Event, void *ApcRoutine, void *ApcContext, IO_STATUS_BLOCK *IoStatusBlock,
    const void *Buffer, ULONG Length, void *ByteOffset, void *Key);
extern NTSTATUS NtTerminateProcess(void *ProcessHandle, NTSTATUS ExitStatus);

static void *stdout_handle(void) {
    unsigned char *teb;
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
    unsigned char *peb    = *(unsigned char **)(teb + 0x60);
    unsigned char *params = *(unsigned char **)(peb + 0x20);
    return *(void **)(params + 0x28);
}

static void *con;
static void put(const char *s, unsigned long n) { IO_STATUS_BLOCK iosb; NtWriteFile(con, 0, 0, 0, &iosb, s, n, 0, 0); }
static unsigned long len(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }
static void puts_(const char *s) { put(s, len(s)); }

static void putdec(u64 v) {
    char b[24]; int n = 24;
    do { b[--n] = (char)('0' + v % 10); v /= 10; } while (v);
    put(b + n, (unsigned long)(24 - n));
}

static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile ("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "0"(leaf), "2"(0));
}
static u64 rdtsc_(void) { u32 lo, hi; __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi)); return ((u64)hi << 32) | lo; }

void cpuevade(void) {
    u32 a, b, c, d;
    char sig[13];
    int hv, namedvm = 0, timing_vm;
    u64 best_pair = ~0ULL, best_cpuid = ~0ULL;

    con = stdout_handle();
    cpuid(1, &a, &b, &c, &d);
    hv = (c >> 31) & 1;
    cpuid(0x40000000, &a, &b, &c, &d);
    ((u32 *)sig)[0] = b; ((u32 *)sig)[1] = c; ((u32 *)sig)[2] = d; sig[12] = 0;
    for (int i = 0; i < 12; i++)                       /* a name: printable ASCII from the start */
        if (sig[i] < 32 || sig[i] > 126) sig[i] = '?';
    if ((b | c | d) != 0) {
        /* a hypervisor's name is 12 letters; on metal this leaf answers the data of the highest basic leaf (numbers, not text) */
        int letters = 0;
        for (int i = 0; i < 12; i++) if ((sig[i] >= 'A' && sig[i] <= 'Z') || (sig[i] >= 'a' && sig[i] <= 'z')) letters++;
        namedvm = letters >= 8;
    }
    for (int i = 0; i < 64; i++) {
        u64 t0 = rdtsc_(), t1 = rdtsc_(), t2, t3;
        if (t1 - t0 < best_pair) best_pair = t1 - t0;
        t2 = rdtsc_(); cpuid(0, &a, &b, &c, &d); t3 = rdtsc_();
        if (t3 - t2 < best_cpuid) best_cpuid = t3 - t2;
    }
    timing_vm = best_cpuid > 1000;

    /* The brand string: leaves 0x80000002..4, 48 bytes, in register order.  It is the "model name" a program prints -- and it has
     * to be the processor this box CLAIMS, not the one the demo machine happens to have: a Core Ultra here and an i7-9700K in the
     * SMBIOS table is a lab machine in one comparison. */
    {
        char brand[49];
        for (int l = 0; l < 3; l++) {
            u32 r[4];
            cpuid(0x80000002u + l, &r[0], &r[1], &r[2], &r[3]);
            for (int i = 0; i < 4; i++)
                for (int k = 0; k < 4; k++)
                    brand[l * 16 + i * 4 + k] = (char)(r[i] >> (k * 8));
        }
        brand[48] = 0;
        for (int i = 0; i < 48; i++)
            if (brand[i] != 0 && (brand[i] < 32 || brand[i] > 126)) brand[i] = '?';
        puts_("daVE/cpuevade: CPUID brand string = \""); puts_(brand); puts_("\"\r\n");
    }
    puts_("daVE/cpuevade: CPUID.1:ECX[31] hypervisor present = "); putdec((u64)hv); puts_("\r\n");
    puts_("daVE/cpuevade: CPUID.40000000 vendor string = ");
    if (namedvm) { puts_("\""); puts_(sig); puts_("\""); } else puts_("(none)");
    puts_("\r\n");
    puts_("daVE/cpuevade: RDTSC;RDTSC = "); putdec(best_pair); puts_(" ticks\r\n");
    puts_("daVE/cpuevade: RDTSC;CPUID;RDTSC = "); putdec(best_cpuid); puts_(" ticks (a VM exit is thousands)\r\n");
    if (hv || namedvm || timing_vm)
        puts_("daVE/cpuevade: VM DETECTED\r\n");
    else
        puts_("daVE/cpuevade: BARE METAL\r\n");
    NtTerminateProcess((void *)-1, 0);
    for (;;) { }
}
