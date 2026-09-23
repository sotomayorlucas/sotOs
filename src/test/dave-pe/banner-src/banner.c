typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef struct { union { NTSTATUS Status; void *Pointer; } u; unsigned long long Information; } IO_STATUS_BLOCK;

extern NTSTATUS NtWriteFile(void *FileHandle, void *Event, void *ApcRoutine,
    void *ApcContext, IO_STATUS_BLOCK *IoStatusBlock, const void *Buffer,
    ULONG Length, void *ByteOffset, void *Key);
extern NTSTATUS NtTerminateProcess(void *ProcessHandle, NTSTATUS ExitStatus);

/* El handle de salida estandar sale de donde Windows de verdad lo deja:
 * TEB (gs:0x30) -> PEB (+0x60) -> RTL_USER_PROCESS_PARAMETERS (+0x20) ->
 * StandardOutput (+0x28).  Nada de esto es un invento de daVE: son los
 * mismos offsets de winternl.h que cualquier programa que NO pase por
 * kernel32 tendria que leer. */
static void *stdout_handle(void) {
    unsigned char *teb;
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
    unsigned char *peb    = *(unsigned char **)(teb + 0x60);
    unsigned char *params = *(unsigned char **)(peb + 0x20);
    return *(void **)(params + 0x28);
}

static void put(void *con, const char *s, unsigned long n) {
    IO_STATUS_BLOCK iosb;
    NtWriteFile(con, 0, 0, 0, &iosb, s, n, 0, 0);
}
#define P(con, lit) put((con), (lit), sizeof(lit) - 1)

void banner(void) {
    void *con = stdout_handle();
    P(con, "\x1b[1;35m\r\n");
    P(con, "   ___  ___ _____  ___  ___\r\n");
    P(con, "  / __|/ _ \\_   _|/ _ \\/ __|\r\n");
    P(con, "  \\__ \\ (_) || | | (_) \\__ \\\r\n");
    P(con, "  |___/\\___/ |_|  \\___/|___/  \x1b[0m\x1b[1;36msotOS\x1b[0m\r\n\r\n");
    P(con, "\x1b[1;33m  daVE\x1b[0m \x1b[2m::\x1b[0m un PE32+ real, compilado con mingw-w64,\r\n");
    P(con, "        importando NtWriteFile de ntdll.dll -- \x1b[1;32msin CRT, sin Wine\x1b[0m.\r\n\r\n");
    P(con, "  \x1b[1;31m[ arsenal europe · london ]\x1b[0m \x1b[3mBASE4 Security\x1b[0m\r\n\r\n");
    P(con, "\x1b[0m");

    NtTerminateProcess((void *)-1, 0);
    for (;;) { }
}
