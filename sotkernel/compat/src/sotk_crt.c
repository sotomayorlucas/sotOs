/*
 * sotk_crt.c -- process start-up for programs built against libsotapi's headers: thread-local storage, the IPC buffer, and the
 * legacy-numbered capability layout that sot_libs expects at fixed slots (sot_CapInitThread*).  The kernel hands the root task
 * its authority in high slots (SOT_ROOT_*); this copies them where legacy code looks for them.
 */
#include <autoconf.h>
#include <sotapi/sotapi.h>
#include <sotk/abi.h>

#define TLS_MAX		(16 * 1024)

extern char __tdata_start[], __tdata_end[], __tbss_end[];	/* provided by the linker script around the PT_TLS segment */
__thread sot_IPCBuffer *__sot_ipc_buffer;

static char tls_block[TLS_MAX] __attribute__((aligned(64)));
static sot_IPCBuffer main_ipcbuf __attribute__((aligned(4096)));

extern int main(int argc, char **argv);
void sotk_start_c(const struct sot_bootinfo *bi);

static void
sotk_memcpy(char *d, const char *s, unsigned long n)
{
    while (n--) {
        *d++ = *s++;
    }
}

/* Prepare a TLS block for another thread: copy the initial image, set the thread pointer; returns the pointer to give
 * TCB_SetTLSBase.  `block` must be `size` bytes, 64-aligned. */
void *
sotk_make_tls(char *block, unsigned long size)
{
    unsigned long filesz = (unsigned long)(__tdata_end - __tdata_start), memsz = (unsigned long)(__tbss_end - __tdata_start);
    unsigned long tp_off = (memsz + 63) & ~63UL;
    char *tp = block + tp_off;

    if (tp_off + 64 > size) {
        return 0;
    }
    for (unsigned long i = 0; i < size; i++) {
        block[i] = 0;
    }
    sotk_memcpy(block + tp_off - memsz, __tdata_start, filesz);
    *(char **)tp = tp;
    return tp;
}

static void
setup_tls(void)
{
    unsigned long filesz = (unsigned long)(__tdata_end - __tdata_start), memsz = (unsigned long)(__tbss_end - __tdata_start);
    unsigned long tp_off = (memsz + 63) & ~63UL;			/* thread pointer just above the TLS block */
    char *tp = tls_block + tp_off;

    if (tp_off + 64 > TLS_MAX) {
        for (;;) {
            asm volatile("ud2");
        }
    }
    sotk_memcpy(tls_block + tp_off - memsz, __tdata_start, filesz);
    *(char **)tp = tp;							/* fs:0 points at itself (x86-64 TLS ABI) */
    sotk_obj4(SOT_OBJ_SET_TLS, (sot_word_t)tp, 0, 0, 0);
}

void
sotk_start_c(const struct sot_bootinfo *bi)
{
    (void)bi;
    setup_tls();
    sotk_obj4(SOT_OBJ_SET_IPCBUF, (sot_word_t)&main_ipcbuf, 0, 0, 0);
    __sot_ipc_buffer = &main_ipcbuf;
    sotk_obj4(SOT_OBJ_VS_ALLOW_WX, SOT_ROOT_VSPACE_SLOT, 1, 0, 0);	/* legacy code maps writable+executable pages */
    /* the legacy fixed slots for the initial thread, from the kernel's */
    {
        struct sot_cnode_op co = { SOT_CNODE_SELF, sot_CapInitThreadCNode, SOT_CNODE_SELF, SOT_ROOT_CNODE_SLOT, 15, SOT_KEEP_BADGE };

        (void)sotk_obj4(SOT_OBJ_CNODE_COPY, (sot_word_t)&co, 0, 0, 0);
        co = (struct sot_cnode_op){ SOT_CNODE_SELF, sot_CapInitThreadVSpace, SOT_CNODE_SELF, SOT_ROOT_VSPACE_SLOT, 15, SOT_KEEP_BADGE };
        (void)sotk_obj4(SOT_OBJ_CNODE_COPY, (sot_word_t)&co, 0, 0, 0);
        co = (struct sot_cnode_op){ SOT_CNODE_SELF, sot_CapIRQControl, SOT_CNODE_SELF, SOT_ROOT_IRQCTL_SLOT, 15, SOT_KEEP_BADGE };
        (void)sotk_obj4(SOT_OBJ_CNODE_COPY, (sot_word_t)&co, 0, 0, 0);
        co = (struct sot_cnode_op){ SOT_CNODE_SELF, sot_CapIOPortControl, SOT_CNODE_SELF, SOT_ROOT_IOPORT_SLOT, 15, SOT_KEEP_BADGE };
        (void)sotk_obj4(SOT_OBJ_CNODE_COPY, (sot_word_t)&co, 0, 0, 0);
    }
    {
        char *argv[] = { "root", 0 };

        for (;;) {
            (void)main(1, argv);
            asm volatile("mov $2, %%eax; xor %%edi, %%edi; syscall" ::: "rax", "rdi", "rcx", "r11");
        }
    }
}
