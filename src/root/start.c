/* The root task's start: it is not started by a parent, so there is no start-up stack: build the argv, envp and auxiliary vector a
 * program would have found there (thread-local storage comes from the linker's symbols) and run the common start. */
#include <elf.h>
#include <stddef.h>
#include <sotk/abi.h>
#include <sot/ipc.h>
#include <sot/rt.h>
#include <sot/stack.h>
#include "start.h"

extern unsigned int _tdata_start[], _tdata_end[], _tbss_start[], _tbss_end[];
extern int main(void);

static const struct sot_bootinfo *g_kbi;
static struct sot_ipcbuf root_ipcbuf __attribute__((aligned(4096)));

const struct sot_bootinfo *
root_kbi(void)
{
	return g_kbi;
}

/* main takes nothing, and the runtime calls an entry with the three arguments of a hosted main.  It was handed main through a pointer of
 * that other type, which the calling convention forgives and the language does not; this is the same call with the right type. */
static int
main3(int argc, char **argv, char **envp)
{
	(void)argc; (void)argv; (void)envp;
	return main();
}

void
root_start_c(const struct sot_bootinfo *kbi)
{
	uintptr_t tdata_start = (uintptr_t)&_tdata_start[0];
	uintptr_t tdata_end = (uintptr_t)&_tdata_end[0];
	uintptr_t tbss_start = (uintptr_t)&_tbss_start[0];
	uintptr_t tbss_end = (uintptr_t)&_tbss_end[0];
	Elf64_Phdr tls_header;
	static char const *const argv[2] = { "rootserver", NULL };
	static char const *const envp[2] = { "sotos=1", NULL };
	struct sot_auxv auxv[5];

	g_kbi = kbi;
	(void)sot_obj(SOT_OBJ_SET_IPCBUF, (uint64_t)&root_ipcbuf, 0, 0, 0);
	if (tdata_start == 0) {		/* an empty .tdata: the linker gives its symbols the address 0 */
		tdata_start = tbss_start;
		tdata_end = tbss_start;
	}
	tls_header = (Elf64_Phdr){
		.p_type = PT_TLS,
		.p_vaddr = tdata_start,
		.p_filesz = tdata_end - tdata_start,
		.p_memsz = tbss_end - tdata_start,
		.p_align = sizeof(uintptr_t),
	};
	auxv[0] = (struct sot_auxv){ SOT_AT_PHENT, sizeof(Elf64_Phdr) };
	auxv[1] = (struct sot_auxv){ SOT_AT_PHNUM, 1 };
	auxv[2] = (struct sot_auxv){ SOT_AT_PHDR, (uint64_t)&tls_header };
	auxv[3] = (struct sot_auxv){ SOT_AT_IPC_BUFFER_PTR, (uint64_t)&root_ipcbuf };
	auxv[4] = (struct sot_auxv){ 0, 0 };
	sotrt_start_main(main3, 1, argv, envp, auxv);
	for (;;)
		;
}
