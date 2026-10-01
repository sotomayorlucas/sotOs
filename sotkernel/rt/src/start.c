/* Program start: parse the start-up stack, give the first thread its thread-local storage and IPC buffer, run the constructors, call
 * main, run the destructors, leave. */
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <sotk/abi.h>
#include <sot/rt.h>
#include <sot/stack.h>
#include "rt.h"

#define MIN_ALIGN 16
#define ROUND_UP(x, a) ((((x) + (a) - 1) / (a)) * (a))
#define AT_NULL 0

__thread struct sot_ipcbuf *sot__ipcbuf;
__thread volatile uint64_t *sot__faultframe;

/* static TLS for the first thread */
static char static_tls[SOTRT_STATIC_TLS] __attribute__((aligned(MIN_ALIGN)));

static struct {
	const char *process_name;
	int argc;
	char const *const *argv;
	char const *const *envp;
	struct sot_auxv const *auxv;
	struct sot_ipcbuf *ipcbuf;
	struct {
		const void *image;
		size_t image_size, memory_size, region_size, align;
	} tls;
} env;

const char *sotrt_process_name(void) { return env.process_name; }
int sotrt_argc(void) { return env.argc; }
char const *const *sotrt_argv(void) { return env.argv; }
char const *const *sotrt_envp(void) { return env.envp; }

static void
copy_bytes(void *dst, const void *src, size_t n)
{
	volatile unsigned char *d = dst;
	const unsigned char *s = src;

	while (n--)
		*d++ = *s++;
}

static void
zero_bytes(void *dst, size_t n)
{
	volatile unsigned char *d = dst;

	while (n--)
		*d++ = 0;
}

/* variant II: the TLS block sits below the thread pointer, which holds its own address */
static size_t
region_size(size_t mem_size, size_t align)
{
	return align + ROUND_UP(sizeof(uintptr_t), align) + ROUND_UP(mem_size, align);
}

static uintptr_t
tls_base_of(unsigned char *region)
{
	return ROUND_UP((uintptr_t)region + env.tls.memory_size, env.tls.align);
}

static void
init_static_tls(void)
{
	unsigned char *region = (unsigned char *)static_tls;
	uintptr_t base;
	unsigned char *tls;

	if (env.tls.region_size > sizeof(static_tls)) {
		/* a program with more TLS than the static block would run with no %fs and no IPC buffer pointer, and fault somewhere far from here */
		static const char msg[] = "sotrt: this program needs more thread-local storage than the runtime's static block (SOTRT_STATIC_TLS); not started\n";

		(void)sot_syscall3(SOT_SYS_WRITE, (uint64_t)msg, sizeof msg - 1 > 128 ? 128 : sizeof msg - 1, 0);
		(void)sot_syscall3(SOT_SYS_EXIT, 127, 0, 0);
		for (;;)
			__asm__ volatile("ud2");
	}
	base = tls_base_of(region);
	tls = (unsigned char *)(base - env.tls.memory_size);
	copy_bytes(tls, env.tls.image, env.tls.image_size);
	zero_bytes(tls + env.tls.image_size, env.tls.memory_size - env.tls.image_size);
	*(uintptr_t *)base = base;
	(void)sot_obj(SOT_OBJ_SET_TLS, base, 0, 0, 0);
	if (env.ipcbuf != NULL)
		sot__ipcbuf = env.ipcbuf;
}

static void
parse_start_stack(struct sot_auxv const *auxv)
{
	Elf64_Phdr const *phdrs = NULL;
	size_t phnum = 0;

	for (int i = 0; auxv[i].type != AT_NULL; i++) {
		switch (auxv[i].type) {
		case SOT_AT_PHDR:
			phdrs = (Elf64_Phdr const *)auxv[i].val;
			break;
		case SOT_AT_PHNUM:
			phnum = auxv[i].val;
			break;
		case SOT_AT_IPC_BUFFER_PTR:
			env.ipcbuf = (struct sot_ipcbuf *)auxv[i].val;
			break;
		}
	}
	env.tls.image = NULL;
	env.tls.align = MIN_ALIGN;
	env.tls.image_size = env.tls.memory_size = 0;
	for (size_t h = 0; h < phnum; h++) {
		if (phdrs[h].p_type != PT_TLS)
			continue;
		env.tls.image = (void *)phdrs[h].p_vaddr;
		env.tls.align = phdrs[h].p_align > MIN_ALIGN ? phdrs[h].p_align : MIN_ALIGN;
		env.tls.image_size = phdrs[h].p_filesz;
		env.tls.memory_size = ROUND_UP(phdrs[h].p_memsz, phdrs[h].p_align ? phdrs[h].p_align : 1);
	}
	env.tls.region_size = region_size(env.tls.memory_size, env.tls.align);
}

typedef void (*routine)(void);
extern void _init(void);
extern void _fini(void);
extern routine __preinit_array_start[], __preinit_array_end[], __init_array_start[], __init_array_end[];
extern routine __fini_array_start[], __fini_array_end[];

static void
run_constructors(void)
{
	for (routine *f = __preinit_array_start; f < __preinit_array_end; f++)
		(*f)();
	_init();
	for (routine *f = __init_array_start; f < __init_array_end; f++)
		(*f)();
}

static void
run_destructors(void)
{
	static int done;

	if (done)			/* musl's exit() runs them and then _Exit() ends up in sotrt_exit: the destructors run once */
		return;
	done = 1;
	for (routine *f = __fini_array_end; f > __fini_array_start;)
		(*--f)();
	_fini();
}

void
sotrt_exit(int code)
{
	run_destructors();
	(void)sot_syscall3(SOT_SYS_EXIT, (uint64_t)code, 0, 0);
	for (;;)
		__asm__ volatile("ud2");
}

/* shared by every entry: a program started by the kernel (sotrt_start_c) and the root task (its own entry in src/root) */
void
sotrt_start_main(int (*main_fn)(int, char **, char **), int argc, char const *const *argv, char const *const *envp,
    struct sot_auxv const *auxv)
{
	const char *name = argc > 0 ? argv[0] : NULL;

	parse_start_stack(auxv);
	env.process_name = name;
	for (const char *p = name; p != NULL && *p != '\0'; p++)
		if (*p == '/')
			env.process_name = p + 1;
	init_static_tls();
	env.argc = argc;
	env.argv = argv;
	env.envp = envp;
	env.auxv = auxv;
	run_constructors();
	sotrt_exit(main_fn(argc, (char **)argv, (char **)envp));
}

extern int main(int, char **, char **);

void
sotrt_start_c(void const *stack)
{
	unsigned long argc = *(unsigned long const *)stack;
	char const *const *argv = &((char const *const *)stack)[1];
	char const *const *envp = &argv[argc + 1];
	int envc = 0;

	while (envp[envc] != NULL)
		envc++;
	sotrt_start_main(main, (int)argc, argv, envp, (struct sot_auxv const *)&envp[envc + 1]);
}
