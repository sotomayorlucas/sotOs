/* sot/stack.h · a child's initial stack (M4). Replaces sotutils_spawn_process_v's stack writer.
 * sot_stack_build lays argc / argv / envp / auxv / strings / program headers into `buf`, a window onto the top of the child's stack
 * (buf[len - 1] is the byte just below `top`, the child's address of buf + len), and returns the child's initial rsp.
 * Layout, low to high, as musl's crt expects: argc, argv[0..argc-1], 0, envp[0..envc-1], 0, (type,value)* , (0,0), then the
 * strings and a copy of the program headers.  rsp is 16-byte aligned and points at argc.  Pure logic: no kernel calls. */
#ifndef SOT_STACK_H
#define SOT_STACK_H

#include <stddef.h>
#include <stdint.h>

#define SOT_STACK_MAXSTR 64		/* at most this many argv and this many envp strings */
#define SOT_AT_PHDR	3
#define SOT_AT_PHENT	4
#define SOT_AT_PHNUM	5
#define SOT_AT_PAGESZ	6
#define SOT_AT_SYSINFO	32
#define SOT_AT_IPC_BUFFER_PTR 67
#define SOT_AT_TCB	69

struct sot_auxv { uint64_t type, val; };

/* 0 and *sp on success; -1 if it does not fit.  `phdr_fill` is called to give the AT_PHDR value only if phdrs != NULL.
 * `aux` entries are copied as given; AT_PHDR/AT_PHNUM/AT_PHENT are added here when phdrs is given, AT_PAGESZ always. */
static inline int
sot_stack_build(uint8_t *buf, size_t len, uint64_t top, int argc, const char *const *argv, int envc, const char *const *envp,
    const void *phdrs, size_t phdr_bytes, size_t phent, const struct sot_auxv *aux, int naux, uint64_t *sp)
{
	uint64_t cur = top;			/* child address of the next byte to write, growing down */
	uint64_t base = top - len;		/* child address of buf[0] */
	uint64_t arg_addr[SOT_STACK_MAXSTR], env_addr[SOT_STACK_MAXSTR];
	uint64_t phdr_addr = 0;
	int i, n_aux;
	size_t words;

	if (argc < 0 || argc > SOT_STACK_MAXSTR || envc < 0 || envc > SOT_STACK_MAXSTR || len > top)
		return -1;
	if (phdrs && phdr_bytes) {
		if (cur - base < phdr_bytes)
			return -1;
		cur -= phdr_bytes;
		phdr_addr = cur;
		for (size_t k = 0; k < phdr_bytes; k++)
			buf[cur - base + k] = ((const uint8_t *)phdrs)[k];
	}
	for (i = argc - 1; i >= 0; i--) {
		size_t l = 0;

		while (argv[i][l])
			l++;
		l++;
		if (cur - base < l)
			return -1;
		cur -= l;
		for (size_t k = 0; k < l; k++)
			buf[cur - base + k] = (uint8_t)argv[i][k];
		arg_addr[i] = cur;
	}
	for (i = envc - 1; i >= 0; i--) {
		size_t l = 0;

		while (envp[i][l])
			l++;
		l++;
		if (cur - base < l)
			return -1;
		cur -= l;
		for (size_t k = 0; k < l; k++)
			buf[cur - base + k] = (uint8_t)envp[i][k];
		env_addr[i] = cur;
	}
	n_aux = naux + 1 + (phdrs && phdr_bytes ? 3 : 0);		/* + AT_PAGESZ, + the three header entries */
	words = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (size_t)n_aux + 2;
	cur &= ~15ULL;
	if (((cur - words * 8) & 15) != 0)
		cur -= 8;						/* so that rsp, where argc lives, is 16-aligned */
	if (cur < base || cur - base < words * 8)
		return -1;
	{
		uint64_t at = cur - words * 8;
		uint64_t w = at;
#define W64(v) do { uint64_t v_ = (v); for (int b_ = 0; b_ < 8; b_++) buf[w - base + (uint64_t)b_] = (uint8_t)(v_ >> (8 * b_)); w += 8; } while (0)
		W64((uint64_t)argc);
		for (i = 0; i < argc; i++)
			W64(arg_addr[i]);
		W64(0);
		for (i = 0; i < envc; i++)
			W64(env_addr[i]);
		W64(0);
		W64(SOT_AT_PAGESZ); W64(4096);
		if (phdrs && phdr_bytes) {
			W64(SOT_AT_PHDR); W64(phdr_addr);
			W64(SOT_AT_PHNUM); W64(phdr_bytes / phent);
			W64(SOT_AT_PHENT); W64(phent);
		}
		for (i = 0; i < naux; i++) {
			W64(aux[i].type); W64(aux[i].val);
		}
		W64(0); W64(0);
#undef W64
		*sp = at;
	}
	return 0;
}

#endif
