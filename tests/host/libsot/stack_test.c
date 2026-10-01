/* L0: sot_stack_build, read back the way a C runtime's startup reads it (argc, argv, envp, auxv from rsp). */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sot/stack.h>

#define LEN 4096
#define TOP 0x7fffffffe000ULL

static uint64_t rd(const uint8_t *buf, uint64_t addr)
{
	uint64_t v = 0;
	assert(addr >= TOP - LEN && addr + 8 <= TOP);
	for (int i = 0; i < 8; i++)
		v |= (uint64_t)buf[addr - (TOP - LEN) + i] << (8 * i);
	return v;
}
static const char *str(const uint8_t *buf, uint64_t addr)
{
	assert(addr >= TOP - LEN && addr < TOP);
	return (const char *)buf + (addr - (TOP - LEN));
}

static uint64_t rd2(const uint8_t *b, size_t sz, uint64_t addr)
{
	uint64_t v = 0;
	assert(addr >= TOP - sz && addr + 8 <= TOP);
	for (int i = 0; i < 8; i++)
		v |= (uint64_t)b[addr - (TOP - sz) + (uint64_t)i] << (8 * i);
	return v;
}

int main(void)
{
	uint8_t *buf = calloc(1, LEN);
	const char *argv[] = { "orch", "3", "x=1" }, *envp[] = { "A=b", "C=d" };
	uint8_t ph[2 * 56];
	struct sot_auxv aux[2] = { { SOT_AT_IPC_BUFFER_PTR, 0x1234000 }, { SOT_AT_TCB, 77 } };
	uint64_t sp;

	for (unsigned i = 0; i < sizeof ph; i++)
		ph[i] = (uint8_t)i;
	assert(sot_stack_build(buf, LEN, TOP, 3, argv, 2, envp, ph, sizeof ph, 56, aux, 2, &sp) == 0);
	assert((sp & 15) == 0 && sp < TOP && sp >= TOP - LEN);
	assert(rd(buf, sp) == 3);
	for (int i = 0; i < 3; i++)
		assert(strcmp(str(buf, rd(buf, sp + 8 + 8 * (uint64_t)i)), argv[i]) == 0);
	assert(rd(buf, sp + 8 + 24) == 0);					/* argv terminator */
	uint64_t e = sp + 8 + 32;
	assert(strcmp(str(buf, rd(buf, e)), "A=b") == 0 && strcmp(str(buf, rd(buf, e + 8)), "C=d") == 0 && rd(buf, e + 16) == 0);
	uint64_t a = e + 24;
	int saw_pagesz = 0, saw_phdr = 0, saw_phnum = 0, saw_ipc = 0, saw_tcb = 0, n = 0;
	for (; rd(buf, a) != 0; a += 16, n++) {
		uint64_t t = rd(buf, a), v = rd(buf, a + 8);
		if (t == SOT_AT_PAGESZ) saw_pagesz = (v == 4096);
		if (t == SOT_AT_PHNUM) saw_phnum = (v == 2);
		if (t == SOT_AT_PHDR) {
			saw_phdr = 1;
			for (unsigned i = 0; i < sizeof ph; i++)			/* the headers were copied where AT_PHDR says */
				assert(buf[v - (TOP - LEN) + i] == ph[i]);
		}
		if (t == SOT_AT_IPC_BUFFER_PTR) saw_ipc = (v == 0x1234000);
		if (t == SOT_AT_TCB) saw_tcb = (v == 77);
	}
	assert(rd(buf, a + 8) == 0 && n == 6);
	assert(saw_pagesz && saw_phdr && saw_phnum && saw_ipc && saw_tcb);

	/* no phdrs, no env, no args: still a valid, aligned frame */
	memset(buf, 0, LEN);
	assert(sot_stack_build(buf, LEN, TOP, 0, NULL, 0, NULL, NULL, 0, 56, NULL, 0, &sp) == 0);
	assert((sp & 15) == 0 && rd(buf, sp) == 0 && rd(buf, sp + 8) == 0 && rd(buf, sp + 16) == 0);

	/* alignment for every argc/envc combination, and "does not fit" is refused, never overrun */
	for (int ac = 0; ac < 6; ac++)
		for (int ec = 0; ec < 4; ec++) {
			const char *av[6] = { "a", "bb", "ccc", "dddd", "e", "ff" }, *ev[4] = { "P=1", "Q=22", "R", "S=4444" };
			assert(sot_stack_build(buf, LEN, TOP, ac, av, ec, ev, NULL, 0, 56, NULL, 0, &sp) == 0);
			assert((sp & 15) == 0 && rd(buf, sp) == (uint64_t)ac);
		}
	{
		char big[300];
		const char *av[1] = { big };
		memset(big, 'x', sizeof big - 1);
		big[sizeof big - 1] = 0;
		assert(sot_stack_build(buf, 200, TOP, 1, av, 0, NULL, NULL, 0, 56, NULL, 0, &sp) == -1);
		assert(sot_stack_build(buf, 256, TOP, 1, av, 0, NULL, NULL, 0, 56, NULL, 0, &sp) == -1);
	}
	{						/* fuzz: random strings and window sizes, exact-size heap buffer so ASan sees any overrun */
		srand(3);
		for (int it = 0; it < 20000; it++) {
			char s[8][40];
			const char *av[8], *ev[8];
			int ac = rand() % 9 - (rand() % 9 == 0), ec = rand() % 8;
			size_t sz = 16 + (size_t)(rand() % 700);
			uint8_t *b = malloc(sz);

			if (ac < 0) ac = 0;
			if (ac > 8) ac = 8;
			for (int i = 0; i < 8; i++) {
				int l = rand() % 39;
				for (int k = 0; k < l; k++) s[i][k] = 'a' + (char)(rand() % 26);
				s[i][l] = 0;
				av[i] = ev[i] = s[i];
			}
			if (sot_stack_build(b, sz, TOP, ac, av, ec, ev, NULL, 0, 56, NULL, 0, &sp) == 0) {
				assert((sp & 15) == 0 && sp >= TOP - sz && sp < TOP);
				assert(rd2(b, sz, sp) == (uint64_t)ac);
			}
			free(b);
		}
	}
	free(buf);
	printf("stack_test: ok\n");
	return 0;
}
