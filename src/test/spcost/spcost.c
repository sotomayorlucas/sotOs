/* spcost · lo que cuesta una syscall del invitado (K5).
 *
 * 4000 getpid seguidos, cinco veces; imprime el minimo de ticks de TSC por llamada.  Desde la sesion del atacante, cada
 * getpid es un cruce invitado -> orch -> invitado, el camino que la cerca de K5 (IBPB + RSB al salir de un invitado) encarece.
 * Lo corre tools/guest-fence-gate.py.  Binario estatico sin libc (como ksurface). */
typedef unsigned long u64;
typedef long i64;

static i64
sc3(i64 n, i64 a, i64 b, i64 c)
{
	i64 r;

	__asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
	return r;
}

static u64
rdtsc(void)
{
	unsigned lo, hi;

	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((u64)hi << 32) | lo;
}

static void
put(const char *s)
{
	u64 n = 0;

	while (s[n])
		n++;
	sc3(1, 1, (i64)s, (i64)n);
}

static void
num(u64 u)
{
	char b[24];
	int i = 23;

	b[i] = 0;
	do {
		b[--i] = (char)('0' + u % 10);
		u /= 10;
	} while (u);
	put(b + i);
}

__attribute__((used, noreturn)) void cmain(void);
void
cmain(void)
{
	u64 best = ~0UL;

	for (int r = 0; r < 5; r++) {
		u64 t0 = rdtsc();

		for (int i = 0; i < 4000; i++)
			sc3(39, 0, 0, 0);
		u64 t = (rdtsc() - t0) / 4000;
		if (t < best)
			best = t;
	}
	put("[spcost] getpid ticks/call=");
	num(best);
	put(" DONE\n");
	sc3(231, 0, 0, 0);
	__builtin_unreachable();
}

__asm__(".globl _start\n"
        "_start:\n"
        "  and $-16, %rsp\n"
        "  call cmain\n"
        "  hlt\n");
