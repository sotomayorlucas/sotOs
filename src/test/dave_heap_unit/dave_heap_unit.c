/*
 * daVE · prueba de host del MONTON del ntdll nativo (RtlAllocateHeap y companyia).
 *
 * Antes era un bump de 256 KiB que no liberaba: a las ~3000 conversiones de ruta una caja devolvia STATUS_NO_MEMORY.  Aqui se comprueba lo que un programa
 * espera de un monton: que lo liberado se reutilice (un bucle de millones de reservas no se acaba), que RtlSizeHeap diga lo pedido, que reasignar conserve el
 * contenido, que HEAP_ZERO_MEMORY ponga ceros tambien en un bloque reciclado, que lo grande vuelva al sistema y que liberar lo que no es del monton no rompa nada.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define MS __attribute__((ms_abi))
extern volatile void *dave_native_imports[];
extern MS void *RtlAllocateHeap(void *, uint32_t, uint64_t);
extern MS uint8_t RtlFreeHeap(void *, uint32_t, void *);
extern MS uint64_t RtlSizeHeap(void *, uint32_t, void *);
extern MS void *RtlReAllocateHeap(void *, uint32_t, void *, uint64_t);
extern MS uint8_t RtlValidateHeap(void *, uint32_t, void *);

static long vm_allocs, vm_frees;
static MS int32_t host_alloc_vm(void *proc, void **base, uint64_t zb, uint64_t *size, uint32_t type, uint32_t prot)
{
    (void)proc; (void)zb; (void)type; (void)prot;
    void *p = mmap(0, (*size + 4095) & ~4095ull, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return (int32_t)0xC0000017;
    *base = p; ++vm_allocs;
    return 0;
}
static MS int32_t host_free_vm(void *proc, void **base, uint64_t *size, uint32_t type)
{
    (void)proc; (void)size; (void)type;
    ++vm_frees;
    munmap(*base, 1u << 16);          /* no se sabe el tamaño: basta con soltar la primera parte para no acumular */
    return 0;
}

static int total, bad;
#define CHK(c, ...) do { ++total; if (!(c)) { ++bad; if (bad <= 30) { printf("FALLA · "); printf(__VA_ARGS__); printf("\n"); } } } while (0)

int main(void)
{
    dave_native_imports[0] = (void *)host_alloc_vm;          /* DN_IMP_AllocVM */
    dave_native_imports[1] = (void *)host_free_vm;           /* DN_IMP_FreeVM */

    /* 1. reciclar: dos millones de reservas y liberaciones de tamaños variados no agotan nada */
    for (long i = 0; i < 2000000; ++i) {
        uint64_t n = 1 + (i * 2654435761u) % 3000;
        void *p = RtlAllocateHeap(0, 0, n);
        CHK(p, "reserva %ld de %lu bytes devolvio NULL", i, (unsigned long)n);
        if (!p) break;
        memset(p, 0xAB, n);
        CHK(RtlFreeHeap(0, 0, p), "liberar %ld", i);
    }
    CHK(vm_allocs <= 4, "las reservas reciclan: %ld trozos pedidos al sistema (esperado <= 4)", vm_allocs);

    /* 2. tamaños */
    for (uint64_t n = 1; n < 70000; n = n * 3 / 2 + 1) {
        void *p = RtlAllocateHeap(0, 0, n);
        CHK(p && RtlSizeHeap(0, 0, p) == n, "RtlSizeHeap(%lu) = %lu", (unsigned long)n, (unsigned long)(p ? RtlSizeHeap(0, 0, p) : 0));
        CHK(((uintptr_t)p & 15) == 0, "alineacion de %lu", (unsigned long)n);
        RtlFreeHeap(0, 0, p);
    }

    /* 3. HEAP_ZERO_MEMORY en un bloque reciclado */
    {
        uint8_t *a = RtlAllocateHeap(0, 0, 200); memset(a, 0xFF, 200); RtlFreeHeap(0, 0, a);
        uint8_t *b = RtlAllocateHeap(0, 8, 200);
        int z = 1; for (int i = 0; i < 200; ++i) if (b[i]) z = 0;
        CHK(z, "un bloque reciclado con HEAP_ZERO_MEMORY no esta a cero");
        RtlFreeHeap(0, 0, b);
    }

    /* 4. reasignar conserva el contenido, y crece y encoge */
    {
        uint8_t *p = RtlAllocateHeap(0, 0, 40);
        for (int i = 0; i < 40; ++i) p[i] = (uint8_t)i;
        uint8_t *q = RtlReAllocateHeap(0, 0, p, 5000);
        int ok = q != 0; for (int i = 0; ok && i < 40; ++i) if (q[i] != i) ok = 0;
        CHK(ok, "reasignar a mayor conserva los primeros 40 bytes");
        CHK(RtlSizeHeap(0, 0, q) == 5000, "tamaño tras crecer: %lu", (unsigned long)RtlSizeHeap(0, 0, q));
        uint8_t *r = RtlReAllocateHeap(0, 0, q, 10);
        ok = r != 0; for (int i = 0; ok && i < 10; ++i) if (r[i] != i) ok = 0;
        CHK(ok, "reasignar a menor conserva los primeros bytes");
        CHK(RtlSizeHeap(0, 0, r) == 10, "tamaño tras encoger: %lu", (unsigned long)RtlSizeHeap(0, 0, r));
        uint8_t *g = RtlReAllocateHeap(0, 8, r, 100);
        ok = g != 0; for (int i = 10; ok && i < 100; ++i) if (g[i]) ok = 0;
        CHK(ok, "crecer con HEAP_ZERO_MEMORY deja ceros detras");
        CHK(RtlReAllocateHeap(0, 0x10, g, 100000) == 0, "HEAP_REALLOC_IN_PLACE_ONLY no mueve");
        RtlFreeHeap(0, 0, g);
        CHK(RtlReAllocateHeap(0, 0, 0, 64) != 0, "reasignar NULL reserva");
    }

    /* 5. grandes: se piden aparte y se devuelven */
    {
        long a0 = vm_allocs, f0 = vm_frees;
        for (int i = 0; i < 50; ++i) { void *p = RtlAllocateHeap(0, 0, 3 * 1024 * 1024); CHK(p, "bloque grande"); memset(p, 1, 4096); CHK(RtlFreeHeap(0, 0, p), "liberar grande"); }
        CHK(vm_allocs - a0 == 50 && vm_frees - f0 == 50, "los grandes van y vuelven al sistema (%ld/%ld)", vm_allocs - a0, vm_frees - f0);
    }

    /* 6. punteros ajenos, dobles liberaciones, NULL */
    {
        int on_stack[8]; static char stat[64];
        CHK(!RtlFreeHeap(0, 0, on_stack), "liberar la pila es FALSE");
        CHK(!RtlFreeHeap(0, 0, stat), "liberar un dato estatico es FALSE");
        void *p = RtlAllocateHeap(0, 0, 100);
        CHK(RtlFreeHeap(0, 0, p), "liberar");
        CHK(!RtlFreeHeap(0, 0, p), "la doble liberacion es FALSE");
        CHK(RtlFreeHeap(0, 0, 0), "liberar NULL es TRUE");
        CHK(RtlValidateHeap(0, 0, 0), "validar NULL");
    }

    printf("dave_heap_unit · %d comprobaciones · %d fallas\n", total, bad);
    return bad ? 1 : 0;
}
