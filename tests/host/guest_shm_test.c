/* SPDX-License-Identifier: MIT
 * Prueba de host de execution/lucas/guest_shm.c (memoria que el invitado pide
 * con memfd_create y mmap) y del entorno que guest_loader deja en la pila
 * inicial. Lógica pura: la "memoria del invitado" es un bloque del host.
 *
 * uso: guest_shm_test <elf-invitado>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "guest_loader.h"
#include "guest_shm.h"

static int fails, checks;
#define CHECK(c, msg)                                                                                         \
    do {                                                                                                      \
        checks++;                                                                                             \
        if (!(c)) {                                                                                           \
            printf("FALLA (%s:%d): %s\n", __FILE__, __LINE__, msg);                                           \
            fails++;                                                                                          \
        }                                                                                                     \
    } while (0)

#define GUEST_BASE 0x400000ull
#define GUEST_SIZE 0x800000ull
#define ARENA_BASE (GUEST_BASE + 0x400000ull)
#define ARENA_SIZE 0x100000ull          /* 1 MiB: 256 páginas */

static guest_mem_t mem;

static void test_files(void)
{
    gshm_t g;
    uint64_t size;
    gshm_init(&g, &mem, ARENA_BASE, ARENA_SIZE);

    int f = gshm_file_new(&g);
    CHECK(f >= 0 && gshm_file_addr(&g, f) == 0, "un memfd recien creado mide 0 y no tiene direccion");
    CHECK(gshm_file_resize(&g, f, 10000), "ftruncate le da memoria");
    uint64_t addr = gshm_file_addr(&g, f);
    uint8_t *host = gshm_file_host(&g, f, &size);
    CHECK(addr >= ARENA_BASE && addr + 12288 <= ARENA_BASE + ARENA_SIZE && size == 10000, "dentro de la arena");
    CHECK(host == guest_ptr(&mem, addr, 10000), "el servidor ve lo mismo que el invitado");
    CHECK(gshm_file_at(&g, addr) == f && gshm_file_at(&g, addr + 4096) == -1, "se lo encuentra por su direccion");

    /* El invitado cierra el fd pero conserva el mapeo: el archivo sigue vivo. */
    gshm_file_retain(&g, f);                    /* mmap */
    memset(host, 0x5a, 10000);
    gshm_file_release(&g, f);                   /* close */
    CHECK(gshm_file_addr(&g, f) == addr && host[9999] == 0x5a, "cerrar el fd no suelta un archivo mapeado");
    gshm_file_release(&g, f);                   /* munmap */
    CHECK(gshm_file_addr(&g, f) == 0, "con la ultima referencia se libera");

    /* La memoria liberada se reusa, y vuelve en cero. */
    int f2 = gshm_file_new(&g);
    CHECK(gshm_file_resize(&g, f2, 10000) && gshm_file_addr(&g, f2) == addr, "el lugar libre se reusa");
    host = gshm_file_host(&g, f2, &size);
    CHECK(host[0] == 0 && host[9999] == 0, "un archivo nuevo no hereda datos del anterior");

    /* Crecer: en el lugar si hay espacio a continuación; si no, no se mueve. */
    CHECK(gshm_file_resize(&g, f2, 40000) && gshm_file_addr(&g, f2) == addr, "crece en el lugar");
    int f3 = gshm_file_new(&g);
    CHECK(gshm_file_resize(&g, f3, 4096) && gshm_file_addr(&g, f3) == addr + 40960, "el siguiente va a continuacion");
    CHECK(!gshm_file_resize(&g, f2, 100000) && gshm_file_addr(&g, f2) == addr, "con un vecino pegado no puede crecer");
    host = gshm_file_host(&g, f2, &size);
    memset(host, 0x77, 40000);
    CHECK(gshm_file_resize(&g, f2, 100) && gshm_file_resize(&g, f2, 40000), "achicar y volver a agrandar");
    CHECK(host[99] == 0x77 && host[100] == 0 && host[39999] == 0, "lo que vuelve a crecer se ve en cero");

    CHECK(!gshm_file_resize(&g, f3, ARENA_SIZE + 1), "un archivo mas grande que la arena se rechaza");
    int files = 2;
    while (gshm_file_new(&g) >= 0) {
        files++;
    }
    CHECK(files == GSHM_MAX_FILES, "la cantidad de archivos esta acotada");
}

static void test_anonymous(void)
{
    gshm_t g;
    gshm_init(&g, &mem, ARENA_BASE, ARENA_SIZE);
    uint64_t a = gshm_anon_map(&g, 5000);
    uint64_t b = gshm_anon_map(&g, 4096);
    CHECK(a == ARENA_BASE && b == a + 8192, "los mapeos anonimos se alinean a pagina y no se pisan");
    memset(guest_ptr(&mem, a, 8192), 0xee, 8192);
    CHECK(gshm_anon_unmap(&g, a) && !gshm_anon_unmap(&g, a), "munmap libera una vez");
    CHECK(gshm_anon_map(&g, 8192) == a && *(uint8_t *)guest_ptr(&mem, a, 1) == 0, "mmap devuelve memoria en cero");
    CHECK(gshm_anon_map(&g, ARENA_SIZE) == 0, "sin lugar, mmap falla en vez de salirse de la arena");
    CHECK(gshm_anon_map(&g, ARENA_SIZE - 3 * 4096) != 0 && gshm_anon_map(&g, 4096) == 0, "la arena se llena exactamente");

    gshm_t bad;
    gshm_init(&bad, &mem, GUEST_BASE + GUEST_SIZE - 4096, 8192);     /* arena que se sale de la región */
    CHECK(gshm_anon_map(&bad, 4096) == 0, "una arena fuera de la memoria del invitado no sirve para nada");
}

static void test_environment(const char *elf_path)
{
    static uint8_t elf[1 << 20];
    FILE *f = fopen(elf_path, "rb");
    size_t n = f ? fread(elf, 1, sizeof elf, f) : 0;
    if (f) {
        fclose(f);
    }
    const char *const env[] = { "XDG_RUNTIME_DIR=/run/sot", "WAYLAND_DISPLAY=wayland-0", NULL };
    guest_start_t start;
    CHECK(n > 0 && guest_load_env(&mem, elf, n, "wl_demo", env, &start) == GUEST_LOAD_OK, "carga con entorno");
    const uint64_t *sp = guest_ptr(&mem, start.sp, 64);
    CHECK(sp && sp[0] == 1 && sp[2] == 0, "argc = 1 y argv terminado en NULL");
    CHECK(!strcmp(guest_ptr(&mem, sp[1], 8), "wl_demo"), "argv[0]");
    CHECK(!strcmp(guest_ptr(&mem, sp[3], 25), env[0]) && !strcmp(guest_ptr(&mem, sp[4], 26), env[1]) && sp[5] == 0,
          "envp con las dos variables y terminado en NULL");
    CHECK((start.sp & 15) == 0 && sp[6] == 6, "pila alineada y auxv a continuacion (AT_PAGESZ)");
    CHECK(guest_load(&mem, elf, n, "x", &start) == GUEST_LOAD_OK, "sin entorno sigue cargando");
    sp = guest_ptr(&mem, start.sp, 64);
    CHECK(sp[3] == 0 && sp[4] == 6, "y envp queda vacio");
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "uso: guest_shm_test <elf>\n");
        return 2;
    }
    mem = (guest_mem_t){ malloc(GUEST_SIZE), GUEST_BASE, GUEST_SIZE };
    test_files();
    test_anonymous();
    test_environment(argv[1]);
    printf("guest_shm_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}
