/* SPDX-License-Identifier: MIT
 * Prueba de host de execution/lucas/guest_loader: carga el ELF invitado real
 * en un buffer y revisa lo que un proceso Linux espera encontrar al arrancar.
 * Los negativos parten del ELF válido y le rompen una cosa cada uno.
 *
 * uso: loader_test RUTA_AL_ELF
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "guest_loader.h"

#define BASE 0x400000ull
#define SIZE 0x400000ull

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

static uint8_t *elf;
static size_t elf_len;
static uint8_t *region;

static int load_copy(void (*mutate)(uint8_t *), uint64_t size, guest_start_t *out)
{
    uint8_t *copy = malloc(elf_len);
    memcpy(copy, elf, elf_len);
    if (mutate) mutate(copy);
    guest_mem_t mem = { region, BASE, size };
    int rc = guest_load(&mem, copy, elf_len, "prog", out);
    free(copy);
    return rc;
}

static void bad_magic(uint8_t *e) { e[0] = 0; }
static void bad_machine(uint8_t *e) { e[18] = 62; /* EM_X86_64 */ }
static void bad_class(uint8_t *e) { e[4] = 1; /* ELF32 */ }
static void make_dynamic(uint8_t *e)
{
    uint64_t phoff;
    memcpy(&phoff, e + 32, 8);
    uint32_t pt_interp = 3;
    memcpy(e + phoff, &pt_interp, 4);          /* el primer segmento pasa a ser PT_INTERP */
}
static void far_segment(uint8_t *e)
{
    /* Al primer segmento PT_LOAD, que no siempre es el primero de la tabla: un ELF de
     * RISC-V trae antes uno de atributos, que no se carga. */
    uint64_t phoff, vaddr = 0x90000000ull;
    uint16_t phentsize, phnum;
    memcpy(&phoff, e + 32, 8);
    memcpy(&phentsize, e + 54, 2);
    memcpy(&phnum, e + 56, 2);
    for (unsigned i = 0; i < phnum; i++) {
        uint8_t *segment = e + phoff + (uint64_t)i * phentsize;
        uint32_t type;
        memcpy(&type, segment, 4);
        if (type != 1 /* PT_LOAD */) continue;
        memcpy(segment + 16, &vaddr, 8);       /* p_vaddr fuera de la región */
        return;
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 2; }
    fseek(f, 0, SEEK_END);
    elf_len = (size_t)ftell(f);
    rewind(f);
    elf = malloc(elf_len);
    if (fread(elf, 1, elf_len, f) != elf_len) return 2;
    fclose(f);
    region = malloc(SIZE);

    guest_start_t st;
    guest_mem_t mem = { region, BASE, SIZE };
    CHECK(load_copy(NULL, SIZE, &st) == GUEST_LOAD_OK, "el ELF valido carga");
    CHECK(st.entry >= BASE && st.entry < BASE + SIZE, "entry dentro de la region");
    CHECK((st.sp & 15) == 0, "sp alineado a 16");
    uint64_t *stack = guest_ptr(&mem, st.sp, 80);
    CHECK(stack && stack[0] == 1, "argc == 1");
    const char *argv0 = stack ? guest_ptr(&mem, stack[1], 5) : NULL;
    CHECK(argv0 && !strcmp(argv0, "prog"), "argv[0] es el nombre");
    CHECK(stack && stack[2] == 0 && stack[3] == 0, "argv y envp terminan en NULL");
    CHECK(stack && stack[4] == 6 && stack[5] == 4096, "auxv trae AT_PAGESZ");
    CHECK(st.brk_start % 4096 == 0 && st.brk_start < st.brk_limit, "brk alineado y con lugar");
    CHECK(st.brk_limit + GUEST_STACK_BYTES == BASE + SIZE, "la pila queda reservada arriba del heap");
    CHECK(memcmp(guest_ptr(&mem, st.entry, 4), elf + (st.entry - BASE), 4) == 0, "el codigo del entry es el del archivo");

    CHECK(guest_ptr(&mem, BASE - 1, 1) == NULL, "guest_ptr rechaza por debajo");
    CHECK(guest_ptr(&mem, BASE + SIZE - 4, 8) == NULL, "guest_ptr rechaza un rango que se sale");
    CHECK(guest_ptr(&mem, BASE, ~0ull) == NULL, "guest_ptr rechaza longitudes que desbordan");
    CHECK(guest_ptr(&mem, BASE + SIZE, 0) != NULL, "guest_ptr acepta el rango vacio al final");

    CHECK(load_copy(bad_magic, SIZE, &st) == GUEST_LOAD_E_FORMAT, "magic roto");
    CHECK(load_copy(bad_machine, SIZE, &st) == GUEST_LOAD_E_FORMAT, "otra arquitectura");
    CHECK(load_copy(bad_class, SIZE, &st) == GUEST_LOAD_E_FORMAT, "ELF de 32 bits");
    CHECK(load_copy(make_dynamic, SIZE, &st) == GUEST_LOAD_E_DYNAMIC, "pide interprete");
    CHECK(load_copy(far_segment, SIZE, &st) == GUEST_LOAD_E_RANGE, "segmento fuera de la region");
    CHECK(load_copy(NULL, 0x100000, &st) == GUEST_LOAD_E_RANGE, "region demasiado chica");
    size_t full = elf_len;
    elf_len = 40;
    CHECK(load_copy(NULL, SIZE, &st) == GUEST_LOAD_E_FORMAT, "archivo truncado");
    elf_len = full;

    printf(fails ? "loader_test: %d fallas\n" : "loader_test: ok (10 positivos, 4 de limites, 7 negativos)\n", fails);
    return fails != 0;
}
