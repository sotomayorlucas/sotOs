/*
 * sotOs · host unit suite · lucas_elf_validate() bounds battery.
 *
 * Builds crafted ELF images in memory and asserts that lucas_elf_validate()
 * accepts the well-formed ones and rejects every out-of-bounds shape.  Runs on
 * the host with no QEMU and no sotKernel — elf_loader.c depends only on string.h
 * and stdio.h.
 *
 *   cc -std=c11 -Wall -Wextra -I src/lucas \
 *      src/lucas/elf_loader.c src/test/elf_validate_host/test_elf_validate.c \
 *      -o test_elf_validate && ./test_elf_validate
 *
 * Rationale: lucas_elf_validate() is the ONLY place the file bound on program
 * headers is established.  lucas_elf_load_at_base(), lucas_elf_reload_data()
 * and lucas_elf_walk_pt_load() memcpy p_filesz bytes from elf_bytes + p_offset
 * and, before this suite existed, took no size argument they actually used.
 * A crafted image reaches that path from an unauthenticated SSH session, so
 * these cases are attacker inputs, not hypotheticals.
 */

#include "elf_loader.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#define IMG_SIZE 4096

static int g_pass, g_fail;

static void check(const char *name, bool got, bool want)
{
    if (got == want) {
        printf("  ok   · %-46s → %s\n", name, got ? "accept" : "reject");
        g_pass++;
    } else {
        printf("  FAIL · %-46s → %s (wanted %s)\n", name,
               got ? "accept" : "reject", want ? "accept" : "reject");
        g_fail++;
    }
}

/* A minimal well-formed static x86_64 ELF: 64B ehdr, one 56B PT_LOAD phdr at
 * offset 64, and a 256-byte segment body at offset 512. */
static void build_valid(uint8_t *img)
{
    memset(img, 0, IMG_SIZE);
    lucas_elf64_ehdr_t *eh = (lucas_elf64_ehdr_t *)img;
    eh->e_ident[0] = 0x7f; eh->e_ident[1] = 'E';
    eh->e_ident[2] = 'L';  eh->e_ident[3] = 'F';
    eh->e_ident[4] = 2;                       /* ELFCLASS64   */
    eh->e_ident[5] = 1;                       /* ELFDATA2LSB  */
    eh->e_type      = LUCAS_ET_EXEC;
    eh->e_machine   = LUCAS_EM_X86_64;
    eh->e_entry     = 0x401000;
    eh->e_phoff     = sizeof(lucas_elf64_ehdr_t);
    eh->e_phentsize = sizeof(lucas_elf64_phdr_t);
    eh->e_phnum     = 1;

    lucas_elf64_phdr_t *ph = (lucas_elf64_phdr_t *)(img + eh->e_phoff);
    ph->p_type   = LUCAS_PT_LOAD;
    ph->p_flags  = LUCAS_PF_R | LUCAS_PF_X;
    ph->p_offset = 512;
    ph->p_vaddr  = 0x401000;
    ph->p_paddr  = 0x401000;
    ph->p_filesz = 256;
    ph->p_memsz  = 256;
    ph->p_align  = 0x1000;
}

static lucas_elf64_ehdr_t *eh_of(uint8_t *img) { return (lucas_elf64_ehdr_t *)img; }
static lucas_elf64_phdr_t *ph_of(uint8_t *img)
{
    return (lucas_elf64_phdr_t *)(img + eh_of(img)->e_phoff);
}

int main(void)
{
    uint8_t *img = malloc(IMG_SIZE);
    if (!img) return 77;

    printf("lucas_elf_validate() bounds battery\n");
    printf("-----------------------------------\n");

    /* Baseline: the well-formed image must still load, or every rejection
     * below would be vacuous. */
    build_valid(img);
    check("well-formed static EXEC", lucas_elf_validate(img, IMG_SIZE), true);

    /* memsz == filesz == 0 is legal (e.g. a PT_LOAD placeholder). */
    build_valid(img);
    ph_of(img)->p_filesz = 0;
    ph_of(img)->p_memsz  = 0;
    check("PT_LOAD with filesz=memsz=0", lucas_elf_validate(img, IMG_SIZE), true);

    /* BSS: memsz > filesz is the normal case and must stay accepted. */
    build_valid(img);
    ph_of(img)->p_filesz = 256;
    ph_of(img)->p_memsz  = 8192;          /* larger than the file: that is BSS */
    check("PT_LOAD with BSS (memsz > filesz)", lucas_elf_validate(img, IMG_SIZE), true);

    /* Segment ending exactly at EOF is in bounds. */
    build_valid(img);
    ph_of(img)->p_offset = IMG_SIZE - 256;
    ph_of(img)->p_filesz = 256;
    ph_of(img)->p_memsz  = 256;
    check("PT_LOAD ending exactly at EOF", lucas_elf_validate(img, IMG_SIZE), true);

    /* --- the attacker shapes --- */

    /* R1 · the wrapping phdr-table check.  e_phoff near 2^64 made the old
     * `e_phoff + phnum*phentsize > size` wrap to a small value and pass. */
    build_valid(img);
    eh_of(img)->e_phoff = UINT64_MAX - 8;
    check("e_phoff = 2^64-8 (table offset wraps)",
          lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    eh_of(img)->e_phoff = IMG_SIZE - 8;   /* table starts inside, runs past EOF */
    eh_of(img)->e_phnum = 4;
    check("phdr table straddles EOF", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    eh_of(img)->e_phnum = 4096;           /* 4096 * 56 far exceeds the image */
    check("e_phnum overruns the image", lucas_elf_validate(img, IMG_SIZE), false);

    /* Segment file range: this is the one that reaches the raw memcpy. */
    build_valid(img);
    ph_of(img)->p_offset = IMG_SIZE + 4096;
    check("p_offset past EOF", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    ph_of(img)->p_offset = UINT64_MAX - 16;
    ph_of(img)->p_filesz = 64;            /* offset+filesz wraps to a small value */
    check("p_offset+p_filesz wraps", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    ph_of(img)->p_filesz = IMG_SIZE;      /* starts at 512, so runs 512B past EOF */
    ph_of(img)->p_memsz  = IMG_SIZE;
    check("p_filesz runs past EOF", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    ph_of(img)->p_filesz = UINT64_MAX;
    ph_of(img)->p_memsz  = UINT64_MAX;
    check("p_filesz = 2^64-1", lucas_elf_validate(img, IMG_SIZE), false);

    /* Non-PT_LOAD segments are read too (get_interp reads PT_INTERP). */
    build_valid(img);
    ph_of(img)->p_type   = LUCAS_PT_INTERP;
    ph_of(img)->p_offset = IMG_SIZE - 4;
    ph_of(img)->p_filesz = 4096;
    check("PT_INTERP file range past EOF", lucas_elf_validate(img, IMG_SIZE), false);

    /* Memory range: feeds the page-reservation arithmetic in load_at_base. */
    build_valid(img);
    ph_of(img)->p_filesz = 256;
    ph_of(img)->p_memsz  = 128;           /* memsz < filesz is malformed */
    check("PT_LOAD memsz < filesz", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    ph_of(img)->p_vaddr = UINT64_MAX - 16;
    ph_of(img)->p_memsz = 4096;           /* vaddr+memsz wraps */
    check("PT_LOAD p_vaddr+p_memsz wraps", lucas_elf_validate(img, IMG_SIZE), false);

    /* Header-level shapes that were already rejected — kept so a refactor of
     * the new loop cannot regress them. */
    build_valid(img);
    eh_of(img)->e_ident[0] = 0;
    check("bad magic", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    eh_of(img)->e_phentsize = 32;         /* != sizeof(phdr): indexing would skew */
    check("bogus e_phentsize", lucas_elf_validate(img, IMG_SIZE), false);

    build_valid(img);
    check("image smaller than the ehdr",
          lucas_elf_validate(img, sizeof(lucas_elf64_ehdr_t) - 1), false);

    /* get_interp must refuse a zero-length output buffer rather than
     * underflow `out_sz - 1`. */
    build_valid(img);
    ph_of(img)->p_type   = LUCAS_PT_INTERP;
    ph_of(img)->p_offset = 512;
    ph_of(img)->p_filesz = 16;
    memcpy(img + 512, "/lib/ld-musl.so", 16);
    {
        char buf[64];
        check("get_interp with out_sz=0",
              lucas_elf_get_interp(img, IMG_SIZE, buf, 0), false);
        check("get_interp with a real buffer",
              lucas_elf_get_interp(img, IMG_SIZE, buf, sizeof(buf)), true);
    }

    free(img);

    printf("-----------------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("ELF-VALIDATE: PASS\n");
        return 0;
    }
    printf("ELF-VALIDATE: FAIL\n");
    return 1;
}
