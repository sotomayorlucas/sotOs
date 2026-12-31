/* SPDX-License-Identifier: MIT */
#include <string.h>
#include "guest_loader.h"
#include "linux_abi.h"
#include "guest_elf.h"       /* la máquina que se acepta: arch/<arquitectura>/ */

/* Solo los campos de ELF64 que se usan. */
typedef struct {
    uint8_t ident[16];
    uint16_t type, machine;
    uint32_t version;
    uint64_t entry, phoff, shoff;
    uint32_t flags;
    uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
} elf_header_t;

typedef struct {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
} elf_segment_t;

enum { ET_EXEC = 2, PT_LOAD = 1, PT_INTERP = 3 };

#define PAGE 4096ull

static int header_is_supported(const elf_header_t *h, size_t elf_len)
{
    static const uint8_t magic[6] = { 0x7f, 'E', 'L', 'F', 2 /* 64 bits */, 1 /* little-endian */ };
    if (elf_len < sizeof *h) return 0;
    if (memcmp(h->ident, magic, sizeof magic) != 0) return 0;
    if (h->type != ET_EXEC || h->machine != GUEST_ELF_MACHINE) return 0;
    if (h->phentsize != sizeof(elf_segment_t)) return 0;
    if (h->phoff > elf_len || (uint64_t)h->phnum * sizeof(elf_segment_t) > elf_len - h->phoff) return 0;
    return 1;
}

static int load_segment(const guest_mem_t *m, const uint8_t *elf, size_t elf_len, const elf_segment_t *seg)
{
    if (seg->filesz > seg->memsz) return GUEST_LOAD_E_FORMAT;
    if (seg->offset > elf_len || seg->filesz > elf_len - seg->offset) return GUEST_LOAD_E_FORMAT;
    uint8_t *dst = guest_ptr(m, seg->vaddr, seg->memsz);
    if (!dst) return GUEST_LOAD_E_RANGE;
    memcpy(dst, elf + seg->offset, seg->filesz);
    memset(dst + seg->filesz, 0, seg->memsz - seg->filesz);     /* .bss */
    return GUEST_LOAD_OK;
}

/* Pila inicial de un proceso Linux, de direcciones altas a bajas:
 *   [cadena argv0] [16 bytes para AT_RANDOM] ... auxv, envp=NULL, argv, argc <- sp */
static uint64_t build_stack(const guest_mem_t *m, const char *argv0)
{
    uint64_t top = m->guest_base + m->size;
    uint64_t name_len = strlen(argv0) + 1;
    uint64_t name_addr = top - name_len;
    uint64_t random_addr = (name_addr - 16) & ~15ull;
    memcpy(guest_ptr(m, name_addr, name_len), argv0, name_len);
    /* TODO(clementina): AT_RANDOM necesita una fuente de entropía; hoy son 16 bytes fijos. */
    memset(guest_ptr(m, random_addr, 16), 0x5a, 16);

    const uint64_t words[] = {
        1,                              /* argc */
        name_addr, 0,                   /* argv[0], NULL */
        0,                              /* envp: vacío */
        LINUX_AT_PAGESZ, PAGE,
        LINUX_AT_RANDOM, random_addr,
        LINUX_AT_NULL, 0,
    };
    uint64_t sp = (random_addr - sizeof words) & ~15ull;
    memcpy(guest_ptr(m, sp, sizeof words), words, sizeof words);
    return sp;
}

int guest_load(const guest_mem_t *m, const uint8_t *elf, size_t elf_len, const char *argv0, guest_start_t *out)
{
    elf_header_t h;
    if (elf_len < sizeof h) return GUEST_LOAD_E_FORMAT;
    memcpy(&h, elf, sizeof h);
    if (!header_is_supported(&h, elf_len)) return GUEST_LOAD_E_FORMAT;
    if (m->size < 2 * GUEST_STACK_BYTES) return GUEST_LOAD_E_RANGE;

    memset(m->host, 0, m->size);        /* un arranque no hereda nada del anterior */

    uint64_t image_end = m->guest_base;
    for (unsigned i = 0; i < h.phnum; i++) {
        elf_segment_t seg;
        memcpy(&seg, elf + h.phoff + (uint64_t)i * sizeof seg, sizeof seg);
        if (seg.type == PT_INTERP) return GUEST_LOAD_E_DYNAMIC;
        if (seg.type != PT_LOAD) continue;
        int rc = load_segment(m, elf, elf_len, &seg);
        if (rc != GUEST_LOAD_OK) return rc;
        if (seg.vaddr + seg.memsz > image_end) image_end = seg.vaddr + seg.memsz;
    }
    if (!guest_ptr(m, h.entry, 4)) return GUEST_LOAD_E_RANGE;

    out->entry = h.entry;
    out->sp = build_stack(m, argv0);
    out->brk_start = (image_end + PAGE - 1) & ~(PAGE - 1);
    out->brk_limit = m->guest_base + m->size - GUEST_STACK_BYTES;
    if (out->brk_start > out->brk_limit) return GUEST_LOAD_E_RANGE;
    return GUEST_LOAD_OK;
}
