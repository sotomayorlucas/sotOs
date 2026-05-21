#include "elf_loader.h"
#include <string.h>
#include <stdio.h>

static const uint8_t lucas_elf_magic[4] = { 0x7f, 'E', 'L', 'F' };

bool lucas_elf_validate(const void *elf_bytes, size_t size) {
    if (size < sizeof(lucas_elf64_ehdr_t)) {
        printf("[lucas] elf: too small (%zu bytes)\n", size);
        return false;
    }
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;

    if (memcmp(eh->e_ident, lucas_elf_magic, 4) != 0) {
        printf("[lucas] elf: bad magic\n");
        return false;
    }
    if (eh->e_ident[4] != 2) {       /* ELFCLASS64 */
        printf("[lucas] elf: not 64-bit\n");
        return false;
    }
    if (eh->e_ident[5] != 1) {       /* ELFDATA2LSB */
        printf("[lucas] elf: not little-endian\n");
        return false;
    }
    if (eh->e_type != LUCAS_ET_EXEC && eh->e_type != LUCAS_ET_DYN) {
        printf("[lucas] elf: unsupported e_type=%u\n", eh->e_type);
        return false;
    }
    if (eh->e_machine != LUCAS_EM_X86_64) {
        printf("[lucas] elf: not x86_64 (machine=%u)\n", eh->e_machine);
        return false;
    }
    if (eh->e_phentsize != sizeof(lucas_elf64_phdr_t)) {
        printf("[lucas] elf: unexpected phentsize=%u\n", eh->e_phentsize);
        return false;
    }
    if (eh->e_phoff + (uint64_t)eh->e_phnum * eh->e_phentsize > size) {
        printf("[lucas] elf: phdr table out of bounds\n");
        return false;
    }

    /* Static ELF check: must NOT have PT_INTERP. */
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type == LUCAS_PT_INTERP) {
            printf("[lucas] elf: PT_INTERP present (dynamic ELF), not supported in L1\n");
            return false;
        }
    }

    printf("[lucas] elf: valid 64-bit x86_64 %s, entry=0x%lx, phnum=%u\n",
           eh->e_type == LUCAS_ET_EXEC ? "EXEC" : "DYN",
           (unsigned long)eh->e_entry, eh->e_phnum);
    return true;
}

uint64_t lucas_elf_entry(const void *elf_bytes) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    return eh->e_entry;
}

bool lucas_elf_walk_pt_load(const void *elf_bytes,
                             lucas_pt_load_cb cb,
                             void *user) {
    const lucas_elf64_ehdr_t *eh = (const lucas_elf64_ehdr_t *)elf_bytes;
    const lucas_elf64_phdr_t *ph =
        (const lucas_elf64_phdr_t *)((const uint8_t *)elf_bytes + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type != LUCAS_PT_LOAD) continue;
        const void *seg_data = (const uint8_t *)elf_bytes + ph[i].p_offset;
        if (!cb(&ph[i], seg_data, user)) return false;
    }
    return true;
}
