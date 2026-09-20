/* GENERADO por tools/dave-gen-genmap.py · NO SE EDITA.
 *
 * El GENERIC_MAPPING de cada tipo de objeto NT: que derechos
 * CONCRETOS da GENERIC_READ/WRITE/EXECUTE/ALL, y cual es la
 * mascara de accesos validos del tipo.
 *
 * Equivocarse en un bit no da un error: da un handle que puede
 * menos —o mas— de lo que el programa cree, y el fallo aparece en
 * la primera operacion que lo use.  Por eso se genera. */
#ifndef DAVE_GENMAP_H
#define DAVE_GENMAP_H

typedef struct dave_genmap {
    const char *type;      /* el nombre NT · "Event", "Mutant"… */
    unsigned r, w, x, all; /* GenericRead/Write/Execute/All */
    unsigned valid;        /* ValidAccessMask */
} dave_genmap_t;

static const dave_genmap_t DAVE_GENMAP[] = {
    { "DebugObject", 0x00020001u, 0x00020002u, 0x00120000u, 0x001F000Fu, 0x001F000Fu },
    { "Desktop", 0x00020041u, 0x000200BEu, 0x00020100u, 0x000F01FFu, 0x000F01FFu },
    { "Device", 0x00120089u, 0x00120116u, 0x001200A0u, 0x001F01FFu, 0x001F01FFu },
    { "Directory", 0x00020003u, 0x0002000Cu, 0x00020003u, 0x000F000Fu, 0x000F000Fu },
    { "Event", 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u, 0x001F0003u },
    { "File", 0x00120089u, 0x00120116u, 0x001200A0u, 0x001F01FFu, 0x001F01FFu },
    { "IoCompletion", 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u, 0x001F0003u },
    { "IoCompletionReserve", 0x00020001u, 0x00020002u, 0x00020000u, 0x000F0003u, 0x000F0003u },
    { "Job", 0x00020004u, 0x0002000Bu, 0x00120000u, 0x001F003Fu, 0x001F003Fu },
    { "Key", 0x00020019u, 0x00020006u, 0x00020039u, 0x000F003Fu, 0x001F003Fu },
    { "KeyedEvent", 0x00020001u, 0x00020002u, 0x00020000u, 0x000F0003u, 0x001F0003u },
    { "Mutant", 0x00020001u, 0x00020000u, 0x00120000u, 0x001F0001u, 0x001F0001u },
    { "Process", 0x00020410u, 0x00020BEAu, 0x00121001u, 0x001FFFFFu, 0x001FFFFFu },
    { "Section", 0x00020005u, 0x00020002u, 0x00020008u, 0x000F001Fu, 0x001F001Fu },
    { "Semaphore", 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u, 0x001F0003u },
    { "SymbolicLink", 0x00020001u, 0x00020000u, 0x00020001u, 0x000F0001u, 0x000F0001u },
    { "Thread", 0x00020048u, 0x00020437u, 0x00121800u, 0x001FFFFFu, 0x001FFFFFu },
    { "Timer", 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u, 0x001F0003u },
    { "Token", 0x0002001Au, 0x000201E0u, 0x00020005u, 0x000F01FFu, 0x001F01FFu },
    { "Type", 0x00020000u, 0x00020000u, 0x00020000u, 0x000F0001u, 0x001F0001u },
    { "UserApcReserve", 0x00020001u, 0x00020002u, 0x00020000u, 0x000F0003u, 0x000F0003u },
    { "WindowStation", 0x00020303u, 0x0002001Cu, 0x00020060u, 0x000F037Fu, 0x000F037Fu },
};

#endif /* DAVE_GENMAP_H */
