#ifndef SOTFS_BINSTORE_H
#define SOTFS_BINSTORE_H

/*
 * sotOs · sotfs.img binary blob region (binstore · SP2).
 *
 * A read-only, build-time-baked indexed archive of binaries, living in the
 * [28 MiB, 64 MiB) region of sotfs.img (see include/sotfs/layout.h).  Mirrors
 * the python-stdlib backend pattern (ADR-010): a header at the region base
 * plus binaries laid out sector-aligned after it.  Read at runtime via
 * virtio_blk_read_sector.  No DPO-graph involvement · large binaries never
 * enter the in-RAM deception graph.
 *
 * On-disk layout (offsets from include/sotfs/layout.h):
 *   [SOTFS_BINSTORE_HEADER_OFFSET .. +4 KiB)   struct sotfs_binstore_header
 *   [SOTFS_BINSTORE_DATA_OFFSET   .. )         binary bytes, each 4 KiB-aligned
 */

#include <stdint.h>
#include <stddef.h>

#define SOTFS_BINSTORE_MAGIC       0x4e494253u  /* "SBIN" on disk (bytes 53 42 49 4e) */
#define SOTFS_BINSTORE_VERSION     1u
#define SOTFS_BINSTORE_MAX_ENTRIES 640 /* 32->48->51->64->96->128->192->204->640
                                        *
                                        * EL ENCABEZADO NO PUEDE LLEGAR HASTA EL
                                        * DATO, Y LLEGABA.  header = 16 + N*80.
                                        * Con 96 entradas son 7696 B y el dato
                                        * arrancaba a +8192: justo.  Alguien
                                        * subio el tope a 128 —10256 B— sin
                                        * mover el dato, asi que el encabezado
                                        * pisaba los primeros 2 KiB del PRIMER
                                        * binario empaquetado.  Nadie lo vio
                                        * porque el primero es `tcc.bin` y su
                                        * cabecera ELF sobrevivia el solape.
                                        *
                                        * Ahora el dato arranca a +16384 (32
                                        * sectores · lo que el _Static_assert de
                                        * backends_binstore.c ya permitia leer),
                                        * asi que 192 entradas = 15376 B entran
                                        * con margen.  Y el packer VERIFICA que
                                        * el encabezado no alcance al dato, para
                                        * que el proximo que suba el tope se
                                        * entere en vez de corromper.
                                        *
                                        * 204 ES EL TECHO con el dato en +16384:
                                        * 16 + 204*80 = 16336 B, y 205 serian
                                        * 16416 > 16384.  Subio para los 33
                                        * binarios de coreutils/procps de
                                        * openSUSE que caian al de Debian (su
                                        * `cp` y su `mv` morian por la libattr).
                                        * El PROXIMO que necesite mas tiene que
                                        * mover SOTFS_BINSTORE_DATA_OFFSET —
                                        * no hay mas margen aca.
                                        *
                                        * 204->640 (sep 2026): se importo el set
                                        * base completo de las 4 personas (~430
                                        * binarios reales).  DATA_OFFSET se movio
                                        * a +57344 (56 KiB · header 640 = 51216 B)
                                        * y el lector de backends_binstore.c lee
                                        * 112 sectores.  KEEP in sync con
                                        * build-binstore.sh (MAX_ENTRIES + DATA_
                                        * OFFSET) y con el buf del lector. */
#define SOTFS_BINSTORE_NAME_BYTES  64

typedef struct sotfs_binstore_entry {
    char     name[SOTFS_BINSTORE_NAME_BYTES];  /* basename of the binary */
    uint64_t offset;   /* absolute byte offset of the bytes in sotfs.img */
    uint64_t size;     /* byte length of the binary */
} sotfs_binstore_entry_t;

typedef struct sotfs_binstore_header {
    uint32_t magic;     /* SOTFS_BINSTORE_MAGIC */
    uint32_t version;   /* SOTFS_BINSTORE_VERSION */
    uint32_t count;     /* number of valid entries */
    uint32_t reserved;
    sotfs_binstore_entry_t entries[SOTFS_BINSTORE_MAX_ENTRIES];
} sotfs_binstore_header_t;

/* Look up a binary by name. Returns size (>0) and writes *offset_out, or a
 * negative errno (-2 ENOENT, -5 EIO). */
long binstore_lookup(const char *name, uint64_t *offset_out);

/* Read up to `cap` bytes of the named binary (from its start) into `buf`.
 * Returns bytes read (>0) or a negative errno. */
long binstore_read(const char *name, void *buf, size_t cap);

/* Enumera los NOMBRES de las entradas.  Rellena `names` (cada uno un buffer de
 * SOTFS_BINSTORE_NAME_BYTES) y devuelve cuantos escribio (0..max), o un errno
 * negativo.  Es la primitiva de `dave list` / `linux-bins`: el inventario vivo
 * de que hay correr, sin hardcodear la lista en el handler. */
long binstore_list_names(char (*names)[SOTFS_BINSTORE_NAME_BYTES], uint32_t max);

/* Boot-time self-test · logs region contents + a round-trip read of tcc.bin. */
void binstore_selftest(void);

#endif /* SOTFS_BINSTORE_H */
