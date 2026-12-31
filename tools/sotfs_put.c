/* SPDX-License-Identifier: MIT
 * sotfs_put · guarda un archivo del host como blob en el disco de un sotOs que
 * está apagado. Es como llega una imagen firmada (sot/image.h) a sotDB: por la
 * consola del operador no entra nada tan largo.
 *
 * No reimplementa ningún formato: usa el mismo store.c y el mismo sotDB que el
 * PD, compilados para el host, y sotfs_layout() para saber dónde está la zona de
 * sotDB. El disco ya tiene que tener formato, que es lo que hace el primer
 * arranque.
 *
 * No usar con el sistema corriendo: los dos escribirían la misma zona.
 *
 * uso: sotfs_put <disco> <nombre> <archivo>
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include "sotfs.h"
#include "store.h"

static int disk = -1;
static sotfs_layout_t zones;

static bool whole(ssize_t done) { return done == SOTDB_PAGE_SIZE; }
static off_t place(uint64_t page) { return (off_t)((zones.db_first + page) * SOTFS_BLOCK); }

int sotdb_dev_read(uint64_t page, uint8_t *buf)
{
    return page < zones.db_blocks && whole(pread(disk, buf, SOTDB_PAGE_SIZE, place(page))) ? 0 : -1;
}

int sotdb_dev_write(uint64_t page, const uint8_t *buf)
{
    return page < zones.db_blocks && whole(pwrite(disk, buf, SOTDB_PAGE_SIZE, place(page))) ? 0 : -1;
}

int sotdb_dev_barrier(void) { return fsync(disk); }

void sotdb_host_panic(const uint8_t *file, uint32_t file_len, uint32_t line)
{
    fprintf(stderr, "sotfs_put: panico de sotDB en %.*s:%u\n", (int)file_len, (const char *)file, line);
    exit(2);
}

/* La biblioteca es `no_std`; su `core`, en el host, nombra este símbolo y nadie lo llama. */
void rust_eh_personality(void) {}

static int complain(const char *what, const char *name)
{
    fprintf(stderr, "sotfs_put: %s %s\n", what, name);
    return 1;
}

int main(int argc, char **argv)
{
    static uint8_t content[STORE_BLOB_MAX + 1];
    static store_t store;
    struct stat st;
    if (argc != 4) return complain("uso:", "sotfs_put <disco> <nombre> <archivo>");
    FILE *in = fopen(argv[3], "rb");
    if (!in) return complain("no puedo leer", argv[3]);
    size_t len = fread(content, 1, sizeof content, in);
    fclose(in);
    disk = open(argv[1], O_RDWR);
    if (disk < 0 || fstat(disk, &st) != 0) return complain("no puedo abrir", argv[1]);
    if (!sotfs_layout((uint64_t)st.st_size / SOTFS_BLOCK, &zones)) return complain("demasiado chico para sotfs:", argv[1]);
    if (store_open(&store, zones.db_blocks) != STORE_OK) return complain("no tiene un sotDB sano (el formato se lo da el primer arranque):", argv[1]);
    store_err_t rc = store_blob_put(&store, argv[2], content, (uint32_t)len);
    if (rc != STORE_OK) {
        fprintf(stderr, "sotfs_put: no se guardo %s (error %d de store.h)\n", argv[2], rc);
        return 1;
    }
    printf("sotfs_put: %s, %zu bytes, en %s\n", argv[2], len, argv[1]);
    return 0;
}
