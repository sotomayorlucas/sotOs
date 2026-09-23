/*
 * sotOs · LUCAS · CA-certificates VFS backend.
 *
 * Mount prefix:        "/etc/ssl/cert.pem"
 * Single exposed file: "/etc/ssl/cert.pem"
 *
 * On-disk layout: the real Alpine ca-certificates bundle is a binstore blob
 * named "ca-certificates.crt" packed into sotfs.img[28 MiB .. 64 MiB).
 * binstore_lookup("ca-certificates.crt", &base_off) returns the blob size and
 * its absolute byte offset; reads are sector-by-sector via
 * virtio_blk_read_sector (mirrors backends_doom_wad.c / backends_python_stdlib.c).
 *
 * Concurrency: orch is single-threaded · the file-scope sector_buf is safe.
 */

#include "backends_cacert.h"
#include <sotfs/binstore.h>
#include <sotfs/storage_virtio_blk.h>
#include <lucas/vfs.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

static uint64_t g_ca_base_off = 0;
static uint64_t g_ca_size     = 0;
static int      g_initialized = 0;
static int      g_ready       = 0;

static int cacert_lazy_init(void)
{
    if (g_initialized) return g_ready ? 0 : -2;
    g_initialized = 1;

    uint64_t off = 0;
    long sz = binstore_lookup("ca-certificates.crt", &off);
    if (sz <= 0) {
        printf("[cacert] binstore_lookup('ca-certificates.crt') failed · rc=%ld\n", sz);
        return -2;
    }
    g_ca_base_off = off;
    g_ca_size     = (uint64_t)sz;
    g_ready       = 1;
    printf("[cacert] mount installed · /etc/ssl/cert.pem · size=%lu bytes · disk_off=%lu\n",
           (unsigned long)g_ca_size, (unsigned long)g_ca_base_off);
    return 0;
}

struct cacert_handle { bool in_use; };

#define CACERT_MAX_HANDLES 32    /* GLOBAL · ver backends_sotfs.c SOTFS_HANDLE_POOL */
static struct cacert_handle g_handles[CACERT_MAX_HANDLES];

/* The suffix after the mount prefix "/etc/ssl/cert.pem" is "" (exact match).
 * Accept "" or "/" so a path-normalising open still resolves. */
static int suffix_ok(const char *path)
{
    return path[0] == '\0' || (path[0] == '/' && path[1] == '\0');
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode, void **out_handle)
{
    (void)backend; (void)flags; (void)mode;
    if (cacert_lazy_init() != 0) return -2;
    if (!suffix_ok(path)) return -2;
    for (int i = 0; i < CACERT_MAX_HANDLES; ++i) {
        if (!g_handles[i].in_use) {
            g_handles[i].in_use = true;
            *out_handle = &g_handles[i];
            return 0;
        }
    }
    return -24;  /* -EMFILE */
}

static int op_close(void *backend, void *handle)
{
    (void)backend;
    struct cacert_handle *h = (struct cacert_handle *)handle;
    if (h) h->in_use = false;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf, size_t count, int64_t cursor)
{
    (void)backend;
    struct cacert_handle *h = (struct cacert_handle *)handle;
    if (!h || !h->in_use) return -9;   /* -EBADF */
    if (!g_ready)          return -5;  /* -EIO */
    if (cursor < 0)        return -22; /* -EINVAL */
    if ((uint64_t)cursor >= g_ca_size) return 0;  /* EOF */

    uint64_t remaining = g_ca_size - (uint64_t)cursor;
    if ((uint64_t)count > remaining) count = (size_t)remaining;

    uint64_t disk_off = g_ca_base_off + (uint64_t)cursor;
    size_t   copied   = 0;
    static uint8_t sector_buf[512];
    while (copied < count) {
        uint64_t sector    = disk_off / 512u;
        size_t   inner_off = (size_t)(disk_off % 512u);
        if (virtio_blk_read_sector(sector, sector_buf) != 0) {
            printf("[cacert] read failed · sector=%lu\n", (unsigned long)sector);
            return -5;  /* -EIO */
        }
        size_t chunk = 512 - inner_off;
        if (chunk > count - copied) chunk = count - copied;
        memcpy((uint8_t *)buf + copied, sector_buf + inner_off, chunk);
        copied   += chunk;
        disk_off += chunk;
    }
    return (int64_t)copied;
}

static void fill_stat(struct lx_stat *out)
{
    memset(out, 0, sizeof(*out));
    out->st_mode    = LX_S_IFREG | 0444;
    out->st_size    = (int64_t)g_ca_size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)g_ca_size + 511) / 512;
    out->st_nlink   = 1;
    out->st_dev     = 9;   /* distinct from other backends */
    out->st_ino     = 1;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out)
{
    (void)backend;
    if (cacert_lazy_init() != 0) return -2;
    if (!suffix_ok(path)) return -2;
    fill_stat(out);
    return 0;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out)
{
    (void)backend;
    struct cacert_handle *h = (struct cacert_handle *)handle;
    if (!h || !h->in_use) return -9;  /* -EBADF */
    if (!g_ready)          return -5; /* -EIO */
    fill_stat(out);
    return 0;
}

static const vfs_ops_t cacert_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = NULL,    /* read-only */
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = NULL,
    .readlink = NULL,
};

/* ── CADA DISTRO BUSCA EL BUNDLE EN OTRO LADO ─────────────────────────────
 *
 * El montaje era UNO solo, en `/etc/ssl/cert.pem`, que es la ruta de ALPINE.
 * Las otras tres lo buscan en otra parte, asi que en ellas NINGUNA descarga
 * por HTTPS funcionaba.  Medido en la persona Debian, con la salida abierta y
 * el egress andando (HTTP=200 en 120 ms por el mismo camino):
 *
 *     curl: (77) error setting certificate file:
 *           /etc/ssl/certs/ca-certificates.crt
 *
 * Un atacante que no puede traer nada por HTTPS se va, o sabe que algo pasa —
 * hoy TODO se descarga por HTTPS.
 *
 * Son los MISMOS bytes por cuatro nombres: el bundle no cambia con la distro,
 * cambia donde lo instala su paquete de certificados.  Asi que es un solo
 * backend montado cuatro veces, y no cuatro copias.  lucas_persona_hides
 * muestra a cada sesion solo la suya (campo `layout`). */
static vfs_mount_t cacert_mount_at(const char *prefix)
{
    return (vfs_mount_t) {
        .prefix        = prefix,
        .ops           = &cacert_ops,
        .backend_state = (void *)1,  /* non-NULL sentinel */
    };
}

/* `/etc/ssl/cert.pem` NO es exclusiva de Alpine · es el default de OpenSSL
 * ($OPENSSLDIR/cert.pem) y openSUSE tambien la tiene, como enlace a su bundle.
 * Marcarla como firma de Alpine se la ocultaba a openSUSE, cuyo libcurl no
 * trae NINGUNA ruta compilada y cae justo a ese default: encontraba la cadena
 * por otro lado y fallaba con «unable to get local issuer certificate».
 * Figura en el `layout` de las DOS · una ruta puede ser de varias personas. */
vfs_mount_t lucas_cacert_mount(void)          /* Alpine y openSUSE · default de OpenSSL */
{
    memset(g_handles, 0, sizeof(g_handles));
    return cacert_mount_at("/etc/ssl/cert.pem");
}
vfs_mount_t lucas_cacert_mount_debian(void)   /* ca-certificates */
{
    return cacert_mount_at("/etc/ssl/certs/ca-certificates.crt");
}
vfs_mount_t lucas_cacert_mount_fedora(void)   /* ca-certificates (RHEL) */
{
    /* La ruta REAL que compila curl en Fedora · `/etc/pki/tls/certs/ca-bundle.crt`
     * es un ENLACE a esta, y el enlace no sirve si el destino no existe. */
    return cacert_mount_at("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem");
}
vfs_mount_t lucas_cacert_mount_suse(void)     /* ca-certificates (SUSE) */
{
    return cacert_mount_at("/etc/ssl/ca-bundle.pem");
}
/* La ruta CANONICA de openSUSE · `/etc/ssl/ca-bundle.pem` es un ENLACE a esta,
 * y es la que su curl trae como CAfile.  Con solo el enlace montado, `--cacert`
 * explicito verificaba (200) y el default no encontraba nada. */
vfs_mount_t lucas_cacert_mount_suse_var(void)
{
    return cacert_mount_at("/var/lib/ca-certificates/ca-bundle.pem");
}
