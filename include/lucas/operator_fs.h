/* Direct filesystem access for the trusted operator, outside guest VFS state. */
#ifndef LUCAS_OPERATOR_FS_H
#define LUCAS_OPERATOR_FS_H

#include <stddef.h>
#include <stdint.h>

/* Operator display names are narrower than graph edges or guest getdents names. */
typedef struct sotfs_dirent {
	char name[32];
	uint32_t size;
	uint8_t kind; /* 1 = file, 2 = directory */
	uint8_t pad[3];
} sotfs_dirent_t;

int lucas_sotfs_list_dir(const char *path, sotfs_dirent_t *out, int max);
int lucas_sotfs_read_file(const char *path, void *buf, size_t max);
int lucas_sotfs_read_at(
    const char *path, uint32_t off, uint8_t *out, uint32_t max);
int lucas_sotfs_install(const char *path, const void *content, size_t len);
int lucas_sotfs_install_at(const char *path, const void *content, size_t len);
/* Callers own the buffer and must provide at least len readable bytes. */
int lucas_sotfs_write_at(const char *path,
    uint32_t off,
    const uint8_t *data,
    uint32_t len,
    int truncate);
/* mkdir/unlink take graph paths; the console removes the mount prefix. */
int lucas_sotfs_mkdir(const char *path, uint32_t mode);
int lucas_sotfs_unlink(const char *path);

/* The untyped output parameters retain the existing backend ABI. Each points
 * to an array of max sotfs_dirent_t entries. All list/read results are a count
 * or a negative error. */
int lucas_sysroot_list_dir(const char *path, void *out, int max);
int lucas_sysroot_read_abs(const char *path, void *buf, size_t max);
int lucas_sysroot_read_abs_at(
    const char *path, void *buf, size_t max, int64_t off);
int lucas_static_list_dir(const char *path, void *out, int max);
int lucas_static_read_file(const char *path, void *buf, size_t max);

#endif
