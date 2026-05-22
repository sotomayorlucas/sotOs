#ifndef LUCAS_SOTFS_PLANT_H
#define LUCAS_SOTFS_PLANT_H

#include <stddef.h>

/* sotFS-ζ · honey-planting API.
 *
 * Plant a honey file at the given path with content.
 * Atomic: either the file appears fully with content, or the
 * planting fails and nothing changes.  Returns 0 on success.
 *
 * Internally this is a single STO transaction wrapping
 * create_file + file_write, OR (if the file already exists)
 * an overwrite of its content.
 */
int lucas_sotfs_plant(const char *path, const void *content, size_t len);

#endif /* LUCAS_SOTFS_PLANT_H */
