/* Source selection and borrowed byte storage for program loading. */
#include "program_image.h"
#include "spawn.h"
#include <cpio/cpio.h>
#include <lucas/operator_fs.h>
#include <sotfs/binstore.h>
#include <sotfs/rwbinstore.h>
#include <stdio.h>

extern char _cpio_archive[], _cpio_archive_end[];

#define SMALL_IMAGE_BYTES (2u * 1024u * 1024u)
static uint8_t small_image[SMALL_IMAGE_BYTES];

static void *
image_buffer(size_t size)
{
	if (size <= sizeof(small_image))
		return small_image;
	return orch_spawn_stage(size);
}

int
orch_program_load(const char *name,
    const void **out_bytes,
    unsigned long *out_size,
    const char **out_source)
{
	if (!name || !*name)
		return -1;

	if (name[0] == '/') {
		/* Absolute paths retain the bounded sotFS read, without archive fallback. */
		int count = lucas_sotfs_read_file(
		    name, small_image, sizeof(small_image));
		if (count > 0) {
			*out_bytes = small_image;
			*out_size = (unsigned long)count;
			*out_source = "sotfs-graph";
			printf(
			    "[spawn] load '%s' · source=sotfs-graph · %d bytes\n",
			    name,
			    count);
			return 0;
		}
		printf("[spawn] load '%s' · sotfs-graph miss (rc=%d)\n",
		    name,
		    count);
		return -1;
	}

	/* Writable entries shadow baked ones only after a complete read. */
	uint64_t offset = 0;
	long size = rwbinstore_lookup(name, &offset);
	if (size > 0) {
		void *bytes = image_buffer((size_t)size);
		if (bytes &&
		    rwbinstore_read(name, bytes, (size_t)size) == size) {
			*out_bytes = bytes;
			*out_size = (unsigned long)size;
			*out_source = "rwbinstore";
			printf(
			    "[spawn] load '%s' · source=rwbinstore · %ld bytes\n",
			    name,
			    size);
			return 0;
		}
	}

	/* Once a read-only entry exists, a buffer/read failure is terminal. */
	offset = 0;
	size = binstore_lookup(name, &offset);
	if (size > 0) {
		void *bytes = image_buffer((size_t)size);
		if (!bytes) {
			printf(
			    "[spawn] load '%s' · no staging buffer for %ld bytes\n",
			    name,
			    size);
			return -1;
		}
		long count = binstore_read(name, bytes, (size_t)size);
		if (count == size) {
			*out_bytes = bytes;
			*out_size = (unsigned long)count;
			*out_source = "binstore";
			printf(
			    "[spawn] load '%s' · source=binstore · %ld bytes\n",
			    name,
			    count);
			return 0;
		}
		printf("[spawn] load '%s' · binstore short read %ld/%ld\n",
		    name,
		    count,
		    size);
		return -1;
	}

	unsigned long archive_size =
	    (unsigned long)(_cpio_archive_end - _cpio_archive);
	unsigned long file_size = 0;
	const void *bytes =
	    cpio_get_file(_cpio_archive, archive_size, name, &file_size);
	if (!bytes)
		return -1;
	*out_bytes = bytes;
	*out_size = file_size;
	*out_source = "cpio";
	printf(
	    "[spawn] load '%s' · source=cpio · %lu bytes\n", name, file_size);
	return 0;
}

int
orch_program_install(
    const char *source, const char *destination, long *out_bytes)
{
	long count = -1;
	void *bytes = NULL;
	if (source[0] == '/') {
		count = lucas_sotfs_read_file(
		    source, small_image, sizeof(small_image));
		bytes = small_image;
	} else {
		uint64_t offset = 0;
		long size = binstore_lookup(source, &offset);
		if (size > 0) {
			bytes = image_buffer((size_t)size);
			if (bytes)
				count =
				    binstore_read(source, bytes, (size_t)size);
		}
	}
	int rc = -1;
	/* Installation preserves the historical acceptance of positive short reads. */
	if (count > 0 && bytes)
		rc = rwbinstore_write(destination, bytes, (size_t)count);
	*out_bytes = count;
	return rc;
}
