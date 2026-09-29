/* Storage boundaries for the real program-image resolver and installer. */
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cpio/cpio.h>
#include <lucas/operator_fs.h>
#include <sotfs/binstore.h>
#include <sotfs/rwbinstore.h>
#include "program_image.h"
#include "spawn.h"

/* Match the linked archive's start/end symbols without relying on C object
 * ordering. The stub returns a borrow into this read-only 64-byte range. */
__asm__(".pushsection .rodata\n"
	".global _cpio_archive\n_cpio_archive:\n.fill 64,1,0x79\n"
	".global _cpio_archive_end\n_cpio_archive_end:\n.popsection\n");
extern char _cpio_archive[], _cpio_archive_end[];

static unsigned char stage[28u * 1024u * 1024u];
static long rw_size, ro_size, graph_size;
static const char *rw_read, *ro_read;
static int stage_fails, write_result;
static unsigned int generation, calls;

static uint64_t
digest(const void *bytes, size_t size)
{
	const unsigned char *p = bytes;
	uint64_t hash = UINT64_C(14695981039346656037);
	for (size_t i = 0; i < size; i++)
		hash = (hash ^ p[i]) * UINT64_C(1099511628211);
	return hash;
}

static const char *
buffer_kind(const void *buffer)
{
	if (buffer == stage)
		return "stage";
	if (buffer == _cpio_archive + 8)
		return "cpio";
	return "small";
}

void *
orch_spawn_stage(size_t size)
{
	calls++;
	int unavailable = stage_fails || size > sizeof(stage);
	printf("@STAGE size=%zu available=%d\n", size, !unavailable);
	return unavailable ? NULL : stage;
}

long
rwbinstore_lookup(const char *name, uint64_t *offset)
{
	calls++;
	assert(offset && *offset == 0);
	*offset = 112u * 1024u * 1024u;
	printf("@LOOKUP rw name=%s result=%ld\n", name, rw_size);
	return rw_size;
}

long
binstore_lookup(const char *name, uint64_t *offset)
{
	calls++;
	assert(offset && *offset == 0);
	*offset = 28u * 1024u * 1024u;
	printf("@LOOKUP ro name=%s result=%ld\n", name, ro_size);
	return ro_size;
}

static long
read_bytes(const char *store,
    const char *name,
    void *buffer,
    size_t capacity,
    const char *result,
    unsigned int seed)
{
	calls++;
	long count;
	if (strcmp(result, "full") == 0)
		count = (long)capacity;
	else if (strcmp(result, "short") == 0)
		count = capacity ? (long)capacity - 1 : 0;
	else
		count = strtol(result, NULL, 0);
	assert(count <= 0 || (size_t)count <= capacity);
	if (count > 0)
		memset(buffer, (int)(seed + generation), (size_t)count);
	printf("@READ %s name=%s cap=%zu buffer=%s result=%ld\n",
	    store,
	    name,
	    capacity,
	    buffer_kind(buffer),
	    count);
	return count;
}

long
rwbinstore_read(const char *name, void *buffer, size_t capacity)
{
	return read_bytes("rw", name, buffer, capacity, rw_read, 0x51);
}

long
binstore_read(const char *name, void *buffer, size_t capacity)
{
	return read_bytes("ro", name, buffer, capacity, ro_read, 0x63);
}

int
lucas_sotfs_read_file(const char *name, void *buffer, size_t capacity)
{
	long count = graph_size;
	if (count > 0 && (size_t)count > capacity)
		count = (long)capacity;
	char result[32];
	snprintf(result, sizeof(result), "%ld", count);
	return (int)read_bytes("graph", name, buffer, capacity, result, 0x37);
}

int
rwbinstore_write(const char *name, const void *buffer, size_t size)
{
	calls++;
	printf("@WRITE name=%s bytes=%zu buffer=%s digest=%016" PRIx64
	       " result=%d\n",
	    name,
	    size,
	    buffer_kind(buffer),
	    digest(buffer, size),
	    write_result);
	return write_result;
}

const void *
cpio_get_file(const void *archive,
    unsigned long length,
    const char *name,
    unsigned long *size)
{
	calls++;
	assert(archive == _cpio_archive && length == 64 && *size == 0);
	int found = strcmp(name, "cpio") == 0 || strcmp(name, "empty") == 0;
	if (found)
		*size = strcmp(name, "empty") == 0 ? 0 : 16;
	printf("@CPIO name=%s length=%lu found=%d size=%lu\n",
	    name,
	    length,
	    found,
	    *size);
	return found ? _cpio_archive + 8 : NULL;
}

static int
load(const char *name, const void **bytes, unsigned long *size)
{
	static const char sentinel;
	const char *source = "unchanged";
	*bytes = &sentinel;
	*size = 987;
	int rc = orch_program_load(name, bytes, size, &source);
	if (rc != 0) {
		assert(*bytes == &sentinel && *size == 987);
		assert(strcmp(source, "unchanged") == 0);
		printf("@LOAD rc=%d unchanged=1\n", rc);
	} else {
		printf(
		    "@LOAD rc=0 bytes=%lu buffer=%s source=%s digest=%016" PRIx64
		    "\n",
		    *size,
		    buffer_kind(*bytes),
		    source,
		    digest(*bytes, *size));
	}
	return rc;
}

int
main(int argc, char **argv)
{
	assert(argc == 11);
	const char *mode = argv[1];
	const char *name = strcmp(argv[2], "@null") == 0 ? NULL : argv[2];
	rw_size = strtol(argv[3], NULL, 0);
	rw_read = argv[4];
	ro_size = strtol(argv[5], NULL, 0);
	ro_read = argv[6];
	graph_size = strtol(argv[7], NULL, 0);
	stage_fails = atoi(argv[8]);
	write_result = atoi(argv[9]);
	const char *destination = argv[10];
	if (strcmp(mode, "install") == 0) {
		long size = 987;
		int rc = orch_program_install(name, destination, &size);
		printf("@INSTALL rc=%d bytes=%ld\n", rc, size);
	} else {
		const void *bytes;
		unsigned long size;
		int rc = load(name, &bytes, &size);
		if (strcmp(mode, "reuse") == 0 && rc == 0) {
			generation++;
			const void *next;
			unsigned long next_size;
			assert(load(name, &next, &next_size) == 0);
			printf("@BORROW same=%d old_digest=%016" PRIx64 "\n",
			    bytes == next,
			    digest(bytes, size));
		} else if (strcmp(mode, "external-stage") == 0 && rc == 0) {
			void *borrow = orch_spawn_stage(16);
			assert(borrow != NULL);
			memset(borrow, 0xa5, 16);
			printf("@EXTERNAL same=%d old_digest=%016" PRIx64 "\n",
			    bytes == borrow,
			    digest(bytes, size));
		}
	}
	printf("@DONE calls=%u\n", calls);
	return 0;
}
