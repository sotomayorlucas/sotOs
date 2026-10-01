/* L0: the newc cpio reader (sot/cpio.h): files are found, and nothing is returned that lies outside the archive. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sot/cpio.h>

/* one newc member: 110-byte header, the name (with its NUL), padding to 4, the data, padding to 4 */
static size_t
member(unsigned char *out, const char *name, const void *data, unsigned long size)
{
	size_t n = 0, nl = strlen(name) + 1;

	n += (size_t)sprintf((char *)out, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", 1u, 0100644u, 0u, 0u, 1u, 0u, (unsigned)size, 0u, 0u, 0u, 0u, (unsigned)nl, 0u);
	assert(n == 110);
	memcpy(out + n, name, nl); n += nl;
	while (n % 4) out[n++] = 0;
	memcpy(out + n, data, size); n += size;
	while (n % 4) out[n++] = 0;
	return n;
}

int
main(void)
{
	static unsigned char ar[4096];
	unsigned long sz = 0;
	size_t n = 0, first;
	const char *d;

	n += member(ar + n, "alpha", "AAAAA", 5);
	first = n;
	n += member(ar + n, "b", "BBBBBBB", 7);
	n += member(ar + n, "TRAILER!!!", "", 0);
	d = cpio_get_file(ar, n, "alpha", &sz);
	assert(d && sz == 5 && memcmp(d, "AAAAA", 5) == 0);
	d = cpio_get_file(ar, n, "b", &sz);
	assert(d && sz == 7 && memcmp(d, "BBBBBBB", 7) == 0 && (const unsigned char *)d - ar == (long)first + 112);
	assert(cpio_get_file(ar, n, "missing", &sz) == NULL);
	assert(cpio_get_file(ar, n, "TRAILER!!!", &sz) == NULL);

	/* truncated right after the data: the name "b" has 2 bytes, so (110 + 2) % 4 == 0 and nothing is cut; use a name that needs padding */
	{
		static unsigned char t[512];
		size_t m = member(t, "abc", "XYZ", 3);		/* header 110 + "abc\0" = 114 -> data at 116 (2 bytes of padding), size 3 -> 119 */
		unsigned long exact = 116 + 3;			/* the last data byte is the last byte of the archive: fits */

		assert(m >= exact);
		assert(cpio_get_file(t, exact, "abc", &sz) && sz == 3);
		/* an archive that stops 2 bytes before the end of the data: the old check only compared 110 + namesize + filesize (= 117) with the
		 * length and returned a pointer whose last bytes are outside the archive */
		assert(cpio_get_file(t, exact - 2, "abc", &sz) == NULL);
		assert(cpio_get_file(t, 117, "abc", &sz) == NULL);
	}
	printf("cpio_test: ok\n");
	return 0;
}
