/* sot/cpio.h · a reader for "newc" cpio archives (the format the build packs the programs into). Header-only, no allocation. */
#ifndef SOT_CPIO_H
#define SOT_CPIO_H

#include <stddef.h>

#ifdef SOT_HOST_IPC
/* the host tests replace the archive with a fixture */
const void *cpio_get_file(const void *archive, unsigned long len, const char *name, unsigned long *size);
#else
/* The file called `name` in the archive of `len` bytes at `archive`: its data, and its size in *size (may be NULL). NULL if there is
 * no such file or the archive is malformed. */
static inline const void *
cpio_get_file(const void *archive, unsigned long len, const char *name, unsigned long *size)
{
	const char *p = archive;
	unsigned long off = 0;

	while (len - off >= 110 && p[off] == '0' && p[off + 1] == '7' && p[off + 2] == '0' && p[off + 3] == '7' && p[off + 4] == '0' &&
	    p[off + 5] == '1') {
		unsigned long filesize = 0, namesize = 0, data, next;
		const char *fname;
		size_t i;

		for (i = 0; i < 8; i++) {
			char c = p[off + 54 + i], d = p[off + 94 + i];

			filesize = filesize * 16 + (unsigned long)(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
			namesize = namesize * 16 + (unsigned long)(d <= '9' ? d - '0' : (d | 32) - 'a' + 10);
		}
		if (namesize == 0 || len - off < 110 + namesize + filesize)
			return NULL;
		fname = p + off + 110;
		if (fname[namesize - 1] != 0)
			return NULL;
		{
			static const char trailer[] = "TRAILER!!!";
			int is_trailer = namesize >= sizeof trailer;

			for (i = 0; is_trailer && i < sizeof trailer; i++)
				if (fname[i] != trailer[i])
					is_trailer = 0;
			if (is_trailer)
				return NULL;
		}
		data = (off + 110 + namesize + 3) & ~3UL;
		if (data > len || filesize > len - data)	/* the name's padding is part of the layout: the data must lie inside the archive */
			return NULL;
		next = (data + filesize + 3) & ~3UL;
		{
			const char *a = fname, *b = name;

			while (*a != 0 && *a == *b) {
				a++;
				b++;
			}
			if (*a == 0 && *b == 0) {
				if (size != NULL)
					*size = filesize;
				return p + data;
			}
		}
		if (next <= off || next > len)
			return NULL;
		off = next;
	}
	return NULL;
}

#endif /* SOT_HOST_IPC */

#endif
