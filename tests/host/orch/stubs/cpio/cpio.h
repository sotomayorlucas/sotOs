/* Declaration of the archive boundary replaced by the host fixture. */
#ifndef ORCH_TEST_CPIO_H
#define ORCH_TEST_CPIO_H

const void *cpio_get_file(const void *archive,
    unsigned long length,
    const char *name,
    unsigned long *size);

#endif
