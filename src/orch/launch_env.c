#include <stddef.h>
#include "launch_env.h"

const char *const EGRESS_PY_ENVP[] = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root",
    /* point python's ssl at the real CA bundle; do NOT set PYTHONHOME — the
     * static interp's compiled-in prefix already finds the stdlib zip mounted at
     * /install/lib/python312.zip (overriding it breaks the `encodings` import). */
    "SSL_CERT_FILE=/etc/ssl/cert.pem",
    "PYTHONDONTWRITEBYTECODE=1",
    NULL,
};

const char *const TRUSTED_SHELL_PY_ENVP[] = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root",
    "SSL_CERT_FILE=/etc/ssl/cert.pem",
    "PYTHONHOME=/install",   /* = SOTOS_PY_HOME in main.c: CPython trusts the prefix instead of searching */
    "PYTHONDONTWRITEBYTECODE=1",
    "PIP_TARGET=/tmp/site-packages",
    "PYTHONPATH=/tmp/site-packages",
    NULL,
};
