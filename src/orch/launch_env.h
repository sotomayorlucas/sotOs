#ifndef ORCH_LAUNCH_ENV_H
#define ORCH_LAUNCH_ENV_H

/* Immutable, process-lifetime argv-style environments. The standard Python
 * prefix locates its stdlib; setting PYTHONHOME would break that lookup.
 * Trusted interactive installs use writable /tmp/site-packages by default. */
extern const char *const EGRESS_PY_ENVP[];
extern const char *const TRUSTED_SHELL_PY_ENVP[];

#endif
