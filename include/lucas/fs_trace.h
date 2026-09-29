/*
 * sotOs · LUCAS · fs syscall trace macro.
 *
 * Companion to KernelLucasTrace (which gates kernel-side iretq/sysrt
 * diagnostic lines).  This header gates user-side VFS syscall trace
 * lines emitted from src/lucas/handlers_fs.c.
 *
 * Default OFF: LUCAS_FS_TRACE expands to a no-op that the optimizer
 * removes, so the gated printf call sites have zero runtime cost when
 * the toggle is disabled.  Enable by configuring with
 *     -DKernelLucasFsTrace=ON
 * (mirrors KernelLucasTrace handling in settings.cmake / CMakeLists.txt).
 *
 * The disabled form keeps the call inside a dead `if (0)` instead of
 * discarding the arguments with `(void)(fmt)`.  The optimizer removes it
 * either way, but this form still counts the arguments as USED, so a
 * variable a trace is the only reader of does not become "set but not
 * used" in default builds (handlers_proc.c's set_tid_calls was exactly
 * that), and the format string keeps being type-checked whether or not
 * the toggle is on — a bad %-specifier is caught now rather than the
 * first time someone enables tracing.
 */
#pragma once
#include <stdio.h>

#ifdef CONFIG_LUCAS_FS_TRACE
# define LUCAS_FS_TRACE(fmt, ...) printf("[fs] " fmt "\n", ##__VA_ARGS__)
#else
# define LUCAS_FS_TRACE(fmt, ...) \
    do { if (0) printf("[fs] " fmt "\n", ##__VA_ARGS__); } while (0)
#endif
