#ifndef LUCAS_SYMLINK_TABLE_H
#define LUCAS_SYMLINK_TABLE_H
#include <stdint.h>
/* In-memory CONTAINED symlink store.  Symlinks a guest creates are recorded
 * here — NOT on the sotfs blkdev — and keyed by COW session, so one attacker's
 * links are isolated from another's and reaped on SSH disconnect (mirroring the
 * COW overlay).
 *
 * These links ARE followed, by open/stat/access and the rest of the path-taking
 * calls (lucas_follow_symlinks in handlers_fs.c).  They used to be recorded and
 * never followed, on the argument that not following meant no escape surface.
 * That argument does not hold: every mount behind this VFS is synthetic, so a
 * link can only name something the same guest could already name directly —
 * following adds reach to nothing.  What it removes is a tell, because a kernel
 * where `readlink` shows a target and `cat` says ENOENT does not exist.
 *
 * Two containment properties are deliberate and still hold: the table stays
 * per-session, and open() follows the link BEFORE it runs the credential-path
 * check, so a link cannot launder an access to /etc/shadow past the signal. */
int  lucas_symlink_add (uint32_t session, const char *linkpath, const char *target); /* 0 / -errno */
const char *lucas_symlink_get(uint32_t session, const char *linkpath);  /* target or NULL */
/* Remove one link · unlink(2) on a symlink removes the LINK, never its target. */
int  lucas_symlink_del (uint32_t session, const char *linkpath);            /* 0 / -errno */
void lucas_symlink_reap(uint32_t session);
int lucas_symlink_next(uint32_t session, int *cursor, const char **path, const char **target);
#endif
