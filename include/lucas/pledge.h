#ifndef LUCAS_PLEDGE_H
#define LUCAS_PLEDGE_H

#include <stdint.h>
#include <stddef.h>   /* size_t · pledge_mask_str */

/*
 * sotOs · pledge bits.
 *
 * WHAT THIS IS, AND IS NOT.  This is a TRIPWIRE, not a sandbox.  seL4 plus the
 * tier machinery provide the containment; a pledge violation deliberately does
 * NOT fail the syscall — src/lucas/dispatch.c logs it, raises an anomaly event,
 * promotes the sotBox a tier, and returns synthetic success so the attacker
 * never learns they hit a wall.  That design choice is why the category table
 * below must be COMPLETE: a syscall pledge_category() does not know about is
 * not "allowed", it is INVISIBLE — it can never trip the wire.
 *
 * Each comment states what the bit ACTUALLY gates.  It used to state what the
 * bit was intended to gate, which was not the same thing: FATTR was documented
 * as "chmod, chown, fchmod, fchown" while pledge_category() never returned it
 * at all, so every one of those syscalls passed under every mask.  TTY, UNIX
 * and SOTFS were unreachable the same way, and WPATH only ever covered
 * open/openat-for-write, not the unlink/mkdir/rmdir its comment claimed.
 */

#define PLEDGE_STDIO   (1ULL << 0)   /* fd I/O, poll/select, signals, sleep, self-info */
#define PLEDGE_RPATH   (1ULL << 1)   /* read a path: open(O_RDONLY), stat, readlink, getdents, chdir, getxattr */
#define PLEDGE_WPATH   (1ULL << 2)   /* modify a path: open for write, unlink, mkdir, rmdir, rename, truncate, link, setxattr */
#define PLEDGE_INET    (1ULL << 3)   /* socket(AF_INET/AF_INET6) and the socket call surface */
#define PLEDGE_UNIX    (1ULL << 4)   /* socket(AF_UNIX) and socketpair · routed by family in pledge_check_args */
#define PLEDGE_PROC    (1ULL << 5)   /* fork, vfork, clone, wait, kill, setsid, setpgid (NO execve · see EXEC) */
/* OBSD-δ-3 · PLEDGE_EXEC now a distinct bit (was alias of PROC in δ-1). Spec §3
 * "daemons can fork but not exec" requires this separation. */
#define PLEDGE_EXEC    (1ULL << 6)   /* execve only · separate from PROC per spec §3 */
#define PLEDGE_FATTR   (1ULL << 7)   /* the chmod / chown / utimes family, all forms including *at */
#define PLEDGE_VMINFO  (1ULL << 8)   /* mmap, mprotect, munmap, mremap, brk, mlock */
/* OBSD-δ-1 · bits 9..11 from docs/obsd-delta-pledge-templates.md §3. */
#define PLEDGE_TTY     (1ULL << 9)   /* terminal ioctls · routed by request code in pledge_check_args */
#define PLEDGE_LUCAS   (1ULL << 10)  /* the LUCAS-private syscall range: pledge, unveil, shm_open, shm_unlink */
/* RESERVED · no syscall maps here.  The sotFS-θ curvature / install /
 * silenced-mount operations are orch IPC opcodes, not Linux syscalls, so
 * nothing reaches the dispatch gate under this bit.  Kept so existing mask
 * values stay stable; do NOT read its presence in a template as protection. */
#define PLEDGE_SOTFS   (1ULL << 11)
/* OBSD-δ-3 · SETID moved off bit 6 (which is now EXEC). Lives above the spec
 * class range; not listed in spec §3 table, so this bit position is an
 * implementation extension and can occupy any free slot. */
#define PLEDGE_SETID   (1ULL << 12)  /* setuid, setgid, and the setresuid / setreuid / setfsuid / setgroups family */
/* Kernel-surface operations no honeypot guest has a legitimate reason to make.
 * Every one of these was dispatched and UNcategorised, so the tripwire was
 * blind to exactly the calls an attacker escalates with. */
#define PLEDGE_PRIVOP  (1ULL << 13)  /* ptrace, mount, chroot, pivot_root, module load, bpf, keyctl, reboot, clock and hostname set */
#define PLEDGE_ALL     0xFFFFFFFFFFFFFFFFULL  /* unrestricted · default for all sotBoxes */

/* The mask a spawn REALLY runs with, given what the caller requested.
 *
 * src/orch/spawn.c treats a requested 0 as "unrestricted": it stores
 * PLEDGE_ALL in the enforcing copy (lucas_state_t.pledge).  procd's accounting
 * copy (proc_t.pledge_mask, which is what reaches the WAL) stored the literal
 * request, so the same spawn was recorded as pledge=0x0 — indistinguishable
 * from "no mask known" — while the gate was enforcing PLEDGE_ALL.  Two copies
 * of one fact, disagreeing, and the one an operator reads was the wrong one.
 *
 * Callers that hold the spawned lucas_state_t should pass st->pledge instead,
 * which is authoritative by construction.  This exists for the announce sites
 * that only have the request. */
static inline uint64_t pledge_effective(uint64_t requested)
{
    return requested ? requested : PLEDGE_ALL;
}
/* Common templates · legacy (kept for backward compat). */
#define PLEDGE_TEMPLATE_COMPUTE_ONLY   (PLEDGE_STDIO | PLEDGE_RPATH)
#define PLEDGE_TEMPLATE_FILE_RW        (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_WPATH | PLEDGE_FATTR)
#define PLEDGE_TEMPLATE_PIPELINE       (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_PROC | PLEDGE_VMINFO)
#define PLEDGE_TEMPLATE_NETCLIENT      (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_INET)

/* OBSD-δ-1 · named templates from spec §4 (Template profiles).
 * Operators reference these by symbol; the parser also accepts the
 * promise-string components individually. */
#define PLEDGE_T_TRUSTED_ROOT    PLEDGE_ALL
/* OBSD-δ-3 · T_SHELL gets explicit EXEC bit (spec §4 row 2: STDIO | RPATH |
 * WPATH | PROC | EXEC | TTY). Previously the EXEC bit was implicitly granted
 * via the PROC alias; now it must be OR'd in. */
#define PLEDGE_T_SHELL           (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_WPATH | PLEDGE_PROC | PLEDGE_EXEC | PLEDGE_TTY)
#define PLEDGE_T_DAEMON_NETWORK  (PLEDGE_STDIO | PLEDGE_INET  | PLEDGE_RPATH)
#define PLEDGE_T_CANARY_TARGET    (PLEDGE_STDIO | PLEDGE_RPATH)
#define PLEDGE_T_PYTHON_SANDBOX  (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_VMINFO)
#define PLEDGE_T_COMPUTE_ONLY    (PLEDGE_STDIO | PLEDGE_RPATH)
/* OBSD-δ-3 · T_PIPELINE_STAGE keeps PROC but does NOT add EXEC · spec §4
 * "may fork siblings but may not exec foreign code". The δ-1 alias made this
 * accidentally permit exec; now correctly enforced. */
#define PLEDGE_T_PIPELINE_STAGE  (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_PROC | PLEDGE_VMINFO)
#define PLEDGE_T_NET_CLIENT      (PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_INET | PLEDGE_VMINFO)

/* What an attacker-facing SSH honey session is actually pledged with.
 *
 * A DENY-LIST, and a deliberately small one, because of HOW the gate answers a
 * denial: src/lucas/dispatch.c returns synthetic success (0) instead of an
 * error, so a class denied by mistake does not fail cleanly — it makes open()
 * hand back fd 0, mmap() hand back NULL, exit_group() not exit, and the session
 * misbehaves in a way that looks nothing like a pledge problem.  A class is
 * denied here only when BOTH hold:
 *
 *   1. a real session measurably does not use it, and
 *   2. every handler in that class already returns 0 unconditionally, so the
 *      guest sees the identical value whether the call is denied or dispatched.
 *
 * Only SETID satisfies both today.  Measured over four live SSH sessions
 * (the [pledge-census] line at exit_group): the union was
 *   stdio rpath wpath proc exec vminfo tty
 * with no setid, and all nine credential handlers — setuid, setgid, setresuid,
 * setresgid, setreuid, setregid, setfsuid, setfsgid, setgroups — return 0
 * unconditionally.  So the denial is invisible to the attacker and buys a
 * logged, correlated, tier-escalating event on every credential change, which
 * today is entirely silent (eight of the nine do not even print).
 *
 * NOT denied, and why each stays granted:
 *
 *   PRIVOP  handlers_abi.c already captures these with the argument detail and
 *           a believable -EPERM, and raises ANOMALY_EV_PRIVOP_ATTEMPT.  The
 *           gate intercepts BEFORE the handler, so denying here would discard
 *           that and tell the attacker their rootkit loaded.  A downgrade.
 *   FATTR   chmod/chown return a real errno, not 0.  Denial WOULD change what
 *           the guest sees: a chmod on a missing file would "succeed".
 *   VMINFO  every measured session used it, and the Debian persona's bash is a
 *           glibc PIE whose ld-linux mmaps before main() even runs.
 *   INET    an attacker running curl or apk needs it, and a denied socket()
 *           returns 0, which is fd 0 — stdin.
 *   LUCAS   shm_open returns an fd, so denial hands out fd 0.  Also unmeasured
 *           on the Debian persona; it stays granted until it is measured.
 *
 * Widening the deny-list is an evidence question, not a taste question: run a
 * session, read the census, and check the two conditions above. */
#define PLEDGE_T_HONEY_SESSION   (PLEDGE_ALL & ~PLEDGE_SETID)

typedef uint64_t pledge_mask_t;
/* Return the pledge category bit for a Linux syscall number.
 *
 * Returns 0 only for a syscall this table does not know.  That is NOT a
 * permissive default in disguise: an uncategorised syscall is invisible to the
 * gate and can never trip the wire, so src/test/pledge_host asserts the set is
 * empty for everything src/lucas/dispatch.c actually handles.  It used to hold
 * 155 of the 210 dispatched syscalls, including ptrace, mount, chroot, module
 * loading and the whole setresuid family. */
uint64_t pledge_category(uint64_t sysno);

/* OBSD-δ-1 · parse an OpenBSD-style promise string (e.g. "stdio rpath inet"
 * or "stdio,rpath,inet") into a pledge mask. Whitespace, commas, and
 * separating tabs are all accepted as delimiters. Unknown tokens are
 * ignored (forward-compat with future class additions). Returns 0 on an
 * empty input. */
pledge_mask_t pledge_parse(const char *promise_str);

/* OBSD-δ-1 · return the canonical lower-case class name for a single
 * pledge bit (e.g. PLEDGE_STDIO → "stdio"). Returns "?" if the bit is
 * unknown or not a single-bit mask. The returned pointer is static and
 * does not need to be freed. */
const char *pledge_class_name(pledge_mask_t single_bit);

/* Render a mask as space-separated promise names into buf, e.g.
 * "stdio rpath vminfo".  An empty mask renders as "(none)".  Returns buf. */
const char *pledge_mask_str(pledge_mask_t m, char *buf, size_t bufsz);

/* OBSD-δ-2 · argument-aware category lookup. For most syscalls this just
 * returns pledge_category(sysno). For open/openat (and creat, when added)
 * it inspects O_ACCMODE in the flags arg and returns PLEDGE_RPATH for
 * O_RDONLY and PLEDGE_WPATH for O_WRONLY/O_RDWR, closing the WPATH gap
 * flagged by maintainer M1 follow-up.
 *
 *   args[0..5] map to the syscall arguments a0..a5. For openat, flags is
 *   args[2] (int openat(dirfd, path, flags, mode)). For open it is args[1]
 *   (int open(path, flags, mode)). */
pledge_mask_t pledge_check_args(uint64_t sysno, const uint64_t args[6]);

/* SPAWN-PLEDGE-CLI · resolve a textual pledge template name (e.g.
 * "T_PYTHON_SANDBOX" or "none") into the corresponding bitmask.
 *
 * Behavior:
 *   - NULL or "none" (case-sensitive) → PLEDGE_ALL, *ok = 1.
 *   - Known T_* template name        → template bitmask, *ok = 1.
 *   - Unknown name                   → PLEDGE_ALL, *ok = 0.
 *
 * Callers use the *ok out-param to distinguish unknown from "none".
 * Pass ok=NULL if the caller does not care (unknown will still return
 * PLEDGE_ALL · safest default for unrestricted execution). */
uint64_t lucas_pledge_template_from_name(const char *name, int *ok);

#endif /* LUCAS_PLEDGE_H */
