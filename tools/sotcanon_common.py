"""sotcanon v0 · canonical syscall trace shared by sotOs/lucAs and sotLinux.

The canonical record is DERIVED offline from each side's native trace; the
96-byte sotguard_event_t and its FNV chain are never touched.  See
docs/sotcanon.md for the contract.

Stdlib only.  Both producers (sotcanon_from_serial.py, sotcanon_from_strace.py)
feed raw syscalls into Canonicalizer, which applies the normalisations that make
two runs comparable: logical tids, logical fds, pointer classes, errno split.
"""
import json

SOTCANON_VERSION = 0
SOTOS_PATH_MAX = 63          # sotguard_event_t.detail.fs.path[64] minus NUL
AT_FDCWD = -100

# Argument classes:
#   fd    file descriptor (logical-remapped; AT_FDCWD kept symbolic)
#   path  user string, dereferenced (None = producer could not see it)
#   int   compared verbatim (flags, modes, lengths, counts, signals)
#   ptr   never compared by value: "null" | "ptr"
#   pid   logical-remapped like tids
# Return classes: int | fd | ptr | pid | none
# fmt: name, [arg classes], ret class
SYSCALLS = {
    0: ("read", ["fd", "ptr", "int"], "int"),
    1: ("write", ["fd", "ptr", "int"], "int"),
    2: ("open", ["path", "int", "int"], "fd"),
    3: ("close", ["fd"], "int"),
    4: ("stat", ["path", "ptr"], "int"),
    5: ("fstat", ["fd", "ptr"], "int"),
    6: ("lstat", ["path", "ptr"], "int"),
    7: ("poll", ["ptr", "int", "int"], "int"),
    8: ("lseek", ["fd", "int", "int"], "int"),
    9: ("mmap", ["ptr", "int", "int", "int", "fd", "int"], "ptr"),
    10: ("mprotect", ["ptr", "int", "int"], "int"),
    11: ("munmap", ["ptr", "int"], "int"),
    12: ("brk", ["ptr"], "ptr"),
    13: ("rt_sigaction", ["int", "ptr", "ptr", "int"], "int"),
    14: ("rt_sigprocmask", ["int", "ptr", "ptr", "int"], "int"),
    15: ("rt_sigreturn", [], "int"),
    16: ("ioctl", ["fd", "int", "ptr"], "int"),
    17: ("pread64", ["fd", "ptr", "int", "int"], "int"),
    19: ("readv", ["fd", "ptr", "int"], "int"),
    20: ("writev", ["fd", "ptr", "int"], "int"),
    21: ("access", ["path", "int"], "int"),
    22: ("pipe", ["ptr"], "int"),
    32: ("dup", ["fd"], "fd"),
    33: ("dup2", ["fd", "fd"], "fd"),
    39: ("getpid", [], "pid"),
    41: ("socket", ["int", "int", "int"], "fd"),
    42: ("connect", ["fd", "ptr", "int"], "int"),
    43: ("accept", ["fd", "ptr", "ptr"], "fd"),
    56: ("clone", ["int", "ptr", "ptr", "ptr", "int"], "pid"),
    57: ("fork", [], "pid"),
    58: ("vfork", [], "pid"),
    59: ("execve", ["path", "ptr", "ptr"], "int"),
    60: ("exit", ["int"], "none"),
    61: ("wait4", ["pid", "ptr", "int", "ptr"], "pid"),
    62: ("kill", ["pid", "int"], "int"),
    63: ("uname", ["ptr"], "int"),
    72: ("fcntl", ["fd", "int", "int"], "int"),
    78: ("getdents", ["fd", "ptr", "int"], "int"),
    79: ("getcwd", ["ptr", "int"], "int"),
    80: ("chdir", ["path"], "int"),
    89: ("readlink", ["path", "ptr", "int"], "int"),
    96: ("gettimeofday", ["ptr", "ptr"], "int"),
    102: ("getuid", [], "int"),
    104: ("getgid", [], "int"),
    107: ("geteuid", [], "int"),
    108: ("getegid", [], "int"),
    110: ("getppid", [], "pid"),
    137: ("statfs", ["path", "ptr"], "int"),
    158: ("arch_prctl", ["int", "ptr"], "int"),
    186: ("gettid", [], "pid"),
    202: ("futex", ["ptr", "int", "int", "ptr", "ptr", "int"], "int"),
    221: ("fadvise64", ["fd", "int", "int", "int"], "int"),
    217: ("getdents64", ["fd", "ptr", "int"], "int"),
    218: ("set_tid_address", ["ptr"], "pid"),
    228: ("clock_gettime", ["int", "ptr"], "int"),
    231: ("exit_group", ["int"], "none"),
    257: ("openat", ["fd", "path", "int", "int"], "fd"),
    262: ("newfstatat", ["fd", "path", "ptr", "int"], "int"),
    273: ("set_robust_list", ["ptr", "int"], "int"),
    293: ("pipe2", ["ptr", "int"], "int"),
    302: ("prlimit64", ["pid", "int", "ptr", "ptr"], "int"),
    318: ("getrandom", ["ptr", "int", "int"], "int"),
    326: ("copy_file_range", ["fd", "ptr", "fd", "ptr", "int", "int"], "int"),
    332: ("statx", ["fd", "path", "int", "int", "ptr"], "int"),
    334: ("rseq", ["ptr", "int", "int", "int"], "int"),
    435: ("clone3", ["ptr", "int"], "pid"),
    439: ("faccessat2", ["fd", "path", "int", "int"], "int"),
    23: ("select", ["int", "ptr", "ptr", "ptr", "ptr"], "int"),
    35: ("nanosleep", ["ptr", "ptr"], "int"),
    37: ("alarm", ["int"], "int"),
    38: ("setitimer", ["int", "ptr", "ptr"], "int"),
    44: ("sendto", ["fd", "ptr", "int", "int", "ptr", "int"], "int"),
    45: ("recvfrom", ["fd", "ptr", "int", "int", "ptr", "ptr"], "int"),
    49: ("bind", ["fd", "ptr", "int"], "int"),
    50: ("listen", ["fd", "int"], "int"),
    51: ("getsockname", ["fd", "ptr", "ptr"], "int"),
    52: ("getpeername", ["fd", "ptr", "ptr"], "int"),
    54: ("setsockopt", ["fd", "int", "int", "ptr", "int"], "int"),
    55: ("getsockopt", ["fd", "int", "int", "ptr", "ptr"], "int"),
    74: ("fsync", ["fd"], "int"),
    77: ("ftruncate", ["fd", "int"], "int"),
    82: ("rename", ["path", "ptr"], "int"),
    83: ("mkdir", ["path", "int"], "int"),
    87: ("unlink", ["path"], "int"),
    90: ("chmod", ["path", "int"], "int"),
    95: ("umask", ["int"], "int"),
    97: ("getrlimit", ["int", "ptr"], "int"),
    99: ("sysinfo", ["ptr"], "int"),
    105: ("setuid", ["int"], "int"),
    106: ("setgid", ["int"], "int"),
    109: ("setpgid", ["pid", "pid"], "int"),
    111: ("getpgrp", [], "pid"),
    112: ("setsid", [], "pid"),
    121: ("getpgid", ["pid"], "pid"),
    200: ("tkill", ["pid", "int"], "int"),
    230: ("clock_nanosleep", ["int", "int", "ptr", "ptr"], "int"),
    232: ("epoll_wait", ["fd", "ptr", "int", "int"], "int"),
    233: ("epoll_ctl", ["fd", "int", "fd", "ptr"], "int"),
    234: ("tgkill", ["pid", "pid", "int"], "int"),
    258: ("mkdirat", ["fd", "path", "int"], "int"),
    263: ("unlinkat", ["fd", "path", "int"], "int"),
    267: ("readlinkat", ["fd", "path", "ptr", "int"], "int"),
    270: ("pselect6", ["int", "ptr", "ptr", "ptr", "ptr", "ptr"], "int"),
    271: ("ppoll", ["ptr", "int", "ptr", "ptr", "int"], "int"),
    280: ("utimensat", ["fd", "path", "ptr", "int"], "int"),
    281: ("epoll_pwait", ["fd", "ptr", "int", "int", "ptr", "int"], "int"),
    288: ("accept4", ["fd", "ptr", "ptr", "int"], "fd"),
    290: ("eventfd2", ["int", "int"], "fd"),
    291: ("epoll_create1", ["int"], "fd"),
    316: ("renameat2", ["fd", "path", "fd", "ptr", "int"], "int"),
}
NAME_TO_NR = {v[0]: k for k, v in SYSCALLS.items()}
# strace sometimes prints aliases
NAME_TO_NR.update({"fstatat64": 262, "pread": 17, "stat64": 4})

# Linux x86_64 errno numbers.  Hardcoded on purpose: Python's errno module
# follows the HOST platform, and these tools may run on Windows.
ERRNO = {
    1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 6: "ENXIO",
    7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 10: "ECHILD", 11: "EAGAIN",
    12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST",
    18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL",
    23: "ENFILE", 24: "EMFILE", 25: "ENOTTY", 26: "ETXTBSY", 27: "EFBIG",
    28: "ENOSPC", 29: "ESPIPE", 30: "EROFS", 31: "EMLINK", 32: "EPIPE",
    34: "ERANGE", 36: "ENAMETOOLONG", 38: "ENOSYS", 39: "ENOTEMPTY",
    40: "ELOOP", 61: "ENODATA", 75: "EOVERFLOW", 88: "ENOTSOCK",
    95: "EOPNOTSUPP", 97: "EAFNOSUPPORT", 98: "EADDRINUSE",
    99: "EADDRNOTAVAIL", 101: "ENETUNREACH", 104: "ECONNRESET",
    110: "ETIMEDOUT", 111: "ECONNREFUSED", 115: "EINPROGRESS",
}
ERRNO_BY_NAME = {v: k for k, v in ERRNO.items()}
ERRNO_BY_NAME["EWOULDBLOCK"] = 11


def to_signed64(v):
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def fd_signed(v):
    """fds travel as int; a 32-bit -100 widened unsigned must still read AT_FDCWD."""
    v = to_signed64(v)
    if v & 0xFFFFFFFF == 0xFFFFFF9C:
        return AT_FDCWD
    return v


class Canonicalizer:
    """Turns raw (tid, sysno, args, ret) tuples into canonical records.

    ltid: logical thread id by first appearance (a pid seen first as a fork/clone
    return value gets its id there, so both sides number the tree identically
    as long as they create it in the same order).
    fd:   per-ltid table; a new fd returned by an fd-class syscall gets the next
    logical slot "f<n>".  fds never seen being created (inherited 0/1/2, or
    whatever the loader left open) become "u<raw>" so they still compare.
    """

    def __init__(self, src, run):
        self.src, self.run = src, run
        self.ltid_of = {}
        self.fdmap = {}      # ltid -> {raw_fd: logical}
        self.fdnext = {}     # ltid -> int
        self.lseq = 0

    def ltid(self, raw):
        if raw not in self.ltid_of:
            self.ltid_of[raw] = len(self.ltid_of)
        return self.ltid_of[raw]

    def _fd_in(self, lt, raw):
        raw = fd_signed(raw)
        if raw == AT_FDCWD:
            return "AT_FDCWD"
        return self.fdmap.setdefault(lt, {}).get(raw, "u%d" % raw)

    def _fd_new(self, lt, raw):
        n = self.fdnext.get(lt, 0)
        self.fdnext[lt] = n + 1
        name = "f%d" % n
        self.fdmap.setdefault(lt, {})[raw] = name
        return name

    def _fd_close(self, lt, raw):
        self.fdmap.get(lt, {}).pop(fd_signed(raw), None)

    def record(self, raw_tid, sysno, args, ret, dt=None, dtu=None, paths=None,
               name_hint=None, err_hint=None):
        """args: list of ints (raw) or str (already-dereferenced path) or None.
        ret: int (raw kernel-style, -errno on error) or None (no return: exit).
        paths: optional {arg_index: str} supplied separately (sotOs FS events).
        """
        lt = self.ltid(raw_tid)
        name, classes, rclass = SYSCALLS.get(
            sysno, (name_hint or "sys_%d" % sysno, [], "int"))
        out = []
        for i, cls in enumerate(classes):
            a = args[i] if i < len(args) else None
            if cls == "path":
                p = (paths or {}).get(i, a if isinstance(a, str) else None)
                out.append(p)                      # None = unseen
            elif isinstance(a, str):
                # a decoded string outside a path slot is buffer content
                # (write/read data): only its pointer-ness compares
                out.append("ptr" if cls == "ptr" else None)
            elif a is None:
                out.append(None)
            elif cls == "fd":
                out.append(self._fd_in(lt, a))
            elif cls == "ptr":
                out.append("null" if a == 0 else "ptr")
            elif cls == "pid":
                s = to_signed64(a)
                out.append(s if s <= 0 else "t%d" % self.ltid(s))
            else:
                out.append(to_signed64(a))

        if name in ("open", "openat"):
            fi = 1 if name == "open" else 2
            fl = out[fi] if isinstance(out[fi], int) else 0
            if not fl & (0o100 | 0o20000000):       # O_CREAT | O_TMPFILE
                out[fi + 1] = "-"                   # mode is garbage: N/A

        err, rv = None, None
        if rclass == "none":
            ret = None          # exit/exit_group never return; sotOs logs ret=0
        if ret is not None:
            r = to_signed64(ret)
            if -4095 <= r < 0:                      # raw kernel ABI: -errno
                err, rv = ERRNO.get(-r, "E%d" % -r), -1
            elif rclass == "fd":
                rv = self._fd_new(lt, r)
            elif rclass == "ptr":
                rv = "null" if r == 0 else "ptr"
            elif rclass == "pid":
                rv = r if r <= 0 else "t%d" % self.ltid(r)
            else:
                rv = r
        if err_hint is not None:                    # errno name the table lacks
            err, rv = err_hint, -1
        if name == "close" and err is None and args:
            self._fd_close(lt, args[0])

        rec = {"v": SOTCANON_VERSION, "src": self.src, "run": self.run,
               "lseq": self.lseq, "ltid": lt, "sysno": sysno, "name": name,
               "args": out, "ret": rv, "err": err}
        if dt is not None:
            rec["dt"], rec["dtu"] = dt, dtu
        self.lseq += 1
        return rec


def dump(records, fh):
    for r in records:
        fh.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]
