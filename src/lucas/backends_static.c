/*
 * sotOs · LUCAS L2 · static VFS backend.
 *
 * Hardcoded content for /etc/passwd, /etc/hostname, /etc/os-release,
 * /etc/group, /proc/version, etc.
 *
 * L5: profile system.  g_profile selects between Alpine 3.18 (default)
 * and Ubuntu 22.04 identity.  vfs_set_profile() switches the active
 * entries table globally.  Per-sotBox profiles would require threading
 * the profile pointer through every backend op (deferred to L5-T2+).
 */

#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sottrace/trace.h>

/* === Static entries (path, content, size, mode, dirent_type). === */
typedef struct {
    const char *path;
    const char *content;
    size_t      size;
    uint32_t    mode;
    uint8_t     dirent_type;
} static_entry_t;

static const char etc_passwd[] =
    "root:x:0:0:root:/root:/bin/ash\n"
    "lucas:x:1000:1000:Linux user:/home/lucas:/bin/ash\n";

static const char etc_hostname[] = "alpine-host\n";

static const char etc_group[] =
    "root:x:0:\n"
    "wheel:x:10:root\n"
    "users:x:100:lucas\n";

static const char etc_os_release[] =
    "NAME=\"Alpine Linux\"\n"
    "ID=alpine\n"
    "VERSION_ID=3.18.4\n"
    "PRETTY_NAME=\"Alpine Linux v3.18\"\n"
    "HOME_URL=\"https://alpinelinux.org/\"\n"
    "BUG_REPORT_URL=\"https://gitlab.alpinelinux.org/alpine/aports/issues\"\n";

static const char etc_resolv_conf[] =
    "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";

static const char proc_version[] =
    "Linux version 6.1.0 (root@build) (gcc) "
    "#1 SMP PREEMPT_DYNAMIC Wed May 21 2026\n";

static const char proc_cpuinfo[] =
    "processor\t: 0\n"
    "vendor_id\t: GenuineIntel\n"
    "model name\t: Intel(R) Xeon(R) CPU E5-2680 v3 @ 2.50GHz\n"
    "cpu family\t: 6\n"
    "cpu MHz\t\t: 2500.000\n"
    "cache size\t: 30720 KB\n"
    "siblings\t: 1\n"
    "cpu cores\t: 1\n"
    "\n";

static const char proc_meminfo[] =
    "MemTotal:        2097152 kB\n"
    "MemFree:         1572864 kB\n"
    "MemAvailable:    1572864 kB\n"
    "Buffers:               0 kB\n"
    "Cached:                0 kB\n";

static const char etc_alpine_release[] = "3.18.4\n";
static const char etc_shells[]         = "/bin/sh\n/bin/ash\n";

/* PR 10 · shell-hook rc files.  Source of [BASHRC-MARKER] when lucas's
 * execve handler rewrites argv to `sh -c 'source /etc/bashrc; ... exec sh'`.
 * Operator-visible serial line: the embedded echo runs as the wrapped
 * shell starts up.  Content is intentionally minimal · the marker is
 * the operator-grep-able token; the surrounding banner gives a human
 * a one-line "yes this fired" indicator.
 *
 * Used by all three profiles (alpine + ubuntu + honey) because the
 * shellhook whitelist is the same in every tier · only the underlying
 * rc-file content differs across profiles (alpine + ubuntu share the
 * canonical marker; honey re-uses it so a Tier-2 sotbox sees the same
 * shell experience after auto-promotion). */
static const char etc_bashrc[] =
    "# /etc/bashrc · sotOs static profile · sourced by lucas shellhook\n"
    "echo '[BASHRC-MARKER] /etc/bashrc sourced by shellhook'\n";
static const char root_bashrc[] =
    "# /root/.bashrc · sotOs static profile · sourced by lucas shellhook\n"
    "echo '[BASHRC-MARKER] /root/.bashrc sourced by shellhook'\n";

#define ENTRY(path_, content_, mode_, type_) \
    { (path_), (content_), sizeof(content_) - 1, (mode_), (type_) }

/* L3b-T6: stub content for busybox applet symlinks in /bin.
 * These appear as regular files (mode 0755 executable) so that access()
 * and stat() succeed.  The actual binary is loaded from CPIO by execve.c
 * (resolve_path maps them all to busybox-static.bin). */
static const char bin_busybox_stub[] = "";

/* MS-M5 scaffold · placeholders for dynamic linker files.  Empty until real
 * musl shared libraries are built/extracted into the CPIO in a follow-up batch. */
static const char ld_musl_placeholder[] = "";

/* =========================================================================
 * Alpine entries (L2 default · renamed from entries[] for L5).
 * ========================================================================= */
static const static_entry_t alpine_entries[] = {
    /* Directories first · listed for getdents on their parents. */
    ENTRY("/etc",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/proc",               "",                 LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/bin",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/sbin",               "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr/bin",            "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home",               "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home/lucas",         "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    /* MS-M5 scaffold · /lib for dynamic loader (zero-byte placeholders ·
     * real musl shared libraries arrive in a follow-up batch). */
    ENTRY("/lib",                              "",                    LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/lib/ld-musl-x86_64.so.1",          ld_musl_placeholder,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/lib/libc.so",                      ld_musl_placeholder,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/lib/libc.so.6",                    ld_musl_placeholder,   LX_S_IFREG | 0755, LX_DT_REG),
    /* L11-γ scaffold · /install + /install/lib dir entries so stat() succeeds
     * along the path before resolution reaches the python_stdlib mount. */
    ENTRY("/install",                          "",                    LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/install/lib",                      "",                    LX_S_IFDIR | 0755, LX_DT_DIR),
    /* /bin busybox applets (stub · execve maps them to busybox-static.bin). */
    ENTRY("/bin/busybox",        bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sh",             bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ash",            bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ls",             bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/grep",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/cat",            bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/echo",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/printf",         bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/test",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/true",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/false",          bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    /* M2 · 'doom' launcher · busybox PATH-search finds this stub + execve's it;
     * LUCAS intercepts the exec (basename "doom") → orch spawns the real Doom. */
    ENTRY("/bin/doom",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/games/doom",     bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/busybox",    bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/ls",         bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/grep",       bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    /* DECEPTION · python launcher · busybox PATH-search finds these stubs +
     * execve's them → LUCAS intercept (basename python/python3) spawns real
     * CPython into a fresh heavy arena (see orch_spawn_python_pool). */
    ENTRY("/usr/bin/python3",    bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/python3.12", bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/python",     bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/python3",        bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/python",         bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    /* Files. */
    ENTRY("/etc/passwd",         etc_passwd,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/group",          etc_group,          LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/hostname",       etc_hostname,       LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/os-release",     etc_os_release,     LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/alpine-release", etc_alpine_release, LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/resolv.conf",    etc_resolv_conf,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shells",         etc_shells,         LX_S_IFREG | 0644, LX_DT_REG),
    /* PR 10 · shell-hook rc files · sourced by lucas's execve wrapper. */
    ENTRY("/root",               "",                 LX_S_IFDIR | 0700, LX_DT_DIR),
    ENTRY("/etc/bashrc",         etc_bashrc,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/root/.bashrc",       root_bashrc,        LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/proc/version",       proc_version,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/cpuinfo",       proc_cpuinfo,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/meminfo",       proc_meminfo,       LX_S_IFREG | 0444, LX_DT_REG),
};
#define ALPINE_ENTRIES_COUNT (sizeof(alpine_entries) / sizeof(alpine_entries[0]))

/* =========================================================================
 * Ubuntu 22.04.3 LTS content strings.
 * ========================================================================= */
static const char ubuntu_passwd[] =
    "root:x:0:0:root:/root:/bin/bash\n"
    "lucas:x:1000:1000:Lucas,,,:/home/lucas:/bin/bash\n";

static const char ubuntu_hostname[] = "ubuntu-host\n";

static const char ubuntu_group[] =
    "root:x:0:\n"
    "sudo:x:27:lucas\n"
    "users:x:100:lucas\n";

static const char ubuntu_os_release[] =
    "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\n"
    "NAME=\"Ubuntu\"\n"
    "VERSION_ID=\"22.04\"\n"
    "VERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\n"
    "VERSION_CODENAME=jammy\n"
    "ID=ubuntu\n"
    "ID_LIKE=debian\n"
    "HOME_URL=\"https://www.ubuntu.com/\"\n"
    "SUPPORT_URL=\"https://help.ubuntu.com/\"\n"
    "BUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\n";

static const char ubuntu_resolv_conf[] =
    "# Ubuntu /etc/resolv.conf · managed by systemd-resolved\n"
    "nameserver 127.0.0.53\n"
    "options edns0 trust-ad\n"
    "search .\n";

static const char ubuntu_shells[] =
    "# /etc/shells: valid login shells\n"
    "/bin/sh\n/bin/bash\n/bin/rbash\n/bin/dash\n";

static const char ubuntu_lsb_release[] =
    "DISTRIB_ID=Ubuntu\n"
    "DISTRIB_RELEASE=22.04\n"
    "DISTRIB_CODENAME=jammy\n"
    "DISTRIB_DESCRIPTION=\"Ubuntu 22.04.3 LTS\"\n";

/* Ubuntu /proc strings · L0.1 coherence: 22.04.3 ↔ 5.15.0-72-generic, matching
 * uname (handlers_proc.c) which reports the SAME kernel for every profile. */
static const char ubuntu_proc_version[] =
    "Linux version 5.15.0-72-generic (buildd@lcy02-amd64-021) "
    "(gcc (Ubuntu 11.3.0-1ubuntu1~22.04) 11.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) "
    "#79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023\n";

static const char ubuntu_proc_cpuinfo[] =
    "processor\t: 0\n"
    "vendor_id\t: GenuineIntel\n"
    "model name\t: Intel Xeon\n"
    "cpu cores\t: 1\n"
    "\n";

static const char ubuntu_proc_meminfo[] =
    "MemTotal:        2097152 kB\n"
    "MemFree:         1572864 kB\n";

/* =========================================================================
 * Ubuntu entries table (L5 · LUCAS_PROFILE_UBUNTU).
 * ========================================================================= */
static const static_entry_t ubuntu_entries[] = {
    ENTRY("/etc",                "",                   LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/proc",               "",                   LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/bin",                "",                   LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/sbin",               "",                   LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home",               "",                   LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home/lucas",         "",                   LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/etc/passwd",         ubuntu_passwd,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/group",          ubuntu_group,          LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/hostname",       ubuntu_hostname,       LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/os-release",     ubuntu_os_release,     LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/lsb-release",    ubuntu_lsb_release,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/resolv.conf",    ubuntu_resolv_conf,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shells",         ubuntu_shells,         LX_S_IFREG | 0644, LX_DT_REG),
    /* PR 10 · shell-hook rc files · sourced by lucas's execve wrapper. */
    ENTRY("/root",               "",                    LX_S_IFDIR | 0700, LX_DT_DIR),
    ENTRY("/etc/bashrc",         etc_bashrc,            LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/root/.bashrc",       root_bashrc,           LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/proc/version",       ubuntu_proc_version,   LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/cpuinfo",       ubuntu_proc_cpuinfo,   LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/meminfo",       ubuntu_proc_meminfo,   LX_S_IFREG | 0444, LX_DT_REG),
};
#define UBUNTU_ENTRIES_COUNT (sizeof(ubuntu_entries) / sizeof(ubuntu_entries[0]))

/* =========================================================================
 * L7 · Tier 2 Mirror Phantom honey content.
 *
 * The fake content displayed to a sotBox that has been atomically
 * cap-swapped to the shadow STO server.  Designed to attract
 * malware: looks like a default admin account on an exposed box,
 * with a backup user named 'backer' (who has a weak shell config).
 * In a real engagement the sentinel would tail every read of
 * /etc/shadow or /etc/passwd from Tier 2 sotBoxes and signal SOC.
 * ========================================================================= */
static const char honey_passwd[] =
    "root:x:0:0:root:/root:/bin/bash\n"
    "admin:x:1000:1000:Administrator,,,:/home/admin:/bin/bash\n"
    "backer:x:1001:1001:Backup Service,,,:/var/backups:/bin/bash\n"
    "ops:x:1002:1002:OpsEng,,,:/home/ops:/bin/bash\n";

/* Fake /etc/shadow with honey hashes (these are not real passwords;
 * they're sentinel markers · any attempt to crack them is itself an
 * indicator of compromise the operator can act on). */
static const char honey_shadow[] =
    "root:$6$honeyroot$0987654321abcdef::0:99999:7:::\n"
    "admin:$6$honeyadmin$1234567890fedcba::0:99999:7:::\n"
    "backer:$6$honeybacker$abcdef0987654321::0:99999:7:::\n"
    "ops:$6$honeyops$fedcba0987654321::0:99999:7:::\n";

static const char honey_hostname[] = "prod-db-01\n";

/* L0.1/L0.2 · persona coherence: the honey os-release MUST agree with the kernel
 * the rest of the persona reports.  /proc/version + /proc/sys/kernel/osrelease +
 * uname all say 5.15.0-72-generic, which is the GA kernel of Ubuntu 22.04 (Jammy) —
 * NOT 20.04 (Focal ships 5.4).  The earlier "20.04.6 LTS" string was the tell an
 * attacker catches by cross-referencing os-release VERSION_ID against `uname -r`.
 * Unified to Ubuntu 22.04.3 LTS (Jammy Jellyfish) ↔ 5.15.0-72-generic. */
static const char honey_os_release[] =
    "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\n"
    "NAME=\"Ubuntu\"\n"
    "VERSION_ID=\"22.04\"\n"
    "VERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\n"
    "VERSION_CODENAME=jammy\n"
    "ID=ubuntu\n"
    "ID_LIKE=debian\n"
    "HOME_URL=\"https://www.ubuntu.com/\"\n"
    "SUPPORT_URL=\"https://help.ubuntu.com/\"\n"
    "BUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\n"
    "UBUNTU_CODENAME=jammy\n";

/* /etc/lsb-release · always present on Ubuntu; must agree with os-release. */
static const char honey_lsb_release[] =
    "DISTRIB_ID=Ubuntu\n"
    "DISTRIB_RELEASE=22.04\n"
    "DISTRIB_CODENAME=jammy\n"
    "DISTRIB_DESCRIPTION=\"Ubuntu 22.04.3 LTS\"\n";

static const char honey_resolv_conf[] =
    "nameserver 10.0.0.1\n"      /* lie · suggests internal network */
    "nameserver 10.0.0.2\n"
    "search corp.internal\n";

static const char honey_shells[] = "/bin/sh\n/bin/bash\n/bin/dash\n";

/* Fidelity · recon-surface honey files an attacker reaches via ls/cat.  All
 * FAKE canaries (the credentials/hosts are tripwires, not real secrets). */
static const char honey_bash_history[] =
    "ls -la\n"
    "cat /etc/passwd\n"
    "mysql -u root -p'Pr0dDB!2023' prod_customers\n"
    "ssh deploy@10.0.4.12\n"
    "aws s3 cp backup.tar.gz s3://acme-prod-backups/\n"
    "sudo systemctl restart payments-api\n"
    "curl -H \"Authorization: Bearer eyJ0eXAiOi...\" https://api.internal/v1/keys\n"
    "history -c\n";
static const char honey_authlog[] =
    "May 28 02:14:07 prod-db-01 sshd[2291]: Accepted password for admin from 10.0.4.12 port 51234 ssh2\n"
    "May 28 02:31:55 prod-db-01 sudo:    admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash\n"
    "May 28 03:02:11 prod-db-01 sshd[2410]: Failed password for root from 185.142.236.34 port 40221 ssh2\n";
static const char honey_proc_mounts[] =
    "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\n"
    "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n";
static const char honey_proc_loadavg[] = "0.08 0.03 0.01 1/214 2531\n";
static const char honey_proc_uptime[]  = "184726.43 1438209.11\n";
static const char honey_proc_nettcp[]  =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 14523 1\n";

/* /proc entries · same generic Linux as the other profiles. */
static const static_entry_t honey_entries[] = {
    ENTRY("/",                   "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/etc",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/proc",               "",                  LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/proc/net",           "",                  LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/bin",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr/bin",            "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/sbin",               "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/lib",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/tmp",                "",                  LX_S_IFDIR | 01777, LX_DT_DIR),
    ENTRY("/home",               "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home/admin",         "",                  LX_S_IFDIR | 0750, LX_DT_DIR),
    ENTRY("/home/admin/.ssh",    "",                  LX_S_IFDIR | 0700, LX_DT_DIR),
    ENTRY("/var",                "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/var/backups",        "",                  LX_S_IFDIR | 0750, LX_DT_DIR),
    ENTRY("/var/log",            "",                  LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/etc/passwd",         honey_passwd,        LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shadow",         honey_shadow,        LX_S_IFREG | 0640, LX_DT_REG),
    ENTRY("/etc/hostname",       honey_hostname,      LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/os-release",     honey_os_release,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/lsb-release",    honey_lsb_release,   LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/resolv.conf",    honey_resolv_conf,   LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shells",         honey_shells,        LX_S_IFREG | 0644, LX_DT_REG),
    /* PR 10 · shell-hook rc files · same canonical marker as alpine + ubuntu
     * so a Tier-2 promotion does not silently disable the hook evidence. */
    ENTRY("/root",               "",                  LX_S_IFDIR | 0700, LX_DT_DIR),
    ENTRY("/etc/bashrc",         etc_bashrc,          LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/root/.bashrc",       root_bashrc,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/root/.bash_history", honey_bash_history,  LX_S_IFREG | 0600, LX_DT_REG),
    ENTRY("/var/log/auth.log",   honey_authlog,       LX_S_IFREG | 0640, LX_DT_REG),
    /* L0.1 · persona coherence: version string MUST agree with uname (handlers_proc.c
     * release=5.15.0-72-generic, version="#79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023")
     * and /proc/sys/kernel/{osrelease,version} (backends_proc.c). */
    ENTRY("/proc/version",       "Linux version 5.15.0-72-generic (buildd@lcy02-amd64-021) (gcc (Ubuntu 11.3.0-1ubuntu1~22.04) 11.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023\n", LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/cpuinfo",       "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel Xeon Gold 6248\n\n", LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/meminfo",       "MemTotal:       16777216 kB\nMemFree:        14680064 kB\n", LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/mounts",        honey_proc_mounts,   LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/loadavg",       honey_proc_loadavg,  LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/uptime",        honey_proc_uptime,   LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/net/tcp",       honey_proc_nettcp,   LX_S_IFREG | 0444, LX_DT_REG),
    /* sotFS-ε: reads at Tier 2 unaffected · busybox applet stubs must be
     * present so that shell commands (cat, echo, sh) can be found.
     * Executable resolution routes to busybox-static.bin via execve.c.
     * Fidelity · the common recon set (id/uname/ps/...) so a bare applet name
     * resolves via PATH (busybox is multi-call → needs /bin/<applet>). */
    ENTRY("/bin/busybox",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sh",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ash",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/cat",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/echo",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ls",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/grep",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/id",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    /* M2 · 'doom' launcher (Tier-2 honey shell uses THIS table) · busybox PATH-
     * finds it + execs it → LUCAS intercept (basename "doom") spawns the real Doom. */
    ENTRY("/bin/doom",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    /* DECEPTION · python launcher (LUCAS intercept → real CPython heavy box). */
    ENTRY("/usr/bin/python3",    bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/python3.12", bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/python",     bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/python3",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/python",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/uname",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/whoami",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/hostname",       bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/w",              bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/env",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/date",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/head",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/tail",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/wc",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/find",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/du",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/df",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/free",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/mount",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ps",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/netstat",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/mkdir",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/touch",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/printf",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/test",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/true",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/false",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sleep",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    /* Linux-ABI deception · the file-mutation + common util applets an attacker
     * expects to exist (chmod/ln/mv/rm/...).  Their busybox execs hit the Tier-1
     * syscall handlers (mkdir/rename/chmod/symlink/...) instead of "not found". */
    ENTRY("/bin/chmod",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/chown",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/chgrp",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ln",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/mv",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/cp",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/rm",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/rmdir",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/stat",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/truncate",       bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sed",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/awk",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sort",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/cut",            bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/tr",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/xargs",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/which",          bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/kill",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/basename",       bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/dirname",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/vi",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/wget",           bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/nc",             bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    /* Tier-3 capture surface · the tools an intruder reaches for (kernel-module
     * load, chroot escape, capability set).  Their syscalls hit [abi-capture]. */
    ENTRY("/sbin/insmod",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/sbin/rmmod",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/sbin/modprobe",      bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/sbin/chroot",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/sbin/chroot",    bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/sbin/setcap",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/sbin/lsmod",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/busybox",    bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/cat",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/id",         bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/whoami",     bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/env",        bin_busybox_stub,    LX_S_IFREG | 0755, LX_DT_REG),
};
#define HONEY_ENTRIES_COUNT (sizeof(honey_entries) / sizeof(honey_entries[0]))

/* =========================================================================
 * L5 profile selector · global · single-profile-at-a-time.
 * vfs_set_profile() is called by orch before sotbox_init so the VFS
 * reflects the correct identity from the very first syscall.
 * Limitation: all concurrent sotBoxes share the same profile.
 * Per-sotBox profiles would need the profile threaded through every
 * backend op (deferred to L5-T2+).
 * ========================================================================= */
/* lucas_profile_t is declared in <lucas/vfs.h> (already included above). */
static lucas_profile_t        g_profile       = LUCAS_PROFILE_ALPINE;
static int                    g_active_tier   = 0;
static const static_entry_t  *active_entries  = NULL;
static size_t                  active_count    = 0;

void vfs_set_profile(lucas_profile_t p) {
    g_profile = p;
    if (g_active_tier == 2) return;  /* honey overrides */
    if (p == LUCAS_PROFILE_UBUNTU) {
        active_entries = ubuntu_entries;
        active_count   = UBUNTU_ENTRIES_COUNT;
        printf("[vfs] profile = UBUNTU\n");
    } else {
        active_entries = alpine_entries;
        active_count   = ALPINE_ENTRIES_COUNT;
        printf("[vfs] profile = ALPINE\n");
    }
}

/* L7: tier-aware content selection.  Tier 2 selects honey_entries regardless
 * of profile; other tiers fall back to profile selection. */
void vfs_set_tier(int tier) {
    g_active_tier = tier;
    if (tier == 2) {
        active_entries = honey_entries;
        active_count   = HONEY_ENTRIES_COUNT;
        printf("[vfs] TIER 2 · honey content active\n");
    } else {
        /* Fall back to profile selection. */
        vfs_set_profile(g_profile);
    }
}

/* Ensure the active table is initialised before any lookup. */
static void ensure_init(void) {
    if (active_entries == NULL) vfs_set_profile(LUCAS_PROFILE_ALPINE);
}

/* Open handle: pointer to the matched entry · cursor lives in fds[fd].cursor. */
typedef struct {
    const static_entry_t *entry;
    size_t                next_child_idx;  /* getdents iterator state */
} static_handle_t;

/* Bounded pool of open handles. */
#define LUCAS_STATIC_MAX_OPEN  16
static static_handle_t handle_pool[LUCAS_STATIC_MAX_OPEN];

static const static_entry_t *find_entry(const char *path) {
    ensure_init();
    for (size_t i = 0; i < active_count; ++i) {
        if (strcmp(active_entries[i].path, path) == 0) return &active_entries[i];
    }
    return NULL;
}

/* For directory iteration: enumerate entries whose path is "<dir>/X"
 * where X has no further '/'. */
static bool is_direct_child_of(const char *parent, const char *path) {
    size_t plen = strlen(parent);
    if (plen == 1 && parent[0] == '/') {
        if (path[0] != '/') return false;
        const char *rest = path + 1;
        return *rest != '\0' && strchr(rest, '/') == NULL;
    }
    if (strncmp(path, parent, plen) != 0) return false;
    if (path[plen] != '/') return false;
    const char *rest = path + plen + 1;
    return *rest != '\0' && strchr(rest, '/') == NULL;
}

static const char *basename_of(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)backend; (void)flags; (void)mode;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    for (size_t i = 0; i < LUCAS_STATIC_MAX_OPEN; ++i) {
        if (handle_pool[i].entry == NULL) {
            handle_pool[i].entry = e;
            handle_pool[i].next_child_idx = 0;
            *out_handle = &handle_pool[i];
            /* sottrace · P3 · FS_OPEN with the resolved path (the handle's). */
            {
                lucas_state_t *caller = lucas_get_current_caller();
                trace_emit_fs(caller ? caller->slot_index : -1,
                              caller ? (uint32_t)caller->fake_pid : 0u,
                              SG_EV_FS_OPEN, e->size, e->path);
            }
            return 0;
        }
    }
    return -24;  /* -EMFILE */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    h->entry = NULL;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    const static_entry_t *e = h->entry;
    if ((e->mode & LX_S_IFMT) == LX_S_IFDIR) {
        return -21;  /* -EISDIR · client must use getdents */
    }
    if (cursor >= (int64_t)e->size) return 0;
    size_t avail = e->size - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, e->content + cursor, to_copy);

    /* sottrace · P3 · FS_READ once per open (cursor==0) for any static file. */
    if (cursor == 0) {
        lucas_state_t *rc_caller = lucas_get_current_caller();
        trace_emit_fs(rc_caller ? rc_caller->slot_index : -1,
                      rc_caller ? (uint32_t)rc_caller->fake_pid : 0u,
                      SG_EV_FS_READ, e->size, h->entry->path);
    }

    /* L8: honey access tracking.
     * When the active VFS is serving honey_entries (Tier 2) and a caller
     * state is registered, increment the per-sotBox honey_read_count and
     * emit a [honey] operator log.  Only log on the FIRST read chunk of
     * each file (cursor == 0) to avoid duplicate lines for large reads. */
    if (active_entries == honey_entries && cursor == 0) {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller != NULL) {
            caller->honey_read_count++;
            const char *fname = h->entry->path
                ? (strrchr(h->entry->path, '/') ? strrchr(h->entry->path, '/') + 1
                                                 : h->entry->path)
                : "?";
            printf("[honey] pid=%d read /etc/%s · count=%d\n",
                   caller->fake_pid, fname, caller->honey_read_count);
            /* sottrace · first-ever SG_EV_HONEY_READ producer */
            trace_emit_honey(caller->slot_index, (uint32_t)caller->fake_pid,
                             h->entry->path);
        }
    }

    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    (void)backend;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    memset(out, 0, sizeof(*out));
    out->st_mode    = e->mode;
    out->st_size    = (int64_t)e->size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)e->size + 511) / 512;
    out->st_nlink   = 1;
    out->st_uid     = 0;
    out->st_gid     = 0;
    out->st_dev     = 1;
    out->st_ino     = (uint64_t)(e - active_entries) + 1;
    return 0;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    return op_stat(backend, h->entry->path, out);
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    if ((h->entry->mode & LX_S_IFMT) != LX_S_IFDIR) return -20;  /* -ENOTDIR */

    uint8_t *out = dirp;
    size_t written = 0;

    ensure_init();
    while (h->next_child_idx < active_count) {
        const static_entry_t *child = &active_entries[h->next_child_idx];
        if (!is_direct_child_of(h->entry->path, child->path)) {
            ++h->next_child_idx;
            continue;
        }
        const char *name = basename_of(child->path);
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = (uint64_t)(child - active_entries) + 1;
        de->d_off    = (int64_t)(h->next_child_idx + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = child->dirent_type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->next_child_idx;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    (void)backend; (void)path; (void)buf; (void)size;
    return -22;  /* -EINVAL · no symlinks in static_vfs L2 */
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -1;  /* read-only */
}

const vfs_ops_t vfs_static_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_static_state(void) {
    /* Backend state is file-scope global (handle_pool, entries).
     * Return non-NULL so 'absent backend' checks don't fire. */
    return (void *)1;
}
