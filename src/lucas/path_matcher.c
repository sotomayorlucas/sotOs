/* sotOs · F_persistence path matcher · γ.
 *
 * Heuristic: suffix + parent-dir prefix + exact-match whitelist.
 * Covers crontab, systemd units, freedesktop autostart, shell rc files.
 */
#include <stddef.h>
#include <string.h>

#include <sotos/path_matcher.h>

bool sotos_path_has_suffix(const char *path, const char *suffix) {
    if (!path || !suffix) return false;
    size_t lp = strlen(path);
    size_t ls = strlen(suffix);
    if (ls > lp) return false;
    return strcmp(path + (lp - ls), suffix) == 0;
}

bool sotos_path_starts_with(const char *path, const char *prefix) {
    if (!path || !prefix) return false;
    return strncmp(path, prefix, strlen(prefix)) == 0;
}

bool sotos_path_is_persistence_sensitive(const char *path) {
    if (!path) return false;

    /* 1. Suffix match · systemd / freedesktop. */
    if (sotos_path_has_suffix(path, ".service")) return true;
    if (sotos_path_has_suffix(path, ".timer"))   return true;
    if (sotos_path_has_suffix(path, ".desktop")) return true;

    /* 2. Parent-dir prefix · cron / systemd / autostart. */
    if (sotos_path_starts_with(path, "/etc/cron."))               return true;
    if (sotos_path_starts_with(path, "/etc/systemd/system/"))     return true;
    if (sotos_path_starts_with(path, "/root/.config/autostart/")) return true;

    /* 3. Exact match · classic rc files + crontab + profile. */
    static const char *exact[] = {
        "/etc/crontab", "/etc/profile",
        "/root/.bashrc", "/root/.bash_profile", "/root/.profile",
        NULL
    };
    for (int i = 0; exact[i]; i++)
        if (strcmp(path, exact[i]) == 0) return true;

    return false;
}
