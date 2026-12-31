#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "daemon_state.h"
#include "storage_paths.h"
#include "telemetry.h"

struct storage_path {
    char name[32], path[PATH_MAX];
    struct stat inode;
    int exists;
};

static int join_path(char *out, size_t size, const char *parent, const char *base)
{
    if (snprintf(out, size, "%s%s%s", parent, strcmp(parent, "/") ? "/" : "", base) >= (int)size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

/* Walk every path component with openat(..., O_NOFOLLOW) / fstatat(..., AT_SYMLINK_NOFOLLOW)
 * so parent, leaf, and dangling symlinks cannot bypass preflight validation (A07-3).
 * Creates nothing on disk. */
static int validate_path_no_symlinks(const char *path, int allow_missing_parents,
                                     int allow_root, struct stat *leaf_st, int *leaf_exists)
{
    if (leaf_exists) *leaf_exists = 0;
    if (!path || !*path) { errno = EINVAL; return -1; }
    if (strlen(path) >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    if (!strcmp(path, "/")) {
        if (!allow_root) { errno = EINVAL; return -1; }
        struct stat st;
        if (stat("/", &st)) return -1;
        if (leaf_st) *leaf_st = st;
        if (leaf_exists) *leaf_exists = 1;
        return 0;
    }

    int dirfd = open(path[0] == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return -1;

    const char *p = path;
    while (*p == '/') p++;
    if (!*p) {
        close(dirfd);
        errno = EINVAL;
        return -1;
    }

    int missing_parents = 0;
    int saved = 0;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (!len || len >= NAME_MAX + 1) {
            saved = len ? ENAMETOOLONG : EINVAL;
            goto fail;
        }
        char comp[NAME_MAX + 1];
        memcpy(comp, p, len);
        comp[len] = '\0';
        if (!strcmp(comp, ".") || !strcmp(comp, "..")) {
            saved = EINVAL;
            goto fail;
        }

        const char *next = slash ? slash : p + len;
        while (*next == '/') next++;
        int is_leaf = (*next == '\0');

        if (!is_leaf) {
            if (!missing_parents) {
                int next_fd = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                if (next_fd >= 0) {
                    close(dirfd);
                    dirfd = next_fd;
                } else if (errno == ENOENT) {
                    struct stat st;
                    if (!fstatat(dirfd, comp, &st, AT_SYMLINK_NOFOLLOW)) {
                        saved = S_ISLNK(st.st_mode) ? ELOOP : EINVAL;
                        goto fail;
                    }
                    if (errno != ENOENT) {
                        saved = errno;
                        goto fail;
                    }
                    missing_parents++;
                    if (missing_parents > allow_missing_parents) {
                        saved = ENOENT;
                        goto fail;
                    }
                } else {
                    int err = errno;
                    struct stat st;
                    if (err == ENOTDIR && !fstatat(dirfd, comp, &st, AT_SYMLINK_NOFOLLOW) &&
                        S_ISLNK(st.st_mode))
                        saved = ELOOP;
                    else
                        saved = err;
                    goto fail;
                }
            } else {
                missing_parents++;
                if (missing_parents > allow_missing_parents) {
                    saved = ENOENT;
                    goto fail;
                }
            }
        } else {
            if (!missing_parents) {
                struct stat st;
                if (!fstatat(dirfd, comp, &st, AT_SYMLINK_NOFOLLOW)) {
                    if (S_ISLNK(st.st_mode)) {
                        saved = ELOOP;
                        goto fail;
                    }
                    if (leaf_st) *leaf_st = st;
                    if (leaf_exists) *leaf_exists = 1;
                } else if (errno != ENOENT) {
                    saved = errno;
                    goto fail;
                }
            }
        }
        p = next;
    }

    close(dirfd);
    return 0;

fail:
    close(dirfd);
    errno = saved;
    return -1;
}

/* Resolve parents, preserving the leaf name for namespace comparisons. The
 * per-component O_NOFOLLOW walk rejects parent, leaf, and dangling symlinks.
 * One absent parent is allowed, matching ensure_parent_dir's mkdir contract. */
static int canonical_path(const char *path, char out[PATH_MAX])
{
    if (!path || !*path) { errno = EINVAL; return -1; }
    if (strlen(path) >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    char parent[PATH_MAX], missing[PATH_MAX], resolved[PATH_MAX];
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { errno = EINVAL; return -1; }
    if (!slash) {
        strcpy(parent, ".");
    } else if (slash == path) {
        strcpy(parent, "/");
    } else {
        size_t plen = (size_t)(slash - path);
        while (plen > 1 && path[plen - 1] == '/') plen--;
        snprintf(parent, sizeof(parent), "%.*s", (int)plen, path);
    }
    if (!realpath(parent, resolved)) {
        if (errno != ENOENT) return -1;
        struct stat info;
        /* A dangling parent symlink is not a directory we can create. */
        if (!lstat(parent, &info)) { errno = EINVAL; return -1; }
        if (errno != ENOENT) return -1;
        char *last = strrchr(parent, '/');
        snprintf(missing, sizeof(missing), "%s", last ? last + 1 : parent);
        if (!*missing || !strcmp(missing, ".") || !strcmp(missing, "..")) { errno = EINVAL; return -1; }
        if (!last) strcpy(parent, ".");
        else if (last == parent) parent[1] = 0;
        else *last = 0;
        char existing[PATH_MAX];
        if (!realpath(parent, existing) || join_path(resolved, sizeof(resolved), existing, missing)) return -1;
    }
    return join_path(out, PATH_MAX, resolved, base);
}

static int subtree(const char *path, const char *parent)
{
    if (!strcmp(parent, "/")) return path[0] == '/';
    size_t len = strlen(parent);
    return !strncmp(path, parent, len) && (!path[len] || path[len] == '/');
}

static int config_namespace(const char *path, const char *config)
{
    size_t len = strlen(config);
    if (strncmp(path, config, len)) return 0;
    const char *tail = path + len;
    return !*tail || !strcmp(tail, ".lock") || !strncmp(tail, ".tmp.", 5) ||
           !strncmp(tail, ".staging-", 9) || !strncmp(tail, ".acl.", 5) ||
           !strcmp(tail, ".probe") || !strncmp(tail, ".probe.tmp.", 11) ||
           (!strncmp(tail, ".history", 8) && (!tail[8] || tail[8] == '/'));
}

static int add_path(struct storage_path *entry, const char *name, const char *path,
                    char *why, size_t size)
{
    snprintf(entry->name, sizeof(entry->name), "%s", name);
    if (validate_path_no_symlinks(path, 1, 0, &entry->inode, &entry->exists)) goto fail;
    if (canonical_path(path, entry->path)) goto fail;
    return 0;
fail:
    snprintf(why, size, "invalid %s path: %s", name, strerror(errno));
    return -1;
}

int validate_storage_paths(const char *object, const char *events, const char *lease,
                           char *why, size_t size)
{
    struct storage_path paths[14 + 2 * LAPIS_LOG_ARCHIVES];
    const char *names[] = {"BPF object", "event log", "audit log", "configuration", "control socket", "TC lease"};
    const char *values[] = {object, events, audit_path, config_path, ctl_socket_path, lease};
    unsigned count = 0, config_index = 0, config_lock_index = UINT_MAX, probe_index = UINT_MAX;
    for (unsigned i = 0; i < sizeof(values) / sizeof(*values); i++) {
        if (!values[i] || !*values[i]) {
            if (i == 3) continue; /* Embedders may disable the running store. */
            snprintf(why, size, "missing %s path", names[i]);
            errno = EINVAL;
            return -1;
        }
        if (i == 3) config_index = count;
        if (add_path(&paths[count++], names[i], values[i], why, size)) return -1;
    }
    /* D08: Register inside TC lease (<lease>.in), its lock (<lease>.in.lock), and active probe state (<config>.probe). */
    if (lease && lease[0]) {
        char in_lease[PATH_MAX], in_lock[PATH_MAX];
        if (snprintf(in_lease, sizeof(in_lease), "%s.in", lease) >= (int)sizeof(in_lease) ||
            snprintf(in_lock, sizeof(in_lock), "%s.in.lock", lease) >= (int)sizeof(in_lock)) {
            snprintf(why, size, "inside TC lease path is too long");
            errno = ENAMETOOLONG;
            return -1;
        }
        if (add_path(&paths[count++], "inside TC lease", in_lease, why, size)) return -1;
        if (add_path(&paths[count++], "inside TC lease lock", in_lock, why, size)) return -1;
    }
    if (config_path[0]) {
        char probe_path[PATH_MAX];
        if (snprintf(probe_path, sizeof(probe_path), "%s.probe", config_path) >= (int)sizeof(probe_path)) {
            snprintf(why, size, "latency probe state path is too long");
            errno = ENAMETOOLONG;
            return -1;
        }
        probe_index = count;
        if (add_path(&paths[count++], "latency probe state", probe_path, why, size)) return -1;
    }
    for (unsigned id = 3; id <= 5; id++) {
        if (!values[id] || !*values[id]) continue;
        char lock[PATH_MAX], name[32];
        if (snprintf(lock, sizeof(lock), "%s.lock", values[id]) >= (int)sizeof(lock)) {
            snprintf(why, size, "%s lock path is too long", names[id]);
            errno = ENAMETOOLONG;
            return -1;
        }
        snprintf(name, sizeof(name), "%s lock", names[id]);
        if (id == 3) config_lock_index = count;
        if (add_path(&paths[count++], name, lock, why, size)) return -1;
    }
    for (unsigned id = 1; id <= 2; id++) {
        for (unsigned archive = 1; archive <= LAPIS_LOG_ARCHIVES; archive++) {
            char path[PATH_MAX], name[32];
            if (snprintf(path, sizeof(path), "%s.lapis-%u", values[id], archive) >= (int)sizeof(path)) {
                snprintf(why, size, "%s archive path is too long", names[id]);
                errno = ENAMETOOLONG;
                return -1;
            }
            snprintf(name, sizeof(name), "%s archive %u", names[id], archive);
            if (add_path(&paths[count++], name, path, why, size)) return -1;
        }
    }
    if (config_path[0]) {
        char history[PATH_MAX];
        struct stat info;
        int hist_exists = 0;
        if (snprintf(history, sizeof(history), "%s.history", config_path) >= (int)sizeof(history)) {
            snprintf(why, size, "configuration history path is too long");
            errno = ENAMETOOLONG;
            return -1;
        }
        if (validate_path_no_symlinks(history, 1, 0, &info, &hist_exists)) {
            if (errno == ELOOP) {
                snprintf(why, size, "configuration history must be a directory, without a symlink");
                errno = EINVAL;
            } else {
                snprintf(why, size, "cannot inspect configuration history: %s", strerror(errno));
            }
            return -1;
        }
        if (hist_exists && !S_ISDIR(info.st_mode)) {
            snprintf(why, size, "configuration history must be a directory, without a symlink");
            errno = EINVAL;
            return -1;
        }
    }
    char pins[PATH_MAX];
    char pin_path[PATH_MAX];
    snprintf(pin_path, sizeof(pin_path), "%s", pin_dir);
    size_t pin_len = strlen(pin_path);
    while (pin_len > 1 && pin_path[pin_len - 1] == '/') pin_path[--pin_len] = 0;
    if (pin_dir[0]) {
        struct stat pin_st;
        int pin_exists = 0;
        if (validate_path_no_symlinks(pin_path, 1, 1, &pin_st, &pin_exists)) {
            snprintf(why, size, "invalid pin directory path: %s", strerror(errno));
            return -1;
        }
        if (pin_exists && !S_ISDIR(pin_st.st_mode)) {
            snprintf(why, size, "invalid pin directory path: not a directory");
            errno = ENOTDIR;
            return -1;
        }
        if (!strcmp(pin_path, "/")) {
            strcpy(pins, "/");
        } else if (!realpath(pin_path, pins)) {
            if (errno != ENOENT || canonical_path(pin_path, pins)) {
                snprintf(why, size, "invalid pin directory path");
                return -1;
            }
        }
        /* A07-3: Bind pin_dir validation against config_namespace as well. */
        if (config_path[0] && config_namespace(pins, paths[config_index].path)) {
            snprintf(why, size, "BPF pin directory overlaps the configuration storage namespace");
            errno = EINVAL;
            return -1;
        }
    }
    for (unsigned i = 0; i < count; i++) {
        if (config_path[0] && i != config_index && i != config_lock_index && i != probe_index &&
            config_namespace(paths[i].path, paths[config_index].path)) {
            snprintf(why, size, "%s overlaps the configuration storage namespace", paths[i].name);
            errno = EINVAL;
            return -1;
        }
        if (pin_dir[0] && (subtree(paths[i].path, pins) || subtree(pins, paths[i].path))) {
            snprintf(why, size, "%s overlaps the BPF pin directory", paths[i].name);
            errno = EINVAL;
            return -1;
        }
        for (unsigned j = 0; j < i; j++) {
            if (subtree(paths[i].path, paths[j].path) || subtree(paths[j].path, paths[i].path) ||
                (paths[i].exists && paths[j].exists && paths[i].inode.st_dev == paths[j].inode.st_dev &&
                 paths[i].inode.st_ino == paths[j].inode.st_ino)) {
                snprintf(why, size, "storage paths overlap: %s and %s", paths[j].name, paths[i].name);
                errno = EINVAL;
                return -1;
            }
        }
    }
    return 0;
}
