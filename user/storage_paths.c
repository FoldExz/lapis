#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>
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

/* Resolve parents, preserving the leaf name for namespace comparisons. The
 * existing file's inode separately catches hard-link and leaf-symlink aliases.
 * One absent parent is allowed, matching ensure_parent_dir's mkdir contract. */
static int canonical_path(const char *path, char out[PATH_MAX])
{
    if (!path || !*path) { errno = EINVAL; return -1; }
    if (strlen(path) >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    char parent[PATH_MAX], missing[PATH_MAX], resolved[PATH_MAX];
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { errno = EINVAL; return -1; }
    if (!slash) strcpy(parent, ".");
    else if (slash == path) strcpy(parent, "/");
    else snprintf(parent, sizeof(parent), "%.*s", (int)(slash - path), path);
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
           !strncmp(tail, ".staging-", 9) ||
           (!strncmp(tail, ".history", 8) && (!tail[8] || tail[8] == '/'));
}

static int add_path(struct storage_path *entry, const char *name, const char *path,
                    char *why, size_t size)
{
    snprintf(entry->name, sizeof(entry->name), "%s", name);
    if (canonical_path(path, entry->path)) goto fail;
    entry->exists = !stat(path, &entry->inode);
    if (!entry->exists && errno != ENOENT) goto fail;
    return 0;
fail:
    snprintf(why, size, "invalid %s path: %s", name, strerror(errno));
    return -1;
}

int validate_storage_paths(const char *object, const char *events, const char *lease,
                           char *why, size_t size)
{
    struct storage_path paths[9 + 2 * LAPIS_LOG_ARCHIVES];
    const char *names[] = {"BPF object", "event log", "audit log", "configuration", "control socket", "TC lease"};
    const char *values[] = {object, events, audit_path, config_path, ctl_socket_path, lease};
    unsigned count = 0, config_index = 0, config_lock_index = UINT_MAX;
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
        if (snprintf(history, sizeof(history), "%s.history", config_path) >= (int)sizeof(history)) {
            snprintf(why, size, "configuration history path is too long");
            errno = ENAMETOOLONG;
            return -1;
        }
        if (!lstat(history, &info)) {
            if (!S_ISDIR(info.st_mode)) {
                snprintf(why, size, "configuration history must be a directory, without a symlink");
                errno = EINVAL;
                return -1;
            }
        } else if (errno != ENOENT) {
            snprintf(why, size, "cannot inspect configuration history: %s", strerror(errno));
            return -1;
        }
    }
    char pins[PATH_MAX];
    char pin_path[PATH_MAX];
    snprintf(pin_path, sizeof(pin_path), "%s", pin_dir);
    size_t pin_len = strlen(pin_path);
    while (pin_len > 1 && pin_path[pin_len - 1] == '/') pin_path[--pin_len] = 0;
    if (pin_dir[0] && !realpath(pin_path, pins)) {
        struct stat info;
        if (errno != ENOENT || !lstat(pin_path, &info) || errno != ENOENT || canonical_path(pin_path, pins)) {
            snprintf(why, size, "invalid pin directory path");
            return -1;
        }
    }
    for (unsigned i = 0; i < count; i++) {
        if (config_path[0] && i != config_index && i != config_lock_index &&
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
