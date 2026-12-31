#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "daemon_state.h"
#include "storage_paths.h"

char config_path[PATH_MAX], audit_path[PATH_MAX], pin_dir[PATH_MAX];
char ctl_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];

int main(void)
{
    char root[] = "/tmp/lapis-path-unit.XXXXXX";
    assert(mkdtemp(root));
    char events[PATH_MAX], object[PATH_MAX], lease[PATH_MAX], alias[PATH_MAX], why[256];
    snprintf(events, sizeof(events), "%s/events", root);
    snprintf(object, sizeof(object), "%s/object", root);
    snprintf(lease, sizeof(lease), "%s/lease", root);
    snprintf(config_path, sizeof(config_path), "%s/config", root);
    snprintf(audit_path, sizeof(audit_path), "%s/audit", root);
    snprintf(ctl_socket_path, sizeof(ctl_socket_path), "%s/control", root);
    snprintf(pin_dir, sizeof(pin_dir), "%s/new/pins/", root);
    assert(!validate_storage_paths(object, events, lease, why, sizeof(why)));
    struct stat info;
    snprintf(alias, sizeof(alias), "%s/new", root);
    assert(lstat(alias, &info) && errno == ENOENT); /* preflight creates nothing */
    pin_dir[0] = 0;
    snprintf(alias, sizeof(alias), "%s/configurable", root);
    assert(!validate_storage_paths(object, alias, lease, why, sizeof(why)));
    snprintf(alias, sizeof(alias), "%s/config.history2", root);
    assert(!validate_storage_paths(object, alias, lease, why, sizeof(why)));
    snprintf(alias, sizeof(alias), "%s/config.tmp-other", root);
    assert(!validate_storage_paths(object, alias, lease, why, sizeof(why)));
    snprintf(alias, sizeof(alias), "%s/config.acl.json", root);
    assert(validate_storage_paths(object, alias, lease, why, sizeof(why)) && strstr(why, "overlap"));
    snprintf(alias, sizeof(alias), "%s/new/config", root);
    snprintf(config_path, sizeof(config_path), "%s", alias);
    assert(!validate_storage_paths(object, events, lease, why, sizeof(why)));
    snprintf(config_path, sizeof(config_path), "%s/config", root);
    FILE *file = fopen(config_path, "wx");
    assert(file && fputs("keep policy\n", file) >= 0 && !fclose(file));
    snprintf(alias, sizeof(alias), "%s/alias", root);
    assert(!link(config_path, alias));
    assert(validate_storage_paths(object, alias, lease, why, sizeof(why)) && strstr(why, "overlap"));
    assert(!unlink(alias));
    assert(!symlink(config_path, alias));
    assert(validate_storage_paths(object, alias, lease, why, sizeof(why)));
    assert(!unlink(alias));
    assert(!symlink(root, alias));
    char parent_alias[PATH_MAX];
    snprintf(parent_alias, sizeof(parent_alias), "%s/alias/config", root);
    assert(validate_storage_paths(object, parent_alias, lease, why, sizeof(why)));
    snprintf(pin_dir, sizeof(pin_dir), "%s/alias/", root);
    assert(validate_storage_paths(object, events, lease, why, sizeof(why)) && strstr(why, "pin directory"));
    assert(!unlink(alias));
    char config_lock[PATH_MAX];
    snprintf(config_lock, sizeof(config_lock), "%s/config.lock", root);
    file = fopen(config_lock, "wx");
    assert(file && !fclose(file) && !link(config_lock, alias));
    assert(validate_storage_paths(object, alias, lease, why, sizeof(why)));
    assert(!unlink(alias) && !unlink(config_lock));
    snprintf(pin_dir, sizeof(pin_dir), "/");
    assert(validate_storage_paths(object, events, lease, why, sizeof(why)) && strstr(why, "pin directory"));
    pin_dir[0] = 0;
    config_path[0] = 0;
    assert(!validate_storage_paths(object, events, lease, why, sizeof(why)));
    snprintf(config_path, sizeof(config_path), "%s/config", root);
    assert(!unlink(config_path) && !rmdir(root));
    puts("storage_paths_test: PASS (aliases, namespace boundaries, absent parents, no mutation)");
}
