/* Test-only fsync failures, scoped to a private config's temporary files. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failure_errno(void)
{
    const char *failure = getenv("LAPIS_TEST_FAIL_ERRNO");
    return failure && !strcmp(failure, "EDQUOT") ? EDQUOT :
           failure && !strcmp(failure, "ENOSPC") ? ENOSPC : EIO;
}

static int failing_path(const char *path)
{
    const char *prefix = getenv("LAPIS_TEST_FAIL_STORE");
    const char *trigger = getenv("LAPIS_TEST_FAIL_TRIGGER");
    if (!prefix || !*prefix || (trigger && access(trigger, F_OK))) return 0;
    size_t size = strlen(prefix);
    return !strncmp(path, prefix, size) &&
           (!strncmp(path + size, ".staging-", 9) || !strncmp(path + size, ".tmp.", 5)) &&
           strstr(path + size, ".tmp.");
}

int mkstemp(char *path)
{
    int (*next_create)(char *) = dlsym(RTLD_NEXT, "mkstemp");
    if (!next_create) { errno = ENOSYS; return -1; }
    const char *at = getenv("LAPIS_TEST_FAIL_AT");
    if (at && !strcmp(at, "create") && failing_path(path)) {
        int error = failure_errno();
        fprintf(stderr, "storage-test: mkstemp injected %s\n", strerror(error));
        errno = error;
        return -1;
    }
    return next_create(path);
}

int fsync(int fd)
{
    int (*next_sync)(int) = dlsym(RTLD_NEXT, "fsync");
    if (!next_sync) { errno = ENOSYS; return -1; }
    const char *at = getenv("LAPIS_TEST_FAIL_AT");
    char proc[64], path[PATH_MAX];
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(proc, path, sizeof(path) - 1);
    if (len >= 0) path[len] = 0;
    if (len >= 0 && (!at || strcmp(at, "create")) && failing_path(path)) {
        int error = failure_errno();
        fprintf(stderr, "storage-test: fsync injected %s\n", strerror(error));
        errno = error;
        return -1;
    }
    return next_sync(fd);
}
