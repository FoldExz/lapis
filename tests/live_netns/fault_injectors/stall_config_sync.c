/* Delay one running-config temporary file fsync in the isolated test only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void mark(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        dprintf(fd, "%lld.%09ld\n", (long long)now.tv_sec, now.tv_nsec);
        close(fd);
    }
}

int fsync(int fd)
{
    static int (*next_sync)(int);
    static int injected;
    if (!next_sync) next_sync = dlsym(RTLD_NEXT, "fsync");
    if (!next_sync) { errno = ENOSYS; return -1; }
    const char *target = getenv("LAPIS_TEST_STALL_CONFIG");
    const char *trigger = getenv("LAPIS_TEST_STALL_TRIGGER");
    const char *entered = getenv("LAPIS_TEST_STALL_ENTERED");
    const char *released = getenv("LAPIS_TEST_STALL_RELEASED");
    const char *preparing = getenv("LAPIS_TEST_STALL_PREPARATION");
    const char *history = getenv("LAPIS_TEST_STALL_HISTORY");
    char proc[64], path[PATH_MAX];
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(proc, path, sizeof(path) - 1);
    if (len >= 0) path[len] = 0;
    size_t prefix = target ? strlen(target) : 0;
    int match = target && len >= (ssize_t)prefix && !strncmp(path, target, prefix) &&
        (history ? (!strncmp(path + prefix, ".history/rev-", 13) && strstr(path + prefix, ".conf.tmp.")) :
         preparing ? (!strncmp(path + prefix, ".staging-", 9) && strstr(path + prefix, ".conf.tmp.")) :
                     !strncmp(path + prefix, ".tmp.", 5));
    if (!injected && match && trigger && entered && released && !access(trigger, F_OK)) {
        injected = 1;
        mark(entered);
        const char *seconds = getenv("LAPIS_TEST_STALL_SECONDS");
        long duration = seconds ? strtol(seconds, NULL, 10) : 20;
        if (duration < 1 || duration > 70) duration = 20;
        struct timespec delay = {.tv_sec = duration};
        while (nanosleep(&delay, &delay) && errno == EINTR) {}
        mark(released);
        if (getenv("LAPIS_TEST_FAIL_SYNC")) { errno = EIO; return -1; }
    }
    return next_sync(fd);
}
