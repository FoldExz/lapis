/* Isolated fault injection only: delay one selected event-log fflush by 20s. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void marker(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        dprintf(fd, "%lld.%09ld\n", (long long)now.tv_sec, now.tv_nsec);
        close(fd);
    }
}

int fflush(FILE *stream)
{
    static int (*next_flush)(FILE *);
    static int injected;
    if (!next_flush) next_flush = dlsym(RTLD_NEXT, "fflush");
    if (!next_flush) { errno = ENOSYS; return EOF; }
    const char *log = getenv("LAPIS_TEST_STALL_LOG");
    const char *trigger = getenv("LAPIS_TEST_STALL_TRIGGER");
    const char *entered = getenv("LAPIS_TEST_STALL_ENTERED");
    const char *released = getenv("LAPIS_TEST_STALL_RELEASED");
    struct stat target, current;
    if (!injected && stream && log && trigger && entered && released && !access(trigger, F_OK) &&
        !stat(log, &target) && !fstat(fileno(stream), &current) &&
        current.st_dev == target.st_dev && current.st_ino == target.st_ino) {
        injected = 1;
        marker(entered);
        const char *duration = getenv("LAPIS_TEST_STALL_SECONDS");
        long seconds = duration ? strtol(duration, NULL, 10) : 20;
        if (seconds < 1 || seconds > 60) seconds = 20;
        struct timespec delay = {.tv_sec = seconds};
        while (nanosleep(&delay, &delay) && errno == EINTR) {}
        marker(released);
    }
    return next_flush(stream);
}
