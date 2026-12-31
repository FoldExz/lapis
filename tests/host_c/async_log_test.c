#define _GNU_SOURCE
#include "async_log.h"
#include "daemon_state.h"
#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static _Atomic int held[2], entered[2], reopened, record_failure;
static _Atomic int config_held, config_entered;
static unsigned failing_sink;
static unsigned seen[2][1024], count[2];
static int close_failure;
__u64 mono_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;
}
static int record(unsigned id, const char *data, size_t len)
{
    if (!count[id]) {
        atomic_store(&entered[id], 1);
        while (atomic_load(&held[id])) usleep(1000);
    }
    unsigned value;
    char text[32];
    assert(len && len < sizeof(text));
    memcpy(text, data, len); text[len] = 0;
    assert(sscanf(text, "%u", &value) == 1 && count[id] < 1024);
    seen[id][count[id]++] = value;
    return atomic_load(&record_failure) && id == failing_sink;
}
static void maintenance(unsigned id, int reopen)
{
    if (reopen) atomic_fetch_or(&reopened, 1 << id);
}
static void sample(unsigned id, struct logger_storage *data)
{
    if (id == 2) {
        atomic_store(&config_entered, 1);
        while (atomic_load(&config_held)) usleep(1000);
    }
    data->known = 1;
}
static int close_logs(unsigned id) { return id == 1 && close_failure; }
static const struct logger_ops ops = {record, maintenance, sample, close_logs};
static void enqueue(unsigned id, unsigned value)
{
    if (logger_begin(id)) {
        fprintf(logger_stream(id), "%u\n", value);
        logger_submit(id);
    }
}

static void wait_entered(_Atomic int *flag)
{
    uint64_t deadline = mono_ns() + 2000000000ULL;
    while (!atomic_load(flag) && mono_ns() < deadline) usleep(1000);
    assert(atomic_load(flag));
}

static void wait_audit_ready(void)
{
    uint64_t deadline = mono_ns() + 2000000000ULL;
    while (!logger_audit_ready() && mono_ns() < deadline) usleep(1000);
    assert(logger_audit_ready());
}

static void test_config_sample_isolation(void)
{
    count[1] = 0;
    atomic_store(&entered[1], 0);
    atomic_store(&config_entered, 0);
    atomic_store(&config_held, 1);
    assert(!logger_start(&ops));
    wait_entered(&config_entered);
    wait_audit_ready();
    enqueue(1, 42);
    wait_entered(&entered[1]);
    atomic_store(&config_held, 0);
    assert(!logger_stop(2000));
    assert(count[1] == 1 && seen[1][0] == 42);
}


static void test_event_headroom(void)
{
    count[0] = count[1] = 0;
    atomic_store(&held[0], 1);
    atomic_store(&entered[0], 0);
    assert(!logger_start(&ops));
    enqueue(0, 0);
    wait_entered(&entered[0]);
    for (unsigned i = 1; i < LOGGER_EVENT_RECORDS; i++) {
        unsigned reserve = i < LOGGER_EVENT_RECORDS - 32 ? 32 : i < LOGGER_EVENT_RECORDS - 8 ? 8 : 0;
        assert(logger_begin_reserved(0, reserve));
        fprintf(logger_stream(0), "%u\n", i);
        logger_submit(0);
        if (i == LOGGER_EVENT_RECORDS - 33) assert(!logger_begin_reserved(0, 32));
        if (i == LOGGER_EVENT_RECORDS - 9) assert(!logger_begin_reserved(0, 8));
    }
    atomic_store(&held[0], 0);
    assert(logger_stop(2000) == -1 && errno == ENOBUFS);
    assert(count[0] == LOGGER_EVENT_RECORDS);
    for (unsigned i = 0; i < count[0]; i++) assert(seen[0][i] == i);
}
int main(void)
{
    test_config_sample_isolation();
    test_event_headroom();
    count[0] = count[1] = 0;
    atomic_store(&entered[0], 0);
    atomic_store(&held[0], 1);
    assert(!logger_start(&ops));
    enqueue(0, 0);
    logger_submit(0); /* A repeated flush cannot duplicate the preceding record. */
    wait_entered(&entered[0]);
    wait_audit_ready();
    atomic_store(&held[1], 1);
    atomic_store(&reopened, 0);
    uint64_t start = mono_ns();
    for (unsigned i = 1; i < 1000; i++) enqueue(0, i);
    for (unsigned i = 0; i < 300; i++) enqueue(1, i);
    assert(mono_ns() - start < 1000000000ULL);
    struct logger_view view;
    logger_snapshot(&view);
    assert(view.queued[0] == 256 && view.dropped[0] == 744);
    assert(view.queued[1] == 128 && view.dropped[1] == 172);
    assert(!logger_audit_ready());
    logger_reopen();
    /* Shutdown has a deadline even while the consumer is stalled. The test can
     * release its simulated I/O afterward to check the retained queue and FIFO. */
    start = mono_ns();
    assert(logger_stop(30) == -1 && errno == ETIMEDOUT);
    assert(mono_ns() - start < 1000000000ULL);
    atomic_store(&held[0], 0);
    assert(logger_stop(30) == -1 && errno == ETIMEDOUT);
    atomic_store(&held[1], 0);
    assert(logger_stop(2000) == -1 && errno == ENOBUFS && !logger_active());
    assert(count[0] == 256 && count[1] == 128 && atomic_load(&reopened) == 3);
    for (unsigned id = 0; id < 2; id++)
        for (unsigned i = 0; i < count[id]; i++) assert(seen[id][i] == i);

    assert(!logger_start(&ops));
    char oversized[LOGGER_RECORD_BYTES + 1];
    memset(oversized, '1', sizeof(oversized));
    assert(logger_begin(0));
    (void)fwrite(oversized, 1, sizeof(oversized), logger_stream(0));
    logger_submit(0);
    logger_snapshot(&view);
    assert(view.dropped[0] == 1 && view.queued[0] == 0);
    assert(logger_begin(0));
    fputs("unfinished record", logger_stream(0));
    assert(logger_begin(0));
    logger_snapshot(&view);
    assert(view.dropped[0] == 2 && view.queued[0] == 0);
    assert(logger_stop(2000) == -1 && errno == ENOBUFS && !logger_active());
    /* Disk loss must survive recovery even if the sampled metadata is healthy
     * and no producer queue overflowed. Both event and audit sinks count. */
    for (unsigned id = 0; id < 2; id++) {
        failing_sink = id;
        assert(!logger_start(&ops));
        atomic_store(&record_failure, 1);
        atomic_store(&held[0], 1);
        atomic_store(&entered[0], 0);
        /* Hold an event at the head, queue the chosen failing record, then
         * release it. Wait for both queues to empty before clearing failure. */
        count[0] = count[1] = 0;
        enqueue(0, 0);
        wait_entered(&entered[0]);
        if (id) enqueue(id, 0);
        atomic_store(&held[0], 0);
        uint64_t deadline = mono_ns() + 2000000000ULL;
        do {
            logger_snapshot(&view);
            if (!view.queued[0] && !view.queued[1]) break;
            usleep(1000);
        } while (mono_ns() < deadline);
        assert(!view.queued[0] && !view.queued[1] && !view.dropped[0] && !view.dropped[1]);
        atomic_store(&record_failure, 0);
        enqueue(id, 1);
        assert(logger_stop(2000) == -1 && errno == EIO && !logger_active());
    }
    assert(!logger_start(&ops));
    enqueue(1, 2);
    assert(!logger_stop(2000)); /* New lifecycle starts without historical loss. */
    close_failure = 1;
    assert(!logger_start(&ops));
    assert(logger_stop(2000) == -1 && errno == EIO && !logger_active());
    puts("async_log_test: PASS (bounded queues, FIFO, audit isolation and reserve, overflow, disk loss, reopen and shutdown deadline)");
    return 0;
}
