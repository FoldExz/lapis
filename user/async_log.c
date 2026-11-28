#define _GNU_SOURCE
#include "async_log.h"
#include "daemon_state.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

struct log_record { size_t len; char data[LOGGER_RECORD_BYTES]; };
struct record_queue {
    _Atomic uint64_t head, tail, dropped;
    unsigned capacity;
    struct log_record *records;
};
struct record_builder { unsigned id; size_t used; int overflow, active; char data[LOGGER_RECORD_BYTES]; };
static struct {
    _Atomic unsigned active;
    int wake;
    pthread_t thread;
    pthread_mutex_t cache_lock;
    _Atomic unsigned stopping, done, reopen, alive;
    _Atomic int close_error, record_error;
    _Atomic uint64_t progress_ns;
    struct record_queue queue[2];
    struct log_record events[LOGGER_EVENT_RECORDS], audits[LOGGER_AUDIT_RECORDS];
    struct record_builder builder[2];
    FILE *streams[2];
    struct logger_storage cache[3], previous[3];
    uint64_t cache_ns, previous_ns;
    struct logger_ops ops;
} logger;

static void wake_worker(void)
{
    uint64_t one = 1;
    ssize_t rc = write(logger.wake, &one, sizeof(one)); /* EAGAIN coalesces wakeups. */
    (void)rc;
}

static ssize_t build_record(void *cookie, const char *data, size_t len)
{
    struct record_builder *builder = cookie;
    if (builder->overflow || len > sizeof(builder->data) - builder->used) {
        builder->overflow = 1;
        errno = EOVERFLOW;
        return 0; /* cookie_write_function_t reports an error with zero. */
    }
    memcpy(builder->data + builder->used, data, len);
    builder->used += len;
    return (ssize_t)len;
}

static int consume(unsigned id)
{
    struct record_queue *queue = &logger.queue[id];
    uint64_t tail = atomic_load_explicit(&queue->tail, memory_order_relaxed);
    if (tail == atomic_load_explicit(&queue->head, memory_order_acquire)) return 0;
    struct log_record *record = &queue->records[tail % queue->capacity];
    /* Keep the slot occupied while I/O is in flight. The producer can never
     * overwrite the record, including when a filesystem blocks indefinitely. */
    if (logger.ops.record(id, record->data, record->len))
        atomic_store(&logger.record_error, 1);
    atomic_store_explicit(&queue->tail, tail + 1, memory_order_release);
    atomic_store(&logger.progress_ns, mono_ns());
    return 1;
}

static void *worker(void *unused)
{
    (void)unused;
    uint64_t next_sample = 0;
    for (;;) {
        atomic_store(&logger.progress_ns, mono_ns());
        int reopen = atomic_exchange(&logger.reopen, 0);
        logger.ops.maintenance(reopen);
        uint64_t now = mono_ns();
        if (now >= next_sample) {
            struct logger_storage sample[3];
            logger.ops.sample(sample); /* No cache lock held across filesystem I/O. */
            pthread_mutex_lock(&logger.cache_lock);
            memcpy(logger.cache, sample, sizeof(sample));
            logger.cache_ns = mono_ns();
            pthread_mutex_unlock(&logger.cache_lock);
            next_sample = mono_ns() + L_NS;
        }
        /* Audit has reserved capacity and gets first service. Both queues are
         * FIFO. Neither accepts an acknowledgement of durable persistence. */
        int consumed = consume(1);
        consumed |= consume(0);
        if (consumed) continue;
        if (atomic_load(&logger.stopping)) break;
        struct pollfd pfd = {.fd = logger.wake, .events = POLLIN};
        int rc = poll(&pfd, 1, 250);
        if (rc < 0 && errno != EINTR) break;
        uint64_t value;
        if (rc > 0) { ssize_t drained = read(logger.wake, &value, sizeof(value)); (void)drained; }
    }
    atomic_store(&logger.close_error, logger.ops.close());
    atomic_store(&logger.alive, 0);
    atomic_store(&logger.done, 1);
    return NULL;
}

int logger_start(const struct logger_ops *ops)
{
    if (logger.active) { errno = EBUSY; return -1; }
    memset(&logger, 0, sizeof(logger));
    logger.wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (logger.wake < 0) return -1;
    logger.ops = *ops;
    logger.queue[0].capacity = LOGGER_EVENT_RECORDS;
    logger.queue[0].records = logger.events;
    logger.queue[1].capacity = LOGGER_AUDIT_RECORDS;
    logger.queue[1].records = logger.audits;
    if (pthread_mutex_init(&logger.cache_lock, NULL)) goto fail;
    for (unsigned id = 0; id < 2; id++) {
        logger.builder[id].id = id;
        cookie_io_functions_t io = {.write = build_record};
        logger.streams[id] = fopencookie(&logger.builder[id], "w", io);
        if (!logger.streams[id]) goto fail_mutex;
        if (setvbuf(logger.streams[id], NULL, _IONBF, 0)) goto fail_mutex;
    }
    atomic_store(&logger.progress_ns, mono_ns());
    atomic_store(&logger.alive, 1);
    int rc = pthread_create(&logger.thread, NULL, worker, NULL);
    if (rc) { errno = rc; goto fail_mutex; }
    logger.active = 1;
    return 0;
fail_mutex:
    for (unsigned id = 0; id < 2; id++) if (logger.streams[id]) fclose(logger.streams[id]);
    pthread_mutex_destroy(&logger.cache_lock);
fail:
    close(logger.wake);
    return -1;
}

int logger_active(void) { return logger.active; }
FILE *logger_stream(unsigned id) { return id < 2 ? logger.streams[id] : NULL; }
int logger_stream_id(FILE *stream)
{
    if (!logger.active || !stream) return -1;
    return stream == logger.streams[0] ? 0 : stream == logger.streams[1] ? 1 : -1;
}

int logger_begin_reserved(unsigned id, unsigned reserve)
{
    if (logger.builder[id].active && (logger.builder[id].used || logger.builder[id].overflow))
        atomic_fetch_add(&logger.queue[id].dropped, 1);
    logger.builder[id].active = 0;
    struct record_queue *queue = &logger.queue[id];
    uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
    if (!atomic_load(&logger.alive) || atomic_load(&logger.stopping) ||
        head - atomic_load_explicit(&queue->tail, memory_order_acquire) >= queue->capacity - reserve) {
        atomic_fetch_add(&queue->dropped, 1);
        return 0;
    }
    logger.builder[id].used = 0;
    logger.builder[id].overflow = 0;
    logger.builder[id].active = 1;
    clearerr(logger.streams[id]);
    return 1;
}

int logger_begin(unsigned id)
{
    return logger_begin_reserved(id, 0);
}

void logger_submit(unsigned id)
{
    struct record_builder *builder = &logger.builder[id];
    if (!builder->active) return;
    builder->active = 0;
    struct record_queue *queue = &logger.queue[id];
    uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
    if (builder->overflow || ferror(logger.streams[id]) || !atomic_load(&logger.alive) ||
        head - atomic_load_explicit(&queue->tail, memory_order_acquire) >= queue->capacity) {
        atomic_fetch_add(&queue->dropped, 1);
        return;
    }
    struct log_record *record = &queue->records[head % queue->capacity];
    memcpy(record->data, builder->data, builder->used);
    record->len = builder->used;
    atomic_store_explicit(&queue->head, head + 1, memory_order_release);
    wake_worker();
}

void logger_reopen(void) { atomic_store(&logger.reopen, 1); wake_worker(); }

void logger_snapshot(struct logger_view *view)
{
    memset(view, 0, sizeof(*view));
    if (!logger.active) return;
    /* Never wait for the worker, including if it is descheduled while copying. */
    if (!pthread_mutex_trylock(&logger.cache_lock)) {
        memcpy(logger.previous, logger.cache, sizeof(logger.previous));
        logger.previous_ns = logger.cache_ns;
        pthread_mutex_unlock(&logger.cache_lock);
    }
    memcpy(view->storage, logger.previous, sizeof(view->storage));
    uint64_t progress = atomic_load(&logger.progress_ns);
    uint64_t now = mono_ns();
    view->age_ms = logger.previous_ns ? (now - logger.previous_ns) / 1000000 : UINT64_MAX;
    view->lag_ms = now >= progress ? (now - progress) / 1000000 : 0;
    view->alive = atomic_load(&logger.alive);
    for (unsigned id = 0; id < 2; id++) {
        struct record_queue *queue = &logger.queue[id];
        uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
        view->queued[id] = head - atomic_load_explicit(&queue->tail, memory_order_acquire);
        view->dropped[id] = atomic_load(&queue->dropped);
        view->storage[id].dropped_records += view->dropped[id];
    }
}

const char *logger_problem(void)
{
    if (!logger.active) return NULL;
    struct logger_view view;
    logger_snapshot(&view);
    if (!view.alive) return "log_worker_unavailable";
    if (view.lag_ms >= 2000) return "log_worker_stalled";
    if (view.queued[0] >= LOGGER_EVENT_RECORDS || view.queued[1] >= LOGGER_AUDIT_RECORDS) return "log_queue_full";
    if (view.storage[0].state == 3 || view.storage[1].state == 3) return "log_storage_error";
    return NULL;
}

int logger_audit_ready(void)
{
    if (!logger.active) return 1;
    struct logger_view view;
    logger_snapshot(&view);
    return view.alive && view.lag_ms < 2000 && view.storage[1].known &&
           view.storage[1].state < 3 && view.queued[1] < LOGGER_AUDIT_RECORDS - 8;
}

int logger_stop(unsigned timeout_ms)
{
    if (!logger.active) return 0;
    atomic_store(&logger.stopping, 1);
    wake_worker();
    uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000;
    int joined = 0;
    while (mono_ns() < deadline) {
        int rc = pthread_tryjoin_np(logger.thread, NULL);
        if (!rc) { joined = 1; break; }
        if (rc != EBUSY) { errno = rc; return -1; }
        struct timespec delay = {.tv_nsec = 1000000};
        nanosleep(&delay, NULL);
    }
    /* Caller must finish BPF cleanup and _Exit on timeout. Joining or invoking
     * libc exit while a worker holds a stdio lock can block without a bound. */
    if (!joined) { errno = ETIMEDOUT; return -1; }
    for (unsigned id = 0; id < 2; id++) fclose(logger.streams[id]);
    close(logger.wake);
    pthread_mutex_destroy(&logger.cache_lock);
    logger.active = 0;
    if (atomic_load(&logger.close_error) || atomic_load(&logger.record_error)) { errno = EIO; return -1; }
    if (atomic_load(&logger.queue[0].dropped) || atomic_load(&logger.queue[1].dropped)) {
        errno = ENOBUFS;
        return -1;
    }
    return 0;
}
