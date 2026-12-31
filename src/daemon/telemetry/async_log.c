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
struct record_builder { size_t used; int overflow, active; char data[LOGGER_RECORD_BYTES]; };
struct log_worker {
    unsigned id;
    int wake, started;
    pthread_t thread;
    _Atomic unsigned reopen, alive;
    _Atomic int close_error, record_error;
    _Atomic uint64_t progress_ns;
};

static struct {
    _Atomic unsigned active, stopping;
    pthread_mutex_t cache_lock;
    struct log_worker workers[2];
    struct record_queue queue[2];
    struct log_record events[LOGGER_EVENT_RECORDS], audits[LOGGER_AUDIT_RECORDS];
    struct record_builder builder[2];
    FILE *streams[2];
    struct logger_storage cache[3], previous[3];
    uint64_t cache_ns[3], previous_ns[3];
    struct logger_ops ops;
} logger;

static void wake_worker(struct log_worker *worker)
{
    uint64_t one = 1;
    ssize_t rc;
    do {
        rc = write(worker->wake, &one, sizeof(one));
    } while (rc < 0 && errno == EINTR); /* EAGAIN coalesces wakeups. */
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

static int consume(struct log_worker *worker)
{
    unsigned id = worker->id;
    struct record_queue *queue = &logger.queue[id];
    uint64_t tail = atomic_load_explicit(&queue->tail, memory_order_relaxed);
    if (tail == atomic_load_explicit(&queue->head, memory_order_acquire)) return 0;
    struct log_record *record = &queue->records[tail % queue->capacity];
    /* Keep the slot occupied while I/O is in flight. The producer can never
     * overwrite the record, including when a filesystem blocks indefinitely. */
    if (logger.ops.record(id, record->data, record->len))
        atomic_store(&worker->record_error, 1);
    atomic_store_explicit(&queue->tail, tail + 1, memory_order_release);
    atomic_store(&worker->progress_ns, mono_ns());
    return 1;
}

static void sample_storage(unsigned id)
{
    struct logger_storage sample = {};
    logger.ops.sample(id, &sample);
    pthread_mutex_lock(&logger.cache_lock);
    logger.cache[id] = sample;
    logger.cache_ns[id] = mono_ns();
    pthread_mutex_unlock(&logger.cache_lock);
}

static void *run_worker(void *arg)
{
    struct log_worker *worker = arg;
    if (!atomic_load(&logger.active)) {
        /* Startup publishes both workers together. On partial startup failure
         * the caller still owns the streams, so do not invoke any callbacks. */
        struct pollfd pfd = {.fd = worker->wake, .events = POLLIN};
        while (poll(&pfd, 1, -1) < 0 && errno == EINTR) {}
        if (!atomic_load(&logger.active)) return NULL;
    }
    uint64_t next_sample = 0;
    for (;;) {
        atomic_store(&worker->progress_ns, mono_ns());
        int reopen = atomic_exchange(&worker->reopen, 0);
        logger.ops.maintenance(worker->id, reopen);
        if (!atomic_load(&logger.stopping)) {
            uint64_t now = mono_ns();
            if (now >= next_sample || reopen) {
                sample_storage(worker->id);
                if (worker->id == 0) sample_storage(2);
                next_sample = mono_ns() + L_NS;
            }
        }
        if (consume(worker)) continue;
        if (atomic_load(&logger.stopping)) break;
        struct pollfd pfd = {.fd = worker->wake, .events = POLLIN};
        int rc = poll(&pfd, 1, 250);
        if (rc < 0 && errno != EINTR) break;
        if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
        uint64_t value;
        if (rc > 0) { ssize_t drained = read(worker->wake, &value, sizeof(value)); (void)drained; }
    }
    atomic_store(&worker->alive, 0);
    atomic_store(&worker->close_error, logger.ops.close(worker->id));
    return NULL;
}

static void release_workers(void)
{
    for (unsigned id = 0; id < 2; id++) {
        if (logger.streams[id]) {
            fclose(logger.streams[id]);
            logger.streams[id] = NULL;
        }
        if (logger.workers[id].wake >= 0) {
            close(logger.workers[id].wake);
            logger.workers[id].wake = -1;
        }
    }
    pthread_mutex_destroy(&logger.cache_lock);
}

int logger_start(const struct logger_ops *ops)
{
    if (logger.active) { errno = EBUSY; return -1; }
    memset(&logger, 0, sizeof(logger));
    logger.ops = *ops;
    logger.queue[0].capacity = LOGGER_EVENT_RECORDS;
    logger.queue[0].records = logger.events;
    logger.queue[1].capacity = LOGGER_AUDIT_RECORDS;
    logger.queue[1].records = logger.audits;
    for (unsigned id = 0; id < 2; id++) logger.workers[id].wake = -1;
    int rc = pthread_mutex_init(&logger.cache_lock, NULL);
    if (rc) { errno = rc; return -1; }
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        worker->id = id;
        worker->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (worker->wake < 0) goto fail;
        cookie_io_functions_t io = {.write = build_record};
        logger.streams[id] = fopencookie(&logger.builder[id], "w", io);
        if (!logger.streams[id] || setvbuf(logger.streams[id], NULL, _IONBF, 0)) goto fail;
        atomic_store(&worker->progress_ns, mono_ns());
        atomic_store(&worker->alive, 1);
        rc = pthread_create(&worker->thread, NULL, run_worker, worker);
        if (rc) { errno = rc; goto fail; }
        worker->started = 1;
    }
    logger.active = 1;
    for (unsigned id = 0; id < 2; id++) wake_worker(&logger.workers[id]);
    /* Wait briefly for worker 1's initial storage sample so logger_audit_ready()
     * does not fail-close legitimate control commands right after startup. */
    uint64_t ready_wait = mono_ns() + 50000000ULL;
    while (!logger_audit_ready() && mono_ns() < ready_wait) {
        struct timespec pause_ts = {.tv_nsec = 500000};
        nanosleep(&pause_ts, NULL);
    }
    return 0;

fail:
    rc = errno;
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        if (!worker->started) continue;
        wake_worker(worker);
        pthread_join(worker->thread, NULL);
    }
    release_workers();
    errno = rc;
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
    if (!logger.active || id >= 2) return 0;
    struct record_builder *builder = &logger.builder[id];
    struct record_queue *queue = &logger.queue[id];
    if (builder->active && (builder->used || builder->overflow))
        atomic_fetch_add(&queue->dropped, 1);
    builder->used = 0;
    builder->overflow = 0;
    builder->active = 0;
    if (reserve >= queue->capacity) {
        atomic_fetch_add(&queue->dropped, 1);
        return 0;
    }
    uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
    uint64_t tail = atomic_load_explicit(&queue->tail, memory_order_acquire);
    uint64_t queued = head >= tail ? (head - tail) : queue->capacity;
    if (!atomic_load(&logger.workers[id].alive) || atomic_load(&logger.stopping) ||
        queued >= (uint64_t)(queue->capacity - reserve)) {
        atomic_fetch_add(&queue->dropped, 1);
        return 0;
    }
    builder->active = 1;
    clearerr(logger.streams[id]);
    return 1;
}

int logger_begin(unsigned id)
{
    return logger_begin_reserved(id, 0);
}

void logger_submit(unsigned id)
{
    if (!logger.active || id >= 2) return;
    struct record_builder *builder = &logger.builder[id];
    if (!builder->active) return;
    builder->active = 0;
    size_t used = builder->used;
    int overflow = builder->overflow;
    builder->used = 0;
    builder->overflow = 0;
    struct record_queue *queue = &logger.queue[id];
    uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
    uint64_t tail = atomic_load_explicit(&queue->tail, memory_order_acquire);
    uint64_t queued = head >= tail ? (head - tail) : queue->capacity;
    if (!overflow && !used && !ferror(logger.streams[id])) return;
    if (overflow || used > sizeof(builder->data) || ferror(logger.streams[id]) ||
        !atomic_load(&logger.workers[id].alive) || queued >= queue->capacity) {
        atomic_fetch_add(&queue->dropped, 1);
        return;
    }
    struct log_record *record = &queue->records[head % queue->capacity];
    memcpy(record->data, builder->data, used);
    record->len = used;
    atomic_store_explicit(&queue->head, head + 1, memory_order_release);
    wake_worker(&logger.workers[id]);
}

void logger_reopen(void)
{
    if (!atomic_load(&logger.active)) return;
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        atomic_store(&worker->reopen, 1);
        wake_worker(worker);
    }
}

void logger_snapshot(struct logger_view *view)
{
    if (!view) return;
    memset(view, 0, sizeof(*view));
    if (!logger.active) return;
    /* Never wait for a worker, including if it is descheduled while copying. */
    if (!pthread_mutex_trylock(&logger.cache_lock)) {
        memcpy(logger.previous, logger.cache, sizeof(logger.previous));
        memcpy(logger.previous_ns, logger.cache_ns, sizeof(logger.previous_ns));
        pthread_mutex_unlock(&logger.cache_lock);
    }
    memcpy(view->storage, logger.previous, sizeof(view->storage));
    uint64_t now = mono_ns();
    for (unsigned id = 0; id < 3; id++) {
        if (!logger.previous_ns[id])
            view->age_ms[id] = UINT64_MAX;
        else
            view->age_ms[id] = now >= logger.previous_ns[id] ? (now - logger.previous_ns[id]) / 1000000 : 0;
    }
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        uint64_t progress = atomic_load(&worker->progress_ns);
        view->lag_ms[id] = now >= progress ? (now - progress) / 1000000 : 0;
        view->alive[id] = atomic_load(&worker->alive);
        struct record_queue *queue = &logger.queue[id];
        uint64_t head = atomic_load_explicit(&queue->head, memory_order_relaxed);
        uint64_t tail = atomic_load_explicit(&queue->tail, memory_order_acquire);
        view->queued[id] = head >= tail ? (head - tail) : 0;
        view->dropped[id] = atomic_load(&queue->dropped);
        view->storage[id].dropped_records += view->dropped[id];
    }
}

const char *logger_problem(void)
{
    if (!logger.active) return NULL;
    struct logger_view view;
    logger_snapshot(&view);
    if (!view.alive[0] || !view.alive[1]) return "log_worker_unavailable";
    if (view.lag_ms[0] >= 2000 || view.lag_ms[1] >= 2000) return "log_worker_stalled";
    if (view.queued[0] >= LOGGER_EVENT_RECORDS || view.queued[1] >= LOGGER_AUDIT_RECORDS) return "log_queue_full";
    if (view.storage[0].state == 3 || view.storage[1].state == 3) return "log_storage_error";
    return NULL;
}

int logger_audit_ready(void)
{
    if (!logger.active) return 1;
    struct logger_view view;
    logger_snapshot(&view);
    return view.alive[1] && view.lag_ms[1] < 2000 && view.age_ms[1] < 2000 &&
           view.storage[1].known && view.storage[1].state < 3 &&
           view.queued[1] < LOGGER_AUDIT_RECORDS - 8;
}

int logger_audit_confirm_ready(void)
{
    if (!logger.active) return 1;
    struct logger_view view;
    logger_snapshot(&view);
    return view.alive[1] && view.lag_ms[1] < 2000 &&
           view.storage[1].state < 3 &&
           view.queued[1] < LOGGER_AUDIT_RECORDS - 8;
}

int logger_stop(unsigned timeout_ms)
{
    if (!logger.active) return 0;
    for (unsigned id = 0; id < 2; id++) {
        struct record_builder *builder = &logger.builder[id];
        if (builder->active && (builder->used || builder->overflow))
            atomic_fetch_add(&logger.queue[id].dropped, 1);
        builder->active = 0;
        builder->used = 0;
        builder->overflow = 0;
    }
    atomic_store(&logger.stopping, 1);
    for (unsigned id = 0; id < 2; id++) wake_worker(&logger.workers[id]);
    uint64_t deadline = mono_ns() + (uint64_t)timeout_ms * 1000000;
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        while (worker->started) {
            int rc = pthread_tryjoin_np(worker->thread, NULL);
            if (!rc) { worker->started = 0; break; }
            if (rc != EBUSY) { errno = rc; return -1; }
            /* Caller must finish BPF cleanup and _Exit on timeout. */
            if (mono_ns() >= deadline) { errno = ETIMEDOUT; return -1; }
            struct timespec delay = {.tv_nsec = 1000000};
            nanosleep(&delay, NULL);
        }
    }
    release_workers();
    logger.active = 0;
    for (unsigned id = 0; id < 2; id++) {
        struct log_worker *worker = &logger.workers[id];
        if (atomic_load(&worker->close_error) || atomic_load(&worker->record_error)) { errno = EIO; return -1; }
    }
    if (atomic_load(&logger.queue[0].dropped) || atomic_load(&logger.queue[1].dropped)) {
        errno = ENOBUFS;
        return -1;
    }
    return 0;
}
