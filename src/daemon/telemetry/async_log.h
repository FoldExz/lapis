#ifndef LAPIS_ASYNC_LOG_H
#define LAPIS_ASYNC_LOG_H
#include <stdint.h>
#include <stdio.h>

#define LOGGER_RECORD_BYTES 8192
#define LOGGER_EVENT_RECORDS 256
#define LOGGER_AUDIT_RECORDS 128

struct logger_storage {
    uint64_t bytes, available_bytes, total_bytes, available_inodes, total_inodes;
    uint64_t write_errors, reopen_errors, rotations, dropped_records;
    unsigned known, state;
};
struct logger_view {
    struct logger_storage storage[3];
    uint64_t queued[2], dropped[2], age_ms[3], lag_ms[2];
    unsigned alive[2];
};
struct logger_ops {
    /* Return nonzero when this record was lost; recovery cannot undo loss. */
    int (*record)(unsigned, const char *, size_t);
    void (*maintenance)(unsigned, int);
    void (*sample)(unsigned, struct logger_storage *);
    int (*close)(unsigned);
};
/* One producer/control thread owns begin, submit, status and lifecycle calls.
 * Each worker owns one sink. The event worker also samples config storage. */
int logger_start(const struct logger_ops *ops);
int logger_active(void);
FILE *logger_stream(unsigned id);
int logger_stream_id(FILE *stream);
int logger_begin(unsigned id);
int logger_begin_reserved(unsigned id, unsigned reserve);
void logger_submit(unsigned id);
void logger_reopen(void);
void logger_snapshot(struct logger_view *view);
const char *logger_problem(void);
int logger_audit_ready(void);
int logger_audit_confirm_ready(void);
int logger_stop(unsigned timeout_ms);
#endif
