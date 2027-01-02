#ifndef LAPIS_USER_TELEMETRY_H
#define LAPIS_USER_TELEMETRY_H
#define LAPIS_LOG_ARCHIVES 4

#include <stddef.h>
#include "daemon_state.h"

void reopen_logs(void);
int start_async_logs(void);
int stop_async_logs(unsigned timeout_ms);
void telemetry_flush(FILE *stream);
int telemetry_begin_record(FILE *stream);
void maintain_logs(void);
const char *logging_problem(void);
void format_storage_json(char *out, size_t size);
/* Single source of truth for GET acl-logs limit= (CLI, ctl_query.c, telemetry.c). */
#define LAPIS_ACL_LOGS_MAX_LIMIT 512U
int open_event_log(const char *path, int standby, int replace);
int open_audit_log(void);
int read_verdict_totals(__u64 totals[5]);
void reset_telemetry_health(void);
int format_directional_verdicts(char *buf, size_t size);
const char *telemetry_problem(const struct tstate *ts);
void emit_verdict(unsigned long long epoch);
void emit_verdict_ex(unsigned long long epoch, unsigned if0, unsigned if1, double att_override);
int on_event(void *ctx, void *data, size_t len);
void acl_log_ring_reset(void);
__u64 acl_log_ring_dropped(void);
int acl_log_ring_query(__u64 after_seq, __u32 limit, char *out, size_t out_sz);
int traffic_hist_format(char *out, size_t out_sz);
void health(struct bpf_map *tsmap, int enforce, int degraded_only, double window_s);

#endif /* LAPIS_USER_TELEMETRY_H */
