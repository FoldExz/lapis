#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include "cfg_store.h"
#include "telemetry.h"
#include "async_log.h"

static const char *EVNAME[] = { "", "window", "mode", "block", "summary", "v5_src" };

enum { LOG_EVENT, LOG_AUDIT, LOG_COUNT };
#define LOG_ARCHIVES LAPIS_LOG_ARCHIVES
#define EVENT_LOG_BYTES (50ULL << 20)
#define AUDIT_LOG_BYTES (10ULL << 20)
static struct {
	__u64 write_errors, reopen_errors, rotations, dropped_records;
	int rotation_failed;
} log_health[LOG_COUNT];
static double next_log_maintenance[LOG_COUNT];
static pthread_mutex_t log_identity_lock = PTHREAD_MUTEX_INITIALIZER;
static struct stat log_identity[LOG_COUNT], log_pending_identity[LOG_COUNT];
static int event_needs_boundary;
static int rotate_log(const char *path, FILE **stream, __u64 limit);
static FILE *disk_streams[LOG_COUNT];
static struct {
	int dirfd;
	char name[PATH_MAX];
} disk_paths[LOG_COUNT];
static int async_mode;
static FILE **sink(unsigned id)
{
	return async_mode ? &disk_streams[id] : id == LOG_EVENT ? &log_file : &audit_file;
}
const char *logging_problem(void)
{
	if (async_mode) return logger_problem();
	if (log_file && ferror(log_file)) return "event_log_write_failed";
	if (audit_file && ferror(audit_file)) return "audit_log_write_failed";
	if (log_health[LOG_EVENT].rotation_failed || log_health[LOG_AUDIT].rotation_failed)
		return "log_rotation_failed";
	return NULL;
}

static int begin_disk_record(FILE *stream, unsigned id)
{
	if (!stream) return 0;
	if (ferror(stream) || log_health[id].rotation_failed) {
		log_health[id].dropped_records++;
		return 0;
	}
	if (id == LOG_EVENT && event_needs_boundary) {
		event_needs_boundary = 0;
		if (fputc('\n', stream) == EOF) {
			log_health[id].write_errors++;
			log_health[id].dropped_records++;
			return 0;
		}
	}
	return 1;
}

static int begin_record(FILE *stream, unsigned reserve)
{
	if (!stream) return 0;
	int proxy = logger_stream_id(stream);
	if (proxy >= 0) return logger_begin_reserved((unsigned)proxy, reserve);
	return begin_disk_record(stream, stream == audit_file ? LOG_AUDIT : LOG_EVENT);
}

int telemetry_begin_record(FILE *stream)
{
	return begin_record(stream, stream == log_file ? 32 : 0);
}

static void flush_disk_record(FILE *stream, unsigned id)
{
	if (fflush(stream) || ferror(stream)) {
		log_health[id].write_errors++;
		log_health[id].dropped_records++;
		return;
	}
	__u64 limit = id == LOG_EVENT ? EVENT_LOG_BYTES : AUDIT_LOG_BYTES;
	off_t offset = ftello(stream);
	if (offset < 0 || (__u64)offset < limit || log_health[id].rotation_failed) return;
	FILE **current = sink(id);
	int rotated = rotate_log(id == LOG_EVENT ? log_path : audit_path, current, limit);
	log_health[id].rotation_failed = rotated < 0;
	if (rotated < 0) log_health[id].reopen_errors++;
	if (rotated > 0) log_health[id].rotations++;
}

void telemetry_flush(FILE *stream)
{
	if (!stream) return;
	int proxy = logger_stream_id(stream);
	if (proxy >= 0) { logger_submit((unsigned)proxy); return; }
	flush_disk_record(stream, stream == audit_file ? LOG_AUDIT : LOG_EVENT);
}

static struct {
	__u32 event_drops, valid_classes;
	__u64 loss_seen_ns, window_epoch, window_start_ns, clean_start_ns;
	int verdict_failed;
} telemetry_state;

void reset_telemetry_health(void)
{
	memset(&telemetry_state, 0, sizeof(telemetry_state));
	last_window_at = 0;
	__u32 zero = 0;
	struct tstate ts;
	/* Pinned counters include event losses from earlier attachments. */
	if (ts_fd >= 0 && !bpf_map_lookup_elem(ts_fd, &zero, &ts))
		telemetry_state.event_drops = ts.ev_drops;
}

const char *telemetry_problem(const struct tstate *ts)
{
	if (ts->ev_drops != telemetry_state.event_drops) {
		telemetry_state.event_drops = ts->ev_drops;
		telemetry_state.loss_seen_ns = mono_ns();
	}
	if (telemetry_state.loss_seen_ns && telemetry_state.clean_start_ns < telemetry_state.loss_seen_ns)
		return "ring buffer events lost";
	if (ts->invalid_run) return "invalid timer windows observed";
	if (telemetry_state.verdict_failed) return "verdict counters unavailable";
	return NULL;
}

static void note_valid_window(const struct lapis_event *event)
{
	if (event->cls >= C_N) return;
	if (event->epoch != telemetry_state.window_epoch || event->start_ns != telemetry_state.window_start_ns) {
		telemetry_state.window_epoch = event->epoch;
		telemetry_state.window_start_ns = event->start_ns;
		telemetry_state.valid_classes = 0;
	}
	if (!event->valid) return;
	telemetry_state.valid_classes |= 1U << event->cls;
	if (telemetry_state.valid_classes != (1U << C_N) - 1) return;
	telemetry_state.clean_start_ns = event->start_ns;
	__u32 zero = 0;
	struct tstate ts;
	if (ts_fd >= 0 && !bpf_map_lookup_elem(ts_fd, &zero, &ts))
		(void)telemetry_problem(&ts);
}

/* Opt-in group read for the dedicated console service. Only update the
 * already verified file descriptor, including every newly rotated stream. */
static int allow_console_read(int fd)
{
	return console_logs && (fchown(fd, (uid_t)-1, getegid()) || fchmod(fd, 0640)) ? -1 : 0;
}

static FILE *open_log_at(int dirfd, const char *path, int flags, const char *mode)
{
	/* A rotation can leave a different inode at the path. Check the opened
	 * inode and never let a FIFO stall the control loop. */
	int fd = openat(dirfd, path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (flags & ~O_TRUNC), 0600);
	if (fd < 0) return NULL;
	struct stat st;
	int saved;
	if (fstat(fd, &st)) goto fail;
	if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
		errno = EINVAL;
		goto fail;
	}
	if (allow_console_read(fd) || ((flags & O_TRUNC) && ftruncate(fd, 0))) goto fail;
	FILE *stream = fdopen(fd, mode);
	if (stream) return stream;

fail:
	saved = errno;
	close(fd);
	errno = saved;
	return NULL;
}

static FILE *open_log_stream(const char *path, int flags, const char *mode)
{
	return open_log_at(AT_FDCWD, path, flags, mode);
}

static int log_paths_conflict(FILE *events, FILE *audit)
{
	if (!events || !audit) return 0;
	struct stat event_info, audit_info, archive_info;
	if (fstat(fileno(events), &event_info) || fstat(fileno(audit), &audit_info)) return 1;
	if (event_info.st_ino == audit_info.st_ino && event_info.st_dev == audit_info.st_dev) return 1;
	const char *paths[] = {log_path, audit_path};
	const struct stat *others[] = {&audit_info, &event_info};
	for (unsigned id = 0; id < LOG_COUNT; id++) {
		for (int index = 1; index <= LOG_ARCHIVES; index++) {
			char archive[PATH_MAX];
			if (snprintf(archive, sizeof(archive), "%s.lapis-%d", paths[id], index) >= (int)sizeof(archive))
				return 1;
			if (!lstat(archive, &archive_info) &&
			    archive_info.st_ino == others[id]->st_ino && archive_info.st_dev == others[id]->st_dev)
				return 1;
		}
	}
	return 0;
}

static int same_inode(const struct stat *a, const struct stat *b)
{
	return a->st_ino && a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

static int reserve_log_identity(unsigned id, FILE *stream)
{
	struct stat info = {};
	if (stream && fstat(fileno(stream), &info)) return -1;
	pthread_mutex_lock(&log_identity_lock);
	int conflict = same_inode(&info, &log_identity[id ^ 1]) ||
	               same_inode(&info, &log_pending_identity[id ^ 1]);
	if (!conflict) log_pending_identity[id] = info;
	pthread_mutex_unlock(&log_identity_lock);
	if (conflict) { errno = EINVAL; return -1; }
	return 0;
}

static void finish_log_identity(unsigned id, int replace)
{
	pthread_mutex_lock(&log_identity_lock);
	if (replace) log_identity[id] = log_pending_identity[id];
	log_pending_identity[id] = (struct stat){};
	pthread_mutex_unlock(&log_identity_lock);
}

static int log_dirfd(unsigned id)
{
	return async_mode ? disk_paths[id].dirfd : AT_FDCWD;
}

static const char *log_leaf(unsigned id, const char *path)
{
	return async_mode ? disk_paths[id].name : path;
}

static int reopen_log(const char *path, FILE **stream)
{
	if (!path[0]) return 0;
	unsigned id = stream == sink(LOG_AUDIT) ? LOG_AUDIT : LOG_EVENT;
	FILE *updated = open_log_at(log_dirfd(id), log_leaf(id, path), O_APPEND, "a");
	if (!updated) return -1;
	if (!async_mode && log_paths_conflict(id == LOG_EVENT ? updated : *sink(LOG_EVENT),
	                                     id == LOG_AUDIT ? updated : *sink(LOG_AUDIT))) {
		errno = EINVAL;
		goto fail;
	}
	if (async_mode && reserve_log_identity(id, updated)) goto fail;
	/* A failed write may have left an incomplete JSONL record. */
	if (*stream && ferror(*stream) && (fputc('\n', updated) == EOF || fflush(updated))) {
		if (async_mode) finish_log_identity(id, 0);
		goto fail;
	}
	if (*stream) fclose(*stream);
	*stream = updated;
	if (async_mode) finish_log_identity(id, 1);
	return 0;

fail: {
	int saved = errno;
	fclose(updated);
	errno = saved;
	return -1;
}
}

/* A failed log rotation leaves the previous streams usable. */
void reopen_logs(void)
{
	if (async_mode) {
		logger_reopen();
		ctl_peer_valid = 0;
		audit("log-reopen", "queued");
		return;
	}
	int event_rc = reopen_log(log_path, &log_file);
	int audit_rc = reopen_log(audit_path, &audit_file);
	if (event_rc) log_health[LOG_EVENT].reopen_errors++;
	if (audit_rc) log_health[LOG_AUDIT].reopen_errors++;
	ctl_peer_valid = 0;
	audit("log-reopen", event_rc || audit_rc ? "partial-error" : "accepted");
}

static int rotate_log(const char *path, FILE **stream, __u64 limit)
{
	if (!path[0] || !*stream) return 0;
	unsigned id = stream == sink(LOG_AUDIT) ? LOG_AUDIT : LOG_EVENT;
	int dirfd = log_dirfd(id);
	path = log_leaf(id, path);
	struct stat opened, current;
	if (fstat(fileno(*stream), &opened)) return -1;
	if ((__u64)opened.st_size < limit) return 0;
	if (fstatat(dirfd, path, &current, AT_SYMLINK_NOFOLLOW) || !S_ISREG(current.st_mode) || current.st_nlink != 1 ||
	    current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) {
		errno = ESTALE;
		return -1;
	}
	char previous[PATH_MAX], next[PATH_MAX];
	for (int index = 1; index <= LOG_ARCHIVES; index++) {
		if (snprintf(next, sizeof(next), "%s.lapis-%d", path, index) >= (int)sizeof(next)) {
			errno = ENAMETOOLONG;
			return -1;
		}
		if (!fstatat(dirfd, next, &current, AT_SYMLINK_NOFOLLOW)) {
			pthread_mutex_lock(&log_identity_lock);
			int conflict = async_mode && (same_inode(&current, &log_identity[id ^ 1]) ||
			                              same_inode(&current, &log_pending_identity[id ^ 1]));
			pthread_mutex_unlock(&log_identity_lock);
			if (conflict || !S_ISREG(current.st_mode) || current.st_nlink != 1) {
				errno = EINVAL;
				return -1;
			}
		} else if (errno != ENOENT) return -1;
	}
	for (int index = LOG_ARCHIVES; index > 1; index--) {
		if (snprintf(previous, sizeof(previous), "%s.lapis-%d", path, index - 1) >= (int)sizeof(previous) ||
		    snprintf(next, sizeof(next), "%s.lapis-%d", path, index) >= (int)sizeof(next)) {
			errno = ENAMETOOLONG;
			return -1;
		}
		if (renameat(dirfd, previous, dirfd, next) && errno != ENOENT) return -1;
	}
	if (snprintf(next, sizeof(next), "%s.lapis-1", path) >= (int)sizeof(next)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (renameat(dirfd, path, dirfd, next)) return -1;
	if (reopen_log(path, stream)) {
		int saved = errno;
		/* Retain the still-open old log even if restoring its name fails. */
		if (faccessat(dirfd, path, F_OK, AT_SYMLINK_NOFOLLOW) && errno == ENOENT) (void)renameat(dirfd, next, dirfd, path);
		errno = saved;
		return -1;
	}
	if (stream == sink(LOG_EVENT)) event_needs_boundary = 0;
	return 1;
}

static void maintain_sink(unsigned id, int reopen)
{
	double now = mono();
	if (!reopen && now < next_log_maintenance[id]) return;
	next_log_maintenance[id] = now + 5.0;
	FILE **stream = sink(id);
	if (!*stream) return;
	const char *path = id == LOG_EVENT ? log_path : audit_path;
	__u64 limit = id == LOG_EVENT ? EVENT_LOG_BYTES : AUDIT_LOG_BYTES;
	if ((reopen || ferror(*stream)) && reopen_log(path, stream)) {
		log_health[id].reopen_errors++;
		return;
	}
	int rotated = rotate_log(path, stream, limit);
	log_health[id].rotation_failed = rotated < 0;
	if (rotated < 0) log_health[id].reopen_errors++;
	if (rotated > 0) log_health[id].rotations++;
}

void maintain_logs(void)
{
	if (async_mode) return;
	for (unsigned id = 0; id < LOG_COUNT; id++) maintain_sink(id, 0);
}

static void sample_storage(struct logger_storage *sample, int fd, int id)
{
	memset(sample, 0, sizeof(*sample));
	struct statvfs fs;
	struct stat info;
	int known = fd >= 0 && !fstatvfs(fd, &fs) && !fstat(fd, &info);
	int failed = id >= 0 && ((*sink((unsigned)id) && ferror(*sink((unsigned)id))) || log_health[id].rotation_failed);
	sample->state = failed ? 3 : 1;
	sample->known = known;
	if (known) {
		if (!fs.f_bavail || (fs.f_files && !fs.f_favail) || (fs.f_flag & ST_RDONLY)) sample->state = 3;
		else if (!failed) sample->state = (fs.f_bavail <= fs.f_blocks / 20 ||
		         (__u64)fs.f_bavail * fs.f_frsize < (64ULL << 20) ||
		         (fs.f_files && fs.f_favail <= fs.f_files / 20)) ? 2 : 0;
		sample->bytes = info.st_size;
		sample->available_bytes = (__u64)fs.f_bavail * fs.f_frsize;
		sample->total_bytes = (__u64)fs.f_blocks * fs.f_frsize;
		sample->available_inodes = fs.f_favail;
		sample->total_inodes = fs.f_files;
	}
	if (id >= 0) {
		sample->write_errors = log_health[id].write_errors;
		sample->reopen_errors = log_health[id].reopen_errors;
		sample->rotations = log_health[id].rotations;
		sample->dropped_records = log_health[id].dropped_records;
	}
}

static int append_storage_sample(char *out, size_t size, size_t *used, const char *name,
                                const struct logger_storage *sample, int id, const struct logger_view *view)
{
	const char *states[] = {"ok", "unknown", "warning", "error"};
	unsigned state = sample->state;
	int persistence_error = id < 0 ? config_persistence_errno() : 0;
	if (persistence_error) state = 3;
	if (!sample->known && state < 1) state = 1;
	unsigned sample_id = id < 0 ? LOG_COUNT : (unsigned)id;
	if (view && view->age_ms[sample_id] >= 2000 && state < 1) state = 1;
	if (view && id >= 0 && (view->lag_ms[id] >= 2000 || !view->alive[id]) && state < 2) state = 2;
	unsigned capacity = id == LOG_EVENT ? LOGGER_EVENT_RECORDS : LOGGER_AUDIT_RECORDS;
	if (view && id >= 0 && view->queued[id] >= capacity) state = 3;
	lapis_appendf(out, size, used, NULL, "\"%s\":{\"state\":\"%s\"", name, states[state]);
	if (id < 0)
		lapis_appendf(out, size, used, NULL, ",\"persistence_errno\":%d,\"persistence_error\":\"%s\"",
		              persistence_error, config_persistence_error_name(persistence_error));
	if (sample->known)
		lapis_appendf(out, size, used, NULL,
		              ",\"bytes\":%llu,\"available_bytes\":%llu,\"total_bytes\":%llu,"
		              "\"available_inodes\":%llu,\"total_inodes\":%llu",
		              (unsigned long long)sample->bytes, (unsigned long long)sample->available_bytes,
		              (unsigned long long)sample->total_bytes,
		              (unsigned long long)sample->available_inodes, (unsigned long long)sample->total_inodes);
	if (id >= 0)
		lapis_appendf(out, size, used, NULL, ",\"write_errors\":%llu,\"reopen_errors\":%llu,\"rotations\":%llu,\"dropped_records\":%llu",
		              (unsigned long long)sample->write_errors,
		              (unsigned long long)sample->reopen_errors,
		              (unsigned long long)sample->rotations,
		              (unsigned long long)sample->dropped_records);
	if (view) {
		lapis_appendf(out, size, used, NULL, ",\"sample_age_ms\":%llu", (unsigned long long)view->age_ms[sample_id]);
		if (id >= 0) lapis_appendf(out, size, used, NULL,
		                         ",\"queued_records\":%llu,\"queue_capacity\":%u,\"worker_lag_ms\":%llu",
		                         (unsigned long long)view->queued[id], capacity, (unsigned long long)view->lag_ms[id]);
	}
	lapis_appendf(out, size, used, NULL, "}");
	return (int)state;
}

static void disk_sample(unsigned id, struct logger_storage *sample)
{
	if (id < LOG_COUNT) {
		FILE *stream = *sink(id);
		sample_storage(sample, stream ? fileno(stream) : -1, (int)id);
		return;
	}
	char config_dir[PATH_MAX];
	snprintf(config_dir, sizeof(config_dir), "%s", config_path);
	char *slash = strrchr(config_dir, '/');
	if (slash == config_dir) slash[1] = '\0';
	else if (slash) *slash = '\0';
	else strcpy(config_dir, ".");
	int cfg_fd = config_path[0] ? open(config_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW) : -1;
	sample_storage(sample, cfg_fd, -1);
	if (cfg_fd >= 0) close(cfg_fd);
}

void format_storage_json(char *out, size_t size)
{
	struct logger_view view;
	struct logger_storage samples[3];
	if (async_mode) { logger_snapshot(&view); memcpy(samples, view.storage, sizeof(samples)); }
	else for (unsigned id = 0; id < 3; id++) disk_sample(id, &samples[id]);
	char fields[3072];
	size_t used = 0;
	fields[0] = '\0';
	const char *names[] = {"event", "audit", "config"};
	int worst = 0;
	for (int id = 0; id < 3; id++) {
		if (id) lapis_appendf(fields, sizeof(fields), &used, NULL, ",");
		int state = append_storage_sample(fields, sizeof(fields), &used, names[id], &samples[id], id < 2 ? id : -1,
		                                  async_mode ? &view : NULL);
		if (state > worst) worst = state;
	}
	const char *states[] = {"ok", "unknown", "warning", "error"};
	snprintf(out, size, "OK {\"state\":\"%s\",%s}\n", states[worst], fields);
}

static int disk_record(unsigned id, const char *data, size_t len)
{
	FILE *stream = *sink(id);
	if (!begin_disk_record(stream, id)) return -1;
	__u64 dropped_before = log_health[id].dropped_records;
	if (fwrite(data, 1, len, stream) != len) {
		log_health[id].write_errors++;
		log_health[id].dropped_records++;
		return -1;
	}
	flush_disk_record(stream, id);
	/* flush may rotate and close stream. Compare worker-owned loss counters
	 * instead of inspecting the possibly replaced FILE after the call. */
	return log_health[id].dropped_records != dropped_before ? -1 : 0;
}

static int disk_close(unsigned id)
{
	FILE **stream = sink(id);
	int failed = *stream && fclose(*stream);
	*stream = NULL;
	if (disk_paths[id].dirfd >= 0) close(disk_paths[id].dirfd);
	return failed;
}

static int open_disk_dir(unsigned id, const char *path)
{
	if (!path[0]) return 0;
	char parent[PATH_MAX];
	snprintf(parent, sizeof(parent), "%s", path);
	char *slash = strrchr(parent, '/');
	const char *base = strrchr(path, '/');
	snprintf(disk_paths[id].name, sizeof(disk_paths[id].name), "%s", base ? base + 1 : path);
	if (!slash) strcpy(parent, ".");
	else if (slash == parent) slash[1] = '\0';
	else *slash = '\0';
	disk_paths[id].dirfd = open(parent, O_PATH | O_DIRECTORY | O_CLOEXEC);
	return disk_paths[id].dirfd < 0 ? -1 : 0;
}

int start_async_logs(void)
{
	disk_streams[0] = log_file;
	disk_streams[1] = audit_file;
	memset(log_identity, 0, sizeof(log_identity));
	memset(log_pending_identity, 0, sizeof(log_pending_identity));
	for (unsigned id = 0; id < LOG_COUNT; id++) disk_paths[id].dirfd = -1;
	for (unsigned id = 0; id < LOG_COUNT; id++) {
		if (reserve_log_identity(id, disk_streams[id]) ||
		    open_disk_dir(id, id == LOG_EVENT ? log_path : audit_path)) goto fail;
		finish_log_identity(id, 1);
	}
	async_mode = 1;
	const struct logger_ops ops = {.record = disk_record, .maintenance = maintain_sink,
	                               .sample = disk_sample, .close = disk_close};
	if (logger_start(&ops)) { async_mode = 0; goto fail; }
	log_file = logger_stream(0);
	audit_file = logger_stream(1);
	return 0;

fail: {
	int saved = errno;
	for (unsigned id = 0; id < LOG_COUNT; id++)
		if (disk_paths[id].dirfd >= 0) close(disk_paths[id].dirfd);
	errno = saved;
	return -1;
}
}

int stop_async_logs(unsigned timeout_ms)
{
	if (!async_mode) return 0;
	int rc = logger_stop(timeout_ms);
	if (!logger_active()) { log_file = audit_file = NULL; async_mode = 0; }
	return rc;
}

int open_audit_log(void)
{
	if (ensure_parent_dir(audit_path, 0750)) return -1;
	audit_file = open_log_stream(audit_path, O_APPEND, "a");
	if (audit_file && log_file) {
		if (log_paths_conflict(log_file, audit_file)) {
			fclose(audit_file);
			audit_file = NULL;
			errno = EINVAL;
		}
	}
	return audit_file ? 0 : -1;
}

/* Keep standby sessions restartable without overwriting the previous run. */
int open_event_log(const char *path, int standby, int replace)
{
	size_t path_len = strlen(path);
	if (path_len >= sizeof(log_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memmove(log_path, path, path_len + 1);
	int flags = replace < 0 ? O_APPEND : replace ? O_TRUNC : O_EXCL;
	log_file = open_log_stream(log_path, flags, replace < 0 ? "a" : "w");
	if (log_file) {
		struct stat info;
		event_needs_boundary = replace < 0 && !fstat(fileno(log_file), &info) && info.st_size > 0;
		return 0;
	}
	if (replace || !standby || errno != EEXIST) return -1;

	size_t len = strlen(path);
	const char *suffix = len >= 6 && !strcmp(path + len - 6, ".jsonl") ? ".jsonl" : "";
	int prefix_len = (int)(len - strlen(suffix));
	if (snprintf(log_path, sizeof(log_path), "%.*s.XXXXXX%s", prefix_len, path, suffix) >= (int)sizeof(log_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	int fd = mkostemps(log_path, (int)strlen(suffix), O_CLOEXEC);
	if (fd < 0) return -1;
	log_file = allow_console_read(fd) ? NULL : fdopen(fd, "w");
	if (!log_file) {
		int saved = errno;
		close(fd);
		unlink(log_path);
		errno = saved;
		return -1;
	}
	fprintf(stderr, "Log already exists. Writing this session to %s\n", log_path);
	return 0;
}


/* Sum a PERCPU_ARRAY value over all possible CPUs. */
static int sum_percpu_u64(int fd, __u32 key, __u64 *out)
{
	__u64 *v = calloc((size_t)g_ncpu, sizeof(*v));
	if (!v) return -1;
	int rc = bpf_map_lookup_elem(fd, &key, v);
	if (!rc) { __u64 s = 0; for (int i = 0; i < g_ncpu; i++) s += v[i]; *out = s; }
	free(v);
	return rc;
}

int read_verdict_totals(__u64 totals[5])
{
	if (verdict_fd < 0) return -1;
	for (__u32 action = XDP_ABORTED; action <= XDP_REDIRECT; action++)
		if (sum_percpu_u64(verdict_fd, action, &totals[action])) return -1;
	return 0;
}

/* Snapshot all directions for one verified attachment. A failure omits the
 * complete set so callers never treat missing counters as a measured zero. */
int format_directional_verdicts(char *buf, size_t size)
{
	if (verdict_side_fd < 0 || !g_xdp_attached || !g_ifs[0]) return -1;
	static const char *const names[] = {"outside", "inside", "unknown"};
	static const char *const actions[] = {"aborted", "drop", "pass", "tx", "redirect"};
	size_t used = 0;
	int truncated = 0;
	(void)lapis_appendf(buf, size, &used, &truncated, "{");
	for (unsigned side = 0; side < VERDICT_SIDE_COUNT; side++) {
		unsigned ifindex = side == VERDICT_OUTSIDE ? g_ifs[0] : side == VERDICT_INSIDE ? g_ifs[1] : 0;
		(void)lapis_appendf(buf, size, &used, &truncated, "%s\"%s\":{\"ifindex\":%u",
		                    side ? "," : "", names[side], ifindex);
		for (unsigned action = XDP_ABORTED; action <= XDP_REDIRECT; action++) {
			__u64 count;
			if (sum_percpu_u64(verdict_side_fd, side * LAPIS_VERDICT_STRIDE + action, &count)) return -1;
			(void)lapis_appendf(buf, size, &used, &truncated, ",\"%s\":\"%llu\"",
			                    actions[action], (unsigned long long)count);
		}
		(void)lapis_appendf(buf, size, &used, &truncated, "}");
	}
	(void)lapis_appendf(buf, size, &used, &truncated, "}");
	return truncated ? -1 : 0;
}

/* One record per window: the verdicts LAPIS actually returned (verdict_cnt, independent of every guard and window counter)
 * plus the challenge counters from why_cnt. Values are cumulative since attach; d_* is the change since the previous record.
 * The read happens when the window event is consumed, so it is not aligned to start_ns/end_ns: difference the cumulative
 * counters over a run for exact totals. Report would_drop (window E), each XDP action (including REDIRECT), and challenge_tx separately. */
void emit_verdict(unsigned long long epoch)
{
	if (!begin_record(log_file, 8)) return;
	if (verdict_fd < 0 || why_fd < 0) return;
	__u64 cur[5];
	if (read_verdict_totals(cur)) { telemetry_state.verdict_failed = 1; verdict_errors++; return; }
	struct why_s *w = calloc((size_t)g_ncpu, sizeof(*w));
	if (!w) { telemetry_state.verdict_failed = 1; verdict_errors++; return; }
	__u32 z = 0; __u64 ch_tx = 0, ch_ok = 0, dns_incomplete = 0, dns_budget = 0, mgmt_pass = 0, mgmt_drop = 0;
	__u64 tcp_cps_reject = 0, ml_block_drop = 0, ml_probation_drop = 0;
	__u64 blocklist = 0, rate_budget = 0, udp_guard = 0, strict_invalid = 0;
	telemetry_state.verdict_failed = !!bpf_map_lookup_elem(why_fd, &z, w);
	if (telemetry_state.verdict_failed) verdict_errors++;
	else for (int i = 0; i < g_ncpu; i++) {
		ch_tx += w[i].c[C_TCP * W_N + W_CHALLENGE_TX];
		ch_ok += w[i].c[C_TCP * W_N + W_CHALLENGE_OK];
		dns_incomplete += w[i].c[C_DNS * W_N + W_OBS_DNS_INCOMPLETE];
		dns_budget += w[i].c[C_DNS * W_N + W_PASS_DNS_BUDGET];
		mgmt_pass += w[i].c[C_TCP * W_N + W_PASS_MGMT];
		mgmt_drop += w[i].c[C_TCP * W_N + W_DROP_MGMT];
		tcp_cps_reject += w[i].c[C_TCP * W_N + W_DROP_TCP_CPS];
		/* C_N is the unclassified bucket. UDP guard includes DefDrop and
		 * other W_DROP_GUARD paths, so DefDrop cannot be isolated here. */
		udp_guard += w[i].c[C_UDP * W_N + W_DROP_GUARD];
		for (int k = 0; k <= C_N; k++) {
			const __u64 *why = &w[i].c[k * W_N];
			ml_block_drop += why[W_DROP_ML_BLOCK];
			ml_probation_drop += why[W_DROP_ML_PROBATION];
			blocklist += why[W_DROP_BLOCKED];
			rate_budget += why[W_DROP_L1] + why[W_DROP_L2] + why[W_DROP_L3] + why[W_DROP_L4];
			strict_invalid += why[W_DROP_MALFORMED] + why[W_DROP_SPOOF] + why[W_DROP_BOGON] +
			                  why[W_DROP_FLAGS] + why[W_DROP_ICMPT] + why[W_DROP_FRAG] +
			                  why[W_DROP_PROTO] + why[W_DROP_IPV6_EXT];
		}
	}
	free(w);
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"verdict\",\"epoch\":%llu,\"rx\":%llu,\"pass\":%llu,\"drop\":%llu,\"tx\":%llu,\"aborted\":%llu,\"redirect\":%llu,"
	        "\"d_pass\":%llu,\"d_drop\":%llu,\"d_tx\":%llu,\"d_aborted\":%llu,\"d_redirect\":%llu,\"challenge_tx\":%llu,\"challenge_ok\":%llu,"
	        "\"obs_dns_incomplete\":%llu,\"pass_dns_budget\":%llu,\"mgmt_pass\":%llu,\"mgmt_quota_reject\":%llu,\"tcp_cps_reject\":%llu,"
	        "\"ml_block_drop\":%llu,\"ml_probation_drop\":%llu",
	        mono(), epoch, cur[0] + cur[1] + cur[2] + cur[3] + cur[4], cur[2], cur[1], cur[3], cur[0], cur[4],
	        cur[2] - prev_act[2], cur[1] - prev_act[1], cur[3] - prev_act[3], cur[0] - prev_act[0],
	        cur[4] - prev_act[4], ch_tx, ch_ok, dns_incomplete, dns_budget, mgmt_pass, mgmt_drop, tcp_cps_reject,
	        ml_block_drop, ml_probation_drop);
	char directional[768];
	if (!format_directional_verdicts(directional, sizeof(directional)))
		fprintf(log_file, ",\"directions\":%s", directional);
	log_frame_context(log_file);
	if (!telemetry_state.verdict_failed)
		fprintf(log_file, ",\"policy_matches\":{\"blocklist\":%llu,\"rate_budget\":%llu,\"udp_guard\":%llu,"
		        "\"strict_invalid\":%llu,\"v5_block\":%llu,\"v5_probation\":%llu,\"syn_challenge\":%llu}",
		        blocklist, rate_budget + tcp_cps_reject + mgmt_drop, udp_guard, strict_invalid,
		        ml_block_drop, ml_probation_drop, ch_tx);
	fputs("}\n", log_file);
	for (int a = 0; a < 5; a++) prev_act[a] = cur[a];
	telemetry_flush(log_file);
}

int on_event(void *ctx, void *data, size_t len)
{
	(void)ctx;
	const struct lapis_event *e = data;
	if (len < sizeof(*e) || e->abi != LAPIS_ABI) return 0;
	if (e->type == EV_WINDOW && e->cls == 0) emit_verdict(e->epoch);   /* once per window, ahead of the per-class records */
	if (e->type == EV_WINDOW) {
		n_window_events++;
		last_window_at = mono();
		if (!e->valid) n_invalid++;
		note_valid_window(e);
	}
	if (e->type == EV_BLOCK) n_blocks++;
	if (e->type == EV_MODE) n_modes++;
	if (e->type == EV_V5_SRC) n_v5_src++;
	/* Keep eight slots for transitions and a further 24 for window records. */
	if (!begin_record(log_file, e->type == EV_MODE ? 0 : e->type == EV_WINDOW ? 8 : 32)) return 0;
	unsigned t = e->type < 6 ? e->type : 0;
	if (e->type == EV_V5_SRC) {
		struct in_addr a = { .s_addr = (__u32)e->ip };
		char ip[INET_ADDRSTRLEN] = "0.0.0.0";
		(void)inet_ntop(AF_INET, &a, ip, sizeof(ip));
		fprintf(log_file, "{\"abi\":%u,\"t\":%.3f,\"ev\":\"%s\",\"cls\":%u,\"valid\":%u,\"enforce\":%u,"
		        "\"v5_mode\":\"%s\",\"ml_ready\":%u,\"epoch\":%llu,\"end_ns\":%llu,"
		        "\"src_ip\":\"%s\",\"src_action\":\"%s\",\"prev_src_action\":\"%s\","
		        "\"loda_score\":%u,\"src_cusum\":%u,\"src_pkts\":%llu",
		        e->abi, mono(), EVNAME[t], e->cls, e->valid, e->enforce,
		        v5_mode_name(e->v5_mode), (unsigned)e->ml_ready,
		        (unsigned long long)e->epoch, (unsigned long long)e->end_ns,
		        ip, v5_src_action_name(e->src_action), v5_src_action_name(e->prev_src_action),
		        e->loda_score, e->src_cusum, (unsigned long long)e->off_pkts);
		log_frame_context(log_file);
		fputs("}\n", log_file);
		telemetry_flush(log_file);
		return 0;
	}
	fprintf(log_file, "{\"abi\":%u,\"t\":%.3f,\"ev\":\"%s\",\"cls\":%u,\"valid\":%u,\"mode\":%u,\"prev_mode\":%u,\"enforce\":%u,"
	              "\"epoch\":%llu,\"start_ns\":%llu,\"end_ns\":%llu,\"off_pkts\":%llu,\"would_drop\":%llu",
	        e->abi, mono(), EVNAME[t], e->cls, e->valid, e->mode, e->prev_mode, e->enforce,
	        (unsigned long long)e->epoch, (unsigned long long)e->start_ns, (unsigned long long)e->end_ns,
	        (unsigned long long)e->off_pkts, (unsigned long long)e->drops);
	if (e->type == EV_MODE) {
		fprintf(log_file, ",\"macro_engine\":\"%s\",\"v5_mode\":\"%s\",\"ml_ready\":%u,\"override_triggered\":%u",
		        v5_macro_engine_name(e->macro_engine), v5_mode_name(e->v5_mode),
		        (unsigned)e->ml_ready, (unsigned)e->override_triggered);
	}
	if (e->type == EV_BLOCK) {
		if (e->cls == C_ARP) {
			fprintf(log_file, ",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"", (unsigned)(e->ip>>40)&255,
				(unsigned)(e->ip>>32)&255, (unsigned)(e->ip>>24)&255, (unsigned)(e->ip>>16)&255,
				(unsigned)(e->ip>>8)&255, (unsigned)e->ip&255);
		} else {
			struct in_addr a = { .s_addr = (__u32)e->ip }; char ip[INET_ADDRSTRLEN];
			if (inet_ntop(AF_INET,&a,ip,sizeof(ip))) fprintf(log_file, ",\"ip\":\"%s\"",ip);
		}
		fprintf(log_file, ",\"block_reason\":%u", (unsigned)e->block_reason);
	}
	if (e->type == EV_WINDOW) {
		fprintf(log_file, ",\"macro_engine\":\"%s\",\"v5_mode\":\"%s\",\"ml_ready\":%u,\"override_triggered\":%u,"
		        "\"micro_probation_cnt\":%u,\"micro_blocked_cnt\":%u,\"macro_r_score\":%u,\"macro_cusum\":%u",
		        v5_macro_engine_name(e->macro_engine), v5_mode_name(e->v5_mode),
		        (unsigned)e->ml_ready, (unsigned)e->override_triggered,
		        e->micro_probation_cnt, e->micro_blocked_cnt,
		        e->macro_r_score, e->macro_cusum);
		fprintf(log_file, ",\"raw\":[");
		for (int i = 0; i < NFEAT; i++) fprintf(log_file, "%s%llu", i ? "," : "", (unsigned long long)e->raw[i]);
		fprintf(log_file, "],\"off_unver\":%llu,\"cb_ns\":%llu,\"cand_over\":%u",
		        (unsigned long long)e->off_unver, (unsigned long long)e->cb_ns, e->aux1);
		fprintf(log_file, ",\"off_ver\":%llu,\"pass_ver\":%llu",
		        (unsigned long long)e->off_ver, (unsigned long long)e->pass_ver);
		fprintf(log_file, ",\"window_gen_id\":%llu,\"event_drops\":%u,\"sketch_factor\":%u,\"sampled_cpus\":%u,"
		        "\"sketch_history_sampled\":%u,\"sketch_history_invalid\":%u",
		        (unsigned long long)e->window_gen_id, e->aux0, e->sketch_factor, e->sampled_cpus,
		        e->sketch_history_sampled, e->sketch_history_invalid);
		if (e->cls == C_TCP)
			fprintf(log_file, ",\"hs_ack_matched\":%llu,\"hs_ack_admitted\":%llu",
			        (unsigned long long)e->hs_ack_matched, (unsigned long long)e->hs_ack_admitted);
	}
	log_frame_context(log_file);
	fputs("}\n", log_file);
	telemetry_flush(log_file);
	return 0;
}

void health(struct bpf_map *tsmap, int enforce, int degraded_only, double window_s)
{
	if (!telemetry_begin_record(log_file)) return;
	__u32 z = 0; struct tstate ts; memset(&ts, 0, sizeof(ts));
	int map_error = bpf_map_lookup_elem(bpf_map__fd(tsmap), &z, &ts);
	unsigned long long update_errors = 0;
	struct why_s *wc = calloc((size_t)g_ncpu, sizeof(*wc));
	if (!wc || bpf_map_lookup_elem(why_fd, &z, wc)) map_error = 1;
	else for (int cpu = 0; cpu < g_ncpu; cpu++)
		for (int cls = 0; cls <= C_N; cls++) update_errors += wc[cpu].c[cls * W_N + W_FAILOPEN_FULL];
	free(wc);
	double age = last_window_at ? mono() - last_window_at : -1;
	const char *problem = map_error ? "state lookup failed" : telemetry_problem(&ts);
	if (!problem && update_errors) problem = "state map updates failed";
	if (!problem && (last_window_at == 0 || age > 3 * window_s)) problem = "no window closed recently";
	if (degraded_only && !problem) return;
	char state[96];
	if (problem) snprintf(state, sizeof(state), "DEGRADED: %s", problem);
	else snprintf(state, sizeof(state), "OK");
	struct lapis_tx_ctrl tx;
	__u64 confirmed_gen = 0;
	if (g_xdp_attached && !generation_status(&tx)) {
		if (tx.state == TX_CONFIRMED) confirmed_gen = tx.active_gen_id;
		else if (tx.state == TX_EXPIRED && !tx.first_attach) confirmed_gen = tx.fallback_gen_id;
	}
	struct logger_view logs;
	memset(&logs, 0, sizeof(logs));
	if (async_mode) logger_snapshot(&logs);
	else for (unsigned id = 0; id < LOG_COUNT; id++) {
		logs.storage[id].write_errors = log_health[id].write_errors;
		logs.storage[id].dropped_records = log_health[id].dropped_records;
	}
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"health\",\"sample_ns\":%llu,\"state\":\"%s\",\"enforce\":%d,\"window_events\":%llu,\"invalid\":%llu,"
	              "\"blocks\":%llu,\"mode_changes\":%llu,\"last_window_age_s\":%.2f,\"ts_windows\":%u,\"invalid_run\":%u,\"event_drops\":%llu,\"state_update_failures\":%llu,\"confirmed_gen_id\":%llu,\"log_write_errors\":%llu,\"audit_write_errors\":%llu,\"log_dropped_records\":%llu,\"audit_dropped_records\":%llu}\n",
	        mono(), (unsigned long long)mono_ns(), state, enforce, n_window_events, n_invalid, n_blocks, n_modes, age, ts.windows, ts.invalid_run,
	        (unsigned long long)ts.ev_drops, update_errors, (unsigned long long)confirmed_gen,
	        (unsigned long long)logs.storage[LOG_EVENT].write_errors,
	        (unsigned long long)logs.storage[LOG_AUDIT].write_errors,
	        (unsigned long long)logs.storage[LOG_EVENT].dropped_records,
	        (unsigned long long)logs.storage[LOG_AUDIT].dropped_records);
	telemetry_flush(log_file);
}
