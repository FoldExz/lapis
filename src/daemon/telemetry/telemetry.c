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
#include "latency_probe.h"
#include "async_log.h"

static const char *EVNAME[] = { "", "window", "mode", "block", "summary", "v5_src", "acl_log" };

enum { LOG_EVENT, LOG_AUDIT, LOG_COUNT };
#define LOG_ARCHIVES LAPIS_LOG_ARCHIVES
#define EVENT_LOG_BYTES (50ULL << 20)
#define AUDIT_LOG_BYTES (10ULL << 20)
static struct {
	__u64 write_errors, reopen_errors, rotations, dropped_records;
	int rotation_failed;
	int reopen_needed;
	unsigned retry_backoff_s;
	double next_retry_at;
} log_health[LOG_COUNT];
static double next_log_maintenance[LOG_COUNT];
static pthread_mutex_t log_identity_lock = PTHREAD_MUTEX_INITIALIZER;
static struct stat log_identity[LOG_COUNT], log_pending_identity[LOG_COUNT];
static int event_needs_boundary;
static int audit_needs_boundary;
static int reopen_log(const char *path, FILE **stream);
static int rotate_log(const char *path, FILE **stream, __u64 limit);

static void clear_rotation_retry(unsigned id)
{
	log_health[id].rotation_failed = 0;
	log_health[id].reopen_needed = 0;
	log_health[id].retry_backoff_s = 0;
	log_health[id].next_retry_at = 0.0;
}

static void schedule_rotation_retry(unsigned id, int need_reopen)
{
	unsigned backoff = log_health[id].retry_backoff_s ? log_health[id].retry_backoff_s * 2U : 1U;
	if (backoff > 30U) backoff = 30U;
	log_health[id].retry_backoff_s = backoff;
	log_health[id].next_retry_at = mono() + (double)backoff;
	if (need_reopen) log_health[id].reopen_needed = 1;
}

/* Recover automatically when the log path was externally rotated/unlinked (ESTALE/ENOENT).
 * Returns 1 if recovery succeeded, 0 otherwise. */
static int try_recover_stale_log(unsigned id, const char *path, FILE **stream, int err)
{
	if (err != ESTALE && err != ENOENT) return 0;
	if (reopen_log(path, stream) == 0) {
		clear_rotation_retry(id);
		return 1;
	}
	log_health[id].reopen_errors++;
	log_health[id].rotation_failed = 1;
	schedule_rotation_retry(id, 1);
	return 0;
}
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
	if (log_health[LOG_EVENT].reopen_needed || log_health[LOG_AUDIT].reopen_needed)
		return "log_reopen_failed";
	return NULL;
}

static int begin_disk_record(FILE *stream, unsigned id)
{
	if (!stream) return 0;
	if (ferror(stream) || log_health[id].rotation_failed) {
		log_health[id].dropped_records++;
		return 0;
	}
	int *needs_boundary = (id == LOG_EVENT) ? &event_needs_boundary : &audit_needs_boundary;
	if (*needs_boundary) {
		*needs_boundary = 0;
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
	const char *path = id == LOG_EVENT ? log_path : audit_path;
	int rotated = rotate_log(path, current, limit);
	if (rotated < 0) {
		int rot_err = errno;
		if (!try_recover_stale_log(id, path, current, rot_err)) {
			if (rot_err != ESTALE && rot_err != ENOENT) {
				log_health[id].rotation_failed = 1;
				log_health[id].reopen_errors++;
				schedule_rotation_retry(id, 0);
			}
		}
	} else {
		clear_rotation_retry(id);
		if (rotated > 0) log_health[id].rotations++;
	}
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
		telemetry_state.loss_seen_ns = boot_ns();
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

/* Opt-in group read for dedicated consumers (D14: separate telemetry vs audit groups when configured).
 * Only update the already verified file descriptor, including every newly rotated stream. */
static int allow_console_read(int fd, unsigned id)
{
	int want_group = console_logs || (id == LOG_EVENT ? telemetry_log_gid_set : audit_log_gid_set);
	if (!want_group) return 0;
	gid_t gid = (id == LOG_EVENT && telemetry_log_gid_set) ? telemetry_log_gid :
	            (id == LOG_AUDIT && audit_log_gid_set) ? audit_log_gid : getegid();
	return (fchown(fd, (uid_t)-1, gid) || fchmod(fd, 0640)) ? -1 : 0;
}

static FILE *open_log_at(int dirfd, const char *path, int flags, const char *mode, unsigned id, int *torn_tail)
{
	if (torn_tail) *torn_tail = 0;
	/* A rotation can leave a different inode at the path. Check the opened
	 * inode and never let a FIFO stall the control loop. */
	int acc = (torn_tail && (flags & O_APPEND)) ? O_RDWR : O_WRONLY;
	int fd = openat(dirfd, path, acc | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (flags & ~O_TRUNC), 0600);
	if (fd < 0 && acc == O_RDWR && (errno == EACCES || errno == EPERM))
		fd = openat(dirfd, path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (flags & ~O_TRUNC), 0600);
	if (fd < 0) return NULL;
	struct stat st;
	int saved;
	if (fstat(fd, &st)) goto fail;
	if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
		errno = EINVAL;
		goto fail;
	}
	if (torn_tail && (flags & O_APPEND) && st.st_size > 0) {
		char last_ch = '\n';
		ssize_t pr = pread(fd, &last_ch, 1, st.st_size - 1);
		if (pr != 1 || last_ch != '\n') *torn_tail = 1;
	}
	int want_group = console_logs || (id == LOG_EVENT ? telemetry_log_gid_set : audit_log_gid_set);
	if ((!want_group && fchmod(fd, 0600)) || allow_console_read(fd, id) || ((flags & O_TRUNC) && ftruncate(fd, 0))) goto fail;
	FILE *stream = fdopen(fd, mode);
	if (stream) return stream;

fail:
	saved = errno;
	close(fd);
	errno = saved;
	return NULL;
}

static FILE *open_log_stream(const char *path, int flags, const char *mode, unsigned id, int *torn_tail)
{
	return open_log_at(AT_FDCWD, path, flags, mode, id, torn_tail);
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


static int reserve_log_identity(unsigned id, FILE *stream)
{
	struct stat info = {};
	if (stream && fstat(fileno(stream), &info)) return -1;
	pthread_mutex_lock(&log_identity_lock);
	int conflict = lapis_same_inode(&info, &log_identity[id ^ 1]) ||
	               lapis_same_inode(&info, &log_pending_identity[id ^ 1]);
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
	int torn_tail = 0;
	FILE *updated = open_log_at(log_dirfd(id), log_leaf(id, path), O_APPEND, "a", id, &torn_tail);
	if (!updated) return -1;
	if (!async_mode && log_paths_conflict(id == LOG_EVENT ? updated : *sink(LOG_EVENT),
	                                     id == LOG_AUDIT ? updated : *sink(LOG_AUDIT))) {
		errno = EINVAL;
		goto fail;
	}
	if (async_mode && reserve_log_identity(id, updated)) goto fail;
	/* D11: Preserve boundary after failed write or torn JSON tail. */
	if (((*stream && ferror(*stream)) || torn_tail) && (fputc('\n', updated) == EOF || fflush(updated))) {
		if (async_mode) finish_log_identity(id, 0);
		goto fail;
	}
	if (*stream && fclose(*stream))
		log_health[id].write_errors++;
	*stream = updated;
	if (id == LOG_EVENT) event_needs_boundary = 0;
	else audit_needs_boundary = 0;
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
	else clear_rotation_retry(LOG_EVENT);
	if (audit_rc) log_health[LOG_AUDIT].reopen_errors++;
	else clear_rotation_retry(LOG_AUDIT);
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
	/* D11: Verify path identity before checking size so externally rotated small logs reopen promptly. */
	if (fstatat(dirfd, path, &current, AT_SYMLINK_NOFOLLOW)) {
		if (errno != ENOENT) errno = ESTALE;
		return -1;
	}
	if (!S_ISREG(current.st_mode) || current.st_nlink != 1 ||
	    current.st_dev != opened.st_dev || current.st_ino != opened.st_ino) {
		errno = ESTALE;
		return -1;
	}
	if ((__u64)opened.st_size < limit) return 0;
	char previous[PATH_MAX], next[PATH_MAX];
	for (int index = 1; index <= LOG_ARCHIVES; index++) {
		if (snprintf(next, sizeof(next), "%s.lapis-%d", path, index) >= (int)sizeof(next)) {
			errno = ENAMETOOLONG;
			return -1;
		}
		if (!fstatat(dirfd, next, &current, AT_SYMLINK_NOFOLLOW)) {
			int conflict = 0;
			if (async_mode) {
				pthread_mutex_lock(&log_identity_lock);
				conflict = lapis_same_inode(&current, &log_identity[id ^ 1]) ||
				           lapis_same_inode(&current, &log_pending_identity[id ^ 1]);
				pthread_mutex_unlock(&log_identity_lock);
			} else if (*sink(id ^ 1)) {
				struct stat peer;
				conflict = fstat(fileno(*sink(id ^ 1)), &peer) || lapis_same_inode(&current, &peer);
			}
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
		(void)renameat2(dirfd, next, dirfd, path, RENAME_NOREPLACE);
		errno = saved;
		return -1;
	}
	if (stream == sink(LOG_EVENT)) event_needs_boundary = 0;
	else audit_needs_boundary = 0;
	return 1;
}

static void maintain_sink(unsigned id, int reopen)
{
	double now = mono();
	int retry_due = (log_health[id].reopen_needed || log_health[id].rotation_failed) &&
	                now >= log_health[id].next_retry_at;
	if (!reopen && !retry_due && now < next_log_maintenance[id]) return;
	if (now >= next_log_maintenance[id] || reopen)
		next_log_maintenance[id] = now + 5.0;
	FILE **stream = sink(id);
	if (!*stream) return;
	const char *path = id == LOG_EVENT ? log_path : audit_path;
	__u64 limit = id == LOG_EVENT ? EVENT_LOG_BYTES : AUDIT_LOG_BYTES;
	if (reopen || ferror(*stream) || log_health[id].reopen_needed) {
		if (reopen_log(path, stream)) {
			log_health[id].reopen_errors++;
			schedule_rotation_retry(id, 1);
			return;
		}
		clear_rotation_retry(id);
	}
	int rotated = rotate_log(path, stream, limit);
	if (rotated < 0) {
		int rot_err = errno;
		if (!try_recover_stale_log(id, path, stream, rot_err)) {
			if (rot_err != ESTALE && rot_err != ENOENT) {
				log_health[id].rotation_failed = 1;
				log_health[id].reopen_errors++;
				schedule_rotation_retry(id, 0);
			}
		}
	} else {
		clear_rotation_retry(id);
		if (rotated > 0) log_health[id].rotations++;
	}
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
	int reopen_pending = id >= 0 && log_health[id].reopen_needed;
	sample->state = failed ? 3 : reopen_pending ? 2 : 1;
	sample->known = known;
	if (known) {
		if (!fs.f_bavail || (fs.f_files && !fs.f_favail) || (fs.f_flag & ST_RDONLY)) sample->state = 3;
		else if (!failed) {
			unsigned cap_state = (fs.f_bavail <= fs.f_blocks / 20 ||
			         (__u64)fs.f_bavail * fs.f_frsize < (64ULL << 20) ||
			         (fs.f_files && fs.f_favail <= fs.f_files / 20)) ? 2 : 0;
			sample->state = (reopen_pending && cap_state < 2) ? 2 : cap_state;
		}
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
	if (disk_paths[id].dirfd >= 0) {
		close(disk_paths[id].dirfd);
		disk_paths[id].dirfd = -1;
	}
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
	for (unsigned id = 0; id < LOG_COUNT; id++) {
		if (disk_paths[id].dirfd >= 0) {
			close(disk_paths[id].dirfd);
			disk_paths[id].dirfd = -1;
		}
		disk_streams[id] = NULL;
		finish_log_identity(id, 0);
	}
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
	int torn_tail = 0;
	audit_file = open_log_stream(audit_path, O_APPEND, "a", LOG_AUDIT, &torn_tail);
	if (audit_file && log_file) {
		if (log_paths_conflict(log_file, audit_file)) {
			fclose(audit_file);
			audit_file = NULL;
			errno = EINVAL;
		}
	}
	if (audit_file) audit_needs_boundary = torn_tail;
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
	if (ensure_parent_dir(log_path, 0750)) return -1;
	int flags = replace < 0 ? O_APPEND : replace ? O_TRUNC : O_EXCL;
	int torn_tail = 0;
	log_file = open_log_stream(log_path, flags, replace < 0 ? "a" : "w", LOG_EVENT, &torn_tail);
	if (log_file) {
		struct stat info;
		event_needs_boundary = replace < 0 && (torn_tail || (!fstat(fileno(log_file), &info) && info.st_size > 0));
		return 0;
	}
	if (replace || !standby || errno != EEXIST) return -1;

	size_t len = strlen(log_path);
	const char *suffix = len >= 6 && !strcmp(log_path + len - 6, ".jsonl") ? ".jsonl" : "";
	size_t suffix_len = strlen(suffix);
	size_t prefix_len = len - suffix_len;
	if (prefix_len + 7 + suffix_len >= sizeof(log_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (snprintf(log_path + prefix_len, sizeof(log_path) - prefix_len, ".XXXXXX%s", suffix) >=
	    (int)(sizeof(log_path) - prefix_len)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	int fd = mkostemps(log_path, (int)strlen(suffix), O_CLOEXEC);
	if (fd < 0) return -1;
	log_file = allow_console_read(fd, LOG_EVENT) ? NULL : fdopen(fd, "w");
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
	if (fd < 0 || !out || g_ncpu <= 0) return -1;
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

/* Snapshot all directions for explicit attachment ifindexes. A failure omits the
 * complete set so callers never treat missing counters as a measured zero. */
static int format_directional_verdicts_for(char *buf, size_t size, unsigned if0, unsigned if1)
{
	if (verdict_fd < 0 || !if0) return -1;
	static const char *const names[] = {"outside", "inside", "unknown"};
	static const char *const actions[] = {"aborted", "drop", "pass", "tx", "redirect"};
	size_t used = 0;
	int truncated = 0;
	(void)lapis_appendf(buf, size, &used, &truncated, "{");
	for (unsigned side = 0; side < VERDICT_SIDE_COUNT; side++) {
		unsigned ifindex = side == VERDICT_OUTSIDE ? if0 : side == VERDICT_INSIDE ? if1 : 0;
		(void)lapis_appendf(buf, size, &used, &truncated, "%s\"%s\":{\"ifindex\":%u",
		                    side ? "," : "", names[side], ifindex);
		for (unsigned action = XDP_ABORTED; action <= XDP_REDIRECT; action++) {
			__u64 count;
			if (sum_percpu_u64(verdict_fd, (1U + side) * LAPIS_VERDICT_STRIDE + action, &count)) return -1;
			(void)lapis_appendf(buf, size, &used, &truncated, ",\"%s\":\"%llu\"",
			                    actions[action], (unsigned long long)count);
		}
		(void)lapis_appendf(buf, size, &used, &truncated, "}");
	}
	(void)lapis_appendf(buf, size, &used, &truncated, "}");
	return truncated ? -1 : 0;
}

int format_directional_verdicts(char *buf, size_t size)
{
	if (!g_xdp_attached) return -1;
	return format_directional_verdicts_for(buf, size, g_ifs[0], g_ifs[1]);
}

/* One record per window: the verdicts LAPIS actually returned (verdict_cnt, independent of every guard and window counter)
 * plus the challenge counters from why_cnt. Values are cumulative since attach; d_* is the change since the previous record.
 * The read happens when the window event is consumed, so it is not aligned to start_ns/end_ns: difference the cumulative
 * counters over a run for exact totals. Report would_drop (window E), each XDP action (including REDIRECT), and challenge_tx separately. */
/* ---- In-memory 180-second traffic history ring buffer for instant CLI TUI preload ---- */
#define LAPIS_TRAFFIC_HIST_CAP 180U

struct traffic_hist_slot {
	__u64 wall_s;
	__u64 rx_pps;
	__u64 pass_pps;
	__u64 drop_pps;
	__u64 out_pps;
	__u64 in_pps;
	__u64 proto_pps[C_N]; /* C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS */
};

static pthread_mutex_t traffic_hist_lock = PTHREAD_MUTEX_INITIALIZER;
static struct traffic_hist_slot traffic_hist_ring[LAPIS_TRAFFIC_HIST_CAP];
static __u32 traffic_hist_head;
static __u32 traffic_hist_count;
static int traffic_hist_have_prev;
static __u64 traffic_hist_prev_ns;
static __u64 traffic_hist_prev_rx, traffic_hist_prev_pass, traffic_hist_prev_drop;
static __u64 traffic_hist_prev_out, traffic_hist_prev_in;
static __u64 traffic_hist_prev_cls[C_N];

static void traffic_hist_record(const __u64 cur[5], const __u64 cls_tot[C_N], __u64 out_tot, __u64 in_tot)
{
	__u64 now_ns = mono_ns();
	__u64 cur_rx = cur[0] + cur[1] + cur[2] + cur[3] + cur[4];
	__u64 cur_pass = cur[2];
	__u64 cur_drop = cur[1];

	pthread_mutex_lock(&traffic_hist_lock);
	if (traffic_hist_have_prev && now_ns > traffic_hist_prev_ns &&
	    cur_rx >= traffic_hist_prev_rx && cur_pass >= traffic_hist_prev_pass && cur_drop >= traffic_hist_prev_drop) {
		double dt = (double)(now_ns - traffic_hist_prev_ns) / 1e9;
		if (dt < 0.1) dt = 0.1;
		struct traffic_hist_slot *sl = &traffic_hist_ring[traffic_hist_head];
		sl->wall_s   = (__u64)time(NULL);
		sl->rx_pps   = (__u64)((double)(cur_rx - traffic_hist_prev_rx) / dt + 0.5);
		sl->pass_pps = (__u64)((double)(cur_pass - traffic_hist_prev_pass) / dt + 0.5);
		sl->drop_pps = (__u64)((double)(cur_drop - traffic_hist_prev_drop) / dt + 0.5);
		sl->out_pps  = out_tot >= traffic_hist_prev_out
		               ? (__u64)((double)(out_tot - traffic_hist_prev_out) / dt + 0.5) : 0ULL;
		sl->in_pps   = in_tot >= traffic_hist_prev_in
		               ? (__u64)((double)(in_tot - traffic_hist_prev_in) / dt + 0.5) : 0ULL;
		for (int k = 0; k < C_N; k++) {
			sl->proto_pps[k] = cls_tot[k] >= traffic_hist_prev_cls[k]
			                   ? (__u64)((double)(cls_tot[k] - traffic_hist_prev_cls[k]) / dt + 0.5) : 0ULL;
		}
		traffic_hist_head = (traffic_hist_head + 1U) % LAPIS_TRAFFIC_HIST_CAP;
		if (traffic_hist_count < LAPIS_TRAFFIC_HIST_CAP)
			traffic_hist_count++;
	}
	traffic_hist_prev_ns = now_ns;
	traffic_hist_prev_rx = cur_rx;
	traffic_hist_prev_pass = cur_pass;
	traffic_hist_prev_drop = cur_drop;
	traffic_hist_prev_out = out_tot;
	traffic_hist_prev_in = in_tot;
	for (int k = 0; k < C_N; k++)
		traffic_hist_prev_cls[k] = cls_tot[k];
	traffic_hist_have_prev = 1;
	pthread_mutex_unlock(&traffic_hist_lock);
}

int traffic_hist_format(char *out, size_t out_sz)
{
	if (!out || out_sz < 8) return -1;
	size_t used = 0;
	int trunc = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, out_sz, &used, &trunc, "OK\n");

	pthread_mutex_lock(&traffic_hist_lock);
	__u32 cnt = traffic_hist_count;
	__u32 start = (traffic_hist_head + LAPIS_TRAFFIC_HIST_CAP - cnt) % LAPIS_TRAFFIC_HIST_CAP;
	for (__u32 i = 0; i < cnt && !trunc; i++) {
		const struct traffic_hist_slot *sl = &traffic_hist_ring[(start + i) % LAPIS_TRAFFIC_HIST_CAP];
		(void)lapis_appendf(out, out_sz, &used, &trunc,
		                    "t=%llu rx=%llu pass=%llu drop=%llu out=%llu in=%llu "
		                    "arp=%llu icmp=%llu tcp=%llu udp=%llu dns=%llu\n",
		                    (unsigned long long)sl->wall_s,
		                    (unsigned long long)sl->rx_pps,
		                    (unsigned long long)sl->pass_pps,
		                    (unsigned long long)sl->drop_pps,
		                    (unsigned long long)sl->out_pps,
		                    (unsigned long long)sl->in_pps,
		                    (unsigned long long)sl->proto_pps[C_ARP],
		                    (unsigned long long)sl->proto_pps[C_ICMP],
		                    (unsigned long long)sl->proto_pps[C_TCP],
		                    (unsigned long long)sl->proto_pps[C_UDP],
		                    (unsigned long long)sl->proto_pps[C_DNS]);
	}
	pthread_mutex_unlock(&traffic_hist_lock);
	return 0;
}

void emit_verdict_ex(unsigned long long epoch, unsigned if0, unsigned if1, double att_override)
{
	if (verdict_fd < 0 || why_fd < 0 || g_ncpu <= 0) return;
	__u64 cur[5];
	if (read_verdict_totals(cur)) { telemetry_state.verdict_failed = 1; verdict_errors++; return; }
	/* Snapshot directional verdict totals immediately adjacent to cur[] so live
	 * sum(directions) tracks rx without latency_passive_tick() skew. Both verdict
	 * and why_cnt are separate unsynchronized per-CPU maps, so live mid-run reads
	 * can skew by multiple packets at >=10kpps; use post-drain boundary snapshots
	 * for exact conservation. */
	char directional[768];
	int have_directional = if0 ? !format_directional_verdicts_for(directional, sizeof(directional), if0, if1)
	                           : !format_directional_verdicts(directional, sizeof(directional));
	struct why_s *w = calloc((size_t)g_ncpu, sizeof(*w));
	if (!w) { telemetry_state.verdict_failed = 1; verdict_errors++; return; }
	__u32 z = 0; __u64 ch_tx = 0, ch_ok = 0, dns_incomplete = 0, dns_budget = 0, mgmt_pass = 0, mgmt_drop = 0;
	__u64 tcp_cps_reject = 0, ml_block_drop = 0, ml_probation_drop = 0;
	__u64 blocklist = 0, rate_budget = 0, udp_guard = 0, other_guard = 0, dns_unm = 0;
	__u64 strict_invalid = 0, acl_drop = 0;
	__u64 cls_tot[C_N] = {0};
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
			acl_drop += why[W_DROP_ACL];
			dns_unm += why[W_DROP_DNS_UNM];
			if (k != C_UDP) other_guard += why[W_DROP_GUARD];
			blocklist += why[W_DROP_BLOCKED];
			rate_budget += why[W_DROP_L1] + why[W_DROP_L2] + why[W_DROP_L3] + why[W_DROP_L4];
			strict_invalid += why[W_DROP_MALFORMED] + why[W_DROP_SPOOF] + why[W_DROP_BOGON] +
			                  why[W_DROP_FLAGS] + why[W_DROP_ICMPT] + why[W_DROP_FRAG] +
			                  why[W_DROP_PROTO] + why[W_DROP_IPV6_EXT];
			if (k < C_N) {
				cls_tot[k] += why[W_PASS_VERIFIED] + why[W_PASS_BUDGET] + why[W_PASS_DNS_MATCH] +
				              why[W_PASS_REVERSE] + why[W_PASS_FLOW] + why[W_PASS_DNS_BUDGET] +
				              why[W_PASS_MGMT] + why[W_UNSUPPORTED] + why[W_OUT_OF_SCOPE] +
				              why[W_FAILOPEN_CAS] + why[W_FAILOPEN_FULL] +
				              why[W_DROP_MALFORMED] + why[W_DROP_SPOOF] + why[W_DROP_BOGON] +
				              why[W_DROP_FLAGS] + why[W_DROP_ICMPT] + why[W_DROP_FRAG] +
				              why[W_DROP_BLOCKED] + why[W_DROP_GUARD] + why[W_DROP_DNS_UNM] +
				              why[W_DROP_L1] + why[W_DROP_L2] + why[W_DROP_L3] + why[W_DROP_L4] +
				              why[W_DROP_PROTO] + why[W_DROP_IPV6_EXT] + why[W_DROP_MGMT] +
				              why[W_DROP_TCP_CPS] + why[W_DROP_ML_BLOCK] +
				              why[W_DROP_ML_PROBATION] + why[W_DROP_ACL];
			}
		}
	}
	free(w);
	/* Always update in-memory traffic & latency history independently of file log sink (A08-6). */
	if (!telemetry_state.verdict_failed) {
		__u64 out_p = 0, out_d = 0, in_p = 0, in_d = 0;
		int dir_ok =
			!sum_percpu_u64(verdict_fd, (1U + VERDICT_OUTSIDE) * LAPIS_VERDICT_STRIDE + XDP_PASS, &out_p) &&
			!sum_percpu_u64(verdict_fd, (1U + VERDICT_OUTSIDE) * LAPIS_VERDICT_STRIDE + XDP_DROP, &out_d) &&
			!sum_percpu_u64(verdict_fd, (1U + VERDICT_INSIDE) * LAPIS_VERDICT_STRIDE + XDP_PASS, &in_p) &&
			!sum_percpu_u64(verdict_fd, (1U + VERDICT_INSIDE) * LAPIS_VERDICT_STRIDE + XDP_DROP, &in_d);
		if (dir_ok)
			traffic_hist_record(cur, cls_tot, out_p + out_d, in_p + in_d);
		else
			verdict_errors++;
	}
	if (!begin_record(log_file, 8)) {
		if (!telemetry_state.verdict_failed) latency_passive_tick();
		return;
	}
	int delta_reset = 0;
	__u64 d_act[5];
	if (g_verdict_delta_reset_pending) {
		delta_reset = 1;
		g_verdict_delta_reset_pending = 0;
		for (int a = 0; a < 5; a++) d_act[a] = 0ULL;
	} else {
		for (int a = 0; a < 5; a++)
			d_act[a] = cur[a] >= prev_act[a] ? (cur[a] - prev_act[a]) : 0ULL;
	}
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"verdict\",\"epoch\":%llu,\"rx\":%llu,\"pass\":%llu,\"drop\":%llu,\"tx\":%llu,\"aborted\":%llu,\"redirect\":%llu,"
	        "\"d_pass\":%llu,\"d_drop\":%llu,\"d_tx\":%llu,\"d_aborted\":%llu,\"d_redirect\":%llu,\"challenge_tx\":%llu,\"challenge_ok\":%llu,"
	        "\"obs_dns_incomplete\":%llu,\"pass_dns_budget\":%llu,\"mgmt_pass\":%llu,\"mgmt_quota_reject\":%llu,\"tcp_cps_reject\":%llu,"
	        "\"ml_block_drop\":%llu,\"ml_probation_drop\":%llu%s",
	        mono(), epoch, (unsigned long long)(cur[0] + cur[1] + cur[2] + cur[3] + cur[4]),
	        (unsigned long long)cur[2], (unsigned long long)cur[1], (unsigned long long)cur[3],
	        (unsigned long long)cur[0], (unsigned long long)cur[4],
	        (unsigned long long)d_act[2], (unsigned long long)d_act[1], (unsigned long long)d_act[3],
	        (unsigned long long)d_act[0], (unsigned long long)d_act[4],
	        (unsigned long long)ch_tx, (unsigned long long)ch_ok,
	        (unsigned long long)dns_incomplete, (unsigned long long)dns_budget,
	        (unsigned long long)mgmt_pass, (unsigned long long)mgmt_drop,
	        (unsigned long long)tcp_cps_reject, (unsigned long long)ml_block_drop,
	        (unsigned long long)ml_probation_drop,
	        delta_reset ? ",\"delta_reset\":true" : "");
	if (have_directional)
		fprintf(log_file, ",\"directions\":%s", directional);
	if (att_override > 0.0) {
		fprintf(log_file, ",\"wall_ms\":%llu,\"mono_ns\":\"%llu\",\"instance_id\":\"%s\","
		        "\"boot_id\":\"%s\",\"attachment\":\"%.9f\",\"running_gen\":\"%llu\"",
		        (unsigned long long)realtime_ms(), (unsigned long long)mono_ns(),
		        daemon_instance, daemon_boot_id, att_override,
		        (unsigned long long)bundle_gen);
	} else {
		log_frame_context(log_file);
	}
	if (!telemetry_state.verdict_failed)
		fprintf(log_file, ",\"policy_matches\":{\"blocklist\":%llu,\"rate_budget\":%llu,\"udp_guard\":%llu,"
		        "\"other_guard\":%llu,\"dns_unmatched\":%llu,"
		        "\"strict_invalid\":%llu,\"v5_block\":%llu,\"v5_probation\":%llu,\"syn_challenge\":%llu,\"acl\":%llu}",
		        (unsigned long long)blocklist,
		        (unsigned long long)(rate_budget + tcp_cps_reject + mgmt_drop),
		        (unsigned long long)udp_guard,
		        (unsigned long long)other_guard, (unsigned long long)dns_unm,
		        (unsigned long long)strict_invalid,
		        (unsigned long long)ml_block_drop, (unsigned long long)ml_probation_drop,
		        (unsigned long long)ch_tx, (unsigned long long)acl_drop);
	fputs("}\n", log_file);
	for (int a = 0; a < 5; a++) prev_act[a] = cur[a];
	telemetry_flush(log_file);
	if (!telemetry_state.verdict_failed)
		latency_passive_tick();
}

void emit_verdict(unsigned long long epoch)
{
	emit_verdict_ex(epoch, 0, 0, 0.0);
}

/* ---- In-memory 4096-entry EV_ACL_LOG ring buffer with monotonic cursor ---- */
#define LAPIS_ACL_LOG_RING_CAP 4096U

struct acl_log_ring_slot {
	__u64 seq;
	__u64 wall_ms;
	struct lapis_acl_log_event ev;
};

static pthread_mutex_t acl_log_ring_lock = PTHREAD_MUTEX_INITIALIZER;
static struct acl_log_ring_slot acl_log_ring[LAPIS_ACL_LOG_RING_CAP];
static __u32 acl_log_ring_head;
static __u32 acl_log_ring_count;
static __u64 acl_log_next_seq = 1ULL;
static __u64 acl_log_dropped;

static void acl_log_ring_push(const struct lapis_acl_log_event *ae)
{
	__u64 wms = realtime_ms();
	pthread_mutex_lock(&acl_log_ring_lock);
	__u32 idx = (acl_log_ring_head + acl_log_ring_count) % LAPIS_ACL_LOG_RING_CAP;
	if (acl_log_ring_count == LAPIS_ACL_LOG_RING_CAP) {
		idx = acl_log_ring_head;
		acl_log_ring_head = (acl_log_ring_head + 1U) % LAPIS_ACL_LOG_RING_CAP;
		acl_log_dropped++;
	} else {
		acl_log_ring_count++;
	}
	acl_log_ring[idx].seq = acl_log_next_seq++;
	acl_log_ring[idx].wall_ms = wms;
	acl_log_ring[idx].ev = *ae;
	pthread_mutex_unlock(&acl_log_ring_lock);
}

__u64 acl_log_ring_dropped(void)
{
	pthread_mutex_lock(&acl_log_ring_lock);
	__u64 d = acl_log_dropped;
	pthread_mutex_unlock(&acl_log_ring_lock);
	return d;
}

void acl_log_ring_reset(void)
{
	pthread_mutex_lock(&acl_log_ring_lock);
	memset(acl_log_ring, 0, sizeof(acl_log_ring));
	acl_log_ring_head = 0;
	acl_log_ring_count = 0;
	acl_log_next_seq = 1ULL;
	acl_log_dropped = 0;
	pthread_mutex_unlock(&acl_log_ring_lock);
}

int acl_log_ring_query(__u64 after_seq, __u32 limit, char *out, size_t out_sz)
{
	if (!out || out_sz < 128) return -EINVAL;
	if (limit == 0) limit = 100;
	if (limit > LAPIS_ACL_LOGS_MAX_LIMIT) limit = LAPIS_ACL_LOGS_MAX_LIMIT;

	pthread_mutex_lock(&acl_log_ring_lock);
	__u64 oldest_seq = acl_log_ring_count ? acl_log_ring[acl_log_ring_head].seq : 0ULL;
	__u64 dropped = acl_log_dropped;
	int gap_detected = (after_seq > 0ULL && after_seq < UINT64_MAX &&
	                    acl_log_ring_count > 0 && (after_seq + 1ULL) < oldest_seq) ? 1 : 0;

	/* Copy matching slots out quickly under lock, then format outside lock. */
	struct acl_log_ring_slot *snap = calloc(limit, sizeof(*snap));
	__u32 n_snap = 0;
	if (snap) {
		for (__u32 i = 0; i < acl_log_ring_count && n_snap < limit; i++) {
			__u32 idx = (acl_log_ring_head + i) % LAPIS_ACL_LOG_RING_CAP;
			if (acl_log_ring[idx].seq > after_seq)
				snap[n_snap++] = acl_log_ring[idx];
		}
	}
	pthread_mutex_unlock(&acl_log_ring_lock);

	if (!snap) return -ENOMEM;

	size_t used = 0;
	int trunc = 0;
	__u64 next_seq = after_seq;
	/* Reserve space for header + trailer so we never emit truncated JSON. */
	size_t hdr_space = 192;
	char *body = calloc(1, out_sz);
	if (!body) { free(snap); return -ENOMEM; }
	size_t body_used = 0;
	__u32 emitted = 0;
	for (__u32 i = 0; i < n_snap; i++) {
		const struct lapis_acl_log_event *ae = &snap[i].ev;
		char src_s[INET6_ADDRSTRLEN] = "0.0.0.0";
		char dst_s[INET6_ADDRSTRLEN] = "0.0.0.0";
		if (ae->l3_proto == LAPIS_L3_IPV4) {
			(void)inet_ntop(AF_INET, ae->src, src_s, sizeof(src_s));
			(void)inet_ntop(AF_INET, ae->dst, dst_s, sizeof(dst_s));
		} else if (ae->l3_proto == LAPIS_L3_IPV6) {
			(void)inet_ntop(AF_INET6, ae->src, src_s, sizeof(src_s));
			(void)inet_ntop(AF_INET6, ae->dst, dst_s, sizeof(dst_s));
		}
		time_t sec = (time_t)(snap[i].wall_ms / 1000ULL);
		unsigned ms = (unsigned)(snap[i].wall_ms % 1000ULL);
		struct tm tmv = {0};
		if (!gmtime_r(&sec, &tmv)) memset(&tmv, 0, sizeof(tmv));
		char ts_utc[80];
		snprintf(ts_utc, sizeof(ts_utc), "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ",
		         tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
		         tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);
		char item[1024];
		int ilen = snprintf(item, sizeof(item),
			"%s{\"seq\":\"%llu\",\"ts_utc\":\"%s\",\"ts_ns\":\"%llu\","
			"\"acl_id\":%u,\"rule_idx\":%u,\"rule_seq\":%u,\"log_id\":%u,"
			"\"ifindex\":%u,\"pkt_len\":%u,\"src\":\"%s\",\"dst\":\"%s\","
			"\"sport\":%u,\"dport\":%u,\"ethertype\":%u,\"vlan\":%u,"
			"\"l3_proto\":%u,\"l4_proto\":%u,\"action\":%u,\"dir\":\"%s\","
			"\"stage\":\"%s\",\"enforced\":%u,\"frag_bits\":%u,\"tcp_flags\":%u,"
			"\"icmp_type\":%u,\"icmp_code\":%u,\"rl_exceeded\":%u}",
			emitted ? "," : "",
			(unsigned long long)snap[i].seq, ts_utc, (unsigned long long)ae->ts_ns,
			ae->acl_id, ae->rule_idx, ae->seq, ae->log_id,
			ae->ifindex, ae->pkt_len, src_s, dst_s,
			(unsigned)ae->sport, (unsigned)ae->dport,
			(unsigned)ae->ethertype, (unsigned)ae->outer_vlan,
			(unsigned)ae->l3_proto, (unsigned)ae->l4_proto,
			(unsigned)ae->action,
			ae->dir == LAPIS_ACL_DIR_EGRESS ? "egress" : "ingress",
			ae->ddos_stage == LAPIS_ACL_STAGE_PRE_DDOS ? "pre" : "post",
			(unsigned)ae->enforced, (unsigned)ae->frag_bits,
			(unsigned)ae->tcp_flags, (unsigned)ae->icmp_type,
			(unsigned)ae->icmp_code, (unsigned)ae->rl_exceeded);
		if (ilen < 0 || (size_t)ilen >= sizeof(item)) {
			/* Item exceeds formatting buffer: advance cursor & account drop to prevent HoL blocking. */
			pthread_mutex_lock(&acl_log_ring_lock);
			acl_log_dropped++;
			dropped = acl_log_dropped;
			pthread_mutex_unlock(&acl_log_ring_lock);
			next_seq = snap[i].seq;
			continue;
		}
		if (out_sz <= hdr_space + 16)
			break;
		if (hdr_space + body_used + (size_t)ilen + 16 >= out_sz) {
			if (emitted == 0) {
				/* Single item cannot fit even in an empty response: skip & advance cursor. */
				pthread_mutex_lock(&acl_log_ring_lock);
				acl_log_dropped++;
				dropped = acl_log_dropped;
				pthread_mutex_unlock(&acl_log_ring_lock);
				next_seq = snap[i].seq;
				continue;
			}
			break;
		}
		memcpy(body + body_used, item, (size_t)ilen);
		body_used += (size_t)ilen;
		body[body_used] = '\0';
		next_seq = snap[i].seq;
		emitted++;
	}
	free(snap);

	out[0] = '\0';
	(void)lapis_appendf(out, out_sz, &used, &trunc,
		"OK {\"after_seq\":\"%llu\",\"next_seq\":\"%llu\",\"gap_detected\":%s,"
		"\"acl_log_dropped\":\"%llu\",\"count\":%u,\"logs\":[%s]}\n",
		(unsigned long long)after_seq, (unsigned long long)next_seq,
		gap_detected ? "true" : "false", (unsigned long long)dropped,
		emitted, body);
	free(body);
	return trunc ? -ENOSPC : 0;
}

static const char *micro_pub_status_name(__u32 st)
{
	switch (st) {
	case MICRO_PUB_ENFORCED:  return "enforced";
	case MICRO_PUB_SHADOW:    return "shadow";
	case MICRO_PUB_UNCHANGED: return "unchanged";
	case MICRO_PUB_FAILED:    return "failed";
	default:               return "unknown";
	}
}

int on_event(void *ctx, void *data, size_t len)
{
	(void)ctx;
	if (len < sizeof(struct lapis_ev_hdr)) return 0;
	const struct lapis_ev_hdr *hdr = data;
	if (hdr->version != LAPIS_SCHEMA_VERSION) return 0;
	if (hdr->type == EV_ACL_LOG) {
		if (len < sizeof(struct lapis_acl_log_event)) return 0;
		const struct lapis_acl_log_event *ae = data;
		acl_log_ring_push(ae);
		if (!begin_record(log_file, 32)) return 0;
		char src_s[INET6_ADDRSTRLEN] = "0.0.0.0";
		char dst_s[INET6_ADDRSTRLEN] = "0.0.0.0";
		if (ae->l3_proto == LAPIS_L3_IPV4) {
			(void)inet_ntop(AF_INET, ae->src, src_s, sizeof(src_s));
			(void)inet_ntop(AF_INET, ae->dst, dst_s, sizeof(dst_s));
		} else if (ae->l3_proto == LAPIS_L3_IPV6) {
			(void)inet_ntop(AF_INET6, ae->src, src_s, sizeof(src_s));
			(void)inet_ntop(AF_INET6, ae->dst, dst_s, sizeof(dst_s));
		}
		fprintf(log_file,
		        "{\"version\":%u,\"t\":%.3f,\"ev\":\"acl_log\",\"ts_ns\":%llu,"
		        "\"acl_id\":%u,\"rule_idx\":%u,\"seq\":%u,\"log_id\":%u,"
		        "\"ifindex\":%u,\"pkt_len\":%u,\"src\":\"%s\",\"dst\":\"%s\","
		        "\"sport\":%u,\"dport\":%u,\"ethertype\":%u,\"vlan\":%u,"
		        "\"l3_proto\":%u,\"l4_proto\":%u,\"action\":%u,\"dir\":\"%s\","
		        "\"stage\":\"%s\",\"enforced\":%u,\"frag_bits\":%u,\"tcp_flags\":%u,"
		        "\"icmp_type\":%u,\"icmp_code\":%u,\"rl_exceeded\":%u",
		        ae->version, mono(), (unsigned long long)ae->ts_ns,
		        ae->acl_id, ae->rule_idx, ae->seq, ae->log_id,
		        ae->ifindex, ae->pkt_len, src_s, dst_s,
		        (unsigned)ae->sport, (unsigned)ae->dport,
		        (unsigned)ae->ethertype, (unsigned)ae->outer_vlan,
		        (unsigned)ae->l3_proto, (unsigned)ae->l4_proto,
		        (unsigned)ae->action,
		        ae->dir == LAPIS_ACL_DIR_EGRESS ? "egress" : "ingress",
		        ae->ddos_stage == LAPIS_ACL_STAGE_PRE_DDOS ? "pre" : "post",
		        (unsigned)ae->enforced, (unsigned)ae->frag_bits,
		        (unsigned)ae->tcp_flags, (unsigned)ae->icmp_type,
		        (unsigned)ae->icmp_code, (unsigned)ae->rl_exceeded);
		log_frame_context(log_file);
		fputs("}\n", log_file);
		telemetry_flush(log_file);
		return 0;
	}
	const struct lapis_event *e = data;
	if (len < sizeof(*e) || e->version != LAPIS_SCHEMA_VERSION) return 0;
	if (e->type == EV_WINDOW && e->cls == 0) emit_verdict(e->epoch);   /* once per window, ahead of the per-class records */
	if (e->type == EV_WINDOW) {
		n_window_events++;
		last_window_at = mono();
		if (!e->valid) n_invalid++;
		note_valid_window(e);
	}
	if (e->type == EV_BLOCK) n_blocks++;
	if (e->type == EV_MODE) n_modes++;
	if (e->type == EV_MICRO_SRC) n_micro_src++;
	/* Keep eight slots for transitions and a further 24 for window records. */
	if (!begin_record(log_file, e->type == EV_MODE ? 0 : e->type == EV_WINDOW ? 8 : 32)) return 0;
	unsigned t = e->type < 6 ? e->type : 0;
	if (e->type == EV_MICRO_SRC) {
		struct in_addr a = { .s_addr = (__u32)e->ip };
		char ip[INET_ADDRSTRLEN] = "0.0.0.0";
		(void)inet_ntop(AF_INET, &a, ip, sizeof(ip));
		fprintf(log_file, "{\"version\":%u,\"t\":%.3f,\"ev\":\"%s\",\"cls\":%u,\"valid\":%u,\"enforce\":%u,"
		        "\"v5_mode\":\"%s\",\"ml_ready\":%u,\"epoch\":%llu,\"end_ns\":%llu,"
		        "\"src_ip\":\"%s\",\"src_action\":\"%s\",\"prev_src_action\":\"%s\","
		        "\"loda_score\":%u,\"src_cusum\":%u,\"src_pkts\":%llu,\"pub_status\":\"%s\"",
		        e->version, mono(), EVNAME[t], e->cls, e->valid, e->enforce,
		        detection_mode_name(e->detection_mode), (unsigned)e->ml_ready,
		        (unsigned long long)e->epoch, (unsigned long long)e->end_ns,
		        ip, micro_src_action_name(e->src_action), micro_src_action_name(e->prev_src_action),
		        e->loda_score, e->src_cusum, (unsigned long long)e->off_pkts,
		        micro_pub_status_name(e->aux0));
		log_frame_context(log_file);
		fputs("}\n", log_file);
		telemetry_flush(log_file);
		return 0;
	}
	fprintf(log_file, "{\"version\":%u,\"t\":%.3f,\"ev\":\"%s\",\"cls\":%u,\"valid\":%u,\"mode\":%u,\"prev_mode\":%u,\"enforce\":%u,"
	              "\"epoch\":%llu,\"start_ns\":%llu,\"end_ns\":%llu,\"off_pkts\":%llu,\"would_drop\":%llu",
	        e->version, mono(), EVNAME[t], e->cls, e->valid, e->mode, e->prev_mode, e->enforce,
	        (unsigned long long)e->epoch, (unsigned long long)e->start_ns, (unsigned long long)e->end_ns,
	        (unsigned long long)e->off_pkts, (unsigned long long)e->drops);
	if (e->type == EV_MODE) {
		fprintf(log_file, ",\"macro_engine\":\"%s\",\"v5_mode\":\"%s\",\"ml_ready\":%u,\"override_triggered\":%u",
		        macro_engine_name(e->macro_engine), detection_mode_name(e->detection_mode),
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
		        macro_engine_name(e->macro_engine), detection_mode_name(e->detection_mode),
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
	__u32 z = 0; struct tstate ts; memset(&ts, 0, sizeof(ts));
	int map_error = !tsmap || bpf_map_lookup_elem(bpf_map__fd(tsmap), &z, &ts);
	unsigned long long update_errors = 0;
	struct why_s *wc = g_ncpu > 0 ? calloc((size_t)g_ncpu, sizeof(*wc)) : NULL;
	if (!wc || why_fd < 0 || bpf_map_lookup_elem(why_fd, &z, wc)) map_error = 1;
	else for (int cpu = 0; cpu < g_ncpu; cpu++)
		for (int cls = 0; cls <= C_N; cls++) update_errors += wc[cpu].c[cls * W_N + W_FAILOPEN_FULL];
	free(wc);
	double age = last_window_at ? mono() - last_window_at : -1;
	const char *problem = map_error ? "state lookup failed" : telemetry_problem(&ts);
	if (!problem && update_errors) problem = "state map updates failed";
	if (!problem && (last_window_at == 0 || age > 3 * window_s)) problem = "no window closed recently";
	if (degraded_only && !problem) return;
	if (!telemetry_begin_record(log_file)) return;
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
	        mono(), (unsigned long long)boot_ns(), state, enforce, n_window_events, n_invalid, n_blocks, n_modes, age, ts.windows, ts.invalid_run,
	        (unsigned long long)ts.ev_drops, update_errors, (unsigned long long)confirmed_gen,
	        (unsigned long long)logs.storage[LOG_EVENT].write_errors,
	        (unsigned long long)logs.storage[LOG_AUDIT].write_errors,
	        (unsigned long long)logs.storage[LOG_EVENT].dropped_records,
	        (unsigned long long)logs.storage[LOG_AUDIT].dropped_records);
	telemetry_flush(log_file);
}
