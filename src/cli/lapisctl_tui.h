/* lapisctl_tui.h: Real-time Grafana & vnStat-style 3-tab CLI traffic monitor
 * built directly into lapisctl (`inspect traffic detail [--interval <ms>] [--once]`).
 *
 * Tabs (switch via Left/Right arrows, Tab, or 1/2/3):
 *   [1] Protocols   : 5-series Grafana stacked area (bright top-edge stroke + darker
 *                     shaded fill) for TCP, DNS, ARP, ICMP, UDP; [g] Area/Line
 *   [2] PASS / DROP : Mirror chart (+PASS up, -DROP down, independent Y-scales)
 *   [3] Directional : OUT (ingress) vs IN (egress) chart + expanded 10s vnStat history
 * Controls: [←/→] Tab  [1-3] Jump  [c] Theme  [g] Area/Line  [p] Pause  [r] Reset  [+/-] Rate  [q] Quit */
#ifndef LAPISCTL_TUI_H
#define LAPISCTL_TUI_H

#include <math.h>
#include <poll.h>
#include <stdarg.h>
#include <termios.h>
#include <time.h>

#define TUI_HIST_CAP 720
#define TUI_BUCKET_CAP 16
#define TUI_BUCKET_SEC 10
#define TUI_MAX_CLASSES 16
#define TUI_PROTO_N 5 /* Stack order bottom->top: 0=TCP, 1=DNS, 2=ARP, 3=ICMP, 4=UDP */
#define TUI_FRAME_CAP (256 * 1024)

static volatile sig_atomic_t g_tui_stop = 0;
static volatile sig_atomic_t g_tui_resized = 0;
static volatile sig_atomic_t g_tui_resumed = 0;
static volatile sig_atomic_t g_tui_in_raw = 0;
static volatile sig_atomic_t g_tui_in_alt = 0;
static struct termios g_tui_orig_term;
static struct termios g_tui_raw_term;
static struct sigaction g_tui_old_int, g_tui_old_term, g_tui_old_hup;
static struct sigaction g_tui_old_quit, g_tui_old_tstp, g_tui_old_cont, g_tui_old_winch;

static void tui_write_all_async(int fd, const void *buf, size_t len)
{
	const char *p = (const char *)buf;
	size_t left = len;
	while (left > 0) {
		ssize_t n = write(fd, p, left);
		if (n < 0) {
			if (errno == EINTR) continue;
			return;
		}
		if (n == 0) return;
		p += (size_t)n;
		left -= (size_t)n;
	}
}

static void tui_leave_term_async(void)
{
	if (g_tui_in_alt) {
		const char exit_seq[] = "\033[?25h\033[?1049l";
		tui_write_all_async(STDOUT_FILENO, exit_seq, sizeof(exit_seq) - 1);
	}
	if (g_tui_in_raw)
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &g_tui_orig_term);
}

static void tui_sigint_handler(int sig)
{
	(void)sig;
	g_tui_stop = 1;
}

static void tui_sigwinch_handler(int sig)
{
	(void)sig;
	g_tui_resized = 1;
}

static void tui_fatal_sig_handler(int sig)
{
	int saved_errno = errno;
	tui_leave_term_async();
	g_tui_in_alt = 0;
	g_tui_in_raw = 0;
	g_tui_stop = 1;
	struct sigaction dfl;
	memset(&dfl, 0, sizeof(dfl));
	sigemptyset(&dfl.sa_mask);
	dfl.sa_handler = SIG_DFL;
	(void)sigaction(sig, &dfl, NULL);
	sigset_t ss;
	sigemptyset(&ss);
	sigaddset(&ss, sig);
	(void)sigprocmask(SIG_UNBLOCK, &ss, NULL);
	raise(sig);
	errno = saved_errno;
}

static void tui_sigtstp_handler(int sig);

static void tui_sigcont_handler(int sig)
{
	int saved_errno = errno;
	(void)sig;
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = tui_sigtstp_handler;
	(void)sigaction(SIGTSTP, &sa, NULL);
	if (g_tui_in_raw)
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &g_tui_raw_term);
	if (g_tui_in_alt) {
		const char enter_seq[] = "\033[?1049h\033[?25l\033[2J\033[H";
		tui_write_all_async(STDOUT_FILENO, enter_seq, sizeof(enter_seq) - 1);
	}
	g_tui_resumed = 1;
	g_tui_resized = 1;
	errno = saved_errno;
}

static void tui_sigtstp_handler(int sig)
{
	int saved_errno = errno;
	(void)sig;
	tui_leave_term_async();
	struct sigaction dfl;
	memset(&dfl, 0, sizeof(dfl));
	sigemptyset(&dfl.sa_mask);
	dfl.sa_handler = SIG_DFL;
	(void)sigaction(SIGTSTP, &dfl, NULL);
	sigset_t ss;
	sigemptyset(&ss);
	sigaddset(&ss, SIGTSTP);
	(void)sigprocmask(SIG_UNBLOCK, &ss, NULL);
	raise(SIGTSTP);
	errno = saved_errno;
}

static void tui_enter_interactive(void)
{
	g_tui_stop = 0;
	g_tui_resized = 0;
	g_tui_resumed = 0;
	g_tui_in_raw = 0;
	g_tui_in_alt = 0;

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = tui_sigint_handler;
	(void)sigaction(SIGINT, &sa, &g_tui_old_int);

	sa.sa_handler = tui_sigwinch_handler;
	(void)sigaction(SIGWINCH, &sa, &g_tui_old_winch);

	sa.sa_handler = tui_fatal_sig_handler;
	(void)sigaction(SIGTERM, &sa, &g_tui_old_term);
	(void)sigaction(SIGHUP, &sa, &g_tui_old_hup);
	(void)sigaction(SIGQUIT, &sa, &g_tui_old_quit);

	sa.sa_handler = tui_sigtstp_handler;
	(void)sigaction(SIGTSTP, &sa, &g_tui_old_tstp);

	sa.sa_handler = tui_sigcont_handler;
	(void)sigaction(SIGCONT, &sa, &g_tui_old_cont);

	if (tcgetattr(STDIN_FILENO, &g_tui_orig_term) == 0) {
		g_tui_raw_term = g_tui_orig_term;
		g_tui_raw_term.c_lflag &= (tcflag_t)~(ICANON | ECHO);
		g_tui_raw_term.c_cc[VMIN] = 0;
		g_tui_raw_term.c_cc[VTIME] = 0;
		if (tcsetattr(STDIN_FILENO, TCSANOW, &g_tui_raw_term) == 0)
			g_tui_in_raw = 1;
	}
	const char init_seq[] = "\033[?1049h\033[?25l\033[2J\033[H";
	tui_write_all_async(STDOUT_FILENO, init_seq, sizeof(init_seq) - 1);
	g_tui_in_alt = 1;
}

static void tui_leave_interactive(void)
{
	if (g_tui_in_alt) {
		const char exit_seq[] = "\033[?25h\033[?1049l";
		tui_write_all_async(STDOUT_FILENO, exit_seq, sizeof(exit_seq) - 1);
		g_tui_in_alt = 0;
	}
	if (g_tui_in_raw) {
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &g_tui_orig_term);
		g_tui_in_raw = 0;
	}
	(void)sigaction(SIGINT, &g_tui_old_int, NULL);
	(void)sigaction(SIGWINCH, &g_tui_old_winch, NULL);
	(void)sigaction(SIGTERM, &g_tui_old_term, NULL);
	(void)sigaction(SIGHUP, &g_tui_old_hup, NULL);
	(void)sigaction(SIGQUIT, &g_tui_old_quit, NULL);
	(void)sigaction(SIGTSTP, &g_tui_old_tstp, NULL);
	(void)sigaction(SIGCONT, &g_tui_old_cont, NULL);
}

static inline double tui_clean_pps(double v)
{
	return (isfinite(v) && v >= 0.0) ? v : 0.0;
}

struct tui_framebuf {
	char *buf;
	size_t cap;
	size_t len;
};

static void fb_printf(struct tui_framebuf *fb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void fb_printf(struct tui_framebuf *fb, const char *fmt, ...)
{
	if (!fb || !fb->buf || fb->len + 1 >= fb->cap)
		return;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(fb->buf + fb->len, fb->cap - fb->len, fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t add = (size_t)n;
		if (fb->len + add >= fb->cap)
			fb->len = fb->cap - 1;
		else
			fb->len += add;
	}
}

static void fb_repeat(struct tui_framebuf *fb, const char *utf8_ch, int count)
{
	for (int i = 0; i < count; i++)
		fb_printf(fb, "%s", utf8_ch);
}

static void fb_braille(struct tui_framebuf *fb, unsigned char mask)
{
	unsigned int cp = 0x2800U | (unsigned int)mask;
	char u8[4];
	u8[0] = (char)(0xE0U | ((cp >> 12) & 0x0FU));
	u8[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
	u8[2] = (char)(0x80U | (cp & 0x3FU));
	u8[3] = '\0';
	fb_printf(fb, "%s", u8);
}

static unsigned char braille_bit(int col, int row)
{
	static const unsigned char map[2][4] = {
		{ 0x01, 0x02, 0x04, 0x40 },
		{ 0x08, 0x10, 0x20, 0x80 },
	};
	return map[col & 1][row & 3];
}

struct tui_rgb { unsigned char r, g, b; };

struct tui_series_pal {
	struct tui_rgb stroke; /* bright top-edge line */
	struct tui_rgb fill;   /* darker translucent-look body fill */
};

/* Stack order bottom->top matches Grafana stacked-area palette:
 * 0=TCP (Blue), 1=DNS (Green), 2=ARP (Purple), 3=ICMP (Orange/Coral), 4=UDP (Yellow) */
static const char *const TUI_PROTO_NAME[TUI_PROTO_N] = {
	"TCP", "DNS", "ARP", "ICMP", "UDP"
};

static const char *const TUI_THEME_NAME[3] = {
	"Lapis", "Neon", "Soft"
};

static const struct tui_series_pal TUI_PALETTES[3][TUI_PROTO_N] = {
	/* Theme 0: Grafana (bright top-edge stroke + darker muted body fill) */
	{
		{ {  96, 165, 250 }, {  37,  99, 175 } }, /* TCP:  Sky Blue / Deep Navy */
		{ {  74, 222, 128 }, {  21, 128,  61 } }, /* DNS:  Emerald  / Deep Forest */
		{ { 192, 132, 252 }, { 126,  58, 186 } }, /* ARP:  Lavender / Deep Plum */
		{ { 251, 146,  60 }, { 180,  75,  24 } }, /* ICMP: Orange   / Burnt Rust */
		{ { 250, 204,  21 }, { 185, 125,  14 } }, /* UDP:  Yellow   / Warm Gold */
	},
	/* Theme 1: Neon (high-energy vivid fill) */
	{
		{ {  56, 189, 248 }, {  14, 116, 180 } }, /* TCP:  Electric Cyan-Blue */
		{ {  34, 197,  94 }, {  21, 148,  68 } }, /* DNS:  Neon Green */
		{ { 232, 121, 249 }, { 162,  28, 175 } }, /* ARP:  Hot Magenta */
		{ { 244,  63,  94 }, { 190,  18,  60 } }, /* ICMP: Hot Rose-Red */
		{ { 253, 224,  71 }, { 202, 138,   4 } }, /* UDP:  Laser Yellow */
	},
	/* Theme 2: Soft / Nord (easy on eyes for long NOC shifts) */
	{
		{ { 136, 192, 208 }, {  76, 106, 138 } }, /* TCP:  Frost Blue */
		{ { 163, 190, 140 }, {  84, 112,  76 } }, /* DNS:  Sage Green */
		{ { 180, 142, 173 }, { 104,  76, 102 } }, /* ARP:  Muted Mauve */
		{ { 208, 135, 112 }, { 128,  74,  60 } }, /* ICMP: Terracotta */
		{ { 235, 203, 139 }, { 148, 122,  74 } }, /* UDP:  Warm Sand */
	},
};

static void fb_fg_rgb(struct tui_framebuf *fb, struct tui_rgb c)
{
	fb_printf(fb, "\033[38;2;%u;%u;%um", c.r, c.g, c.b);
}

static int tui_proto_index_by_name(const char *cls)
{
	if (!strcasecmp(cls, "tcp"))  return 0;
	if (!strcasecmp(cls, "dns"))  return 1;
	if (!strcasecmp(cls, "arp"))  return 2;
	if (!strcasecmp(cls, "icmp")) return 3;
	if (!strcasecmp(cls, "udp"))  return 4;
	return -1;
}

static void tui_fmt_rate(double pps, char *out, size_t out_sz)
{
	pps = tui_clean_pps(pps);
	if (pps >= 1000000.0)
		snprintf(out, out_sz, "%.2fM", pps / 1000000.0);
	else if (pps >= 10000.0)
		snprintf(out, out_sz, "%.1fk", pps / 1000.0);
	else if (pps >= 1000.0)
		snprintf(out, out_sz, "%.2fk", pps / 1000.0);
	else if (pps >= 100.0 || pps == 0.0)
		snprintf(out, out_sz, "%.0f", pps);
	else
		snprintf(out, out_sz, "%.1f", pps);
}

static void tui_fmt_count(unsigned long long v, char *out, size_t out_sz)
{
	if (v >= 1000000000ULL)
		snprintf(out, out_sz, "%.2fG", (double)v / 1000000000.0);
	else if (v >= 1000000ULL)
		snprintf(out, out_sz, "%.2fM", (double)v / 1000000.0);
	else if (v >= 10000ULL)
		snprintf(out, out_sz, "%.1fk", (double)v / 1000.0);
	else
		snprintf(out, out_sz, "%llu", v);
}

static int tui_extract_json_u64_in_obj(const char *json, const char *obj_name,
                                       const char *field_name, unsigned long long *out)
{
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\":{", obj_name);
	const char *obj = strstr(json, needle);
	if (!obj) return 0;
	const char *obj_end = strchr(obj, '}');
	if (!obj_end) return 0;

	char fneedle[64];
	snprintf(fneedle, sizeof(fneedle), "\"%s\":", field_name);
	const char *p = strstr(obj, fneedle);
	if (!p || p >= obj_end) return 0;
	p += strlen(fneedle);
	while (p < obj_end && (*p == ' ' || *p == '"')) p++;
	if (p >= obj_end || !isdigit((unsigned char)*p)) return 0;
	*out = strtoull(p, NULL, 10);
	return 1;
}

struct tui_sample {
	time_t wall_ts;
	double rx_pps;
	double pass_pps;
	double drop_pps;
	double out_pps;
	double in_pps;
	double proto_pps[TUI_PROTO_N]; /* TCP, DNS, ARP, ICMP, UDP */
};

struct tui_bucket {
	time_t start_ts;
	unsigned long long rx_pkts;
	unsigned long long pass_pkts;
	unsigned long long drop_pkts;
	double sum_rx_pps;
	double max_rx_pps;
	int ticks;
};

struct tui_class_row {
	char name[24];
	char mode[16];
	unsigned long long baseline_pps;
	unsigned streak_atk;
	unsigned stable;
};

struct tui_dir_counters {
	unsigned long long pass;
	unsigned long long drop;
	double pass_pps;
	double drop_pps;
	int valid;
};

struct tui_state {
	char health[32];
	char topology[32];
	char out_if[32];
	char in_if[32];
	char xdp_policy[32];
	char protected_ip[64];
	char detect_mode[32];
	char macro_engine[32];
	int running;
	int attached;
	int pending_confirm;

	int have_prev;
	unsigned long long prev_sample_ns;
	unsigned long long prev_rx, prev_pass, prev_drop;
	unsigned long long cur_rx, cur_pass, cur_drop;
	double rx_pps, pass_pps, drop_pps;
	int traffic_ok;
	char traffic_err[128];

	/* Per-protocol counters & rates (0=TCP, 1=DNS, 2=ARP, 3=ICMP, 4=UDP) */
	int proto_supported;
	int have_prev_proto;
	unsigned long long prev_proto_ns;
	unsigned long long prev_proto_pass[TUI_PROTO_N];
	unsigned long long prev_proto_drop[TUI_PROTO_N];
	unsigned long long cur_proto_pass[TUI_PROTO_N];
	unsigned long long cur_proto_drop[TUI_PROTO_N];
	double proto_pass_pps[TUI_PROTO_N];
	double proto_drop_pps[TUI_PROTO_N];
	double proto_pps[TUI_PROTO_N];
	double proto_sum[TUI_PROTO_N];
	double proto_min[TUI_PROTO_N];
	double proto_max[TUI_PROTO_N];
	unsigned long long proto_samples;

	struct tui_dir_counters dir_out;
	struct tui_dir_counters dir_in;
	int have_prev_dir;
	unsigned long long prev_dir_ns;
	unsigned long long prev_out_pass, prev_out_drop;
	unsigned long long prev_in_pass, prev_in_drop;

	unsigned long long rate_samples;
	double sum_rx_pps, min_rx_pps, max_rx_pps;
	double sum_pass_pps, min_pass_pps, max_pass_pps;
	double sum_drop_pps, min_drop_pps, max_drop_pps;

	struct tui_sample hist[TUI_HIST_CAP];
	int hist_head;
	int hist_count;

	struct tui_bucket buckets[TUI_BUCKET_CAP];
	int bucket_count;

	struct tui_class_row classes[TUI_MAX_CLASSES];
	int class_count;

	char ml_state[32];
	char ml_probation[16];
	char ml_blocked[16];
	char blocked_count[24];
	char tcp_est[24];
	int tcp_obs_active;
};

static void tui_reset_history(struct tui_state *st)
{
	st->rate_samples = 0;
	st->proto_samples = 0;
	st->sum_rx_pps = st->min_rx_pps = st->max_rx_pps = 0.0;
	st->sum_pass_pps = st->min_pass_pps = st->max_pass_pps = 0.0;
	st->sum_drop_pps = st->min_drop_pps = st->max_drop_pps = 0.0;
	for (int k = 0; k < TUI_PROTO_N; k++)
		st->proto_sum[k] = st->proto_min[k] = st->proto_max[k] = 0.0;
	st->hist_head = 0;
	st->hist_count = 0;
	st->bucket_count = 0;
}

static unsigned long long tui_mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static void tui_record_sample(struct tui_state *st, time_t now_ts,
                              unsigned long long d_rx, unsigned long long d_pass, unsigned long long d_drop,
                              double rx_pps, double pass_pps, double drop_pps)
{
	struct tui_sample *slot = &st->hist[st->hist_head];
	slot->wall_ts = now_ts;
	slot->rx_pps = rx_pps;
	slot->pass_pps = pass_pps;
	slot->drop_pps = drop_pps;
	slot->out_pps = st->dir_out.pass_pps + st->dir_out.drop_pps;
	slot->in_pps = st->dir_in.pass_pps + st->dir_in.drop_pps;
	for (int k = 0; k < TUI_PROTO_N; k++)
		slot->proto_pps[k] = st->proto_pps[k];

	st->hist_head = (st->hist_head + 1) % TUI_HIST_CAP;
	if (st->hist_count < TUI_HIST_CAP)
		st->hist_count++;

	if (st->rate_samples == 0) {
		st->min_rx_pps = st->max_rx_pps = rx_pps;
		st->min_pass_pps = st->max_pass_pps = pass_pps;
		st->min_drop_pps = st->max_drop_pps = drop_pps;
	} else {
		if (rx_pps < st->min_rx_pps) st->min_rx_pps = rx_pps;
		if (rx_pps > st->max_rx_pps) st->max_rx_pps = rx_pps;
		if (pass_pps < st->min_pass_pps) st->min_pass_pps = pass_pps;
		if (pass_pps > st->max_pass_pps) st->max_pass_pps = pass_pps;
		if (drop_pps < st->min_drop_pps) st->min_drop_pps = drop_pps;
		if (drop_pps > st->max_drop_pps) st->max_drop_pps = drop_pps;
	}
	st->sum_rx_pps += rx_pps;
	st->sum_pass_pps += pass_pps;
	st->sum_drop_pps += drop_pps;
	st->rate_samples++;

	if (st->proto_supported) {
		for (int k = 0; k < TUI_PROTO_N; k++) {
			double v = st->proto_pps[k];
			if (st->proto_samples == 0) {
				st->proto_min[k] = st->proto_max[k] = v;
			} else {
				if (v < st->proto_min[k]) st->proto_min[k] = v;
				if (v > st->proto_max[k]) st->proto_max[k] = v;
			}
			st->proto_sum[k] += v;
		}
		st->proto_samples++;
	}

	time_t bstart = (now_ts / TUI_BUCKET_SEC) * TUI_BUCKET_SEC;
	if (st->bucket_count == 0 || st->buckets[st->bucket_count - 1].start_ts != bstart) {
		if (st->bucket_count == TUI_BUCKET_CAP) {
			memmove(&st->buckets[0], &st->buckets[1],
			        (TUI_BUCKET_CAP - 1) * sizeof(struct tui_bucket));
			st->bucket_count = TUI_BUCKET_CAP - 1;
		}
		struct tui_bucket *b = &st->buckets[st->bucket_count++];
		memset(b, 0, sizeof(*b));
		b->start_ts = bstart;
	}
	struct tui_bucket *cur = &st->buckets[st->bucket_count - 1];
	cur->rx_pkts += d_rx;
	cur->pass_pkts += d_pass;
	cur->drop_pkts += d_drop;
	cur->sum_rx_pps += rx_pps;
	if (rx_pps > cur->max_rx_pps) cur->max_rx_pps = rx_pps;
	cur->ticks++;
}

static void tui_poll_daemon(const struct cli_opts *opts, struct tui_state *st)
{
	char resp[LAPIS_CTL_MAX_RESPONSE];
	resp[0] = '\0';
	size_t rlen = 0;
	time_t now_ts = time(NULL);

	if (probe_wire_silent(opts, "STATUS", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		char v[64];
		(void)extract_kv_token(resp, "health", st->health, sizeof(st->health));
		(void)extract_kv_token(resp, "topology", st->topology, sizeof(st->topology));
		(void)extract_kv_token(resp, "out", st->out_if, sizeof(st->out_if));
		(void)extract_kv_token(resp, "in", st->in_if, sizeof(st->in_if));
		(void)extract_kv_token(resp, "xdp_policy", st->xdp_policy, sizeof(st->xdp_policy));
		(void)extract_kv_token(resp, "protected", st->protected_ip, sizeof(st->protected_ip));
		(void)extract_kv_token(resp, "v5_mode", st->detect_mode, sizeof(st->detect_mode));
		(void)extract_kv_token(resp, "macro_engine", st->macro_engine, sizeof(st->macro_engine));
		if (extract_kv_token(resp, "running", v, sizeof(v))) st->running = !strcmp(v, "yes");
		if (extract_kv_token(resp, "attached", v, sizeof(v))) st->attached = !strcmp(v, "yes");
		if (extract_kv_token(resp, "pending_confirm", v, sizeof(v))) st->pending_confirm = !strcmp(v, "1");
	}

	/* Poll directional BEFORE GET traffic so out_pps/in_pps land in the same sample tick */
	if (probe_wire_silent(opts, "GET directional-traffic", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		unsigned long long op = 0, od = 0, ip = 0, id = 0;
		int ok_out = tui_extract_json_u64_in_obj(resp, "outside", "pass", &op) &&
		             tui_extract_json_u64_in_obj(resp, "outside", "drop", &od);
		int ok_in = tui_extract_json_u64_in_obj(resp, "inside", "pass", &ip) &&
		            tui_extract_json_u64_in_obj(resp, "inside", "drop", &id);
		unsigned long long now_ns = tui_mono_ns();
		if (ok_out) { st->dir_out.valid = 1; st->dir_out.pass = op; st->dir_out.drop = od; }
		if (ok_in) { st->dir_in.valid = 1; st->dir_in.pass = ip; st->dir_in.drop = id; }
		if (st->have_prev_dir && now_ns > st->prev_dir_ns) {
			double dt = (double)(now_ns - st->prev_dir_ns) / 1e9;
			if (dt < 0.05) dt = 0.05;
			if (ok_out && op >= st->prev_out_pass && od >= st->prev_out_drop) {
				st->dir_out.pass_pps = (double)(op - st->prev_out_pass) / dt;
				st->dir_out.drop_pps = (double)(od - st->prev_out_drop) / dt;
			}
			if (ok_in && ip >= st->prev_in_pass && id >= st->prev_in_drop) {
				st->dir_in.pass_pps = (double)(ip - st->prev_in_pass) / dt;
				st->dir_in.drop_pps = (double)(id - st->prev_in_drop) / dt;
			}
		}
		if (ok_out || ok_in) {
			st->prev_dir_ns = now_ns;
			st->prev_out_pass = op; st->prev_out_drop = od;
			st->prev_in_pass = ip; st->prev_in_drop = id;
			st->have_prev_dir = 1;
		}
	}

	/* Poll per-protocol counters (order: 0=TCP, 1=DNS, 2=ARP, 3=ICMP, 4=UDP) */
	if (probe_wire_silent(opts, "GET class-traffic", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		static const char *const pkeys[TUI_PROTO_N] = {
			"tcp_pass", "dns_pass", "arp_pass", "icmp_pass", "udp_pass"
		};
		static const char *const dkeys[TUI_PROTO_N] = {
			"tcp_drop", "dns_drop", "arp_drop", "icmp_drop", "udp_drop"
		};
		char s_ns[32], tv[32];
		unsigned long long sns = extract_kv_token(resp, "sample_ns", s_ns, sizeof(s_ns))
		                         ? strtoull(s_ns, NULL, 10) : tui_mono_ns();
		int ok_all = 1;
		unsigned long long pp[TUI_PROTO_N] = {0}, dp[TUI_PROTO_N] = {0};
		for (int k = 0; k < TUI_PROTO_N; k++) {
			if (!extract_kv_token(resp, pkeys[k], tv, sizeof(tv))) { ok_all = 0; break; }
			pp[k] = strtoull(tv, NULL, 10);
			if (!extract_kv_token(resp, dkeys[k], tv, sizeof(tv))) { ok_all = 0; break; }
			dp[k] = strtoull(tv, NULL, 10);
		}
		if (ok_all) {
			st->proto_supported = 1;
			double dt = 0.0;
			if (st->have_prev_proto && sns > st->prev_proto_ns) {
				dt = (double)(sns - st->prev_proto_ns) / 1e9;
				if (dt < 0.05) dt = 0.05;
			}
			for (int k = 0; k < TUI_PROTO_N; k++) {
				st->cur_proto_pass[k] = pp[k];
				st->cur_proto_drop[k] = dp[k];
				if (dt > 0.0 && pp[k] >= st->prev_proto_pass[k] && dp[k] >= st->prev_proto_drop[k]) {
					st->proto_pass_pps[k] = (double)(pp[k] - st->prev_proto_pass[k]) / dt;
					st->proto_drop_pps[k] = (double)(dp[k] - st->prev_proto_drop[k]) / dt;
					st->proto_pps[k] = st->proto_pass_pps[k] + st->proto_drop_pps[k];
				} else if (!st->have_prev_proto) {
					st->proto_pass_pps[k] = st->proto_drop_pps[k] = st->proto_pps[k] = 0.0;
				}
				st->prev_proto_pass[k] = pp[k];
				st->prev_proto_drop[k] = dp[k];
			}
			st->prev_proto_ns = sns;
			st->have_prev_proto = 1;
		}
	}

	if (probe_wire_silent(opts, "GET traffic", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		char s_rx[32], s_pass[32], s_drop[32], s_ns[32];
		if (extract_kv_token(resp, "rx", s_rx, sizeof(s_rx)) &&
		    extract_kv_token(resp, "pass", s_pass, sizeof(s_pass)) &&
		    extract_kv_token(resp, "drop", s_drop, sizeof(s_drop))) {
			unsigned long long rx = strtoull(s_rx, NULL, 10);
			unsigned long long pass = strtoull(s_pass, NULL, 10);
			unsigned long long drop = strtoull(s_drop, NULL, 10);
			unsigned long long sns = extract_kv_token(resp, "sample_ns", s_ns, sizeof(s_ns))
			                         ? strtoull(s_ns, NULL, 10) : tui_mono_ns();

			st->traffic_ok = 1;
			st->traffic_err[0] = '\0';
			st->cur_rx = rx; st->cur_pass = pass; st->cur_drop = drop;

			if (st->have_prev && sns > st->prev_sample_ns &&
			    rx >= st->prev_rx && pass >= st->prev_pass && drop >= st->prev_drop) {
				double dt = (double)(sns - st->prev_sample_ns) / 1e9;
				if (dt < 0.05) dt = 0.05;
				unsigned long long d_rx = rx - st->prev_rx;
				unsigned long long d_pass = pass - st->prev_pass;
				unsigned long long d_drop = drop - st->prev_drop;
				st->rx_pps = (double)d_rx / dt;
				st->pass_pps = (double)d_pass / dt;
				st->drop_pps = (double)d_drop / dt;
				tui_record_sample(st, now_ts, d_rx, d_pass, d_drop,
				                  st->rx_pps, st->pass_pps, st->drop_pps);
			} else if (!st->have_prev) {
				st->rx_pps = st->pass_pps = st->drop_pps = 0.0;
				tui_record_sample(st, now_ts, 0, 0, 0, 0.0, 0.0, 0.0);
			}
			st->prev_sample_ns = sns;
			st->prev_rx = rx; st->prev_pass = pass; st->prev_drop = drop;
			st->have_prev = 1;
		}
	} else {
		st->traffic_ok = 0;
		const char *msg = resp;
		if (!strncmp(msg, "ERR ", 4)) msg += 4;
		snprintf(st->traffic_err, sizeof(st->traffic_err), "%.120s", msg[0] ? msg : "XDP traffic unavailable");
		char *nl = strchr(st->traffic_err, '\n');
		if (nl) *nl = '\0';
		sanitize_tty_str_inplace(st->traffic_err);
	}

	if (probe_wire_silent(opts, "GET mode", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		st->class_count = 0;
		const char *p = resp;
		while (*p && st->class_count < TUI_MAX_CLASSES) {
			const char *nl = strchr(p, '\n');
			size_t llen = nl ? (size_t)(nl - p) : strlen(p);
			if (llen > 0 && llen < 256) {
				char line[256];
				memcpy(line, p, llen);
				line[llen] = '\0';
				char cls[24], mode[16], base[24], atk[16], stab[16];
				if (extract_kv_token(line, "class", cls, sizeof(cls)) &&
				    extract_kv_token(line, "mode", mode, sizeof(mode))) {
					struct tui_class_row *cr = &st->classes[st->class_count++];
					snprintf(cr->name, sizeof(cr->name), "%s", cls);
					snprintf(cr->mode, sizeof(cr->mode), "%s", mode);
					cr->baseline_pps = extract_kv_token(line, "baseline_pps", base, sizeof(base))
					                   ? strtoull(base, NULL, 10) : 0ULL;
					cr->streak_atk = extract_kv_token(line, "streak_atk", atk, sizeof(atk))
					                 ? (unsigned)strtoul(atk, NULL, 10) : 0U;
					cr->stable = extract_kv_token(line, "stable", stab, sizeof(stab))
					             ? (unsigned)strtoul(stab, NULL, 10) : 0U;
				}
			}
			if (!nl) break;
			p = nl + 1;
		}
	}

	if (probe_wire_silent(opts, "GET ddos-status", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		char ready_v[16] = "";
		if (extract_kv_token(resp, "ml_ready", ready_v, sizeof(ready_v))) {
			snprintf(st->ml_state, sizeof(st->ml_state), "%s", !strcmp(ready_v, "1") ? "READY" : "WARMUP");
		} else {
			(void)extract_kv_token(resp, "state", st->ml_state, sizeof(st->ml_state));
		}
		if (!extract_kv_token(resp, "micro_probation_cnt", st->ml_probation, sizeof(st->ml_probation)))
			(void)extract_kv_token(resp, "probation", st->ml_probation, sizeof(st->ml_probation));
		if (!extract_kv_token(resp, "micro_blocked_cnt", st->ml_blocked, sizeof(st->ml_blocked)))
			(void)extract_kv_token(resp, "blocked", st->ml_blocked, sizeof(st->ml_blocked));
	}

	if (probe_wire_silent(opts, "GET blocked-count", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		if (!strncmp(resp, "OK ", 3)) {
			snprintf(st->blocked_count, sizeof(st->blocked_count), "%.20s", resp + 3);
			char *nl = strchr(st->blocked_count, '\n');
			if (nl) *nl = '\0';
			sanitize_tty_str_inplace(st->blocked_count);
		}
	}

	if (probe_wire_silent(opts, "GET tcp-observer", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		char v[32];
		if (extract_kv_token(resp, "active", v, sizeof(v)))
			st->tcp_obs_active = !strcmp(v, "yes");
		(void)extract_kv_token(resp, "sk_established_cnt", st->tcp_est, sizeof(st->tcp_est));
	}
}

static void tui_append_bar(struct tui_framebuf *fb, double pass_v, double drop_v, int w)
{
	pass_v = tui_clean_pps(pass_v);
	drop_v = tui_clean_pps(drop_v);
	double tot = pass_v + drop_v;
	if (w <= 0) return;
	if (tot <= 0.0001) {
		fb_printf(fb, "\033[38;2;51;65;85m");
		fb_repeat(fb, "─", w);
		fb_printf(fb, "\033[0m");
		return;
	}
	int pfill = (int)((pass_v / tot) * w + 0.5);
	if (pfill > w) pfill = w;
	int dfill = w - pfill;
	if (drop_v > 0.0 && dfill == 0 && w >= 2) { dfill = 1; pfill = w - 1; }
	if (pfill > 0) {
		fb_printf(fb, "\033[38;2;34;197;94m");
		fb_repeat(fb, "━", pfill);
	}
	if (dfill > 0) {
		fb_printf(fb, "\033[38;2;239;68;68m");
		fb_repeat(fb, "━", dfill);
	}
	fb_printf(fb, "\033[0m");
}

static void tui_render_xaxis(const struct tui_state *st, int inner_w, int y_label_w,
                             int plot_w, int visible, struct tui_framebuf *fb)
{
	const char *RST = "\033[0m";
	const char *DIM = "\033[38;2;100;116;139m";
	const char *BRD = "\033[38;2;51;65;85m";
	int x_rpad = inner_w - y_label_w - 1 - plot_w;

	fb_printf(fb, "%s│%s        %s└", BRD, RST, BRD);
	fb_repeat(fb, "─", plot_w);
	if (x_rpad > 0) fb_repeat(fb, " ", x_rpad);
	fb_printf(fb, "│%s\033[K\n", RST);

	char t_left[16] = "--:--:--", t_mid[16] = "--:--:--", t_right[16] = "--:--:--";
	if (visible > 0) {
		int idx_l = (st->hist_head - visible + TUI_HIST_CAP) % TUI_HIST_CAP;
		int idx_m = (st->hist_head - (visible / 2) - 1 + TUI_HIST_CAP) % TUI_HIST_CAP;
		int idx_r = (st->hist_head - 1 + TUI_HIST_CAP) % TUI_HIST_CAP;
		struct tm tl, tm_, tr;
		if (localtime_r(&st->hist[idx_l].wall_ts, &tl))
			strftime(t_left, sizeof(t_left), "%H:%M:%S", &tl);
		if (localtime_r(&st->hist[idx_m].wall_ts, &tm_))
			strftime(t_mid, sizeof(t_mid), "%H:%M:%S", &tm_);
		if (localtime_r(&st->hist[idx_r].wall_ts, &tr))
			strftime(t_right, sizeof(t_right), "%H:%M:%S", &tr);
	}
	int gap1 = (plot_w - 24) / 2;
	int gap2 = plot_w - 24 - gap1;
	if (gap1 < 1) gap1 = 1;
	if (gap2 < 1) gap2 = 1;
	fb_printf(fb, "%s│%s         %s%s", BRD, RST, DIM, t_left);
	fb_repeat(fb, " ", gap1);
	fb_printf(fb, "%s", t_mid);
	fb_repeat(fb, " ", gap2);
	fb_printf(fb, "%s%s", t_right, RST);
	if (x_rpad > 0) fb_repeat(fb, " ", x_rpad);
	fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
}

static void tui_render_frame(const struct tui_state *st, int cols, int rows,
                             int interval_ms, int paused, int active_tab,
                             int proto_line_mode, int theme_idx,
                             int interactive, struct tui_framebuf *fb)
{
	fb->len = 0;
	if (cols < 76) cols = 76;
	if (cols > 180) cols = 180;
	if (rows < 24) rows = 24;
	if (theme_idx < 0 || theme_idx > 2) theme_idx = 0;

	const char *RST = "\033[0m";
	const char *DIM = "\033[38;2;100;116;139m";
	const char *MUTED = "\033[38;2;148;163;184m";
	const char *BRD = "\033[38;2;51;65;85m";
	const char *CYN = "\033[38;2;56;189;248m";
	const char *GRN = "\033[38;2;74;222;128m";
	const char *RED = "\033[38;2;248;113;113m";
	const char *AMB = "\033[38;2;251;191;36m";
	const char *WHT = "\033[1;38;2;241;245;249m";

	if (interactive)
		fb_printf(fb, "\033[H");

	/* ---- 1. SINGLE-LINE HEADER + TAB BAR ---- */
	time_t now = time(NULL);
	struct tm tm_now;
	char clock_s[16] = "--:--:--";
	if (localtime_r(&now, &tm_now))
		strftime(clock_s, sizeof(clock_s), "%H:%M:%S", &tm_now);

	const char *hbadge = !strcmp(st->health, "ready")
	                     ? "\033[1;38;2;15;23;42;48;2;34;197;94m READY \033[0m"
	                     : "\033[1;38;2;255;255;255;48;2;220;38;38m DEGRADED \033[0m";
	const char *sbadge = paused
	                     ? "\033[1;38;2;15;23;42;48;2;251;191;36m PAUSED \033[0m"
	                     : "\033[1;38;2;15;23;42;48;2;56;189;248m LIVE \033[0m";

	int is_host = (!strcmp(st->topology, "host") || !st->in_if[0] || !strcmp(st->in_if, "none"));
	const char *tab_labels[3] = { "1:Protocols", "2:PASS/DROP", is_host ? "3:Host NIC" : "3:Directional" };
	fb_printf(fb, "\033[48;2;15;23;42m %s◆ LAPIS%s %s %s  ", WHT, RST, hbadge, sbadge);
	for (int t = 0; t < 3; t++) {
		if (t == active_tab)
			fb_printf(fb, "\033[1;38;2;15;23;42;48;2;226;232;240m %s \033[48;2;15;23;42m ", tab_labels[t]);
		else
			fb_printf(fb, "\033[38;2;148;163;184;48;2;30;41;59m %s \033[48;2;15;23;42m ", tab_labels[t]);
	}
	fb_printf(fb, " %s%s%s\033[K\n", CYN, clock_s, RST);

	int inner_w = cols - 2;
	int y_label_w = 8;
	int plot_w = inner_w - y_label_w - 2;
	if (plot_w < 24) plot_w = 24;
	if (plot_w * 2 > TUI_HIST_CAP) plot_w = TUI_HIST_CAP / 2;
	int sub_cols = plot_w * 2;
	int visible = st->hist_count < sub_cols ? st->hist_count : sub_cols;

	/* =====================================================================
	 * TAB 0: PER-PROTOCOL GRAFANA STACKED AREA (bright edge + dark fill)
	 * ===================================================================== */
	if (active_tab == 0) {
		int reserve_rows = st->proto_supported ? 22 : 19;
		int chart_rows = rows - reserve_rows;
		if (chart_rows < 6) chart_rows = 6;
		if (chart_rows > 14) chart_rows = 14;

		double y_max = 10.0;
		for (int i = 0; i < visible; i++) {
			int idx = (st->hist_head - visible + i + TUI_HIST_CAP) % TUI_HIST_CAP;
			const struct tui_sample *sp = &st->hist[idx];
			if (!proto_line_mode) {
				double sum = 0.0;
				for (int k = 0; k < TUI_PROTO_N; k++) sum += sp->proto_pps[k];
				if (sum > y_max) y_max = sum;
			} else {
				for (int k = 0; k < TUI_PROTO_N; k++)
					if (sp->proto_pps[k] > y_max) y_max = sp->proto_pps[k];
			}
		}
		double ceil_y = y_max * 1.15;
		if (ceil_y < 10.0) ceil_y = 10.0;

		char title_buf[128];
		snprintf(title_buf, sizeof(title_buf),
		         " Per-Protocol %s [%s] (%dms/tick, %ds) ",
		         proto_line_mode ? "Lines" : "Stacked Area",
		         TUI_THEME_NAME[theme_idx],
		         interval_ms, (sub_cols * interval_ms) / 1000);
		int pad_top = inner_w - (int)strlen(title_buf) - 1;
		if (pad_top < 0) pad_top = 0;

		fb_printf(fb, "%s╭─%s%s%s%s", BRD, CYN, title_buf, RST, BRD);
		fb_repeat(fb, "─", pad_top);
		fb_printf(fb, "╮%s\033[K\n", RST);

		int total_py = chart_rows * 4;
		for (int r = 0; r < chart_rows; r++) {
			char ylab[16] = "";
			if (r == 0) tui_fmt_rate(ceil_y, ylab, sizeof(ylab));
			else if (r == chart_rows / 2) tui_fmt_rate(ceil_y * 0.5, ylab, sizeof(ylab));
			else if (r == chart_rows - 1) snprintf(ylab, sizeof(ylab), "0");
			fb_printf(fb, "%s│%s %s%6s%s %s┤%s", BRD, RST, MUTED, ylab, RST, BRD, RST);

			int is_grid = (r == 0 || r == chart_rows / 2 || r == chart_rows - 1);

			for (int x = 0; x < plot_w; x++) {
				unsigned char edge_mask = 0;
				unsigned char fill_mask = 0;
				int edge_k = -1;
				int fill_k = -1;
				int k_counts[TUI_PROTO_N] = {0};

				for (int sc = 0; sc < 2; sc++) {
					int sx = x * 2 + sc;
					int sample_off = sx - (sub_cols - visible);
					if (sample_off < 0 || sample_off >= visible) continue;
					int idx = (st->hist_head - visible + sample_off + TUI_HIST_CAP) % TUI_HIST_CAP;
					const struct tui_sample *sp = &st->hist[idx];

					if (!proto_line_mode) {
						double cum = 0.0;
						int prev_py = -1;
						int band_lo[TUI_PROTO_N], band_hi[TUI_PROTO_N];
						for (int k = 0; k < TUI_PROTO_N; k++) {
							double v = sp->proto_pps[k];
							if (v <= 0.0) { band_lo[k] = 1; band_hi[k] = 0; continue; }
							cum += v;
							int hi = (int)((cum / ceil_y) * (total_py - 1) + 0.45);
							if (hi <= prev_py) hi = prev_py + 1;
							if (hi >= total_py) hi = total_py - 1;
							band_lo[k] = prev_py + 1;
							band_hi[k] = hi;
							prev_py = hi;
						}
						for (int sr = 0; sr < 4; sr++) {
							int py = total_py - 1 - (r * 4 + sr);
							for (int k = 0; k < TUI_PROTO_N; k++) {
								if (py >= band_lo[k] && py <= band_hi[k]) {
									if (py == band_hi[k]) {
										edge_mask |= braille_bit(sc, sr);
										edge_k = k; /* highest band stroke wins */
									} else {
										fill_mask |= braille_bit(sc, sr);
										k_counts[k]++;
									}
									break;
								}
							}
						}
					} else {
						for (int k = 0; k < TUI_PROTO_N; k++) {
							double v = sp->proto_pps[k];
							if (v <= 0.0) continue;
							int ky = (int)((v / ceil_y) * (total_py - 1) + 0.45);
							if (ky >= total_py) ky = total_py - 1;
							for (int sr = 0; sr < 4; sr++) {
								int py = total_py - 1 - (r * 4 + sr);
								if (py == ky) {
									edge_mask |= braille_bit(sc, sr);
									edge_k = k;
								}
							}
						}
					}
				}

				int best_cnt = 0;
				for (int k = 0; k < TUI_PROTO_N; k++) {
					if (k_counts[k] > best_cnt) { best_cnt = k_counts[k]; fill_k = k; }
				}

				if (edge_mask == 0 && fill_mask == 0) {
					if (is_grid && (x % 2 == 0))
						fb_printf(fb, "\033[38;2;40;52;70m·\033[0m");
					else
						fb_printf(fb, " ");
				} else if (edge_mask != 0) {
					/* Bright glowing top-edge Braille rim (no solid BG box) */
					fb_fg_rgb(fb, TUI_PALETTES[theme_idx][edge_k].stroke);
					fb_braille(fb, (unsigned char)(edge_mask | fill_mask));
					fb_printf(fb, "%s", RST);
				} else {
					/* Interior body of stacked band: muted dark shaded fill */
					fb_fg_rgb(fb, TUI_PALETTES[theme_idx][fill_k].fill);
					fb_braille(fb, fill_mask);
					fb_printf(fb, "%s", RST);
				}
			}
			int right_pad = inner_w - y_label_w - 1 - plot_w;
			if (right_pad > 0) fb_repeat(fb, " ", right_pad);
			fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
		}

		tui_render_xaxis(st, inner_w, y_label_w, plot_w, visible, fb);

		if (st->proto_supported) {
			for (int k = TUI_PROTO_N - 1; k >= 0; k--) {
				double avg_k = st->proto_samples ? st->proto_sum[k] / (double)st->proto_samples : 0.0;
				char ck[16], ak[16], mk[16], xk[16], pk[16], dk[16];
				tui_fmt_rate(st->proto_pps[k], ck, sizeof(ck));
				tui_fmt_rate(avg_k, ak, sizeof(ak));
				tui_fmt_rate(st->proto_min[k], mk, sizeof(mk));
				tui_fmt_rate(st->proto_max[k], xk, sizeof(xk));
				tui_fmt_rate(st->proto_pass_pps[k], pk, sizeof(pk));
				tui_fmt_rate(st->proto_drop_pps[k], dk, sizeof(dk));
				fb_printf(fb, "%s│%s  ", BRD, RST);
				fb_fg_rgb(fb, TUI_PALETTES[theme_idx][k].stroke);
				fb_printf(fb, "■%s %-5s  %sCur:%s ", RST, TUI_PROTO_NAME[k], DIM, RST);
				fb_fg_rgb(fb, TUI_PALETTES[theme_idx][k].stroke);
				fb_printf(fb, "%7s%s pps  %sAvg:%s %7s  %sMin:%s %6s  %sMax:%s %7s  %sPass:%s %s%6s%s  %sDrop:%s %s%7s%s\033[K\n",
				          ck, RST, DIM, RST, ak, DIM, RST, mk, DIM, RST, xk,
				          DIM, RST, GRN, pk, RST, DIM, RST, RED, dk, RST);
			}
			char rx_s[16], ps_s[16], dr_s[16], tr_s[16];
			double drop_pct = st->cur_rx > 0 ? (100.0 * (double)st->cur_drop / (double)st->cur_rx) : 0.0;
			tui_fmt_rate(st->rx_pps, rx_s, sizeof(rx_s));
			tui_fmt_rate(st->pass_pps, ps_s, sizeof(ps_s));
			tui_fmt_rate(st->drop_pps, dr_s, sizeof(dr_s));
			tui_fmt_count(st->cur_rx, tr_s, sizeof(tr_s));
			fb_printf(fb, "%s│%s  %sTOTAL:%s %s%s pps%s  (%sPASS:%s %s%s%s · %sDROP:%s %s%s%s · %sDrop%%:%s %.1f%% · %sPkts:%s %s)\033[K\n",
			          BRD, RST, DIM, RST, WHT, rx_s, RST,
			          DIM, RST, GRN, ps_s, RST, DIM, RST, RED, dr_s, RST,
			          DIM, RST, drop_pct, DIM, RST, tr_s);
		} else {
			fb_printf(fb, "%s│%s  %sPer-protocol counters require updated lapisd (restart lapisd). Use [→] for PASS/DROP.%s\033[K\n",
			          BRD, RST, AMB, RST);
		}
		fb_printf(fb, "%s╰", BRD); fb_repeat(fb, "─", inner_w); fb_printf(fb, "╯%s\033[K\n", RST);
	}

	/* =====================================================================
	 * TAB 1: PASS vs DROP MIRROR (RRDtool atas-bawah with bright edge + fill)
	 * ===================================================================== */
	else if (active_tab == 1) {
		int chart_rows = rows - 19;
		if (chart_rows < 6) chart_rows = 6;
		if (chart_rows > 14) chart_rows = 14;
		int top_rows = chart_rows / 2;
		if (top_rows < 3) top_rows = 3;
		int bot_rows = chart_rows - top_rows;
		if (bot_rows < 3) bot_rows = 3;

		double pass_max = 10.0, drop_max = 10.0;
		for (int i = 0; i < visible; i++) {
			int idx = (st->hist_head - visible + i + TUI_HIST_CAP) % TUI_HIST_CAP;
			if (st->hist[idx].pass_pps > pass_max) pass_max = st->hist[idx].pass_pps;
			if (st->hist[idx].drop_pps > drop_max) drop_max = st->hist[idx].drop_pps;
		}
		double ceil_pass = pass_max * 1.15;
		double ceil_drop = drop_max * 1.15;

		char title_buf[128];
		snprintf(title_buf, sizeof(title_buf),
		         " PASS (+up) vs DROP (-down) %s [%s] (%dms/tick) ",
		         proto_line_mode ? "Lines" : "Mirror", TUI_THEME_NAME[theme_idx], interval_ms);
		int pad_top = inner_w - (int)strlen(title_buf) - 1;
		if (pad_top < 0) pad_top = 0;
		fb_printf(fb, "%s╭─%s%s%s%s", BRD, CYN, title_buf, RST, BRD);
		fb_repeat(fb, "─", pad_top);
		fb_printf(fb, "╮%s\033[K\n", RST);

		struct tui_series_pal pass_pal = TUI_PALETTES[theme_idx][1]; /* Green */
		struct tui_series_pal drop_pal = TUI_PALETTES[theme_idx][3]; /* Coral/Red-Orange */
		if (theme_idx == 0) {
			drop_pal.stroke = (struct tui_rgb){ 248, 113, 113 };
			drop_pal.fill   = (struct tui_rgb){ 127,  29,  29 };
		}

		int top_py = top_rows * 4, bot_py = bot_rows * 4;
		for (int r = 0; r < top_rows; r++) {
			char ylab[16] = "";
			if (r == 0) tui_fmt_rate(ceil_pass, ylab, sizeof(ylab));
			else if (r == top_rows - 1) snprintf(ylab, sizeof(ylab), "+PASS");
			fb_printf(fb, "%s│%s %s%6s%s %s┤%s", BRD, RST, r == top_rows - 1 ? GRN : MUTED, ylab, RST, BRD, RST);
			int is_grid = (r == 0 || r == top_rows - 1);
			for (int x = 0; x < plot_w; x++) {
				unsigned char em = 0, fm = 0;
				for (int sc = 0; sc < 2; sc++) {
					int sx = x * 2 + sc;
					int sample_off = sx - (sub_cols - visible);
					if (sample_off < 0 || sample_off >= visible) continue;
					int idx = (st->hist_head - visible + sample_off + TUI_HIST_CAP) % TUI_HIST_CAP;
					double pv = st->hist[idx].pass_pps;
					if (pv <= 0.0) continue;
					int p_py = (int)((pv / ceil_pass) * (top_py - 1) + 0.45);
					if (p_py == 0) p_py = 1;
					if (p_py >= top_py) p_py = top_py - 1;
					for (int sr = 0; sr < 4; sr++) {
						int py = top_py - 1 - (r * 4 + sr);
						if (py == p_py) em |= braille_bit(sc, sr);
						else if (!proto_line_mode && py < p_py) fm |= braille_bit(sc, sr);
					}
				}
				if (!em && !fm) {
					if (is_grid && (x % 2 == 0)) fb_printf(fb, "\033[38;2;40;52;70m·\033[0m");
					else fb_printf(fb, " ");
				} else if (em) {
					fb_fg_rgb(fb, pass_pal.stroke); fb_braille(fb, (unsigned char)(em | fm)); fb_printf(fb, "%s", RST);
				} else {
					fb_fg_rgb(fb, pass_pal.fill); fb_braille(fb, fm); fb_printf(fb, "%s", RST);
				}
			}
			int right_pad = inner_w - y_label_w - 1 - plot_w;
			if (right_pad > 0) fb_repeat(fb, " ", right_pad);
			fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
		}
		for (int r = 0; r < bot_rows; r++) {
			char ylab[16] = "";
			if (r == 0) snprintf(ylab, sizeof(ylab), "-DROP");
			else if (r == bot_rows - 1) tui_fmt_rate(ceil_drop, ylab, sizeof(ylab));
			fb_printf(fb, "%s│%s %s%6s%s %s┤%s", BRD, RST, r == 0 ? RED : MUTED, ylab, RST, BRD, RST);
			int is_grid = (r == 0 || r == bot_rows - 1);
			for (int x = 0; x < plot_w; x++) {
				unsigned char em = 0, fm = 0;
				for (int sc = 0; sc < 2; sc++) {
					int sx = x * 2 + sc;
					int sample_off = sx - (sub_cols - visible);
					if (sample_off < 0 || sample_off >= visible) continue;
					int idx = (st->hist_head - visible + sample_off + TUI_HIST_CAP) % TUI_HIST_CAP;
					double dv = st->hist[idx].drop_pps;
					if (dv <= 0.0) continue;
					int d_py = (int)((dv / ceil_drop) * (bot_py - 1) + 0.45);
					if (d_py == 0) d_py = 1;
					if (d_py >= bot_py) d_py = bot_py - 1;
					for (int sr = 0; sr < 4; sr++) {
						int py = r * 4 + sr;
						if (py == d_py) em |= braille_bit(sc, sr);
						else if (!proto_line_mode && py < d_py) fm |= braille_bit(sc, sr);
					}
				}
				if (!em && !fm) {
					if (is_grid && (x % 2 == 0)) fb_printf(fb, "\033[38;2;40;52;70m·\033[0m");
					else fb_printf(fb, " ");
				} else if (em) {
					fb_fg_rgb(fb, drop_pal.stroke); fb_braille(fb, (unsigned char)(em | fm)); fb_printf(fb, "%s", RST);
				} else {
					fb_fg_rgb(fb, drop_pal.fill); fb_braille(fb, fm); fb_printf(fb, "%s", RST);
				}
			}
			int right_pad = inner_w - y_label_w - 1 - plot_w;
			if (right_pad > 0) fb_repeat(fb, " ", right_pad);
			fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
		}

		tui_render_xaxis(st, inner_w, y_label_w, plot_w, visible, fb);

		double avg_rx = st->rate_samples ? st->sum_rx_pps / (double)st->rate_samples : 0.0;
		double avg_pass = st->rate_samples ? st->sum_pass_pps / (double)st->rate_samples : 0.0;
		double avg_drop = st->rate_samples ? st->sum_drop_pps / (double)st->rate_samples : 0.0;
		double pass_pct = st->cur_rx > 0 ? (100.0 * (double)st->cur_pass / (double)st->cur_rx) : 0.0;
		double drop_pct = st->cur_rx > 0 ? (100.0 * (double)st->cur_drop / (double)st->cur_rx) : 0.0;
		char c1[16], a1[16], m1[16], x1[16], tot1[16];
		char c2[16], a2[16], m2[16], x2[16], tot2[16];
		char c3[16], a3[16], m3[16], x3[16], tot3[16];
		tui_fmt_rate(st->rx_pps, c1, sizeof(c1)); tui_fmt_rate(avg_rx, a1, sizeof(a1));
		tui_fmt_rate(st->min_rx_pps, m1, sizeof(m1)); tui_fmt_rate(st->max_rx_pps, x1, sizeof(x1));
		tui_fmt_count(st->cur_rx, tot1, sizeof(tot1));
		tui_fmt_rate(st->pass_pps, c2, sizeof(c2)); tui_fmt_rate(avg_pass, a2, sizeof(a2));
		tui_fmt_rate(st->min_pass_pps, m2, sizeof(m2)); tui_fmt_rate(st->max_pass_pps, x2, sizeof(x2));
		tui_fmt_count(st->cur_pass, tot2, sizeof(tot2));
		tui_fmt_rate(st->drop_pps, c3, sizeof(c3)); tui_fmt_rate(avg_drop, a3, sizeof(a3));
		tui_fmt_rate(st->min_drop_pps, m3, sizeof(m3)); tui_fmt_rate(st->max_drop_pps, x3, sizeof(x3));
		tui_fmt_count(st->cur_drop, tot3, sizeof(tot3));
		fb_printf(fb, "%s│%s  %s■%s %-8s  %sCur:%s %7s pps  %sAvg:%s %7s pps  %sMin:%s %7s  %sMax:%s %7s  %sTot:%s %-8s%s\033[K\n",
		          BRD, RST, CYN, RST, "RX Total", DIM, RST, c1, DIM, RST, a1, DIM, RST, m1, DIM, RST, x1, DIM, RST, tot1, RST);
		fb_printf(fb, "%s│%s  %s■%s %-8s  %sCur:%s %s%7s%s pps  %sAvg:%s %7s pps  %sMin:%s %7s  %sMax:%s %7s  %sTot:%s %-7s (%5.1f%%)\033[K\n",
		          BRD, RST, GRN, RST, "PASS", DIM, RST, GRN, c2, RST, DIM, RST, a2, DIM, RST, m2, DIM, RST, x2, DIM, RST, tot2, pass_pct);
		fb_printf(fb, "%s│%s  %s■%s %-8s  %sCur:%s %s%7s%s pps  %sAvg:%s %7s pps  %sMin:%s %7s  %sMax:%s %7s  %sTot:%s %-7s (%5.1f%%)\033[K\n",
		          BRD, RST, RED, RST, "DROP", DIM, RST, RED, c3, RST, DIM, RST, a3, DIM, RST, m3, DIM, RST, x3, DIM, RST, tot3, drop_pct);
		fb_printf(fb, "%s╰", BRD); fb_repeat(fb, "─", inner_w); fb_printf(fb, "╯%s\033[K\n", RST);
	}

	/* =====================================================================
	 * TAB 2: DIRECTIONAL OUT(ingress) vs IN(egress) + EXPANDED 10s HISTORY
	 * ===================================================================== */
	else {
		int chart_rows = rows - 20;
		if (chart_rows < 6) chart_rows = 6;
		if (chart_rows > 10) chart_rows = 10;
		int top_rows = is_host ? chart_rows : (chart_rows / 2);
		if (top_rows < 3) top_rows = 3;
		int bot_rows = is_host ? 0 : (chart_rows - top_rows);
		if (!is_host && bot_rows < 3) bot_rows = 3;

		double out_max = 10.0, in_max = 10.0;
		for (int i = 0; i < visible; i++) {
			int idx = (st->hist_head - visible + i + TUI_HIST_CAP) % TUI_HIST_CAP;
			if (st->hist[idx].out_pps > out_max) out_max = st->hist[idx].out_pps;
			if (st->hist[idx].in_pps > in_max) in_max = st->hist[idx].in_pps;
		}
		double ceil_out = out_max * 1.15;
		double ceil_in = in_max * 1.15;

		char title_buf[128];
		if (is_host)
			snprintf(title_buf, sizeof(title_buf),
			         " Host NIC %s: HOST(%s) [%s] (%dms/tick) ",
			         proto_line_mode ? "Lines" : "Area",
			         st->out_if[0] ? st->out_if : "host",
			         TUI_THEME_NAME[theme_idx], interval_ms);
		else
			snprintf(title_buf, sizeof(title_buf),
			         " Directional %s: WAN(%s) vs LAN(%s) [%s] (%dms/tick) ",
			         proto_line_mode ? "Lines" : "Area",
			         st->out_if[0] ? st->out_if : "out",
			         st->in_if[0] ? st->in_if : "in",
			         TUI_THEME_NAME[theme_idx], interval_ms);
		int pad_top = inner_w - (int)strlen(title_buf) - 1;
		if (pad_top < 0) pad_top = 0;
		fb_printf(fb, "%s╭─%s%s%s%s", BRD, CYN, title_buf, RST, BRD);
		fb_repeat(fb, "─", pad_top);
		fb_printf(fb, "╮%s\033[K\n", RST);

		struct tui_series_pal out_pal = TUI_PALETTES[theme_idx][0]; /* Blue */
		struct tui_series_pal in_pal  = TUI_PALETTES[theme_idx][1]; /* Green */
		int top_py = top_rows * 4, bot_py = bot_rows * 4;

		for (int r = 0; r < top_rows; r++) {
			char ylab[16] = "";
			if (r == 0) tui_fmt_rate(ceil_out, ylab, sizeof(ylab));
			else if (r == top_rows - 1) snprintf(ylab, sizeof(ylab), is_host ? "HOST" : "WAN ^");
			fb_printf(fb, "%s│%s %s%6s%s %s┤%s", BRD, RST, r == top_rows - 1 ? CYN : MUTED, ylab, RST, BRD, RST);
			int is_grid = (r == 0 || r == top_rows - 1);
			for (int x = 0; x < plot_w; x++) {
				unsigned char em = 0, fm = 0;
				for (int sc = 0; sc < 2; sc++) {
					int sx = x * 2 + sc;
					int sample_off = sx - (sub_cols - visible);
					if (sample_off < 0 || sample_off >= visible) continue;
					int idx = (st->hist_head - visible + sample_off + TUI_HIST_CAP) % TUI_HIST_CAP;
					double v = st->hist[idx].out_pps;
					if (v <= 0.0) continue;
					int py_v = (int)((v / ceil_out) * (top_py - 1) + 0.45);
					if (py_v == 0) py_v = 1;
					if (py_v >= top_py) py_v = top_py - 1;
					for (int sr = 0; sr < 4; sr++) {
						int py = top_py - 1 - (r * 4 + sr);
						if (py == py_v) em |= braille_bit(sc, sr);
						else if (!proto_line_mode && py < py_v) fm |= braille_bit(sc, sr);
					}
				}
				if (!em && !fm) {
					if (is_grid && (x % 2 == 0)) fb_printf(fb, "\033[38;2;40;52;70m·\033[0m");
					else fb_printf(fb, " ");
				} else if (em) {
					fb_fg_rgb(fb, out_pal.stroke); fb_braille(fb, (unsigned char)(em | fm)); fb_printf(fb, "%s", RST);
				} else {
					fb_fg_rgb(fb, out_pal.fill); fb_braille(fb, fm); fb_printf(fb, "%s", RST);
				}
			}
			int right_pad = inner_w - y_label_w - 1 - plot_w;
			if (right_pad > 0) fb_repeat(fb, " ", right_pad);
			fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
		}
		for (int r = 0; r < bot_rows; r++) {
			char ylab[16] = "";
			if (r == 0) snprintf(ylab, sizeof(ylab), "LAN v");
			else if (r == bot_rows - 1) tui_fmt_rate(ceil_in, ylab, sizeof(ylab));
			fb_printf(fb, "%s│%s %s%6s%s %s┤%s", BRD, RST, r == 0 ? GRN : MUTED, ylab, RST, BRD, RST);
			int is_grid = (r == 0 || r == bot_rows - 1);
			for (int x = 0; x < plot_w; x++) {
				unsigned char em = 0, fm = 0;
				for (int sc = 0; sc < 2; sc++) {
					int sx = x * 2 + sc;
					int sample_off = sx - (sub_cols - visible);
					if (sample_off < 0 || sample_off >= visible) continue;
					int idx = (st->hist_head - visible + sample_off + TUI_HIST_CAP) % TUI_HIST_CAP;
					double v = st->hist[idx].in_pps;
					if (v <= 0.0) continue;
					int py_v = (int)((v / ceil_in) * (bot_py - 1) + 0.45);
					if (py_v == 0) py_v = 1;
					if (py_v >= bot_py) py_v = bot_py - 1;
					for (int sr = 0; sr < 4; sr++) {
						int py = r * 4 + sr;
						if (py == py_v) em |= braille_bit(sc, sr);
						else if (!proto_line_mode && py < py_v) fm |= braille_bit(sc, sr);
					}
				}
				if (!em && !fm) {
					if (is_grid && (x % 2 == 0)) fb_printf(fb, "\033[38;2;40;52;70m·\033[0m");
					else fb_printf(fb, " ");
				} else if (em) {
					fb_fg_rgb(fb, in_pal.stroke); fb_braille(fb, (unsigned char)(em | fm)); fb_printf(fb, "%s", RST);
				} else {
					fb_fg_rgb(fb, in_pal.fill); fb_braille(fb, fm); fb_printf(fb, "%s", RST);
				}
			}
			int right_pad = inner_w - y_label_w - 1 - plot_w;
			if (right_pad > 0) fb_repeat(fb, " ", right_pad);
			fb_printf(fb, "%s│%s\033[K\n", BRD, RST);
		}
		tui_render_xaxis(st, inner_w, y_label_w, plot_w, visible, fb);
		fb_printf(fb, "%s╰", BRD); fb_repeat(fb, "─", inner_w); fb_printf(fb, "╯%s\033[K\n", RST);
	}


	/* ---- LOWER PANEL: DIRECTIONAL + ROLLING 10s HISTORY & DDOS CLASSES ---- */
	char op_s[16], od_s[16], ip_s[16], id_s[16];
	tui_fmt_rate(st->dir_out.pass_pps, op_s, sizeof(op_s));
	tui_fmt_rate(st->dir_out.drop_pps, od_s, sizeof(od_s));
	tui_fmt_rate(st->dir_in.pass_pps, ip_s, sizeof(ip_s));
	tui_fmt_rate(st->dir_in.drop_pps, id_s, sizeof(id_s));

	fb_printf(fb, "%s╭─%s Directional & 10s History %s", BRD, CYN, BRD);
	int dpad = inner_w - 28;
	if (dpad < 0) dpad = 0;
	fb_repeat(fb, "─", dpad);
	fb_printf(fb, "╮%s\033[K\n", RST);

	/* Exact 53-char left column so vertical │ aligns 100% with table below */
	if (is_host) {
		fb_printf(fb, "%s│%s %sHOST(%-4s)%s PASS %s%6s%s  DROP %s%6s%s  ",
		          BRD, RST, WHT, st->out_if[0] ? st->out_if : "nic", RST,
		          GRN, op_s, RST, RED, od_s, RST);
		tui_append_bar(fb, st->dir_out.pass_pps + (double)st->dir_out.pass * 1e-9,
		               st->dir_out.drop_pps + (double)st->dir_out.drop * 1e-9, 16);
		fb_printf(fb, "  %s│%s %sHost Mode%s  TCP-Obs: %s%s%s  Blk: %s%s%s\033[K\n",
		          BRD, RST, WHT, RST,
		          st->tcp_obs_active ? GRN : DIM,
		          st->tcp_obs_active ? (st->tcp_est[0] ? st->tcp_est : "on") : "off", RST,
		          CYN, st->blocked_count[0] ? st->blocked_count : "0", RST);
	} else {
		fb_printf(fb, "%s│%s %sWAN(%-5s)%s PASS %s%6s%s  DROP %s%6s%s  ",
		          BRD, RST, WHT, st->out_if[0] ? st->out_if : "out", RST,
		          GRN, op_s, RST, RED, od_s, RST);
		tui_append_bar(fb, st->dir_out.pass_pps + (double)st->dir_out.pass * 1e-9,
		               st->dir_out.drop_pps + (double)st->dir_out.drop * 1e-9, 16);
		fb_printf(fb, "  %s│%s %sLAN(%-5s)%s PASS %s%6s%s  DROP %s%6s%s ",
		          BRD, RST, WHT, st->in_if[0] ? st->in_if : "in", RST,
		          GRN, ip_s, RST, RED, id_s, RST);
		tui_append_bar(fb, st->dir_in.pass_pps + (double)st->dir_in.pass * 1e-9,
		               st->dir_in.drop_pps + (double)st->dir_in.drop * 1e-9, 8);
		fb_printf(fb, "\033[K\n");
	}

	fb_printf(fb, "%s│%s %s%-8s %7s %7s %7s %8s  %-10s%s  %s│%s %s%-10s %-8s %8s %6s%s\033[K\n",
	          BRD, RST, DIM, "Window", "RX", "PASS", "DROP", "Avg PPS", "Ratio", RST,
	          BRD, RST, DIM, "Class", "State", "Rate", "Drop%", RST);

	int max_rows = (active_tab == 2) ? 8 : 5;
	for (int i = 0; i < max_rows; i++) {
		fb_printf(fb, "%s│%s ", BRD, RST);

		int bidx = st->bucket_count - 1 - i;
		if (bidx >= 0) {
			const struct tui_bucket *b = &st->buckets[bidx];
			struct tm tb;
			char btime[12] = "--:--:--";
			if (localtime_r(&b->start_ts, &tb))
				strftime(btime, sizeof(btime), "%H:%M:%S", &tb);
			char brx[12], bpass[12], bdrop[12], bavg[12];
			tui_fmt_count(b->rx_pkts, brx, sizeof(brx));
			tui_fmt_count(b->pass_pkts, bpass, sizeof(bpass));
			tui_fmt_count(b->drop_pkts, bdrop, sizeof(bdrop));
			tui_fmt_rate(b->ticks > 0 ? b->sum_rx_pps / b->ticks : 0.0, bavg, sizeof(bavg));

			fb_printf(fb, "%s%-8s%s %7s %s%7s%s %s%7s%s %8s  ",
			          MUTED, btime, RST, brx, GRN, bpass, RST, RED, bdrop, RST, bavg);
			tui_append_bar(fb, (double)b->pass_pkts, (double)b->drop_pkts, 10);
		} else {
			fb_printf(fb, "%s%-53s%s", DIM, "  --", RST);
		}

		fb_printf(fb, "  %s│%s ", BRD, RST);

		if (i < st->class_count) {
			const struct tui_class_row *cr = &st->classes[i];
			const char *mc = GRN;
			if (!strcmp(cr->mode, "ATTACK")) mc = RED;
			else if (!strcmp(cr->mode, "SUSPECT")) mc = AMB;
			int pidx = tui_proto_index_by_name(cr->name);
			char r_s[16] = "-";
			char dp_s[16] = "-";
			if (pidx >= 0 && st->proto_supported) {
				tui_fmt_rate(st->proto_pps[pidx], r_s, sizeof(r_s));
				double dpct = st->proto_pps[pidx] > 0.01
				              ? (100.0 * st->proto_drop_pps[pidx] / st->proto_pps[pidx]) : 0.0;
				snprintf(dp_s, sizeof(dp_s), "%5.1f%%", dpct);
			}
			if (pidx >= 0) fb_fg_rgb(fb, TUI_PALETTES[theme_idx][pidx].stroke);
			else fb_printf(fb, "%s", MUTED);
			fb_printf(fb, "●%s %-8s %s%-8s%s %8s %6s",
			          RST, cr->name, mc, cr->mode, RST, r_s, dp_s);
		} else if (i == st->class_count) {
			const char *mlc = !strcmp(st->ml_state, "READY") ? GRN : AMB;
			fb_printf(fb, "%sML:%s%s%s%s prob:%s blk:%s %sTCP:%s%s",
			          DIM, RST, mlc, st->ml_state[0] ? st->ml_state : "-", RST,
			          st->ml_probation[0] ? st->ml_probation : "0",
			          st->blocked_count[0] ? st->blocked_count : "0",
			          DIM, RST, st->tcp_obs_active ? (st->tcp_est[0] ? st->tcp_est : "0") : "off");
		}
		fb_printf(fb, "\033[K\n");
	}

	fb_printf(fb, "%s╰", BRD);
	fb_repeat(fb, "─", inner_w);
	fb_printf(fb, "╯%s\033[K\n", RST);

	/* ---- FOOTER KEYBIND BAR ---- */
	if (interactive) {
		fb_printf(fb, " %s[←/→]%s Tab  %s[1-3]%s View  %s[c]%s Theme:%s  %s[g]%s Area/Line  %s[p]%s Pause  %s[r]%s Reset  %s[+/-]%s %dms  %s[q]%s Quit\033[K",
		          CYN, RST, CYN, RST, CYN, RST, TUI_THEME_NAME[theme_idx],
		          CYN, RST, CYN, RST, CYN, RST, CYN, RST, interval_ms, CYN, RST);
		fb_printf(fb, "\033[J");
	} else {
		fb_printf(fb, "\n");
	}
}

/* Preload up to 180 seconds of historical traffic from lapisd so the chart opens already populated */
static void tui_seed_history_from_daemon(const struct cli_opts *opts, struct tui_state *st)
{
	char resp[LAPIS_CTL_MAX_RESPONSE];
	size_t rlen = 0;
	if (probe_wire_silent(opts, "GET traffic-history", resp, sizeof(resp), &rlen) != LAPIS_EXIT_OK)
		return;
	const char *p = resp;
	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t llen = nl ? (size_t)(nl - p) : strlen(p);
		if (llen > 0 && llen < 512) {
			char line[512];
			memcpy(line, p, llen);
			line[llen] = '\0';
			char sv[32];
			if (extract_kv_token(line, "t", sv, sizeof(sv))) {
				time_t ts = (time_t)strtoull(sv, NULL, 10);
				double rx = tui_clean_pps(extract_kv_token(line, "rx", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				double ps = tui_clean_pps(extract_kv_token(line, "pass", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				double dr = tui_clean_pps(extract_kv_token(line, "drop", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				double op = tui_clean_pps(extract_kv_token(line, "out", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				double ip = tui_clean_pps(extract_kv_token(line, "in", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				/* Proto order: 0=TCP, 1=DNS, 2=ARP, 3=ICMP, 4=UDP */
				st->proto_pps[0] = tui_clean_pps(extract_kv_token(line, "tcp", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				st->proto_pps[1] = tui_clean_pps(extract_kv_token(line, "dns", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				st->proto_pps[2] = tui_clean_pps(extract_kv_token(line, "arp", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				st->proto_pps[3] = tui_clean_pps(extract_kv_token(line, "icmp", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				st->proto_pps[4] = tui_clean_pps(extract_kv_token(line, "udp", sv, sizeof(sv)) ? strtod(sv, NULL) : 0.0);
				st->proto_supported = 1;
				st->dir_out.pass_pps = op;
				st->dir_out.drop_pps = 0.0;
				st->dir_in.pass_pps = ip;
				st->dir_in.drop_pps = 0.0;
				unsigned long long rx_u = (rx < 1e18) ? (unsigned long long)(rx + 0.5) : 0ULL;
				unsigned long long ps_u = (ps < 1e18) ? (unsigned long long)(ps + 0.5) : 0ULL;
				unsigned long long dr_u = (dr < 1e18) ? (unsigned long long)(dr + 0.5) : 0ULL;
				tui_record_sample(st, ts, rx_u, ps_u, dr_u, rx, ps, dr);
			}
		}
		if (!nl) break;
		p = nl + 1;
	}
}

static int run_live_traffic_dashboard(const struct cli_opts *opts, int interval_ms, int once_only)
{
	if (opts->dry_run) {
		printf("DRY-RUN LIVE-DASHBOARD GET traffic\n");
		return LAPIS_EXIT_OK;
	}

	if (interval_ms < 200) interval_ms = 200;
	if (interval_ms > 10000) interval_ms = 10000;

	int interactive = (!once_only && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO));

	char *frame_mem = malloc(TUI_FRAME_CAP);
	if (!frame_mem) {
		fprintf(stderr, "out of memory\n");
		return LAPIS_EXIT_DAEMON_ERR;
	}
	struct tui_framebuf fb = { .buf = frame_mem, .cap = TUI_FRAME_CAP, .len = 0 };

	struct tui_state st;
	memset(&st, 0, sizeof(st));
	snprintf(st.health, sizeof(st.health), "unknown");
	snprintf(st.ml_state, sizeof(st.ml_state), "-");
	snprintf(st.blocked_count, sizeof(st.blocked_count), "0");

	g_tui_stop = 0;
	g_tui_resized = 0;
	g_tui_resumed = 0;

	if (interactive)
		tui_enter_interactive();

	int paused = 0;
	int active_tab = 0;      /* 0=Protocols, 1=PASS/DROP, 2=Directional */
	int proto_line_mode = 0; /* 0=Stacked Area (Grafana), 1=Multi-Line */
	int theme_idx = 0;       /* 0=Grafana, 1=Neon, 2=Soft */
	int first_tick = 1;

	tui_seed_history_from_daemon(opts, &st);

	while (!g_tui_stop) {
		if (!paused || first_tick) {
			tui_poll_daemon(opts, &st);
			first_tick = 0;
		}

		struct winsize ws;
		int cols = 104, rows = 32;
		if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
			cols = ws.ws_col;
			rows = ws.ws_row;
		}

		tui_render_frame(&st, cols, rows, interval_ms, paused, active_tab,
		                 proto_line_mode, theme_idx, interactive, &fb);
		if (fb.len > 0)
			tui_write_all_async(STDOUT_FILENO, fb.buf, fb.len);

		if (!interactive)
			break;

		unsigned long long deadline = tui_mono_ns() + (unsigned long long)interval_ms * 1000000ULL;
		while (!g_tui_stop) {
			if (g_tui_resized) {
				g_tui_resized = 0;
				break;
			}
			unsigned long long now_ns = tui_mono_ns();
			if (now_ns >= deadline)
				break;
			int rem_ms = (int)((deadline - now_ns) / 1000000ULL);
			if (rem_ms > 50) rem_ms = 50;
			if (rem_ms < 1) rem_ms = 1;

			struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
			int prc = poll(&pfd, 1, rem_ms);
			if (prc > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
				g_tui_stop = 1;
				break;
			}
			if (prc > 0 && (pfd.revents & POLLIN)) {
				unsigned char ch = 0;
				ssize_t n = read(STDIN_FILENO, &ch, 1);
				if (n == 0) {
					g_tui_stop = 1;
					break;
				}
				if (n == 1) {
					if (ch == 27) {
						/* Distinguish ESC quit vs Arrow Keys (\033[C Right, \033[D Left) */
						struct pollfd epfd = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
						if (poll(&epfd, 1, 25) > 0 && (epfd.revents & POLLIN)) {
							unsigned char s0 = 0;
							if (read(STDIN_FILENO, &s0, 1) == 1 && (s0 == '[' || s0 == 'O')) {
								unsigned char fin = 0;
								int params = 0;
								for (int k = 0; k < 16; k++) {
									if (poll(&epfd, 1, 15) <= 0 || !(epfd.revents & POLLIN)) break;
									unsigned char b = 0;
									if (read(STDIN_FILENO, &b, 1) != 1) break;
									if (s0 == 'O' || (b >= 0x40 && b <= 0x7E)) { fin = b; break; }
									params++;
								}
								if (params == 0 && fin == 'C') { active_tab = (active_tab + 1) % 3; break; }
								if (params == 0 && fin == 'D') { active_tab = (active_tab + 2) % 3; break; }
							}
						} else {
							g_tui_stop = 1;
							break;
						}
					} else if (ch == 'q' || ch == 'Q' || ch == 3) {
						g_tui_stop = 1;
						break;
					} else if (ch == '\t') {
						active_tab = (active_tab + 1) % 3;
						break;
					} else if (ch == '1') {
						active_tab = 0; break;
					} else if (ch == '2') {
						active_tab = 1; break;
					} else if (ch == '3') {
						active_tab = 2; break;
					} else if (ch == 'c' || ch == 'C') {
						theme_idx = (theme_idx + 1) % 3;
						break;
					} else if (ch == 'g' || ch == 'G') {
						proto_line_mode = !proto_line_mode;
						break;
					} else if (ch == 'p' || ch == 'P' || ch == ' ') {
						paused = !paused;
						break;
					} else if (ch == 'r' || ch == 'R') {
						tui_reset_history(&st);
						break;
					} else if (ch == '+' || ch == '=') {
						if (interval_ms > 1000) interval_ms -= 500;
						else if (interval_ms > 250) interval_ms -= 250;
						break;
					} else if (ch == '-' || ch == '_') {
						if (interval_ms < 1000) interval_ms += 250;
						else if (interval_ms < 5000) interval_ms += 500;
						break;
					}
				}
			}
		}
	}

	if (interactive)
		tui_leave_interactive();

	free(frame_mem);
	return LAPIS_EXIT_OK;
}

#endif /* LAPISCTL_TUI_H */
