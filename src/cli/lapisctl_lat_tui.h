/* lapisctl_lat_tui.h: Grafana-style TrueColor Tile-Grid Latency Heatmap TUI
 * (`inspect latency detail [--interval <ms>] [--once]`).
 *
 * Features:
 *   - Solid 7/8-height mosaic tiles ("▇▇") over deep #111217 Grafana canvas with
 *     crisp horizontal/vertical gridlines and 5-tick aligned X-axis timestamps.
 *   - 8-stop Grafana spectrum (dark plum -> indigo -> royal blue -> cyan ->
 *     vivid green -> warm yellow -> vibrant orange -> crimson red) + bottom
 *     color scale bar with min/mid/max ticks.
 *   - [m] toggle between Cumulative (Grafana/Prometheus _bucket style) and
 *     Density (per-bucket count) modes.
 *   - [s] toggle between Combined, Passive (Real eBPF TCP RTT), and Active Probe. */
#ifndef LAPISCTL_LAT_TUI_H
#define LAPISCTL_LAT_TUI_H


#define LAT_TUI_BUCKETS 10
#define LAT_TUI_SLICES 120
#define LAT_TUI_MAX_SVCS 12

struct lat_tui_slice {
	time_t ts;
	unsigned long long b[LAT_TUI_BUCKETS];
};

struct lat_tui_svc {
	char svc[48];
	char status[16];
	char sr_pct[16];
	char p50[16];
	char p95[16];
	char p99[16];
	char mx[16];
	char samples[16];
};

struct lat_tui_state {
	char p_samples[24], p_p50[16], p_p95[16], p_p99[16], p_max[16];
	int active_enabled;
	char a_iv[16], a_to[16], a_samples[24], a_sr[16], a_p50[16], a_p95[16], a_p99[16], a_max[16];
	struct lat_tui_svc svcs[LAT_TUI_MAX_SVCS];
	int svc_count;

	struct lat_tui_slice slices[LAT_TUI_SLICES];
	int slice_count;
};

static const char *const LAT_BUCKET_LABELS[LAT_TUI_BUCKETS] = {
	" < 1 ms",
	"   2 ms",
	"   5 ms",
	"  10 ms",
	"  25 ms",
	"  50 ms",
	" 100 ms",
	" 250 ms",
	"    1 s",
	"  > 1 s",
};

/* 8-stop Grafana Latency Heatmap spectrum (indigo -> blue -> cyan -> green -> yellow -> orange -> red) */
static struct tui_rgb lat_heat_rgb(double t)
{
	static const struct { double pos; unsigned char r, g, b; } stops[8] = {
		{ 0.00,  36,  28,  56 }, /* deep dark plum-indigo */
		{ 0.14,  63,  49, 138 }, /* indigo */
		{ 0.28,  52,  98, 224 }, /* royal blue */
		{ 0.42,  29, 194, 214 }, /* cyan */
		{ 0.56,  86, 235, 112 }, /* bright green */
		{ 0.72, 245, 218,  48 }, /* warm yellow */
		{ 0.86, 245, 118,  22 }, /* vibrant orange */
		{ 1.00, 178,  18,  14 }, /* deep crimson red */
	};
	if (!isfinite(t) || t <= 0.0) return (struct tui_rgb){ stops[0].r, stops[0].g, stops[0].b };
	if (t >= 1.0) return (struct tui_rgb){ stops[7].r, stops[7].g, stops[7].b };
	for (int i = 0; i < 7; i++) {
		if (t >= stops[i].pos && t <= stops[i + 1].pos) {
			double f = (t - stops[i].pos) / (stops[i + 1].pos - stops[i].pos);
			return (struct tui_rgb){
				(unsigned char)(stops[i].r + f * (stops[i + 1].r - stops[i].r)),
				(unsigned char)(stops[i].g + f * (stops[i + 1].g - stops[i].g)),
				(unsigned char)(stops[i].b + f * (stops[i + 1].b - stops[i].b)),
			};
		}
	}
	return (struct tui_rgb){ 178, 18, 14 };
}

static void lat_tui_fmt_num(unsigned long long v, char *out, size_t out_sz)
{
	if (v >= 1000000ULL)
		snprintf(out, out_sz, "%.1fM", (double)v / 1000000.0);
	else if (v >= 1000ULL)
		snprintf(out, out_sz, "%llu,%03llu", v / 1000ULL, v % 1000ULL);
	else
		snprintf(out, out_sz, "%llu", v);
}

static void lat_tui_poll(const struct cli_opts *opts, int src_mode, struct lat_tui_state *st)
{
	char resp[LAPIS_CTL_MAX_RESPONSE];
	size_t rlen = 0;

	/* 1. Summary + per-service stats */
	if (probe_wire_silent(opts, "GET latency", resp, sizeof(resp), &rlen) == 0 &&
	    !strncmp(resp, "OK ", 3)) {
		extract_kv_token(resp, "passive_samples", st->p_samples, sizeof(st->p_samples));
		extract_kv_token(resp, "passive_p50_ms", st->p_p50, sizeof(st->p_p50));
		extract_kv_token(resp, "passive_p95_ms", st->p_p95, sizeof(st->p_p95));
		extract_kv_token(resp, "passive_p99_ms", st->p_p99, sizeof(st->p_p99));
		extract_kv_token(resp, "passive_max_ms", st->p_max, sizeof(st->p_max));

		char aen[8] = "0";
		extract_kv_token(resp, "active_enabled", aen, sizeof(aen));
		st->active_enabled = (strcmp(aen, "1") == 0);
		extract_kv_token(resp, "active_interval_ms", st->a_iv, sizeof(st->a_iv));
		extract_kv_token(resp, "active_timeout_ms", st->a_to, sizeof(st->a_to));
		extract_kv_token(resp, "active_samples", st->a_samples, sizeof(st->a_samples));
		extract_kv_token(resp, "active_sr_pct", st->a_sr, sizeof(st->a_sr));
		extract_kv_token(resp, "active_p50_ms", st->a_p50, sizeof(st->a_p50));
		extract_kv_token(resp, "active_p95_ms", st->a_p95, sizeof(st->a_p95));
		extract_kv_token(resp, "active_p99_ms", st->a_p99, sizeof(st->a_p99));
		extract_kv_token(resp, "active_max_ms", st->a_max, sizeof(st->a_max));

		st->svc_count = 0;
		const char *p = strchr(resp, '\n');
		while (p && *(p + 1) && st->svc_count < LAT_TUI_MAX_SVCS) {
			p++;
			const char *nl = strchr(p, '\n');
			size_t len = nl ? (size_t)(nl - p) : strlen(p);
			if (len > 4 && strncmp(p, "svc=", 4) == 0) {
				char line[256];
				if (len >= sizeof(line)) len = sizeof(line) - 1;
				memcpy(line, p, len);
				line[len] = '\0';
				struct lat_tui_svc *sv = &st->svcs[st->svc_count];
				memset(sv, 0, sizeof(*sv));
				extract_kv_token(line, "svc", sv->svc, sizeof(sv->svc));
				extract_kv_token(line, "status", sv->status, sizeof(sv->status));
				extract_kv_token(line, "sr_pct", sv->sr_pct, sizeof(sv->sr_pct));
				extract_kv_token(line, "p50_ms", sv->p50, sizeof(sv->p50));
				extract_kv_token(line, "p95_ms", sv->p95, sizeof(sv->p95));
				extract_kv_token(line, "p99_ms", sv->p99, sizeof(sv->p99));
				extract_kv_token(line, "max_ms", sv->mx, sizeof(sv->mx));
				extract_kv_token(line, "samples", sv->samples, sizeof(sv->samples));
				st->svc_count++;
			}
			if (!nl) break;
			p = nl;
		}
	}

	/* 2. 10-bucket heatmap history ring */
	const char *hcmd = (src_mode == 1) ? "GET latency-history passive"
	                 : (src_mode == 2) ? "GET latency-history active"
	                                   : "GET latency-history combined";
	rlen = 0;
	if (probe_wire_silent(opts, hcmd, resp, sizeof(resp), &rlen) == 0 &&
	    !strncmp(resp, "OK ", 3)) {
		st->slice_count = 0;
		const char *p = strchr(resp, '\n');
		while (p && *(p + 1) && st->slice_count < LAT_TUI_SLICES) {
			p++;
			const char *nl = strchr(p, '\n');
			unsigned long long ts = 0;
			unsigned long long b[LAT_TUI_BUCKETS] = {0};
			int n = sscanf(p, "t=%llu b=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu",
			               &ts, &b[0], &b[1], &b[2], &b[3], &b[4],
			               &b[5], &b[6], &b[7], &b[8], &b[9]);
			if (n == 1 + LAT_TUI_BUCKETS) {
				struct lat_tui_slice *sl = &st->slices[st->slice_count++];
				sl->ts = (time_t)ts;
				for (int i = 0; i < LAT_TUI_BUCKETS; i++)
					sl->b[i] = b[i];
			}
			if (!nl) break;
			p = nl;
		}
	}
}

static void lat_tui_render(const struct lat_tui_state *st, int cols, int rows,
                           int interval_ms, int paused, int src_mode, int heat_mode,
                           int interactive, struct tui_framebuf *fb)
{
	fb->len = 0;
	if (cols < 78) cols = 78;
	if (cols > 180) cols = 180;

	const char *RST = "\033[0m";
	const char *BG  = "\033[48;2;17;18;23m";   /* Grafana #111217 dark canvas */
	const char *DIM = "\033[38;2;115;124;142m";
	const char *LBL = "\033[38;2;196;204;218m";
	const char *CYN = "\033[38;2;56;189;248m";
	const char *GRN = "\033[38;2;74;222;128m";
	const char *RED = "\033[38;2;248;113;113m";
	const char *AMB = "\033[38;2;251;191;36m";
	const char *WHT = "\033[1;38;2;241;245;249m";

	static const char *const src_names[3]  = { "Combined", "Passive", "Active" };
	static const char *const mode_names[2] = { "Density", "Cumulative" };

	if (interactive)
		fb_printf(fb, "\033[H");

	time_t now = time(NULL);
	struct tm tm_now;
	char clock_s[16] = "--:--:--";
	if (localtime_r(&now, &tm_now))
		strftime(clock_s, sizeof(clock_s), "%H:%M:%S", &tm_now);

	/* Centered Grafana-style title bar on dark canvas */
	int y_label_w = 10; /* "  250 ms  " */
	int avail_w = cols - y_label_w - 2;
	/* Each tile is 3 display columns: 2 solid 7/8-height blocks ("▇▇") + 1 dark grid gap */
	int tile_cols = avail_w / 3;
	if (tile_cols < 12) tile_cols = 12;
	if (tile_cols > LAT_TUI_SLICES) tile_cols = LAT_TUI_SLICES;
	int plot_w = tile_cols * 3;
	int vis = st->slice_count < tile_cols ? st->slice_count : tile_cols;

	const char *sbadge = paused
	                     ? "\033[1;38;2;17;18;23;48;2;251;191;36m PAUSED \033[0m"
	                     : "\033[1;38;2;17;18;23;48;2;56;189;248m LIVE \033[0m";

	const char *title = "Latency Heatmap";
	int title_pad = (cols - (int)strlen(title)) / 2;
	if (title_pad < 2) title_pad = 2;

	fb_printf(fb, "%s", BG);
	fb_repeat(fb, " ", title_pad);
	fb_printf(fb, "%s%s%s%s", WHT, title, RST, BG);
	int rem_t = cols - title_pad - (int)strlen(title);
	char meta[96];
	snprintf(meta, sizeof(meta), "%s · %s · %s", src_names[src_mode], mode_names[heat_mode], clock_s);
	int mlen = (int)strlen(meta) + 10;
	if (rem_t > mlen + 2) {
		fb_repeat(fb, " ", rem_t - mlen - 1);
		fb_printf(fb, "%s%s %s%s%s", sbadge, BG, DIM, meta, RST);
	} else {
		fb_printf(fb, "%s", RST);
	}
	fb_printf(fb, "\033[K\n%s\033[K\n", BG);

	/* Precompute cell values for visible columns (Cumulative or Per-Bucket Density) */
	unsigned long long grid[LAT_TUI_BUCKETS][LAT_TUI_SLICES];
	unsigned long long peak_val = 1;

	for (int x = 0; x < tile_cols; x++) {
		int off = x - (tile_cols - vis);
		unsigned long long acc = 0;
		for (int b = 0; b < LAT_TUI_BUCKETS; b++) {
			unsigned long long raw = 0;
			if (off >= 0 && off < vis)
				raw = st->slices[st->slice_count - vis + off].b[b];
			acc += raw;
			unsigned long long val = (heat_mode == 1) ? acc : raw;
			grid[b][x] = val;
			if (val > peak_val)
				peak_val = val;
		}
	}

	/* Major vertical gridline cadence (every ~6 tiles = 18 cols) */
	int vgrid_step = tile_cols / 5;
	if (vgrid_step < 5) vgrid_step = 5;

	/* 10 logarithmic Y-axis rows (high latency at top, low latency at bottom).
	 * Using 7/8-height lower block "▇▇" over #111217 background creates crisp
	 * Grafana-style glowing rectangular tiles with thin dark horizontal & vertical gridlines. */
	for (int b = LAT_TUI_BUCKETS - 1; b >= 0; b--) {
		fb_printf(fb, "%s %s%7s%s  ", BG, LBL, LAT_BUCKET_LABELS[b], BG);
		for (int x = 0; x < tile_cols; x++) {
			unsigned long long val = grid[b][x];
			int is_vgrid = (x > 0 && (x % vgrid_step) == 0);
			const char *sep = is_vgrid ? "\033[38;2;42;46;58m│" : " ";

			if (val == 0) {
				/* Subtle Grafana empty dark-slate tile */
				fb_printf(fb, "\033[38;2;26;28;37m▇▇%s", sep);
			} else {
				double norm;
				/* 100% data-faithful Grafana color mapping (matches 0..mid..max legend bar):
				 * both Density (per-bucket) and Cumulative (<= le) map strictly by count/peak_val
				 * with zero artificial row-position bias. */
				double ratio = (double)val / (double)peak_val;
				norm = 0.08 + 0.92 * ratio;
				if (norm > 1.0) norm = 1.0;
				struct tui_rgb c = lat_heat_rgb(norm);
				fb_printf(fb, "\033[38;2;%u;%u;%um▇▇%s", c.r, c.g, c.b, sep);
			}
		}
		fb_printf(fb, "%s\033[K\n", BG);
	}

	/* Clean X-axis baseline & 5 aligned timestamps */
	fb_printf(fb, "%s          \033[38;2;46;51;66m", BG);
	fb_repeat(fb, "─", plot_w);
	fb_printf(fb, "%s\033[K\n", BG);

	fb_printf(fb, "%s          %s", BG, LBL);
	int cur_col = 0;
	for (int k = 0; k < 5; k++) {
		int tx = (k == 4) ? (tile_cols - 1) : (k * vgrid_step);
		if (tx >= tile_cols) break;
		int target_col = tx * 3;
		if (k == 4 && target_col + 8 > plot_w)
			target_col = plot_w - 8;
		if (target_col < cur_col + 1 && k > 0) continue;
		if (target_col > cur_col)
			fb_repeat(fb, " ", target_col - cur_col);
		char ts_buf[16] = "--:--:--";
		int off = tx - (tile_cols - vis);
		if (vis > 0) {
			int idx = (off < 0) ? (st->slice_count - vis)
			        : (off >= vis ? st->slice_count - 1 : st->slice_count - vis + off);
			struct tm tmv;
			if (localtime_r(&st->slices[idx].ts, &tmv))
				strftime(ts_buf, sizeof(ts_buf), "%H:%M:%S", &tmv);
		}
		fb_printf(fb, "%s", ts_buf);
		cur_col = target_col + 8;
	}
	fb_printf(fb, "%s\033[K\n%s\033[K\n", BG, BG);

	/* Grafana-style horizontal color scale legend bar + aligned 0 / mid / max labels */
	const int bar_w = 42;
	fb_printf(fb, "%s    ", BG);
	for (int i = 0; i < bar_w; i++) {
		struct tui_rgb c = lat_heat_rgb((double)i / (double)(bar_w - 1));
		fb_printf(fb, "\033[38;2;%u;%u;%um▆", c.r, c.g, c.b);
	}
	fb_printf(fb, "%s   %s%s (%s)%s\033[K\n", BG, DIM, mode_names[heat_mode], src_names[src_mode], BG);

	char mid_s[24], max_s[24];
	lat_tui_fmt_num(peak_val / 2ULL, mid_s, sizeof(mid_s));
	lat_tui_fmt_num(peak_val, max_s, sizeof(max_s));
	int gap1 = (bar_w / 2) - 1 - (int)strlen(mid_s) / 2;
	int gap2 = bar_w - 1 - gap1 - (int)strlen(mid_s) - (int)strlen(max_s);
	if (gap1 < 2) gap1 = 2;
	if (gap2 < 2) gap2 = 2;
	fb_printf(fb, "%s    %s0", BG, LBL);
	fb_repeat(fb, " ", gap1);
	fb_printf(fb, "%s", mid_s);
	fb_repeat(fb, " ", gap2);
	fb_printf(fb, "%s%s\033[K\n", max_s, RST);

	/* Subtle divider into clean borderless Percentiles summary */
	fb_printf(fb, "\033[38;2;42;47;60m");
	fb_repeat(fb, "─", cols);
	fb_printf(fb, "%s\033[K\n", RST);

	fb_printf(fb, "  %sPASSIVE%s %s(eBPF TCP RTT)%s  p50:%s%7s ms%s  p95:%s%7s ms%s  p99:%s%7s ms%s  max:%7s ms  %sn=%s%s\033[K\n",
	          WHT, RST, DIM, RST,
	          GRN, st->p_p50[0] ? st->p_p50 : "0.00", RST,
	          AMB, st->p_p95[0] ? st->p_p95 : "0.00", RST,
	          RED, st->p_p99[0] ? st->p_p99 : "0.00", RST,
	          st->p_max[0] ? st->p_max : "0.00",
	          DIM, st->p_samples[0] ? st->p_samples : "0", RST);

	if (st->active_enabled) {
		fb_printf(fb, "  %sACTIVE%s  %s(Probe %sms)%s  p50:%s%7s ms%s  p95:%s%7s ms%s  p99:%s%7s ms%s  SR:%s%5s%%%s  %sn=%s%s\033[K\n",
		          CYN, RST, DIM, st->a_iv[0] ? st->a_iv : "1000", RST,
		          GRN, st->a_p50[0] ? st->a_p50 : "0.00", RST,
		          AMB, st->a_p95[0] ? st->a_p95 : "0.00", RST,
		          RED, st->a_p99[0] ? st->a_p99 : "0.00", RST,
		          GRN, st->a_sr[0] ? st->a_sr : "0.0", RST,
		          DIM, st->a_samples[0] ? st->a_samples : "0", RST);
		int max_svcs = (rows >= 26) ? 4 : (rows >= 23 ? (rows - 21) : 1);
		if (max_svcs < 0) max_svcs = 0;
		for (int i = 0; i < st->svc_count && i < max_svcs; i++) {
			const struct lat_tui_svc *sv = &st->svcs[i];
			const char *sc = !strcasecmp(sv->status, "up") ? GRN : (!strcasecmp(sv->status, "degraded") ? AMB : RED);
			fb_printf(fb, "    %-22s %s%-8s%s  SR:%5s%%  p50:%6s  p95:%6s  p99:%6s ms  %s(n=%s)%s\033[K\n",
			          sv->svc, sc, sv->status, RST,
			          sv->sr_pct, sv->p50, sv->p95, sv->p99, DIM, sv->samples, RST);
		}
	} else {
		fb_printf(fb, "  %sACTIVE%s  %sdisabled (enable with: lapisctl net probe enable)%s\033[K\n",
		          DIM, RST, DIM, RST);
	}

	if (interactive) {
		fb_printf(fb, "\033[K\n  %s[m]%s Mode:%s  %s[s]%s Source:%s  %s[p]%s Pause  %s[+/-]%s %dms  %s[q]%s Quit\033[K",
		          CYN, RST, mode_names[heat_mode],
		          CYN, RST, src_names[src_mode],
		          CYN, RST, CYN, RST, interval_ms, CYN, RST);
		fb_printf(fb, "\033[J");
	}
}

static int run_live_latency_heatmap(const struct cli_opts *opts, int interval_ms, int once_only)
{
	if (opts->dry_run) {
		printf("DRY-RUN GET latency\nDRY-RUN GET latency-history combined\n");
		return LAPIS_EXIT_OK;
	}
	if (interval_ms < 200) interval_ms = 200;
	if (interval_ms > 10000) interval_ms = 10000;

	int interactive = (!once_only && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO));
	g_tui_stop = 0;
	g_tui_resized = 0;
	g_tui_resumed = 0;

	size_t frame_cap = 131072;
	char *frame_mem = malloc(frame_cap);
	if (!frame_mem) {
		fprintf(stderr, "out of memory\n");
		return LAPIS_EXIT_DAEMON_ERR;
	}

	if (interactive)
		tui_enter_interactive();

	struct lat_tui_state st;
	memset(&st, 0, sizeof(st));
	int src_mode = 0;  /* 0=Combined, 1=Passive, 2=Active */
	int heat_mode = 0; /* 0=Density (Per-Bucket), 1=Cumulative (Grafana/Prometheus le) */
	int paused = 0;

	int first = 1;
	while (!g_tui_stop) {
		if (!paused || first) {
			lat_tui_poll(opts, src_mode, &st);
			first = 0;
		}

		struct winsize ws;
		int cols = 120, rows = 30;
		if (interactive && ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
			if (ws.ws_col > 0) cols = ws.ws_col;
			if (ws.ws_row > 0) rows = ws.ws_row;
		}

		struct tui_framebuf fb = { .buf = frame_mem, .len = 0, .cap = frame_cap };
		lat_tui_render(&st, cols, rows, interval_ms, paused, src_mode, heat_mode, interactive, &fb);
		if (fb.len > 0)
			tui_write_all_async(STDOUT_FILENO, fb.buf, fb.len);

		if (once_only || !interactive)
			break;

		unsigned long long deadline = tui_mono_ns() + (unsigned long long)interval_ms * 1000000ULL;
		while (!g_tui_stop) {
			if (g_tui_resized) { g_tui_resized = 0; break; }
			unsigned long long now_ns = tui_mono_ns();
			if (now_ns >= deadline) break;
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
						/* Distinguish lone ESC (quit) from CSI/SS3 escape sequences so bytes don't leak */
						struct pollfd epfd = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
						if (poll(&epfd, 1, 25) > 0 && (epfd.revents & POLLIN)) {
							unsigned char b = 0;
							if (read(STDIN_FILENO, &b, 1) == 1 && b == '[') {
								for (int k = 0; k < 32; k++) {
									if (poll(&epfd, 1, 25) <= 0 || !(epfd.revents & POLLIN)) break;
									if (read(STDIN_FILENO, &b, 1) != 1) break;
									if (b >= 0x40 && b <= 0x7E) break;
								}
							} else if (b == 'O') {
								if (poll(&epfd, 1, 25) > 0 && (epfd.revents & POLLIN)) {
									ssize_t nr = read(STDIN_FILENO, &b, 1);
									(void)nr;
								}
							}
						} else {
							g_tui_stop = 1;
							break;
						}
					} else if (ch == 'q' || ch == 'Q' || ch == 3) { g_tui_stop = 1; break; }
					else if (ch == 'm' || ch == 'M') { heat_mode = (heat_mode + 1) % 2; break; }
					else if (ch == 's' || ch == 'S') { src_mode = (src_mode + 1) % 3; first = 1; break; }
					else if (ch == 'p' || ch == 'P' || ch == ' ') { paused = !paused; break; }
					else if (ch == '+' || ch == '=') { if (interval_ms > 500) interval_ms -= 500; break; }
					else if (ch == '-' || ch == '_') { if (interval_ms < 5000) interval_ms += 500; break; }
				}
			}
		}
	}

	if (interactive)
		tui_leave_interactive();
	free(frame_mem);
	return LAPIS_EXIT_OK;
}

#endif /* LAPISCTL_LAT_TUI_H */
