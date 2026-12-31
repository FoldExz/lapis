#define _GNU_SOURCE
/* lapisctl: LAPIS hierarchical & legacy control plane client (Fase 1B).
 * Connects to lapis_run via Unix-domain socket (SO_PEERCRED verified by daemon).
 * Supports hierarchical UNIX/POSIX commands (<group> <verb> ...), legacy flat
 * pass-through (SET, GET, STAGE, VALIDATE, COMMIT, CONFIRM, ROLLBACK, DISCARD,
 * BLOCK*, UNBLOCK*, ATTACH, DETACH, STATUS, REVISIONS, LOCK, UNLOCK, ...),
 * atomic stdin batch (tx batch -), and interactive REPL (shell via linenoise). */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "control.h"
#include <fcntl.h>
#include <sys/mman.h>
#include "cli_registry.h"
#include "cli_canonical.h"
#include "linenoise.h"

enum output_format {
	FMT_TEXT = 0,
	FMT_JSON,
	FMT_JSONL,
};

struct cli_opts {
	char actor[64];
	char sock_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
	int has_socket;
	int timeout_ms;
	enum output_format format;
	int dry_run;
	int trace_wire;
	int redact;
	int canonical;
	int use_color;
};

static volatile sig_atomic_t g_mutating_inflight = 0;
static volatile sig_atomic_t g_interrupted = 0;
static char g_repl_group[32] = "";
static int g_repl_use_color = 0;

static void sigint_mutation_handler(int sig)
{
	(void)sig;
	g_interrupted = 1;
	if (g_mutating_inflight) {
		const char msg[] =
			"\nlapisctl: interrupted during mutating operation; "
			"verify daemon state with 'lapisctl inspect status'\n";
		ssize_t unused = write(STDERR_FILENO, msg, sizeof(msg) - 1);
		(void)unused;
	}
}

static int no_color_active(void)
{
	const char *nc = getenv("NO_COLOR");
	if (nc && nc[0] != '\0') return 1;
	return !isatty(STDOUT_FILENO);
}

static int valid_instance_name(const char *s)
{
	if (!s || !*s || strlen(s) > 64) return 0;
	if (!strcmp(s, ".") || !strcmp(s, "..") || strstr(s, "..")) return 0;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '.')
			return 0;
	}
	return 1;
}

static int set_instance_socket(struct cli_opts *opts, const char *name)
{
	if (!valid_instance_name(name)) {
		fprintf(stderr, "invalid --instance name '%s' (allowed: [A-Za-z0-9_.-], max 64 chars)\n",
		        name ? name : "");
		return -1;
	}
	int n = snprintf(opts->sock_path, sizeof(opts->sock_path), "/run/lapis/%s.sock", name);
	if (n < 0 || (size_t)n >= sizeof(opts->sock_path)) {
		fprintf(stderr, "instance socket path too long\n");
		return -1;
	}
	return 0;
}

static int check_no_smuggling(const char *s, size_t len)
{
	if (!s) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c < 0x20 || c == 0x7F)
			return -1;
	}
	return 0;
}

static int check_no_ws_token(const char *s)
{
	if (!s || !*s) return -1;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p <= 0x20 || *p == 0x7F)
			return -1;
	}
	return 0;
}

static int valid_persist_id(const char *s)
{
	if (!s || !*s) return 0;
	size_t n = 0;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
		if (!(isalnum(*p) || *p == '.' || *p == '_' || *p == '-'))
			return 0;
	}
	return n >= 1 && n <= 32;
}

static int append_token(char *dst, size_t cap, size_t *used, const char *tok)
{
	if (!tok) return -1;
	size_t n = strlen(tok);
	if (check_no_smuggling(tok, n)) {
		fprintf(stderr, "argument contains forbidden control/newline byte; rejected\n");
		return -1;
	}
	size_t sep = (*used > 0) ? 1U : 0U;
	if (n >= cap || *used + sep + n + 2 > cap) {
		fprintf(stderr, "command exceeds wire limit (%zu bytes)\n", cap);
		return -1;
	}
	if (sep) dst[(*used)++] = ' ';
	memcpy(dst + *used, tok, n);
	*used += n;
	dst[*used] = '\0';
	return 0;
}

static int parse_u64_dec_str(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out)
{
	if (!s || !*s || !isdigit((unsigned char)s[0])) return -1;
	for (const char *p = s; *p; p++)
		if (!isdigit((unsigned char)*p)) return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno || !end || *end || v < min_v || v > max_v) return -1;
	if (out) *out = (uint64_t)v;
	return 0;
}

static int parse_u64_any_str(const char *s, uint64_t *out)
{
	if (!s || !*s || s[0] == '-' || s[0] == '+') return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 0);
	if (errno || end == s || *end) return -1;
	if (out) *out = (uint64_t)v;
	return 0;
}

static int is_valid_class(const char *s)
{
	return !strcmp(s, "arp") || !strcmp(s, "icmp") || !strcmp(s, "tcp") ||
	       !strcmp(s, "udp") || !strcmp(s, "dns") || !strcmp(s, "0") ||
	       !strcmp(s, "1") || !strcmp(s, "2") || !strcmp(s, "3") || !strcmp(s, "4");
}

static int is_valid_acl_rule_key(const char *k)
{
	static const char *const keys[] = {
		"acl", "seq", "dir", "stage", "if", "act", "src", "dst", "l3", "v6ext",
		"proto", "sport", "dport", "eth", "vlan", "vlan-neq", "dscp",
		"icmp-type", "icmp-code", "pkt-len", "mpls", "isid", "isid-neq",
		"tcp-flags", "vlan-pcp", "vlan-ftype", "inner-vlan", "tcp-win",
		"tcp-doff", "ecn", "log", "log-id",
		"rate-bps", "rate-pps", "frag-op", "frag", "payload", "ct", "sched",
		"remark-dscp", "redirect-if", "src-ugrp", "dst-ugrp", "src-dgrp",
		"dst-dgrp", "app-grp", "smac-set", "dmac-set", "src-pfx-set",
		"dst-pfx-set", "sport-set", "dport-set", "proto-set", "icmp-set",
		"smac", "dmac", "src4-mask", "dst4-mask", "src6-mask", "dst6-mask",
		"ipv6-flow", "icmp-rest", "mpls-tc", "mpls-bos", "mpls-ttl",
	};
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		if (!strcmp(k, keys[i])) return 1;
	}
	return 0;
}

static int is_legacy_flat_verb(const char *tok)
{
	static const char *const legacy[] = {
		"SET", "GET", "STAGE", "VALIDATE", "COMMIT", "CONFIRM",
		"ROLLBACK", "DISCARD", "BLOCK", "BLOCK-IPV4", "BLOCK-IPV6",
		"BLOCK-MULTI", "UNBLOCK", "UNBLOCK-IPV4", "UNBLOCK-IPV6",
		"UNBLOCK-MULTI", "ATTACH", "DETACH", "STATUS", "REVISIONS",
		"LOCK", "UNLOCK", "CANCEL-COMMIT", "DELETE-REVISION",
		"ACTOR", "WITH", "PROBE"
	};
	for (size_t i = 0; i < sizeof(legacy) / sizeof(legacy[0]); i++) {
		if (!strcmp(tok, legacy[i])) return 1;
	}
	return 0;
}

static int valid_audit_actor(const char *actor)
{
	size_t len = strlen(actor);
	if (!len || len >= sizeof(((struct cli_opts *)0)->actor)) return 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)actor[i];
		if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		      (ch >= '0' && ch <= '9') || strchr("_.@-", ch)))
			return 0;
	}
	return 1;
}

static int is_mutating_wire_line(const char *line)
{
	if (!line) return 0;
	if (!strncmp(line, "WITH ", 5)) {
		const char *op = strchr(line + 5, ' ');
		const char *cmd = op ? strchr(op + 1, ' ') : NULL;
		line = cmd ? cmd + 1 : line;
	}
	if (!strncmp(line, "SET ", 4) || !strncmp(line, "STAGE ", 6) ||
	    !strcmp(line, "COMMIT") || !strncmp(line, "COMMIT ", 7) ||
	    !strcmp(line, "CONFIRM") || !strncmp(line, "CONFIRM ", 8) ||
	    !strcmp(line, "ROLLBACK") || !strncmp(line, "ROLLBACK ", 9) ||
	    !strcmp(line, "DISCARD") || !strncmp(line, "DISCARD ", 8) ||
	    !strncmp(line, "BLOCK", 5) || !strncmp(line, "UNBLOCK", 7) ||
	    !strncmp(line, "ATTACH ", 7) || !strcmp(line, "DETACH") ||
	    !strcmp(line, "LOCK") || !strncmp(line, "LOCK ", 5) ||
	    !strcmp(line, "UNLOCK") || !strncmp(line, "UNLOCK ", 7) ||
	    !strcmp(line, "CANCEL-COMMIT") || !strncmp(line, "CANCEL-COMMIT ", 14) ||
	    !strcmp(line, "PROBE") || (!strncmp(line, "PROBE ", 6) && strcmp(line, "PROBE status") != 0) ||
	    !strncmp(line, "DELETE-REVISION ", 16))
		return 1;
	return 0;
}

static int is_live_runtime_set_wire(const char *line)
{
	return !strncmp(line, "SET acl ep-session ", 19) ||
	       !strncmp(line, "SET acl sched-mask ", 19);
}

/* ---- Output sanitization (C0/C1 ANSI escaping) & JSON formatting ---- */

static void write_sanitized_text(FILE *out, const char *s, size_t len)
{
	size_t i = 0;
	while (i < len) {
		unsigned char c = (unsigned char)s[i];
		if (c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7E)) {
			fputc(c, out);
			i++;
			continue;
		}
		if (c < 0x20 || c == 0x7F) {
			fprintf(out, "\\x%02x", c);
			i++;
			continue;
		}
		/* UTF-8 C1 control block U+0080..U+009F is encoded as 0xC2 0x80..0x9F */
		if (c == 0xC2 && i + 1 < len) {
			unsigned char c2 = (unsigned char)s[i + 1];
			if (c2 >= 0x80 && c2 <= 0x9F) {
				fprintf(out, "\\x%02x\\x%02x", c, c2);
				i += 2;
				continue;
			}
		}
		/* Isolated C1 bytes 0x80..0x9F outside valid UTF-8 multibyte lead */
		if (c >= 0x80 && c <= 0x9F) {
			fprintf(out, "\\x%02x", c);
			i++;
			continue;
		}
		/* Validate UTF-8 multibyte sequence; escape invalid bytes. */
		size_t seq_len = 0;
		if ((c & 0xE0) == 0xC0 && c >= 0xC2) seq_len = 2;
		else if ((c & 0xF0) == 0xE0) seq_len = 3;
		else if ((c & 0xF8) == 0xF0 && c <= 0xF4) seq_len = 4;
		int valid_utf8 = (seq_len >= 2 && i + seq_len <= len);
		if (valid_utf8) {
			for (size_t k = 1; k < seq_len; k++) {
				if (((unsigned char)s[i + k] & 0xC0) != 0x80) {
					valid_utf8 = 0;
					break;
				}
			}
		}
		if (valid_utf8) {
			fwrite(s + i, 1, seq_len, out);
			i += seq_len;
		} else {
			fprintf(out, "\\x%02x", c);
			i++;
		}
	}
}

/* In-place TTY sanitization: replaces C0 (<0x20), DEL (0x7F), raw C1 (0x80..0x9F),
 * UTF-8 C1 (0xC2 0x80..0x9F), and invalid UTF-8 bytes with '?' so terminal
 * escape sequences (CSI/OSC/DCS/APC) cannot be injected via daemon strings. */
static void sanitize_tty_str_inplace(char *s)
{
	if (!s) return;
	size_t len = strlen(s);
	size_t i = 0;
	while (i < len) {
		unsigned char c = (unsigned char)s[i];
		if (c >= 0x20 && c <= 0x7E) {
			i++;
			continue;
		}
		if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
			s[i++] = '?';
			continue;
		}
		if (c == 0xC2 && i + 1 < len) {
			unsigned char c2 = (unsigned char)s[i + 1];
			if (c2 >= 0x80 && c2 <= 0x9F) {
				s[i++] = '?';
				s[i++] = '?';
				continue;
			}
		}
		size_t seq_len = 0;
		if ((c & 0xE0) == 0xC0 && c >= 0xC2) seq_len = 2;
		else if ((c & 0xF0) == 0xE0) seq_len = 3;
		else if ((c & 0xF8) == 0xF0 && c <= 0xF4) seq_len = 4;
		int valid_utf8 = (seq_len >= 2 && i + seq_len <= len);
		if (valid_utf8) {
			for (size_t k = 1; k < seq_len; k++) {
				if (((unsigned char)s[i + k] & 0xC0) != 0x80) {
					valid_utf8 = 0;
					break;
				}
			}
		}
		if (valid_utf8) {
			i += seq_len;
		} else {
			s[i++] = '?';
		}
	}
}

static void print_json_str(FILE *out, const char *s, size_t len)
{
	fputc('"', out);
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  fputs("\\\"", out); break;
		case '\\': fputs("\\\\", out); break;
		case '\b': fputs("\\b", out); break;
		case '\f': fputs("\\f", out); break;
		case '\n': fputs("\\n", out); break;
		case '\r': fputs("\\r", out); break;
		case '\t': fputs("\\t", out); break;
		default:
			if (c < 0x20 || c == 0x7F) fprintf(out, "\\u%04x", c);
			else fputc(c, out);
			break;
		}
	}
	fputc('"', out);
}

static int is_sensitive_key(const char *k, size_t klen)
{
	return (klen == 8 && !strncmp(k, "mgmt_src", 8)) ||
	       (klen == 8 && !strncmp(k, "mgmt_dst", 8)) ||
	       (klen == 9 && !strncmp(k, "mgmt_port", 9)) ||
	       (klen == 9 && !strncmp(k, "mgmt_gcra", 9));
}

/* Dynamic fail-closed redaction for sensitive management fields in both KV and JSON text.
 * Returns heap-allocated NUL-terminated string, or NULL on allocation failure (never truncates). */
static char *redact_config_text_alloc(const char *in, size_t in_len, size_t *out_len_p)
{
	if (out_len_p) *out_len_p = 0;
	if (!in) return NULL;
	size_t cap = in_len + 128;
	if (cap < 128) return NULL;
	char *out = malloc(cap);
	if (!out) return NULL;
	size_t used = 0;
	const char *p = in;
	const char *end = in + in_len;
	static const char *const kv_keys[] = { "mgmt_src=", "mgmt_dst=", "mgmt_port=", "mgmt_gcra=" };
	static const char *const json_keys[] = { "\"mgmt_src\":", "\"mgmt_dst\":", "\"mgmt_port\":", "\"mgmt_gcra\":" };
	const char *rep = "[REDACTED]";
	size_t rlen = strlen(rep);

	while (p < end) {
		const char *matched_key = NULL;
		size_t klen = 0;
		int is_json_match = 0;
		int at_boundary = (p == in || p[-1] == ' ' || p[-1] == '\n' || p[-1] == '\t' || p[-1] == ',');
		if (at_boundary) {
			for (size_t i = 0; i < sizeof(kv_keys) / sizeof(kv_keys[0]); i++) {
				size_t len = strlen(kv_keys[i]);
				if ((size_t)(end - p) >= len && !memcmp(p, kv_keys[i], len)) {
					matched_key = kv_keys[i];
					klen = len;
					break;
				}
			}
		}
		if (!matched_key && *p == '"') {
			for (size_t i = 0; i < sizeof(json_keys) / sizeof(json_keys[0]); i++) {
				size_t len = strlen(json_keys[i]);
				if ((size_t)(end - p) >= len && !memcmp(p, json_keys[i], len)) {
					matched_key = json_keys[i];
					klen = len;
					is_json_match = 1;
					break;
				}
			}
		}

		if (matched_key) {
			size_t need = klen + rlen + (is_json_match ? 2 : 0);
			if (used + need + 1 > cap) {
				size_t new_cap = cap;
				while (new_cap < used + need + 1) {
					if (new_cap > (SIZE_MAX / 2)) { free(out); return NULL; }
					new_cap *= 2;
				}
				char *nb = realloc(out, new_cap);
				if (!nb) { free(out); return NULL; }
				out = nb;
				cap = new_cap;
			}
			memcpy(out + used, matched_key, klen);
			used += klen;
			p += klen;
			if (is_json_match) {
				while (p < end && (*p == ' ' || *p == '\t')) p++;
				out[used++] = '"';
				memcpy(out + used, rep, rlen);
				used += rlen;
				out[used++] = '"';
				if (p < end && *p == '"') {
					p++;
					while (p < end) {
						if (*p == '\\' && p + 1 < end) { p += 2; continue; }
						if (*p == '"') { p++; break; }
						p++;
					}
				} else {
					while (p < end && *p != ',' && *p != '}' && *p != ']' && *p != '\n' && *p != ' ' && *p != '\t') p++;
				}
			} else {
				memcpy(out + used, rep, rlen);
				used += rlen;
				while (p < end && *p != ' ' && *p != '\n' && *p != '\t') p++;
			}
		} else {
			if (used + 2 > cap) {
				if (cap > (SIZE_MAX / 2)) { free(out); return NULL; }
				size_t new_cap = cap * 2;
				char *nb = realloc(out, new_cap);
				if (!nb) { free(out); return NULL; }
				out = nb;
				cap = new_cap;
			}
			out[used++] = *p++;
		}
	}
	out[used] = '\0';
	if (out_len_p) *out_len_p = used;
	return out;
}

/* Emit JSON object fields from a space-separated line of k=v pairs (or prose). */
static void print_kv_line_as_json(FILE *out, const char *line, size_t len, int include_ok, int redact)
{
	fputc('{', out);
	int first = 1;
	if (include_ok) {
		fputs("\"ok\":true", out);
		first = 0;
	}
	size_t i = 0;
	while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
	int any_kv = 0;
	size_t scan = i;
	while (scan < len) {
		while (scan < len && (line[scan] == ' ' || line[scan] == '\t')) scan++;
		size_t start = scan;
		while (scan < len && line[scan] != ' ' && line[scan] != '\t') scan++;
		if (scan > start) {
			const char *eq = memchr(line + start, '=', scan - start);
			if (eq && eq > line + start) {
				any_kv = 1;
				break;
			}
		}
	}
	if (!any_kv) {
		if (i < len) {
			if (!first) fputc(',', out);
			fputs("\"message\":", out);
			print_json_str(out, line + i, len - i);
		}
		fputc('}', out);
		return;
	}
	while (i < len) {
		while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
		if (i >= len) break;
		size_t start = i;
		while (i < len && line[i] != ' ' && line[i] != '\t') i++;
		size_t tlen = i - start;
		const char *tok = line + start;
		const char *eq = memchr(tok, '=', tlen);
		if (eq && eq > tok) {
			size_t klen = (size_t)(eq - tok);
			const char *val = eq + 1;
			size_t vlen = tlen - klen - 1;
			if (!first) fputc(',', out);
			first = 0;
			print_json_str(out, tok, klen);
			fputc(':', out);
			if (redact && is_sensitive_key(tok, klen))
				print_json_str(out, "[REDACTED]", 10);
			else
				print_json_str(out, val, vlen);
		} else if (!first) {
			/* Trailing positional note such as "(none)" */
			fputs(",\"note\":", out);
			print_json_str(out, tok, tlen);
		} else {
			first = 0;
			fputs("\"value\":", out);
			print_json_str(out, tok, tlen);
		}
	}
	fputc('}', out);
}

/* Extract JSON array elements from a top-level array field (e.g. "logs":[...]). */
static int emit_json_array_as_jsonl(FILE *out, const char *json, const char *field_key)
{
	char needle[64];
	snprintf(needle, sizeof(needle), "\"%s\":[", field_key);
	const char *p = strstr(json, needle);
	if (!p) return 0;
	p += strlen(needle);
	while (*p == ' ' || *p == '\t' || *p == '\n') p++;
	if (*p == ']') return 1; /* empty array -> 0 lines */
	while (*p && *p != ']') {
		while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n') p++;
		if (*p == ']' || !*p) break;
		if (*p != '{') return 0;
		const char *obj_start = p;
		int depth = 0, in_str = 0, esc = 0;
		while (*p) {
			char c = *p;
			if (in_str) {
				if (esc) esc = 0;
				else if (c == '\\') esc = 1;
				else if (c == '"') in_str = 0;
			} else {
				if (c == '"') in_str = 1;
				else if (c == '{') depth++;
				else if (c == '}') {
					depth--;
					if (depth == 0) { p++; break; }
				}
			}
			p++;
		}
		if (depth != 0) return 0;
		fwrite(obj_start, 1, (size_t)(p - obj_start), out);
		fputc('\n', out);
	}
	return 1;
}

static int emit_daemon_response_stream(FILE *out, const struct cli_opts *opts, const char *resp, size_t len, int exit_rc);

static int emit_daemon_response(const struct cli_opts *opts, const char *resp, size_t len, int exit_rc)
{
	if (opts->canonical) {
		struct cli_opts jopts = *opts;
		jopts.format = FMT_JSON;
		jopts.canonical = 0;
		char *mbuf = NULL;
		size_t mlen = 0;
		FILE *ms = open_memstream(&mbuf, &mlen);
		if (!ms) {
			fprintf(stderr, "failed to allocate canonical output buffer\n");
			return -1;
		}
		int src_rc = emit_daemon_response_stream(ms, &jopts, resp, len, exit_rc);
		fclose(ms);
		if (src_rc != 0) {
			free(mbuf);
			return -1;
		}
		if (!mbuf || lapis_emit_canonical_envelope(stdout, mbuf) != 0) {
			free(mbuf);
			fprintf(stderr, "failed to canonicalize daemon response\n");
			return -1;
		}
		free(mbuf);
		return 0;
	}
	return emit_daemon_response_stream(stdout, opts, resp, len, exit_rc);
}


static int extract_kv_token(const char *resp, const char *key, char *dst, size_t cap);

static void fmt_u64_commas(unsigned long long v, char *out, size_t out_sz)
{
	char raw[32];
	snprintf(raw, sizeof(raw), "%llu", v);
	size_t len = strlen(raw);
	size_t pos = 0;
	for (size_t i = 0; i < len && pos + 2 < out_sz; i++) {
		if (i > 0 && ((len - i) % 3) == 0)
			out[pos++] = ',';
		out[pos++] = raw[i];
	}
	out[pos] = '\0';
}

static void fmt_pkts_human(unsigned long long v, char *out, size_t out_sz)
{
	if (v >= 1000000000ULL)
		snprintf(out, out_sz, "%.2f G", (double)v / 1000000000.0);
	else if (v >= 1000000ULL)
		snprintf(out, out_sz, "%.2f M", (double)v / 1000000.0);
	else
		fmt_u64_commas(v, out, out_sz);
}

static int extract_json_u64_subobj(const char *json, const char *obj_name,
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

/* Clean YAML-like indented text renderer for OK {...} / OK [...] JSON replies on TTY */
static void emit_json_as_clean_text(FILE *out, const char *json)
{
	const char *RST = "\033[0m";
	const char *DIM = "\033[38;2;148;163;184m";
	const char *WHT = "\033[1;38;2;241;245;249m";
	const char *CYN = "\033[38;2;56;189;248m";
	const char *GRN = "\033[38;2;74;222;128m";
	const char *RED = "\033[38;2;248;113;113m";

	int indent = 0;
	int at_line_start = 1;
	int expecting_val = 0;
	const char *p = json;

	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
		if (!*p) break;

		if (*p == '{' || *p == '[') {
			char close_ch = (*p == '{') ? '}' : ']';
			const char *q = p + 1;
			while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
			if (*q == close_ch) {
				int eff_indent = indent > 16 ? 16 : indent;
				if (expecting_val) fprintf(out, " %snone%s", DIM, RST);
				else fprintf(out, "%*s%s(empty)%s", eff_indent * 2, "", DIM, RST);
				p = q + 1;
				expecting_val = 0;
				at_line_start = 0;
				continue;
			}
			if (expecting_val) {
				fputc('\n', out);
				at_line_start = 1;
				expecting_val = 0;
			}
			indent++;
			p++;
			continue;
		}
		if (*p == '}' || *p == ']') {
			if (indent > 0) indent--;
			p++;
			continue;
		}
		if (*p == ',') {
			if (!at_line_start) { fputc('\n', out); at_line_start = 1; }
			expecting_val = 0;
			p++;
			continue;
		}
		if (*p == ':') {
			expecting_val = 1;
			p++;
			continue;
		}
		if (*p == '"') {
			const char *s0 = p + 1;
			const char *s1 = s0;
			while (*s1 && *s1 != '"') {
				if (*s1 == '\\' && s1[1]) s1 += 2;
				else s1++;
			}
			const char *after = (*s1 == '"') ? s1 + 1 : s1;
			const char *look = after;
			while (*look == ' ' || *look == '\t') look++;
			int is_key = (*look == ':');
			int eff_indent = indent > 16 ? 16 : indent;
			if (is_key) {
				if (!at_line_start) fputc('\n', out);
				fprintf(out, "%*s%s%.*s:%s", eff_indent * 2, "", DIM, (int)(s1 - s0), s0, RST);
				at_line_start = 0;
			} else {
				if (at_line_start) fprintf(out, "%*s- ", (eff_indent > 0 ? eff_indent : 1) * 2, "");
				else fputc(' ', out);
				fprintf(out, "%s%.*s%s", WHT, (int)(s1 - s0), s0, RST);
				at_line_start = 0;
				expecting_val = 0;
			}
			p = after;
			continue;
		}
		/* Primitive token (number, true, false, null) */
		const char *v0 = p;
		while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\n' && *p != '\r') p++;
		size_t vlen = (size_t)(p - v0);
		int eff_indent = indent > 16 ? 16 : indent;
		if (at_line_start) fprintf(out, "%*s- ", (eff_indent > 0 ? eff_indent : 1) * 2, "");
		else fputc(' ', out);
		if (vlen == 4 && !strncmp(v0, "true", 4))
			fprintf(out, "%strue%s", GRN, RST);
		else if (vlen == 5 && !strncmp(v0, "false", 5))
			fprintf(out, "%sfalse%s", RED, RST);
		else if (vlen == 4 && !strncmp(v0, "null", 4))
			fprintf(out, "%s-%s", DIM, RST);
		else
			fprintf(out, "%s%.*s%s", CYN, (int)vlen, v0, RST);
		at_line_start = 0;
		expecting_val = 0;
	}
	if (!at_line_start) fputc('\n', out);
}

static int try_emit_pretty_tty(FILE *out, const char *work)
{
	if (!work)
		return 0;
	if (work[0] == '{' || work[0] == '[') {
		emit_json_as_clean_text(out, work);
		return 1;
	}
	if (strncmp(work, "OK", 2) != 0)
		return 0;

	const char *RST = "\033[0m";
	const char *DIM = "\033[38;2;148;163;184m";
	const char *WHT = "\033[1;38;2;241;245;249m";
	const char *CYN = "\033[38;2;56;189;248m";
	const char *GRN = "\033[38;2;74;222;128m";
	const char *RED = "\033[38;2;248;113;113m";
	const char *AMB = "\033[38;2;251;191;36m";

	/* 0a. inspect latency: clean borderless aligned summary (passive + active + per-service) */
	if (strstr(work, "passive_samples=") && strstr(work, "active_enabled=")) {
		char ps[24] = "0", p50[16] = "-", p95[16] = "-", p99[16] = "-", pmx[16] = "-";
		char aen[8] = "0", aiv[16] = "2000", ato[16] = "1000", asmp[24] = "0", asr[16] = "100.0";
		char a50[16] = "-", a95[16] = "-", a99[16] = "-", amx[16] = "-";
		extract_kv_token(work, "passive_samples", ps, sizeof(ps));
		extract_kv_token(work, "passive_p50_ms", p50, sizeof(p50));
		extract_kv_token(work, "passive_p95_ms", p95, sizeof(p95));
		extract_kv_token(work, "passive_p99_ms", p99, sizeof(p99));
		extract_kv_token(work, "passive_max_ms", pmx, sizeof(pmx));
		extract_kv_token(work, "active_enabled", aen, sizeof(aen));
		extract_kv_token(work, "active_interval_ms", aiv, sizeof(aiv));
		extract_kv_token(work, "active_timeout_ms", ato, sizeof(ato));
		extract_kv_token(work, "active_samples", asmp, sizeof(asmp));
		extract_kv_token(work, "active_sr_pct", asr, sizeof(asr));
		extract_kv_token(work, "active_p50_ms", a50, sizeof(a50));
		extract_kv_token(work, "active_p95_ms", a95, sizeof(a95));
		extract_kv_token(work, "active_p99_ms", a99, sizeof(a99));
		extract_kv_token(work, "active_max_ms", amx, sizeof(amx));

		fprintf(out, "  %sPASSIVE%s   %s(real eBPF TCP RTT)%s\n", WHT, RST, DIM, RST);
		if (strcmp(ps, "0") == 0) {
			fprintf(out, "    %sno TCP handshake / sockops RTT samples yet%s\n", DIM, RST);
		} else {
			fprintf(out, "    %sp50%s %s%s ms%s   %sp95%s %s%s ms%s   %sp99%s %s%s ms%s   %smax%s %s%s ms%s   %s(n=%s)%s\n",
			        DIM, RST, CYN, p50, RST,
			        DIM, RST, GRN, p95, RST,
			        DIM, RST, AMB, p99, RST,
			        DIM, RST, RED, pmx, RST,
			        DIM, ps, RST);
		}
		if (strcmp(aen, "1") == 0) {
			fprintf(out, "  %sACTIVE%s    %sENABLED%s  %sinterval=%sms  timeout=%sms%s\n",
			        WHT, RST, GRN, RST, DIM, aiv, ato, RST);
			fprintf(out, "    %sp50%s %s%s ms%s   %sp95%s %s%s ms%s   %sp99%s %s%s ms%s   %smax%s %s%s ms%s   %sSR%s %s%s%%%s   %s(n=%s)%s\n",
			        DIM, RST, CYN, a50, RST,
			        DIM, RST, GRN, a95, RST,
			        DIM, RST, AMB, a99, RST,
			        DIM, RST, RED, amx, RST,
			        DIM, RST, GRN, asr, RST,
			        DIM, asmp, RST);
		} else {
			fprintf(out, "  %sACTIVE%s    %sDISABLED%s  %s(enable with: lapisctl net probe enable)%s\n",
			        WHT, RST, DIM, RST, DIM, RST);
		}
		const char *nl = strchr(work, '\n');
		int printed_hdr = 0;
		while (nl && *(nl + 1)) {
			const char *ln = nl + 1;
			const char *end = strchr(ln, '\n');
			size_t llen = end ? (size_t)(end - ln) : strlen(ln);
			if (llen > 4 && strncmp(ln, "svc=", 4) == 0) {
				char lbuf[256];
				if (llen >= sizeof(lbuf)) llen = sizeof(lbuf) - 1;
				memcpy(lbuf, ln, llen);
				lbuf[llen] = '\0';
				char sv[48] = "-", st[16] = "-", sr[16] = "0.0";
				char sp50[16] = "-", sp95[16] = "-", sp99[16] = "-", smx[16] = "-", sn[16] = "0";
				extract_kv_token(lbuf, "svc", sv, sizeof(sv));
				extract_kv_token(lbuf, "status", st, sizeof(st));
				extract_kv_token(lbuf, "sr_pct", sr, sizeof(sr));
				extract_kv_token(lbuf, "p50_ms", sp50, sizeof(sp50));
				extract_kv_token(lbuf, "p95_ms", sp95, sizeof(sp95));
				extract_kv_token(lbuf, "p99_ms", sp99, sizeof(sp99));
				extract_kv_token(lbuf, "max_ms", smx, sizeof(smx));
				extract_kv_token(lbuf, "samples", sn, sizeof(sn));
				if (!printed_hdr) {
					fprintf(out, "  %s%-26s  %-5s  %7s  %7s  %7s  %7s  %7s  %6s%s\n",
					        DIM, "SERVICE", "STATE", "SR%", "p50", "p95", "p99", "max", "N", RST);
					printed_hdr = 1;
				}
				const char *stc = !strcasecmp(st, "UP") ? GRN : (!strcasecmp(st, "DOWN") ? RED : (!strcasecmp(st, "DEGRADED") ? AMB : DIM));
				fprintf(out, "  %s%-26s%s  %s%-5s%s  %6s%%  %7s  %7s  %7s  %7s  %6s\n",
				        WHT, sv, RST, stc, st, RST, sr, sp50, sp95, sp99, smx, sn);
			}
			nl = end;
		}
		return 1;
	}

	/* 0b. net probe status/enable/disable: clean single-line status */
	if (strstr(work, "active_probe=") && strstr(work, "interval_ms=")) {
		char st[16] = "disabled", iv[16] = "2000", to[16] = "1000", sv[16] = "0";
		extract_kv_token(work, "active_probe", st, sizeof(st));
		extract_kv_token(work, "interval_ms", iv, sizeof(iv));
		extract_kv_token(work, "timeout_ms", to, sizeof(to));
		extract_kv_token(work, "services", sv, sizeof(sv));
		const char *stc = !strcmp(st, "enabled") ? GRN : DIM;
		fprintf(out, "  %sACTIVE PROBE%s  %s%s%s  %sinterval=%sms  timeout=%sms  targets=%s%s\n",
		        WHT, RST, stc, st, RST, DIM, iv, to, sv, RST);
		return 1;
	}

	/* 1. inspect traffic: clean aligned counters with 'pkts' unit (no ratio bar) */
	if (strstr(work, "rx=") && strstr(work, "pass=") && strstr(work, "drop=")) {
		char s_rx[32] = "0", s_pass[32] = "0", s_drop[32] = "0", s_att[32] = "-";
		extract_kv_token(work, "rx", s_rx, sizeof(s_rx));
		extract_kv_token(work, "pass", s_pass, sizeof(s_pass));
		extract_kv_token(work, "drop", s_drop, sizeof(s_drop));
		extract_kv_token(work, "attachment", s_att, sizeof(s_att));
		unsigned long long rx = strtoull(s_rx, NULL, 10);
		unsigned long long ps = strtoull(s_pass, NULL, 10);
		unsigned long long dr = strtoull(s_drop, NULL, 10);
		double pass_pct = rx ? (100.0 * (double)ps / (double)rx) : 0.0;
		double drop_pct = rx ? (100.0 * (double)dr / (double)rx) : 0.0;
		char c_rx[32], c_ps[32], c_dr[32];
		fmt_pkts_human(rx, c_rx, sizeof(c_rx));
		fmt_pkts_human(ps, c_ps, sizeof(c_ps));
		fmt_pkts_human(dr, c_dr, sizeof(c_dr));

		fprintf(out, "  %sRX%s          %s%10s pkts%s  %sattachment=%s%s\n", DIM, RST, WHT, c_rx, RST, DIM, s_att, RST);
		fprintf(out, "  %sPASS%s        %s%10s pkts%s  %s(%5.1f%%)%s\n", DIM, RST, GRN, c_ps, RST, GRN, pass_pct, RST);
		fprintf(out, "  %sDROP%s        %s%10s pkts%s  %s(%5.1f%%)%s\n", DIM, RST, RED, c_dr, RST, RED, drop_pct, RST);
		return 1;
	}

	/* 2. inspect traffic directional: clean per-side table with pkts unit */
	if (!strncmp(work, "OK {", 4) && strstr(work, "\"directions\":")) {
		static const char *const sides[3] = { "outside", "inside", "unknown" };
		unsigned long long in_ifi = 0, in_ps = 0, in_dr = 0;
		(void)extract_json_u64_subobj(work, "inside", "ifindex", &in_ifi);
		(void)extract_json_u64_subobj(work, "inside", "pass", &in_ps);
		(void)extract_json_u64_subobj(work, "inside", "drop", &in_dr);
		int host_only = (in_ifi == 0 && in_ps == 0 && in_dr == 0);
		fprintf(out, "  %s%-14s %4s  %12s  %12s  %8s  %8s  %7s%s\n",
		        DIM, "SIDE", "IDX", "PASS (pkts)", "DROP (pkts)", "TX", "REDIRECT", "ABORTED", RST);
		for (int i = 0; i < 3; i++) {
			unsigned long long ifi = 0, ps = 0, dr = 0, tx = 0, rd = 0, ab = 0;
			if (!extract_json_u64_subobj(work, sides[i], "pass", &ps)) continue;
			(void)extract_json_u64_subobj(work, sides[i], "ifindex", &ifi);
			(void)extract_json_u64_subobj(work, sides[i], "drop", &dr);
			(void)extract_json_u64_subobj(work, sides[i], "tx", &tx);
			(void)extract_json_u64_subobj(work, sides[i], "redirect", &rd);
			(void)extract_json_u64_subobj(work, sides[i], "aborted", &ab);
			if (i == 1 && host_only) continue;
			if (i == 2 && ps == 0 && dr == 0 && tx == 0 && rd == 0 && ab == 0) continue;
			const char *lbl = (i == 0) ? (host_only ? "host" : "outside (WAN)")
			                : (i == 1) ? "inside (LAN)" : "unknown";
			char c_ps[32], c_dr[32], c_tx[32], c_rd[32], c_ab[32];
			fmt_pkts_human(ps, c_ps, sizeof(c_ps));
			fmt_pkts_human(dr, c_dr, sizeof(c_dr));
			fmt_pkts_human(tx, c_tx, sizeof(c_tx));
			fmt_pkts_human(rd, c_rd, sizeof(c_rd));
			fmt_pkts_human(ab, c_ab, sizeof(c_ab));
			fprintf(out, "  %s%-14s%s %4llu  %s%12s%s  %s%12s%s  %8s  %8s  %7s\n",
			        WHT, lbl, RST, ifi, GRN, c_ps, RST, RED, c_dr, RST, c_tx, c_rd, c_ab);
		}
		return 1;
	}

	/* 3. inspect status: clean aligned key-value list */
	if (strstr(work, "running=") && strstr(work, "attached=") && strstr(work, "health=")) {
		char s_run[16] = "-", s_att[16] = "-", s_out[32] = "-", s_in[32] = "-", s_hlth[32] = "-";
		char s_topo[24] = "-", s_xdp[24] = "-", s_det[24] = "-", s_eng[24] = "-", s_pc[8] = "0", s_prot[32] = "-";
		extract_kv_token(work, "running", s_run, sizeof(s_run));
		extract_kv_token(work, "attached", s_att, sizeof(s_att));
		extract_kv_token(work, "out", s_out, sizeof(s_out));
		extract_kv_token(work, "in", s_in, sizeof(s_in));
		extract_kv_token(work, "health", s_hlth, sizeof(s_hlth));
		extract_kv_token(work, "topology", s_topo, sizeof(s_topo));
		extract_kv_token(work, "xdp_out", s_xdp, sizeof(s_xdp));
		extract_kv_token(work, "v5_mode", s_det, sizeof(s_det));
		extract_kv_token(work, "macro_engine", s_eng, sizeof(s_eng));
		extract_kv_token(work, "pending_confirm", s_pc, sizeof(s_pc));
		extract_kv_token(work, "protected", s_prot, sizeof(s_prot));

		const char *hc = !strcmp(s_hlth, "ready") ? GRN : RED;
		fprintf(out, "  %sHealth%s      %s%s%s  %s(running=%s, attached=%s)%s\n", DIM, RST, hc, s_hlth, RST, DIM, s_run, s_att, RST);
		if (!strcmp(s_topo, "host") || !strcmp(s_in, "none") || !strcmp(s_in, "-"))
			fprintf(out, "  %sDataplane%s   %s%s%s (%s)  %sXDP=%s  protected=%s%s\n", DIM, RST, CYN, s_topo, RST, s_out, DIM, s_xdp, s_prot, RST);
		else
			fprintf(out, "  %sDataplane%s   %s%s%s (%s / %s)  %sXDP=%s  protected=%s%s\n", DIM, RST, CYN, s_topo, RST, s_out, s_in, DIM, s_xdp, s_prot, RST);
		fprintf(out, "  %sDetection%s   %s%s%s  %sengine=%s  pending_confirm=%s%s%s\n",
		        DIM, RST, WHT, s_det, RST, DIM, s_eng,
		        !strcmp(s_pc, "1") ? AMB : GRN, !strcmp(s_pc, "1") ? "yes" : "no", RST);
		return 1;
	}

	/* 4. inspect running: clean aligned key-value list */
	if (strstr(work, "running_revision=") && strstr(work, "candidate_generation=")) {
		char rev[24] = "-", prev[24] = "-", mode[24] = "-", win[24] = "-", pc[16] = "0";
		char pers[24] = "-", lock[16] = "0", rgen[24] = "-", cgen[24] = "-";
		extract_kv_token(work, "running_revision", rev, sizeof(rev));
		extract_kv_token(work, "running_parent_revision", prev, sizeof(prev));
		extract_kv_token(work, "mode", mode, sizeof(mode));
		extract_kv_token(work, "window_ms", win, sizeof(win));
		extract_kv_token(work, "pending_confirm", pc, sizeof(pc));
		extract_kv_token(work, "persistence", pers, sizeof(pers));
		extract_kv_token(work, "candidate_locked", lock, sizeof(lock));
		extract_kv_token(work, "running_gen", rgen, sizeof(rgen));
		extract_kv_token(work, "candidate_generation", cgen, sizeof(cgen));

		fprintf(out, "  %sRevision%s    %s#%s%s  %s(parent=#%s, gen=%s, candidate_gen=%s)%s\n", DIM, RST, WHT, rev, RST, DIM, prev, rgen, cgen, RST);
		fprintf(out, "  %sPolicy%s      %s%s%s  %swindow=%sms%s\n", DIM, RST, !strcmp(mode, "enforce") ? GRN : AMB, mode, RST, DIM, win, RST);
		fprintf(out, "  %sTransaction%s confirm=%s%s%s  persistence=%s  locked=%s\n",
		        DIM, RST, !strcmp(pc, "1") ? AMB : GRN, !strcmp(pc, "1") ? "pending" : "idle", RST,
		        pers, !strcmp(lock, "1") ? "yes" : "no");
		return 1;
	}

	/* 5. inspect config [running|candidate]: structured plain-text summary + class table */
	if (!strncmp(work, "OK ", 3) && strstr(work, "revision=") && strstr(work, "window_ms=") && strstr(work, "flags=")) {
		char rev[24] = "-", prev[24] = "-", mode[24] = "-", win[16] = "-", stl[16] = "-", flg[16] = "-";
		char det[24] = "-", eng[24] = "-", tv[16] = "-", b0[16] = "-", bm[16] = "-", pr[16] = "-", fi[16] = "-";
		char vp[16] = "-", vb[16] = "-", vv[16] = "-", esc[16] = "-", hhm[16] = "-", ovl[16] = "-";
		extract_kv_token(work, "revision", rev, sizeof(rev));
		extract_kv_token(work, "parent_revision", prev, sizeof(prev));
		extract_kv_token(work, "mode", mode, sizeof(mode));
		extract_kv_token(work, "window_ms", win, sizeof(win));
		extract_kv_token(work, "settle_ms", stl, sizeof(stl));
		extract_kv_token(work, "flags", flg, sizeof(flg));
		extract_kv_token(work, "v5_mode", det, sizeof(det));
		extract_kv_token(work, "macro_engine", eng, sizeof(eng));
		extract_kv_token(work, "ttl_ver", tv, sizeof(tv));
		extract_kv_token(work, "block0", b0, sizeof(b0));
		extract_kv_token(work, "blockmax", bm, sizeof(bm));
		extract_kv_token(work, "probation", pr, sizeof(pr));
		extract_kv_token(work, "flow_idle", fi, sizeof(fi));
		extract_kv_token(work, "v5_probation_ttl", vp, sizeof(vp));
		extract_kv_token(work, "v5_block_ttl", vb, sizeof(vb));
		extract_kv_token(work, "v5_ver_host_ttl", vv, sizeof(vv));
		extract_kv_token(work, "escalate", esc, sizeof(esc));
		extract_kv_token(work, "hh_mult", hhm, sizeof(hhm));
		extract_kv_token(work, "overload_pps", ovl, sizeof(ovl));

		fprintf(out, "  %sPolicy%s      rev=#%s (parent=#%s)  mode=%s%s%s  window=%sms  settle=%sms  flags=%s\n",
		        DIM, RST, rev, prev, !strcmp(mode, "enforce") ? GRN : AMB, mode, RST, win, stl, flg);
		fprintf(out, "  %sDetection%s   %s%s%s  engine=%s  escalate=%s  hh_mult=%s  overload=%s pps\n",
		        DIM, RST, WHT, det, RST, eng, esc, hhm, ovl);
		fprintf(out, "  %sTTLs (s)%s    verified=%s  block=%s..%s  probation=%s  flow_idle=%s  micro(prob=%s blk=%s ver=%s)\n\n",
		        DIM, RST, tv, b0, bm, pr, fi, vp, vb, vv);

		/* Per-class budget table */
		static const char *const cnames[5] = { "arp", "icmp", "tcp", "udp", "dns" };
		fprintf(out, "  %s%-6s %8s %8s %9s %9s %9s%s\n", DIM, "CLASS", "FLOOR", "HH_MIN", "L3 (pps)", "L4 (pps)", "RESERVE", RST);
		const char *cur = work;
		while (*cur) {
			const char *nl = strchr(cur, '\n');
			size_t rlen = nl ? (size_t)(nl - cur) : strlen(cur);
			char row[512];
			if (rlen >= sizeof(row)) rlen = sizeof(row) - 1;
			memcpy(row, cur, rlen);
			row[rlen] = '\0';
			if (!strncmp(row, "class=", 6)) {
				char cid[8] = "0", fl[16] = "0", hh[16] = "0", l3[16] = "0", l4[16] = "0", rs[16] = "0";
				extract_kv_token(row, "class", cid, sizeof(cid));
				extract_kv_token(row, "floor", fl, sizeof(fl));
				extract_kv_token(row, "hh_min", hh, sizeof(hh));
				extract_kv_token(row, "l3", l3, sizeof(l3));
				extract_kv_token(row, "l4", l4, sizeof(l4));
				extract_kv_token(row, "reserve", rs, sizeof(rs));
				char *cend = NULL;
				long ci = strtol(cid, &cend, 10);
				const char *cn = (cend && cend != cid && *cend == '\0' && ci >= 0 && ci < 5) ? cnames[ci] : cid;
				fprintf(out, "  %s%-6s%s %8s %8s %9s %9s %9s\n", WHT, cn, RST, fl, hh, l3, l4, rs);
			}
			if (!nl) break;
			cur = nl + 1;
		}

		/* Network, allowlist, reflection ports, L3 scale */
		char prot[32] = "-", gw[32] = "-", onet[32] = "-", omask[32] = "-", inet[32] = "-", imask[32] = "-";
		char l3n[16] = "-", l3s[16] = "-", l3a[16] = "-";
		extract_kv_token(work, "protected", prot, sizeof(prot));
		extract_kv_token(work, "gateway", gw, sizeof(gw));
		extract_kv_token(work, "outside-net", onet, sizeof(onet));
		extract_kv_token(work, "outside-mask", omask, sizeof(omask));
		extract_kv_token(work, "inside-net", inet, sizeof(inet));
		extract_kv_token(work, "inside-mask", imask, sizeof(imask));
		extract_kv_token(work, "l3_normal", l3n, sizeof(l3n));
		extract_kv_token(work, "l3_suspect", l3s, sizeof(l3s));
		extract_kv_token(work, "l3_attack", l3a, sizeof(l3a));

		fprintf(out, "\n  %sNetwork%s     protected=%s  gateway=%s  out=%s/%s  in=%s/%s\n",
		        DIM, RST, prot, gw, onet, omask, inet, imask);

		/* Non-zero allow entries */
		fprintf(out, "  %sAllowlist%s   ", DIM, RST);
		int any_allow = 0;
		for (unsigned i = 0; i < 4; i++) {
			char k[24], v[64];
			snprintf(k, sizeof(k), "allow_%u", i);
			if (extract_kv_token(work, k, v, sizeof(v)) && strcmp(v, "0.0.0.0,0.0.0.0") != 0) {
				char *cm = strchr(v, ',');
				if (cm) fprintf(out, "%s%.*s, %s", any_allow ? "  |  " : "", (int)(cm - v), v, cm + 1);
				else fprintf(out, "%s%s", any_allow ? "  |  " : "", v);
				any_allow = 1;
			}
		}
		if (!any_allow) fprintf(out, "%snone%s", DIM, RST);
		fputc('\n', out);

		/* Non-zero reflection ports */
		fprintf(out, "  %sRefl Ports%s  ", DIM, RST);
		int any_refl = 0;
		for (unsigned i = 0; i < 8; i++) {
			char k[24], v[32];
			snprintf(k, sizeof(k), "refl_%u", i);
			if (extract_kv_token(work, k, v, sizeof(v)) && strcmp(v, "0") != 0) {
				fprintf(out, "%s%s", any_refl ? ", " : "", v);
				any_refl = 1;
			}
		}
		if (!any_refl) fprintf(out, "%snone%s", DIM, RST);
		fputc('\n', out);

		fprintf(out, "  %sL3 Scale%s    normal=%s  suspect=%s  attack=%s\n", DIM, RST, l3n, l3s, l3a);
		return 1;
	}

	/* 6. inspect ddos status: clean aligned key-value list */
	if (strstr(work, "ml_ready=") && strstr(work, "micro_blocked_cnt=")) {
		char s_det[24] = "-", s_eng[24] = "-", s_ml[8] = "0", s_po[16] = "0", s_pt[16] = "0";
		char s_mp[16] = "0", s_mb[16] = "0", s_ov[8] = "0";
		extract_kv_token(work, "v5_mode", s_det, sizeof(s_det));
		extract_kv_token(work, "macro_engine", s_eng, sizeof(s_eng));
		extract_kv_token(work, "ml_ready", s_ml, sizeof(s_ml));
		extract_kv_token(work, "pop_ready_obs", s_po, sizeof(s_po));
		extract_kv_token(work, "pop_total_ref", s_pt, sizeof(s_pt));
		extract_kv_token(work, "micro_probation_cnt", s_mp, sizeof(s_mp));
		extract_kv_token(work, "micro_blocked_cnt", s_mb, sizeof(s_mb));
		extract_kv_token(work, "override_triggered", s_ov, sizeof(s_ov));

		fprintf(out, "  %sDetection%s   %s%s%s  %sengine=%s%s\n", DIM, RST, WHT, s_det, RST, DIM, s_eng, RST);
		fprintf(out, "  %sML State%s    %s%s%s  %spop=%s/%s  override=%s%s\n",
		        DIM, RST, !strcmp(s_ml, "1") ? GRN : AMB, !strcmp(s_ml, "1") ? "ready" : "warmup", RST,
		        DIM, s_po, s_pt, s_ov, RST);
		fprintf(out, "  %sMicro LODA%s  probation=%s%s%s  blocked=%s%s%s\n", DIM, RST, AMB, s_mp, RST, RED, s_mb, RST);
		return 1;
	}

	/* 7. inspect ddos mode: clean borderless aligned table */
	if (strstr(work, "class=") && strstr(work, "baseline_pps=")) {
		fprintf(out, "  %s%-8s %-9s %12s  %-6s%s\n", DIM, "CLASS", "STATE", "BASELINE PPS", "STABLE", RST);
		const char *cur = work;
		while (*cur) {
			const char *nl = strchr(cur, '\n');
			size_t rlen = nl ? (size_t)(nl - cur) : strlen(cur);
			char row[256];
			if (rlen >= sizeof(row)) rlen = sizeof(row) - 1;
			memcpy(row, cur, rlen);
			row[rlen] = '\0';
			if (strstr(row, "class=") && strstr(row, "baseline_pps=")) {
				char cls[16] = "-", md[16] = "-", bp[24] = "0", stb[8] = "0";
				extract_kv_token(row, "class", cls, sizeof(cls));
				extract_kv_token(row, "mode", md, sizeof(md));
				extract_kv_token(row, "baseline_pps", bp, sizeof(bp));
				extract_kv_token(row, "stable", stb, sizeof(stb));
				const char *mc = GRN;
				if (!strcasecmp(md, "ATTACK")) mc = RED;
				else if (!strcasecmp(md, "SUSPECT")) mc = AMB;
				fprintf(out, "  %s%-8s%s %s%-9s%s %12s  %-6s\n",
				        WHT, cls, RST, mc, md, RST, bp, !strcmp(stb, "1") ? "yes" : "no");
			}
			if (!nl) break;
			cur = nl + 1;
		}
		return 1;
	}

	/* 8. inspect services [running|candidate] */
	if (!strncmp(work, "OK ", 3) && strstr(work, "ip=") && strstr(work, "port=") && strstr(work, "proto=") && strstr(work, "role=")) {
		fprintf(out, "  %s%-16s %6s  %-6s  %-8s%s\n", DIM, "IP", "PORT", "PROTO", "ROLE", RST);
		const char *p = work + 3;
		while ((p = strstr(p, "ip=")) != NULL) {
			if (p > work + 3 && p[-1] != ' ' && p[-1] != '\t' && p[-1] != '\n') {
				p += 3;
				continue;
			}
			char ip[32] = "-", port[16] = "-", proto[16] = "-", role[16] = "-";
			extract_kv_token(p, "ip", ip, sizeof(ip));
			extract_kv_token(p, "port", port, sizeof(port));
			extract_kv_token(p, "proto", proto, sizeof(proto));
			extract_kv_token(p, "role", role, sizeof(role));
			fprintf(out, "  %s%-16s%s %6s  %-6s  %-8s\n", WHT, ip, RST, port, proto, role);
			p += 3;
		}
		return 1;
	}

	/* 9. inspect identity & inspect tcp-observer */
	if (strstr(work, "instance_id=") && strstr(work, "boot_id=")) {
		char inst[64] = "-", boot[64] = "-", dc[16] = "0";
		extract_kv_token(work, "instance_id", inst, sizeof(inst));
		extract_kv_token(work, "boot_id", boot, sizeof(boot));
		extract_kv_token(work, "direction_counters", dc, sizeof(dc));
		fprintf(out, "  %sInstance ID%s %s%s%s\n", DIM, RST, WHT, inst, RST);
		fprintf(out, "  %sBoot ID%s     %s\n", DIM, RST, boot);
		fprintf(out, "  %sDir Counter%s %s\n", DIM, RST, !strcmp(dc, "1") ? "enabled" : "disabled");
		return 1;
	}
	if (!strncmp(work, "OK active=", 10)) {
		char act[16] = "-", cnt[32] = "";
		extract_kv_token(work, "active", act, sizeof(act));
		(void)extract_kv_token(work, "sk_established_cnt", cnt, sizeof(cnt));
		if (cnt[0])
			fprintf(out, "  %sTCP Observer%s %s%s%s  %sestablished=%s%s\n",
			        DIM, RST, !strcmp(act, "yes") ? GRN : DIM, act, RST, DIM, cnt, RST);
		else
			fprintf(out, "  %sTCP Observer%s %s%s%s\n",
			        DIM, RST, !strcmp(act, "yes") ? GRN : DIM, act, RST);
		return 1;
	}

	/* 9b. inspect interfaces: clean borderless table */
	if (strstr(work, "name=") && strstr(work, "ifindex=") && strstr(work, "driver=")) {
		fprintf(out, "  %s%-12s %3s  %-7s %5s  %-18s  %5s  %s%s\n",
		        DIM, "NAME", "IDX", "STATE", "MTU", "IPV4", "XDP", "ROLE", RST);
		const char *cur = work;
		while (*cur) {
			const char *nl = strchr(cur, '\n');
			size_t rlen = nl ? (size_t)(nl - cur) : strlen(cur);
			char row[512];
			if (rlen >= sizeof(row)) rlen = sizeof(row) - 1;
			memcpy(row, cur, rlen);
			row[rlen] = '\0';
			if (strstr(row, "name=") && strstr(row, "ifindex=")) {
				char nm[32] = "-", idx[8] = "-", st[16] = "-", mtu[12] = "-", ip4[32] = "-", xid[12] = "0", role[32] = "-";
				extract_kv_token(row, "name", nm, sizeof(nm));
				extract_kv_token(row, "ifindex", idx, sizeof(idx));
				extract_kv_token(row, "state", st, sizeof(st));
				extract_kv_token(row, "mtu", mtu, sizeof(mtu));
				extract_kv_token(row, "ipv4", ip4, sizeof(ip4));
				extract_kv_token(row, "xdp_prog_id", xid, sizeof(xid));
				extract_kv_token(row, "role", role, sizeof(role));
				const char *sc = !strcasecmp(st, "up") ? GRN : DIM;
				const char *xc = strcmp(xid, "0") ? CYN : DIM;
				fprintf(out, "  %s%-12s%s %3s  %s%-7s%s %5s  %-18s  %s%5s%s  %s\n",
				        WHT, nm, RST, idx, sc, st, RST, mtu, ip4, xc, xid, RST, role);
			}
			if (!nl) break;
			cur = nl + 1;
		}
		return 1;
	}

	/* 9c. inspect revisions: clean table of latest 15 revisions with human-readable time */
	if (!strncmp(work, "OK revisions=", 13)) {
		const char *p = work + 13;
		while (*p == ' ' || *p == '\n') p++;
		if (!*p) {
			fprintf(out, "  %s(no revisions saved)%s\n", DIM, RST);
			return 1;
		}
		fprintf(out, "  %s%-6s  %-9s  %-19s%s\n", DIM, "REV", "MODE", "SAVED", RST);
		int shown = 0, total = 0;
		while (*p && *p != '\n') {
			const char *cm = strchr(p, ',');
			const char *nl = strchr(p, '\n');
			const char *end = cm ? cm : (nl ? nl : p + strlen(p));
			char tok[64];
			size_t tlen = (size_t)(end - p);
			if (tlen >= sizeof(tok)) tlen = sizeof(tok) - 1;
			memcpy(tok, p, tlen);
			tok[tlen] = '\0';
			total++;
			if (shown < 15) {
				char *c1 = strchr(tok, ':');
				char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
				if (c1 && c2) {
					*c1 = '\0'; *c2 = '\0';
					time_t mt = (time_t)strtoull(c1 + 1, NULL, 10);
					struct tm tmb;
					char tstr[32] = "-";
					if (localtime_r(&mt, &tmb))
						strftime(tstr, sizeof(tstr), "%Y-%m-%d %H:%M:%S", &tmb);
					const char *mc = !strcmp(c2 + 1, "enforce") ? GRN : AMB;
					fprintf(out, "  %s#%-5s%s  %s%-9s%s  %s\n", WHT, tok, RST, mc, c2 + 1, RST, tstr);
					shown++;
				}
			}
			if (!cm) break;
			p = cm + 1;
		}
		if (total > shown)
			fprintf(out, "  %s... and %d older revisions (use --json for full list)%s\n", DIM, total - shown, RST);
		return 1;
	}

	/* 9d. inspect acl stats */
	if (!strncmp(work, "OK slot=", 8) && strstr(work, "rules=") && strstr(work, "counter_epoch=")) {
		char sl[16] = "0", rl[16] = "0", tot[16] = "0", off[16] = "0", lim[16] = "0", ep[16] = "0";
		extract_kv_token(work, "slot", sl, sizeof(sl));
		extract_kv_token(work, "rules", rl, sizeof(rl));
		extract_kv_token(work, "total", tot, sizeof(tot));
		extract_kv_token(work, "offset", off, sizeof(off));
		extract_kv_token(work, "limit", lim, sizeof(lim));
		extract_kv_token(work, "counter_epoch", ep, sizeof(ep));
		fprintf(out, "  %sACL Stats%s   slot=%s  rules=%s/%s  offset=%s  limit=%s  epoch=%s\n",
		        DIM, RST, sl, rl, tot, off, lim, ep);
		return 1;
	}

	/* 9e. inspect blocks count (OK <number>) */
	if (!strncmp(work, "OK ", 3) && isdigit((unsigned char)work[3])) {
		const char *p = work + 3;
		while (isdigit((unsigned char)*p)) p++;
		if (*p == '\n' || *p == '\0') {
			fprintf(out, "  %sActive blocks%s  %s%.*s%s\n", DIM, RST, WHT, (int)(p - (work + 3)), work + 3, RST);
			return 1;
		}
	}

	/* 9f. Clean strip of leading "OK\n" for multi-line list replies (inspect ddos sources, inspect blocks) */
	if (!strncmp(work, "OK\n", 3)) {
		const char *body = work + 3;
		if (!*body) {
			fprintf(out, "  %s(none)%s\n", DIM, RST);
			return 1;
		}
		const char *cur = body;
		while (*cur) {
			const char *nl = strchr(cur, '\n');
			size_t rlen = nl ? (size_t)(nl - cur) : strlen(cur);
			if (rlen > 0) {
				if ((rlen == 6 && !strncmp(cur, "(none)", 6)) ||
				    (rlen == 11 && !strncmp(cur, "(truncated)", 11)))
					fprintf(out, "  %s%.*s%s\n", DIM, (int)rlen, cur, RST);
				else
					fprintf(out, "  %.*s\n", (int)rlen, cur);
			}
			if (!nl) break;
			cur = nl + 1;
		}
		return 1;
	}

	/* 10. Generic clean indented text for ALL remaining OK {...} / OK [...] JSON replies
	 * (inspect kernel, inspect storage, inspect diff, inspect acl policy/stats/analyze/logs) */
	if (!strncmp(work, "OK ", 3) && (work[3] == '{' || work[3] == '[')) {
		emit_json_as_clean_text(out, work + 3);
		return 1;
	}

	return 0;
}

static int emit_daemon_response_stream(FILE *out, const struct cli_opts *opts, const char *resp, size_t len, int exit_rc)
{
	const char *work = resp;
	char *redacted_buf = NULL;
	if (opts->redact) {
		size_t rlen = 0;
		redacted_buf = redact_config_text_alloc(resp, len, &rlen);
		if (!redacted_buf) {
			fprintf(stderr, "failed to redact sensitive daemon response; output suppressed\n");
			return -1;
		}
		work = redacted_buf;
		len = rlen;
	}

	if (opts->format == FMT_TEXT) {
		if (opts->use_color && out == stdout) {
			/* Sanitize daemon response before pretty TTY formatting to block ANSI/C0/C1 injection. */
			char *san = malloc(len * 4 + 1);
			if (san) {
				size_t si = 0;
				for (size_t k = 0; k < len; k++) {
					unsigned char ch = (unsigned char)work[k];
					if (ch == '\n' || ch == '\t' || (ch >= 0x20 && ch <= 0x7E))
						san[si++] = (char)ch;
					else
						si += (size_t)snprintf(san + si, 5, "\\x%02x", ch);
				}
				san[si] = '\0';
				int emitted = try_emit_pretty_tty(out, san);
				free(san);
				if (emitted) {
					free(redacted_buf);
					return 0;
				}
			}
		}
		write_sanitized_text(out, work, len);
		free(redacted_buf);
		return 0;
	}

	/* Error response in JSON / JSONL mode */
	if (!strncmp(work, "ERR", 3)) {
		const char *msg = work + 3;
		while (*msg == ' ') msg++;
		size_t mlen = strlen(msg);
		while (mlen > 0 && (msg[mlen - 1] == '\n' || msg[mlen - 1] == '\r')) mlen--;
		fprintf(out, "{\"ok\":false,\"error\":");
		print_json_str(out, msg, mlen);
		fprintf(out, ",\"exit_code\":%d}\n", exit_rc);
		free(redacted_buf);
		return 0;
	}

	/* Raw JSON payload from daemon ("OK {...}" or "OK [...]") */
	if (!strncmp(work, "OK ", 3) && (work[3] == '{' || work[3] == '[')) {
		const char *j = work + 3;
		size_t jlen = strlen(j);
		while (jlen > 0 && (j[jlen - 1] == '\n' || j[jlen - 1] == '\r')) jlen--;
		if (opts->format == FMT_JSONL) {
			if (!emit_json_array_as_jsonl(out, j, "logs") &&
			    !emit_json_array_as_jsonl(out, j, "revisions")) {
				fwrite(j, 1, jlen, out);
				fputc('\n', out);
			}
		} else {
			fwrite(j, 1, jlen, out);
			fputc('\n', out);
		}
		free(redacted_buf);
		return 0;
	}

	/* Plain "OK ..." or multi-line "OK\nrow1\nrow2\n" */
	const char *body = !strncmp(work, "OK", 2) ? work + 2 : work;
	if (*body == ' ') body++;
	const char *nl = strchr(body, '\n');
	if (!nl || nl[1] == '\0') {
		size_t blen = nl ? (size_t)(nl - body) : strlen(body);
		while (blen > 0 && body[blen - 1] == '\r') blen--;
		print_kv_line_as_json(out, body, blen, 1, opts->redact);
		fputc('\n', out);
		free(redacted_buf);
		return 0;
	}

	/* Multi-line response */
	size_t hdr_len = (size_t)(nl - body);
	if (opts->format == FMT_JSONL) {
		if (hdr_len > 0) {
			print_kv_line_as_json(out, body, hdr_len, 1, opts->redact);
			fputc('\n', out);
		}
		const char *cur = nl + 1;
		while (*cur) {
			const char *next_nl = strchr(cur, '\n');
			size_t rlen = next_nl ? (size_t)(next_nl - cur) : strlen(cur);
			if (rlen > 0 && !(rlen == 6 && !strncmp(cur, "(none)", 6))) {
				print_kv_line_as_json(out, cur, rlen, 0, opts->redact);
				fputc('\n', out);
			}
			if (!next_nl) break;
			cur = next_nl + 1;
		}
	} else {
		fputs("{\"ok\":true", out);
		if (hdr_len > 0) {
			fputs(",\"meta\":", out);
			print_kv_line_as_json(out, body, hdr_len, 0, opts->redact);
		}
		fputs(",\"items\":[", out);
		const char *cur = nl + 1;
		int first_item = 1;
		while (*cur) {
			const char *next_nl = strchr(cur, '\n');
			size_t rlen = next_nl ? (size_t)(next_nl - cur) : strlen(cur);
			if (rlen > 0 && !(rlen == 6 && !strncmp(cur, "(none)", 6))) {
				if (!first_item) fputc(',', out);
				first_item = 0;
				print_kv_line_as_json(out, cur, rlen, 0, opts->redact);
			}
			if (!next_nl) break;
			cur = next_nl + 1;
		}
		fputs("]}\n", out);
	}
	free(redacted_buf);
	return 0;
}

/* ---- Deterministic Exit Code Classifier (0..5) ---- */

static int contains_ci(const char *hay, const char *needle)
{
	if (!hay || !needle) return 0;
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p; p++) {
		if (strncasecmp(p, needle, nlen) == 0) return 1;
	}
	return 0;
}

static int classify_daemon_reply(const char *wire_cmd, const char *resp)
{
	if (!resp || !resp[0])
		return LAPIS_EXIT_DAEMON_ERR;
	if (!strncmp(resp, "OK", 2) && (resp[2] == ' ' || resp[2] == '\n' || resp[2] == '\0'))
		return LAPIS_EXIT_OK;
	/* GET acl-analyze returns a raw newline-terminated JSON object without an OK prefix. */
	if (wire_cmd && !strncmp(wire_cmd, "GET acl-analyze", 15) && resp[0] == '{') {
		size_t rlen = strlen(resp);
		if (rlen >= 3 && resp[rlen - 2] == '}' && resp[rlen - 1] == '\n')
			return LAPIS_EXIT_OK;
		return LAPIS_EXIT_DAEMON_ERR;
	}
	if (strncmp(resp, "ERR", 3) != 0)
		return LAPIS_EXIT_DAEMON_ERR;

	/* Exit 5: permission denied / SO_PEERCRED / auth tier */
	if (contains_ci(resp, "root privileges required") ||
	    contains_ci(resp, "admin privileges required") ||
	    contains_ci(resp, "operator privileges required") ||
	    contains_ci(resp, "insufficient privilege") ||
	    contains_ci(resp, "permission denied") ||
	    contains_ci(resp, "denied") ||
	    contains_ci(resp, "unauthorized") ||
	    contains_ci(resp, "authorized out-of-band console") ||
	    contains_ci(resp, "configure the TCP confirmation probe"))
		return LAPIS_EXIT_PERM_DENIED;

	/* Exit 3: tx conflict / validate fail / lock busy / cross-field & ref integrity */
	if ((wire_cmd && (!strcmp(wire_cmd, "VALIDATE") || !strncmp(wire_cmd, "VALIDATE ", 9))) ||
	    contains_ci(resp, "locked") ||
	    contains_ci(resp, "not locked") ||
	    contains_ci(resp, "uncommitted changes") ||
	    contains_ci(resp, "draft changed") ||
	    contains_ci(resp, "draft or history changed") ||
	    contains_ci(resp, "draft or trial changed") ||
	    contains_ci(resp, "candidate_changed") ||
	    contains_ci(resp, "confirm or rollback") ||
	    contains_ci(resp, "confirm or roll back") ||
	    contains_ci(resp, "pending commit") ||
	    contains_ci(resp, "commit preparation pending") ||
	    contains_ci(resp, "persistence pending") ||
	    contains_ci(resp, "no pending confirmed commit") ||
	    contains_ci(resp, "no commit preparation pending") ||
	    contains_ci(resp, "persist-id") ||
	    contains_ci(resp, "rollback recovery already") ||
	    contains_ci(resp, "commit already confirmed") ||
	    contains_ci(resp, "E_REF_IN_USE") ||
	    contains_ci(resp, "RFC 9899") ||
	    contains_ci(resp, "E_ACL_") ||
	    contains_ci(resp, "anti-lockout"))
		return LAPIS_EXIT_TX_CONFLICT;

	return LAPIS_EXIT_DAEMON_ERR;
}

/* ---- Socket Transport ---- */

static int create_sealed_memfd_from_file(const char *path, int *fd_out)
{
	int src = open(path, O_RDONLY | O_CLOEXEC);
	if (src < 0) return -1;
	struct stat st;
	if (fstat(src, &st) != 0 || !S_ISREG(st.st_mode)) {
		int saved = errno;
		close(src);
		errno = saved ? saved : EINVAL;
		return -1;
	}
	if (st.st_size <= 0 || (size_t)st.st_size > LAPIS_CTL_MAX_BULK_BYTES) {
		close(src);
		errno = EFBIG;
		return -1;
	}
	int mfd = memfd_create("lapis-bulk", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (mfd < 0) { close(src); return -1; }
	char buf[16384];
	size_t total_written = 0;
	ssize_t r;
	for (;;) {
		r = read(src, buf, sizeof(buf));
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		if ((size_t)r > LAPIS_CTL_MAX_BULK_BYTES - total_written) {
			close(src);
			close(mfd);
			errno = EFBIG;
			return -1;
		}
		ssize_t off = 0;
		while (off < r) {
			ssize_t w = write(mfd, buf + off, (size_t)(r - off));
			if (w < 0 && errno == EINTR) continue;
			if (w <= 0) { close(src); close(mfd); return -1; }
			off += w;
		}
		total_written += (size_t)r;
	}
	close(src);
	if (r < 0 || total_written == 0 || lseek(mfd, 0, SEEK_SET) != 0) {
		close(mfd);
		return -1;
	}
	if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0) {
		close(mfd);
		return -1;
	}
	*fd_out = mfd;
	return 0;
}

static int send_all_with_fd(int fd, const void *buf, size_t len, int bulk_fd,
                            int check_interrupt, int *err_out)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t sent_total = 0;
	int fd_sent = (bulk_fd < 0);
	while (sent_total < len) {
		ssize_t n;
		if (!fd_sent) {
			struct iovec iov = { .iov_base = (void *)(p + sent_total), .iov_len = len - sent_total };
			union {
				char buf[CMSG_SPACE(sizeof(int))];
				struct cmsghdr align;
			} cmsg_u;
			memset(&cmsg_u, 0, sizeof(cmsg_u));
			struct msghdr msg = {
				.msg_iov = &iov,
				.msg_iovlen = 1,
				.msg_control = cmsg_u.buf,
				.msg_controllen = sizeof(cmsg_u.buf),
			};
			struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
			cm->cmsg_level = SOL_SOCKET;
			cm->cmsg_type = SCM_RIGHTS;
			cm->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(cm), &bulk_fd, sizeof(int));
			n = sendmsg(fd, &msg, MSG_NOSIGNAL);
			if (n > 0) fd_sent = 1;
		} else {
			n = send(fd, p + sent_total, len - sent_total, MSG_NOSIGNAL);
		}
		if (n < 0) {
			int err = errno;
			if (err == EINTR) {
				if (check_interrupt && g_interrupted) {
					if (err_out) *err_out = EINTR;
					return -1;
				}
				continue;
			}
			if (err_out) *err_out = err;
			return -1;
		}
		if (n == 0) {
			if (err_out) *err_out = EPIPE;
			return -1;
		}
		sent_total += (size_t)n;
	}
	return 0;
}

static int send_wire_command_ex(const struct cli_opts *opts, const char *wire_cmd,
                                int mutating, int sensitive, int bulk_fd,
                                char **resp_out, size_t *resp_len_out);

static int send_wire_command(const struct cli_opts *opts, const char *wire_cmd,
                             int mutating, int sensitive,
                             char **resp_out, size_t *resp_len_out)
{
	return send_wire_command_ex(opts, wire_cmd, mutating, sensitive, -1, resp_out, resp_len_out);
}

static int send_wire_command_ex(const struct cli_opts *opts, const char *wire_cmd,
                                int mutating, int sensitive, int bulk_fd,
                                char **resp_out, size_t *resp_len_out)
{
	if (resp_out) *resp_out = NULL;
	if (resp_len_out) *resp_len_out = 0;

	size_t cmd_len = strlen(wire_cmd);
	if (check_no_smuggling(wire_cmd, cmd_len)) {
		fprintf(stderr, "wire command contains forbidden newline/control byte\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	size_t actor_prefix_len = opts->actor[0] ? strlen(opts->actor) + sizeof("@actor= ") - 1 : 0;
	if (cmd_len + actor_prefix_len + 2 > LAPIS_CTL_MAX_LINE) {
		fprintf(stderr, "command too long (%zu > %d)\n", cmd_len + actor_prefix_len + 1, LAPIS_CTL_MAX_LINE);
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	if (opts->trace_wire || opts->dry_run) {
		const char *shown = (opts->redact && sensitive) ? "[REDACTED_SENSITIVE_WIRE]" : wire_cmd;
		if (opts->trace_wire)
			fprintf(stderr, "> %s\n", shown);
		if (opts->dry_run) {
			if (opts->format == FMT_JSON || opts->format == FMT_JSONL) {
				fputs("{\"ok\":true,\"dry_run\":true,\"wire\":", stdout);
				print_json_str(stdout, shown, strlen(shown));
				fputs("}\n", stdout);
			} else {
				printf("DRY-RUN %s\n", shown);
			}
			return LAPIS_EXIT_OK;
		}
	}

	char frame[LAPIS_CTL_MAX_LINE];
	if (actor_prefix_len)
		snprintf(frame, sizeof(frame), "@actor=%s ", opts->actor);
	memcpy(frame + actor_prefix_len, wire_cmd, cmd_len);
	size_t frame_len = actor_prefix_len + cmd_len + 1;
	frame[frame_len - 1] = '\n';
	frame[frame_len] = '\0';

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		int err = errno;
		fprintf(stderr, "socket: %s\n", strerror(err));
		return LAPIS_EXIT_DAEMON_ERR;
	}

	struct timeval tv = {
		.tv_sec = opts->timeout_ms / 1000,
		.tv_usec = (opts->timeout_ms % 1000) * 1000,
	};
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(opts->sock_path) >= sizeof(addr.sun_path)) {
		fprintf(stderr, "socket path too long: %s\n", opts->sock_path);
		close(fd);
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	strcpy(addr.sun_path, opts->sock_path);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
		int err = errno;
		fprintf(stderr, "connect(%s): %s\n", opts->sock_path, strerror(err));
		close(fd);
		if (err == EACCES || err == EPERM) return LAPIS_EXIT_PERM_DENIED;
		return LAPIS_EXIT_CONNECT_TIMEOUT;
	}

	struct sigaction old_act, new_act;
	int sig_installed = 0;
	if (mutating) {
		memset(&new_act, 0, sizeof(new_act));
		new_act.sa_handler = sigint_mutation_handler;
		sigemptyset(&new_act.sa_mask);
		if (sigaction(SIGINT, &new_act, &old_act) == 0)
			sig_installed = 1;
		g_interrupted = 0;
		g_mutating_inflight = 1;
	}

	int send_err = 0;
	if (send_all_with_fd(fd, frame, frame_len, bulk_fd, mutating, &send_err) != 0) {
		g_mutating_inflight = 0;
		if (sig_installed) sigaction(SIGINT, &old_act, NULL);
		fprintf(stderr, "send: %s\n", strerror(send_err));
		close(fd);
		return (send_err == EAGAIN || send_err == EWOULDBLOCK || send_err == ETIMEDOUT)
			? LAPIS_EXIT_CONNECT_TIMEOUT : LAPIS_EXIT_DAEMON_ERR;
	}
	if (shutdown(fd, SHUT_WR)) {
		int err = errno;
		g_mutating_inflight = 0;
		if (sig_installed) sigaction(SIGINT, &old_act, NULL);
		fprintf(stderr, "shutdown: %s\n", strerror(err));
		close(fd);
		return LAPIS_EXIT_DAEMON_ERR;
	}

	size_t resp_cap = LAPIS_CTL_MAX_RESPONSE;
	char *buf = malloc(resp_cap);
	if (!buf) {
		g_mutating_inflight = 0;
		if (sig_installed) sigaction(SIGINT, &old_act, NULL);
		close(fd);
		fprintf(stderr, "out of memory allocating response buffer\n");
		return LAPIS_EXIT_DAEMON_ERR;
	}
	buf[0] = '\0';

	size_t received = 0;
	for (;;) {
		if (received >= resp_cap - 1) {
			if (resp_cap - 1 >= LAPIS_CTL_MAX_BULK_BYTES) {
				char extra = 0;
				ssize_t probe = recv(fd, &extra, 1, 0);
				if (probe == 0) break;
				if (probe < 0 && errno == EINTR) {
					if (g_interrupted) {
						g_mutating_inflight = 0;
						if (sig_installed) sigaction(SIGINT, &old_act, NULL);
						close(fd);
						free(buf);
						return LAPIS_EXIT_DAEMON_ERR;
					}
					continue;
				}
				g_mutating_inflight = 0;
				if (sig_installed) sigaction(SIGINT, &old_act, NULL);
				close(fd);
				free(buf);
				fprintf(stderr, "daemon response truncated: exceeded maximum protocol size (%u bytes)\n",
				        (unsigned)LAPIS_CTL_MAX_BULK_BYTES);
				return LAPIS_EXIT_DAEMON_ERR;
			}
			size_t new_cap = resp_cap * 2;
			if (new_cap > (size_t)LAPIS_CTL_MAX_BULK_BYTES + 1)
				new_cap = (size_t)LAPIS_CTL_MAX_BULK_BYTES + 1;
			char *nb = realloc(buf, new_cap);
			if (!nb) {
				g_mutating_inflight = 0;
				if (sig_installed) sigaction(SIGINT, &old_act, NULL);
				close(fd);
				free(buf);
				fprintf(stderr, "out of memory growing response buffer\n");
				return LAPIS_EXIT_DAEMON_ERR;
			}
			buf = nb;
			resp_cap = new_cap;
		}
		ssize_t n = recv(fd, buf + received, resp_cap - 1 - received, 0);
		if (n == 0) break;
		if (n < 0) {
			int err = errno;
			if (err == EINTR) {
				if (g_interrupted) {
					g_mutating_inflight = 0;
					if (sig_installed) sigaction(SIGINT, &old_act, NULL);
					close(fd);
					free(buf);
					return LAPIS_EXIT_DAEMON_ERR;
				}
				continue;
			}
			g_mutating_inflight = 0;
			if (sig_installed) sigaction(SIGINT, &old_act, NULL);
			close(fd);
			free(buf);
			if (err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT) {
				fprintf(stderr, "timeout waiting for daemon response\n");
				return LAPIS_EXIT_CONNECT_TIMEOUT;
			}
			fprintf(stderr, "recv: %s\n", strerror(err));
			return LAPIS_EXIT_DAEMON_ERR;
		}
		received += (size_t)n;
	}
	g_mutating_inflight = 0;
	if (sig_installed) sigaction(SIGINT, &old_act, NULL);
	close(fd);

	if (!received) {
		free(buf);
		fprintf(stderr, "daemon closed the connection without a response\n");
		return LAPIS_EXIT_DAEMON_ERR;
	}
	if (buf[received - 1] != '\n') {
		free(buf);
		fprintf(stderr, "daemon response truncated (missing trailing newline)\n");
		return LAPIS_EXIT_DAEMON_ERR;
	}
	buf[received] = '\0';
	int rc = classify_daemon_reply(wire_cmd, buf);
	if (opts->trace_wire)
		fprintf(stderr, "< %zu bytes\n", received);
	if (resp_out) {
		*resp_out = buf;
	} else {
		free(buf);
	}
	if (resp_len_out) *resp_len_out = received;
	return rc;
}

/* ---- Help & Registry JSON Rendering ---- */

static void print_global_help(FILE *out)
{
	fprintf(out,
		"Usage: lapisctl [OPTIONS] <group> <verb> [args...] [-- ...]\n"
		"       lapisctl [OPTIONS] <LEGACY_VERB> [args...]\n\n"
		"Options:\n"
		"  --socket PATH          Daemon Unix socket (default: %s)\n"
		"  --instance NAME        Use /run/lapis/<NAME>.sock (or LAPIS_INSTANCE env)\n"
		"  --actor NAME           Include an actor label in daemon audit records\n"
		"  --timeout MS           Receive/send timeout in ms, 1..60000 (default: 5000)\n"
		"  --json                 JSON output (alias for --format json)\n"
		"  --format text|json|jsonl  Select output format\n"
		"  --dry-run              Validate and print wire command without connecting\n"
		"  --completion SHELL     Generate completion for bash or zsh\n"
		"  --trace-wire           Trace wire commands/byte counts to stderr\n"
		"  --redact               Redact sensitive management fields/args\n"
		"  --canonical            Emit RFC 8785 JCS canonical JSON + RFC 5952 + config_sha256\n"
		"  --help, -h             Show help (global, group, or verb)\n"
		"  --help-json            Emit machine-readable JSON command registry\n"
		"  --                     End of options\n\n"
		"Groups:\n"
		"  inspect   Show live state, counters, and config\n"
		"  ddos      Configure staged DDoS and ML policy\n"
		"  acl       Configure ACL rules, sets, and schedules\n"
		"  net       Attach XDP interfaces and services\n"
		"  block     Manage live IP and port blocks\n"
		"  tx        Validate, commit, confirm, or roll back\n"
		"  help      Show group or command reference\n"
		"  shell     Start interactive LAPIS shell\n\n"
		"Exit codes: 0=OK, 1=daemon/runtime error, 2=CLI syntax/validation error,\n"
		"            3=tx conflict/validate fail/lock busy, 4=connect/timeout, 5=permission denied\n",
		LAPIS_CTL_DEFAULT_SOCKET);
}

static int subverb_in_list(const char *subverbs, const char *sub)
{
	if (!subverbs || !sub || !*sub) return 0;
	size_t slen = strlen(sub);
	const char *p = subverbs;
	while (*p) {
		const char *bar = strchr(p, '|');
		size_t tok_len = bar ? (size_t)(bar - p) : strlen(p);
		if (tok_len == slen && !memcmp(p, sub, slen))
			return 1;
		if (!bar) break;
		p = bar + 1;
	}
	return 0;
}

static int print_group_or_verb_help(FILE *out, const char *group, const char *verb, const char *subverb)
{
	if (!group || !*group) {
		print_global_help(out);
		return LAPIS_EXIT_OK;
	}
	if (!cli_registry_has_group(group)) {
		fprintf(stderr, "unknown command group '%s'\n", group);
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (verb && *verb) {
		const struct cli_cmd_spec *spec = cli_registry_find(group, verb);
		if (!spec) {
			fprintf(stderr, "unknown verb '%s' in group '%s'\n", verb, group);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (subverb && *subverb) {
			if (!spec->subverbs || !subverb_in_list(spec->subverbs, subverb)) {
				fprintf(stderr, "unknown subverb '%s' for '%s %s'\n", subverb, group, verb);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		fprintf(out, "%s\n  Summary:   %s\n  Lifecycle: %s\n  Auth tier: %s\n  Sensitive: %s\n  Wire op:   %s\n",
		        spec->usage, spec->summary,
		        cli_lifecycle_str(spec->lifecycle),
		        cli_auth_tier_str(spec->auth_tier),
		        spec->sensitive ? "true" : "false",
		        spec->wire_op);
		if (spec->subverbs)
			fprintf(out, "  Subverbs:  %s\n", spec->subverbs);
		if (subverb && *subverb)
			fprintf(out, "  Sub-action: %s\n", subverb);
		return LAPIS_EXIT_OK;
	}
	fprintf(out, "Group: %s\n", group);
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const struct cli_cmd_spec *s = &CLI_REGISTRY[i];
		if (strcmp(s->group, group)) continue;
		fprintf(out, "  %-18s [%s, %s%s]\n      %s\n",
		        s->verb,
		        cli_lifecycle_str(s->lifecycle),
		        cli_auth_tier_str(s->auth_tier),
		        s->sensitive ? ", sensitive" : "",
		        s->usage);
	}
	return LAPIS_EXIT_OK;
}

static void print_help_json(FILE *out)
{
	fputs("{\"schema_version\":\"1.0\",\"commands\":[", out);
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const struct cli_cmd_spec *s = &CLI_REGISTRY[i];
		if (i > 0) fputc(',', out);
		fputs("{\"group\":", out);
		print_json_str(out, s->group, strlen(s->group));
		fputs(",\"verb\":", out);
		print_json_str(out, s->verb, strlen(s->verb));
		fputs(",\"subverbs\":", out);
		if (s->subverbs) print_json_str(out, s->subverbs, strlen(s->subverbs));
		else fputs("null", out);
		fputs(",\"usage\":", out);
		print_json_str(out, s->usage, strlen(s->usage));
		fputs(",\"summary\":", out);
		print_json_str(out, s->summary, strlen(s->summary));
		fputs(",\"wire_op\":", out);
		print_json_str(out, s->wire_op, strlen(s->wire_op));
		fprintf(out, ",\"lifecycle\":\"%s\",\"auth_tier\":\"%s\",\"sensitive\":%s,\"mutating\":%s}",
		        cli_lifecycle_str(s->lifecycle),
		        cli_auth_tier_str(s->auth_tier),
		        s->sensitive ? "true" : "false",
		        s->mutating ? "true" : "false");
	}
	fputs("],\"exit_codes\":{\"0\":\"ok\",\"1\":\"daemon_error\",\"2\":\"syntax_error\","
	      "\"3\":\"tx_conflict\",\"4\":\"connect_timeout\",\"5\":\"permission_denied\"}}\n", out);
}

/* ---- Hierarchical Command Translation ---- */

struct translated_cmd {
	char wire[LAPIS_CTL_MAX_LINE];
	char bulk_path[PATH_MAX];
	int mutating;
	int sensitive;
	int is_batch;
	int has_batch_gen;
	uint64_t batch_gen;
	int is_shell;
	int is_help;
	int is_live_traffic;
	int is_live_latency;
	int live_interval_ms;
	int live_once;
	const char *help_group;
	const char *help_verb;
	const char *help_subverb;
	int is_net_topology;
	char topo_subverb[8];
	char topo_mode[16];
	char topo_out_if[32];
	char topo_in_if[32];
	char topo_xdp_mode[16];
	int topo_restart;
};

static int translate_inspect(int argc, char **argv, const struct cli_opts *opts,
                             struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl inspect <verb> [args...]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;

	if (!strcmp(verb, "status")) {
		if (a != argc) { fprintf(stderr, "inspect status takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "STATUS");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "kernel")) {
		if (a != argc) { fprintf(stderr, "inspect kernel takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET kernel json");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "running")) {
		if (a != argc) { fprintf(stderr, "inspect running takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET running");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "identity")) {
		if (a != argc) { fprintf(stderr, "inspect identity takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET identity");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "tcp-observer")) {
		if (a != argc) { fprintf(stderr, "inspect tcp-observer takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET tcp-observer");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "storage")) {
		if (a != argc) { fprintf(stderr, "inspect storage takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET storage json");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "confirm-probe")) {
		if (a != argc) { fprintf(stderr, "inspect confirm-probe takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "GET confirm-probe");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "config")) {
		const char *ds = "running";
		if (a < argc) ds = argv[a++];
		if (a != argc || (strcmp(ds, "running") && strcmp(ds, "candidate"))) {
			fprintf(stderr, "usage: inspect config [running|candidate]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		out->sensitive = 1;
		append_token(out->wire, sizeof(out->wire), &used,
		             !strcmp(ds, "candidate") ? "GET config" : "GET running-config");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "diff")) {
		const char *src = "running", *dst = "candidate";
		while (a < argc) {
			if (!strcmp(argv[a], "--source") && a + 1 < argc) {
				src = argv[a + 1]; a += 2;
			} else if (!strcmp(argv[a], "--target") && a + 1 < argc) {
				dst = argv[a + 1]; a += 2;
			} else {
				fprintf(stderr, "usage: inspect diff [--source running|candidate] [--target candidate|running]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (strcmp(src, "running") != 0 || strcmp(dst, "candidate") != 0) {
			fprintf(stderr, "inspect diff only supports --source running --target candidate in Phase 1\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "GET diff json");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "services")) {
		const char *ds = (a < argc) ? argv[a++] : "running";
		if (a != argc || (strcmp(ds, "running") && strcmp(ds, "candidate"))) {
			fprintf(stderr, "usage: inspect services [running|candidate]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used,
		             !strcmp(ds, "candidate") ? "GET candidate-services" : "GET services");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "interfaces")) {
		if (a != argc) { fprintf(stderr, "inspect interfaces takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used,
		             (opts->format == FMT_JSON || opts->format == FMT_JSONL)
		             ? "GET interfaces json" : "GET interfaces");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "traffic")) {
		if (a == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "GET traffic");
			return LAPIS_EXIT_OK;
		}
		if (a + 1 == argc && !strcmp(argv[a], "directional")) {
			append_token(out->wire, sizeof(out->wire), &used, "GET directional-traffic");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(argv[a], "detail")) {
			out->is_live_traffic = 1;
			out->live_interval_ms = 1000;
			out->live_once = 0;
			a++;
			while (a < argc) {
				if (!strcmp(argv[a], "--once")) {
					out->live_once = 1;
					a++;
				} else if (!strcmp(argv[a], "--interval") && a + 1 < argc) {
					char *endp = NULL;
					long ms = strtol(argv[a + 1], &endp, 10);
					if (!endp || *endp != '\0' || ms < 200 || ms > 10000) {
						fprintf(stderr, "--interval must be 200..10000 ms\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					out->live_interval_ms = (int)ms;
					a += 2;
				} else {
					fprintf(stderr, "usage: inspect traffic detail [--interval <ms>] [--once]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: inspect traffic [directional|detail [--interval <ms>] [--once]]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "latency")) {
		if (a == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "GET latency");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(argv[a], "detail")) {
			out->is_live_latency = 1;
			out->live_interval_ms = 1000;
			out->live_once = 0;
			a++;
			while (a < argc) {
				if (!strcmp(argv[a], "--once")) {
					out->live_once = 1;
					a++;
				} else if (!strcmp(argv[a], "--interval") && a + 1 < argc) {
					char *endp = NULL;
					long ms = strtol(argv[a + 1], &endp, 10);
					if (!endp || *endp != '\0' || ms < 200 || ms > 10000) {
						fprintf(stderr, "--interval must be 200..10000 ms\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					out->live_interval_ms = (int)ms;
					a += 2;
				} else {
					fprintf(stderr, "usage: inspect latency detail [--interval <ms>] [--once]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: inspect latency [detail [--interval <ms>] [--once]]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "ddos")) {
		if (a >= argc) {
			fprintf(stderr, "usage: inspect ddos <status|sources [cursor=<ip>] [limit=1..1024]|mode>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (!strcmp(argv[a], "status") && a + 1 == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "GET ddos-status");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(argv[a], "mode") && a + 1 == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "GET mode");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(argv[a], "sources")) {
			append_token(out->wire, sizeof(out->wire), &used, "GET ddos-sources");
			for (int i = a + 1; i < argc; i++) {
				if (!strncmp(argv[i], "cursor=", 7)) {
					const char *cv = argv[i] + 7;
					struct in_addr tmp_addr;
					if (strcmp(cv, "0") && strcmp(cv, "none") &&
					    inet_pton(AF_INET, cv, &tmp_addr) != 1) {
						fprintf(stderr, "invalid cursor in inspect ddos sources (expected IPv4, 0, or none)\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					if (append_token(out->wire, sizeof(out->wire), &used, argv[i]))
						return LAPIS_EXIT_SYNTAX_ERR;
				} else if (!strncmp(argv[i], "limit=", 6)) {
					uint64_t lim_v = 0;
					if (parse_u64_dec_str(argv[i] + 6, 1, 1024ULL, &lim_v)) {
						fprintf(stderr, "invalid limit in inspect ddos sources (expected 1..1024)\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					char norm[32];
					int sn = snprintf(norm, sizeof(norm), "limit=%llu", (unsigned long long)lim_v);
					if (sn < 0 || (size_t)sn >= sizeof(norm)) return LAPIS_EXIT_SYNTAX_ERR;
					if (append_token(out->wire, sizeof(out->wire), &used, norm))
						return LAPIS_EXIT_SYNTAX_ERR;
				} else {
					fprintf(stderr, "usage: inspect ddos sources [cursor=<ip>] [limit=1..1024]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: inspect ddos <status|sources [cursor=<ip>] [limit=1..1024]|mode>\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "blocks")) {
		if (a == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "GET blocked");
			return LAPIS_EXIT_OK;
		}
		if (a + 1 == argc && !strcmp(argv[a], "count")) {
			append_token(out->wire, sizeof(out->wire), &used, "GET blocked-count");
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: inspect blocks [count]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "revisions")) {
		if (a == argc || (a + 1 == argc && !strcmp(argv[a], "list"))) {
			append_token(out->wire, sizeof(out->wire), &used,
			             (opts->format == FMT_JSON || opts->format == FMT_JSONL)
			             ? "GET revisions json" : "REVISIONS");
			return LAPIS_EXIT_OK;
		}
		if (a + 2 <= argc && !strcmp(argv[a], "show")) {
			if (parse_u64_dec_str(argv[a + 1], 0, UINT64_MAX, NULL)) {
				fprintf(stderr, "invalid revision number '%s'\n", argv[a + 1]);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			if (a + 2 == argc) {
				append_token(out->wire, sizeof(out->wire), &used, "GET revision");
				return append_token(out->wire, sizeof(out->wire), &used, argv[a + 1])
					? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
			}
			if (a + 3 == argc && !strcmp(argv[a + 2], "services")) {
				append_token(out->wire, sizeof(out->wire), &used, "GET revision-services");
				return append_token(out->wire, sizeof(out->wire), &used, argv[a + 1])
					? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
			}
		}
		fprintf(stderr, "usage: inspect revisions [list | show <rev> [services]]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "acl")) {
		if (a >= argc) {
			fprintf(stderr, "usage: inspect acl <policy|stats|analyze|logs> [args...]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *sub = argv[a++];
		if (!strcmp(sub, "policy")) {
			const char *view = "running";
			const char *file_arg = NULL;
			for (int i = a; i < argc; i++) {
				if (!strcmp(argv[i], "running") || !strcmp(argv[i], "candidate") ||
				    !strcmp(argv[i], "effective")) {
					view = argv[i];
				} else if (!strcmp(argv[i], "--effective")) {
					view = "effective";
				} else if (!strncmp(argv[i], "file=", 5) && argv[i][5]) {
					file_arg = argv[i];
				} else {
					fprintf(stderr, "usage: inspect acl policy [running|candidate|effective|--effective] [file=PATH]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			if (!strcmp(view, "effective")) {
				if (file_arg) {
					fprintf(stderr, "file= is not supported with effective ACL view\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				append_token(out->wire, sizeof(out->wire), &used, "GET acl-policy effective json");
				return LAPIS_EXIT_OK;
			}
			append_token(out->wire, sizeof(out->wire), &used,
			             !strcmp(view, "candidate") ? "GET candidate-acl-policy" : "GET acl-policy");
			if (append_token(out->wire, sizeof(out->wire), &used, file_arg ? file_arg : "json"))
				return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(sub, "stats")) {
			append_token(out->wire, sizeof(out->wire), &used, "GET acl-stats");
			for (int i = a; i < argc; i++) {
				char norm[48];
				if (!strncmp(argv[i], "offset=", 7)) {
					uint64_t off_v = 0;
					if (parse_u64_dec_str(argv[i] + 7, 0, 4096ULL, &off_v)) {
						fprintf(stderr, "invalid offset in inspect acl stats (expected 0..4096)\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					int sn = snprintf(norm, sizeof(norm), "offset=%llu", (unsigned long long)off_v);
					if (sn < 0 || (size_t)sn >= sizeof(norm)) return LAPIS_EXIT_SYNTAX_ERR;
				} else if (!strncmp(argv[i], "limit=", 6)) {
					uint64_t lim_v = 0;
					if (parse_u64_dec_str(argv[i] + 6, 1, 4096ULL, &lim_v)) {
						fprintf(stderr, "invalid limit in inspect acl stats (expected 1..4096)\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					int sn = snprintf(norm, sizeof(norm), "limit=%llu", (unsigned long long)lim_v);
					if (sn < 0 || (size_t)sn >= sizeof(norm)) return LAPIS_EXIT_SYNTAX_ERR;
				} else {
					fprintf(stderr, "usage: inspect acl stats [offset=N] [limit=M]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (append_token(out->wire, sizeof(out->wire), &used, norm))
					return LAPIS_EXIT_SYNTAX_ERR;
			}
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(sub, "analyze")) {
			if (a == argc) {
				append_token(out->wire, sizeof(out->wire), &used, "GET acl-analyze");
				return LAPIS_EXIT_OK;
			}
			if (a + 1 == argc && (!strcmp(argv[a], "candidate") || !strcmp(argv[a], "running"))) {
				append_token(out->wire, sizeof(out->wire), &used, "GET acl-analyze");
				return append_token(out->wire, sizeof(out->wire), &used, argv[a])
					? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
			}
			fprintf(stderr, "usage: inspect acl analyze [candidate|running]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (!strcmp(sub, "logs")) {
			append_token(out->wire, sizeof(out->wire), &used, "GET acl-logs");
			for (int i = a; i < argc; i++) {
				if (!strncmp(argv[i], "after_seq=", 10) || !strncmp(argv[i], "after-seq=", 10)) {
					const char *val = argv[i] + 10;
					uint64_t aseq = 0;
					if (parse_u64_dec_str(val, 0, UINT64_MAX, &aseq)) {
						fprintf(stderr, "invalid after_seq '%s'\n", val);
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					char norm[48];
					int sn = snprintf(norm, sizeof(norm), "after_seq=%llu", (unsigned long long)aseq);
					if (sn < 0 || (size_t)sn >= sizeof(norm) ||
					    append_token(out->wire, sizeof(out->wire), &used, norm))
						return LAPIS_EXIT_SYNTAX_ERR;
				} else if (!strncmp(argv[i], "limit=", 6)) {
					uint64_t lim_v = 0;
					if (parse_u64_dec_str(argv[i] + 6, 1, 512ULL, &lim_v)) {
						fprintf(stderr, "invalid limit (expected 1..512)\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					char norm[32];
					int sn = snprintf(norm, sizeof(norm), "limit=%llu", (unsigned long long)lim_v);
					if (sn < 0 || (size_t)sn >= sizeof(norm) ||
					    append_token(out->wire, sizeof(out->wire), &used, norm))
						return LAPIS_EXIT_SYNTAX_ERR;
				} else {
					fprintf(stderr, "usage: inspect acl logs [after_seq=N] [limit=M]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "unknown inspect acl subcommand '%s'\n", sub);
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	fprintf(stderr, "unknown inspect verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}

static int translate_ddos(int argc, char **argv, struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl ddos <verb> [args...]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;
	out->mutating = 1;

	if (!strcmp(verb, "rebaseline")) {
		if (a != argc) { fprintf(stderr, "ddos rebaseline takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "SET rebaseline");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "mode")) {
		if (a + 1 != argc || (strcmp(argv[a], "observe") && strcmp(argv[a], "enforce"))) {
			fprintf(stderr, "usage: ddos mode <observe|enforce>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET mode");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "detection-mode")) {
		if (a + 1 != argc || (strcmp(argv[a], "macro-only") && strcmp(argv[a], "two-tier") && strcmp(argv[a], "shadow"))) {
			fprintf(stderr, "usage: ddos detection-mode <macro-only|two-tier|shadow>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET detection-mode");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "macro-engine")) {
		if (a + 1 != argc || (strcmp(argv[a], "rule") && strcmp(argv[a], "r-plus") &&
				     strcmp(argv[a], "hst") && strcmp(argv[a], "loda"))) {
			fprintf(stderr, "usage: ddos macro-engine <rule|r-plus|hst|loda>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *engine = !strcmp(argv[a], "rule") ? "r-plus" : argv[a];
		append_token(out->wire, sizeof(out->wire), &used, "SET macro-engine");
		return append_token(out->wire, sizeof(out->wire), &used, engine) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "window-ms")) {
		if (a + 1 != argc || parse_u64_dec_str(argv[a], 100, 60000, NULL)) {
			fprintf(stderr, "usage: ddos window-ms <100..60000>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET window-ms");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "flag")) {
		if (a + 2 != argc || (strcmp(argv[a + 1], "0") && strcmp(argv[a + 1], "1"))) {
			fprintf(stderr, "usage: ddos flag <name> <0|1>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		static const char *const fnames[] = {
			"challenge", "udp-defdrop", "drop-unsup", "strict-sockets",
			"host-dnat", "ipv6-guard", "ipv6-multicast", "blind-egress"
		};
		int ok = 0;
		for (size_t i = 0; i < sizeof(fnames) / sizeof(fnames[0]); i++)
			if (!strcmp(argv[a], fnames[i])) ok = 1;
		if (!ok) {
			fprintf(stderr, "unknown ddos flag '%s'\n", argv[a]);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET flag");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "gcra")) {
		if (a >= argc) { fprintf(stderr, "usage: ddos gcra <target> [<class>] <rate> <burst>\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		const char *tgt = argv[a];
		int class_tgt = (!strcmp(tgt, "l1v") || !strcmp(tgt, "l1u") || !strcmp(tgt, "l2") ||
		                 !strcmp(tgt, "l3") || !strcmp(tgt, "l4"));
		int flat_tgt = (!strcmp(tgt, "arp-known") || !strcmp(tgt, "dns-unmatched") ||
		                !strcmp(tgt, "icmp-error") || !strcmp(tgt, "icmp-unpaired") ||
		                !strcmp(tgt, "ipv4-frag") || !strcmp(tgt, "challenge") ||
		                !strcmp(tgt, "probation-rl"));
		if (class_tgt) {
			if (a + 4 != argc || !is_valid_class(argv[a + 1]) ||
			    parse_u64_dec_str(argv[a + 2], 0, 100000000ULL, NULL) ||
			    parse_u64_dec_str(argv[a + 3], 0, UINT32_MAX, NULL)) {
				fprintf(stderr, "usage: ddos gcra <l1v|l1u|l2|l3|l4> <class> <rate> <burst>\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		} else if (flat_tgt) {
			if (a + 3 != argc ||
			    parse_u64_dec_str(argv[a + 1], 0, 100000000ULL, NULL) ||
			    parse_u64_dec_str(argv[a + 2], 0, UINT32_MAX, NULL)) {
				fprintf(stderr, "usage: ddos gcra <guard-target> <rate> <burst>\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		} else {
			fprintf(stderr, "unknown gcra target '%s'\n", tgt);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET gcra");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "floor") || !strcmp(verb, "reserve")) {
		if (a + 2 != argc || !is_valid_class(argv[a]) ||
		    parse_u64_dec_str(argv[a + 1], 0, UINT32_MAX, NULL)) {
			fprintf(stderr, "usage: ddos %s <class> <pps>\n", verb);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET");
		if (append_token(out->wire, sizeof(out->wire), &used, verb) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "ttl")) {
		if (a + 2 != argc || parse_u64_dec_str(argv[a + 1], 0, UINT32_MAX, NULL)) {
			fprintf(stderr, "usage: ddos ttl <verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host> <sec>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strcmp(argv[a], "verified") && strcmp(argv[a], "block-min") && strcmp(argv[a], "block-max") &&
		    strcmp(argv[a], "probation") && strcmp(argv[a], "micro-probation") &&
		    strcmp(argv[a], "micro-block") && strcmp(argv[a], "micro-ver-host")) {
			fprintf(stderr, "unknown ttl name '%s'\n", argv[a]);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET ttl");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "flow-idle") || !strcmp(verb, "settle-ms") || !strcmp(verb, "escalate")) {
		if (a + 1 != argc || parse_u64_dec_str(argv[a], 0, UINT32_MAX, NULL)) {
			fprintf(stderr, "usage: ddos %s <value>\n", verb);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET");
		if (append_token(out->wire, sizeof(out->wire), &used, verb) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "hh")) {
		if (a + 2 == argc && !strcmp(argv[a], "mult") && !parse_u64_dec_str(argv[a + 1], 0, UINT32_MAX, NULL)) {
			append_token(out->wire, sizeof(out->wire), &used, "SET hh mult");
			return append_token(out->wire, sizeof(out->wire), &used, argv[a + 1])
				? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
		}
		if (a + 3 == argc && is_valid_class(argv[a]) && !strcmp(argv[a + 1], "min") &&
		    !parse_u64_dec_str(argv[a + 2], 0, UINT32_MAX, NULL)) {
			append_token(out->wire, sizeof(out->wire), &used, "SET hh");
			if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
			    append_token(out->wire, sizeof(out->wire), &used, "min") ||
			    append_token(out->wire, sizeof(out->wire), &used, argv[a + 2]))
				return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: ddos hh <class> min <pkts> | mult <value>\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "l3-scale")) {
		if (a + 2 != argc ||
		    (strcmp(argv[a], "normal") && strcmp(argv[a], "suspect") && strcmp(argv[a], "attack")) ||
		    parse_u64_dec_str(argv[a + 1], 0, 65535, NULL)) {
			fprintf(stderr, "usage: ddos l3-scale <normal|suspect|attack> <0..65535>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET l3-scale");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "overload")) {
		if (a + 1 == argc && !strcmp(argv[a], "off")) {
			append_token(out->wire, sizeof(out->wire), &used, "SET overload off");
			return LAPIS_EXIT_OK;
		}
		if (a + 2 == argc && !parse_u64_dec_str(argv[a], 1, UINT32_MAX, NULL) &&
		    !parse_u64_dec_str(argv[a + 1], 1, UINT32_MAX, NULL)) {
			append_token(out->wire, sizeof(out->wire), &used, "SET overload");
			if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
			    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
				return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: ddos overload <pps> <factor> | off\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "management")) {
		out->sensitive = 1;
		if (a + 1 == argc && !strcmp(argv[a], "off")) {
			append_token(out->wire, sizeof(out->wire), &used, "SET management off");
			return LAPIS_EXIT_OK;
		}
		if (a + 5 == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "SET management");
			for (int i = a; i < argc; i++)
				if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: ddos management <src> <dst> <port> <pps> <burst> | off\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "tcp-cps")) {
		if ((a + 3 == argc && !strcmp(argv[a + 2], "off")) || a + 4 == argc) {
			append_token(out->wire, sizeof(out->wire), &used, "SET tcp-cps");
			for (int i = a; i < argc; i++)
				if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: ddos tcp-cps <dst> <port> <cps> <burst> | <dst> <port> off\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "ip")) {
		if (a + 2 != argc ||
		    (strcmp(argv[a], "protected") && strcmp(argv[a], "gateway") &&
		     strcmp(argv[a], "outside-net") && strcmp(argv[a], "outside-mask") &&
		     strcmp(argv[a], "inside-net") && strcmp(argv[a], "inside-mask"))) {
			fprintf(stderr, "usage: ddos ip <protected|gateway|outside-net|outside-mask|inside-net|inside-mask> <ipv4>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET ip");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "allow")) {
		if (a + 3 != argc || parse_u64_dec_str(argv[a], 0, 3, NULL)) {
			fprintf(stderr, "usage: ddos allow <idx> <net> <mask>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET allow");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "refl-port")) {
		if (a + 2 != argc || parse_u64_dec_str(argv[a], 0, 7, NULL) ||
		    parse_u64_dec_str(argv[a + 1], 0, 65535, NULL)) {
			fprintf(stderr, "usage: ddos refl-port <idx> <port>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET refl-port");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}

	fprintf(stderr, "unknown ddos verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}

static int translate_acl(int argc, char **argv, struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl acl <verb> [args...]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;
	out->mutating = 1;

	if (!strcmp(verb, "clear")) {
		if (a != argc) { fprintf(stderr, "acl clear takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "SET acl clear");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "import-json")) {
		if (a + 1 != argc || !argv[a][0]) {
			fprintf(stderr, "usage: acl import-json <path>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		int sn = snprintf(out->bulk_path, sizeof(out->bulk_path), "%s", argv[a]);
		if (sn < 0 || (size_t)sn >= sizeof(out->bulk_path)) {
			fprintf(stderr, "acl import-json path too long\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl policy-json");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "sched-mask")) {
		if (a + 1 != argc || parse_u64_any_str(argv[a], NULL)) {
			fprintf(stderr, "usage: acl sched-mask <u64-mask>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl sched-mask");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "default-action")) {
		if (a + 4 != argc) {
			fprintf(stderr, "usage: acl default-action <ingress|egress> <pre|post> <if|global> <act>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl def-action");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "parse-err-action")) {
		fprintf(stderr, "parse-err-action: unsupported in dataplane\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "frag-miss-action")) {
		if (a + 4 != argc) {
			fprintf(stderr, "usage: acl frag-miss-action <ingress|egress> <pre|post> <if|global> <drop|permit-inspect>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl frag-miss-action");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "static-block")) {
		if (a >= argc) {
			fprintf(stderr, "usage: acl static-block <add|del> <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *op = argv[a++];
		int is_add = !strcmp(op, "add");
		int is_del = !strcmp(op, "del") || !strcmp(op, "delete");
		if ((!is_add && !is_del) || a + 4 != argc) {
			fprintf(stderr, "usage: acl static-block <add|del> <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, is_add ? "SET block add" : "SET block delete");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "rule")) {
		if (a >= argc) { fprintf(stderr, "usage: acl rule <add|del> seq=<N> ...\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		const char *op = argv[a++];
		int is_add = !strcmp(op, "add");
		int is_del = !strcmp(op, "del") || !strcmp(op, "delete");
		if ((!is_add && !is_del) || a >= argc) {
			fprintf(stderr, "usage: acl rule <add|del> seq=<N> ...\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		int have_seq = 0, have_act = 0;
		for (int i = a; i < argc; i++) {
			const char *eq = strchr(argv[i], '=');
			if (!eq || eq == argv[i] || !eq[1]) {
				fprintf(stderr, "expected key=value token near '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			size_t klen = (size_t)(eq - argv[i]);
			char kbuf[48];
			if (klen >= sizeof(kbuf)) {
				fprintf(stderr, "unknown ACL rule key '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			memcpy(kbuf, argv[i], klen);
			kbuf[klen] = '\0';
			if (is_add) {
				if (!strcmp(kbuf, "log-rate") || !strcmp(kbuf, "log-sample")) {
					fprintf(stderr, "%s: unsupported in dataplane\n", kbuf);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!is_valid_acl_rule_key(kbuf)) {
					fprintf(stderr, "unknown ACL rule key '%s'\n", kbuf);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!strcmp(kbuf, "seq")) have_seq = 1;
				if (!strcmp(kbuf, "act")) have_act = 1;
			} else {
				if (strcmp(kbuf, "acl") && strcmp(kbuf, "seq") && strcmp(kbuf, "dir") &&
				    strcmp(kbuf, "stage") && strcmp(kbuf, "if")) {
					fprintf(stderr, "invalid key '%s' for acl rule del\n", kbuf);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!strcmp(kbuf, "seq")) have_seq = 1;
			}
		}
		if (!have_seq || (is_add && !have_act)) {
			fprintf(stderr, is_add ? "acl rule add requires seq=N and act=...\n"
			                       : "acl rule del requires seq=N\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, is_add ? "SET acl rule add" : "SET acl rule delete");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "attach")) {
		if (a >= argc || (strcmp(argv[a], "set") && strcmp(argv[a], "del"))) {
			fprintf(stderr, "usage: acl attach <set|del> dir=<ingress|egress> ... if=<if|global> ...\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl attach");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "set")) {
		if (a + 3 > argc) {
			fprintf(stderr, "usage: acl set <pfx4|pfx6|port|proto> <add|del|clear> <0-63> [vals...] [--cascade]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strcmp(argv[a], "pfx4") && strcmp(argv[a], "pfx6") &&
		    strcmp(argv[a], "port") && strcmp(argv[a], "proto")) {
			fprintf(stderr, "acl set type must be pfx4|pfx6|port|proto\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strcmp(argv[a + 1], "add") && strcmp(argv[a + 1], "del") && strcmp(argv[a + 1], "clear")) {
			fprintf(stderr, "acl set op must be add|del|clear\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (parse_u64_dec_str(argv[a + 2], 0, 63, NULL)) {
			fprintf(stderr, "acl set index must be 0..63\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl set");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "aux")) {
		if (a + 3 > argc) {
			fprintf(stderr, "usage: acl aux <mac-set|icmp-tc|ep-app> <add|del> <0-63> ... [--cascade]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strcmp(argv[a], "mac-set") && strcmp(argv[a], "icmp-tc") && strcmp(argv[a], "ep-app")) {
			fprintf(stderr, "acl aux type must be mac-set|icmp-tc|ep-app\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strcmp(argv[a + 1], "add") && strcmp(argv[a + 1], "del")) {
			fprintf(stderr, "acl aux op must be add|del\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (parse_u64_dec_str(argv[a + 2], 0, 63, NULL)) {
			fprintf(stderr, "acl aux bit index must be 0..63\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl aux");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "fqdn")) {
		if (a + 2 > argc || (strcmp(argv[a], "add") && strcmp(argv[a], "del"))) {
			fprintf(stderr, "usage: acl fqdn <add <host> pfx-set=<0-63> ... | del <host> [--cascade]>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl fqdn");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "ep4") || !strcmp(verb, "ep6")) {
		if (a + 2 > argc || (strcmp(argv[a], "add") && strcmp(argv[a], "del"))) {
			fprintf(stderr, "usage: acl %s <add|del> <cidr> [ugrp=M dgrp=M ttl=S]\n", verb);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl");
		if (append_token(out->wire, sizeof(out->wire), &used, verb)) return LAPIS_EXIT_SYNTAX_ERR;
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "ep-session")) {
		if (a + 2 > argc || (strcmp(argv[a], "add") && strcmp(argv[a], "del") && strcmp(argv[a], "revoke"))) {
			fprintf(stderr, "usage: acl ep-session <add|del|revoke> <ip4>[/<plen>] [ugrp=M dgrp=M ttl=S]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl ep-session");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "schedule")) {
		if (a + 2 > argc || (strcmp(argv[a], "set") && strcmp(argv[a], "del")) ||
		    parse_u64_dec_str(argv[a + 1], 0, 63, NULL)) {
			fprintf(stderr, "usage: acl schedule <set|del> <0-63> ...\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET acl schedule");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}

	fprintf(stderr, "unknown acl verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}


static int is_valid_cli_ifname(const char *s)
{
	if (!s || !s[0]) return 0;
	size_t n = strlen(s);
	if (n > 15) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!(isalnum(c) || c == '_' || c == '.' || c == ':' || c == '-'))
			return 0;
	}
	return 1;
}

static int translate_net(int argc, char **argv, struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl net <attach|detach|topology|service|probe> [args...]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;
	out->mutating = 1;

	if (!strcmp(verb, "detach")) {
		if (a != argc) { fprintf(stderr, "net detach takes no arguments\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		append_token(out->wire, sizeof(out->wire), &used, "DETACH");
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "topology")) {
		if (a >= argc) {
			fprintf(stderr, "usage: net topology <show | set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *op = argv[a++];
		out->is_net_topology = 1;
		if (!strcmp(op, "show")) {
			if (a != argc) {
				fprintf(stderr, "net topology show takes no extra arguments\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			out->mutating = 0;
			snprintf(out->topo_subverb, sizeof(out->topo_subverb), "show");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(op, "set")) {
			if (a >= argc) {
				fprintf(stderr, "usage: net topology set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			const char *mode = argv[a++];
			if (strcmp(mode, "standby") && strcmp(mode, "host") && strcmp(mode, "inline")) {
				fprintf(stderr, "invalid topology '%s' (expected standby, host, or inline)\n", mode);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			snprintf(out->topo_subverb, sizeof(out->topo_subverb), "set");
			snprintf(out->topo_mode, sizeof(out->topo_mode), "%s", mode);
			snprintf(out->topo_xdp_mode, sizeof(out->topo_xdp_mode), "auto");
			const char *pos[2] = { NULL, NULL };
			int n_pos = 0;
			while (a < argc) {
				if (!strcmp(argv[a], "--xdp-mode") && a + 1 < argc) {
					const char *xm = argv[++a];
					if (strcmp(xm, "auto") && strcmp(xm, "native") && strcmp(xm, "generic")) {
						fprintf(stderr, "invalid --xdp-mode '%s' (expected auto, native, or generic)\n", xm);
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					snprintf(out->topo_xdp_mode, sizeof(out->topo_xdp_mode), "%s", xm);
					a++;
				} else if (!strncmp(argv[a], "--xdp-mode=", 11)) {
					const char *xm = argv[a] + 11;
					if (strcmp(xm, "auto") && strcmp(xm, "native") && strcmp(xm, "generic")) {
						fprintf(stderr, "invalid --xdp-mode '%s' (expected auto, native, or generic)\n", xm);
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					snprintf(out->topo_xdp_mode, sizeof(out->topo_xdp_mode), "%s", xm);
					a++;
				} else if (!strcmp(argv[a], "--restart")) {
					out->topo_restart = 1;
					a++;
				} else if (argv[a][0] == '-') {
					fprintf(stderr, "unknown net topology option '%s'\n", argv[a]);
					return LAPIS_EXIT_SYNTAX_ERR;
				} else if (n_pos < 2) {
					pos[n_pos++] = argv[a++];
				} else {
					fprintf(stderr, "too many interface arguments for net topology set\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			if (!strcmp(mode, "standby")) {
				if (n_pos != 0) {
					fprintf(stderr, "net topology set standby takes no interface arguments\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			} else if (!strcmp(mode, "host")) {
				if (n_pos != 1) {
					fprintf(stderr, "usage: net topology set host <if> [--xdp-mode auto|native|generic] [--restart]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!is_valid_cli_ifname(pos[0]) || !strcmp(pos[0], "lo")) {
					fprintf(stderr, "invalid host interface '%s'\n", pos[0]);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				snprintf(out->topo_out_if, sizeof(out->topo_out_if), "%s", pos[0]);
			} else {
				if (n_pos != 2) {
					fprintf(stderr, "usage: net topology set inline <out_if> <in_if> [--xdp-mode auto|native|generic] [--restart]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!is_valid_cli_ifname(pos[0]) || !strcmp(pos[0], "lo") ||
				    !is_valid_cli_ifname(pos[1]) || !strcmp(pos[1], "lo")) {
					fprintf(stderr, "invalid inline interface name\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				if (!strcmp(pos[0], pos[1])) {
					fprintf(stderr, "outside and inside interfaces must differ\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				snprintf(out->topo_out_if, sizeof(out->topo_out_if), "%s", pos[0]);
				snprintf(out->topo_in_if, sizeof(out->topo_in_if), "%s", pos[1]);
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: net topology <show|set> ...\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "attach")) {
		const char *ifaces[2] = { NULL, NULL };
		int n_if = 0;
		const char *xdp_mode = NULL;
		int strict_offload = 0;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--xdp-mode") && i + 1 < argc) {
				xdp_mode = argv[++i];
			} else if (!strcmp(argv[i], "--strict-offload")) {
				strict_offload = 1;
			} else if (!strcmp(argv[i], "auto") || !strcmp(argv[i], "native") ||
			           !strcmp(argv[i], "generic") || !strcmp(argv[i], "offload")) {
				xdp_mode = argv[i];
			} else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown net attach option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (n_if < 2) {
				ifaces[n_if++] = argv[i];
			} else {
				fprintf(stderr, "too many interfaces for net attach\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (n_if < 1) {
			fprintf(stderr, "usage: net attach <out_if> [<in_if>] [--xdp-mode auto|native|generic|offload] [--strict-offload]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (xdp_mode && !strcmp(xdp_mode, "offload")) {
			fprintf(stderr, "xdp-mode 'offload' is not supported by daemon (fail-closed)\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (xdp_mode && strcmp(xdp_mode, "auto") && strcmp(xdp_mode, "native") && strcmp(xdp_mode, "generic")) {
			fprintf(stderr, "invalid --xdp-mode '%s'\n", xdp_mode);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "ATTACH");
		for (int i = 0; i < n_if; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, ifaces[i])) return LAPIS_EXIT_SYNTAX_ERR;
		if (xdp_mode && append_token(out->wire, sizeof(out->wire), &used, xdp_mode))
			return LAPIS_EXIT_SYNTAX_ERR;
		if (strict_offload && append_token(out->wire, sizeof(out->wire), &used, "strict-offload"))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "service")) {
		if (a >= argc) {
			fprintf(stderr, "usage: net service <add|del> ...\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *op = argv[a++];
		if (!strcmp(op, "add")) {
			if (a + 4 != argc) {
				fprintf(stderr, "usage: net service add <ip> <port> <tcp|udp> <server|client|both|one-way>\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			append_token(out->wire, sizeof(out->wire), &used, "SET service add");
			for (int i = a; i < argc; i++)
				if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(op, "del") || !strcmp(op, "delete")) {
			if (a + 3 != argc) {
				fprintf(stderr, "usage: net service del <ip> <port> <tcp|udp>\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			append_token(out->wire, sizeof(out->wire), &used, "SET service delete");
			for (int i = a; i < argc; i++)
				if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: net service <add|del> ...\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	if (!strcmp(verb, "probe")) {
		if (a >= argc) {
			fprintf(stderr, "usage: net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *op = argv[a++];
		if (!strcmp(op, "status")) {
			if (a != argc) {
				fprintf(stderr, "net probe status takes no extra arguments\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			out->mutating = 0;
			append_token(out->wire, sizeof(out->wire), &used, "PROBE status");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(op, "disable")) {
			if (a != argc) {
				fprintf(stderr, "net probe disable takes no extra arguments\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			append_token(out->wire, sizeof(out->wire), &used, "PROBE disable");
			return LAPIS_EXIT_OK;
		}
		if (!strcmp(op, "enable")) {
			long iv_ms = -1, to_ms = -1;
			while (a < argc) {
				if (!strcmp(argv[a], "--interval") && a + 1 < argc) {
					char *endp = NULL;
					iv_ms = strtol(argv[a + 1], &endp, 10);
					if (!endp || *endp != '\0' || iv_ms < 500 || iv_ms > 60000) {
						fprintf(stderr, "--interval must be 500..60000 ms\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					a += 2;
				} else if (!strcmp(argv[a], "--timeout") && a + 1 < argc) {
					char *endp = NULL;
					to_ms = strtol(argv[a + 1], &endp, 10);
					if (!endp || *endp != '\0' || to_ms < 100 || to_ms > 10000) {
						fprintf(stderr, "--timeout must be 100..10000 ms\n");
						return LAPIS_EXIT_SYNTAX_ERR;
					}
					a += 2;
				} else {
					fprintf(stderr, "usage: net probe enable [--interval <ms>] [--timeout <ms>]\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
			}
			append_token(out->wire, sizeof(out->wire), &used, "PROBE enable");
			if (iv_ms >= 0) {
				char tok[40];
				snprintf(tok, sizeof(tok), "interval_ms=%ld", iv_ms);
				if (append_token(out->wire, sizeof(out->wire), &used, tok)) return LAPIS_EXIT_SYNTAX_ERR;
			}
			if (to_ms >= 0) {
				char tok[40];
				snprintf(tok, sizeof(tok), "timeout_ms=%ld", to_ms);
				if (append_token(out->wire, sizeof(out->wire), &used, tok)) return LAPIS_EXIT_SYNTAX_ERR;
			}
			return LAPIS_EXIT_OK;
		}
		fprintf(stderr, "usage: net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	fprintf(stderr, "unknown net verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}

static int translate_block(int argc, char **argv, struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl block <add|del|multi-add|multi-del|v4-add|v4-del|v6-add|v6-del> ...\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;
	out->mutating = 1;

	if (!strcmp(verb, "add")) {
		const char *pos[3] = { NULL, NULL, NULL };
		int np = 0;
		const char *ttl = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--ttl") && i + 1 < argc) {
				if (ttl) { fprintf(stderr, "duplicate --ttl option\n"); return LAPIS_EXIT_SYNTAX_ERR; }
				ttl = argv[++i];
			}
			else if (!strcmp(argv[i], "--permanent")) {
				fprintf(stderr, "block add requires bounded TTL; use 'lapisctl acl static-block add' for staged permanent blocks\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown block add option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (np < 3) pos[np++] = argv[i];
			else { fprintf(stderr, "too many arguments for block add\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		if (np < 2 || (np == 3 && ttl)) {
			fprintf(stderr, "usage: block add <ip> <icmp|tcp|udp|dns|all> [TTL_S | --ttl S]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (np == 3) ttl = pos[2];
		if (ttl && parse_u64_dec_str(ttl, 1, 86400, NULL)) {
			fprintf(stderr, "block TTL must be 1..86400 seconds\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "BLOCK");
		if (append_token(out->wire, sizeof(out->wire), &used, pos[0]) ||
		    append_token(out->wire, sizeof(out->wire), &used, pos[1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		if (ttl && append_token(out->wire, sizeof(out->wire), &used, ttl))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "del")) {
		if (a + 2 != argc) {
			fprintf(stderr, "usage: block del <ip> <icmp|tcp|udp|dns|all>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "UNBLOCK");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "multi-add")) {
		const char *pos[5] = { NULL, NULL, NULL, NULL, NULL };
		int np = 0;
		const char *ttl = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--ttl") && i + 1 < argc) {
				if (ttl) { fprintf(stderr, "duplicate --ttl option\n"); return LAPIS_EXIT_SYNTAX_ERR; }
				ttl = argv[++i];
			}
			else if (!strcmp(argv[i], "--permanent")) {
				fprintf(stderr, "--permanent is not supported on live-runtime 'block multi-add'; "
				        "use 'lapisctl acl static-block add' for staged permanent blocks\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown block multi-add option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (np < 5) pos[np++] = argv[i];
			else { fprintf(stderr, "too many arguments for block multi-add\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		if (np < 4 || (np == 5 && ttl)) {
			fprintf(stderr, "usage: block multi-add <src> <proto> <dst> <ports|any> <TTL_S | --ttl S>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (np == 5) ttl = pos[4];
		if (!ttl || parse_u64_dec_str(ttl, 1, 86400, NULL)) {
			fprintf(stderr, "block multi-add requires TTL 1..86400s\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "BLOCK-MULTI");
		for (int i = 0; i < 4; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, pos[i])) return LAPIS_EXIT_SYNTAX_ERR;
		if (append_token(out->wire, sizeof(out->wire), &used, ttl))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "multi-del")) {
		const char *pos[4] = { NULL, NULL, NULL, NULL };
		int np = 0;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--permanent")) {
				fprintf(stderr, "--permanent is not supported on live-runtime 'block multi-del'; "
				        "use 'lapisctl acl static-block del' for staged permanent blocks\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown block multi-del option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (np < 4) pos[np++] = argv[i];
			else { fprintf(stderr, "too many arguments for block multi-del\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		if (np != 4) {
			fprintf(stderr, "usage: block multi-del <src> <proto> <dst> <ports|any>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "UNBLOCK-MULTI");
		for (int i = 0; i < 4; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, pos[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "v4-add")) {
		const char *pos[5] = { NULL, NULL, NULL, NULL, NULL };
		int np = 0;
		const char *ttl = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--ttl") && i + 1 < argc) {
				if (ttl) { fprintf(stderr, "duplicate --ttl option\n"); return LAPIS_EXIT_SYNTAX_ERR; }
				ttl = argv[++i];
			}
			else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown block v4-add option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (np < 5) pos[np++] = argv[i];
			else { fprintf(stderr, "too many arguments for block v4-add\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		if (np == 5 && ttl) {
			fprintf(stderr, "usage: block v4-add <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any> <TTL_S | --ttl S>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (np == 5) ttl = pos[4];
		if (np < 4 || !ttl || parse_u64_dec_str(ttl, 1, 86400, NULL)) {
			fprintf(stderr, "usage: block v4-add <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any> <TTL_S | --ttl S>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "BLOCK-IPV4");
		for (int i = 0; i < 4; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, pos[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return append_token(out->wire, sizeof(out->wire), &used, ttl) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "v4-del")) {
		if (a + 4 != argc) {
			fprintf(stderr, "usage: block v4-del <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "UNBLOCK-IPV4");
		for (int i = a; i < argc; i++)
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "v6-add")) {
		const char *pos[2] = { NULL, NULL };
		int np = 0;
		const char *ttl = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--ttl") && i + 1 < argc) {
				if (ttl) { fprintf(stderr, "duplicate --ttl option\n"); return LAPIS_EXIT_SYNTAX_ERR; }
				ttl = argv[++i];
			}
			else if (argv[i][0] == '-') {
				fprintf(stderr, "unknown block v6-add option '%s'\n", argv[i]);
				return LAPIS_EXIT_SYNTAX_ERR;
			} else if (np < 2) pos[np++] = argv[i];
			else { fprintf(stderr, "too many arguments for block v6-add\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		if (np < 1 || (np == 2 && ttl)) {
			fprintf(stderr, "usage: block v6-add <ipv6[/64|/128]> [TTL_S | --ttl S]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (np == 2) ttl = pos[1];
		if (ttl && parse_u64_dec_str(ttl, 1, 86400, NULL)) {
			fprintf(stderr, "block v6 TTL must be 1..86400 seconds\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "BLOCK-IPV6");
		if (append_token(out->wire, sizeof(out->wire), &used, pos[0])) return LAPIS_EXIT_SYNTAX_ERR;
		if (ttl && append_token(out->wire, sizeof(out->wire), &used, ttl)) return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "v6-del")) {
		if (a + 1 != argc) {
			fprintf(stderr, "usage: block v6-del <ipv6[/64|/128]>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "UNBLOCK-IPV6");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}

	fprintf(stderr, "unknown block verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}

static int translate_tx(int argc, char **argv, struct translated_cmd *out)
{
	if (argc < 2) {
		fprintf(stderr, "usage: lapisctl tx <verb> [args...]\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	const char *verb = argv[1];
	int a = 2;
	size_t used = 0;

	if (!strcmp(verb, "lock")) {
		out->mutating = 1;
		const char *ttl = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--ttl") && i + 1 < argc) {
				ttl = argv[++i];
			} else if (!strncmp(argv[i], "ttl=", 4)) {
				ttl = argv[i] + 4;
			} else {
				fprintf(stderr, "usage: tx lock [ttl=S | --ttl S]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		append_token(out->wire, sizeof(out->wire), &used, "LOCK");
		if (ttl) {
			uint64_t ttl_v = 0;
			if (parse_u64_dec_str(ttl, 1, 3600, &ttl_v)) {
				fprintf(stderr, "tx lock ttl must be 1..3600 seconds\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			char ttok[32];
			int sn = snprintf(ttok, sizeof(ttok), "ttl=%llu", (unsigned long long)ttl_v);
			if (sn < 0 || (size_t)sn >= sizeof(ttok) ||
			    append_token(out->wire, sizeof(out->wire), &used, ttok))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "unlock")) {
		out->mutating = 1;
		int discard = 0;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--discard-dirty")) discard = 1;
			else { fprintf(stderr, "usage: tx unlock [--discard-dirty]\n"); return LAPIS_EXIT_SYNTAX_ERR; }
		}
		append_token(out->wire, sizeof(out->wire), &used, "UNLOCK");
		if (discard && append_token(out->wire, sizeof(out->wire), &used, "--discard-dirty"))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "stage")) {
		out->mutating = 1;
		if (a + 2 > argc || parse_u64_dec_str(argv[a], 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "usage: tx stage <generation> <commands>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "STAGE");
		for (int i = a; i < argc; i++) {
			if (strstr(argv[i], "management")) out->sensitive = 1;
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i])) return LAPIS_EXIT_SYNTAX_ERR;
		}
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "validate") || !strcmp(verb, "rollback") ||
	    !strcmp(verb, "discard") || !strcmp(verb, "cancel")) {
		int allow_pid = (!strcmp(verb, "rollback") || !strcmp(verb, "cancel"));
		out->mutating = strcmp(verb, "validate") != 0;
		const char *w = !strcmp(verb, "validate") ? "VALIDATE" :
		                !strcmp(verb, "rollback") ? "ROLLBACK" :
		                !strcmp(verb, "discard")  ? "DISCARD" : "CANCEL-COMMIT";
		const char *pid = NULL, *if_gen = NULL;
		for (int i = a; i < argc; i++) {
			if (allow_pid && !strcmp(argv[i], "--persist-id") && i + 1 < argc) {
				pid = argv[++i];
			} else if (allow_pid && !strncmp(argv[i], "persist-id=", 11)) {
				pid = argv[i] + 11;
			} else if (!strcmp(argv[i], "IF") && i + 1 < argc) {
				if_gen = argv[++i];
			} else {
				fprintf(stderr, allow_pid ? "usage: tx %s [--persist-id ID] [IF <generation>]\n"
				                          : "usage: tx %s [IF <generation>]\n", verb);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (pid && !valid_persist_id(pid)) {
			fprintf(stderr, "invalid persist-id '%s' (allowed: [A-Za-z0-9._-], 1..32 chars)\n", pid);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (if_gen && parse_u64_dec_str(if_gen, 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "invalid generation '%s'\n", if_gen);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, w);
		if (pid) {
			char ptok[64];
			int sn = snprintf(ptok, sizeof(ptok), "persist-id=%s", pid);
			if (sn < 0 || (size_t)sn >= sizeof(ptok) ||
			    append_token(out->wire, sizeof(out->wire), &used, ptok))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (if_gen && (append_token(out->wire, sizeof(out->wire), &used, "IF") ||
		               append_token(out->wire, sizeof(out->wire), &used, if_gen)))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "commit")) {
		out->mutating = 1;
		if (a < argc && !strcmp(argv[a], "mode")) {
			if (a + 2 == argc && (!strcmp(argv[a + 1], "observe") || !strcmp(argv[a + 1], "enforce"))) {
				append_token(out->wire, sizeof(out->wire), &used, "COMMIT MODE");
				return append_token(out->wire, sizeof(out->wire), &used, argv[a + 1])
					? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
			}
			if (a + 4 == argc && (!strcmp(argv[a + 1], "observe") || !strcmp(argv[a + 1], "enforce")) &&
			    !strcmp(argv[a + 2], "IF") && !parse_u64_dec_str(argv[a + 3], 0, UINT64_MAX, NULL)) {
				append_token(out->wire, sizeof(out->wire), &used, "COMMIT MODE");
				if (append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]) ||
				    append_token(out->wire, sizeof(out->wire), &used, "IF") ||
				    append_token(out->wire, sizeof(out->wire), &used, argv[a + 3]))
					return LAPIS_EXIT_SYNTAX_ERR;
				return LAPIS_EXIT_OK;
			}
			fprintf(stderr, "usage: tx commit mode <observe|enforce> [IF <generation>]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		const char *timeout_s = NULL, *if_gen = NULL, *persist_id = NULL, *followup_pid = NULL, *label = NULL;
		int persist_flag = 0;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--timeout") && i + 1 < argc) {
				timeout_s = argv[++i];
			} else if (!strcmp(argv[i], "--label") && i + 1 < argc) {
				label = argv[++i];
			} else if (!strcmp(argv[i], "--persist-id") && i + 1 < argc) {
				followup_pid = argv[++i];
			} else if (!strncmp(argv[i], "persist-id=", 11)) {
				followup_pid = argv[i] + 11;
			} else if (!strcmp(argv[i], "--persist")) {
				persist_flag = 1;
				if (i + 1 < argc && argv[i + 1][0] != '-' &&
				    strcmp(argv[i + 1], "IF") != 0 && strncmp(argv[i + 1], "persist-id=", 11) != 0)
					persist_id = argv[++i];
			} else if (!strcmp(argv[i], "IF") && i + 1 < argc) {
				if_gen = argv[++i];
			} else if (!timeout_s && isdigit((unsigned char)argv[i][0])) {
				timeout_s = argv[i];
			} else {
				fprintf(stderr, "usage: tx commit [--timeout S] [--label L] [--persist [ID]] [--persist-id ID] [IF <gen>]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (timeout_s && parse_u64_dec_str(timeout_s, 1, 3600, NULL)) {
			fprintf(stderr, "commit timeout must be 1..3600 seconds\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (if_gen && parse_u64_dec_str(if_gen, 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "invalid generation '%s'\n", if_gen);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "COMMIT");
		if (timeout_s && append_token(out->wire, sizeof(out->wire), &used, timeout_s)) return LAPIS_EXIT_SYNTAX_ERR;
		if (if_gen && (append_token(out->wire, sizeof(out->wire), &used, "IF") ||
		               append_token(out->wire, sizeof(out->wire), &used, if_gen))) return LAPIS_EXIT_SYNTAX_ERR;
		if (persist_flag) {
			if (persist_id && !valid_persist_id(persist_id)) {
				fprintf(stderr, "invalid persist-id '%s' (allowed: [A-Za-z0-9._-], 1..32 chars)\n", persist_id);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			if (append_token(out->wire, sizeof(out->wire), &used, "PERSIST")) return LAPIS_EXIT_SYNTAX_ERR;
			if (persist_id && append_token(out->wire, sizeof(out->wire), &used, persist_id))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (followup_pid) {
			if (!valid_persist_id(followup_pid)) {
				fprintf(stderr, "invalid persist-id '%s' (allowed: [A-Za-z0-9._-], 1..32 chars)\n", followup_pid);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			char ptok[64];
			int sn = snprintf(ptok, sizeof(ptok), "persist-id=%s", followup_pid);
			if (sn < 0 || (size_t)sn >= sizeof(ptok) ||
			    append_token(out->wire, sizeof(out->wire), &used, ptok))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (label) {
			if (!label[0] || strlen(label) > 64 || check_no_smuggling(label, strlen(label))) {
				fprintf(stderr, "invalid --label (must be 1..64 printable ASCII chars without control bytes)\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			if (append_token(out->wire, sizeof(out->wire), &used, "LABEL") ||
			    append_token(out->wire, sizeof(out->wire), &used, label))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "confirm")) {
		out->mutating = 1;
		const char *pid = NULL, *if_gen = NULL;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "--persist-id") && i + 1 < argc) {
				pid = argv[++i];
			} else if (!strncmp(argv[i], "persist-id=", 11)) {
				pid = argv[i] + 11;
			} else if (!strcmp(argv[i], "IF") && i + 1 < argc) {
				if_gen = argv[++i];
			} else if (!pid && argv[i][0] != '-') {
				pid = argv[i];
			} else {
				fprintf(stderr, "usage: tx confirm [--persist-id ID | <id>] [IF <generation>]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (pid && !valid_persist_id(pid)) {
			fprintf(stderr, "invalid persist-id '%s' (allowed: [A-Za-z0-9._-], 1..32 chars)\n", pid);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (if_gen && parse_u64_dec_str(if_gen, 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "invalid generation '%s'\n", if_gen);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "CONFIRM");
		if (pid) {
			if (!pid[0] || strlen(pid) > 32) {
				fprintf(stderr, "invalid persist-id length (expected 1..32 chars)\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			char ptok[64];
			int sn = snprintf(ptok, sizeof(ptok), "persist-id=%s", pid);
			if (sn < 0 || (size_t)sn >= sizeof(ptok) ||
			    append_token(out->wire, sizeof(out->wire), &used, ptok))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (if_gen && (append_token(out->wire, sizeof(out->wire), &used, "IF") ||
		               append_token(out->wire, sizeof(out->wire), &used, if_gen)))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "restore")) {
		out->mutating = 1;
		if (a + 1 != argc || parse_u64_dec_str(argv[a], 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "usage: tx restore <revision>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "SET restore");
		return append_token(out->wire, sizeof(out->wire), &used, argv[a]) ? LAPIS_EXIT_SYNTAX_ERR : LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "delete-revision")) {
		out->mutating = 1;
		if (a + 2 != argc || parse_u64_dec_str(argv[a], 1, UINT64_MAX, NULL) ||
		    parse_u64_dec_str(argv[a + 1], 0, UINT64_MAX, NULL)) {
			fprintf(stderr, "usage: tx delete-revision <rev> <generation>\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		append_token(out->wire, sizeof(out->wire), &used, "DELETE-REVISION");
		if (append_token(out->wire, sizeof(out->wire), &used, argv[a]) ||
		    append_token(out->wire, sizeof(out->wire), &used, "IF") ||
		    append_token(out->wire, sizeof(out->wire), &used, argv[a + 1]))
			return LAPIS_EXIT_SYNTAX_ERR;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(verb, "batch")) {
		out->mutating = 1;
		int have_dash = 0;
		for (int i = a; i < argc; i++) {
			if (!strcmp(argv[i], "-")) {
				have_dash = 1;
			} else if (!strcmp(argv[i], "--gen") && i + 1 < argc) {
				if (parse_u64_dec_str(argv[i + 1], 0, UINT64_MAX, &out->batch_gen)) {
					fprintf(stderr, "invalid --gen '%s'\n", argv[i + 1]);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				out->has_batch_gen = 1;
				i++;
			} else {
				fprintf(stderr, "usage: tx batch - [--gen <generation>]\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		if (!have_dash) {
			fprintf(stderr, "usage: tx batch - [--gen <generation>]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		out->is_batch = 1;
		return LAPIS_EXIT_OK;
	}

	fprintf(stderr, "unknown tx verb '%s'\n", verb);
	return LAPIS_EXIT_SYNTAX_ERR;
}

static int translate_command(int argc, char **argv, const struct cli_opts *opts,
                             struct translated_cmd *out)
{
	memset(out, 0, sizeof(*out));
	if (argc <= 0) return LAPIS_EXIT_SYNTAX_ERR;

	int allow_space_stage = (argc >= 2 && !strcmp(argv[0], "tx") && !strcmp(argv[1], "stage"));
	int allow_space_label = (argc >= 2 && !strcmp(argv[0], "tx") && !strcmp(argv[1], "commit"));
	for (int i = 0; i < argc; i++) {
		if (check_no_smuggling(argv[i], strlen(argv[i]))) {
			fprintf(stderr, "argument contains forbidden control/newline byte; rejected\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		int is_stage_body = (allow_space_stage && i >= 3);
		int is_label_val = (allow_space_label && i >= 3 && !strcmp(argv[i - 1], "--label"));
		if (!is_stage_body && !is_label_val && check_no_ws_token(argv[i])) {
			fprintf(stderr, "argument contains forbidden whitespace/control byte; rejected\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
	}

	const char *grp = argv[0];
	if (!strcmp(grp, "help") || !strcmp(grp, "?")) {
		out->is_help = 1;
		out->help_group   = (argc >= 2) ? argv[1] : NULL;
		out->help_verb    = (argc >= 3) ? argv[2] : NULL;
		out->help_subverb = (argc >= 4) ? argv[3] : NULL;
		if (argc > 4) {
			fprintf(stderr, "usage: lapisctl help [<group>] [<verb>] [<subverb>]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		return LAPIS_EXIT_OK;
	}
	if (argc >= 2 && !strcmp(argv[argc - 1], "?") && !is_legacy_flat_verb(grp)) {
		if (argc > 4) {
			fprintf(stderr, "usage: lapisctl [<group>] [<verb>] [<subverb>] ?\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		out->is_help = 1;
		out->help_group   = argv[0];
		out->help_verb    = (argc >= 3) ? argv[1] : NULL;
		out->help_subverb = (argc >= 4) ? argv[2] : NULL;
		return LAPIS_EXIT_OK;
	}
	if (!strcmp(grp, "shell")) {
		if (argc != 1) {
			fprintf(stderr, "usage: lapisctl shell\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		out->is_shell = 1;
		return LAPIS_EXIT_OK;
	}

	/* 100% backward-compatible legacy flat pass-through */
	if (is_legacy_flat_verb(grp)) {
		size_t used = 0;
		for (int i = 0; i < argc; i++) {
			if (append_token(out->wire, sizeof(out->wire), &used, argv[i]))
				return LAPIS_EXIT_SYNTAX_ERR;
		}
		out->mutating = is_mutating_wire_line(out->wire);
		out->sensitive = (!strncmp(out->wire, "SET management ", 15) ||
		                  (!strncmp(out->wire, "STAGE ", 6) && strstr(out->wire, "management") != NULL));
		return LAPIS_EXIT_OK;
	}

	if (!strcmp(grp, "inspect")) return translate_inspect(argc, argv, opts, out);
	if (!strcmp(grp, "ddos"))    return translate_ddos(argc, argv, out);
	if (!strcmp(grp, "acl"))     return translate_acl(argc, argv, out);
	if (!strcmp(grp, "net"))     return translate_net(argc, argv, out);
	if (!strcmp(grp, "block"))   return translate_block(argc, argv, out);
	if (!strcmp(grp, "tx"))      return translate_tx(argc, argv, out);

	fprintf(stderr, "unknown command or group '%s' (run 'lapisctl help')\n", grp);
	return LAPIS_EXIT_SYNTAX_ERR;
}

/* ---- Atomic Stdin Batch (`tx batch -`) ---- */

static int split_ws_tokens(char *line, char **argv_out, int max_args)
{
	int argc = 0;
	char *p = line;
	while (*p) {
		while (*p && (*p == ' ' || *p == '\t')) p++;
		if (!*p) break;
		if (argc >= max_args) return -1;
		argv_out[argc++] = p;
		while (*p && *p != ' ' && *p != '\t') p++;
		if (*p) *p++ = '\0';
	}
	return argc;
}

static int run_tx_batch(const struct cli_opts *opts, const struct translated_cmd *tcmd)
{
	char body[LAPIS_CTL_MAX_LINE];
	size_t body_used = 0;
	int cmd_count = 0;
	int any_sensitive = 0;

	char *line = NULL;
	size_t line_cap = 0;
	ssize_t nread;
	while ((nread = getline(&line, &line_cap, stdin)) >= 0) {
		if (memchr(line, '\0', (size_t)nread) != NULL) {
			fprintf(stderr, "batch input contains NUL byte; rejected\n");
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		for (ssize_t i = 0; i < nread; i++) {
			if (line[i] == '\r') {
				fprintf(stderr, "batch input contains CR byte; rejected\n");
				free(line);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
		}
		while (nread > 0 && line[nread - 1] == '\n') line[--nread] = '\0';
		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (!*p || *p == '#') continue;
		if (strchr(p, '|')) {
			fprintf(stderr, "batch line contains forbidden '|' separator\n");
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		char *largv[96] = { NULL };
		int largc = split_ws_tokens(p, largv, 96);
		if (largc < 0) {
			fprintf(stderr, "batch line has too many tokens\n");
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (largc == 0) continue;

		struct translated_cmd item;
		int rc = translate_command(largc, largv, opts, &item);
		if (rc != LAPIS_EXIT_OK) {
			free(line);
			return rc;
		}
		if (item.bulk_path[0] != '\0') {
			fprintf(stderr, "bulk file/memfd commands cannot be used in tx batch\n");
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (strncmp(item.wire, "SET ", 4) != 0 || is_live_runtime_set_wire(item.wire)) {
			fprintf(stderr, "batch only accepts staged configuration commands (got '%s')\n", item.wire);
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (item.sensitive) any_sensitive = 1;
		size_t wlen = strlen(item.wire);
		size_t sep = cmd_count > 0 ? 1U : 0U;
		if (body_used + sep + wlen + 40 >= sizeof(body)) {
			fprintf(stderr, "batch exceeds maximum STAGE wire length (%d bytes)\n", LAPIS_CTL_MAX_LINE);
			free(line);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		if (sep) body[body_used++] = '|';
		memcpy(body + body_used, item.wire, wlen);
		body_used += wlen;
		body[body_used] = '\0';
		cmd_count++;
	}
	free(line);

	if (cmd_count == 0) {
		fprintf(stderr, "batch input is empty\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	uint64_t gen = tcmd->batch_gen;
	char *resp = NULL;
	size_t resp_len = 0;

	if (!tcmd->has_batch_gen) {
		if (opts->dry_run) {
			gen = 0;
		} else {
			int qrc = send_wire_command(opts, "GET running", 0, 0, &resp, &resp_len);
			if (qrc != LAPIS_EXIT_OK) {
				if (resp && resp_len > 0)
					(void)emit_daemon_response(opts, resp, resp_len, qrc);
				free(resp);
				return qrc;
			}
			const char *g = resp ? strstr(resp, "candidate_generation=") : NULL;
			if (!g) {
				free(resp);
				fprintf(stderr, "daemon GET running reply missing candidate_generation\n");
				return LAPIS_EXIT_DAEMON_ERR;
			}
			char *end = NULL;
			errno = 0;
			unsigned long long gv = strtoull(g + 21, &end, 10);
			if (errno || end == g + 21) {
				free(resp);
				fprintf(stderr, "invalid candidate_generation in GET running\n");
				return LAPIS_EXIT_DAEMON_ERR;
			}
			gen = (uint64_t)gv;
			free(resp);
			resp = NULL;
			resp_len = 0;
		}
	}

	char stage_wire[LAPIS_CTL_MAX_LINE];
	int sn = snprintf(stage_wire, sizeof(stage_wire), "STAGE %llu %s",
	                  (unsigned long long)gen, body);
	if (sn < 0 || (size_t)sn >= sizeof(stage_wire)) {
		fprintf(stderr, "STAGE command exceeds maximum wire length\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	int rc = send_wire_command(opts, stage_wire, 1, any_sensitive, &resp, &resp_len);
	if (!opts->dry_run && resp && resp_len > 0) {
		if (emit_daemon_response(opts, resp, resp_len, rc) != 0 && rc == LAPIS_EXIT_OK)
			rc = LAPIS_EXIT_DAEMON_ERR;
	}
	free(resp);
	return rc;
}

/* ---- Interactive REPL (`lapisctl shell`) ---- */

static int repl_color_enabled(const struct cli_opts *opts)
{
	if (!opts || !opts->use_color) return 0;
	if (no_color_active()) return 0;
	const char *term = getenv("TERM");
	if (term && !strcasecmp(term, "dumb")) return 0;
	return 1;
}

static int get_term_cols(void)
{
	struct winsize ws;
	memset(&ws, 0, sizeof(ws));
	if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
		return (int)ws.ws_col;
	return 80;
}

static int probe_wire_with_timeout(const struct cli_opts *base_opts, const char *wire_cmd,
                             char *resp_out, size_t resp_cap, size_t *resp_len_out, int timeout_ms)
{
	if (resp_out && resp_cap > 0) resp_out[0] = '\0';
	if (resp_len_out) *resp_len_out = 0;
	if (!base_opts || !wire_cmd || !resp_out || resp_cap < 2)
		return LAPIS_EXIT_DAEMON_ERR;
	struct cli_opts popts = *base_opts;
	popts.timeout_ms = timeout_ms;
	popts.dry_run = 0;
	popts.trace_wire = 0;

	size_t cmd_len = strlen(wire_cmd);
	if (cmd_len + 2 > LAPIS_CTL_MAX_LINE)
		return LAPIS_EXIT_SYNTAX_ERR;

	char frame[LAPIS_CTL_MAX_LINE];
	memcpy(frame, wire_cmd, cmd_len);
	frame[cmd_len] = '\n';
	frame[cmd_len + 1] = '\0';
	size_t frame_len = cmd_len + 1;

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return LAPIS_EXIT_CONNECT_TIMEOUT;

	struct timeval tv = {
		.tv_sec = popts.timeout_ms / 1000,
		.tv_usec = (popts.timeout_ms % 1000) * 1000,
	};
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(popts.sock_path) >= sizeof(addr.sun_path)) {
		close(fd);
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	strcpy(addr.sun_path, popts.sock_path);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return LAPIS_EXIT_CONNECT_TIMEOUT;
	}

	int send_err = 0;
	if (send_all_with_fd(fd, frame, frame_len, -1, 0, &send_err) != 0 || shutdown(fd, SHUT_WR) != 0) {
		close(fd);
		return LAPIS_EXIT_CONNECT_TIMEOUT;
	}

	size_t received = 0;
	while (received < resp_cap - 1) {
		ssize_t n = recv(fd, resp_out + received, resp_cap - 1 - received, 0);
		if (n == 0) break;
		if (n < 0) {
			if (errno == EINTR) continue;
			close(fd);
			resp_out[0] = '\0';
			return LAPIS_EXIT_CONNECT_TIMEOUT;
		}
		received += (size_t)n;
	}
	if (received == resp_cap - 1) {
		char extra = 0;
		ssize_t probe;
		do {
			probe = recv(fd, &extra, 1, 0);
		} while (probe < 0 && errno == EINTR);
		if (probe != 0) {
			close(fd);
			resp_out[0] = '\0';
			return LAPIS_EXIT_DAEMON_ERR;
		}
	}
	close(fd);
	if (!received || resp_out[received - 1] != '\n') {
		resp_out[0] = '\0';
		return LAPIS_EXIT_DAEMON_ERR;
	}
	resp_out[received] = '\0';
	if (resp_len_out) *resp_len_out = received;
	return classify_daemon_reply(wire_cmd, resp_out);
}

static int probe_wire_silent(const struct cli_opts *opts, const char *wire_cmd,
                             char *resp_out, size_t resp_cap, size_t *resp_len_out)
{
	return probe_wire_with_timeout(opts, wire_cmd, resp_out, resp_cap, resp_len_out, 300);
}

static int extract_kv_token(const char *resp, const char *key, char *dst, size_t cap)
{
	if (!resp || !key || !dst || cap == 0) return 0;
	size_t klen = strlen(key);
	const char *p = resp;
	while ((p = strstr(p, key)) != NULL) {
		int boundary = (p == resp || p[-1] == ' ' || p[-1] == '\t' || p[-1] == '\n');
		if (boundary && p[klen] == '=') {
			const char *v = p + klen + 1;
			size_t i = 0;
			while (v[i] && v[i] != ' ' && v[i] != '\t' && v[i] != '\n' && v[i] != '\r' && i + 1 < cap) {
				dst[i] = v[i];
				i++;
			}
			dst[i] = '\0';
			sanitize_tty_str_inplace(dst);
			return i > 0;
		}
		p += klen;
	}
	return 0;
}

static int extract_json_str(const char *resp, const char *key, char *dst, size_t cap)
{
	if (!resp || !key || !dst || cap == 0) return 0;
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;
	const char *p = strstr(resp, pat);
	if (!p) return 0;
	p += pn;
	size_t i = 0;
	while (p[i] && p[i] != '"' && p[i] != '\n' && i + 1 < cap) {
		dst[i] = p[i];
		i++;
	}
	dst[i] = '\0';
	sanitize_tty_str_inplace(dst);
	return i > 0;
}

static int extract_json_bool(const char *resp, const char *key, int *out)
{
	if (!resp || !key || !out) return 0;
	char pat[64];
	int pn = snprintf(pat, sizeof(pat), "\"%s\":", key);
	if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;
	const char *p = strstr(resp, pat);
	if (!p) return 0;
	p += pn;
	while (*p == ' ' || *p == '\t') p++;
	if (!strncmp(p, "true", 4)) { *out = 1; return 1; }
	if (!strncmp(p, "false", 5)) { *out = 0; return 1; }
	return 0;
}

struct repl_banner_state {
	int dry_run;
	int connected;
	int pending_confirm;
	int attached;
	char topology[32];
	char out_if[48];
	char in_if[48];
	char xdp_mode[32];
	char engine_mode[64];
	char rev_str[32];
	char cand_state[32];
};

static void probe_repl_state(const struct cli_opts *opts, struct repl_banner_state *st)
{
	memset(st, 0, sizeof(*st));
	if (opts->dry_run) {
		st->dry_run = 1;
		return;
	}

	char resp[LAPIS_CTL_MAX_RESPONSE];
	size_t rlen = 0;
	if (probe_wire_silent(opts, "STATUS", resp, sizeof(resp), &rlen) != LAPIS_EXIT_OK)
		return;

	st->connected = 1;
	char val[64];
	if (!extract_kv_token(resp, "topology", st->topology, sizeof(st->topology)))
		snprintf(st->topology, sizeof(st->topology), "inline");

	if (extract_kv_token(resp, "attached", val, sizeof(val)) && !strcmp(val, "yes"))
		st->attached = 1;
	(void)extract_kv_token(resp, "out", st->out_if, sizeof(st->out_if));
	(void)extract_kv_token(resp, "in", st->in_if, sizeof(st->in_if));
	if (extract_kv_token(resp, "pending_confirm", val, sizeof(val)) && !strcmp(val, "1"))
		st->pending_confirm = 1;
	if (extract_kv_token(resp, "xdp_out", val, sizeof(val)) && strcmp(val, "none") != 0)
		snprintf(st->xdp_mode, sizeof(st->xdp_mode), "%.31s", val);

	char dmode[32] = "", meng[32] = "";
	(void)extract_kv_token(resp, "v5_mode", dmode, sizeof(dmode));
	(void)extract_kv_token(resp, "macro_engine", meng, sizeof(meng));
	if (dmode[0] && meng[0])
		snprintf(st->engine_mode, sizeof(st->engine_mode), "%s/%s", dmode, meng);
	else if (dmode[0])
		snprintf(st->engine_mode, sizeof(st->engine_mode), "%s", dmode);
	else
		snprintf(st->engine_mode, sizeof(st->engine_mode), "n/a");

	if (probe_wire_silent(opts, "GET kernel json", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		if (extract_json_str(resp, "xdp_mode", val, sizeof(val)))
			snprintf(st->xdp_mode, sizeof(st->xdp_mode), "%.31s", val);
		int pc = 0;
		if (extract_json_bool(resp, "pending_confirm", &pc) && pc)
			st->pending_confirm = 1;
	}
	if (!st->xdp_mode[0])
		snprintf(st->xdp_mode, sizeof(st->xdp_mode), "%s", st->attached ? "active" : "detached");

	int dirty = 0;
	if (probe_wire_silent(opts, "GET running", resp, sizeof(resp), &rlen) == LAPIS_EXIT_OK) {
		if (extract_kv_token(resp, "running_revision", val, sizeof(val)))
			snprintf(st->rev_str, sizeof(st->rev_str), "#%.30s", val);
		if (extract_kv_token(resp, "pending_confirm", val, sizeof(val)) && !strcmp(val, "1"))
			st->pending_confirm = 1;
		char rgen_s[32] = "", cgen_s[32] = "";
		uint64_t rgen = 0, cgen = 0;
		if (extract_kv_token(resp, "running_gen", rgen_s, sizeof(rgen_s)) &&
		    extract_kv_token(resp, "candidate_generation", cgen_s, sizeof(cgen_s)) &&
		    parse_u64_dec_str(rgen_s, 0, UINT64_MAX, &rgen) == 0 &&
		    parse_u64_dec_str(cgen_s, 0, UINT64_MAX, &cgen) == 0 &&
		    cgen > rgen) {
			dirty = 1;
		}
	}
	if (!st->rev_str[0])
		snprintf(st->rev_str, sizeof(st->rev_str), "n/a");
	if (st->pending_confirm)
		snprintf(st->cand_state, sizeof(st->cand_state), "pending-confirm");
	else if (dirty)
		snprintf(st->cand_state, sizeof(st->cand_state), "dirty");
	else
		snprintf(st->cand_state, sizeof(st->cand_state), "clean");
}

static void logo_pixel_rgb(char ch, int y, int *r, int *g, int *b)
{
	double t = (double)y / 10.0;
	if (ch == 'W') {
		*r = 248; *g = 250; *b = 252;
	} else if (ch == 'C') {
		/* Burnt Copper middle layer (#F97316 -> #EA580C) */
		*r = 249 - (int)(t * 15.0 + 0.5);
		*g = 132 - (int)(t * 34.0 + 0.5);
		*b = 36 - (int)(t * 18.0 + 0.5);
	} else {
		/* Deep Terracotta bottom layer (#9A3412 -> #7C2D12) */
		*r = 166 - (int)(t * 36.0 + 0.5);
		*g = 62 - (int)(t * 22.0 + 0.5);
		*b = 22 - (int)(t * 8.0 + 0.5);
	}
	if (*r < 0) *r = 0;
	if (*r > 255) *r = 255;
	if (*g < 0) *g = 0;
	if (*g > 255) *g = 255;
	if (*b < 0) *b = 0;
	if (*b > 255) *b = 255;
}

static void print_repl_banner(const struct cli_opts *opts, const struct repl_banner_state *st, int cols)
{
	static const char *const grid[11] = {
		"......W......",
		"....WWWWW....",
		"..WWWWWWWWW..",
		".WWWWWWWWWWW.",
		"...WWWWWWW...",
		".CC..WWW..CC.",
		"..CCCCCCCCC..",
		".BB..CCC..BB.",
		"..BBBBBBBBB..",
		"....BBBBB....",
		"......B......",
	};
	int color = repl_color_enabled(opts);

	char info[5][320];
	snprintf(info[0], sizeof(info[0]), "LAPIS eBPF/XDP DDoS Mitigation");

	if (st->dry_run) {
		snprintf(info[1], sizeof(info[1]), "Daemon: dry-run");
		snprintf(info[2], sizeof(info[2]), "Dataplane: dry-run (socket probe skipped)");
		snprintf(info[3], sizeof(info[3]), "Revision: n/a \xc2\xb7 Candidate: n/a");
	} else if (st->connected) {
		snprintf(info[1], sizeof(info[1]), "Daemon: connected");

		char topo_if[160];
		if (st->attached && st->out_if[0] && strcmp(st->out_if, "none") != 0) {
			if (strcmp(st->topology, "host") != 0 && st->in_if[0] && strcmp(st->in_if, "none") != 0)
				snprintf(topo_if, sizeof(topo_if), "%s (%s/%s)", st->topology, st->out_if, st->in_if);
			else
				snprintf(topo_if, sizeof(topo_if), "%s (%s)", st->topology, st->out_if);
		} else {
			snprintf(topo_if, sizeof(topo_if), "%s (detached)", st->topology[0] ? st->topology : "inline");
		}
		snprintf(info[2], sizeof(info[2]), "Dataplane: %s \xc2\xb7 XDP %s \xc2\xb7 %s",
		         topo_if, st->xdp_mode, st->engine_mode);
		snprintf(info[3], sizeof(info[3]), "Revision: %s \xc2\xb7 Candidate: %s",
		         st->rev_str, st->cand_state);
	} else {
		snprintf(info[1], sizeof(info[1]), "Daemon: offline");
		snprintf(info[2], sizeof(info[2]), "Dataplane: offline");
		snprintf(info[3], sizeof(info[3]), "Revision: n/a \xc2\xb7 Candidate: n/a");
	}
	snprintf(info[4], sizeof(info[4]), "'?' help \xc2\xb7 Tab complete \xc2\xb7 Ctrl+D exit");
	for (int bi = 0; bi < 5; bi++)
		sanitize_tty_str_inplace(info[bi]);

	fputc('\n', stdout);
	for (int row = 0; row < 6; row++) {
		int top_y = row * 2;
		int bot_y = row * 2 + 1;
		fputc(' ', stdout);
		for (int x = 0; x < 13; x++) {
			char tc = grid[top_y][x];
			char bc = (bot_y < 11) ? grid[bot_y][x] : '.';
			if (tc == '.' && bc == '.') {
				fputc(' ', stdout);
			} else if (tc != '.' && bc == '.') {
				if (color) {
					int r, g, b;
					logo_pixel_rgb(tc, top_y, &r, &g, &b);
					fprintf(stdout, "\033[38;2;%d;%d;%dm\xe2\x96\x80\033[0m", r, g, b);
				} else {
					fputs("\xe2\x96\x80", stdout);
				}
			} else if (tc == '.' && bc != '.') {
				if (color) {
					int r, g, b;
					logo_pixel_rgb(bc, bot_y, &r, &g, &b);
					fprintf(stdout, "\033[38;2;%d;%d;%dm\xe2\x96\x84\033[0m", r, g, b);
				} else {
					fputs("\xe2\x96\x84", stdout);
				}
			} else {
				if (color) {
					int tr, tg, tb, br, bg, bb;
					logo_pixel_rgb(tc, top_y, &tr, &tg, &tb);
					logo_pixel_rgb(bc, bot_y, &br, &bg, &bb);
					if (tr == br && tg == bg && tb == bb) {
						fprintf(stdout, "\033[38;2;%d;%d;%dm\xe2\x96\x88\033[0m", tr, tg, tb);
					} else {
						fprintf(stdout, "\033[38;2;%d;%d;%d;48;2;%d;%d;%dm\xe2\x96\x80\033[0m",
						        tr, tg, tb, br, bg, bb);
					}
				} else {
					fputs("\xe2\x96\x88", stdout);
				}
			}
		}
		if (row < 5) {
			fputs("  ", stdout);
			if (color) {
				if (row == 0)
					fprintf(stdout, "\033[1;38;2;248;250;252m%s\033[0m", info[row]);
				else if (row == 3 && st->pending_confirm)
					fprintf(stdout, "\033[1;33m%s\033[0m", info[row]);
				else if (row == 4)
					fprintf(stdout, "\033[90m%s\033[0m", info[row]);
				else
					fputs(info[row], stdout);
			} else {
				fputs(info[row], stdout);
			}
		}
		fputc('\n', stdout);
	}

	if (st->pending_confirm) {
		if (color)
			fputs(" \033[1;33m\xe2\x94\x83\033[0m \033[33mPending confirm active \xe2\x80\x94 run 'tx confirm' or 'tx rollback'.\033[0m\n", stdout);
		else
			fputs(" \xe2\x94\x83 Pending confirm active \xe2\x80\x94 run 'tx confirm' or 'tx rollback'.\n", stdout);
	} else {
		if (color)
			fputs(" \033[38;2;249;115;22m\xe2\x94\x83\033[0m \033[90mTip: 'ddos' & 'acl' changes are staged \xe2\x80\x94 run 'tx validate' then 'tx commit'.\033[0m\n", stdout);
		else
			fputs(" \xe2\x94\x83 Tip: 'ddos' & 'acl' changes are staged \xe2\x80\x94 run 'tx validate' then 'tx commit'.\n", stdout);
	}

	int rule_len = cols < 80 ? cols : 80;
	if (color) fputs("\033[90m", stdout);
	for (int i = 0; i < rule_len; i++) fputs("\xe2\x94\x80", stdout);
	if (color) fputs("\033[0m", stdout);
	fputc('\n', stdout);
	fflush(stdout);
}

static char *repl_hints(const char *buf, int *color, int *bold)
{
	static const size_t REPL_HINT_MAX_LEN = 48;
	static char hint_buf[256];
	if (!buf || !buf[0]) return NULL;
	*color = g_repl_use_color ? 90 : -1;
	*bold = 0;
	const char *p = buf;
	while (*p == ' ') p++;
	if (!*p) return NULL;

	/* Build effective command string including REPL group context if applicable */
	char eff[256];
	char first_tok[32] = "";
	size_t flen = 0;
	while (p[flen] && p[flen] != ' ' && flen + 1 < sizeof(first_tok)) {
		first_tok[flen] = p[flen];
		flen++;
	}
	first_tok[flen] = '\0';

	int is_builtin = !strcmp(first_tok, "..") || !strcmp(first_tok, "exit") ||
	                 !strcmp(first_tok, "quit") || !strcmp(first_tok, "help") ||
	                 !strcmp(first_tok, "clear") || !strcmp(first_tok, "?") ||
	                 !strcmp(first_tok, "use");
	if (is_builtin) return NULL;

	if (g_repl_group[0] && (cli_registry_find(g_repl_group, first_tok) != NULL || !cli_registry_has_group(first_tok))) {
		snprintf(eff, sizeof(eff), "%s %s", g_repl_group, p);
	} else {
		snprintf(eff, sizeof(eff), "%s", p);
	}

	size_t eff_len = strlen(eff);
	const char *rem = NULL;

	/* Parse first two words of eff and trailing space state */
	char w1[32] = "", w2[32] = "";
	const char *q = eff;
	size_t w1len = 0, w2len = 0;
	while (q[w1len] && q[w1len] != ' ' && w1len + 1 < sizeof(w1)) { w1[w1len] = q[w1len]; w1len++; }
	w1[w1len] = '\0';
	q += w1len;
	int has_space_after_w1 = (*q == ' ');
	while (*q == ' ') q++;
	while (q[w2len] && q[w2len] != ' ' && w2len + 1 < sizeof(w2)) { w2[w2len] = q[w2len]; w2len++; }
	w2[w2len] = '\0';
	q += w2len;
	int has_space_after_w2 = (*q == ' ');

	if (!has_space_after_w1) {
		/* Partial group name at root; return NULL once group name is complete */
		if (g_repl_group[0] || cli_registry_has_group(w1))
			return NULL;
		const char *prev_grp = NULL;
		for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
			const char *g = CLI_REGISTRY[i].group;
			if (!strcmp(g, "shell") || (prev_grp && !strcmp(prev_grp, g))) continue;
			prev_grp = g;
			if (!strncmp(g, w1, w1len) && g[w1len] != '\0') {
				rem = g + w1len;
				break;
			}
		}
	} else if (!w2[0]) {
		/* Complete group followed by space without verb prefix: stay quiet */
		return NULL;
	} else if (!has_space_after_w2) {
		/* Partial verb name: suggest only remainder of verb name, never full usage */
		if (!cli_registry_has_group(w1) || cli_registry_find(w1, w2))
			return NULL;
		for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
			if (!strcmp(CLI_REGISTRY[i].group, w1) &&
			    !strncmp(CLI_REGISTRY[i].verb, w2, w2len) &&
			    CLI_REGISTRY[i].verb[w2len] != '\0') {
				rem = CLI_REGISTRY[i].verb + w2len;
				break;
			}
		}
	} else {
		/* Exact group + verb followed by space: show truncated args/usage or arg_hint */
		const struct cli_cmd_spec *spec = cli_registry_find(w1, w2);
		if (spec) {
			if (spec->usage && !strncmp(spec->usage, eff, eff_len) && spec->usage[eff_len] != '\0') {
				rem = spec->usage + eff_len;
			} else if (spec->arg_hints && eff[eff_len - 1] != ' ') {
				const char *last_sp = strrchr(eff, ' ');
				if (last_sp) {
					const char *cur = last_sp + 1;
					size_t cur_len = strlen(cur);
					if (cur_len > 0) {
						char ah[1024];
						snprintf(ah, sizeof(ah), "%s", spec->arg_hints);
						char *save = NULL;
						for (char *tok = strtok_r(ah, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
							if (!strncmp(tok, cur, cur_len) && tok[cur_len] != '\0') {
								rem = tok + cur_len;
								snprintf(hint_buf, sizeof(hint_buf), "%s", rem);
								return hint_buf;
							}
						}
					}
				}
			}
		}
	}

	if (!rem || !rem[0]) return NULL;
	size_t rlen = strlen(rem);
	if (rlen > REPL_HINT_MAX_LEN) {
		size_t cut = REPL_HINT_MAX_LEN - 3;
		while (cut > 0 && rem[cut - 1] == ' ') cut--;
		snprintf(hint_buf, sizeof(hint_buf), "%.*s...", (int)cut, rem);
	} else {
		snprintf(hint_buf, sizeof(hint_buf), "%s", rem);
	}
	return hint_buf;
}

static void repl_completion(const char *buf, linenoiseCompletions *lc)
{
	if (!buf) return;

	const char *p = buf;
	while (*p == ' ') p++;

	const char *sp1 = strchr(p, ' ');

	/* Token 0: no space after first token yet */
	if (!sp1) {
		size_t prefix_len = (size_t)(p - buf);
		const char *cur = p;
		size_t cur_len = strlen(cur);

		/* Inside a group sub-context (lapis/inspect>), complete builtins + verbs */
		if (g_repl_group[0]) {
			const char *builtins[] = { "..", "exit", "quit", "help", "clear" };
			for (size_t i = 0; i < sizeof(builtins) / sizeof(builtins[0]); i++) {
				if (!strncmp(builtins[i], cur, cur_len)) {
					char cand[256];
					snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, builtins[i]);
					linenoiseAddCompletion(lc, cand);
				}
			}
			for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
				if (!strcmp(CLI_REGISTRY[i].group, g_repl_group) &&
				    !strncmp(CLI_REGISTRY[i].verb, cur, cur_len)) {
					char cand[256];
					snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, CLI_REGISTRY[i].verb);
					linenoiseAddCompletion(lc, cand);
				}
			}
			return;
		}

		const char *builtins[] = { "use", "help", "quit", "exit", "clear" };
		for (size_t i = 0; i < sizeof(builtins) / sizeof(builtins[0]); i++) {
			if (!strncmp(builtins[i], cur, cur_len)) {
				char cand[256];
				snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, builtins[i]);
				linenoiseAddCompletion(lc, cand);
			}
		}
		const char *prev_grp = NULL;
		for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
			const char *g = CLI_REGISTRY[i].group;
			if (!strcmp(g, "shell") || (prev_grp && !strcmp(prev_grp, g))) continue;
			prev_grp = g;
			if (!strcmp(g, "help")) continue;
			if (!strncmp(g, cur, cur_len)) {
				char cand[256];
				snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, g);
				linenoiseAddCompletion(lc, cand);
			}
		}
		return;
	}

	/* Extract first word (w1) */
	char w1[32] = "";
	size_t w1len = (size_t)(sp1 - p);
	if (w1len >= sizeof(w1)) w1len = sizeof(w1) - 1;
	memcpy(w1, p, w1len);
	w1[w1len] = '\0';

	const char *after_w1 = sp1;
	while (*after_w1 == ' ') after_w1++;

	const char *last_sp = strrchr(buf, ' ');
	size_t prefix_len = (size_t)(last_sp - buf) + 1;
	const char *cur = last_sp + 1;
	size_t cur_len = strlen(cur);

	/* Root context: distinguish verb position (no space after w2) vs argument position */
	if (!g_repl_group[0]) {
		const char *sp2 = strchr(after_w1, ' ');
		if (!sp2) {
			if (!strcmp(w1, "use")) {
				const char *prev_grp = NULL;
				for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
					const char *g = CLI_REGISTRY[i].group;
					if (!strcmp(g, "shell") || !strcmp(g, "help") || (prev_grp && !strcmp(prev_grp, g)))
						continue;
					prev_grp = g;
					if (!strncmp(g, cur, cur_len)) {
						char cand[256];
						snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, g);
						linenoiseAddCompletion(lc, cand);
					}
				}
				return;
			}
			if (!strcmp(w1, "help")) {
				const char *prev_grp = NULL;
				for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
					const char *g = CLI_REGISTRY[i].group;
					if (prev_grp && !strcmp(prev_grp, g)) continue;
					prev_grp = g;
					if (!strncmp(g, cur, cur_len)) {
						char cand[256];
						snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, g);
						linenoiseAddCompletion(lc, cand);
					}
				}
				return;
			}
			for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
				if (!strcmp(CLI_REGISTRY[i].group, w1) &&
				    !strncmp(CLI_REGISTRY[i].verb, cur, cur_len)) {
					char cand[256];
					snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, CLI_REGISTRY[i].verb);
					linenoiseAddCompletion(lc, cand);
				}
			}
			return;
		}

		/* Argument position after w1 and w2 */
		char w2[32] = "";
		size_t w2len = (size_t)(sp2 - after_w1);
		if (w2len >= sizeof(w2)) w2len = sizeof(w2) - 1;
		memcpy(w2, after_w1, w2len);
		w2[w2len] = '\0';

		if (!strcmp(w1, "help")) {
			const char *after_w2 = sp2;
			while (*after_w2 == ' ') after_w2++;
			if (!strchr(after_w2, ' ')) {
				for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
					if (!strcmp(CLI_REGISTRY[i].group, w2) &&
					    !strncmp(CLI_REGISTRY[i].verb, cur, cur_len)) {
						char cand[256];
						snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, CLI_REGISTRY[i].verb);
						linenoiseAddCompletion(lc, cand);
					}
				}
			}
			return;
		}

		const struct cli_cmd_spec *spec = cli_registry_find(w1, w2);
		if (spec && spec->arg_hints) {
			char hints[1024];
			snprintf(hints, sizeof(hints), "%s", spec->arg_hints);
			char *save = NULL;
			for (char *tok = strtok_r(hints, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
				if (!strncmp(tok, cur, cur_len)) {
					char cand[512];
					snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, tok);
					linenoiseAddCompletion(lc, cand);
				}
			}
		}
		return;
	}

	/* Sub-context with space after w1: argument position for (g_repl_group, w1) */
	const struct cli_cmd_spec *spec = cli_registry_find(g_repl_group, w1);
	if (spec && spec->arg_hints) {
		char hints[1024];
		snprintf(hints, sizeof(hints), "%s", spec->arg_hints);
		char *save = NULL;
		for (char *tok = strtok_r(hints, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
			if (!strncmp(tok, cur, cur_len)) {
				char cand[512];
				snprintf(cand, sizeof(cand), "%.*s%s", (int)prefix_len, buf, tok);
				linenoiseAddCompletion(lc, cand);
			}
		}
	}
}

static void print_repl_root_help(const char *prefix, int use_only)
{
	static const struct { const char *name; const char *desc; int enterable; } groups[] = {
		{ "inspect", "Show live state, counters, and config", 1 },
		{ "ddos",    "Configure staged DDoS and ML policy", 1 },
		{ "acl",     "Configure ACL rules, sets, and schedules", 1 },
		{ "net",     "Attach XDP interfaces and services", 1 },
		{ "block",   "Manage live IP and port blocks", 1 },
		{ "tx",      "Validate, commit, confirm, or roll back", 1 },
		{ "help",    "Show group or command reference", 0 },
	};
	static const struct { const char *name; const char *desc; } builtins[] = {
		{ "use",     "Enter group context (use <group>)" },
		{ "clear",   "Clear terminal screen" },
		{ "quit",    "Exit interactive shell" },
		{ "exit",    "Exit interactive shell" },
	};
	size_t plen = prefix ? strlen(prefix) : 0;
	int matched = 0;

	if (!plen) {
		fprintf(stdout, "Groups:\n");
		for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
			if (use_only && !groups[i].enterable) continue;
			fprintf(stdout, "  %-10s %s\n", groups[i].name, groups[i].desc);
		}
		if (!use_only) {
			fprintf(stdout, "Builtins:\n");
			for (size_t i = 0; i < sizeof(builtins) / sizeof(builtins[0]); i++)
				fprintf(stdout, "  %-10s %s\n", builtins[i].name, builtins[i].desc);
		}
		return;
	}

	for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
		if (use_only && !groups[i].enterable) continue;
		if (!strncmp(groups[i].name, prefix, plen)) {
			fprintf(stdout, "  %-10s %s\n", groups[i].name, groups[i].desc);
			matched++;
		}
	}
	if (!use_only) {
		for (size_t i = 0; i < sizeof(builtins) / sizeof(builtins[0]); i++) {
			if (!strncmp(builtins[i].name, prefix, plen)) {
				fprintf(stdout, "  %-10s %s\n", builtins[i].name, builtins[i].desc);
				matched++;
			}
		}
	}
	if (!matched)
		fprintf(stdout, "  (no matching commands for '%s')\n", prefix);
}

static void print_repl_group_verbs_help(const char *group, const char *prefix, int include_subctx_builtins)
{
	static const struct { const char *name; const char *desc; } sub_builtins[] = {
		{ "..",    "Return to root prompt" },
		{ "exit",  "Return to root prompt" },
		{ "quit",  "Exit interactive shell" },
		{ "help",  "Show command reference" },
		{ "clear", "Clear terminal screen" },
	};
	size_t plen = prefix ? strlen(prefix) : 0;
	int matched = 0;

	if (!plen) {
		fprintf(stdout, "Group: %s\n", group);
		for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
			const struct cli_cmd_spec *s = &CLI_REGISTRY[i];
			if (strcmp(s->group, group)) continue;
			fprintf(stdout, "  %-18s %s\n", s->verb, s->summary);
		}
		if (include_subctx_builtins) {
			fprintf(stdout, "Builtins:\n");
			for (size_t i = 0; i < sizeof(sub_builtins) / sizeof(sub_builtins[0]); i++)
				fprintf(stdout, "  %-18s %s\n", sub_builtins[i].name, sub_builtins[i].desc);
		}
		return;
	}

	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const struct cli_cmd_spec *s = &CLI_REGISTRY[i];
		if (strcmp(s->group, group)) continue;
		if (!strncmp(s->verb, prefix, plen)) {
			fprintf(stdout, "  %-18s %s\n      %s\n", s->verb, s->summary, s->usage);
			matched++;
		}
	}
	if (include_subctx_builtins) {
		for (size_t i = 0; i < sizeof(sub_builtins) / sizeof(sub_builtins[0]); i++) {
			if (!strncmp(sub_builtins[i].name, prefix, plen)) {
				fprintf(stdout, "  %-18s %s\n", sub_builtins[i].name, sub_builtins[i].desc);
				matched++;
			}
		}
	}
	if (!matched)
		fprintf(stdout, "  (no matching commands in '%s' for '%s')\n", group, prefix);
}

static void print_repl_verb_arg_help(const struct cli_cmd_spec *spec, const char *cur_prefix)
{
	if (cur_prefix && cur_prefix[0] && spec->arg_hints) {
		size_t plen = strlen(cur_prefix);
		char hints[1024];
		snprintf(hints, sizeof(hints), "%s", spec->arg_hints);
		char *save = NULL;
		int matched = 0;
		for (char *tok = strtok_r(hints, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
			if (!strncmp(tok, cur_prefix, plen)) {
				if (!matched)
					fprintf(stdout, "Arguments for '%s %s':\n", spec->group, spec->verb);
				fprintf(stdout, "  %s\n", tok);
				matched++;
			}
		}
		if (matched) {
			fprintf(stdout, "Usage: %s\n", spec->usage);
			return;
		}
	}
	(void)print_group_or_verb_help(stdout, spec->group, spec->verb, NULL);
}

static void repl_instant_help(const char *buf)
{
	size_t blen = buf ? strlen(buf) : 0;
	int trailing_space = (blen > 0 && (buf[blen - 1] == ' ' || buf[blen - 1] == '\t'));

	char copy[LAPIS_CTL_MAX_LINE];
	snprintf(copy, sizeof(copy), "%s", buf ? buf : "");

	char *toks[32];
	int ntok = split_ws_tokens(copy, toks, 32);
	if (ntok < 0) {
		fprintf(stdout, "  (too many tokens)\n");
		return;
	}

	if (!g_repl_group[0] && ntok >= 1 && !strcmp(toks[0], "shell")) {
		fprintf(stdout, "  (already inside lapisctl shell)\n");
		return;
	}

	/* Sub-context (e.g. lapis/inspect>) */
	if (g_repl_group[0]) {
		if (ntok == 0) {
			print_repl_group_verbs_help(g_repl_group, "", 1);
			return;
		}
		if (ntok == 1 && !trailing_space) {
			print_repl_group_verbs_help(g_repl_group, toks[0], 1);
			return;
		}
		if (!strcmp(toks[0], "help")) {
			if (ntok == 1) print_repl_root_help("", 0);
			else if (ntok == 2 && !trailing_space) print_repl_root_help(toks[1], 0);
			else if (cli_registry_has_group(toks[1]))
				print_repl_group_verbs_help(toks[1], (ntok >= 3 && !trailing_space) ? toks[2] : "", 0);
			else
				fprintf(stdout, "  unknown command group '%s'\n", toks[1]);
			return;
		}
		const struct cli_cmd_spec *spec = cli_registry_find(g_repl_group, toks[0]);
		if (spec) {
			if (ntok == 1) {
				(void)print_group_or_verb_help(stdout, g_repl_group, toks[0], NULL);
			} else if (!trailing_space) {
				print_repl_verb_arg_help(spec, toks[ntok - 1]);
			} else {
				const char *sv = (ntok == 2 && spec->subverbs && subverb_in_list(spec->subverbs, toks[1]))
				                 ? toks[1] : NULL;
				(void)print_group_or_verb_help(stdout, g_repl_group, toks[0], sv);
			}
			return;
		}
		fprintf(stdout, "  unknown verb '%s' in group '%s'\n", toks[0], g_repl_group);
		return;
	}

	/* Root context (lapis>) */
	if (ntok == 0) {
		print_repl_root_help("", 0);
		return;
	}
	if (ntok == 1 && !trailing_space) {
		print_repl_root_help(toks[0], 0);
		return;
	}
	if (!strcmp(toks[0], "use")) {
		if (ntok == 1) print_repl_root_help("", 1);
		else if (ntok == 2 && !trailing_space) print_repl_root_help(toks[1], 1);
		else fprintf(stdout, "Usage: use <group>\n");
		return;
	}
	if (!strcmp(toks[0], "help")) {
		if (ntok == 1) print_repl_root_help("", 0);
		else if (ntok == 2 && !trailing_space) print_repl_root_help(toks[1], 0);
		else if (cli_registry_has_group(toks[1]))
			print_repl_group_verbs_help(toks[1], (ntok >= 3 && !trailing_space) ? toks[2] : "", 0);
		else
			fprintf(stdout, "  unknown command group '%s'\n", toks[1]);
		return;
	}
	if (!cli_registry_has_group(toks[0])) {
		fprintf(stdout, "  unknown command group '%s'\n", toks[0]);
		return;
	}
	if (ntok == 1) {
		/* e.g. "inspect ?" */
		print_repl_group_verbs_help(toks[0], "", 0);
		return;
	}
	if (ntok == 2 && !trailing_space) {
		/* e.g. "inspect st?" */
		print_repl_group_verbs_help(toks[0], toks[1], 0);
		return;
	}
	const struct cli_cmd_spec *spec = cli_registry_find(toks[0], toks[1]);
	if (!spec) {
		fprintf(stdout, "  unknown verb '%s' in group '%s'\n", toks[1], toks[0]);
		return;
	}
	if (!trailing_space) {
		print_repl_verb_arg_help(spec, toks[ntok - 1]);
	} else {
		const char *sv = (ntok == 3 && spec->subverbs && subverb_in_list(spec->subverbs, toks[2]))
		                 ? toks[2] : NULL;
		(void)print_group_or_verb_help(stdout, toks[0], toks[1], sv);
	}
}

static int is_dev_null_path(const char *path)
{
	if (!path || !*path) return 0;
	if (!strcmp(path, "/dev/null")) return 1;
	struct stat st, nst;
	if (stat(path, &st) == 0 && S_ISCHR(st.st_mode) &&
	    stat("/dev/null", &nst) == 0 && S_ISCHR(nst.st_mode) &&
	    st.st_rdev == nst.st_rdev)
		return 1;
	return 0;
}


struct lapis_startup_cfg {
	char topology[16];
	char out_if[32];
	char in_if[32];
	char xdp_mode[16];
	int exists;
	int managed;
};

static int topology_request(const struct cli_opts *opts, const char *command,
                            struct lapis_startup_cfg *cfg, int timeout_ms)
{
	struct cli_opts local = *opts;
	const char *socket_path = getenv("LAPIS_TOPOLOGY_SOCKET");
	if (!socket_path || !socket_path[0])
		socket_path = "/run/lapis-topology.sock";
	if (strlen(socket_path) >= sizeof(local.sock_path))
		return LAPIS_EXIT_SYNTAX_ERR;
	strcpy(local.sock_path, socket_path);

	char reply[1024];
	int rc = probe_wire_with_timeout(&local, command, reply, sizeof(reply), NULL, timeout_ms);
	if (!strncmp(reply, "ERR ", 4)) {
		char *detail = strchr(reply + 4, ' ');
		fprintf(stderr, "%s", detail ? detail + 1 : reply);
		if (!strncmp(reply, "ERR 400 ", 8)) return LAPIS_EXIT_SYNTAX_ERR;
		if (!strncmp(reply, "ERR 409 ", 8)) return LAPIS_EXIT_TX_CONFLICT;
		return LAPIS_EXIT_DAEMON_ERR;
	}
	if (rc != LAPIS_EXIT_OK || strncmp(reply, "OK ", 3)) {
		fprintf(stderr, "Could not reach the LAPIS startup topology service. Check lapis-topology.socket and local permissions.\n");
		return rc == LAPIS_EXIT_OK ? LAPIS_EXIT_DAEMON_ERR : rc;
	}
	char source[16] = "";
	if (!extract_kv_token(reply, "topology", cfg->topology, sizeof(cfg->topology)) ||
	    !extract_kv_token(reply, "out_if", cfg->out_if, sizeof(cfg->out_if)) ||
	    !extract_kv_token(reply, "in_if", cfg->in_if, sizeof(cfg->in_if)) ||
	    !extract_kv_token(reply, "xdp_mode", cfg->xdp_mode, sizeof(cfg->xdp_mode)) ||
	    !extract_kv_token(reply, "source", source, sizeof(source)))
		return LAPIS_EXIT_DAEMON_ERR;
	cfg->exists = strcmp(source, "unknown") != 0;
	cfg->managed = !strcmp(source, "managed");
	if (!strcmp(cfg->out_if, "-")) cfg->out_if[0] = '\0';
	if (!strcmp(cfg->in_if, "-")) cfg->in_if[0] = '\0';
	return LAPIS_EXIT_OK;
}

static void print_json_escaped_str(const char *s)
{
	putchar('"');
	if (s) {
		for (; *s; s++) {
			unsigned char c = (unsigned char)*s;
			if (c == '"' || c == '\\') { putchar('\\'); putchar((int)c); }
			else if (c == '\n') fputs("\\n", stdout);
			else if (c == '\r') fputs("\\r", stdout);
			else if (c == '\t') fputs("\\t", stdout);
			else if (c < 0x20) printf("\\u%04x", (unsigned)c);
			else putchar((int)c);
		}
	}
	putchar('"');
}

static int run_net_topology(const struct cli_opts *opts, const struct translated_cmd *tcmd)
{
	if (strcmp(tcmd->topo_subverb, "show") && strcmp(opts->sock_path, LAPIS_CTL_DEFAULT_SOCKET)) {
		fprintf(stderr, "Startup topology configures only the system LAPIS service.\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	struct lapis_startup_cfg cfg = {0};
	if (!strcmp(tcmd->topo_subverb, "show")) {
		int rc = topology_request(opts, "GET", &cfg, 4000);
		if (rc != LAPIS_EXIT_OK) return rc;
		const char *env_path = cfg.managed ? "/etc/lapis/lapisd-topology.env" : "/etc/lapis/lapisd.env";
		char sbuf[LAPIS_CTL_MAX_RESPONSE];
		size_t slen = 0;
		char run_topo[32] = "offline", run_out[32] = "", run_in[32] = "", run_policy[16] = "";
		int running = 0, attached = 0;
		if (probe_wire_silent(opts, "STATUS", sbuf, sizeof(sbuf), &slen) == LAPIS_EXIT_OK &&
		    !strncmp(sbuf, "OK ", 3)) {
			running = 1;
			char att[8] = "";
			if (extract_kv_token(sbuf, "attached", att, sizeof(att)) && !strcmp(att, "yes"))
				attached = 1;
			(void)extract_kv_token(sbuf, "topology", run_topo, sizeof(run_topo));
			(void)extract_kv_token(sbuf, "out", run_out, sizeof(run_out));
			(void)extract_kv_token(sbuf, "in", run_in, sizeof(run_in));
			(void)extract_kv_token(sbuf, "xdp_policy", run_policy, sizeof(run_policy));
		}
		if (!strcmp(run_out, "none")) run_out[0] = '\0';
		if (!strcmp(run_in, "none")) run_in[0] = '\0';
		int pending = 0;
		if (running && cfg.exists) {
			if (!strcmp(cfg.topology, "standby")) pending = attached;
			else pending = !attached || strcmp(cfg.topology, run_topo) ||
			               strcmp(cfg.out_if, run_out) || strcmp(cfg.in_if, run_in);
			if (run_policy[0] && strcmp(cfg.xdp_mode, run_policy)) pending = 1;
		}
		if (opts->format == FMT_JSON || opts->format == FMT_JSONL) {
			fputs("{\"ok\":true,\"env_file\":", stdout);
			print_json_escaped_str(env_path);
			printf(",\"exists\":%s,\"writable\":%s,"
			       "\"saved\":{\"topology\":\"%s\",\"out_if\":",
			       cfg.exists ? "true" : "false", "true",
			       cfg.topology);
			print_json_escaped_str(cfg.out_if);
			fputs(",\"in_if\":", stdout);
			print_json_escaped_str(cfg.in_if);
			printf(",\"xdp_mode\":\"%s\"},"
			       "\"running\":{\"online\":%s,\"attached\":%s,\"topology\":\"%s\",\"out_if\":",
			       cfg.xdp_mode,
			       running ? "true" : "false", attached ? "true" : "false",
			       run_topo);
			print_json_escaped_str(run_out);
			fputs(",\"in_if\":", stdout);
			print_json_escaped_str(run_in);
			printf(",\"xdp_mode\":\"%s\"},\"pending_restart\":%s}\n",
			       run_policy, pending ? "true" : "false");
		} else {
			printf("Startup config (%s): topology=%s", env_path, cfg.topology);
			if (cfg.out_if[0]) printf(" out=%s", cfg.out_if);
			if (cfg.in_if[0]) printf(" in=%s", cfg.in_if);
			printf(" xdp_mode=%s writable=%s\n", cfg.xdp_mode, "yes");
			if (running) {
				printf("Running daemon: topology=%s attached=%s", run_topo, attached ? "yes" : "no");
				if (run_out[0] && strcmp(run_out, "none")) printf(" out=%s", run_out);
				if (run_in[0] && strcmp(run_in, "none")) printf(" in=%s", run_in);
				printf(" pending_restart=%s\n", pending ? "yes" : "no");
			} else {
				printf("Running daemon: offline\n");
			}
		}
		return LAPIS_EXIT_OK;
	}

	if (opts->dry_run) {
		printf("DRY-RUN STARTUP-CONFIG topology=%s out=%s in=%s xdp_mode=%s restart=%s\n",
		       tcmd->topo_mode,
		       tcmd->topo_out_if[0] ? tcmd->topo_out_if : "none",
		       tcmd->topo_in_if[0] ? tcmd->topo_in_if : "none",
		       tcmd->topo_xdp_mode,
		       tcmd->topo_restart ? "yes" : "no");
		return LAPIS_EXIT_OK;
	}

	char command[160];
	int restarted = tcmd->topo_restart;
	snprintf(command, sizeof(command), "SET %s %s %s %s %s", tcmd->topo_mode,
	         tcmd->topo_out_if[0] ? tcmd->topo_out_if : "-",
	         tcmd->topo_in_if[0] ? tcmd->topo_in_if : "-",
	         tcmd->topo_xdp_mode, restarted ? "restart" : "save");
	int rc = topology_request(opts, command, &cfg, restarted ? 33000 : 4000);
	if (rc != LAPIS_EXIT_OK) return rc;
	const char *env_path = "/etc/lapis/lapisd-topology.env";

	if (opts->format == FMT_JSON || opts->format == FMT_JSONL) {
		printf("{\"ok\":true,\"saved\":true,\"restarted\":%s,\"env_file\":",
		       restarted ? "true" : "false");
		print_json_escaped_str(env_path);
		printf(",\"topology\":\"%s\",\"out_if\":\"%s\",\"in_if\":\"%s\",\"xdp_mode\":\"%s\"}\n",
		       tcmd->topo_mode, tcmd->topo_out_if, tcmd->topo_in_if, tcmd->topo_xdp_mode);
	} else {
		printf("OK saved %s (topology=%s", env_path, tcmd->topo_mode);
		if (tcmd->topo_out_if[0]) printf(" out=%s", tcmd->topo_out_if);
		if (tcmd->topo_in_if[0]) printf(" in=%s", tcmd->topo_in_if);
		printf(" xdp_mode=%s)", tcmd->topo_xdp_mode);
		if (restarted) printf(" and completed the systemd restart job. Run net topology show to verify the active path.\n");
		else printf(" — pass --restart to apply\n");
	}
	return LAPIS_EXIT_OK;
}

static int send_translated_command(const struct cli_opts *opts, const struct translated_cmd *tcmd,
                                   char **resp, size_t *resp_len)
{
	if (resp) *resp = NULL;
	if (resp_len) *resp_len = 0;
	int bulk_fd = -1;
	const char *wire_to_send = tcmd->wire;
	if (tcmd->bulk_path[0] && !opts->dry_run) {
		struct stat bst;
		if (stat(tcmd->bulk_path, &bst) == 0 && S_ISREG(bst.st_mode) &&
		    ((size_t)bst.st_size > LAPIS_CTL_BULK_THRESHOLD || geteuid() != 0)) {
			if (create_sealed_memfd_from_file(tcmd->bulk_path, &bulk_fd) != 0) {
				int err = errno;
				fprintf(stderr, "failed to prepare sealed memfd for %s: %s\n",
				        tcmd->bulk_path, strerror(err));
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			wire_to_send = "SET acl policy-json memfd";
		}
	}
	int rc = send_wire_command_ex(opts, wire_to_send, tcmd->mutating, tcmd->sensitive, bulk_fd,
	                              resp, resp_len);
	if (bulk_fd >= 0) close(bulk_fd);
	return rc;
}

static int is_repl_builtin(const char *tok)
{
	return !strcmp(tok, "use") || !strcmp(tok, "help") ||
	       !strcmp(tok, "quit") || !strcmp(tok, "exit") ||
	       !strcmp(tok, "clear") || !strcmp(tok, "?") ||
	       !strcmp(tok, "..");
}

static int repl_match_group_prefix(const char *prefix, const char **matches, int max_matches)
{
	if (!prefix || !prefix[0] || max_matches <= 0) return 0;
	size_t plen = strlen(prefix);
	int count = 0;
	const char *prev_grp = NULL;
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const char *g = CLI_REGISTRY[i].group;
		if (!strcmp(g, "shell")) continue;
		if (prev_grp && !strcmp(prev_grp, g)) continue;
		prev_grp = g;
		if (!strncmp(g, prefix, plen)) {
			if (count < max_matches)
				matches[count] = g;
			count++;
		}
	}
	return count;
}

static int repl_match_verb_prefix(const char *group, const char *prefix, const char **matches, int max_matches)
{
	if (!group || !group[0] || !prefix || !prefix[0] || max_matches <= 0) return 0;
	size_t plen = strlen(prefix);
	int count = 0;
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		if (strcmp(CLI_REGISTRY[i].group, group) != 0) continue;
		if (!strncmp(CLI_REGISTRY[i].verb, prefix, plen)) {
			if (count < max_matches)
				matches[count] = CLI_REGISTRY[i].verb;
			count++;
		}
	}
	return count;
}

static int repl_match_subverb_prefix(const char *subverbs, const char *prefix,
                                     char matches[][48], int max_matches, int *exact_out)
{
	if (exact_out) *exact_out = 0;
	if (!subverbs || !subverbs[0] || !prefix || !prefix[0] || max_matches <= 0) return 0;
	size_t plen = strlen(prefix);
	int count = 0;
	const char *p = subverbs;
	while (*p) {
		const char *bar = strchr(p, '|');
		size_t tlen = bar ? (size_t)(bar - p) : strlen(p);
		if (tlen > 0 && tlen < 48) {
			if (tlen == plen && !strncmp(p, prefix, plen)) {
				if (exact_out) *exact_out = 1;
				return 1;
			}
			if (tlen > plen && !strncmp(p, prefix, plen)) {
				if (count < max_matches) {
					memcpy(matches[count], p, tlen);
					matches[count][tlen] = '\0';
				}
				count++;
			}
		}
		if (!bar) break;
		p = bar + 1;
	}
	return count;
}

static int repl_expand_choice_prefix(const char *choices, const char *prefix,
                                     char *expanded, size_t expanded_size,
                                     const char *kind)
{
	char matches[16][48];
	int exact = 0;
	int count = repl_match_subverb_prefix(choices, prefix, matches, 16, &exact);
	if (exact || count == 0) return 0;
	if (count == 1) {
		int n = snprintf(expanded, expanded_size, "%s", matches[0]);
		return n >= 0 && (size_t)n < expanded_size ? 1 : 0;
	}

	int shown = count < 16 ? count : 16;
	fprintf(stderr, "ambiguous %s '%s': ", kind, prefix);
	for (int i = 0; i < shown; i++)
		fprintf(stderr, "%s%s", i > 0 ? ", " : "", matches[i]);
	fputc('\n', stderr);
	return -1;
}

#include "lapisctl_tui.h"
#include "lapisctl_lat_tui.h"

/* Conservative check to prevent sensitive commands from ever entering REPL history. */
static int is_sensitive_repl_line(const char *line_copy, int eff_argc, char **eff_argv)
{
	if (line_copy) {
		if (contains_ci(line_copy, "management") ||
		    contains_ci(line_copy, "mgmt_src") ||
		    contains_ci(line_copy, "mgmt_dst") ||
		    contains_ci(line_copy, "mgmt_port") ||
		    contains_ci(line_copy, "mgmt_gcra"))
			return 1;
	}
	for (int i = 0; i < eff_argc; i++) {
		if (eff_argv[i] && contains_ci(eff_argv[i], "management"))
			return 1;
	}
	return 0;
}

static void print_shell_choices(void)
{
	fputs("  case \"$1:$2\" in\n"
	      "    :) printf '%s\\n' '", stdout);
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const char *group = CLI_REGISTRY[i].group;
		if (i == 0 || strcmp(CLI_REGISTRY[i - 1].group, group))
			printf(" %s", group);
	}
	fputs("';;\n", stdout);
	for (size_t i = 0; i < CLI_REGISTRY_COUNT;) {
		const char *group = CLI_REGISTRY[i].group;
		printf("    %s:) printf '%%s\\n' '", group);
		do {
			printf(" %s", CLI_REGISTRY[i++].verb);
		} while (i < CLI_REGISTRY_COUNT && !strcmp(CLI_REGISTRY[i].group, group));
		fputs("';;\n", stdout);
	}
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		const struct cli_cmd_spec *spec = &CLI_REGISTRY[i];
		if (!spec->subverbs) continue;
		printf("    %s:%s) printf '%%s\\n' '", spec->group, spec->verb);
		for (const char *c = spec->subverbs; *c; c++)
			putchar(*c == '|' ? ' ' : *c);
		fputs("';;\n", stdout);
	}
	fputs("  esac\n", stdout);
}

static int print_shell_completion(const char *shell)
{
	int bash = !strcmp(shell, "bash");
	if (!bash && strcmp(shell, "zsh")) {
		fprintf(stderr, "usage: lapisctl --completion bash|zsh\n");
		return LAPIS_EXIT_SYNTAX_ERR;
	}
	fputs("_lapisctl_choices() {\n"
	      "  while (( $# )); do\n"
	      "    case \"$1\" in\n"
	      "      --socket|--instance|--actor|--timeout|--format)\n"
	      "        (( $# >= 2 )) || return 0\n"
	      "        shift 2;;\n"
	      "      --) shift; break;;\n"
	      "      -*) shift;;\n"
	      "      *) break;;\n"
	      "    esac\n"
	      "  done\n"
	      "  (( $# < 3 )) || return 0\n", stdout);
	print_shell_choices();
	fputs("}\n", stdout);
	if (bash)
		fputs("_lapisctl_complete() {\n"
		      "  local choices\n"
		      "  choices=$(_lapisctl_choices \"${COMP_WORDS[@]:1:COMP_CWORD-1}\")\n"
		      "  mapfile -t COMPREPLY < <(compgen -W \"$choices\" -- \"${COMP_WORDS[COMP_CWORD]}\")\n"
		      "}\n"
		      "complete -F _lapisctl_complete lapisctl\n", stdout);
	else
		fputs("_lapisctl_complete() {\n"
		      "  local choices\n"
		      "  choices=$(_lapisctl_choices \"${words[@]:1:$((CURRENT - 2))}\")\n"
		      "  compadd -- ${=choices}\n"
		      "}\n"
		      "compdef _lapisctl_complete lapisctl\n", stdout);
	return LAPIS_EXIT_OK;
}

static int run_shell_repl(const struct cli_opts *opts)
{
	char hist_path[PATH_MAX] = "";
	const char *hist_env = getenv("LAPIS_HISTFILE");
	int use_hist = 1;
	if (hist_env) {
		if (is_dev_null_path(hist_env)) use_hist = 0;
		else {
			int sn = snprintf(hist_path, sizeof(hist_path), "%s", hist_env);
			if (sn < 0 || (size_t)sn >= sizeof(hist_path)) use_hist = 0;
		}
	} else {
		const char *home = getenv("HOME");
		if (home && home[0]) {
			int sn = snprintf(hist_path, sizeof(hist_path), "%s/.lapis_history", home);
			if (sn < 0 || (size_t)sn >= sizeof(hist_path)) use_hist = 0;
		} else
			use_hist = 0;
	}

	g_repl_use_color = repl_color_enabled(opts);
	linenoiseSetCompletionCallback(repl_completion);
	linenoiseSetHintsCallback(repl_hints);
	linenoiseSetHelpCallback(repl_instant_help);
	linenoiseHistorySetMaxLen(500);
	if (use_hist && hist_path[0])
		(void)linenoiseHistoryLoad(hist_path);

	int pending_confirm = 0;
	if (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO)) {
		struct repl_banner_state bst;
		probe_repl_state(opts, &bst);
		if (!opts->dry_run)
			pending_confirm = bst.pending_confirm;
		int cols = get_term_cols();
		if (cols >= 50)
			print_repl_banner(opts, &bst, cols);
	}

	g_repl_group[0] = '\0';
	char prompt[80];
	char *line;
	for (;;) {
		int show_confirm = (!opts->dry_run && pending_confirm);
		if (g_repl_group[0]) {
			if (show_confirm)
				snprintf(prompt, sizeof(prompt), "lapis/%s [confirm!]> ", g_repl_group);
			else
				snprintf(prompt, sizeof(prompt), "lapis/%s> ", g_repl_group);
		} else {
			if (show_confirm)
				snprintf(prompt, sizeof(prompt), "lapis [confirm!]> ");
			else
				snprintf(prompt, sizeof(prompt), "lapis> ");
		}

		errno = 0;
		line = linenoise(prompt);
		if (!line) {
			if (errno == EAGAIN) {
				/* Ctrl+C cleared current line; stay in REPL */
				continue;
			}
			break;
		}

		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (!*p || *p == '#') {
			linenoiseFree(line);
			continue;
		}

		if (!strcmp(p, "quit") || (!g_repl_group[0] && !strcmp(p, "exit"))) {
			linenoiseFree(line);
			break;
		}
		if (!strcmp(p, "..") || (g_repl_group[0] && !strcmp(p, "exit"))) {
			linenoiseHistoryAdd(p);
			g_repl_group[0] = '\0';
			linenoiseFree(line);
			continue;
		}
		if (!strcmp(p, "clear")) {
			linenoiseHistoryAdd(p);
			linenoiseClearScreen();
			linenoiseFree(line);
			continue;
		}
		if (!strncmp(p, "use ", 4)) {
			linenoiseHistoryAdd(p);
			const char *g = p + 4;
			while (*g == ' ') g++;
			char gtok[32] = "";
			size_t glen = 0;
			while (g[glen] && g[glen] != ' ' && g[glen] != '\t' && glen + 1 < sizeof(gtok)) {
				gtok[glen] = g[glen];
				glen++;
			}
			gtok[glen] = '\0';
			const char *target_grp = NULL;
			if (cli_registry_has_group(gtok) && strcmp(gtok, "shell") != 0 && strcmp(gtok, "help") != 0) {
				target_grp = gtok;
			} else if (gtok[0]) {
				const char *gmatches[16];
				int gm = repl_match_group_prefix(gtok, gmatches, 16);
				if (gm == 1 && strcmp(gmatches[0], "shell") != 0 && strcmp(gmatches[0], "help") != 0) {
					target_grp = gmatches[0];
				} else if (gm > 1) {
					int shown = gm < 16 ? gm : 16;
					fprintf(stderr, "ambiguous group '%s': ", gtok);
					for (int i = 0; i < shown; i++)
						fprintf(stderr, "%s%s", i > 0 ? ", " : "", gmatches[i]);
					fputc('\n', stderr);
					linenoiseFree(line);
					continue;
				}
			}
			if (target_grp)
				snprintf(g_repl_group, sizeof(g_repl_group), "%s", target_grp);
			else
				fprintf(stderr, "unknown group '%s'\n", gtok);
			linenoiseFree(line);
			continue;
		}

		char line_copy[LAPIS_CTL_MAX_LINE];
		snprintf(line_copy, sizeof(line_copy), "%s", p);

		char *largv[96] = { NULL };
		int largc = split_ws_tokens(p, largv, 96);
		if (largc < 0) {
			fprintf(stderr, "too many arguments\n");
			linenoiseFree(line);
			continue;
		}

		/* Unambiguous group prefix expansion at root (REPL-only) */
		char expanded_grp[32] = "";
		if (!g_repl_group[0] && largc >= 1 &&
		    !cli_registry_has_group(largv[0]) &&
		    !is_repl_builtin(largv[0]) &&
		    !is_legacy_flat_verb(largv[0])) {
			const char *gmatches[16];
			int gm = repl_match_group_prefix(largv[0], gmatches, 16);
			if (gm == 1) {
				snprintf(expanded_grp, sizeof(expanded_grp), "%s", gmatches[0]);
				largv[0] = expanded_grp;
			} else if (gm > 1) {
				int shown = gm < 16 ? gm : 16;
				fprintf(stderr, "ambiguous group '%s': ", largv[0]);
				for (int i = 0; i < shown; i++)
					fprintf(stderr, "%s%s", i > 0 ? ", " : "", gmatches[i]);
				fputc('\n', stderr);
				if (!is_sensitive_repl_line(line_copy, largc, largv))
					linenoiseHistoryAdd(line_copy);
				linenoiseFree(line);
				continue;
			}
		}

		if (largc == 1 && !g_repl_group[0] && cli_registry_has_group(largv[0]) &&
		    strcmp(largv[0], "shell") != 0 && strcmp(largv[0], "help") != 0) {
			linenoiseHistoryAdd(line_copy);
			snprintf(g_repl_group, sizeof(g_repl_group), "%s", largv[0]);
			linenoiseFree(line);
			continue;
		}

		char *eff_argv[98];
		int eff_argc = 0;
		if (g_repl_group[0] && strcmp(largv[0], "help") != 0 &&
		    !(strcmp(largv[0], "?") == 0 && largc > 1) &&
		    !is_legacy_flat_verb(largv[0]) &&
		    (cli_registry_find(g_repl_group, largv[0]) != NULL || !cli_registry_has_group(largv[0]))) {
			eff_argv[eff_argc++] = g_repl_group;
		}
		for (int i = 0; i < largc; i++) eff_argv[eff_argc++] = largv[i];

		/* Unambiguous verb prefix expansion (REPL-only, root & sub-context) */
		char expanded_verb[64] = "";
		if (eff_argc >= 2 &&
		    cli_registry_has_group(eff_argv[0]) &&
		    strcmp(eff_argv[0], "help") != 0 &&
		    strcmp(eff_argv[0], "shell") != 0 &&
		    !cli_registry_find(eff_argv[0], eff_argv[1])) {
			const char *vmatches[32];
			int vm = repl_match_verb_prefix(eff_argv[0], eff_argv[1], vmatches, 32);
			if (vm == 1) {
				snprintf(expanded_verb, sizeof(expanded_verb), "%s", vmatches[0]);
				eff_argv[1] = expanded_verb;
			} else if (vm > 1) {
				int shown = vm < 32 ? vm : 32;
				fprintf(stderr, "ambiguous verb '%s': ", eff_argv[1]);
				for (int i = 0; i < shown; i++)
					fprintf(stderr, "%s%s", i > 0 ? ", " : "", vmatches[i]);
				fputc('\n', stderr);
				if (!is_sensitive_repl_line(line_copy, eff_argc, eff_argv))
					linenoiseHistoryAdd(line_copy);
				linenoiseFree(line);
				continue;
			}
		}

		/* Unambiguous subverb prefix expansion (REPL-only, covers all registered commands) */
		char expanded_subverb[48] = "";
		if (eff_argc >= 3 && eff_argv[2][0] && eff_argv[2][0] != '-') {
			const struct cli_cmd_spec *spec = cli_registry_find(eff_argv[0], eff_argv[1]);
			if (spec && spec->subverbs && spec->subverbs[0]) {
				char smatches[16][48];
				int exact = 0;
				int sm = repl_match_subverb_prefix(spec->subverbs, eff_argv[2], smatches, 16, &exact);
				if (!exact && sm == 1) {
					snprintf(expanded_subverb, sizeof(expanded_subverb), "%s", smatches[0]);
					eff_argv[2] = expanded_subverb;
				} else if (!exact && sm > 1) {
					int shown = sm < 16 ? sm : 16;
					fprintf(stderr, "ambiguous subverb '%s': ", eff_argv[2]);
					for (int i = 0; i < shown; i++)
						fprintf(stderr, "%s%s", i > 0 ? ", " : "", smatches[i]);
					fputc('\n', stderr);
					if (!is_sensitive_repl_line(line_copy, eff_argc, eff_argv))
						linenoiseHistoryAdd(line_copy);
					linenoiseFree(line);
					continue;
				}
			}
		}

		/* Expand unambiguous topology choices and options in the interactive REPL. */
		char expanded_topology_args[96][48] = {{0}};
		if (eff_argc >= 4 && !strcmp(eff_argv[0], "net") &&
		    !strcmp(eff_argv[1], "topology") && !strcmp(eff_argv[2], "set")) {
			if (eff_argc > (int)(sizeof(expanded_topology_args) / sizeof(expanded_topology_args[0]))) {
				fprintf(stderr, "too many topology arguments\n");
				linenoiseFree(line);
				continue;
			}
			int expanded = repl_expand_choice_prefix("standby|host|inline", eff_argv[3],
			                                         expanded_topology_args[3],
			                                         sizeof(expanded_topology_args[3]),
			                                         "topology");
			if (expanded < 0) {
				if (!is_sensitive_repl_line(line_copy, eff_argc, eff_argv))
					linenoiseHistoryAdd(line_copy);
				linenoiseFree(line);
				continue;
			}
			if (expanded > 0) eff_argv[3] = expanded_topology_args[3];

			int topology_prefix_error = 0;
			for (int i = 4; i < eff_argc; i++) {
				if (eff_argv[i][0] == '-' && strcmp(eff_argv[i], "--xdp-mode")) {
					expanded = repl_expand_choice_prefix("--xdp-mode|--restart", eff_argv[i],
					                                     expanded_topology_args[i],
					                                     sizeof(expanded_topology_args[i]),
					                                     "topology option");
					if (expanded < 0) {
						topology_prefix_error = 1;
						break;
					}
					if (expanded > 0) eff_argv[i] = expanded_topology_args[i];
				}
				if (!strcmp(eff_argv[i], "--xdp-mode")) {
					if (i + 1 < eff_argc && i + 1 < 96) {
						expanded = repl_expand_choice_prefix("auto|native|generic", eff_argv[i + 1],
						                                     expanded_topology_args[i + 1],
						                                     sizeof(expanded_topology_args[i + 1]),
						                                     "XDP mode");
						if (expanded < 0) {
							topology_prefix_error = 1;
							break;
						}
						if (expanded > 0) eff_argv[i + 1] = expanded_topology_args[i + 1];
					}
					i++;
				}
			}
			if (topology_prefix_error) {
				if (!is_sensitive_repl_line(line_copy, eff_argc, eff_argv))
					linenoiseHistoryAdd(line_copy);
				linenoiseFree(line);
				continue;
			}
		}

		/* Parse trailing global flags (--json, --format, --dry-run, --trace-wire,
		 * --redact, --canonical, --help) per REPL command line, matching main(). */
		struct cli_opts cmd_opts = *opts;
		char *cmd_argv[100];
		int cmd_argc = 0;
		int repl_flag_err = 0;
		int repl_handled_help = 0;
		int repl_literal = 0;
		int repl_is_legacy = (eff_argc > 0 && is_legacy_flat_verb(eff_argv[0]));
		for (int i = 0; i < eff_argc; i++) {
			if (!repl_literal && !strcmp(eff_argv[i], "--")) {
				repl_literal = 1;
				continue;
			}
			if (!repl_literal && !repl_is_legacy) {
				if (!strcmp(eff_argv[i], "--help") || !strcmp(eff_argv[i], "-h")) {
					const char *hg = (cmd_argc >= 1) ? cmd_argv[0] : NULL;
					const char *hv = (cmd_argc >= 2) ? cmd_argv[1] : NULL;
					const char *hs = (cmd_argc >= 3) ? cmd_argv[2] : NULL;
					if (cmd_argc > 3)
						fprintf(stderr, "usage: [<group>] [<verb>] [<subverb>] --help\n");
					else
						(void)print_group_or_verb_help(stdout, hg, hv, hs);
					repl_handled_help = 1;
					break;
				}
				if (!strcmp(eff_argv[i], "--help-json")) {
					print_help_json(stdout);
					repl_handled_help = 1;
					break;
				}
				if (!strcmp(eff_argv[i], "--json")) { cmd_opts.format = FMT_JSON; continue; }
				if (!strcmp(eff_argv[i], "--dry-run")) { cmd_opts.dry_run = 1; continue; }
				if (!strcmp(eff_argv[i], "--trace-wire")) { cmd_opts.trace_wire = 1; continue; }
				if (!strcmp(eff_argv[i], "--redact")) { cmd_opts.redact = 1; continue; }
				if (!strcmp(eff_argv[i], "--canonical")) { cmd_opts.canonical = 1; cmd_opts.format = FMT_JSON; continue; }
				if (!strcmp(eff_argv[i], "--format")) {
					if (i + 1 >= eff_argc) {
						fprintf(stderr, "--format requires text|json|jsonl\n");
						repl_flag_err = 1;
						break;
					}
					const char *f = eff_argv[++i];
					if (!strcmp(f, "text")) cmd_opts.format = FMT_TEXT;
					else if (!strcmp(f, "json")) cmd_opts.format = FMT_JSON;
					else if (!strcmp(f, "jsonl")) cmd_opts.format = FMT_JSONL;
					else {
						fprintf(stderr, "invalid --format '%s' (expected text|json|jsonl)\n", f);
						repl_flag_err = 1;
						break;
					}
					continue;
				}
			}
			cmd_argv[cmd_argc++] = eff_argv[i];
		}
		if (repl_handled_help || repl_flag_err || cmd_argc == 0) {
			if (!is_sensitive_repl_line(line_copy, eff_argc, eff_argv))
				linenoiseHistoryAdd(line_copy);
			linenoiseFree(line);
			continue;
		}

		struct translated_cmd tcmd;
		int rc = translate_command(cmd_argc, cmd_argv, &cmd_opts, &tcmd);
		if (!tcmd.sensitive && !is_sensitive_repl_line(line_copy, cmd_argc, cmd_argv))
			linenoiseHistoryAdd(line_copy);
		if (rc == LAPIS_EXIT_OK) {
			if (tcmd.is_help) {
				if (tcmd.help_group && !strcmp(tcmd.help_group, "shell"))
					fprintf(stderr, "already inside lapisctl shell\n");
				else
					print_group_or_verb_help(stdout, tcmd.help_group, tcmd.help_verb, tcmd.help_subverb);
			} else if (tcmd.is_shell) {
				fprintf(stderr, "already inside lapisctl shell\n");
			} else if (tcmd.is_batch) {
				fprintf(stderr, "tx batch - is only supported in non-interactive mode\n");
			} else if (tcmd.is_live_traffic) {
				run_live_traffic_dashboard(&cmd_opts, tcmd.live_interval_ms, tcmd.live_once);
			} else if (tcmd.is_live_latency) {
				run_live_latency_heatmap(&cmd_opts, tcmd.live_interval_ms, tcmd.live_once);
			} else if (tcmd.is_net_topology) {
				(void)run_net_topology(&cmd_opts, &tcmd);
			} else {
				char *resp = NULL;
				size_t rlen = 0;
				int wrc = send_translated_command(&cmd_opts, &tcmd, &resp, &rlen);
				if (!cmd_opts.dry_run && resp && rlen > 0) {
					(void)emit_daemon_response(&cmd_opts, resp, rlen, wrc);
					if (wrc == LAPIS_EXIT_OK) {
						char pc_val[16];
						int pc_bool = 0;
						if (extract_kv_token(resp, "pending_confirm", pc_val, sizeof(pc_val))) {
							pending_confirm = !strcmp(pc_val, "1");
						} else if (extract_json_bool(resp, "pending_confirm", &pc_bool)) {
							pending_confirm = pc_bool;
						} else if (!strcmp(tcmd.wire, "CONFIRM") || !strncmp(tcmd.wire, "CONFIRM ", 8)) {
							/* Kernel already finalized confirm; persistence=pending only finishes disk fsync. */
							pending_confirm = 0;
						} else if (!strcmp(tcmd.wire, "COMMIT") || !strncmp(tcmd.wire, "COMMIT ", 7) ||
						           !strcmp(tcmd.wire, "ROLLBACK") || !strncmp(tcmd.wire, "ROLLBACK ", 9) ||
						           !strcmp(tcmd.wire, "CANCEL-COMMIT") || !strncmp(tcmd.wire, "CANCEL-COMMIT ", 14)) {
							char sresp[LAPIS_CTL_MAX_RESPONSE];
							size_t srlen = 0;
							if (probe_wire_silent(&cmd_opts, "STATUS", sresp, sizeof(sresp), &srlen) == LAPIS_EXIT_OK &&
							    extract_kv_token(sresp, "pending_confirm", pc_val, sizeof(pc_val))) {
								pending_confirm = !strcmp(pc_val, "1");
							}
						}
					}
				}
				free(resp);
			}
		}
		linenoiseFree(line);
	}

	if (use_hist && hist_path[0])
		(void)linenoiseHistorySave(hist_path);
	return LAPIS_EXIT_OK;
}

/* ---- Main Entry Point ---- */

int main(int argc, char **argv)
{
	setlocale(LC_ALL, "C");
	signal(SIGPIPE, SIG_IGN);
	if (argc > 1 && !strcmp(argv[1], "--completion"))
		return print_shell_completion(argc == 3 ? argv[2] : "");

	struct cli_opts opts;
	memset(&opts, 0, sizeof(opts));
	snprintf(opts.sock_path, sizeof(opts.sock_path), "%s", LAPIS_CTL_DEFAULT_SOCKET);
	opts.timeout_ms = 5000;
	opts.format = FMT_TEXT;
	opts.use_color = !no_color_active();

	const char *env_inst = getenv("LAPIS_INSTANCE");
	if (env_inst && env_inst[0]) {
		if (set_instance_socket(&opts, env_inst))
			return LAPIS_EXIT_SYNTAX_ERR;
	}

	int want_help = 0, want_help_json = 0, saw_dashdash = 0;
	int first = 1;
	while (first < argc) {
		const char *arg = argv[first];
		if (!strcmp(arg, "--")) {
			saw_dashdash = 1;
			first++;
			break;
		}
		if (arg[0] != '-') break;

		if (!strcmp(arg, "--socket")) {
			if (first + 1 >= argc) { fprintf(stderr, "--socket requires PATH\n"); return LAPIS_EXIT_SYNTAX_ERR; }
			if (check_no_smuggling(argv[first + 1], strlen(argv[first + 1])) ||
			    strlen(argv[first + 1]) >= sizeof(opts.sock_path)) {
				fprintf(stderr, "invalid or overly long --socket path\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			snprintf(opts.sock_path, sizeof(opts.sock_path), "%s", argv[first + 1]);
			opts.has_socket = 1;
			first += 2;
		} else if (!strcmp(arg, "--instance")) {
			if (first + 1 >= argc) { fprintf(stderr, "--instance requires NAME\n"); return LAPIS_EXIT_SYNTAX_ERR; }
			if (!opts.has_socket && set_instance_socket(&opts, argv[first + 1]))
				return LAPIS_EXIT_SYNTAX_ERR;
			first += 2;
		} else if (!strcmp(arg, "--actor")) {
			if (first + 1 >= argc || !valid_audit_actor(argv[first + 1])) {
				fprintf(stderr, "--actor requires a valid audit identity\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			snprintf(opts.actor, sizeof(opts.actor), "%s", argv[first + 1]);
			first += 2;
		} else if (!strcmp(arg, "--timeout")) {
			if (first + 1 >= argc) { fprintf(stderr, "--timeout requires MS\n"); return LAPIS_EXIT_SYNTAX_ERR; }
			uint64_t v = 0;
			if (parse_u64_dec_str(argv[first + 1], 1, 60000, &v)) {
				fprintf(stderr, "invalid --timeout (expected 1..60000 ms)\n");
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			opts.timeout_ms = (int)v;
			first += 2;
		} else if (!strcmp(arg, "--json")) {
			opts.format = FMT_JSON;
			first++;
		} else if (!strcmp(arg, "--format")) {
			if (first + 1 >= argc) { fprintf(stderr, "--format requires text|json|jsonl\n"); return LAPIS_EXIT_SYNTAX_ERR; }
			const char *f = argv[first + 1];
			if (!strcmp(f, "text")) opts.format = FMT_TEXT;
			else if (!strcmp(f, "json")) opts.format = FMT_JSON;
			else if (!strcmp(f, "jsonl")) opts.format = FMT_JSONL;
			else {
				fprintf(stderr, "invalid --format '%s' (expected text|json|jsonl)\n", f);
				return LAPIS_EXIT_SYNTAX_ERR;
			}
			first += 2;
		} else if (!strcmp(arg, "--dry-run")) {
			opts.dry_run = 1;
			first++;
		} else if (!strcmp(arg, "--trace-wire")) {
			opts.trace_wire = 1;
			first++;
		} else if (!strcmp(arg, "--redact")) {
			opts.redact = 1;
			first++;
		} else if (!strcmp(arg, "--canonical")) {
			opts.canonical = 1;
			opts.format = FMT_JSON;
			first++;
		} else if (!strcmp(arg, "--help") || !strcmp(arg, "-h")) {
			want_help = 1;
			first++;
		} else if (!strcmp(arg, "--help-json")) {
			want_help_json = 1;
			first++;
		} else {
			fprintf(stderr, "unknown option '%s' (run 'lapisctl --help')\n", arg);
			return LAPIS_EXIT_SYNTAX_ERR;
		}
	}

	if (want_help_json) {
		if (opts.canonical) {
			char *hbuf = NULL;
			size_t hlen = 0;
			FILE *ms = open_memstream(&hbuf, &hlen);
			if (!ms) {
				fprintf(stderr, "failed to allocate canonical help buffer\n");
				return LAPIS_EXIT_DAEMON_ERR;
			}
			print_help_json(ms);
			fclose(ms);
			if (!hbuf || lapis_emit_canonical_envelope(stdout, hbuf) != 0) {
				free(hbuf);
				fprintf(stderr, "failed to canonicalize --help-json output\n");
				return LAPIS_EXIT_DAEMON_ERR;
			}
			free(hbuf);
			return LAPIS_EXIT_OK;
		}
		print_help_json(stdout);
		return LAPIS_EXIT_OK;
	}
	if (want_help) {
		const char *hg = (first < argc) ? argv[first] : NULL;
		const char *hv = (first + 1 < argc) ? argv[first + 1] : NULL;
		const char *hs = (first + 2 < argc) ? argv[first + 2] : NULL;
		if (first + 3 < argc) {
			fprintf(stderr, "usage: lapisctl --help [<group>] [<verb>] [<subverb>]\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		return print_group_or_verb_help(stdout, hg, hv, hs);
	}
	if (first >= argc) {
		if (!saw_dashdash && isatty(STDIN_FILENO))
			return run_shell_repl(&opts);
		print_global_help(stderr);
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	/* Allow trailing global flags (--json, --format, --dry-run, --trace-wire, --redact, --help)
	 * in hierarchical commands before any '--' separator. */
	char *cmd_argv[128];
	int cmd_argc = 0;
	int literal_rest = saw_dashdash;
	int is_legacy = is_legacy_flat_verb(argv[first]);
	for (int i = first; i < argc; i++) {
		if (!literal_rest && !strcmp(argv[i], "--")) {
			literal_rest = 1;
			continue;
		}
		if (!literal_rest && !is_legacy) {
			if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
				const char *hg = (cmd_argc >= 1) ? cmd_argv[0] : NULL;
				const char *hv = (cmd_argc >= 2) ? cmd_argv[1] : NULL;
				const char *hs = (cmd_argc >= 3) ? cmd_argv[2] : NULL;
				if (cmd_argc > 3) {
					fprintf(stderr, "usage: lapisctl [<group>] [<verb>] [<subverb>] --help\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				return print_group_or_verb_help(stdout, hg, hv, hs);
			}
			if (!strcmp(argv[i], "--help-json")) {
				print_help_json(stdout);
				return LAPIS_EXIT_OK;
			}
			if (!strcmp(argv[i], "--json")) { opts.format = FMT_JSON; continue; }
			if (!strcmp(argv[i], "--dry-run")) { opts.dry_run = 1; continue; }
			if (!strcmp(argv[i], "--trace-wire")) { opts.trace_wire = 1; continue; }
			if (!strcmp(argv[i], "--redact")) { opts.redact = 1; continue; }
			if (!strcmp(argv[i], "--canonical")) { opts.canonical = 1; opts.format = FMT_JSON; continue; }
			if (!strcmp(argv[i], "--format")) {
				if (i + 1 >= argc) {
					fprintf(stderr, "--format requires text|json|jsonl\n");
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				const char *f = argv[++i];
				if (!strcmp(f, "text")) opts.format = FMT_TEXT;
				else if (!strcmp(f, "json")) opts.format = FMT_JSON;
				else if (!strcmp(f, "jsonl")) opts.format = FMT_JSONL;
				else {
					fprintf(stderr, "invalid --format '%s'\n", f);
					return LAPIS_EXIT_SYNTAX_ERR;
				}
				continue;
			}
		}
		if (cmd_argc >= 127) {
			fprintf(stderr, "too many arguments\n");
			return LAPIS_EXIT_SYNTAX_ERR;
		}
		cmd_argv[cmd_argc++] = argv[i];
	}
	cmd_argv[cmd_argc] = NULL;
	if (cmd_argc == 0) {
		print_global_help(stderr);
		return LAPIS_EXIT_SYNTAX_ERR;
	}

	struct translated_cmd tcmd;
	int trc = translate_command(cmd_argc, cmd_argv, &opts, &tcmd);
	if (trc != LAPIS_EXIT_OK)
		return trc;

	if (tcmd.is_help)
		return print_group_or_verb_help(stdout, tcmd.help_group, tcmd.help_verb, tcmd.help_subverb);
	if (tcmd.is_shell)
		return run_shell_repl(&opts);
	if (tcmd.is_batch)
		return run_tx_batch(&opts, &tcmd);
	if (tcmd.is_live_traffic)
		return run_live_traffic_dashboard(&opts, tcmd.live_interval_ms, tcmd.live_once);
	if (tcmd.is_live_latency)
		return run_live_latency_heatmap(&opts, tcmd.live_interval_ms, tcmd.live_once);
	if (tcmd.is_net_topology)
		return run_net_topology(&opts, &tcmd);

	char *resp = NULL;
	size_t resp_len = 0;
	int rc = send_translated_command(&opts, &tcmd, &resp, &resp_len);
	if (!opts.dry_run && resp && resp_len > 0) {
		if (emit_daemon_response(&opts, resp, resp_len, rc) != 0 && rc == LAPIS_EXIT_OK)
			rc = LAPIS_EXIT_DAEMON_ERR;
	}
	free(resp);
	return rc;
}
