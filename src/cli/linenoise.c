/* linenoise.c -- guerrilla line editing library (vendored BSD-2-Clause)
 *
 * Copyright (c) 2010-2023, Salvatore Sanfilippo <antirez at gmail dot com>
 * Copyright (c) 2010-2013, Pieter Noordhuis <pcnoordhuis at gmail dot com>
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *  *  Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *
 *  *  Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#include "linenoise.h"
#include <limits.h>

#define LINENOISE_DEFAULT_HISTORY_MAX_LEN 200
#define LINENOISE_MAX_LINE 4096

static const char *const unsupported_term[] = {"dumb", "cons25", "emacs", NULL};
static linenoiseCompletionCallback *completionCallback = NULL;
static linenoiseHintsCallback *hintsCallback = NULL;
static linenoiseFreeHintsCallback *freeHintsCallback = NULL;
static linenoiseHelpCallback *helpCallback = NULL;

static struct termios orig_termios;
static struct termios raw_termios;
static int maskmode = 0;
static volatile sig_atomic_t rawmode = 0;
static volatile sig_atomic_t g_linenoise_resumed = 0;
static int sighandlers_installed = 0;
static struct sigaction old_sa_term, old_sa_int, old_sa_hup, old_sa_quit, old_sa_tstp, old_sa_cont;
static int mlmode = 0;
static int atexit_registered = 0;
static int history_max_len = LINENOISE_DEFAULT_HISTORY_MAX_LEN;
static int history_len = 0;
static char **history = NULL;

struct linenoiseState {
	int ifd;
	int ofd;
	char *buf;
	size_t buflen;
	const char *prompt;
	size_t plen;
	size_t pos;
	size_t oldpos;
	size_t len;
	size_t cols;
	size_t maxrows;
	int history_index;
	int hist_ok;
};

enum KEY_ACTION {
	KEY_NULL = 0,
	CTRL_A = 1,
	CTRL_B = 2,
	CTRL_C = 3,
	CTRL_D = 4,
	CTRL_E = 5,
	CTRL_F = 6,
	CTRL_H = 8,
	TAB = 9,
	CTRL_K = 11,
	CTRL_L = 12,
	ENTER = 13,
	CTRL_N = 14,
	CTRL_P = 16,
	CTRL_T = 20,
	CTRL_U = 21,
	CTRL_W = 23,
	ESC = 27,
	BACKSPACE = 127
};

static void linenoiseAtExit(void);
static void refreshLine(struct linenoiseState *l);

static int writeAll(int fd, const void *buf, size_t len)
{
	const char *p = (const char *)buf;
	size_t left = len;
	while (left > 0) {
		ssize_t n = write(fd, p, left);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		p += (size_t)n;
		left -= (size_t)n;
	}
	return 0;
}

void linenoiseMaskModeEnable(void) { maskmode = 1; }
void linenoiseMaskModeDisable(void) { maskmode = 0; }
void linenoiseSetMultiLine(int ml) { mlmode = ml; }

static int isUnsupportedTerm(void)
{
	const char *term = getenv("TERM");
	if (!term) return 0;
	for (int j = 0; unsupported_term[j]; j++) {
		if (!strcasecmp(term, unsupported_term[j])) return 1;
	}
	return 0;
}

static void rawTstpHandler(int sig);

/* Async-signal-safe: restore the terminal, then re-raise with default action. */
static void rawSignalHandler(int sig)
{
	int saved_errno = errno;
	if (rawmode) {
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &orig_termios);
		rawmode = 0;
	}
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

static void rawTstpHandler(int sig)
{
	int saved_errno = errno;
	(void)sig;
	if (rawmode)
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &orig_termios);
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

static void rawContHandler(int sig)
{
	int saved_errno = errno;
	(void)sig;
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = rawTstpHandler;
	(void)sigaction(SIGTSTP, &sa, NULL);
	if (rawmode) {
		(void)tcsetattr(STDIN_FILENO, TCSANOW, &raw_termios);
		g_linenoise_resumed = 1;
	}
	errno = saved_errno;
}

static void installRawSignalHandlers(void)
{
	struct sigaction sa;
	if (sighandlers_installed) return;
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = rawSignalHandler;
	sa.sa_flags = (int)(SA_RESETHAND | SA_NODEFER);
	(void)sigaction(SIGTERM, &sa, &old_sa_term);
	(void)sigaction(SIGINT, &sa, &old_sa_int);
	(void)sigaction(SIGHUP, &sa, &old_sa_hup);
	(void)sigaction(SIGQUIT, &sa, &old_sa_quit);
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = rawTstpHandler;
	(void)sigaction(SIGTSTP, &sa, &old_sa_tstp);
	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = rawContHandler;
	(void)sigaction(SIGCONT, &sa, &old_sa_cont);
	sighandlers_installed = 1;
}

static void restoreRawSignalHandlers(void)
{
	if (!sighandlers_installed) return;
	(void)sigaction(SIGTERM, &old_sa_term, NULL);
	(void)sigaction(SIGINT, &old_sa_int, NULL);
	(void)sigaction(SIGHUP, &old_sa_hup, NULL);
	(void)sigaction(SIGQUIT, &old_sa_quit, NULL);
	(void)sigaction(SIGTSTP, &old_sa_tstp, NULL);
	(void)sigaction(SIGCONT, &old_sa_cont, NULL);
	sighandlers_installed = 0;
}

static int enableRawMode(int fd)
{
	struct termios raw;
	if (!isatty(STDIN_FILENO)) goto fatal;
	if (!atexit_registered) {
		atexit(linenoiseAtExit);
		atexit_registered = 1;
	}
	if (tcgetattr(fd, &orig_termios) == -1) goto fatal;
	raw = orig_termios;
	raw.c_iflag &= ~(unsigned)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
	raw.c_oflag &= ~(unsigned)(OPOST);
	raw.c_cflag |= (CS8);
	raw.c_lflag &= ~(unsigned)(ECHO | ICANON | IEXTEN | ISIG);
	raw.c_cc[VMIN] = 1;
	raw.c_cc[VTIME] = 0;
	raw_termios = raw;
	g_linenoise_resumed = 0;
	installRawSignalHandlers();
	rawmode = 1;
	if (tcsetattr(fd, TCSADRAIN, &raw) < 0) {
		rawmode = 0;
		restoreRawSignalHandlers();
		goto fatal;
	}
	return 0;
fatal:
	errno = ENOTTY;
	return -1;
}

static void disableRawMode(int fd)
{
	if (!rawmode) return;
	int rc;
	do {
		rc = tcsetattr(fd, TCSADRAIN, &orig_termios);
	} while (rc == -1 && errno == EINTR);
	rawmode = 0;
	restoreRawSignalHandlers();
}

/* Wait up to ms for one byte. 1 = got byte, 0 = timeout, -1 = EOF/error. */
static int readByteTimeout(int fd, char *c, int ms)
{
	struct pollfd pfd;
	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	for (;;) {
		int pr = poll(&pfd, 1, ms);
		if (pr < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (pr == 0) return 0;
		break;
	}
	for (;;) {
		ssize_t n = read(fd, c, 1);
		if (n == 1) return 1;
		if (n < 0 && errno == EINTR) continue;
		return -1;
	}
}

/* UTF-8 helpers: always return >= 1 when there is at least one byte. */
static size_t utf8NextLen(const char *s, size_t pos, size_t len)
{
	if (pos >= len) return 1;
	unsigned char c = (unsigned char)s[pos];
	size_t n = 1;
	if (c >= 0xC2 && c <= 0xDF) n = 2;
	else if (c >= 0xE0 && c <= 0xEF) n = 3;
	else if (c >= 0xF0 && c <= 0xF4) n = 4;
	if (n == 1 || pos + n > len) return 1;
	for (size_t i = 1; i < n; i++)
		if (((unsigned char)s[pos + i] & 0xC0) != 0x80) return 1;
	return n;
}

static size_t utf8PrevLen(const char *s, size_t pos, size_t len)
{
	if (pos <= 1) return 1;
	for (size_t back = 2; back <= 4 && back <= pos; back++) {
		if (((unsigned char)s[pos - back] & 0xC0) == 0x80) continue;
		if (utf8NextLen(s, pos - back, len) == back) return back;
		break;
	}
	return 1;
}

static size_t utf8Cols(const char *s, size_t len)
{
	size_t i = 0, cols = 0;
	while (i < len) {
		i += utf8NextLen(s, i, len);
		cols++;
	}
	return cols;
}

static void linenoiseAtExit(void)
{
	disableRawMode(STDIN_FILENO);
	if (history) {
		for (int j = 0; j < history_len; j++) free(history[j]);
		free(history);
		history = NULL;
		history_len = 0;
	}
}

static int getCursorPosition(int ifd, int ofd)
{
	char buf[32];
	int cols, rows;
	unsigned int i = 0;
	if (writeAll(ofd, "\x1b[6n", 4) != 0) return -1;
	while (i < sizeof(buf) - 1) {
		int rr = readByteTimeout(ifd, buf + i, 100);
		if (rr <= 0) return -1;
		if (buf[i] == 'R') break;
		i++;
	}
	buf[i] = '\0';
	if (buf[0] != ESC || buf[1] != '[') return -1;
	if (sscanf(buf + 2, "%d;%d", &rows, &cols) != 2) return -1;
	return cols;
}

static int getColumns(int ifd, int ofd)
{
	struct winsize ws;
	if (ioctl(1, TIOCGWINSZ, &ws) == -1 || ws.ws_col == 0) {
		int start = getCursorPosition(ifd, ofd);
		if (start == -1) goto failed;
		if (writeAll(ofd, "\x1b[999C", 6) != 0) goto failed;
		int cols = getCursorPosition(ifd, ofd);
		if (cols == -1) goto failed;
		if (cols > start) {
			char seq[32];
			int n = snprintf(seq, sizeof(seq), "\x1b[%dD", cols - start);
			if (n > 0) (void)writeAll(ofd, seq, (size_t)n);
		}
		return cols > 0 ? cols : 80;
	}
	return ws.ws_col > 0 ? ws.ws_col : 80;
failed:
	return 80;
}

void linenoiseClearScreen(void)
{
	(void)writeAll(STDOUT_FILENO, "\x1b[H\x1b[2J", 7);
}

static void linenoiseBeep(void)
{
	fprintf(stderr, "\x7");
	fflush(stderr);
}

static void freeCompletions(linenoiseCompletions *lc)
{
	for (size_t i = 0; i < lc->len; i++) free(lc->cvec[i]);
	free(lc->cvec);
}

struct abuf {
	char *b;
	int len;
};

static void abInit(struct abuf *ab) { ab->b = NULL; ab->len = 0; }

static void abAppend(struct abuf *ab, const char *s, int len)
{
	if (len <= 0 || ab->len < 0 || len > INT_MAX - ab->len) return;
	char *nb = realloc(ab->b, (size_t)ab->len + (size_t)len);
	if (!nb) return;
	memcpy(nb + ab->len, s, (size_t)len);
	ab->b = nb;
	ab->len += len;
}

static void abFree(struct abuf *ab) { free(ab->b); }

static const char *completionDisplayToken(const char *s)
{
	const char *sp = strrchr(s, ' ');
	return (sp && sp[1]) ? (sp + 1) : s;
}

static int completeLine(struct linenoiseState *ls)
{
	linenoiseCompletions lc = {0, NULL};
	completionCallback(ls->buf, &lc);
	if (lc.len == 0) {
		linenoiseBeep();
	} else if (lc.len == 1) {
		int nwritten = snprintf(ls->buf, ls->buflen, "%s", lc.cvec[0]);
		if (nwritten >= 0) {
			size_t nw = (size_t)nwritten;
			if (nw >= ls->buflen) nw = ls->buflen - 1;
			ls->len = ls->pos = nw;
		}
		refreshLine(ls);
	} else {
		/* Compute longest common prefix across all candidates */
		size_t lcp = strlen(lc.cvec[0]);
		for (size_t i = 1; i < lc.len; i++) {
			size_t j = 0;
			while (j < lcp && lc.cvec[i][j] && lc.cvec[0][j] == lc.cvec[i][j])
				j++;
			lcp = j;
		}
		if (lcp > ls->len) {
			if (lcp >= ls->buflen) lcp = ls->buflen - 1;
			memcpy(ls->buf, lc.cvec[0], lcp);
			ls->buf[lcp] = '\0';
			ls->len = ls->pos = lcp;
		}

		if (hintsCallback) {
			linenoiseHintsCallback *hc = hintsCallback;
			hintsCallback = NULL;
			refreshLine(ls);
			hintsCallback = hc;
		}

		/* Format candidates in aligned columns below the prompt */
		size_t max_len = 0;
		for (size_t i = 0; i < lc.len; i++) {
			size_t tl = strlen(completionDisplayToken(lc.cvec[i]));
			if (tl > max_len) max_len = tl;
		}
		size_t col_w = max_len + 2;
		size_t avail = ls->cols > 2 ? (ls->cols - 2) : 1;
		size_t per_row = (col_w > 0 && avail >= col_w) ? (avail / col_w) : 1;
		if (per_row == 0) per_row = 1;

		struct abuf ab;
		abInit(&ab);
		abAppend(&ab, "\r\n", 2);
		for (size_t i = 0; i < lc.len; i++) {
			const char *tok = completionDisplayToken(lc.cvec[i]);
			size_t tl = strlen(tok);
			if (i % per_row == 0)
				abAppend(&ab, "  ", 2);
			abAppend(&ab, tok, (int)tl);
			if ((i + 1) % per_row == 0 || i + 1 == lc.len) {
				abAppend(&ab, "\r\n", 2);
			} else {
				size_t pad = (col_w > tl) ? (col_w - tl) : 2;
				for (size_t k = 0; k < pad; k++) abAppend(&ab, " ", 1);
			}
		}
		if (ab.b && ab.len > 0)
			(void)writeAll(ls->ofd, ab.b, (size_t)ab.len);
		abFree(&ab);

		ls->maxrows = 0;
		ls->oldpos = 0;
		refreshLine(ls);
	}
	freeCompletions(&lc);
	return 0;
}

void linenoiseSetCompletionCallback(linenoiseCompletionCallback *fn) { completionCallback = fn; }
void linenoiseSetHintsCallback(linenoiseHintsCallback *fn) { hintsCallback = fn; }
void linenoiseSetFreeHintsCallback(linenoiseFreeHintsCallback *fn) { freeHintsCallback = fn; }
void linenoiseSetHelpCallback(linenoiseHelpCallback *fn) { helpCallback = fn; }

void linenoiseAddCompletion(linenoiseCompletions *lc, const char *str)
{
	size_t len = strlen(str);
	char *copy = malloc(len + 1);
	if (!copy) return;
	memcpy(copy, str, len + 1);
	char **cvec = realloc(lc->cvec, sizeof(char *) * (lc->len + 1));
	if (!cvec) { free(copy); return; }
	lc->cvec = cvec;
	lc->cvec[lc->len++] = copy;
}

static void refreshShowHints(struct abuf *ab, struct linenoiseState *l, int plen)
{
	if (!hintsCallback || l->cols < 10 || maskmode || plen < 0) return;
	size_t bufcols = utf8Cols(l->buf, l->len);
	if ((size_t)plen + bufcols >= l->cols) return;
	int color = -1, bold = 0;
	char *hint = hintsCallback(l->buf, &color, &bold);
	if (!hint) return;
	size_t hbytes = strlen(hint);
	size_t hintmaxlen = l->cols - ((size_t)plen + bufcols);
	size_t hintlen = 0, hcols = 0;
	while (hintlen < hbytes && hcols < hintmaxlen) {
		size_t step = utf8NextLen(hint, hintlen, hbytes);
		if (step == 0 || hintlen + step > hbytes) break;
		hintlen += step;
		hcols++;
	}
	if (hintlen > 0) {
		if (bold == 1 && color == -1) color = 37;
		char seq[64];
		if (color != -1 || bold != 0) {
			int sl = snprintf(seq, sizeof(seq), "\033[%d;%d;49m", bold, color);
			if (sl > 0) abAppend(ab, seq, sl);
		}
		abAppend(ab, hint, (int)hintlen);
		if (color != -1 || bold != 0) abAppend(ab, "\033[0m", 4);
	}
	if (freeHintsCallback) freeHintsCallback(hint);
}

static void refreshSingleLine(struct linenoiseState *l)
{
	char seq[64];
	size_t plen = strlen(l->prompt);
	int fd = l->ofd;
	char *buf = l->buf;
	size_t blen = l->len;
	size_t bpos = l->pos;
	size_t start = 0, end, ncp = 0, curcols;
	struct abuf ab;
	if (bpos > blen) bpos = blen;
	curcols = utf8Cols(buf, bpos);
	if (l->cols <= plen) {
		start = end = bpos;
		curcols = 0;
	} else {
		while (plen + curcols >= l->cols && start < bpos) {
			start += utf8NextLen(buf, start, blen);
			curcols--;
		}
		end = start;
		while (end < blen && plen + ncp + 1 <= l->cols) {
			end += utf8NextLen(buf, end, blen);
			ncp++;
		}
	}
	abInit(&ab);
	abAppend(&ab, "\r", 1);
	abAppend(&ab, l->prompt, (int)plen);
	if (maskmode) {
		for (size_t i = 0; i < ncp; i++) abAppend(&ab, "*", 1);
	} else {
		abAppend(&ab, buf + start, (int)(end - start));
	}
	if (start == 0)
		refreshShowHints(&ab, l, (int)plen);
	abAppend(&ab, "\x1b[0K", 4);
	if (curcols + plen > 0) {
		int sl = snprintf(seq, sizeof(seq), "\r\x1b[%dC", (int)(curcols + plen));
		if (sl > 0) abAppend(&ab, seq, sl);
	} else {
		abAppend(&ab, "\r", 1);
	}
	(void)writeAll(fd, ab.b, (size_t)ab.len);
	abFree(&ab);
}

static void refreshMultiLine(struct linenoiseState *l)
{
	char seq[64];
	if (l->cols == 0) l->cols = 80;
	int plen = (int)strlen(l->prompt);
	int rows = (plen + (int)l->len + (int)l->cols - 1) / (int)l->cols;
	int rpos = (plen + (int)l->oldpos + (int)l->cols) / (int)l->cols;
	int rpos2, col, old_rows = (int)l->maxrows;
	struct abuf ab;
	if (rows > (int)l->maxrows) l->maxrows = (size_t)rows;
	abInit(&ab);
	if (old_rows - rpos > 0) {
		int sl = snprintf(seq, sizeof(seq), "\x1b[%dB", old_rows - rpos);
		if (sl > 0) abAppend(&ab, seq, sl);
	}
	for (int j = 0; j < old_rows - 1; j++) abAppend(&ab, "\r\x1b[0K\x1b[1A", 9);
	abAppend(&ab, "\r\x1b[0K", 5);
	abAppend(&ab, l->prompt, plen);
	if (maskmode) {
		for (size_t i = 0; i < l->len; i++) abAppend(&ab, "*", 1);
	} else {
		abAppend(&ab, l->buf, (int)l->len);
	}
	refreshShowHints(&ab, l, plen);
	if (l->len && l->len == l->pos && (l->pos + (size_t)plen) % l->cols == 0) {
		abAppend(&ab, "\n\r", 2);
		rows++;
		if (rows > (int)l->maxrows) l->maxrows = (size_t)rows;
	}
	rpos2 = (plen + (int)l->pos + (int)l->cols) / (int)l->cols;
	if (rows - rpos2 > 0) {
		int sl = snprintf(seq, sizeof(seq), "\x1b[%dA", rows - rpos2);
		if (sl > 0) abAppend(&ab, seq, sl);
	}
	col = (plen + (int)l->pos) % (int)l->cols;
	if (col) {
		int sl = snprintf(seq, sizeof(seq), "\r\x1b[%dC", col);
		if (sl > 0) abAppend(&ab, seq, sl);
	} else {
		abAppend(&ab, "\r", 1);
	}
	l->oldpos = l->pos;
	(void)writeAll(l->ofd, ab.b, (size_t)ab.len);
	abFree(&ab);
}

static void refreshLine(struct linenoiseState *l)
{
	if (mlmode) refreshMultiLine(l);
	else refreshSingleLine(l);
}

static int linenoiseEditInsert(struct linenoiseState *l, char c)
{
	if (l->len < l->buflen - 1) {
		if (l->len == l->pos) {
			l->buf[l->pos++] = c;
			l->buf[++l->len] = '\0';
			if (!mlmode && l->plen + l->len < l->cols && !hintsCallback) {
				char d = maskmode ? '*' : c;
				if (writeAll(l->ofd, &d, 1) != 0) return -1;
			} else {
				refreshLine(l);
			}
		} else {
			memmove(l->buf + l->pos + 1, l->buf + l->pos, l->len - l->pos);
			l->buf[l->pos++] = c;
			l->buf[++l->len] = '\0';
			refreshLine(l);
		}
	}
	return 0;
}

static void linenoiseEditMoveLeft(struct linenoiseState *l)
{
	if (l->pos > 0) { l->pos -= utf8PrevLen(l->buf, l->pos, l->len); refreshLine(l); }
}

static void linenoiseEditMoveRight(struct linenoiseState *l)
{
	if (l->pos < l->len) { l->pos += utf8NextLen(l->buf, l->pos, l->len); refreshLine(l); }
}

static void linenoiseEditMoveHome(struct linenoiseState *l)
{
	if (l->pos != 0) { l->pos = 0; refreshLine(l); }
}

static void linenoiseEditMoveEnd(struct linenoiseState *l)
{
	if (l->pos != l->len) { l->pos = l->len; refreshLine(l); }
}

#define LINENOISE_HISTORY_NEXT 0
#define LINENOISE_HISTORY_PREV 1
static void linenoiseEditHistoryNext(struct linenoiseState *l, int dir)
{
	if (l->hist_ok && history_len > 1) {
		char *dup = strdup(l->buf);
		if (!dup) return;
		free(history[history_len - 1 - l->history_index]);
		history[history_len - 1 - l->history_index] = dup;
		l->history_index += (dir == LINENOISE_HISTORY_PREV) ? 1 : -1;
		if (l->history_index < 0) {
			l->history_index = 0;
			return;
		} else if (l->history_index >= history_len) {
			l->history_index = history_len - 1;
			return;
		}
		snprintf(l->buf, l->buflen, "%s", history[history_len - 1 - l->history_index]);
		l->len = l->pos = strlen(l->buf);
		refreshLine(l);
	}
}

static void linenoiseEditDelete(struct linenoiseState *l)
{
	if (l->len > 0 && l->pos < l->len) {
		size_t n = utf8NextLen(l->buf, l->pos, l->len);
		memmove(l->buf + l->pos, l->buf + l->pos + n, l->len - l->pos - n);
		l->len -= n;
		l->buf[l->len] = '\0';
		refreshLine(l);
	}
}

static void linenoiseEditBackspace(struct linenoiseState *l)
{
	if (l->pos > 0 && l->len > 0) {
		size_t n = utf8PrevLen(l->buf, l->pos, l->len);
		memmove(l->buf + l->pos - n, l->buf + l->pos, l->len - l->pos);
		l->pos -= n;
		l->len -= n;
		l->buf[l->len] = '\0';
		refreshLine(l);
	}
}

static void linenoiseEditDeletePrevWord(struct linenoiseState *l)
{
	size_t old_pos = l->pos;
	while (l->pos > 0 && l->buf[l->pos - 1] == ' ') l->pos--;
	while (l->pos > 0 && l->buf[l->pos - 1] != ' ') l->pos--;
	size_t diff = old_pos - l->pos;
	memmove(l->buf + l->pos, l->buf + old_pos, l->len - old_pos + 1);
	l->len -= diff;
	refreshLine(l);
}

static int historyPushScratch(void)
{
	if (history_max_len == 0) return 0;
	if (!history) {
		history = calloc((size_t)history_max_len + 1, sizeof(char *));
		if (!history) return 0;
	}
	if (history_len > history_max_len) return 0;
	char *copy = strdup("");
	if (!copy) return 0;
	history[history_len++] = copy;
	return 1;
}

static void historyPopScratch(void)
{
	if (!history || history_len <= 0) return;
	history_len--;
	free(history[history_len]);
	history[history_len] = NULL;
}

static int linenoiseEditInner(int stdin_fd, int stdout_fd, char *buf, size_t buflen, const char *prompt, int hist_ok)
{
	struct linenoiseState l;
	l.ifd = stdin_fd;
	l.ofd = stdout_fd;
	l.buf = buf;
	l.buflen = buflen;
	l.prompt = prompt;
	l.plen = strlen(prompt);
	l.oldpos = l.pos = 0;
	l.len = 0;
	l.cols = (size_t)getColumns(stdin_fd, stdout_fd);
	if (l.cols == 0) l.cols = 80;
	l.maxrows = 0;
	l.history_index = 0;
	l.hist_ok = hist_ok;
	l.buf[0] = '\0';
	l.buflen--;

	if (writeAll(l.ofd, prompt, l.plen) != 0) return -1;
	for (;;) {
		char c;
		char seq[3];
		ssize_t nread = read(l.ifd, &c, 1);
		if (nread < 0) {
			if (errno == EINTR) {
				if (g_linenoise_resumed) {
					g_linenoise_resumed = 0;
					l.cols = (size_t)getColumns(l.ifd, l.ofd);
					if (l.cols == 0) l.cols = 80;
					refreshLine(&l);
				}
				continue;
			}
			return -1;
		}
		if (nread == 0) return -1;
		if (c == TAB && completionCallback != NULL) {
			int cr = completeLine(&l);
			if (cr < 0) return (int)l.len;
			if (cr == 0) continue;
			c = (char)cr;
		}
		if (c == '?' && helpCallback != NULL && !maskmode) {
			if (mlmode) linenoiseEditMoveEnd(&l);
			if (hintsCallback) {
				linenoiseHintsCallback *hc = hintsCallback;
				hintsCallback = NULL;
				refreshLine(&l);
				hintsCallback = hc;
			}
			(void)writeAll(l.ofd, "?\r\n", 3);
			int was_raw = (int)rawmode;
			if (was_raw) disableRawMode(l.ifd);
			helpCallback(l.buf);
			fflush(stdout);
			fflush(stderr);
			if (was_raw) (void)enableRawMode(l.ifd);
			l.maxrows = 0;
			l.oldpos = 0;
			refreshLine(&l);
			continue;
		}
		switch (c) {
		case ENTER:
			if (mlmode) linenoiseEditMoveEnd(&l);
			if (hintsCallback) {
				linenoiseHintsCallback *hc = hintsCallback;
				hintsCallback = NULL;
				refreshLine(&l);
				hintsCallback = hc;
			}
			return (int)l.len;
		case CTRL_C:
			errno = EAGAIN;
			return -1;
		case BACKSPACE:
		case CTRL_H:
			linenoiseEditBackspace(&l);
			break;
		case CTRL_D:
			if (l.len > 0) {
				linenoiseEditDelete(&l);
			} else {
				return -1;
			}
			break;
		case CTRL_T:
			if (l.pos > 0 && l.pos < l.len && (unsigned char)buf[l.pos - 1] < 0x80 &&
			    (unsigned char)buf[l.pos] < 0x80) {
				char aux = buf[l.pos - 1];
				buf[l.pos - 1] = buf[l.pos];
				buf[l.pos] = aux;
				if (l.pos != l.len - 1) l.pos++;
				refreshLine(&l);
			}
			break;
		case CTRL_B:
			linenoiseEditMoveLeft(&l);
			break;
		case CTRL_F:
			linenoiseEditMoveRight(&l);
			break;
		case CTRL_P:
			linenoiseEditHistoryNext(&l, LINENOISE_HISTORY_PREV);
			break;
		case CTRL_N:
			linenoiseEditHistoryNext(&l, LINENOISE_HISTORY_NEXT);
			break;
		case ESC:
			seq[0] = seq[1] = seq[2] = 0;
			{
				int rr = readByteTimeout(l.ifd, &seq[0], 50);
				if (rr < 0) return -1;
				if (rr == 0) break; /* lone ESC */
			}
			if (seq[0] == '[') {
				int param = 0, nparam = 0, multi = 0, got_final = 0;
				char fin = 0;
				for (int it = 0; it < 32; it++) {
					char b;
					int rr = readByteTimeout(l.ifd, &b, 50);
					if (rr < 0) return -1;
					if (rr == 0) break;
					if ((unsigned char)b >= 0x40 && (unsigned char)b <= 0x7E) {
						fin = b;
						got_final = 1;
						break;
					}
					nparam++;
					if (b >= '0' && b <= '9') {
						if (param < 1000) param = param * 10 + (b - '0');
					} else {
						multi = 1;
					}
				}
				if (!got_final) break;
				if (fin == '~') {
					if (!multi && nparam > 0) {
						if (param == 3) linenoiseEditDelete(&l);
						else if (param == 1 || param == 7) linenoiseEditMoveHome(&l);
						else if (param == 4 || param == 8) linenoiseEditMoveEnd(&l);
					}
				} else if (nparam == 0) {
					switch (fin) {
					case 'A': linenoiseEditHistoryNext(&l, LINENOISE_HISTORY_PREV); break;
					case 'B': linenoiseEditHistoryNext(&l, LINENOISE_HISTORY_NEXT); break;
					case 'C': linenoiseEditMoveRight(&l); break;
					case 'D': linenoiseEditMoveLeft(&l); break;
					case 'H': linenoiseEditMoveHome(&l); break;
					case 'F': linenoiseEditMoveEnd(&l); break;
					default: break;
					}
				}
			} else if (seq[0] == 'O') {
				int rr = readByteTimeout(l.ifd, &seq[1], 50);
				if (rr < 0) return -1;
				if (rr == 0) break;
				switch (seq[1]) {
				case 'H': linenoiseEditMoveHome(&l); break;
				case 'F': linenoiseEditMoveEnd(&l); break;
				default: break;
				}
			}
			break;
		case CTRL_U:
			buf[0] = '\0';
			l.pos = l.len = 0;
			refreshLine(&l);
			break;
		case CTRL_K:
			buf[l.pos] = '\0';
			l.len = l.pos;
			refreshLine(&l);
			break;
		case CTRL_A:
			linenoiseEditMoveHome(&l);
			break;
		case CTRL_E:
			linenoiseEditMoveEnd(&l);
			break;
		case CTRL_L:
			linenoiseClearScreen();
			refreshLine(&l);
			break;
		case CTRL_W:
			linenoiseEditDeletePrevWord(&l);
			break;
		default:
			if ((unsigned char)c >= 0x20 && linenoiseEditInsert(&l, c)) return -1;
			break;
		}
	}
}

static int linenoiseEdit(int stdin_fd, int stdout_fd, char *buf, size_t buflen, const char *prompt)
{
	int pushed = historyPushScratch();
	int rc = linenoiseEditInner(stdin_fd, stdout_fd, buf, buflen, prompt, pushed);
	if (pushed) historyPopScratch();
	return rc;
}

static int linenoiseRaw(char *buf, size_t buflen, const char *prompt)
{
	if (buflen <= 1) { errno = EINVAL; return -1; }
	if (enableRawMode(STDIN_FILENO) == -1) return -1;
	int count = linenoiseEdit(STDIN_FILENO, STDOUT_FILENO, buf, buflen, prompt);
	int saved_errno = errno;
	disableRawMode(STDIN_FILENO);
	printf("\n");
	if (count == -1) errno = saved_errno;
	return count;
}

static char *linenoiseNoTTY(void)
{
	char *line = NULL;
	size_t len = 0;
	ssize_t nread = getline(&line, &len, stdin);
	if (nread < 0) {
		free(line);
		return NULL;
	}
	while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) {
		line[--nread] = '\0';
	}
	return line;
}

char *linenoise(const char *prompt)
{
	if (!isatty(STDIN_FILENO)) return linenoiseNoTTY();
	if (isUnsupportedTerm()) {
		printf("%s", prompt);
		fflush(stdout);
		return linenoiseNoTTY();
	}
	char buf[LINENOISE_MAX_LINE];
	int count = linenoiseRaw(buf, sizeof(buf), prompt);
	if (count == -1) return NULL;
	return strdup(buf);
}

void linenoiseFree(void *ptr) { free(ptr); }

int linenoiseHistoryAdd(const char *line)
{
	if (history_max_len == 0) return 0;
	if (!history) {
		history = calloc((size_t)history_max_len + 1, sizeof(char *));
		if (!history) return 0;
	}
	if (history_len && !strcmp(history[history_len - 1], line)) return 0;
	char *linecopy = strdup(line);
	if (!linecopy) return 0;
	if (history_len == history_max_len) {
		free(history[0]);
		memmove(history, history + 1, sizeof(char *) * (size_t)(history_max_len - 1));
		history_len--;
	}
	history[history_len++] = linecopy;
	return 1;
}

int linenoiseHistorySetMaxLen(int len)
{
	if (len < 1) return 0;
	if (history) {
		int tocopy = history_len < len ? history_len : len;
		char **new_h = calloc((size_t)len + 1, sizeof(char *));
		if (!new_h) return 0;
		for (int j = 0; j < tocopy; j++)
			new_h[j] = history[history_len - tocopy + j];
		for (int j = 0; j < history_len - tocopy; j++)
			free(history[j]);
		free(history);
		history = new_h;
		history_len = tocopy;
	}
	history_max_len = len;
	return 1;
}

/* Open a history file safely: no symlinks, no blocking on FIFOs, regular file
 * owned by the effective user only. Returns fd or -1. */
static int historyOpen(const char *filename, int flags, mode_t mode)
{
	struct stat st;
	int fd = open(filename, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
	if (fd < 0) return -1;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
		close(fd);
		return -1;
	}
	return fd;
}

int linenoiseHistorySave(const char *filename)
{
	if (!filename || !*filename || !strcmp(filename, "/dev/null")) return 0;
	mode_t old_umask = umask(S_IXUSR | S_IRWXG | S_IRWXO);
	int fd = historyOpen(filename, O_WRONLY | O_CREAT, 0600);
	umask(old_umask);
	if (fd < 0) return -1;
	if (ftruncate(fd, 0) != 0 || fchmod(fd, 0600) != 0) { close(fd); return -1; }
	FILE *fp = fdopen(fd, "w");
	if (!fp) { close(fd); return -1; }
	for (int j = 0; j < history_len; j++) {
		if (!history[j] || !history[j][0]) continue;
		fprintf(fp, "%s\n", history[j]);
	}
	int werr = ferror(fp) || fflush(fp) != 0;
	if (fclose(fp) != 0 || werr) return -1;
	return 0;
}

int linenoiseHistoryLoad(const char *filename)
{
	if (!filename || !*filename || !strcmp(filename, "/dev/null")) return 0;
	int fd = historyOpen(filename, O_RDONLY, 0);
	if (fd < 0) return -1;
	FILE *fp = fdopen(fd, "r");
	if (!fp) { close(fd); return -1; }
	char buf[LINENOISE_MAX_LINE];
	while (fgets(buf, sizeof(buf), fp) != NULL) {
		char *p = strchr(buf, '\r');
		if (!p) p = strchr(buf, '\n');
		if (p) *p = '\0';
		/* Strip C0 control chars and DEL so tampered history cannot inject ANSI escapes. */
		size_t dst = 0;
		for (size_t src = 0; buf[src]; src++) {
			unsigned char c = (unsigned char)buf[src];
			if (c >= 0x20 && c != 0x7f) buf[dst++] = (char)c;
		}
		buf[dst] = '\0';
		if (!buf[0]) continue;
		linenoiseHistoryAdd(buf);
	}
	fclose(fp);
	return 0;
}
