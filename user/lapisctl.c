/* lapisctl: LAPIS control plane client.
 * Connects to the lapis_run daemon via a Unix-domain socket and sends one command.
 * Only the daemon process reads or writes BPF maps; this client never touches them directly.
 *
 * Usage: lapisctl [--socket PATH] [--timeout MS] COMMAND [ARGS...]
 *
 * Security: the daemon verifies the peer credential (SO_PEERCRED uid == 0) before processing any
 * command.  lapisctl itself does not need to be setuid; run it as root or via sudo. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include "lapis_control.h"

int main(int argc, char **argv)
{
	const char *path = LAPIS_CTL_DEFAULT_SOCKET;
	int first = 1;
	int timeout_ms = 5000;   /* default 5 s receive timeout; override with --timeout */

	while (first < argc && argv[first][0] == '-') {
		if (!strcmp(argv[first], "--socket") && first + 1 < argc) {
			path = argv[first + 1]; first += 2;
		} else if (!strcmp(argv[first], "--timeout") && first + 1 < argc) {
			char *end; errno = 0;
			long v = strtol(argv[first + 1], &end, 10);
			if (errno || *end || v < 1 || v > 60000) {
				fprintf(stderr, "invalid --timeout (expected 1..60000 ms)\n");
				return 2;
			}
			timeout_ms = (int)v; first += 2;
		} else {
			break;
		}
	}

	if (first >= argc) {
		fprintf(stderr, "usage: %s [--socket PATH] [--timeout MS] COMMAND [ARGS...]\n", argv[0]);
		return 2;
	}

	/* Build the command line.  Reject embedded newlines to prevent protocol injection:
	 * the wire format is newline-delimited; a newline inside an argument would split
	 * the stream into two separate commands at the daemon side. */
	char request[LAPIS_CTL_MAX_LINE];
	size_t used = 0;
	for (int i = first; i < argc; i++) {
		const char *arg = argv[i];
		size_t n = strlen(arg);
		/* Newline injection guard */
		for (size_t j = 0; j < n; j++) {
			if (arg[j] == '\n' || arg[j] == '\r') {
				fprintf(stderr, "argument contains newline; rejected\n");
				return 2;
			}
		}
		size_t separator = used != 0;
		if (n >= sizeof(request) || used + separator + n + 2 > sizeof(request)) {
			fprintf(stderr, "command too long\n");
			return 2;
		}
		if (used) request[used++] = ' ';
		memcpy(request + used, arg, n);
		used += n;
	}
	request[used++] = '\n';
	request[used]   = '\0';

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) { perror("socket"); return 1; }

	/* Set receive timeout so lapisctl never hangs if the daemon is unresponsive. */
	struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof(addr.sun_path)) {
		fprintf(stderr, "socket path too long\n"); close(fd); return 2;
	}
	strcpy(addr.sun_path, path);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
		perror("connect"); close(fd); return 1;
	}
	if (send(fd, request, used, MSG_NOSIGNAL) != (ssize_t)used) {
		perror("send"); close(fd); return 1;
	}
	if (shutdown(fd, SHUT_WR)) { perror("shutdown"); close(fd); return 1; }

	char response[LAPIS_CTL_MAX_RESPONSE];
	size_t received = 0;
	while (received < sizeof(response) - 1) {
		ssize_t n = recv(fd, response + received, sizeof(response) - 1 - received, 0);
		if (n == 0) break;
		if (n < 0) {
			if (errno == EINTR) continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				fprintf(stderr, "timeout waiting for daemon response\n");
			else
				perror("recv");
			close(fd); return 1;
		}
		received += (size_t)n;
	}
	close(fd);
	if (!received) {
		fprintf(stderr, "daemon closed the connection without a response\n");
		return 1;
	}
	response[received] = '\0';
	if (fwrite(response, 1, received, stdout) != received) return 1;
	return !strncmp(response, "ERR", 3);
}
