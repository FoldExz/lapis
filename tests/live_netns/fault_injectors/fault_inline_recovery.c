/* Isolated tests only: fail the second link update or pause after the first. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

int bpf_link_update(int fd, int prog, const struct bpf_link_update_opts *opts)
{
	static unsigned calls;
	int (*next)(int, int, const struct bpf_link_update_opts *) = dlsym(RTLD_NEXT, "bpf_link_update");
	if (!next) { errno = ENOSYS; return -ENOSYS; }
	calls++;
	const char *mode = getenv("LAPIS_TEST_RECOVERY_FAULT");
	if (mode && mode[0] == 'f' && calls == 2) { errno = EIO; return -EIO; }
	int rc = next(fd, prog, opts);
	if (!rc && mode && mode[0] == 'p' && calls == 1) {
		const char *marker = getenv("LAPIS_TEST_RECOVERY_MARKER");
		int mark = marker ? open(marker, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
		if (mark >= 0) close(mark);
		raise(SIGSTOP);
	}
	return rc;
}
