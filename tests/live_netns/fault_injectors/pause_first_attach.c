/* Loaded only by the isolated live test to stop the daemon at confirmation. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include "lapis/types.h"

int bpf_prog_test_run_opts(int fd, struct bpf_test_run_opts *opts)
{
	int (*run)(int, struct bpf_test_run_opts *) = dlsym(RTLD_NEXT, "bpf_prog_test_run_opts");
	if (!run) return -ENOSYS;
	const unsigned char *data = opts->data_in;
	if (data && opts->data_size_in >= LAPIS_ADMIN_TX_OFFSET + sizeof(struct lapis_admin_tx) &&
	    data[14] == ADMIN_CONFIRM_TX) {
		struct lapis_admin_tx req;
		memcpy(&req, data + LAPIS_ADMIN_TX_OFFSET, sizeof(req));
		if (req.first_attach) raise(SIGSTOP);
	}
	return run(fd, opts);
}
