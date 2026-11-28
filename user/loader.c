/* Load a LAPIS object for verifier diagnostics without attaching it to a NIC. */
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "lapis_load.h"

static char verifier_log[2 * 1024 * 1024];

int main(int argc, char **argv)
{
	if (argc != 3 || strcmp(argv[1], "--load-only") != 0) {
		fprintf(stderr, "Usage: %s --load-only PATH_TO_BPF_OBJECT\n", argv[0]);
		return 2;
	}

	struct bpf_object *object = bpf_object__open_file(argv[2], NULL);
	long open_error = libbpf_get_error(object);
	if (!object || open_error) {
		int error = open_error ? (int)-open_error : (errno ? errno : EIO);
		fprintf(stderr, "Cannot open %s: %s\n", argv[2], strerror(error));
		return 1;
	}

	if (!bpf_object__find_program_by_name(object, "lapis_in") ||
	    !bpf_object__find_program_by_name(object, "lapis_admin")) {
		fprintf(stderr, "Missing LAPIS entry points in %s\n", argv[2]);
		bpf_object__close(object);
		return 1;
	}

	struct bpf_program *program;
	bpf_object__for_each_program(program, object) {
		bpf_program__set_log_buf(program, verifier_log, sizeof(verifier_log));
		/* Libbpf retries a rejected load with logging enabled. */
		bpf_program__set_log_level(program, 0);
	}

	int result = lapis_configure_tcx(object, 0);
	if (!result) result = bpf_object__load(object);
	if (result) {
		size_t len = strlen(verifier_log);
		fputs(verifier_log + (len > 8192 ? len - 8192 : 0), stderr);
		fprintf(stderr, "BPF load failed: %s (%d)\n", strerror(-result), result);
	}
	else
		printf("BPF load PASS: %s\n", argv[2]);
	bpf_object__close(object);
	return result ? 1 : 0;
}
