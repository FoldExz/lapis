/* Load a LAPIS object for verifier diagnostics without attaching it to a NIC. */
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lapis_load.h"

static char verifier_log[2 * 1024 * 1024];

int main(int argc, char **argv)
{
	int stats = 0;
	const char *path = NULL;
	if (argc == 3 && strcmp(argv[1], "--load-only") == 0) {
		path = argv[2];
	} else if (argc == 4 && strcmp(argv[1], "--load-only") == 0 && strcmp(argv[2], "--stats") == 0) {
		stats = 1;
		path = argv[3];
	} else {
		fprintf(stderr, "Usage: %s --load-only [--stats] PATH_TO_BPF_OBJECT\n", argv[0]);
		return 2;
	}

	struct bpf_object *object = bpf_object__open_file(path, NULL);
	long open_error = libbpf_get_error(object);
	if (!object || open_error) {
		int error = open_error ? (int)-open_error : (errno ? errno : EIO);
		fprintf(stderr, "Cannot open %s: %s\n", path, strerror(error));
		return 1;
	}

	if (!bpf_object__find_program_by_name(object, "lapis_in") ||
	    !bpf_object__find_program_by_name(object, "lapis_admin")) {
		fprintf(stderr, "Missing LAPIS entry points in %s\n", path);
		bpf_object__close(object);
		return 1;
	}

	struct bpf_program *program;
	bpf_object__for_each_program(program, object) {
		bpf_program__set_log_buf(program, verifier_log, sizeof(verifier_log));
		/* log_level 4 = BPF_LOG_STATS (concise processed insns + stack depth). */
		bpf_program__set_log_level(program, stats ? 4 : 0);
	}

	int result = lapis_configure_tcx(object, 0);
	if (!result && !stats) {
		result = bpf_object__load(object);
	} else if (!result && stats) {
		/* Load normally then print stats per program via individual log buffers. */
		size_t nprog = 0;
		bpf_object__for_each_program(program, object) nprog++;
		char (*logs)[65536] = calloc(nprog ? nprog : 1, 65536);
		size_t idx = 0;
		bpf_object__for_each_program(program, object) {
			if (logs) bpf_program__set_log_buf(program, logs[idx], 65536);
			idx++;
		}
		result = bpf_object__load(object);
		idx = 0;
		bpf_object__for_each_program(program, object) {
			if (logs && logs[idx][0]) {
				printf("[%s]\n%s", bpf_program__name(program), logs[idx]);
			}
			idx++;
		}
		if (!result) {
			struct bpf_map *map;
			size_t nmap = 0;
			printf("[maps]\n");
			bpf_object__for_each_map(map, object) {
				if (bpf_map__is_internal(map)) continue;
				printf("  %-18s type=%-2u key=%-4u val=%-6u max=%-7u flags=0x%x\n",
				       bpf_map__name(map), bpf_map__type(map),
				       bpf_map__key_size(map), bpf_map__value_size(map),
				       bpf_map__max_entries(map), bpf_map__map_flags(map));
				nmap++;
			}
			printf("total_maps=%zu\n", nmap);
		}
		free(logs);
	}

	if (result) {
		size_t len = strlen(verifier_log);
		fputs(verifier_log + (len > 8192 ? len - 8192 : 0), stderr);
		fprintf(stderr, "BPF load failed: %s (%d)\n", strerror(-result), result);
	} else {
		printf("BPF load PASS: %s\n", path);
	}
	bpf_object__close(object);
	return result ? 1 : 0;
}
