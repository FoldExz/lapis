CLANG ?= clang-18
CC ?= cc
PROFILE ?= v5
PROFILE_ID = v5-$(BUILD_TYPE)
OUT ?= build
SOURCE_DATE_EPOCH ?= 1767225600
BUILD_TYPE ?= release
ifeq ($(BUILD_TYPE),release)
HOST_HARDEN_CFLAGS = -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE -Wformat=2 -Werror=format-security
HOST_LDFLAGS = -Wl,-z,relro,-z,now,-z,noexecstack -pie
else ifeq ($(BUILD_TYPE),asan)
HOST_HARDEN_CFLAGS = -O1 -U_FORTIFY_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer
HOST_LDFLAGS = -fsanitize=address,undefined
else ifeq ($(BUILD_TYPE),tsan)
# GCC warns that ThreadSanitizer does not instrument standalone atomic fences.
TSAN_FENCE_WARNING := $(shell $(CC) -Werror -Wno-error=tsan -fsyntax-only -x c /dev/null >/dev/null 2>&1 && printf '%s' -Wno-error=tsan)
HOST_HARDEN_CFLAGS = -O1 -U_FORTIFY_SOURCE -fsanitize=thread -fno-omit-frame-pointer $(TSAN_FENCE_WARNING)
HOST_LDFLAGS = -fsanitize=thread
else ifeq ($(BUILD_TYPE),debug)
HOST_HARDEN_CFLAGS = -O0 -U_FORTIFY_SOURCE
HOST_LDFLAGS =
else
$(error Unsupported BUILD_TYPE=$(BUILD_TYPE); expected release, asan, tsan, or debug)
endif
PROFILE_FLAGS =
CC_MACHINE := $(shell $(CC) -dumpmachine)
ARCH_INC ?= /usr/include/$(CC_MACHINE)
ifneq ($(filter x86_64-% i386-% i486-% i586-% i686-%,$(CC_MACHINE)),)
BPF_ARCH ?= x86
else ifneq ($(filter aarch64-%,$(CC_MACHINE)),)
BPF_ARCH ?= arm64
else
BPF_ARCH ?= generic
endif
KERN_TEST_RUNNER ?=
BPFFLAGS = -O2 -g -Wall -Wextra -Werror -Wno-misleading-indentation -Wno-unused-function \
           -ffile-prefix-map=$(CURDIR)=. -target bpf -mcpu=v3 -D__TARGET_ARCH_$(BPF_ARCH) -Iinclude -Isrc/bpf -Isrc/models -I$(ARCH_INC)
HOSTFLAGS = -O2 -g -Wall -Wextra -Werror -Wno-unknown-pragmas -ffile-prefix-map=$(CURDIR)=. -Iinclude -Isrc/models -Isrc/daemon -Isrc/daemon/acl -Isrc/daemon/config -Isrc/daemon/ctl -Isrc/daemon/net -Isrc/daemon/telemetry -I$(OUT) -pthread $(HOST_HARDEN_CFLAGS)
PROFILE_STAMP = $(OUT)/.lapis-profile
HDRS = $(wildcard include/lapis/*.h include/lapis/parse/*.h include/lapis/net/*.h include/lapis/ml/*.h include/lapis/userspace/*.h src/bpf/*.h src/bpf/l3/*.h src/bpf/proto/*.h src/bpf/acl/*.h src/bpf/policy/*.h src/bpf/ml/*.h) src/models/macro_models.h $(PROFILE_STAMP)
PREFIX ?= /usr/local
DESTDIR ?=
.PHONY: check-docs all bpf host test test-host test-ml-invariants test-epoch-bank test-deploy-install test-live-netns test-live-netns-full protocol-host validate-generation-host stress-host test-testbed poc-host fuzz-ctl verify-contracts verify-contracts-privileged clean install check-tools webui webui-check ae-smoke dist-blind codegen-check FORCE
all: bpf host $(OUT)/lapisd.service
bpf: $(OUT)/lapis.bpf.o $(OUT)/lapis.test.bpf.o $(OUT)/xdp_pass.bpf.o
$(OUT)/xdp_pass.bpf.o: tests/kernel_bpf/xdp_pass.bpf.c $(PROFILE_STAMP) | $(OUT)
	$(CLANG) $(BPFFLAGS) -c $< -o $@
host: $(OUT)/loader $(OUT)/kern_test $(OUT)/prim_test $(OUT)/e2e $(OUT)/lapis_attach $(OUT)/lapis_run $(OUT)/lapisctl $(OUT)/restore-timed-blocks $(OUT)/xdp_bench $(OUT)/lapis_txgen
$(OUT):
	mkdir -p $(OUT)
$(PROFILE_STAMP): FORCE | $(OUT)
	@if [ ! -f "$@" ]; then (set -C; printf '%s\n' '$(PROFILE_ID)' > "$@") || test -f "$@" || exit 1; fi
	@if [ "$$(cat "$@")" != '$(PROFILE_ID)' ]; then \
		echo "$(OUT) belongs to a different LAPIS build profile; choose a separate OUT" >&2; exit 1; \
	fi

$(OUT)/lapis.bpf.o: src/bpf/lapis.bpf.c $(HDRS) | $(OUT)
	$(CLANG) $(BPFFLAGS) -c $< -o $@
$(OUT)/lapis.test.bpf.o: src/bpf/lapis.bpf.c $(HDRS) | $(OUT)
	$(CLANG) $(BPFFLAGS) -DLAPIS_TEST -c $< -o $@
$(OUT)/prim_test: tests/host_c/prim_test.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ $(HOST_LDFLAGS)
$(OUT)/loader: src/daemon/loader.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)
KERN_TEST_SUITES = $(wildcard tests/kernel_bpf/suites/*.h)
SECURITY_HOST_DEPS = $(wildcard tests/host_c/harness/*.h tests/host_c/suites/*.h)

$(OUT)/kern_test: tests/kernel_bpf/kern_test.c tests/fixtures/kt.h tests/fixtures/frames.h tests/fixtures/kernel_datapath_tests.h $(KERN_TEST_SUITES) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Itests/fixtures -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)

test: bpf $(OUT)/loader $(OUT)/kern_test $(OUT)/prim_test test-epoch-bank
	$(OUT)/prim_test
	LAPIS_TEST_OUT=$(OUT) python3 tests/unit/test_prim.py
	$(KERN_TEST_RUNNER) $(OUT)/loader --load-only $(OUT)/lapis.bpf.o
	$(KERN_TEST_RUNNER) $(OUT)/loader --load-only $(OUT)/lapis.test.bpf.o
	$(KERN_TEST_RUNNER) $(OUT)/kern_test $(OUT)/lapis.test.bpf.o
clean:
	rm -rf -- "$(OUT)"

$(OUT)/e2e: tests/kernel_bpf/e2e.c tests/fixtures/kt.h tests/fixtures/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Itests/fixtures -Wno-missing-field-initializers -Wno-unused-function $< -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)

$(OUT)/xdp_bench: experiments/benchmarks/micro/xdp_bench.c $(OUT)/daemon_acl_compiler.o $(OUT)/daemon_acl_validate.o $(OUT)/daemon_acl_map_writer.o tests/fixtures/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Itests/fixtures -Wno-unused-function -Wno-missing-field-initializers $< $(OUT)/daemon_acl_compiler.o $(OUT)/daemon_acl_validate.o $(OUT)/daemon_acl_map_writer.o -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)

$(OUT)/lapis_txgen: experiments/testbed/node1/lapis_txgen.c $(PROFILE_STAMP) | $(OUT)
	$(CC) $(HOSTFLAGS) -std=c11 $< -o $@ $(HOST_LDFLAGS)

$(OUT)/lapis_attach: src/tools/lapis_attach.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)

DAEMON_SRCS = \
	$(addprefix src/daemon/acl/,acl_blocks.c acl_dynamic.c acl_map_writer.c acl_compiler.c acl_validate.c acl_cli_parse.c acl_policy_json.c acl_policy_json_encode.c acl_policy_io.c) \
	$(addprefix src/daemon/config/,cfg_history.c cfg_store.c cfg_tx.c cfg_validate.c confirm_probe.c storage_paths.c) \
	$(addprefix src/daemon/ctl/,ctl_blocks.c ctl_query.c ctl_server.c ctl_set.c ctl_tx.c) \
	$(addprefix src/daemon/net/,egress.c local_scope.c netif_xdp.c) \
	$(addprefix src/daemon/telemetry/,async_log.c daemon_state.c latency_probe.c telemetry.c)
DAEMON_HDRS = src/daemon/control.h $(wildcard src/daemon/acl/*.h src/daemon/config/*.h src/daemon/ctl/*.h src/daemon/net/*.h src/daemon/telemetry/*.h)
vpath %.c src/daemon/acl src/daemon/config src/daemon/ctl src/daemon/net src/daemon/telemetry
DAEMON_OBJS = $(patsubst %.c,$(OUT)/daemon_%.o,$(notdir $(DAEMON_SRCS)))

$(OUT)/daemon_%.o: %.c $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers -MMD -MP -c $< -o $@

$(OUT)/lapis_run: src/daemon/main.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz $(HOST_LDFLAGS)

$(OUT)/lapisctl: src/cli/lapisctl.c src/cli/linenoise.c src/cli/linenoise.h src/cli/cli_registry.h src/cli/cli_canonical.h src/cli/lapisctl_tui.h src/cli/lapisctl_lat_tui.h src/daemon/control.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Isrc/cli src/cli/lapisctl.c src/cli/linenoise.c -o $@ $(HOST_LDFLAGS)

$(OUT)/restore-timed-blocks: src/tools/restore_timed_blocks.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ -lbpf $(HOST_LDFLAGS)

$(OUT)/protocol_state_host: tests/host_c/protocol_state_host.c tests/host_c/security_host.c $(SECURITY_HOST_DEPS) src/bpf/lapis.bpf.c tests/fixtures/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/fixtures/mock -Isrc/bpf -Itests/fixtures $< -o $@ $(HOST_LDFLAGS)
protocol-host: $(OUT)/protocol_state_host
	$(OUT)/protocol_state_host
$(OUT)/validate_generation_host: tests/host_c/validate_generation_host.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz -Wl,--wrap=logger_audit_ready,--wrap=generation_status,--wrap=generation_command,--wrap=reconcile_services $(HOST_LDFLAGS)
validate-generation-host: $(OUT)/validate_generation_host
	$(OUT)/validate_generation_host
$(OUT)/control_plane_host: tests/host_c/control_plane_host.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) $(OUT)/lapis.bpf.o | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz \
	  -Wl,--wrap=bpf_map_get_next_key,--wrap=bpf_map_lookup_elem,--wrap=bpf_map_delete_elem,--wrap=bpf_map_update_elem \
	  -Wl,--wrap=bpf_map_create,--wrap=bpf_map_freeze,--wrap=bpf_map_get_fd_by_id,--wrap=bpf_obj_get_info_by_fd \
	  -Wl,--wrap=bpf_map_lookup_elem_flags,--wrap=bpf_prog_test_run_opts,--wrap=bpf_program__fd \
	  -Wl,--wrap=bpf_xdp_detach,--wrap=bpf_xdp_query_id,--wrap=egress_check_slot \
	  -Wl,--wrap=send \
	  -Wl,--wrap=fsync,--wrap=unlink,--wrap=unlinkat \
	  -Wl,--wrap=bpf_obj_pin,--wrap=bpf_program__pin,--wrap=bpf_map_lookup_batch,--wrap=bpf_map_update_batch $(HOST_LDFLAGS)
$(OUT)/security_host: tests/host_c/security_host.c $(SECURITY_HOST_DEPS) src/bpf/lapis.bpf.c tests/fixtures/frames.h tests/fixtures/mock/bpf/bpf_helpers.h tests/fixtures/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/fixtures/mock -Isrc/bpf -Itests/fixtures $< -o $@ $(HOST_LDFLAGS)
$(OUT)/baseline_ramp: tests/host_c/baseline_ramp.c tests/host_c/security_host.c $(SECURITY_HOST_DEPS) src/bpf/lapis.bpf.c tests/fixtures/frames.h tests/fixtures/mock/bpf/bpf_helpers.h tests/fixtures/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/fixtures/mock -Isrc/bpf -Itests/fixtures $< -o $@ $(HOST_LDFLAGS)
$(OUT)/async_log_test: tests/host_c/async_log_test.c src/daemon/telemetry/async_log.c src/daemon/telemetry/async_log.h src/daemon/telemetry/daemon_state.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) tests/host_c/async_log_test.c src/daemon/telemetry/async_log.c -o $@ $(HOST_LDFLAGS)
$(OUT)/storage_paths_test: tests/host_c/storage_paths_test.c src/daemon/config/storage_paths.c $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) tests/host_c/storage_paths_test.c src/daemon/config/storage_paths.c -o $@ $(HOST_LDFLAGS)
$(OUT)/acl_compiler_host: tests/host_c/acl_compiler_host.c src/daemon/acl/acl_compiler.c src/daemon/acl/acl_validate.c src/daemon/acl/acl_cli_parse.c src/daemon/acl/acl_policy_json.c src/daemon/acl/acl_policy_json_encode.c src/daemon/acl/acl_policy_io.c $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers tests/host_c/acl_compiler_host.c src/daemon/acl/acl_compiler.c src/daemon/acl/acl_validate.c src/daemon/acl/acl_cli_parse.c src/daemon/acl/acl_policy_json.c src/daemon/acl/acl_policy_json_encode.c src/daemon/acl/acl_policy_io.c -o $@ $(HOST_LDFLAGS)
$(OUT)/timed_blocks_restore_host: tests/host_c/timed_blocks_restore_host.c src/tools/restore_timed_blocks.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ -lbpf \
	    -Wl,--wrap=bpf_map_get_next_key,--wrap=bpf_map_lookup_elem,--wrap=bpf_map_update_elem $(HOST_LDFLAGS)
$(OUT)/cli_contract_host: tests/host_c/cli_contract_host.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz \
	  -Wl,--wrap=bpf_map_get_next_key,--wrap=bpf_map_lookup_elem,--wrap=bpf_map_delete_elem,--wrap=bpf_map_update_elem \
	  -Wl,--wrap=bpf_map_create,--wrap=bpf_map_freeze,--wrap=bpf_obj_get_info_by_fd \
	  -Wl,--wrap=bpf_map_lookup_elem_flags,--wrap=bpf_prog_test_run_opts,--wrap=bpf_program__fd \
	  -Wl,--wrap=bpf_xdp_detach,--wrap=bpf_xdp_query_id \
	  -Wl,--wrap=bpf_map_lookup_batch,--wrap=bpf_map_update_batch \
	  -Wl,--wrap=getgrnam_r $(HOST_LDFLAGS)
test-host: $(OUT)/acl_compiler_host $(OUT)/timed_blocks_restore_host $(OUT)/prim_test $(OUT)/security_host $(OUT)/baseline_ramp $(OUT)/async_log_test $(OUT)/storage_paths_test $(OUT)/control_plane_host $(OUT)/cli_contract_host $(OUT)/lapis_run $(OUT)/lapisctl $(OUT)/lapis.bpf.o $(OUT)/xdp_pass.bpf.o webui-check validate-generation-host test-deploy-install test-epoch-bank test-ml-invariants
	bash tests/harness/test_deployment_rollback.sh
	if [ -f scripts/ops/start_local_background.sh ]; then python3 -m unittest -v tests/unit/test_local_launcher.py; fi
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_storage_paths.py
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_lapisctl.py
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_linenoise_pty.py
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_cli_contract.py
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_audit_regressions.py tests/unit/test_p0_audit_regressions.py tests/unit/test_lapis_exporter.py tests/unit/test_baselines_and_frames.py
	$(OUT)/storage_paths_test
	$(OUT)/acl_compiler_host
	$(OUT)/timed_blocks_restore_host
	$(OUT)/prim_test
	LAPIS_TEST_OUT=$(OUT) python3 tests/unit/test_prim.py
	$(OUT)/security_host
	$(OUT)/baseline_ramp
	$(OUT)/async_log_test
	$(OUT)/control_plane_host $(OUT)/lapis.bpf.o

test-deploy-install:
	python3 -m unittest -v tests/unit/test_deploy_install.py

test-ml-invariants:
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest ml/pipelines/test_ml_invariants.py

test-testbed:
	PYTHONPATH=. python3 -m unittest discover -s tests/unit/testbed_and_eval -p "test_*.py" -v

LIVE_NETNS_UNSHARE_TESTS = \
	tests/live_netns/acl_live.py \
	tests/live_netns/boot_fault_live.py \
	tests/live_netns/challenge_evasion_live.py \
	tests/live_netns/host_tc_egress_live.py \
	tests/live_netns/lifecycle_recovery_live.py \
	tests/live_netns/overload_mgmt_live.py \
	tests/live_netns/post_auth_cgnat_live.py \
	tests/live_netns/restart_recovery_live.py \
	tests/live_netns/tcp_observer_live.py

LIVE_NETNS_RUN = $(KERN_TEST_RUNNER) timeout 120 unshare --mount --net --propagation private env LAPIS_TEST_OUT=$(OUT) python3 -B

test-live-netns: $(OUT)/lapis.bpf.o $(OUT)/xdp_pass.bpf.o $(OUT)/lapis_run $(OUT)/lapisctl $(OUT)/lapisd.service
	@set -eu; \
	for t in $(LIVE_NETNS_UNSHARE_TESTS); do \
		echo "=== [live-netns] $$t ==="; \
		$(LIVE_NETNS_RUN) "$$t"; \
	done; \
	echo "=== [live-netns] tests/live_netns/systemd_live.py ==="; \
	$(KERN_TEST_RUNNER) timeout 120 env LAPIS_TEST_OUT=$(OUT) python3 -B tests/live_netns/systemd_live.py; \
	echo "=== [live-netns] tests/live_netns/box_black_3vm.py --dry-run ==="; \
	python3 -B tests/live_netns/box_black_3vm.py --dry-run >/dev/null; \
	echo "ALL single-host live_netns suites PASSED."

LIVE_NETNS_ROOTFS = $(abspath $(OUT))/live-netns-rootfs
LIVE_NETNS_STALL = $(abspath $(OUT))/live-netns-stall_log_flush.so
LIVE_NETNS_STORAGE_FAULT = $(abspath $(OUT))/live-netns-fault_storage_sync.so

$(OUT)/live-netns-%.so: tests/live_netns/fault_injectors/%.c $(PROFILE_STAMP) | $(OUT)
	$(CC) -O2 -fPIC -shared $< -o $@ -ldl

test-live-netns-full: test-live-netns $(OUT)/live-netns-stall_log_flush.so $(OUT)/live-netns-fault_storage_sync.so
	$(MAKE) OUT="$(OUT)" LAPIS_TEST_OUT="$(OUT)" PREFIX=/usr/local DESTDIR="$(LIVE_NETNS_ROOTFS)" install
	@set -eu; \
	artifacts=$$(mktemp -d "$(abspath $(OUT))/live-netns.XXXXXX"); \
	echo "Live fault and storage artifacts at $$artifacts"; \
	echo "=== [live-netns] staging_live.py ==="; \
	$(LIVE_NETNS_RUN) tests/live_netns/staging_live.py "$(LIVE_NETNS_ROOTFS)"; \
	echo "=== [live-netns] io_stall_live.py ==="; \
	$(LIVE_NETNS_RUN) tests/live_netns/io_stall_live.py "$(LIVE_NETNS_ROOTFS)" \
		--preload "$(LIVE_NETNS_STALL)" --artifacts "$$artifacts/io-stall"; \
	for kind in inodes bytes quota-create quota-sync read-only; do \
		echo "=== [live-netns] exhaustion_live.py ($$kind) ==="; \
		$(LIVE_NETNS_RUN) tests/live_netns/io_stall_live.py "$(LIVE_NETNS_ROOTFS)" \
			--preload "$(LIVE_NETNS_STORAGE_FAULT)" --exhaustion "$$kind" --artifacts "$$artifacts/exhaustion-$$kind"; \
	done; \
	for kind in inodes bytes; do \
		echo "=== [live-netns] shared_storage_live.py ($$kind) ==="; \
		$(LIVE_NETNS_RUN) tests/live_netns/io_stall_live.py "$(LIVE_NETNS_ROOTFS)" \
			--preload "$(LIVE_NETNS_STORAGE_FAULT)" --exhaustion "$$kind" --shared-storage \
			--artifacts "$$artifacts/shared-storage-$$kind"; \
	done; \
	echo "=== [live-netns] storage_fault_live.py ==="; \
	$(LIVE_NETNS_RUN) tests/live_netns/io_stall_live.py "$(LIVE_NETNS_ROOTFS)" \
		--preload "$(LIVE_NETNS_STORAGE_FAULT)" --pinned --storage-faults --storage-preload "$(LIVE_NETNS_STORAGE_FAULT)" \
		--artifacts "$$artifacts/storage-faults"

# Cross-CPU window accounting under thread concurrency (host emulation, exact accounting assertion; NOT a kernel test).
$(OUT)/window_stress: tests/host_c/window_stress.c tests/host_c/security_host.c $(SECURITY_HOST_DEPS) src/bpf/lapis.bpf.c tests/fixtures/frames.h tests/fixtures/mock/bpf/bpf_helpers.h tests/fixtures/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/fixtures/mock -Isrc/bpf -Itests/fixtures $< -o $@ $(HOST_LDFLAGS)
stress-host: $(OUT)/window_stress
	$(OUT)/window_stress 4 2000 4
	$(OUT)/window_stress 4 2000 16
	$(OUT)/window_stress 4 0 16

# Measurement PoC (not part of test-host): predictable budget-slot hashing. Prints, does not assert.
$(OUT)/slot_collision_poc: tests/host_c/models_and_pocs/slot_collision_poc.c tests/host_c/security_host.c $(SECURITY_HOST_DEPS) src/bpf/lapis.bpf.c tests/fixtures/frames.h tests/fixtures/mock/bpf/bpf_helpers.h tests/fixtures/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/fixtures/mock -Isrc/bpf -Itests/fixtures -Itests/host_c $< -o $@ $(HOST_LDFLAGS)
poc-host: $(OUT)/slot_collision_poc
	$(OUT)/slot_collision_poc

$(OUT)/fuzz_ctl_host: tests/host_c/fuzz_ctl_host.c src/daemon/acl/acl_compiler.c src/daemon/acl/acl_validate.c src/daemon/acl/acl_cli_parse.c src/daemon/acl/acl_policy_json.c src/daemon/acl/acl_policy_json_encode.c src/daemon/acl/acl_policy_io.c src/cli/cli_canonical.h $(DAEMON_HDRS) $(HDRS) | $(OUT)
ifeq ($(BUILD_TYPE),tsan)
	$(error fuzz_ctl_host uses AddressSanitizer and cannot be built with BUILD_TYPE=tsan; use BUILD_TYPE=asan or release)
endif
	$(CC) $(HOSTFLAGS) -Isrc/cli -Wno-missing-field-initializers -U_FORTIFY_SOURCE -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer tests/host_c/fuzz_ctl_host.c src/daemon/acl/acl_compiler.c src/daemon/acl/acl_validate.c src/daemon/acl/acl_cli_parse.c src/daemon/acl/acl_policy_json.c src/daemon/acl/acl_policy_json_encode.c src/daemon/acl/acl_policy_io.c -o $@ -fsanitize=address,undefined $(HOST_LDFLAGS)
fuzz-ctl: $(OUT)/fuzz_ctl_host
	$(OUT)/fuzz_ctl_host

verify-contracts: $(OUT)/lapisctl $(OUT)/cli_contract_host
	LAPIS_REQUIRE_LIVE_CONTRACTS=1 LAPIS_TEST_OUT=$(OUT) python3 scripts/ops/verify_contracts.py

verify-contracts-privileged: $(OUT)/lapisctl $(OUT)/cli_contract_host
	$(KERN_TEST_RUNNER) env LAPIS_CLI_CONTRACT_PRIVILEGED=1 LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/unit/test_cli_contract.py

test-epoch-bank:
	LAPIS_TEST_OUT=$(OUT) python3 tests/formal_models/epoch_bank_switch_model.py

check-tools:
	@command -v $(CLANG) >/dev/null || { echo "missing $(CLANG)"; exit 1; }
	@command -v $(CC) >/dev/null || { echo "missing $(CC)"; exit 1; }
	@command -v python3 >/dev/null || { echo "missing python3"; exit 1; }
	@pkg-config --exists libbpf 2>/dev/null || test -f /usr/include/bpf/libbpf.h || { echo "missing libbpf-dev"; exit 1; }
	@pkg-config --exists libelf 2>/dev/null || test -f /usr/include/libelf.h || { echo "missing libelf-dev"; exit 1; }
	@pkg-config --exists zlib 2>/dev/null || test -f /usr/include/zlib.h || { echo "missing zlib1g-dev"; exit 1; }
	@echo "toolchain OK: $(CLANG), $(CC), libbpf, libelf, zlib"

codegen-check:
	python3 scripts/codegen/gen_ln_tab.py --check
	python3 ml/pipelines/macro/train_supervised.py --check

check-docs:
	python3 scripts/ops/check_docs.py

##
## Web UI targets
##

# webui-check: Python syntax + security/API/UI unittest suite (no live daemon needed)
webui-check: $(OUT)/lapisctl
	@python3 -m py_compile src/webui/backend/lapis_webui.py src/webui/backend/lapis_ui/*.py && echo "src/webui/backend/lapis_webui.py + src/webui/backend/lapis_ui/: syntax OK"
	LAPIS_TEST_OUT="$(OUT)" python3 -m unittest discover -s tests/unit/webui -t . -p "test_*.py" -v
	python3 -m unittest -v tests/unit/test_history_epochs.py tests/unit/test_operations.py

webui:
	@echo "See docs/architecture/control_plane.md for WebUI installation and token setup."

$(OUT)/lapisd.service: deploy/systemd/lapisd.service $(PROFILE_STAMP) Makefile | $(OUT)
	cp $< $@.tmp
	mv $@.tmp $@

install: $(OUT)/lapis_run $(OUT)/lapisctl $(OUT)/restore-timed-blocks $(OUT)/lapis.bpf.o $(OUT)/lapisd.service
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PREFIX)/lib/lapis $(DESTDIR)$(PREFIX)/share/doc/lapis $(DESTDIR)/etc/systemd/system $(DESTDIR)/etc/logrotate.d $(DESTDIR)/etc/sysusers.d
	install -d -m 0750 $(DESTDIR)/etc/lapis $(DESTDIR)/var/lib/lapis
	install -d -m 0751 $(DESTDIR)/var/log/lapis
	install -d -m 0755 $(DESTDIR)/run/lapis
	install -d -m 0755 $(DESTDIR)$(PREFIX)/share/lapis $(DESTDIR)$(PREFIX)/share/lapis/lapis_ui $(DESTDIR)$(PREFIX)/share/lapis/lapis_exporter_lib $(DESTDIR)$(PREFIX)/share/lapis/static $(DESTDIR)$(PREFIX)/share/lapis/static/fonts $(DESTDIR)$(PREFIX)/share/lapis/static/dist/assets
	install -m 0755 $(OUT)/lapis_run $(DESTDIR)$(PREFIX)/sbin/lapis_run
	install -m 0755 $(OUT)/lapisctl $(DESTDIR)$(PREFIX)/sbin/lapisctl
	install -m 0755 $(OUT)/restore-timed-blocks $(DESTDIR)$(PREFIX)/lib/lapis/restore-timed-blocks
	install -m 0644 $(OUT)/lapis.bpf.o $(DESTDIR)$(PREFIX)/lib/lapis/lapis.bpf.o
	install -m 0640 deploy/systemd/lapisd.env.example $(DESTDIR)/etc/lapis/lapisd.env.example
	@if [ ! -f "$(DESTDIR)/etc/lapis/lapisd.env" ]; then \
		install -m 0640 deploy/systemd/lapisd.env.example $(DESTDIR)/etc/lapis/lapisd.env; \
	fi
	install -m 0644 docs/architecture/control_plane.md $(DESTDIR)$(PREFIX)/share/doc/lapis/control_plane.md
	install -m 0644 docs/operations/reliability_notes/async_logging.md $(DESTDIR)$(PREFIX)/share/doc/lapis/async_logging.md
	install -m 0644 docs/operations/reliability_notes/async_confirmation.md $(DESTDIR)$(PREFIX)/share/doc/lapis/async_confirmation.md
	install -m 0644 docs/operations/reliability_notes/async_commit.md $(DESTDIR)$(PREFIX)/share/doc/lapis/async_commit.md
	install -m 0644 docs/operations/reliability_notes/crash_recovery.md $(DESTDIR)$(PREFIX)/share/doc/lapis/crash_recovery.md
	install -m 0644 docs/operations/reliability_notes/storage_integrity.md $(DESTDIR)$(PREFIX)/share/doc/lapis/storage_integrity.md
	install -m 0644 docs/operations/reliability_notes/storage_namespaces.md $(DESTDIR)$(PREFIX)/share/doc/lapis/storage_namespaces.md
	install -m 0644 docs/operations/reliability_notes/storage_exhaustion.md $(DESTDIR)$(PREFIX)/share/doc/lapis/storage_exhaustion.md
	install -m 0644 docs/operations/reliability_notes/shared_storage_recovery.md $(DESTDIR)$(PREFIX)/share/doc/lapis/shared_storage_recovery.md
	install -m 0755 deploy/monitoring/lapis_exporter.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_exporter.py
	install -m 0644 deploy/monitoring/lapis_exporter_lib/*.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_exporter_lib/
	install -m 0644 deploy/monitoring/grafana_lapis_dashboard.json $(DESTDIR)$(PREFIX)/share/lapis/grafana_lapis_dashboard.json
	install -m 0644 src/webui/static/tokens.css src/webui/static/login.css src/webui/static/login_earth.webp src/webui/static/favicon.svg src/webui/static/logo_dark.svg src/webui/static/logo_light.svg $(DESTDIR)$(PREFIX)/share/lapis/static/
	install -m 0755 src/webui/backend/lapis_webui.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_webui.py
	install -m 0644 src/webui/backend/lapis_ui/*.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_ui/
	install -m 0644 src/webui/static/fonts/*.woff2 $(DESTDIR)$(PREFIX)/share/lapis/static/fonts/
	install -m 0644 src/webui/static/dist/assets/app.css src/webui/static/dist/assets/app.js src/webui/static/dist/assets/licenses.md $(DESTDIR)$(PREFIX)/share/lapis/static/dist/assets/
	install -m 0644 $(OUT)/lapisd.service $(DESTDIR)/etc/systemd/system/lapisd.service
	install -m 0644 deploy/systemd/lapis-webui.service deploy/systemd/lapis-exporter.service deploy/systemd/lapis-topology.socket deploy/systemd/lapis-topology@.service $(DESTDIR)/etc/systemd/system/
	install -m 0644 deploy/sysusers/lapis.conf $(DESTDIR)/etc/sysusers.d/lapis.conf
	install -m 0644 deploy/logrotate/lapis $(DESTDIR)/etc/logrotate.d/lapis
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then \
		systemctl daemon-reload; \
	fi

ae-smoke:
	bash scripts/check_env.sh
	$(MAKE) all
	$(MAKE) test-host

dist-blind: | $(OUT)
	@set -eu; \
	stage=$$(mktemp -d "$(OUT)/.blind.XXXXXX"); \
	trap 'rm -r -- "$$stage"' EXIT; \
	git ls-files --cached --deduplicate -z -- . \
		':(exclude)AGENTS.md' ':(exclude)CITATION.cff' ':(exclude)docs/audits' \
		':(exclude)validation' ':(exclude).github/context-mode' ':(exclude)dont touch' \
		':(exclude)runs*' ':(exclude)eval_results*' ':(exclude)experiments/results' \
		':(exclude)third_party' ':(exclude)paper/design_refs' \
		| python3 -c 'import os, sys; raw = sys.stdin.buffer.read().split(b"\0"); sys.stdout.buffer.write(b"\0".join(p for p in raw if p and os.path.lexists(p)) + b"\0")' > "$$stage/files"; \
	tar --mtime="@$(SOURCE_DATE_EPOCH)" --owner=0 --group=0 --numeric-owner \
		--transform='flags=rh;s,^,lapis-artifact/,' --no-recursion \
		-I 'gzip -n' -cf "$$stage/lapis-blind.tar.gz" --null -T "$$stage/files"; \
	python3 scripts/ops/check_anonymity.py "$$stage/lapis-blind.tar.gz"; \
	mv -f -- "$$stage/lapis-blind.tar.gz" "$(OUT)/lapis-blind.tar.gz"

-include $(wildcard $(OUT)/*.d)
