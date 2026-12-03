CLANG ?= clang-18
CC ?= cc
PROFILE ?= demo
ABI ?= 10
ifneq ($(ABI),10)
ifneq ($(ABI),11)
ifneq ($(ABI),12)
$(error ABI must be 10, 11, or 12)
endif
endif
ABI_SUFFIX = -abi$(ABI)
PROFILE_ID = $(PROFILE)-abi$(ABI)
endif
PROFILE_ID ?= $(PROFILE)
ifeq ($(PROFILE),demo)
OUT ?= build$(ABI_SUFFIX)
PROFILE_FLAGS = -DLAPIS_ENABLE_PROPOSAL=1
PROPOSAL_HEADER = models/models_prop.h
else ifeq ($(PROFILE),production)
OUT ?= build-production$(ABI_SUFFIX)
PROFILE_FLAGS = -DLAPIS_ENABLE_PROPOSAL=0
else
$(error PROFILE must be demo or production)
endif
CC_MACHINE := $(shell $(CC) -dumpmachine)
ARCH_INC ?= /usr/include/$(CC_MACHINE)
ifneq ($(filter x86_64-% i386-% i486-% i586-% i686-%,$(CC_MACHINE)),)
BPF_ARCH ?= x86
else ifneq ($(filter aarch64-%,$(CC_MACHINE)),)
BPF_ARCH ?= arm64
else
BPF_ARCH ?= generic
endif
PC_MODELS_DIR ?= models
KERN_TEST_RUNNER ?=
BPFFLAGS = $(PROFILE_FLAGS) -DLAPIS_ABI=$(ABI) -O2 -g -Wall -Wextra -Werror -Wno-misleading-indentation -Wno-unused-function \
           -target bpf -mcpu=v3 -D__TARGET_ARCH_$(BPF_ARCH) -Iinclude -Ibpf -I"$(PC_MODELS_DIR)" -Imodels -I$(ARCH_INC)
HOSTFLAGS = $(PROFILE_FLAGS) -DLAPIS_ABI=$(ABI) -O2 -g -Wall -Wextra -Werror -Wno-unknown-pragmas -Iinclude -I"$(PC_MODELS_DIR)" -Imodels -I$(OUT) -pthread
PROFILE_STAMP = $(OUT)/.lapis-profile
HDRS = $(wildcard include/*.h bpf/*.h) $(PC_MODELS_DIR)/models.h models/v4_models.h $(PROPOSAL_HEADER) $(PROFILE_STAMP)
PREFIX ?= /usr/local
DESTDIR ?=
.PHONY: all bpf host test test-host protocol-host stress-host test-testbed poc-host ml-lapis ml-proposal clean install check-tools webui webui-check FORCE
all: bpf host $(OUT)/lapisd.service
bpf: $(OUT)/lapis.bpf.o $(OUT)/lapis.test.bpf.o
$(OUT)/xdp_pass.bpf.o: tests/xdp_pass.bpf.c $(PROFILE_STAMP) | $(OUT)
	$(CLANG) $(BPFFLAGS) -c $< -o $@
host: $(OUT)/loader $(OUT)/kern_test $(OUT)/prim_test $(OUT)/e2e $(OUT)/lapis_attach $(OUT)/lapis_run $(OUT)/lapisctl
$(OUT):
	mkdir -p $(OUT)
$(PROFILE_STAMP): FORCE | $(OUT)
	@if [ ! -f "$@" ]; then (set -C; printf '%s\n' '$(PROFILE_ID)' > "$@") || test -f "$@" || exit 1; fi
	@if [ "$$(cat "$@")" != '$(PROFILE_ID)' ]; then \
		echo "$(OUT) belongs to a different LAPIS profile or ABI; choose a separate OUT" >&2; exit 1; \
	fi
ifeq ($(ABI),12)
V3_MODEL_JSON = models/models_v3.json
V3_BANK_FLAG = --v3 $(V3_MODEL_JSON)
V3_SHADOW_STAMP = $(OUT)/.v3-shadow-bank
ifneq ($(strip $(V3_SHADOW_JSON)),)
V3_BANK_FLAG += --v3-shadow "$(V3_SHADOW_JSON)"
endif
$(V3_SHADOW_STAMP): FORCE | $(OUT)
	@printf '%s\n' '$(V3_SHADOW_JSON)' > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@
endif

BANK = $(OUT)/lapis_ml_defaults.h
$(BANK): scripts/export_bundle_bank.py $(PC_MODELS_DIR)/models.h $(PC_MODELS_DIR)/models.json $(PROPOSAL_HEADER) $(V3_MODEL_JSON) $(V3_SHADOW_JSON) $(V3_SHADOW_STAMP) $(PROFILE_STAMP) | $(OUT)
	python3 $< $(PC_MODELS_DIR)/models.json $(PROPOSAL_HEADER) $@.tmp $(V3_BANK_FLAG)
	mv $@.tmp $@

$(OUT)/lapis.bpf.o: bpf/lapis.bpf.c $(HDRS) $(PC_MODELS_DIR)/models.h | $(OUT)
	$(CLANG) $(BPFFLAGS) -c $< -o $@
$(OUT)/lapis.test.bpf.o: bpf/lapis.bpf.c $(HDRS) $(PC_MODELS_DIR)/models.h | $(OUT)
	$(CLANG) $(BPFFLAGS) -DLAPIS_TEST -c $< -o $@
$(OUT)/prim_test: tests/prim_test.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@
$(OUT)/loader: user/loader.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ -lbpf -lelf -lz
$(OUT)/kern_test: tests/kern_test.c tests/kt.h tests/frames.h tests/v3_capture_fixture.h tests/v3_shadow_fixture.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz
ifeq ($(PC_MODELS_DIR),models)
KERNEL_PARITY = $(OUT)/parity_vectors_e13.txt
$(KERNEL_PARITY): ml_lapis/verify_parity_and_kernel.py ml_lapis/e13_evaluation.py ml_lapis/e13_format5.py \
                 models/models.json ml_lapis/results/parity_vectors_e13.json $(wildcard ml_lapis/data/e13_format5/*) | $(OUT)
	python3 $< --emit-kernel-vectors > $@.tmp
	mv $@.tmp $@
endif

test: all $(KERNEL_PARITY)
	$(OUT)/prim_test
	python3 tests/test_prim.py
	$(KERN_TEST_RUNNER) $(OUT)/loader --load-only $(OUT)/lapis.bpf.o
	$(KERN_TEST_RUNNER) $(OUT)/kern_test $(OUT)/lapis.test.bpf.o $(KERNEL_PARITY)
clean:
	@if [ -f "$(PROFILE_STAMP)" ] && [ "$$(cat "$(PROFILE_STAMP)")" != '$(PROFILE_ID)' ]; then \
		echo "$(OUT) belongs to a different LAPIS profile" >&2; exit 1; \
	fi
	rm -rf -- "$(OUT)"

$(OUT)/e2e: tests/e2e.c tests/kt.h tests/frames.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers -Wno-unused-function $< -o $@ -lbpf -lelf -lz

$(OUT)/xdp_bench: tests/xdp_bench.c tests/frames.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function $< -o $@ -lbpf -lelf -lz

$(OUT)/lapis_attach: user/lapis_attach.c $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz

.PHONY: bench-v3-shadow bench-v3-shadow-kernel
ifeq ($(ABI),12)
$(OUT)/v3_shadow_bench: tests/v3_shadow_bench.c tests/v3_shadow_fixture.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@

bench-v3-shadow: $(OUT)/v3_shadow_bench
	$(OUT)/v3_shadow_bench

bench-v3-shadow-kernel: bpf $(OUT)/kern_test
	$(KERN_TEST_RUNNER) $(OUT)/kern_test $(OUT)/lapis.test.bpf.o --v3-capture-only
	$(KERN_TEST_RUNNER) $(OUT)/kern_test $(OUT)/lapis.test.bpf.o --v3-shadow-bench
else
bench-v3-shadow bench-v3-shadow-kernel:
	@echo "v3 shadow benchmarks require ABI=12" >&2
	@exit 2
endif

DAEMON_SRCS = user/daemon_state.c user/acl_blocks.c user/cfg_store.c user/telemetry.c user/async_log.c user/netif_xdp.c user/ctl_server.c user/local_scope.c user/egress.c user/confirm_probe.c user/storage_paths.c
DAEMON_HDRS = user/daemon_state.h user/acl_blocks.h user/cfg_store.h user/telemetry.h user/async_log.h user/netif_xdp.h user/ctl_server.h user/lapis_control.h user/local_scope.h user/egress.h user/confirm_probe.h user/storage_paths.h
DAEMON_OBJS = $(patsubst user/%.c,$(OUT)/daemon_%.o,$(DAEMON_SRCS))

$(OUT)/daemon_%.o: user/%.c $(DAEMON_HDRS) $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers -c $< -o $@

$(OUT)/lapis_run: user/lapis_run.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz

$(OUT)/lapisctl: user/lapisctl.c user/lapis_control.h $(PROFILE_STAMP) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@

$(OUT)/protocol_state_host: tests/protocol_state_host.c tests/security_host.c bpf/lapis.bpf.c tests/frames.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
protocol-host: $(OUT)/protocol_state_host $(OUT)/control_plane_host
	$(OUT)/protocol_state_host
	$(OUT)/control_plane_host $(OUT)/lapis.bpf.o
$(OUT)/control_plane_host: tests/control_plane_host.c $(DAEMON_OBJS) $(DAEMON_HDRS) $(HDRS) $(BANK) $(OUT)/lapis.bpf.o | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< $(DAEMON_OBJS) -o $@ -lbpf -lelf -lz \
	  -Wl,--wrap=bpf_map_get_next_key,--wrap=bpf_map_lookup_elem,--wrap=bpf_map_delete_elem,--wrap=bpf_map_update_elem \
	  -Wl,--wrap=bpf_map_create,--wrap=bpf_map_freeze,--wrap=bpf_map_get_fd_by_id,--wrap=bpf_obj_get_info_by_fd \
	  -Wl,--wrap=bpf_map_lookup_elem_flags,--wrap=bpf_prog_test_run_opts,--wrap=bpf_program__fd \
	  -Wl,--wrap=bpf_xdp_detach,--wrap=bpf_xdp_query_id \
	  -Wl,--wrap=send \
	  -Wl,--wrap=fsync,--wrap=unlink \
	  -Wl,--wrap=bpf_obj_pin,--wrap=bpf_program__pin,--wrap=bpf_map_lookup_batch,--wrap=bpf_map_update_batch
$(OUT)/security_host: tests/security_host.c bpf/lapis.bpf.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
$(OUT)/baseline_ramp: tests/baseline_ramp.c tests/security_host.c bpf/lapis.bpf.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
$(OUT)/async_log_test: tests/async_log_test.c user/async_log.c user/async_log.h user/daemon_state.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Iuser tests/async_log_test.c user/async_log.c -o $@
$(OUT)/storage_paths_test: tests/storage_paths_test.c user/storage_paths.c $(DAEMON_HDRS) $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) tests/storage_paths_test.c user/storage_paths.c -o $@
test-host: $(OUT)/prim_test $(OUT)/security_host $(OUT)/async_log_test $(OUT)/storage_paths_test $(OUT)/lapis_run $(OUT)/lapis.bpf.o $(OUT)/xdp_pass.bpf.o webui-check
	python3 -m unittest -v tests/test_local_launcher.py
	LAPIS_TEST_OUT=$(OUT) python3 -m unittest -v tests/test_storage_paths.py
	$(OUT)/storage_paths_test
	$(OUT)/prim_test
	python3 tests/test_prim.py
	$(OUT)/security_host
	$(OUT)/async_log_test

test-testbed:
	python3 -m unittest discover -s testbed/tests -p "test_*.py" -v

# Cross-CPU window accounting under thread concurrency (host emulation, exact accounting assertion; NOT a kernel test).
$(OUT)/window_stress: tests/window_stress.c tests/security_host.c bpf/lapis.bpf.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
stress-host: $(OUT)/window_stress
	$(OUT)/window_stress 4 2000 4
	$(OUT)/window_stress 4 2000 16
	$(OUT)/window_stress 4 0 16

# Measurement PoC (not part of test-host): predictable budget-slot hashing. Prints, does not assert.
$(OUT)/slot_collision_poc: tests/slot_collision_poc.c tests/security_host.c bpf/lapis.bpf.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) $(BANK) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
poc-host: $(OUT)/slot_collision_poc
	$(OUT)/slot_collision_poc

E13_BASELINE_JSON ?= $(OUT)/e13-format3-baseline.json
$(OUT)/e13-format3-baseline.json: | $(OUT)
	git cat-file blob 279e2230e83d41cdf8ed28056efcd9a378407a91 > $@.tmp
	mv $@.tmp $@
ml-lapis: $(E13_BASELINE_JSON)
	python3 ml_lapis/train_and_export.py --train-format5 --baseline-json "$(E13_BASELINE_JSON)"
	python3 ml_lapis/verify_parity_and_kernel.py

ml-proposal:
ifeq ($(PROFILE),demo)
	python3 ml_proposal/pcap_to_9feat.py $(if $(RUNS_DIRS),--runs-dir $(RUNS_DIRS),)
	python3 ml_proposal/train_and_export_9feat.py
	python3 ml_proposal/export_kernel_header.py
else
	@echo "The Proposal pipeline requires PROFILE=demo" >&2; exit 2
endif

check-tools:
	@command -v $(CLANG) >/dev/null || { echo "missing $(CLANG)"; exit 1; }
	@command -v $(CC) >/dev/null || { echo "missing $(CC)"; exit 1; }
	@command -v python3 >/dev/null || { echo "missing python3"; exit 1; }
	@pkg-config --exists libbpf 2>/dev/null || test -f /usr/include/bpf/libbpf.h || { echo "missing libbpf-dev"; exit 1; }
	@pkg-config --exists libelf 2>/dev/null || test -f /usr/include/libelf.h || { echo "missing libelf-dev"; exit 1; }
	@echo "toolchain OK: $(CLANG), $(CC), libbpf, libelf"

##
## Web UI targets
##

# webui-check: Python syntax + security/API/UI unittest suite (no live daemon needed)
webui-check:
	@python3 -m py_compile ui/lapis_webui.py ui/lapis_ui/*.py && echo "ui/lapis_webui.py + ui/lapis_ui/: syntax OK"
	python3 -m unittest -v tests/test_webui.py
	python3 -m unittest -v tests/test_history_epochs.py

webui:
	@echo "See docs/CONTROL-PLANE.md for WebUI installation and token setup."

ifeq ($(PROFILE),production)
UNIT_SUFFIX = -production
endif
ifneq ($(ABI),10)
UNIT_CONFIG_SUFFIX = $(UNIT_SUFFIX)-abi$(ABI)
else
UNIT_CONFIG_SUFFIX = $(UNIT_SUFFIX)
endif
$(OUT)/lapisd.service: deploy/systemd/lapisd.service $(PROFILE_STAMP) Makefile | $(OUT)
	sed -e 's|/sys/fs/bpf/lapis/abi10|/sys/fs/bpf/lapis/abi$(ABI)$(UNIT_SUFFIX)|g' \
	    -e 's|/var/lib/lapis/config|/var/lib/lapis/config$(UNIT_CONFIG_SUFFIX)|g' $< > $@.tmp
	mv $@.tmp $@

install: $(OUT)/lapis_run $(OUT)/lapisctl $(OUT)/lapis.bpf.o $(OUT)/lapisd.service
	install -d $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PREFIX)/lib/lapis $(DESTDIR)$(PREFIX)/share/doc/lapis $(DESTDIR)/etc/systemd/system $(DESTDIR)/etc/logrotate.d $(DESTDIR)/etc/sysusers.d
	install -d -m 0750 $(DESTDIR)/etc/lapis $(DESTDIR)/var/lib/lapis $(DESTDIR)/var/log/lapis
	install -d -m 0755 $(DESTDIR)/run/lapis
	install -d -m 0755 $(DESTDIR)$(PREFIX)/share/lapis $(DESTDIR)$(PREFIX)/share/lapis/lapis_ui $(DESTDIR)$(PREFIX)/share/lapis/static $(DESTDIR)$(PREFIX)/share/lapis/static/js
	install -m 0755 $(OUT)/lapis_run $(DESTDIR)$(PREFIX)/sbin/lapis_run
	install -m 0755 $(OUT)/lapisctl $(DESTDIR)$(PREFIX)/sbin/lapisctl
	install -m 0644 $(OUT)/lapis.bpf.o $(DESTDIR)$(PREFIX)/lib/lapis/lapis.bpf.o
	install -m 0640 deploy/systemd/lapisd.env.example $(DESTDIR)/etc/lapis/lapisd.env.example
	@if [ ! -f "$(DESTDIR)/etc/lapis/lapisd.env" ]; then \
		install -m 0640 deploy/systemd/lapisd.env.example $(DESTDIR)/etc/lapis/lapisd.env; \
	fi
	install -m 0644 docs/CONTROL-PLANE.md $(DESTDIR)$(PREFIX)/share/doc/lapis/CONTROL-PLANE.md
	install -m 0644 docs/ASYNC-LOGGING.md $(DESTDIR)$(PREFIX)/share/doc/lapis/ASYNC-LOGGING.md
	install -m 0644 docs/ASYNC-CONFIRMATION.md $(DESTDIR)$(PREFIX)/share/doc/lapis/ASYNC-CONFIRMATION.md
	install -m 0644 docs/ASYNC-COMMIT.md $(DESTDIR)$(PREFIX)/share/doc/lapis/ASYNC-COMMIT.md
	install -m 0644 docs/CRASH-RECOVERY.md $(DESTDIR)$(PREFIX)/share/doc/lapis/CRASH-RECOVERY.md
	install -m 0644 docs/STORAGE-INTEGRITY.md $(DESTDIR)$(PREFIX)/share/doc/lapis/STORAGE-INTEGRITY.md
	install -m 0644 docs/STORAGE-NAMESPACES.md $(DESTDIR)$(PREFIX)/share/doc/lapis/STORAGE-NAMESPACES.md
	install -m 0644 docs/STORAGE-EXHAUSTION.md $(DESTDIR)$(PREFIX)/share/doc/lapis/STORAGE-EXHAUSTION.md
	install -m 0644 docs/SHARED-STORAGE-RECOVERY.md $(DESTDIR)$(PREFIX)/share/doc/lapis/SHARED-STORAGE-RECOVERY.md
	install -m 0644 monitoring/lapis_exporter.py monitoring/grafana-lapis-dashboard.json $(DESTDIR)$(PREFIX)/share/lapis/
	install -m 0755 ui/lapis_webui.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_webui.py
	install -m 0644 ui/lapis_ui/*.py $(DESTDIR)$(PREFIX)/share/lapis/lapis_ui/
	install -m 0644 ui/static/app.css $(DESTDIR)$(PREFIX)/share/lapis/static/app.css
	install -m 0644 ui/static/js/*.js $(DESTDIR)$(PREFIX)/share/lapis/static/js/
	install -m 0644 $(OUT)/lapisd.service $(DESTDIR)/etc/systemd/system/lapisd.service
	install -m 0644 deploy/systemd/lapis-webui.service deploy/systemd/lapis-exporter.service $(DESTDIR)/etc/systemd/system/
	install -m 0644 deploy/sysusers/lapis.conf $(DESTDIR)/etc/sysusers.d/lapis.conf
	install -m 0644 deploy/logrotate/lapis $(DESTDIR)/etc/logrotate.d/lapis
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then \
		systemctl daemon-reload; \
	fi
