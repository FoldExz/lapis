CLANG ?= clang-18
CC ?= cc
OUT ?= build
ARCH_INC ?= /usr/include/$(shell $(CC) -dumpmachine)
BPFFLAGS = -O2 -g -Wall -Wextra -Werror -Wno-misleading-indentation -Wno-unused-function \
           -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -Iinclude -Ibpf -Imodels -I$(ARCH_INC)
HOSTFLAGS = -O2 -g -Wall -Wextra -Werror -Wno-unknown-pragmas -Iinclude -Imodels -pthread
HDRS = $(wildcard include/*.h bpf/*.h models/*.h)
.PHONY: all bpf host test test-host audit-host stress-host test-testbed poc-host ml-lapis ml-proposal clean
all: bpf host
bpf: $(OUT)/lapis.bpf.o $(OUT)/lapis.test.bpf.o
host: $(OUT)/loader $(OUT)/kern_test $(OUT)/prim_test $(OUT)/e2e $(OUT)/lapis_attach $(OUT)/lapis_run
$(OUT):
	mkdir -p $(OUT)
$(OUT)/lapis.bpf.o: bpf/lapis.bpf.c $(HDRS) | $(OUT)
	$(CLANG) $(BPFFLAGS) -c $< -o $@
$(OUT)/lapis.test.bpf.o: bpf/lapis.bpf.c $(HDRS) | $(OUT)
	$(CLANG) $(BPFFLAGS) -DLAPIS_TEST -c $< -o $@
$(OUT)/prim_test: tests/prim_test.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@
$(OUT)/loader: user/loader.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) $< -o $@ -lbpf -lelf -lz
$(OUT)/kern_test: tests/kern_test.c tests/kt.h tests/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz
test: all
	$(OUT)/prim_test
	python3 tests/test_prim.py
	$(OUT)/kern_test $(OUT)/lapis.test.bpf.o
clean:
	rm -rf $(OUT)

$(OUT)/e2e: tests/e2e.c tests/kt.h tests/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers -Wno-unused-function $< -o $@ -lbpf -lelf -lz

$(OUT)/lapis_attach: user/lapis_attach.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz

$(OUT)/lapis_run: user/lapis_run.c $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-missing-field-initializers $< -o $@ -lbpf -lelf -lz

$(OUT)/audit_six_host: tests/audit_six_host.c tests/security_host.c tests/frames.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
audit-host: $(OUT)/audit_six_host
	$(OUT)/audit_six_host
$(OUT)/security_host: tests/security_host.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
test-host: $(OUT)/prim_test $(OUT)/security_host
	$(OUT)/prim_test
	python3 tests/test_prim.py
	$(OUT)/security_host

test-testbed:
	python3 -m unittest discover -s testbed/tests -p "test_*.py" -v

# Cross-CPU window accounting under thread concurrency (host emulation, exact accounting assertion; NOT a kernel test).
$(OUT)/window_stress: tests/window_stress.c tests/security_host.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
stress-host: $(OUT)/window_stress
	$(OUT)/window_stress 4 2000 4
	$(OUT)/window_stress 4 2000 16
	$(OUT)/window_stress 4 0 16

# Measurement PoC (not part of test-host): predictable budget-slot hashing. Prints, does not assert.
$(OUT)/slot_collision_poc: tests/slot_collision_poc.c tests/security_host.c tests/frames.h tests/mock/bpf/bpf_helpers.h tests/mock/bpf/bpf_endian.h $(HDRS) | $(OUT)
	$(CC) $(HOSTFLAGS) -Wno-unused-function -Wno-misleading-indentation -Itests/mock -Ibpf $< -o $@
poc-host: $(OUT)/slot_collision_poc
	$(OUT)/slot_collision_poc

ml-lapis:
	python3 ml_lapis/pcap_to_e13.py $(if $(RUNS_DIRS),--runs-dir $(RUNS_DIRS),)
	python3 ml_lapis/train_and_export.py
	python3 ml_lapis/verify_parity_and_kernel.py

ml-proposal:
	python3 ml_proposal/pcap_to_9feat.py $(if $(RUNS_DIRS),--runs-dir $(RUNS_DIRS),)
	python3 ml_proposal/train_and_export_9feat.py
	python3 ml_proposal/export_kernel_header.py
