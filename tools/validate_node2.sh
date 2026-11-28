#!/usr/bin/env bash
# Run from any directory. Does not attach to physical NICs.
set -euo pipefail
cd "$(dirname "$0")/.."
run_dir="validation/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$run_dir"
exec > >(tee "$run_dir/run.log") 2>&1
trap 'rc=$?; printf "validation_exit=%s\n" "$rc"' EXIT
uname -a
clang-18 --version
make clean
make all
make test-host
make protocol-host
make test-testbed
make stress-host
sudo build/loader --load-only build/lapis.bpf.o
sudo build/loader --load-only build/lapis.test.bpf.o
sudo build/kern_test build/lapis.test.bpf.o
# Isolate disposable veth names and cleanup in a new network namespace.
sudo unshare --net build/e2e build/lapis.bpf.o
sha256sum bpf/*.h bpf/lapis.bpf.c include/*.h user/*.c tests/*.c tests/*.h models/models.h build/*.bpf.o > "$run_dir/SHA256SUMS"
printf 'Validation complete; results: %s\n' "$run_dir"
