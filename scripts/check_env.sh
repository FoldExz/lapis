#!/usr/bin/env bash
set -euo pipefail

fail=0

check_cmd() {
    local name="$1"
    local bin="$2"
    if command -v "$bin" >/dev/null 2>&1; then
        printf '[OK]   %-12s %s\n' "$name" "$(command -v "$bin")"
    else
        printf '[FAIL] %-12s missing (%s)\n' "$name" "$bin" >&2
        fail=1
    fi
}

kver="$(uname -r)"
kmaj="${kver%%.*}"
krest="${kver#*.}"
kmin="${krest%%.*}"
kmin="${kmin%%[!0-9]*}"
if [ "${kmaj:-0}" -gt 5 ] || { [ "${kmaj:-0}" -eq 5 ] && [ "${kmin:-0}" -ge 15 ]; }; then
    printf '[OK]   %-12s %s\n' "kernel" "$kver"
else
    printf '[FAIL] %-12s %s (require >= 5.15)\n' "kernel" "$kver" >&2
    fail=1
fi

check_cmd "clang-18" "clang-18"
check_cmd "cc" "cc"
check_cmd "openssl" "openssl"

if command -v python3 >/dev/null 2>&1; then
    if python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
        pyver="$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
        printf '[OK]   %-12s %s (%s)\n' "python3" "$pyver" "$(command -v python3)"
    else
        printf '[FAIL] %-12s require >= 3.10\n' "python3" >&2
        fail=1
    fi
else
    printf '[FAIL] %-12s missing\n' "python3" >&2
    fail=1
fi

if PATH="$PATH:/usr/sbin:/sbin" command -v bpftool >/dev/null 2>&1; then
    bpftool_bin="$(PATH="$PATH:/usr/sbin:/sbin" command -v bpftool)"
    printf '[OK]   %-12s %s\n' "bpftool" "$bpftool_bin"
else
    printf '[FAIL] %-12s missing\n' "bpftool" >&2
    fail=1
fi

if pkg-config --exists libbpf 2>/dev/null || [ -f /usr/include/bpf/libbpf.h ]; then
    printf '[OK]   %-12s present\n' "libbpf-dev"
else
    printf '[FAIL] %-12s missing (libbpf headers)\n' "libbpf-dev" >&2
    fail=1
fi

if pkg-config --exists libelf 2>/dev/null || [ -f /usr/include/libelf.h ]; then
    printf '[OK]   %-12s present\n' "libelf-dev"
else
    printf '[FAIL] %-12s missing (libelf headers)\n' "libelf-dev" >&2
    fail=1
fi

if pkg-config --exists zlib 2>/dev/null || [ -f /usr/include/zlib.h ]; then
    printf '[OK]   %-12s present\n' "zlib-dev"
else
    printf '[FAIL] %-12s missing (zlib headers)\n' "zlib-dev" >&2
    fail=1
fi

if pkg-config --exists openssl 2>/dev/null || [ -f /usr/include/openssl/ssl.h ]; then
    printf '[OK]   %-12s present\n' "openssl-dev"
else
    printf '[FAIL] %-12s missing (OpenSSL headers)\n' "openssl-dev" >&2
    fail=1
fi

if [ -d /sys/fs/bpf ] && { [ "$(stat -f -c '%T' /sys/fs/bpf 2>/dev/null || true)" = "bpf_fs" ] || grep -Eq ' /sys/fs/bpf bpf ' /proc/mounts 2>/dev/null; }; then
    printf '[OK]   %-12s mounted (/sys/fs/bpf)\n' "bpffs"
else
    printf '[FAIL] %-12s not mounted at /sys/fs/bpf\n' "bpffs" >&2
    fail=1
fi

ncpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
if [ "${ncpus:-1}" -ge 2 ]; then
    printf '[OK]   %-12s %s vCPUs\n' "cpus" "$ncpus"
else
    printf '[WARN] %-12s %s vCPU (multi-CPU tests require >= 2 vCPUs)\n' "cpus" "$ncpus" >&2
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi

echo "Environment check passed."
