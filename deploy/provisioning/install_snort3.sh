#!/usr/bin/env bash
# Build and install Snort 3 + libdaq 3 into /usr/local/snort on Ubuntu 24.04 / 26.04
# without conflicting with Ubuntu's Snort 2.9 (`snort`) / libdaq2 packages.
set -euo pipefail

LIBDAQ_TAG="${LIBDAQ_TAG:-v3.0.29}"
SNORT3_TAG="${SNORT3_TAG:-3.13.2.0}"
PREFIX="${PREFIX:-/usr/local/snort}"
WORKDIR_CREATED=0
if [ -z "${WORKDIR:-}" ]; then
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/snort3-build.XXXXXX")"
    WORKDIR_CREATED=1
fi
cleanup_workdir() {
    if [ "${WORKDIR_CREATED}" -eq 1 ] && [ -n "${WORKDIR:-}" ] && [ -d "${WORKDIR}" ]; then
        rm -rf -- "${WORKDIR}"
    fi
}
trap cleanup_workdir EXIT
if [ -z "${JOBS:-}" ]; then
    MEM_KB=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
    if [ "${MEM_KB}" -gt 0 ] && [ "${MEM_KB}" -lt 5242880 ]; then
        JOBS=1  # Keep peak C++ compiler memory safe on <= 4 GiB VMs
    else
        JOBS="$(nproc)"
    fi
fi

echo "[1/5] Installing build dependencies..."
sudo apt-get update
sudo apt-get install -y \
    autoconf automake libtool pkg-config cmake g++ git flex bison \
    libpcap-dev libpcre2-dev libdumbnet-dev zlib1g-dev liblzma-dev \
    libssl-dev libhwloc-dev libnghttp2-dev libluajit-5.1-dev \
    libnetfilter-queue-dev libmnl-dev libunwind-dev

if [ "${WORKDIR_CREATED}" -eq 0 ]; then
    mkdir -p "${WORKDIR}"
fi

echo "[2/5] Building libdaq ${LIBDAQ_TAG} into ${PREFIX}..."
git clone --depth 1 --branch "${LIBDAQ_TAG}" https://github.com/snort3/libdaq.git "${WORKDIR}/libdaq"
(
    cd "${WORKDIR}/libdaq"
    ./bootstrap
    ./configure --prefix="${PREFIX}" --enable-nfq-module --enable-afpacket-module
    make -j"${JOBS}"
    sudo make install
)

printf '%s\n' "${PREFIX}/lib" "${PREFIX}/lib64" | sudo tee /etc/ld.so.conf.d/snort3.conf >/dev/null
sudo ldconfig

echo "[3/5] Building Snort 3 ${SNORT3_TAG} into ${PREFIX}..."
git clone --depth 1 --branch "${SNORT3_TAG}" https://github.com/snort3/snort3.git "${WORKDIR}/snort3"
(
    cd "${WORKDIR}/snort3"
    PKG_CONFIG_PATH="${PREFIX}/lib/pkgconfig" \
        ./configure_cmake.sh --prefix="${PREFIX}" --build-type=Release --with-daq-includes="${PREFIX}/include" --with-daq-libraries="${PREFIX}/lib"
    cd build
    make -j"${JOBS}"
    sudo make install
)

echo "[4/5] Creating /usr/local/bin/snort3 symlink..."
sudo ln -sf "${PREFIX}/bin/snort" /usr/local/bin/snort3

echo "[5/5] Verifying Snort 3 and NFQ/AF_PACKET DAQ modules..."
/usr/local/bin/snort3 -V
/usr/local/bin/snort3 --daq-dir "${PREFIX}/lib/daq" --daq-list
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
python3 "${REPO_ROOT}/experiments/benchmarks/baselines.py" --check-tools
