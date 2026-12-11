#!/usr/bin/env bash
# run_lapis_campaign.sh — SATU perintah: nyalakan node3_service (Node3), siapkan
# reflektor DNS (Node1 + rute Node2/Node3), build Node2, lalu jalankan SELURUH
# plan kampanye (36 arm x calibrate+lapis) dan rekam semua pcap-nya.
#
# Jalankan dari ROOT repo ini DI NODE 2 (tempat Makefile & experiments/testbed/ berada):
#   bash run_lapis_campaign.sh
#
# Opsional, lewat environment variable:
#   SEEDS="1001 1002 1003"   bash run_lapis_campaign.sh   # beberapa seed = lebih banyak jam & data
#   WITH_BENIGN=0            bash run_lapis_campaign.sh   # matikan probe benign konkuren
#   VERIFY_DNS=1             bash run_lapis_campaign.sh   # verifikasi pcap balasan DNS (lebih lambat)
#   RUNS_DIR=runs-skripsi    bash run_lapis_campaign.sh   # nama folder hasil
#
# ASUMSI (sesuaikan kalau beda di labmu):
#   - SSH key passwordless sudah terpasang Node2 -> Node1 & Node2 -> Node3
#     (dipakai BatchMode=yes oleh lapis_controller.py juga).
#   - sudo di Node1/Node2/Node3 tidak minta password interaktif untuk user yang
#     dipakai di experiments/testbed/config.env (NOPASSWD), karena SSH non-interaktif tidak
#     bisa mengetik password.
#   - Repo ini ter-deploy dengan path relatif yang SAMA di Node1, Node2, Node3
#     (default experiments/testbed/config.env: /opt/lapis/...). Kalau beda, set LAPIS_REPO_ROOT.
set -euo pipefail
trap '' HUP PIPE
cd "$(dirname "$0")/../../.."

# shellcheck source=experiments/testbed/config.env
source experiments/testbed/config.env

SEEDS="${SEEDS:-1001}"
RUNS_DIR="${RUNS_DIR:-runs-$(date +%Y%m%d-%H%M%S)}"
WITH_BENIGN="${WITH_BENIGN:-1}"
VERIFY_DNS="${VERIFY_DNS:-1}"
REQUIRE_NATIVE="${LAPIS_REQUIRE_NATIVE:-0}"
LAPIS_REPO_ROOT="${LAPIS_REPO_ROOT:-${LAPIS_REMOTE_DIR%/experiments/testbed/node1}}"
LOG="${LOG:-campaign-$(date +%Y%m%d-%H%M%S).log}"

if [ "${1:-}" = "--detach" ] || [ "${DETACH:-0}" = "1" ]; then
    nohup setsid bash "$0" </dev/null >>"$LOG" 2>&1 &
    bg_pid=$!
    echo "$bg_pid" > campaign.pid
    echo "Kampanye berjalan di background (PID=$bg_pid, tahan putus SSH)."
    echo "Log: $LOG | Hasil: $RUNS_DIR"
    exit 0
fi

# Arahkan stdout/stderr utama langsung ke file $LOG dan stdin ke /dev/null
# agar jika koneksi SSH terputus (pty tutup), proses utama tidak terkena
# SIGHUP maupun SIGPIPE/EIO pada pipa tee.
touch "$LOG"
if [ -t 1 ]; then
    exec 3>&1
    exec </dev/null >>"$LOG" 2>&1
    ( trap '' HUP PIPE; tail -n +1 -f "$LOG" --pid=$$ >&3 2>/dev/null || true ) &
    TAIL_PID=$!
    trap 'kill "$TAIL_PID" 2>/dev/null || true' EXIT
else
    exec </dev/null >>"$LOG" 2>&1
fi
echo "$$" > campaign.pid

echo "== LAPIS full campaign — mulai $(date) (PID=$$) =="
echo "   seeds=[$SEEDS] runs_dir=$RUNS_DIR with_benign=$WITH_BENIGN verify_dns=$VERIFY_DNS"

echo
echo "[1/7] Build Node2 (clang-18/libbpf) & sinkronisasi kode testbed ke Node1/Node3…"
make all
scp -q experiments/testbed/config.env "${LAPIS_NODE1_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/config.env"
scp -q experiments/testbed/common/*.py "${LAPIS_NODE1_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/common/"
scp -q experiments/testbed/node1/*.py "${LAPIS_NODE1_SSH}:${LAPIS_REMOTE_DIR}/"
scp -q experiments/testbed/node1/benign/*.py "${LAPIS_NODE1_SSH}:${LAPIS_REMOTE_DIR}/benign/"
scp -q experiments/testbed/config.env "${LAPIS_NODE3_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/config.env"
scp -q experiments/testbed/common/*.py "${LAPIS_NODE3_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/common/"
scp -q experiments/testbed/node1/reflector.py experiments/testbed/node1/reflector_lifecycle.py "${LAPIS_NODE3_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/node1/"
scp -q experiments/testbed/node3/node3_service.py "${LAPIS_NODE3_SSH}:${LAPIS_REPO_ROOT}/experiments/testbed/node3/node3_service.py"

echo
echo "[2/7] Pastikan node3_service.py jalan di Node3 ($LAPIS_NODE3_SSH)…"
if ssh -o BatchMode=yes -o ConnectTimeout=5 "$LAPIS_NODE3_SSH" \
    "pgrep -f node3_service.py >/dev/null && ss -lnt '( sport = :8443 )' | grep -q LISTEN && test -r ${LAPIS_NODE3_STATE}"; then
    echo "    sudah jalan (HTTP 8080, HTTPS 8443, DNS 53, UDP 9000-9002 aktif)."
else
    ssh -o BatchMode=yes -o ConnectTimeout=5 "$LAPIS_NODE3_SSH" \
        "nohup sudo /usr/bin/python3 ${LAPIS_REPO_ROOT}/experiments/testbed/node3/node3_service.py --state ${LAPIS_NODE3_STATE} --cert ${LAPIS_NODE3_CERT} --key ${LAPIS_NODE3_KEY} >/tmp/node3_service.log 2>&1 < /dev/null &"
    sleep 3
    ssh -o BatchMode=yes "$LAPIS_NODE3_SSH" \
        "pgrep -f node3_service.py >/dev/null && ss -lnt '( sport = :8443 )' | grep -q LISTEN && test -r ${LAPIS_NODE3_STATE}" \
        || { echo "GAGAL: node3_service.py belum siap, cek /tmp/node3_service.log di Node3"; exit 1; }
    echo "    dinyalakan."
fi

echo
echo "[3/7] Siapkan reflektor DNS: remove+setup (Node1) + rute (Node2 lokal, Node3 via SSH)…"
ssh -o BatchMode=yes "$LAPIS_NODE1_SSH" \
    "sudo python3 ${LAPIS_REMOTE_DIR}/reflector.py remove >/dev/null 2>&1 || true; sudo python3 ${LAPIS_REMOTE_DIR}/reflector.py setup"
sudo -n /usr/bin/python3 "${LAPIS_REPO_ROOT}/experiments/testbed/node1/reflector.py" routes --node node2 2>/dev/null \
    || echo "    (rute Node2 sudah ada, dilewati)"
ssh -o BatchMode=yes "$LAPIS_NODE3_SSH" \
    "sudo -n /usr/bin/python3 ${LAPIS_REPO_ROOT}/experiments/testbed/node1/reflector.py routes --node node3" 2>/dev/null \
    || echo "    (rute Node3 sudah ada, dilewati)"

echo
echo "[4/7] Pastikan tcpdump dapat capture NIC Node2…"
TCPDUMP="$(command -v tcpdump || true)"
if [ -z "$TCPDUMP" ]; then
    echo "GAGAL: tcpdump tidak ditemukan di Node2"
    exit 1
fi

TCPDUMP_CAPS="$(getcap "$TCPDUMP" 2>/dev/null || true)"
if [[ "$TCPDUMP_CAPS" != *"cap_net_admin"* || "$TCPDUMP_CAPS" != *"cap_net_raw"* ]]; then
    echo "    capability capture belum lengkap; memasangnya dengan sudo…"
    sudo setcap cap_net_admin,cap_net_raw=eip "$TCPDUMP"
fi

if timeout 3 tcpdump -i "$LAPIS_NODE2_OUTSIDE_IF" -n -c 1 -w /dev/null \
    >/dev/null 2>capture-preflight.err; then
    rc=0
else
    rc=$?
fi
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
    if grep -qiE 'permission|operation not permitted|no suitable device' capture-preflight.err; then
        echo "GAGAL: tcpdump tidak diizinkan capture $LAPIS_NODE2_OUTSIDE_IF"
    else
        echo "GAGAL: tcpdump preflight pada $LAPIS_NODE2_OUTSIDE_IF (rc=$rc)"
    fi
    cat capture-preflight.err
    rm -f capture-preflight.err
    exit 1
fi
rm -f capture-preflight.err
echo "    capture NIC OK ($(getcap "$TCPDUMP" 2>/dev/null || echo 'capability tidak terbaca'))"

echo
echo "[5/7] Preflight check…"
python3 experiments/testbed/node2/lapis_controller.py check

EXTRA_FLAGS=()
[ "$WITH_BENIGN" = "1" ] && EXTRA_FLAGS+=(--with-benign)
[ "$VERIFY_DNS" = "1" ] && EXTRA_FLAGS+=(--verify-dns)
[ "$REQUIRE_NATIVE" = "1" ] && EXTRA_FLAGS+=(--require-native)
[ "${FAIL_FAST:-1}" = "1" ] && EXTRA_FLAGS+=(--fail-fast)
[ "${RESUME:-0}" = "1" ] && EXTRA_FLAGS+=(--resume)

mkdir -p "$RUNS_DIR"
overall_rc=0
for seed in $SEEDS; do
    plan="plan-${seed}.json"
    echo
    echo "[6/7] Bikin plan 36 job — seed $seed → $plan…"
    python3 experiments/testbed/node2/lapis_campaign.py plan --seed "$seed" --out "$plan"

    echo
    echo "[7/7] Jalankan ke-36 job (calibrate+lapis, rekam pcap) — seed $seed…"
    echo "      (ini bagian yang lama; duduk tenang, log mengalir ke $LOG)"
    JOB_ARGS=(--all)
    if [ -n "${JOB_IDS:-}" ]; then
        JOB_ARGS=()
        for jid in $JOB_IDS; do
            JOB_ARGS+=(--job-id "$jid")
        done
    fi
    python3 experiments/testbed/node2/lapis_controller.py run \
        --plan "$plan" --runs-dir "$RUNS_DIR" "${JOB_ARGS[@]}" --isolated-confirmed \
        "${EXTRA_FLAGS[@]}" || overall_rc=$?
done

echo
echo "== Ringkasan =="
python3 experiments/testbed/node2/lapis_controller.py summarize --runs-dir "$RUNS_DIR" | tee "${RUNS_DIR}/summary.json"

echo
echo "== Selesai $(date) =="
echo "PCAP ada di: ${RUNS_DIR}/<job-id>-r1/{calibrate,lapis}/{ingress,egress}.pcap"
echo "Langkah lanjut: make ml-lapis ml-proposal all RUNS_DIRS=\"${RUNS_DIR}\""
echo "Log lengkap: $LOG"
exit "$overall_rc"
