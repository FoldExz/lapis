#!/usr/bin/env bash
set -euo pipefail

# Local checkout launcher. Invoke through sudo; no password is stored here.
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
pin_dir=${LAPIS_LOCAL_PIN_DIR:-/sys/fs/bpf/lapis/local-abi10}
if [[ ${1:-} == --daemon ]]; then
    mkdir -p "$repo/build/demo/live-background"
    telemetry="$repo/build/demo/live-background/telemetry.jsonl"
    exec "$repo/build/lapis_run" "$repo/build/lapis.bpf.o" ens18 ens20 "$telemetry" \
        --append-log --control-socket /run/lapis/lapisd.sock \
        --config "$repo/build/demo/policy.conf" \
        --audit "$repo/build/demo/live-background/audit.jsonl" \
        --pin-dir "$pin_dir"
fi
if [[ $EUID != 0 ]]; then
    echo "Jalankan: sudo bash $repo/scripts/start-local-background.sh" >&2
    exit 1
fi
for item in build/lapis_run build/lapis.bpf.o build/lapisctl ui/lapis_webui.py; do
    test -f "$repo/$item" || { echo "File tidak ditemukan: $repo/$item" >&2; exit 1; }
done
# Keep the account used by the existing manual WebUI.
account=/tmp/admin.json
[[ -f $account ]] || account="$repo/.webui-admin.json"
test -f "$account" || { echo "File akun WebUI tidak ditemukan" >&2; exit 1; }
bind_address=100.111.15.8
systemctl stop lapis-webui-local.service lapis-live.service 2>/dev/null || true
systemctl reset-failed lapis-webui-local.service lapis-live.service 2>/dev/null || true
# Stop only manual WebUI instances from this checkout using this daemon socket.
while read -r pid; do
    [[ -n $pid ]] || continue
    args=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
    if [[ $args == *"$repo/ui/lapis_webui.py"* && $args == *"/run/lapis/lapisd.sock"* ]]; then
        kill -TERM "$pid"
    fi
done < <(pgrep -x python3 || true)
systemd-run --unit=lapis-live --collect --property=Restart=on-failure \
    --property=RestartSec=3 --setenv="LAPIS_LOCAL_PIN_DIR=$pin_dir" --working-directory="$repo" \
    /bin/bash "$repo/scripts/start-local-background.sh" --daemon
for attempt in {1..30}; do
    if "$repo/build/lapisctl" STATUS; then break; fi
    sleep 1
done
"$repo/build/lapisctl" STATUS
systemd-run --unit=lapis-webui-local --collect --property=Restart=on-failure \
    --property=RestartSec=3 --working-directory="$repo" \
    /usr/bin/python3 "$repo/ui/lapis_webui.py" \
    --bind "$bind_address:8080" --socket /run/lapis/lapisd.sock \
    --auth-file "$account" --grafana-url "http://$bind_address:3000/d/lapis-console"
echo "WebUI: http://$bind_address:8080 (akses melalui Tailscale)"
echo "Log: journalctl -u lapis-live -u lapis-webui-local -n 100 --no-pager"
