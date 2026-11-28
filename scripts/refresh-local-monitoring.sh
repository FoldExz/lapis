#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
unit=lapis-exporter-local.service
dashboard_dir=/var/lib/grafana/dashboards/lapis
telemetry_dir="$repo/build/demo/live-background"
exporter="$repo/monitoring/lapis_exporter.py"
dashboard="$repo/monitoring/grafana-lapis-dashboard.json"

if (( EUID != 0 )); then
    echo "Run with sudo on Node 2." >&2
    exit 1
fi
bind=${LAPIS_METRICS_BIND:-$(tailscale ip -4)}
test -n "$bind"
test -d "$dashboard_dir"
test -d "$telemetry_dir"
test -r "$dashboard"
test -r "$exporter"

# Collect the exact legacy exporter for this bind and port, without matching
# exporters for other checkouts or endpoints.
legacy_pids=()
while read -r pid; do
    args=()
    mapfile -d '' -t args 2>/dev/null < "/proc/$pid/cmdline" || continue
    if [[ ${args[1]:-} == "$exporter" && ${args[2]:-} == --host &&
          ${args[3]:-} == "$bind" && ${args[4]:-} == --port && ${args[5]:-} == 9108 &&
          ${args[6]:-} == --jsonl &&
          ${args[7]:-} == "$repo"/build/demo/live-*/telemetry.jsonl ]]; then
        legacy_pids+=("$pid")
    fi
done < <(pgrep -x python3 || true)

install -m 0644 "$dashboard" "$dashboard_dir/grafana-lapis-dashboard.json"
if systemctl is-active --quiet "$unit"; then
    systemctl restart "$unit"
else
    for pid in "${legacy_pids[@]}"; do
        kill -TERM "$pid"
    done
    systemd-run --unit="$unit" --collect --property=Restart=on-failure --property=RestartSec=2 \
        --working-directory="$repo" /usr/bin/env LAPIS_NODE1_SSH= LAPIS_NODE3_SSH= \
        /usr/bin/python3 "$exporter" --host "$bind" --port 9108 \
        --watch-dir "$telemetry_dir" --watch-pattern 'telemetry-*.jsonl'
fi
for i in {1..20}; do
    if systemctl is-active --quiet "$unit" &&
       curl --noproxy '*' --max-time 2 -fs "http://$bind:9108/metrics" -o /dev/null; then
        echo "Exporter ready on $bind:9108"
        exit 0
    fi
    sleep 1
done
echo "Exporter did not become ready on $bind:9108." >&2
curl --noproxy '*' --max-time 2 -fsS "http://$bind:9108/metrics" -o /dev/null || true
journalctl -u "$unit" -n 30 --no-pager >&2
exit 1
