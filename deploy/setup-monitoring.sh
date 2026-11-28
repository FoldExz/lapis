#!/usr/bin/env bash
set -euo pipefail

# Lab provisioner for Prometheus and Grafana. Starts with a local exporter.
# Set LAPIS_EXPORTER_TARGETS to a space-separated list for remote appliances.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DASH_SRC="${REPO_ROOT}/monitoring/grafana-lapis-dashboard.json"
read -r -a exporter_targets <<< "${LAPIS_EXPORTER_TARGETS:-${LAPIS_EXPORTER_TARGET:-127.0.0.1:9108}}"
for target in "${exporter_targets[@]}"; do
  if [[ ! "$target" =~ ^[a-zA-Z0-9_.-]+:[0-9]+$ && ! "$target" =~ ^\[[[:xdigit:]:.]+\]:[0-9]+$ ]]; then
    echo "Invalid exporter target: $target" >&2
    exit 1
  fi
done

if [[ ! -f "${DASH_SRC}" ]]; then
  echo "Missing ${DASH_SRC}" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "[1/5] Installing Prometheus and Grafana OSS..."
apt-get update -qq
apt-get install -y -qq prometheus apt-transport-https wget gpg

if ! dpkg -s grafana >/dev/null 2>&1; then
  mkdir -p /etc/apt/keyrings
  wget -q -O - https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
  echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
  apt-get update -qq
  apt-get install -y -qq grafana
fi

echo "[2/5] Configuring Prometheus scrape for ${#exporter_targets[@]} appliance(s)..."
{
cat <<'EOF'
global:
  scrape_interval: 2s
  evaluation_interval: 2s

scrape_configs:
  - job_name: "lapis"
    scrape_interval: 2s
    metrics_path: /metrics
    static_configs:
      - targets:
EOF
for target in "${exporter_targets[@]}"; do
  printf '          - "%s"\n' "$target"
done
} > /etc/prometheus/prometheus.yml

echo "[3/5] Provisioning Grafana datasource & LAPIS dashboard..."
mkdir -p /etc/grafana/provisioning/datasources /etc/grafana/provisioning/dashboards /var/lib/grafana/dashboards/lapis

cat > /etc/grafana/provisioning/datasources/lapis.yaml <<'EOF'
apiVersion: 1
datasources:
  - name: Prometheus
    type: prometheus
    uid: Prometheus
    access: proxy
    url: http://127.0.0.1:9090
    isDefault: true
    editable: true
    jsonData:
      timeInterval: "2s"
EOF

cp "${DASH_SRC}" /var/lib/grafana/dashboards/lapis/grafana-lapis-dashboard.json
chown -R grafana:grafana /var/lib/grafana/dashboards/lapis

cat > /etc/grafana/provisioning/dashboards/lapis.yaml <<'EOF'
apiVersion: 1
providers:
  - name: LAPIS
    orgId: 1
    folder: LAPIS
    type: file
    disableDeletion: false
    updateIntervalSeconds: 10
    allowUiUpdates: true
    options:
      path: /var/lib/grafana/dashboards/lapis
EOF

echo "[4/5] Enabling iframe embedding & anonymous viewer in Grafana..."
python3 - <<'PY'
from pathlib import Path
ini_path = Path("/etc/grafana/grafana.ini")
text = ini_path.read_text(encoding="utf-8")

def set_ini(src: str, section: str, key: str, value: str) -> str:
    import re
    sec_re = re.compile(rf"(?ms)^\[{re.escape(section)}\]\s*\n(.*?)(?=^\[|\Z)")
    m = sec_re.search(src)
    line = f"{key} = {value}"
    if not m:
        return src.rstrip() + f"\n\n[{section}]\n{line}\n"
    body = m.group(1)
    key_re = re.compile(rf"(?m)^[;#]?\s*{re.escape(key)}\s*=.*$")
    if key_re.search(body):
        new_body = key_re.sub(line, body, count=1)
    else:
        new_body = line + "\n" + body
    return src[:m.start(1)] + new_body + src[m.end(1):]

text = set_ini(text, "security", "allow_embedding", "true")
text = set_ini(text, "auth.anonymous", "enabled", "true")
text = set_ini(text, "auth.anonymous", "org_role", "Viewer")
text = set_ini(text, "dashboards", "default_home_dashboard_path", "/var/lib/grafana/dashboards/lapis/grafana-lapis-dashboard.json")
ini_path.write_text(text, encoding="utf-8")
PY

echo "[5/5] Starting Prometheus and Grafana services..."
systemctl daemon-reload
systemctl enable --now prometheus grafana-server
systemctl restart prometheus grafana-server

echo ""
echo "Done. Prometheus (:9090) and Grafana (:3000) are running on this host."
echo "Dashboard path: /d/lapis-console on this Grafana host."
