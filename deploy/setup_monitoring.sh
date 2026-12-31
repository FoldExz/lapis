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
DASH_SRC="${REPO_ROOT}/deploy/monitoring/grafana_lapis_dashboard.json"

# Trim whitespace and reject empty/whitespace-only target lists (A10-16).
raw_targets="${LAPIS_EXPORTER_TARGETS-${LAPIS_EXPORTER_TARGET-127.0.0.1:9108}}"
raw_targets="${raw_targets#"${raw_targets%%[![:space:]]*}"}"
raw_targets="${raw_targets%"${raw_targets##*[![:space:]]}"}"
if [[ -z "${raw_targets}" ]]; then
  echo "Invalid exporter target: target list must not be empty" >&2
  exit 1
fi
read -r -a exporter_targets <<< "${raw_targets}"
if [[ "${#exporter_targets[@]}" -eq 0 ]]; then
  echo "Invalid exporter target: target list must not be empty" >&2
  exit 1
fi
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

# Only write under directories that unprivileged service accounts cannot replace.
trusted_dir() {
  local dir="$1" owner mode
  [ "${dir}" = / ] && return
  trusted_dir "$(dirname -- "${dir}")"
  if [[ -L "${dir}" ]]; then
    echo "Refusing symlink directory: ${dir}" >&2
    exit 1
  fi
  [ -d "${dir}" ] || mkdir -m 0755 -- "${dir}"
  read -r owner mode < <(stat -c '%u %a' -- "${dir}")
  if [[ "${owner}" != 0 ]] || (( 8#${mode} & 022 )); then
    echo "Refusing untrusted provisioning directory: ${dir}" >&2
    exit 1
  fi
}

write_provision_file() (
  local target="$1" dir tmp
  dir="$(dirname -- "${target}")"
  trusted_dir "${dir}"
  tmp="$(mktemp -- "${dir}/.lapis.XXXXXXXX")"
  trap 'rm -f -- "${tmp}"' EXIT
  cat > "${tmp}"
  chmod 0644 -- "${tmp}"
  mv -fT -- "${tmp}" "${target}"
)

export DEBIAN_FRONTEND=noninteractive

# Expected Grafana Labs APT signing key fingerprint (override via env if rotated).
GRAFANA_GPG_FINGERPRINT="${GRAFANA_GPG_FINGERPRINT:-B53AE77BADB630A683046005963FA27710458545}"
GRAFANA_GPG_KEY_SHA256="${GRAFANA_GPG_KEY_SHA256:-}"

write_provision_file /etc/systemd/system/prometheus.service.d/90-lapis-listen.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/var/lib/prometheus/metrics2 --web.listen-address=127.0.0.1:9090
EOF
systemctl daemon-reload

echo "[1/5] Installing Prometheus and Grafana OSS..."
apt-get update -qq
apt-get install -y -qq prometheus apt-transport-https wget gpg

if ! dpkg -s grafana >/dev/null 2>&1; then
  trusted_dir /etc/apt/keyrings
  tmp_key="$(mktemp)"
  trap 'rm -f -- "${tmp_key}"' EXIT
  wget -q -O "${tmp_key}" https://apt.grafana.com/gpg.key

  if [[ -n "${GRAFANA_GPG_KEY_SHA256}" ]]; then
    actual_sha256="$(sha256sum "${tmp_key}" | awk '{print $1}')"
    if [[ "${actual_sha256,,}" != "${GRAFANA_GPG_KEY_SHA256,,}" ]]; then
      echo "Grafana GPG key SHA256 mismatch: got ${actual_sha256}, expected ${GRAFANA_GPG_KEY_SHA256}" >&2
      exit 1
    fi
  fi

  # Count primary keys, excluding signing subkeys belonging to the same key.
  actual_fprs="$(gpg --show-keys --with-colons --with-fingerprint "${tmp_key}" 2>/dev/null |
    awk -F: '$1 == "pub" {count++; primary=1} $1 == "sub" {primary=0}
             $1 == "fpr" && primary {print toupper($10); primary=0}
             END {if (count != 1) exit 1}')" || actual_fprs=""
  if [[ ! "${actual_fprs}" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ||
        "${actual_fprs}" != "${GRAFANA_GPG_FINGERPRINT^^}" ]]; then
    echo "Grafana GPG key fingerprint verification failed (expected ${GRAFANA_GPG_FINGERPRINT})" >&2
    exit 1
  fi

  gpg --dearmor < "${tmp_key}" | write_provision_file /etc/apt/keyrings/grafana.gpg
  rm -f -- "${tmp_key}"
  trap - EXIT
  echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" | write_provision_file /etc/apt/sources.list.d/grafana.list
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
} | write_provision_file /etc/prometheus/prometheus.yml


echo "[3/5] Provisioning Grafana datasource & LAPIS dashboard..."
trusted_dir /etc/grafana

write_provision_file /etc/grafana/provisioning/datasources/lapis.yaml <<'EOF'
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

write_provision_file /etc/grafana/lapis-dashboards/grafana-lapis-dashboard.json < "${DASH_SRC}"

write_provision_file /etc/grafana/provisioning/dashboards/lapis.yaml <<'EOF'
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
      path: /etc/grafana/lapis-dashboards
EOF

echo "[4/5] Hardening Grafana settings (loopback bind, auth required, no iframe embedding)..."
python3 - <<'PY'
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
import stat

ini_path = Path("/etc/grafana/grafana.ini")
with os.fdopen(os.open(ini_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as stream:
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise OSError("Unsafe Grafana configuration file")
    text = stream.read()


def set_ini(src: str, section: str, key: str, value: str) -> str:
    sec_re = re.compile(rf"(?ms)^\[{re.escape(section)}\]\s*\n(.*?)(?=^\[|\Z)")
    m = sec_re.search(src)
    line = f"{key} = {value}"
    if not m:
        return src.rstrip() + f"\n\n[{section}]\n{line}\n"
    body = m.group(1)
    active_re = re.compile(rf"(?m)^\s*{re.escape(key)}\s*=.*$")
    commented_re = re.compile(rf"(?m)^[;#]\s*{re.escape(key)}\s*=.*$")
    if active_re.search(body):
        new_body = active_re.sub(lambda _m: line, body, count=1)
    elif commented_re.search(body):
        new_body = commented_re.sub(lambda _m: line, body, count=1)
    else:
        new_body = line + "\n" + body
    return src[:m.start(1)] + new_body + src[m.end(1):]


http_addr = os.environ.get("GRAFANA_HTTP_ADDR", "127.0.0.1").strip() or "127.0.0.1"
http_port = os.environ.get("GRAFANA_HTTP_PORT", "3000").strip() or "3000"
text = set_ini(text, "server", "http_addr", http_addr)
text = set_ini(text, "server", "http_port", http_port)
text = set_ini(text, "security", "allow_embedding", "false")
text = set_ini(text, "auth.anonymous", "enabled", "false")
text = set_ini(text, "dashboards", "default_home_dashboard_path", "/etc/grafana/lapis-dashboards/grafana-lapis-dashboard.json")
with NamedTemporaryFile(mode="w", encoding="utf-8", dir=ini_path.parent, delete=False) as stream:
    temporary = Path(stream.name)
    try:
        stream.write(text)
        stream.flush()
        os.fchown(stream.fileno(), info.st_uid, info.st_gid)
        os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
        temporary.replace(ini_path)
    finally:
        temporary.unlink(missing_ok=True)
PY

echo "[5/5] Starting Prometheus and Grafana services..."
systemctl daemon-reload
systemctl enable --now prometheus grafana-server
systemctl restart prometheus grafana-server

echo ""
echo "Done. Prometheus (127.0.0.1:9090) and Grafana (${GRAFANA_HTTP_ADDR:-127.0.0.1}:${GRAFANA_HTTP_PORT:-3000}) are running on this host."
echo "Dashboard path: /d/lapis-console on this Grafana host."
