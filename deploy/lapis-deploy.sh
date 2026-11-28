#!/usr/bin/env bash
# Permanent installation, atomic upgrade, rollback, and permission verification for LAPIS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-production}"
PREFIX="${PREFIX:-/usr/local}"
DESTDIR="${DESTDIR:-}"
BACKUP_BASE="${BACKUP_BASE:-${DESTDIR}/var/lib/lapis/backups}"

usage() {
	cat <<'EOF'
Usage: deploy/lapis-deploy.sh <command>

Commands:
  install       Build (if needed) and install permanent LAPIS binaries, units, and dirs
  upgrade       Snapshot current binaries/WebUI/units/config, install new build, reload & verify
  rollback      Restore the latest (or specified) backup snapshot and restart services
  verify-perms  Verify permanent directory/file paths and permissions

Environment overrides:
  PROFILE=production|demo   (default: production)
  PREFIX=/usr/local         (default: /usr/local)
  DESTDIR=                  (optional staging root for dry-run/packaging tests)
  BACKUP_ID=                (optional backup timestamp for rollback)
EOF
}

run_systemctl() {
	if [ -z "${DESTDIR}" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		systemctl "$@"
	fi
}

verify_perms() {
	local root="${DESTDIR}"
	local fail=0
	check_mode() {
		local path="$1" expected="$2"
		if [ ! -e "${path}" ]; then
			echo "MISSING: ${path}" >&2
			fail=1
			return
		fi
		local actual
		actual="$(stat -c '%a' "${path}")"
		if [ "${actual}" != "${expected}" ]; then
			echo "BAD MODE: ${path} has ${actual}, expected ${expected}" >&2
			fail=1
		fi
	}

	check_mode "${root}/etc/lapis" "750"
	check_mode "${root}/etc/lapis/lapisd.env.example" "640"
	check_mode "${root}/etc/lapis/lapisd.env" "640"
	check_mode "${root}/var/lib/lapis" "750"
	check_mode "${root}/var/log/lapis" "750"
	check_mode "${root}/run/lapis" "755"
	check_mode "${root}${PREFIX}/sbin/lapis_run" "755"
	check_mode "${root}${PREFIX}/sbin/lapisctl" "755"
	check_mode "${root}${PREFIX}/lib/lapis/lapis.bpf.o" "644"
	check_mode "${root}${PREFIX}/share/lapis/lapis_webui.py" "755"
	check_mode "${root}/etc/systemd/system/lapisd.service" "644"
	check_mode "${root}/etc/systemd/system/lapis-webui.service" "644"
	check_mode "${root}/etc/sysusers.d/lapis.conf" "644"
	check_mode "${root}/etc/logrotate.d/lapis" "644"

	if [ "${fail}" -ne 0 ]; then
		exit 1
	fi
	echo "OK: all permanent paths and permissions verified (root=${root:-/}, profile=${PROFILE})"
}

snapshot_current() {
	local ts
	ts="$(date -u +%Y%m%dT%H%M%SZ)"
	local snap="${BACKUP_BASE}/${ts}"
	if [ -e "${snap}" ]; then
		local n=1
		while [ -e "${BACKUP_BASE}/${ts}.${n}" ]; do n=$((n + 1)); done
		ts="${ts}.${n}"
		snap="${BACKUP_BASE}/${ts}"
	fi
	install -d -m 0750 "${snap}/sbin" "${snap}/lib" "${snap}/share_lapis" "${snap}/systemd" "${snap}/etc_lapis" "${snap}/var_lib"

	local f
	for f in "${DESTDIR}${PREFIX}/sbin/lapis_run" "${DESTDIR}${PREFIX}/sbin/lapisctl"; do
		[ -f "${f}" ] && cp -a "${f}" "${snap}/sbin/"
	done
	[ -f "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o" ] && cp -a "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o" "${snap}/lib/"
	if [ -d "${DESTDIR}${PREFIX}/share/lapis" ]; then
		cp -a "${DESTDIR}${PREFIX}/share/lapis/." "${snap}/share_lapis/"
	fi
	for f in "${DESTDIR}/etc/systemd/system/lapisd.service" "${DESTDIR}/etc/systemd/system/lapis-webui.service"; do
		[ -f "${f}" ] && cp -a "${f}" "${snap}/systemd/"
	done
	[ -f "${DESTDIR}/etc/sysusers.d/lapis.conf" ] && cp -a "${DESTDIR}/etc/sysusers.d/lapis.conf" "${snap}/systemd/"
	[ -f "${DESTDIR}/etc/logrotate.d/lapis" ] && cp -a "${DESTDIR}/etc/logrotate.d/lapis" "${snap}/systemd/"
	[ -f "${DESTDIR}/etc/lapis/lapisd.env" ] && cp -a "${DESTDIR}/etc/lapis/lapisd.env" "${snap}/etc_lapis/"
	for f in "${DESTDIR}/var/lib/lapis/config" "${DESTDIR}/var/lib/lapis/config-production" \
	         "${DESTDIR}/var/lib/lapis/config.history" "${DESTDIR}/var/lib/lapis/config-production.history" \
	         "${DESTDIR}"/var/lib/lapis/config.staging-*.conf \
	         "${DESTDIR}"/var/lib/lapis/config.staging-*.ml \
	         "${DESTDIR}"/var/lib/lapis/config-production.staging-*.conf \
	         "${DESTDIR}"/var/lib/lapis/config-production.staging-*.ml; do
		if [ -e "${f}" ]; then
			cp -a "${f}" "${snap}/var_lib/"
		fi
	done
	ln -sfn "${ts}" "${BACKUP_BASE}/latest"
	echo "Snapshot saved to ${snap}"
}

do_install() {
	make -C "${REPO_ROOT}" PROFILE="${PROFILE}" PREFIX="${PREFIX}" DESTDIR="${DESTDIR}" install
	if [ -z "${DESTDIR}" ] && command -v systemd-sysusers >/dev/null 2>&1; then
		systemd-sysusers "${REPO_ROOT}/deploy/sysusers/lapis.conf" || true
	fi
	run_systemctl daemon-reload
	verify_perms
}

do_upgrade() {
	snapshot_current
	make -C "${REPO_ROOT}" PROFILE="${PROFILE}" PREFIX="${PREFIX}" DESTDIR="${DESTDIR}" all install
	run_systemctl daemon-reload
	if [ -z "${DESTDIR}" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		if systemctl is-active --quiet lapisd.service; then
			systemctl restart lapisd.service
			sleep 1
			"${PREFIX}/sbin/lapisctl" --socket /run/lapis/lapisd.sock STATUS
		fi
		if systemctl is-active --quiet lapis-webui.service; then
			systemctl restart lapis-webui.service
		fi
	fi
	verify_perms
}

do_rollback() {
	local id="${BACKUP_ID:-}"
	local snap=""
	if [ -n "${id}" ]; then
		snap="${BACKUP_BASE}/${id}"
	elif [ -L "${BACKUP_BASE}/latest" ] || [ -d "${BACKUP_BASE}/latest" ]; then
		snap="$(readlink -f "${BACKUP_BASE}/latest")"
	fi
	if [ -z "${snap}" ] || [ ! -d "${snap}" ]; then
		echo "ERR: no backup snapshot found under ${BACKUP_BASE}" >&2
		exit 1
	fi
	echo "Restoring snapshot from ${snap}..."
	[ -f "${snap}/sbin/lapis_run" ] && install -m 0755 "${snap}/sbin/lapis_run" "${DESTDIR}${PREFIX}/sbin/lapis_run"
	[ -f "${snap}/sbin/lapisctl" ] && install -m 0755 "${snap}/sbin/lapisctl" "${DESTDIR}${PREFIX}/sbin/lapisctl"
	[ -f "${snap}/lib/lapis.bpf.o" ] && install -m 0644 "${snap}/lib/lapis.bpf.o" "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o"
	if [ -d "${snap}/share_lapis" ]; then
		rm -rf -- "${DESTDIR}${PREFIX}/share/lapis"
		install -d -m 0755 "${DESTDIR}${PREFIX}/share/lapis"
		cp -a "${snap}/share_lapis/." "${DESTDIR}${PREFIX}/share/lapis/"
	fi
	[ -f "${snap}/systemd/lapisd.service" ] && install -m 0644 "${snap}/systemd/lapisd.service" "${DESTDIR}/etc/systemd/system/lapisd.service"
	[ -f "${snap}/systemd/lapis-webui.service" ] && install -m 0644 "${snap}/systemd/lapis-webui.service" "${DESTDIR}/etc/systemd/system/lapis-webui.service"
	[ -f "${snap}/systemd/lapis.conf" ] && install -m 0644 "${snap}/systemd/lapis.conf" "${DESTDIR}/etc/sysusers.d/lapis.conf"
	[ -f "${snap}/systemd/lapis" ] && install -m 0644 "${snap}/systemd/lapis" "${DESTDIR}/etc/logrotate.d/lapis"
	[ -f "${snap}/etc_lapis/lapisd.env" ] && install -m 0640 "${snap}/etc_lapis/lapisd.env" "${DESTDIR}/etc/lapis/lapisd.env"

	# Restore persisted configuration, staging records & revision history, removing post-snapshot files.
	local name f base
	for name in config config-production; do
		if [ -f "${snap}/var_lib/${name}" ]; then
			install -m 0600 "${snap}/var_lib/${name}" "${DESTDIR}/var/lib/lapis/${name}"
		else
			rm -f -- "${DESTDIR}/var/lib/lapis/${name}"
		fi
		rm -rf -- "${DESTDIR}/var/lib/lapis/${name}.history"
		if [ -d "${snap}/var_lib/${name}.history" ]; then
			cp -a "${snap}/var_lib/${name}.history" "${DESTDIR}/var/lib/lapis/${name}.history"
		fi
		for f in "${DESTDIR}/var/lib/lapis/${name}".staging-*.conf "${DESTDIR}/var/lib/lapis/${name}".staging-*.ml; do
			[ -e "${f}" ] && rm -f -- "${f}"
		done
		for f in "${snap}/var_lib/${name}".staging-*.conf "${snap}/var_lib/${name}".staging-*.ml; do
			if [ -f "${f}" ]; then
				base="$(basename "${f}")"
				install -m 0600 "${f}" "${DESTDIR}/var/lib/lapis/${base}"
			fi
		done
	done

	run_systemctl daemon-reload
	if [ -z "${DESTDIR}" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		if systemctl is-enabled --quiet lapisd.service 2>/dev/null || systemctl is-active --quiet lapisd.service; then
			systemctl restart lapisd.service
			sleep 1
			"${PREFIX}/sbin/lapisctl" --socket /run/lapis/lapisd.sock STATUS
		fi
		if systemctl is-enabled --quiet lapis-webui.service 2>/dev/null || systemctl is-active --quiet lapis-webui.service; then
			systemctl restart lapis-webui.service
		fi
	fi
	verify_perms
}

cmd="${1:-}"
case "${cmd}" in
	install) do_install ;;
	upgrade) do_upgrade ;;
	rollback) do_rollback ;;
	verify-perms) verify_perms ;;
	*) usage; exit 2 ;;
esac
