#!/usr/bin/env bash
# Permanent installation, atomic upgrade, rollback, and permission verification for LAPIS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-production}"
PREFIX="${PREFIX:-/usr/local}"
DESTDIR="${DESTDIR:-}"
BACKUP_BASE="${BACKUP_BASE:-${DESTDIR}/var/lib/lapis/backups}"
CONFIG_NAMES=(config-abi15 config-production-abi15 config config-production)
LIVE_CONFIG=/var/lib/lapis/config-abi15
LIVE_PINS=/sys/fs/bpf/lapis
LIVE_SOCKET=/run/lapis/lapisd.sock
LIVE_BPF_FS=/sys/fs/bpf
LIVE_DAEMON_UNIT=/etc/systemd/system/lapisd.service
LIVE_ENV=/etc/lapis/lapisd.env
TOPOLOGY_ENV=/etc/lapis/lapisd-topology.env
DEPLOY_LOCK_DIR="${DEPLOY_LOCK_DIR:-${DESTDIR}/run/lapis-deploy}"
DEPLOY_LOCK_FILE="${DEPLOY_LOCK_DIR}/deploy.lock"

usage() {
	cat <<'EOF'
Usage: deploy/lapis_deploy.sh <command>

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
  ROLLBACK_STANDBY=1        (only when an older snapshot has no known effective packet path)
EOF
}

systemd_live() {
	[ -z "${DESTDIR}" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

run_systemctl() {
	if systemd_live; then
		systemctl "$@"
	fi
}

verify_perms() {
	local root="${DESTDIR}"
	local phase="${1:-complete}"
	local fail=0
	check_mode() {
		local path="$1" expected="$2"
		if [ -L "${path}" ]; then
			echo "UNSAFE SYMLINK: ${path}" >&2
			fail=1
			return
		fi
		if [ ! -e "${path}" ]; then
			echo "MISSING: ${path}" >&2
			fail=1
			return
		fi
		local actual actual_uid
		actual="$(stat -c '%a' "${path}")"
		if [ "${actual}" != "${expected}" ]; then
			echo "BAD MODE: ${path} has ${actual}, expected ${expected}" >&2
			fail=1
		fi
		if [ -z "${DESTDIR}" ]; then
			actual_uid="$(stat -c '%u' "${path}")"
			if [ "${actual_uid}" != "0" ]; then
				echo "BAD OWNER: ${path} has uid ${actual_uid}, expected 0" >&2
				fail=1
			fi
		fi
	}

	check_mode "${root}/etc/lapis" "750"
	check_mode "${root}/etc/lapis/lapisd.env.example" "640"
	check_mode "${root}/etc/lapis/lapisd.env" "640"
	check_mode "${root}/var/lib/lapis" "750"
	check_mode "${root}/var/log/lapis" "750"
	if [ "${phase}" != persistent ] && [ "${phase}" != rollback-legacy ]; then
		check_mode "${root}/run/lapis" "755"
	fi
	check_mode "${root}${PREFIX}/sbin/lapis_run" "755"
	check_mode "${root}${PREFIX}/sbin/lapisctl" "755"
	check_mode "${root}${PREFIX}/lib/lapis/restore-timed-blocks" "755"
	check_mode "${root}${PREFIX}/share/lapis/lapis_exporter.py" "755"
	check_mode "${root}${PREFIX}/share/lapis/lapis_ui/startup_topology.py" "644"
	check_mode "${root}${PREFIX}/lib/lapis/lapis.bpf.o" "644"
	check_mode "${root}${PREFIX}/share/lapis/lapis_webui.py" "755"
	check_mode "${root}/etc/systemd/system/lapisd.service" "644"
	check_mode "${root}/etc/systemd/system/lapis-webui.service" "644"
	check_mode "${root}/etc/systemd/system/lapis-exporter.service" "644"
	if [ "${phase}" != rollback-legacy ] || [ -e "${root}/etc/systemd/system/lapis-topology.socket" ] || [ -L "${root}/etc/systemd/system/lapis-topology.socket" ]; then
		check_mode "${root}/etc/systemd/system/lapis-topology.socket" "644"
	fi
	if [ "${phase}" != rollback-legacy ] || [ -e "${root}/etc/systemd/system/lapis-topology@.service" ] || [ -L "${root}/etc/systemd/system/lapis-topology@.service" ]; then
		check_mode "${root}/etc/systemd/system/lapis-topology@.service" "644"
	fi
	check_mode "${root}/etc/sysusers.d/lapis.conf" "644"
	check_mode "${root}/etc/logrotate.d/lapis" "644"

	if [ "${fail}" -ne 0 ]; then
		exit 1
	fi
	echo "OK: all permanent paths and permissions verified (root=${root:-/}, profile=${PROFILE})"
}

next_snapshot_id() {
	local stamp="$1$(date -u +%Y%m%dT%H%M%SZ)" id n=0
	id="${stamp}"
	while [[ -e "${BACKUP_BASE}/${id}" || -L "${BACKUP_BASE}/${id}" ||
	         -e "${LIVE_PINS}-${id//./-}" || -L "${LIVE_PINS}-${id//./-}" ]]; do
		n=$((n + 1))
		id="${stamp}.${n}"
	done
	printf '%s\n' "${id}"
}

copy_snapshot_files() {
	local snap="$1" packet_path="$2"
	install -d -m 0750 "${snap}/sbin" "${snap}/lib" "${snap}/share_lapis" "${snap}/systemd" "${snap}/etc_lapis" "${snap}/var_lib" || return 1

	local f
	for f in "${DESTDIR}${PREFIX}/sbin/lapis_run" "${DESTDIR}${PREFIX}/sbin/lapisctl"; do
		[ ! -f "${f}" ] || cp -a "${f}" "${snap}/sbin/" || return 1
	done
	[ ! -f "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o" ] || cp -a "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o" "${snap}/lib/" || return 1
	[ ! -f "${DESTDIR}${PREFIX}/lib/lapis/restore-timed-blocks" ] || cp -a "${DESTDIR}${PREFIX}/lib/lapis/restore-timed-blocks" "${snap}/lib/" || return 1
	if [ -d "${DESTDIR}${PREFIX}/share/lapis" ]; then
		cp -a "${DESTDIR}${PREFIX}/share/lapis/." "${snap}/share_lapis/" || return 1
	fi
	for f in "${DESTDIR}/etc/systemd/system/lapisd.service" "${DESTDIR}/etc/systemd/system/lapis-webui.service" "${DESTDIR}/etc/systemd/system/lapis-exporter.service" \
	         "${DESTDIR}/etc/systemd/system/lapis-topology.socket" "${DESTDIR}/etc/systemd/system/lapis-topology@.service" \
	         "${DESTDIR}/etc/sysusers.d/lapis.conf" "${DESTDIR}/etc/logrotate.d/lapis"; do
		[ ! -f "${f}" ] || cp -a "${f}" "${snap}/systemd/" || return 1
	done
	[ ! -f "${DESTDIR}/etc/lapis/lapisd.env" ] || cp -a "${DESTDIR}/etc/lapis/lapisd.env" "${snap}/etc_lapis/" || return 1
	[ ! -f "${DESTDIR}${TOPOLOGY_ENV}" ] || cp -a "${DESTDIR}${TOPOLOGY_ENV}" "${snap}/etc_lapis/" || return 1
	local name
	for name in "${CONFIG_NAMES[@]}"; do
		for f in "${DESTDIR}/var/lib/lapis/${name}" "${DESTDIR}/var/lib/lapis/${name}.acl.json" \
		         "${DESTDIR}/var/lib/lapis/${name}.history" \
		         "${DESTDIR}/var/lib/lapis/${name}".staging-*.conf \
		         "${DESTDIR}/var/lib/lapis/${name}".staging-*.ml \
		         "${DESTDIR}/var/lib/lapis/${name}".staging-*.acl.json; do
			if [ -e "${f}" ]; then
				cp -a "${f}" "${snap}/var_lib/" || return 1
			fi
		done
	done
	if [ -n "${packet_path}" ]; then
		printf '%s\n' "${packet_path}" > "${snap}/packet-path"
	fi
	if command -v sha256sum >/dev/null 2>&1; then
		(
			cd "${snap}"
			find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum > "${snap}/SHA256SUMS"
		) || return 1
		chmod 0600 "${snap}/SHA256SUMS" || return 1
	fi
}

verify_snapshot_checksums() {
	local snap="$1"
	local manifest="${snap}/SHA256SUMS"
	[ -e "${manifest}" ] || [ -L "${manifest}" ] || return 0
	[ -f "${manifest}" ] && [ ! -L "${manifest}" ] ||
		rollback_error "Unsafe snapshot checksum manifest at ${manifest}."
	command -v sha256sum >/dev/null 2>&1 ||
		rollback_error "sha256sum is required to verify snapshot ${snap}."
	(
		cd "${snap}"
		sha256sum -c --quiet SHA256SUMS
	) || rollback_error "Snapshot checksum verification failed for ${snap}."
}

verify_acl_checksum() {
	local snap="$1" root="$2" name="$3"
	local snap_acl="${snap}/var_lib/${name}.acl.json"
	local live_acl="${root}/var/lib/lapis/${name}.acl.json"
	if [ -f "${snap_acl}" ]; then
		[ -f "${live_acl}" ] && [ ! -L "${live_acl}" ] ||
			rollback_error "Restored ACL policy file missing or unsafe: ${live_acl}."
		if command -v sha256sum >/dev/null 2>&1; then
			local expected_sum actual_sum
			expected_sum="$(sha256sum "${snap_acl}" | awk '{print $1}')"
			actual_sum="$(sha256sum "${live_acl}" | awk '{print $1}')"
			[ "${expected_sum}" = "${actual_sum}" ] ||
				rollback_error "Restored ACL policy checksum mismatch for ${live_acl}."
		fi
	else
		[ ! -e "${live_acl}" ] && [ ! -L "${live_acl}" ] ||
			rollback_error "Stale ACL policy file remained after rollback: ${live_acl}."
	fi
}

snapshot_current() {
	local prefix="${1:-}" packet_path="${2:-}" ts="${3:-}"
	[ -n "${ts}" ] || ts="$(next_snapshot_id "${prefix}")"
	local snap="${BACKUP_BASE}/${ts}"
	[ -d "${BACKUP_BASE}" ] || install -d -m 0750 "${BACKUP_BASE}"
	(
		local pending
		pending="$(mktemp -d -- "${BACKUP_BASE}/.snapshot.XXXXXX")" || exit 1
		trap 'rm -rf -- "${pending}"' EXIT
		copy_snapshot_files "${pending}" "${packet_path}" || exit 1
		chmod 0750 "${pending}" && sync -f -- "${pending}" || exit 1
		[ ! -e "${snap}" ] && [ ! -L "${snap}" ] || rollback_error "Snapshot already exists: ${snap}."
		mv -T -- "${pending}" "${snap}" || exit 1
		sync -- "${BACKUP_BASE}"
	) || rollback_error "Could not publish the complete snapshot at ${snap}."
	if [ -z "${prefix}" ]; then
		ln -sfn "${ts}" "${BACKUP_BASE}/latest" && sync -- "${BACKUP_BASE}" ||
			rollback_error "Could not update the latest backup pointer."
	fi
	snapshot_path="${snap}"
	echo "Snapshot saved to ${snap}"
}

do_install() {
	[ -n "${DESTDIR}" ] || require_no_pending_rollback
	make -C "${REPO_ROOT}" ${OUT:+"OUT=${OUT}"} PROFILE="${PROFILE}" PREFIX="${PREFIX}" DESTDIR="${DESTDIR}" install
	if [ -z "${DESTDIR}" ] && command -v systemd-sysusers >/dev/null 2>&1; then
		systemd-sysusers "${REPO_ROOT}/deploy/sysusers/lapis.conf" || true
	fi
	run_systemctl daemon-reload
	verify_perms
}

do_upgrade() {
	local prior_path= topology_was_active=0
	[ -n "${DESTDIR}" ] || require_no_pending_rollback
	if systemd_live && systemctl is-active --quiet lapisd.service; then
		prior_path="$(read_packet_path capture)" ||
			rollback_error "Cannot capture the active packet path. Upgrade was not started."
	fi
	snapshot_current "" "${prior_path}"
	make -C "${REPO_ROOT}" ${OUT:+"OUT=${OUT}"} PROFILE="${PROFILE}" PREFIX="${PREFIX}" DESTDIR="${DESTDIR}" all
	if systemd_live && systemctl is-active --quiet lapis-topology.socket; then
		topology_was_active=1
		systemctl stop lapis-topology.socket
		systemctl stop 'lapis-topology@*.service'
	fi
	if ! make -C "${REPO_ROOT}" ${OUT:+"OUT=${OUT}"} PROFILE="${PROFILE}" PREFIX="${PREFIX}" DESTDIR="${DESTDIR}" install; then
		if systemd_live && [ "${topology_was_active}" = 1 ]; then
			systemctl start lapis-topology.socket || true
		fi
		exit 1
	fi
	run_systemctl daemon-reload
	if systemd_live; then
		if [ "${topology_was_active}" = 1 ]; then
			systemctl start lapis-topology.socket
		fi
		if [ -n "${prior_path}" ]; then
			systemctl is-active --quiet lapisd.service ||
				rollback_error "The daemon stopped during the upgrade. Verify its current state before starting it."
			systemctl restart lapisd.service
			verify_packet_path "${prior_path}" || rollback_error "The upgraded daemon did not restore the packet path."
		fi
		if systemctl is-active --quiet lapis-webui.service; then
			systemctl restart lapis-webui.service
		fi
		if systemctl is-active --quiet lapis-exporter.service; then
			systemctl restart lapis-exporter.service
		fi
	fi
	verify_perms
}

rollback_error() {
	echo "ERR: $*" >&2
	exit 1
}

acquire_deploy_lock() {
	local lock_dir="${DEPLOY_LOCK_DIR}"
	local lock_file="${DEPLOY_LOCK_FILE}"
	if [ -L "${lock_dir}" ]; then
		rollback_error "Unsafe deployment lock directory (symlink): ${lock_dir}."
	fi
	if [ ! -d "${lock_dir}" ]; then
		install -d -m 0700 "${lock_dir}" || rollback_error "Cannot create lock directory ${lock_dir}."
	fi
	if [ -L "${lock_dir}" ] || [ ! -d "${lock_dir}" ] ||
	   [ "$(stat -c '%u:%a' -- "${lock_dir}")" != "${EUID}:700" ]; then
		rollback_error "Unsafe deployment lock directory permissions or ownership: ${lock_dir}."
	fi
	if [ -L "${lock_file}" ]; then
		rollback_error "Unsafe deployment lockfile (symlink): ${lock_file}."
	fi
	if [ -e "${lock_file}" ]; then
		[ -f "${lock_file}" ] && [ "$(stat -c '%u:%h' -- "${lock_file}")" = "${EUID}:1" ] ||
			rollback_error "Unsafe deployment lockfile metadata: ${lock_file}."
	fi
	local old_umask
	old_umask="$(umask)"
	umask 077
	exec 9>>"${lock_file}"
	umask "${old_umask}"
	if [ -L "${lock_file}" ] || [ ! -f "${lock_file}" ] ||
	   [ "$(stat -c '%u:%h' -- "${lock_file}")" != "${EUID}:1" ]; then
		rollback_error "Unsafe deployment lockfile after open: ${lock_file}."
	fi
	chmod 0600 "${lock_file}"
	flock -xn 9 || rollback_error "Another LAPIS deployment is in progress."
}

rollback_unit_supported() {
	local unit="$1" expected_exec actual_exec envfiles
	[ -f "${unit}" ] && [ ! -L "${unit}" ] || return 1
	expected_exec="$(sed -n '/^ExecStart=/p' "${REPO_ROOT}/deploy/systemd/lapisd.service" |
		sed -e 's|/sys/fs/bpf/lapis/abi15|/sys/fs/bpf/lapis|' \
		    -e 's|/var/lib/lapis/config|/var/lib/lapis/config-abi15|')"
	actual_exec="$(sed -n '/^[[:space:]]*ExecStart[[:space:]]*=/p' "${unit}")"
	envfiles="$(sed -n '/^[[:space:]]*EnvironmentFile[[:space:]]*=/p' "${unit}")"
	[ "${actual_exec}" = "${expected_exec}" ] &&
		{ [ "${envfiles}" = 'EnvironmentFile=-/etc/lapis/lapisd.env' ] ||
		  [ "${envfiles}" = $'EnvironmentFile=-/etc/lapis/lapisd.env\nEnvironmentFile=-/etc/lapis/lapisd-topology.env' ]; } &&
		! sed '/^[[:space:]]*[#;]/d' "${unit}" |
			grep -E -- '^[[:space:]]*Exec(StartPre|StartPost|Stop|StopPost)[[:space:]]*=|\\$|^[[:space:]]*Environment=.*--(pin-dir|config|control-socket)' >/dev/null
}

rollback_env_supported() {
	local env_file="$1"
	[ ! -e "${env_file}" ] && [ ! -L "${env_file}" ] && return 0
	[ -f "${env_file}" ] && [ ! -L "${env_file}" ] &&
		! sed '/^[[:space:]]*[#;]/d' "${env_file}" | tr -d "\"'" |
			grep -E -- '([\\]|--(pin-dir|config|control-socket)([[:space:]=]|$))' >/dev/null
}

valid_packet_path() {
	local path="$1" topology out in out_mode in_mode extra
	[ "${path}" != "standby" ] || return 0
	read -r topology out in out_mode in_mode extra <<< "${path}"
	[[ "${path}" != *$'\n'* && -z "${extra}" &&
	   "${out}" =~ ^[[:alnum:]_.:@-]{1,15}$ && "${out}" != none &&
	   "${out_mode}" =~ ^(native|generic)$ ]] || return 1
	if [ "${topology}" = host ]; then
		[ "${in}" = none ] && [ "${in_mode}" = none ]
	else
		[[ "${topology}" = inline && "${in}" =~ ^[[:alnum:]_.:@-]{1,15}$ &&
		   "${in}" != none && "${in}" != "${out}" && "${in_mode}" =~ ^(native|generic)$ ]]
	fi
}

read_packet_path() {
	local purpose="${1:-verify}" reply field path
	local running= attached= health= topology= out= in= xdp_out= xdp_in=
	reply="$(timeout 3 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" STATUS 2>/dev/null)" || return 1
	local -a fields
	read -r -a fields <<< "${reply}"
	for field in "${fields[@]}"; do
		case "${field}" in
			running=*) running="${field#*=}" ;;
			attached=*) attached="${field#*=}" ;;
			health=*) health="${field#*=}" ;;
			topology=*) topology="${field#*=}" ;;
			out=*) out="${field#*=}" ;;
			in=*) in="${field#*=}" ;;
			xdp_out=*) xdp_out="${field#*=}" ;;
			xdp_in=*) xdp_in="${field#*=}" ;;
		esac
	done
	[ "${running}" = yes ] || return 1
	if [[ "${attached}" = no && "${health}" = standby ]]; then
		echo standby
		return
	fi
	[[ "${attached}" = yes &&
	   ("${health}" =~ ^(ready|warming)$ || ("${purpose}" = capture && "${health}" = degraded)) ]] || return 1
	path="${topology} ${out} ${in} ${xdp_out} ${xdp_in}"
	valid_packet_path "${path}" || return 1
	printf '%s\n' "${path}"
}

verify_packet_path() {
	local expected="$1" observed attempt topology out in out_mode in_mode mode tried_attach=0
	for ((attempt = 0; attempt < 20; attempt++)); do
		if observed="$(read_packet_path)"; then
			if [[ "${observed}" = "${expected}" || ("${expected}" = attached && "${observed}" != standby) ]]; then
				printf 'Effective packet path: %s\n' "${observed}"
				return
			fi
			if [[ "${observed}" = standby && "${expected}" != attached && "${tried_attach}" = 0 ]]; then
				read -r topology out in out_mode in_mode <<< "${expected}"
				mode="${out_mode}"
				local -a attach=("${out}")
				if [ "${topology}" = inline ]; then
					attach+=("${in}")
					[ "${out_mode}" = "${in_mode}" ] || mode=auto
				fi
				timeout 30 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" ATTACH "${attach[@]}" "${mode}" || return 1
				tried_attach=1
			elif [ "${observed}" != standby ]; then
				printf 'Unexpected packet path: %s (expected %s)\n' "${observed}" "${expected}" >&2
				return 1
			fi
		fi
		sleep 0.5
	done
	printf 'Could not verify packet path %s.\n' "${expected}" >&2
	return 1
}

rollback_mode_supported() {
	local mode="$1" unit="$2" env="$3"
	[ "${mode}" = observe ] || return 0
	local settings
	settings="$(sed -n '/^[[:space:]]*Environment[[:space:]]*=/p' "${unit}")"
	if [ -f "${env}" ]; then
		settings+=$'\n'"$(sed '/^[[:space:]]*[#;]/d' "${env}")"
	fi
	! grep -Eq "(^|[[:space:]=\"'])--enforce([[:space:]\"']|$)" <<< "${settings}"
}

prepare_timed_block_restore() {
	timed_block_restore="${PREFIX}/lib/lapis/restore-timed-blocks"
	if [ -x "${timed_block_restore}" ]; then
		return
	fi
	# A host may use the new deployment script before installing the helper.
	restore_build="$(mktemp -d)"
	local cleanup
	printf -v cleanup 'rm -rf -- %q' "${restore_build}"
	trap "${cleanup}" EXIT
	timed_block_restore="${restore_build}/restore-timed-blocks"
	make -C "${REPO_ROOT}" PROFILE="${PROFILE}" OUT="${restore_build}" "${timed_block_restore}"
}

check_rollback_recovery_directory() {
	local dir="${LIVE_CONFIG%/*}" owner mode
	owner="$(stat -c '%u' -- "${dir}")"
	mode="$(stat -c '%a' -- "${dir}")"
	[[ ! -L "${dir}" && "${owner}" = "${EUID}" && "${mode}" =~ ^[0-7]{3,4}$ ]] &&
		(( (8#${mode} & 022) == 0 )) || rollback_error "Unsafe rollback recovery directory at ${dir}."
}

read_rollback_recovery() {
	local record="${LIVE_CONFIG}.rollback-recovery" boot
	recovery=()
	recovery_boot_changed=0
	[[ -e "${record}" || -L "${record}" ]] || return 0
	check_rollback_recovery_directory
	[[ -f "${record}" && ! -L "${record}" && "$(stat -c '%u:%a:%h' -- "${record}")" = "${EUID}:600:1" ]] ||
		rollback_error "Unsafe rollback recovery record at ${record}."
	mapfile -t recovery < "${record}"
	[[ ("${#recovery[@]}" = 7 || "${#recovery[@]}" = 9 || "${#recovery[@]}" = 10) &&
	   "${recovery[0]}" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && -n "${recovery[1]}" &&
	   "${recovery[3]}" =~ ^[01]$ && "${recovery[4]}" =~ ^[01]$ ]] &&
		{ [[ "${recovery[2]}" = attached ]] || valid_packet_path "${recovery[2]}"; } &&
		{ [[ -z "${recovery[5]}${recovery[6]}" ]] ||
		  [[ "${recovery[5]}" =~ ^(lapis|abi15)-pre-rollback-[0-9]{8}T[0-9]{6}Z(-[0-9]+)?$ &&
		     "${recovery[6]}" =~ ^[0-9]+:[0-9]+$ ]]; } ||
		rollback_error "Invalid rollback recovery record at ${record}."
	if [ "${#recovery[@]}" -ge 9 ]; then
		[[ "${recovery[7]}" =~ ^pre-rollback-[0-9]{8}T[0-9]{6}Z(\.[0-9]+)?$ ]] &&
			{ [ -z "${recovery[8]}" ] || valid_packet_path "${recovery[8]}"; } ||
			rollback_error "Invalid recovery snapshot metadata at ${record}."
	fi
	if [ "${#recovery[@]}" = 10 ]; then
		[[ "${recovery[9]}" =~ ^[01]$ ]] ||
			rollback_error "Invalid recovery exporter state at ${record}."
	fi
	boot="$(cat /proc/sys/kernel/random/boot_id)" || rollback_error "Could not identify the current boot."
	if [ "${recovery[0]}" != "${boot}" ]; then
		# The deployment still needs recovery, but bpffs objects belong to the previous boot.
		recovery[5]= recovery[6]= recovery_boot_changed=1
	fi
}

clear_rollback_recovery() {
	rm -f -- "${LIVE_CONFIG}.rollback-recovery"
	sync -- "${LIVE_CONFIG%/*}"
}

require_no_pending_rollback() {
	local -a recovery
	local recovery_boot_changed
	read_rollback_recovery
	[ "${#recovery[@]}" = 0 ] ||
		rollback_error "An interrupted rollback exists. Retry backup ${recovery[1]##*/} before installing or upgrading."
}

save_rollback_recovery() {
	local snap="$1" original="$2" identity="$3" record="${LIVE_CONFIG}.rollback-recovery" boot tmp
	local recovery_id="${4:-}" prior_path="${5:-}"
	[[ "${snap}" != *$'\n'* ]] || rollback_error "Invalid rollback snapshot path."
	check_rollback_recovery_directory
	boot="$(cat /proc/sys/kernel/random/boot_id)" || rollback_error "Could not identify the current boot."
	tmp="$(mktemp -- "${record}.XXXXXX")"
	if ! { { printf '%s\n' "${boot}" "${snap}" "${expected_path}" \
	        "${start_daemon}" "${start_webui}" "${original}" "${identity}" &&
	        { [ -z "${recovery_id}" ] || printf '%s\n' "${recovery_id}" "${prior_path}" "${start_exporter:-0}"; }; } > "${tmp}" &&
	       sync -- "${tmp}" && mv -T -- "${tmp}" "${record}" && sync -- "${LIVE_CONFIG%/*}"; }; then
		rm -f -- "${tmp}"
		rollback_error "Could not record rollback recovery before moving pins."
	fi
}

matches_timed_block_namespace() {
	local path="$1" identity="$2"
	[[ -d "${path}/maps" && ! -L "${path}" && ! -L "${path}/maps" ]] &&
		[ "$(stat -c '%d:%i' -- "${path}")" = "${identity}" ]
}

load_expected_policy() {
	local config="$1" engine
	expected_revision="$(sed -n 's/^revision=//p' "${config}")"
	expected_tree="$(sed -n 's/^tree_id=//p' "${config}")"
	expected_mode="$(sed -n 's/^mode=//p' "${config}")"
	expected_window="$(sed -n 's/^window_ms=//p' "${config}")"
	expected_tier_mode="$(sed -n 's/^v5_mode=//p' "${config}")"
	expected_blind="$(sed -n 's/^blind_egress=//p' "${config}")"
	expected_mask="$(sed -n 's/^macro_eval_mask=//p' "${config}")"
	engine="$(sed -n 's/^macro_active_eng=//p' "${config}")"
	# The saved config stores numeric macro engine IDs (0..5). GET v5-status reports their names.
	local -a engines=(r-plus dt rf mlp hst loda)
	[[ "${expected_revision}" =~ ^[0-9]+$ && "${expected_tree}" =~ ^[0-9a-zA-Z_-]+$ &&
	   "${expected_mode}" =~ ^(observe|enforce)$ && "${expected_window}" =~ ^[1-9][0-9]{0,4}$ &&
	   "${expected_tier_mode}" =~ ^(macro-only|two-tier|shadow)$ && "${expected_blind}" =~ ^[01]$ &&
	   "${expected_mask}" =~ ^[0-9]{1,3}$ && "${engine}" =~ ^[0-5]$ ]] ||
		rollback_error "Missing or invalid saved policy fields in the live rollback snapshot."
	expected_engine="${engines[engine]}"
}

prepare_live_rollback() {
	local snap="$1"
	local installed_state current_path= recorded_path= pid arg
	local config="${snap}/var_lib/${LIVE_CONFIG##*/}"
	local artifact
	for artifact in sbin/lapis_run sbin/lapisctl lib/lapis.bpf.o systemd/lapis-webui.service share_lapis/lapis_webui.py; do
		[ -s "${snap}/${artifact}" ] && [ ! -L "${snap}/${artifact}" ] ||
			rollback_error "Incomplete live rollback snapshot: ${artifact}"
	done
	[ -f "${config}" ] && [ ! -L "${config}" ] && grep -Fxq 'version=15' "${config}" ||
		rollback_error "An ABI 15 configuration is required in the live rollback snapshot."
	load_expected_policy "${config}"
	local -a recovery
	local recovery_boot_changed
	read_rollback_recovery
	if [ "${#recovery[@]}" -gt 0 ] && [ "${recovery[1]}" != "${snap}" ]; then
		rollback_error "Retry the interrupted rollback using backup ${recovery[1]##*/}."
	fi
	pid="$(systemctl show --property=MainPID --value lapisd.service)"
	[[ "${pid}" =~ ^[0-9]+$ ]] || rollback_error "Could not identify the installed daemon."
	installed_state="$(systemctl show --all --property=DropInPaths,NeedDaemonReload lapisd.service)"
	[ "$(systemctl show --property=FragmentPath --value lapisd.service)" = "${LIVE_DAEMON_UNIT}" ] &&
		grep -Fxq 'DropInPaths=' <<< "${installed_state}" &&
		rollback_unit_supported "${snap}/systemd/lapisd.service" &&
		rollback_env_supported "${snap}/etc_lapis/lapisd.env" &&
		rollback_env_supported "${snap}/etc_lapis/${TOPOLOGY_ENV##*/}" ||
		rollback_error "Live rollback requires the installed ABI 15 paths and no lapisd unit drop-ins."
	# A retry may find the service stopped and the restored unit already written to disk.
	if [[ "${#recovery[@]}" = 0 || "${pid}" != 0 ]] || systemctl is-active --quiet lapisd.service; then
		grep -Fxq 'NeedDaemonReload=no' <<< "${installed_state}" &&
			rollback_unit_supported "${LIVE_DAEMON_UNIT}" && rollback_env_supported "${LIVE_ENV}" &&
			rollback_env_supported "${TOPOLOGY_ENV}" ||
			rollback_error "The installed daemon unit or environment is not ready for live rollback."
	fi
	local restored_env="${snap}/etc_lapis/lapisd.env"
	[ -f "${restored_env}" ] || restored_env="${LIVE_ENV}"
	rollback_env_supported "${restored_env}" || rollback_error "Unsafe startup arguments in the rollback environment."
	rollback_mode_supported "${expected_mode}" "${snap}/systemd/lapisd.service" "${restored_env}" ||
		rollback_error "The restored startup arguments would override the saved Observe mode."
	if [ -d "${LIVE_PINS}/maps" ] || [ -n "${recovery[5]:-}" ]; then
		prepare_timed_block_restore || rollback_error "Cannot prepare the timed-block restore helper."
	fi
	[ "$(stat -f -c '%T' "${LIVE_BPF_FS}")" = bpf_fs ] && [ ! -L "${LIVE_PINS%/*}" ] && [ ! -L "${LIVE_PINS}" ] ||
		rollback_error "Mount bpffs at /sys/fs/bpf and use the installed pin directory before live rollback."
	if [ -n "${recovery[5]:-}" ]; then
		local recorded_namespace="${LIVE_PINS%/*}/${recovery[5]}"
		matches_timed_block_namespace "${recorded_namespace}" "${recovery[6]}" ||
			{ [[ ! -e "${recorded_namespace}" && ! -L "${recorded_namespace}" ]] &&
			  matches_timed_block_namespace "${LIVE_PINS}" "${recovery[6]}"; } ||
			rollback_error "Original timed-block namespace is unavailable: ${recorded_namespace}."
	fi

	if systemctl is-active --quiet lapisd.service; then start_daemon=1; was_running=1; fi
	if systemctl is-enabled --quiet lapisd.service; then start_daemon=1; fi
	if systemctl is-active --quiet lapis-webui.service || systemctl is-enabled --quiet lapis-webui.service; then start_webui=1; fi
	if systemctl is-active --quiet lapis-exporter.service || systemctl is-enabled --quiet lapis-exporter.service; then start_exporter=1; fi
	if [ -e "${snap}/packet-path" ]; then
		[ -f "${snap}/packet-path" ] && [ ! -L "${snap}/packet-path" ] ||
			rollback_error "Unsafe packet path in the live rollback snapshot."
		recorded_path="$(cat "${snap}/packet-path")"
		valid_packet_path "${recorded_path}" || rollback_error "Invalid packet path in the live rollback snapshot."
	fi
	if [ "${was_running}" = 1 ]; then
		current_path="$(read_packet_path capture)" || [ "${#recovery[@]}" -gt 0 ] ||
			rollback_error "Cannot capture the active packet path for the recovery snapshot."
	fi
	expected_path="${recorded_path:-${current_path}}"
	if [ -z "${expected_path}" ]; then
		expected_path=attached
		[ "${ROLLBACK_STANDBY:-0}" != 1 ] || expected_path=standby
	fi
	if [ "${#recovery[@]}" -gt 0 ]; then
		expected_path="${recovery[2]}" start_daemon="${recovery[3]}" start_webui="${recovery[4]}"
		if [ "${#recovery[@]}" -ge 10 ]; then
			start_exporter="${recovery[9]}"
		fi
	fi
	# The active process may have been started with an older environment file.
	if [ "${pid}" != 0 ]; then
		local -a args
		mapfile -d '' -t args < "/proc/${pid}/cmdline"
		local pins= cfg= sock= i
		for ((i = 1; i < ${#args[@]} - 1; i++)); do
			arg="${args[i]}"
			case "${arg}" in
				--pin-dir) pins="${args[i+1]}" ;;
				--config) cfg="${args[i+1]}" ;;
				--control-socket) sock="${args[i+1]}" ;;
			esac
		done
		[[ "${pins}" = "${LIVE_PINS}" && "${cfg}" = "${LIVE_CONFIG}" && "${sock}" = "${LIVE_SOCKET}" ]] ||
			rollback_error "The running daemon uses a different policy store."
	fi
	local candidate_id recovery_id original="${recovery[5]:-}" identity="${recovery[6]:-}"
	candidate_id="$(next_snapshot_id pre-rollback-)"
	recovery_id="${recovery[7]:-${candidate_id}}"
	local prior_path="${recovery[8]-${current_path}}"
	if [[ "${#recovery[@]}" = 0 || "${recovery_boot_changed}" = 1 ]]; then
		[ ! -L "${LIVE_PINS}/maps" ] || rollback_error "Unsafe maps directory at ${LIVE_PINS}/maps."
		if [ -d "${LIVE_PINS}/maps" ]; then
			original="${LIVE_PINS##*/}-${candidate_id//./-}"
			identity="$(stat -c '%d:%i' -- "${LIVE_PINS}")"
		fi
	fi
	if [[ "${#recovery[@]}" != 10 || "${recovery_boot_changed}" = 1 ]]; then
		save_rollback_recovery "${snap}" "${original}" "${identity}" "${recovery_id}" "${prior_path}"
	fi

	if systemctl is-active --quiet lapis-exporter.service; then
		systemctl stop lapis-exporter.service || rollback_error "Could not stop lapis-exporter.service."
	fi
	if systemctl is-active --quiet lapis-topology.socket; then
		systemctl stop lapis-topology.socket || rollback_error "Could not stop lapis-topology.socket."
	fi
	systemctl stop 'lapis-topology@*.service' || rollback_error "Could not stop active topology requests."
	systemctl stop lapis-webui.service || rollback_error "Could not stop lapis-webui.service."
	systemctl stop lapisd.service || rollback_error "Could not stop lapisd.service."
	[ "$(systemctl show --property=MainPID --value lapisd.service)" = 0 ] &&
		[ ! -e "${LIVE_SOCKET}" ] && [ ! -L "${LIVE_SOCKET}" ] ||
		rollback_error "LAPIS is still running. No snapshot files were restored."
	if [ "${was_running}" = 1 ] && [ "$(systemctl show --property=Result --value lapisd.service)" != success ]; then
		rollback_error "LAPIS did not stop cleanly. Check its journal and attachments before restoring files."
	fi

	# Take the same configuration and namespace leases as lapis_run.
	[ ! -L "${LIVE_CONFIG}.lock" ] || rollback_error "Unsafe configuration lease path."
	(umask 077; touch "${LIVE_CONFIG}.lock")
	exec {config_fd}<>"${LIVE_CONFIG}.lock"
	flock -xn "${config_fd}" || rollback_error "The configuration store still has an owner."
	if [ -e "${LIVE_PINS}" ]; then
		[ -d "${LIVE_PINS}" ] && [ "$(stat -f -c '%T' "${LIVE_PINS}")" = bpf_fs ] ||
			rollback_error "The pin namespace is not a bpffs directory."
		exec {pin_fd}<"${LIVE_PINS}"
		flock -xn "${pin_fd}" || rollback_error "The pin namespace still has an owner."
		local links
		for links in links inline_links links_staging inline_links_staging; do
			[ ! -e "${LIVE_PINS}/${links}" ] && [ ! -L "${LIVE_PINS}/${links}" ] ||
				rollback_error "Pinned attachments remain in ${LIVE_PINS}/${links}."
		done
	fi

	# Keep the original recovery snapshot across attempts. A partly installed
	# target must never become the recovery snapshot on a retry.
	snapshot_path="${BACKUP_BASE}/${recovery_id}"
	if [ ! -d "${snapshot_path}" ]; then
		snapshot_current pre-rollback- "${prior_path}" "${recovery_id}"
	fi
	echo "Recovery snapshot: ${snapshot_path}"
	local preserved="${LIVE_PINS}-${recovery_id//./-}"
	if [[ -e "${preserved}" || -L "${preserved}" ]]; then
		preserved="${LIVE_PINS}-${candidate_id//./-}"
	fi
	if [ -n "${original}" ]; then
		preserved_pins="${LIVE_PINS%/*}/${original}"
		if [[ ! -e "${preserved_pins}" && ! -L "${preserved_pins}" && -n "${pin_fd:-}" ]] &&
		   matches_timed_block_namespace "${LIVE_PINS}" "${identity}"; then
			# The previous invocation stopped between recording and moving the original.
			preserved="${preserved_pins}"
			exec {source_fd}<&"${pin_fd}"
		else
			matches_timed_block_namespace "${preserved_pins}" "${identity}" ||
				rollback_error "Original timed-block namespace is unavailable: ${preserved_pins}."
			exec {source_fd}<"${preserved_pins}"
			flock -xn "${source_fd}" || rollback_error "The original timed-block namespace still has an owner."
		fi
	fi
	if [ -n "${pin_fd:-}" ]; then
		python3 - "${LIVE_PINS}" "${preserved}" <<'EOF'
import os
import sys

source, target = sys.argv[1:]
if os.path.lexists(target):
    raise FileExistsError(target)
os.rename(source, target)
EOF
		echo "Preserved previous pins: ${preserved}"
	fi
}

matches_restored_policy() {
	local running=" $1 " tier_status=" $2 " field
	for field in "running_revision=${expected_revision}" "running_tree_id=${expected_tree}" "mode=${expected_mode}" \
	             "window_ms=${expected_window}" pending_confirm=0 commit_preparing=0; do
		[[ "${running}" == *" ${field} "* ]] || { printf 'Expected running policy field %s.\n' "${field}" >&2; return 1; }
	done
	for field in "v5_mode=${expected_tier_mode}" "macro_engine=${expected_engine}" "macro_eval_mask=${expected_mask}" \
	             "blind_egress=${expected_blind}"; do
		[[ "${tier_status}" == *" ${field} "* ]] || { printf 'Expected running policy field %s.\n' "${field}" >&2; return 1; }
	done
}

verify_restored_policy() {
	local snap="${1:-}"
	local attempt reply tier_status
	if [ -n "${snap}" ]; then
		verify_acl_checksum "${snap}" "${DESTDIR:-}" "${LIVE_CONFIG##*/}"
	fi
	for ((attempt = 0; attempt < 20; attempt++)); do
		if reply="$(timeout 2 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" GET running 2>/dev/null)" &&
		   tier_status="$(timeout 2 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" GET v5-status 2>/dev/null)"; then
			if matches_restored_policy "${reply}" "${tier_status}"; then
				echo "${reply}"
				if [ -n "${preserved_pins:-}" ] &&
				   ! "${timed_block_restore}" "${preserved_pins}" "${LIVE_PINS}"; then
					systemctl stop lapisd.service
					rollback_error "Could not restore timed blocks. The previous namespace was preserved."
				fi
				if verify_packet_path "${expected_path}"; then
					reply="$(timeout 2 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" GET running 2>/dev/null)" || break
					tier_status="$(timeout 2 "${PREFIX}/sbin/lapisctl" --socket "${LIVE_SOCKET}" GET v5-status 2>/dev/null)" || break
					if matches_restored_policy "${reply}" "${tier_status}"; then
						return
					fi
				fi
			fi
			break
		fi
		sleep 0.5
	done
	systemctl stop lapisd.service
	rollback_error "Could not verify the restored policy and effective packet path. See the recovery snapshot printed above."
}

do_rollback() {
	local id="${BACKUP_ID:-}"
	local snap=""
	if [ -n "${id}" ]; then
		[[ "${id}" =~ ^(pre-rollback-)?[0-9]{8}T[0-9]{6}Z(\.[0-9]+)?$ ]] ||
			rollback_error "Invalid backup ID."
		snap="${BACKUP_BASE}/${id}"
	elif [ -L "${BACKUP_BASE}/latest" ] || [ -d "${BACKUP_BASE}/latest" ]; then
		snap="${BACKUP_BASE}/latest"
	else
		rollback_error "No backup snapshot found under ${BACKUP_BASE}."
	fi
	local base_dir
	base_dir="$(realpath -e -- "${BACKUP_BASE}")" || rollback_error "No backup directory at ${BACKUP_BASE}."
	snap="$(realpath -e -- "${snap}")" || rollback_error "No backup snapshot found under ${BACKUP_BASE}."
	[[ -d "${snap}" && "${snap%/*}" = "${base_dir}" ]] ||
		rollback_error "The backup snapshot must be inside ${BACKUP_BASE}."
	verify_snapshot_checksums "${snap}"
	local start_daemon=0 start_webui=0 start_exporter=0 was_running=0 config_fd pin_fd source_fd expected_revision expected_tree expected_mode expected_path snapshot_path
	local expected_window expected_tier_mode expected_engine expected_mask expected_blind
	local preserved_pins= timed_block_restore= restore_build=
	if systemd_live; then
		prepare_live_rollback "${snap}"
	elif [ -z "${DESTDIR}" ]; then
		rollback_error "Live rollback requires the installed systemd services. Use DESTDIR for staging."
	fi
	echo "Restoring snapshot from ${snap}..."
	[ -f "${snap}/sbin/lapis_run" ] && install -m 0755 "${snap}/sbin/lapis_run" "${DESTDIR}${PREFIX}/sbin/lapis_run"
	[ -f "${snap}/sbin/lapisctl" ] && install -m 0755 "${snap}/sbin/lapisctl" "${DESTDIR}${PREFIX}/sbin/lapisctl"
	[ -f "${snap}/lib/lapis.bpf.o" ] && install -m 0644 "${snap}/lib/lapis.bpf.o" "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o"
	[ -f "${snap}/lib/restore-timed-blocks" ] && install -m 0755 "${snap}/lib/restore-timed-blocks" "${DESTDIR}${PREFIX}/lib/lapis/restore-timed-blocks"
	if [ -d "${snap}/share_lapis" ]; then
		rm -rf -- "${DESTDIR}${PREFIX}/share/lapis"
		install -d -m 0755 "${DESTDIR}${PREFIX}/share/lapis"
		cp -a "${snap}/share_lapis/." "${DESTDIR}${PREFIX}/share/lapis/"
	fi
	[ -f "${snap}/systemd/lapisd.service" ] && install -m 0644 "${snap}/systemd/lapisd.service" "${DESTDIR}/etc/systemd/system/lapisd.service"
	[ -f "${snap}/systemd/lapis-webui.service" ] && install -m 0644 "${snap}/systemd/lapis-webui.service" "${DESTDIR}/etc/systemd/system/lapis-webui.service"
	[ -f "${snap}/systemd/lapis-exporter.service" ] && install -m 0644 "${snap}/systemd/lapis-exporter.service" "${DESTDIR}/etc/systemd/system/lapis-exporter.service"
	[ -f "${snap}/systemd/lapis.conf" ] && install -m 0644 "${snap}/systemd/lapis.conf" "${DESTDIR}/etc/sysusers.d/lapis.conf"
	[ -f "${snap}/systemd/lapis" ] && install -m 0644 "${snap}/systemd/lapis" "${DESTDIR}/etc/logrotate.d/lapis"
	[ -f "${snap}/etc_lapis/lapisd.env" ] && install -m 0640 "${snap}/etc_lapis/lapisd.env" "${DESTDIR}/etc/lapis/lapisd.env"
	if [ -f "${snap}/etc_lapis/${TOPOLOGY_ENV##*/}" ]; then
		install -m 0600 "${snap}/etc_lapis/${TOPOLOGY_ENV##*/}" "${DESTDIR}${TOPOLOGY_ENV}"
	else
		rm -f -- "${DESTDIR}${TOPOLOGY_ENV}"
	fi
	local topology_unit
	for topology_unit in lapis-topology.socket lapis-topology@.service; do
		if [ -f "${snap}/systemd/${topology_unit}" ]; then
			install -m 0644 "${snap}/systemd/${topology_unit}" "${DESTDIR}/etc/systemd/system/"
		else
			rm -f -- "${DESTDIR}/etc/systemd/system/${topology_unit}"
		fi
	done

	# Restore persisted configuration, ACL policy, staging records & revision history, removing post-snapshot files.
	local name f base
	for name in "${CONFIG_NAMES[@]}"; do
		if [ -f "${snap}/var_lib/${name}" ]; then
			install -m 0600 "${snap}/var_lib/${name}" "${DESTDIR}/var/lib/lapis/${name}"
		else
			rm -f -- "${DESTDIR}/var/lib/lapis/${name}"
		fi
		if [ -f "${snap}/var_lib/${name}.acl.json" ]; then
			install -m 0600 "${snap}/var_lib/${name}.acl.json" "${DESTDIR}/var/lib/lapis/${name}.acl.json"
		else
			rm -f -- "${DESTDIR}/var/lib/lapis/${name}.acl.json"
		fi
		verify_acl_checksum "${snap}" "${DESTDIR}" "${name}"
		rm -rf -- "${DESTDIR}/var/lib/lapis/${name}.history"
		if [ -d "${snap}/var_lib/${name}.history" ]; then
			cp -a "${snap}/var_lib/${name}.history" "${DESTDIR}/var/lib/lapis/${name}.history"
		fi
		for f in "${DESTDIR}/var/lib/lapis/${name}".staging-*.conf \
		         "${DESTDIR}/var/lib/lapis/${name}".staging-*.ml \
		         "${DESTDIR}/var/lib/lapis/${name}".staging-*.acl.json; do
			if [ -e "${f}" ] || [ -L "${f}" ]; then rm -f -- "${f}"; fi
		done
		for f in "${snap}/var_lib/${name}".staging-*.conf \
		         "${snap}/var_lib/${name}".staging-*.ml \
		         "${snap}/var_lib/${name}".staging-*.acl.json; do
			if [ -f "${f}" ]; then
				base="$(basename "${f}")"
				install -m 0600 "${f}" "${DESTDIR}/var/lib/lapis/${base}"
			fi
		done
	done

	run_systemctl daemon-reload
	if systemd_live; then
		# An explicit systemctl stop removes RuntimeDirectory until the next start.
		verify_perms rollback-legacy
		[ -z "${pin_fd:-}" ] || exec {pin_fd}<&-
		exec {config_fd}>&-
		if [ "${start_daemon}" = 1 ]; then
			if ! systemctl start lapisd.service; then
				systemctl stop lapisd.service
				rollback_error "Could not start the restored daemon. Retry the rollback after checking the service journal."
			fi
			verify_restored_policy "${snap}"
			if [ "$(stat -c '%a' -- "${LIVE_SOCKET%/*}" 2>/dev/null)" != 755 ]; then
				systemctl stop lapisd.service
				rollback_error "The restored daemon runtime directory is missing or has incorrect permissions."
			fi
		fi
		clear_rollback_recovery
		[ -z "${source_fd:-}" ] || exec {source_fd}<&-
		if [ -f "${DESTDIR}/etc/systemd/system/lapis-topology.socket" ] &&
		   { [ "${start_webui}" = 1 ] || systemctl is-enabled --quiet lapis-topology.socket; }; then
			systemctl start lapis-topology.socket
		fi
		if [ "${start_webui}" = 1 ]; then
			systemctl start lapis-webui.service
		fi
		if [ "${start_exporter}" = 1 ]; then
			systemctl start lapis-exporter.service
		fi
	else
		verify_perms
	fi
}

main() {
	local cmd="${1:-}"
	if [ -z "${DESTDIR}" ] && [[ "${cmd}" =~ ^(install|upgrade|rollback)$ ]]; then
		acquire_deploy_lock
	fi
	case "${cmd}" in
		install) do_install ;;
		upgrade) do_upgrade ;;
		rollback) do_rollback ;;
		verify-perms) verify_perms ;;
		*) usage; exit 2 ;;
	esac
}

if [[ "${BASH_SOURCE[0]}" = "$0" ]]; then
	main "$@"
fi
