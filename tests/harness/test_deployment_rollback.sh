#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
export DESTDIR="${test_dir}/installed"
export BACKUP_BASE="${DESTDIR}/var/lib/lapis/backups"
source "${root}/deploy/lapis_deploy.sh"

LIVE_CONFIG="${DESTDIR}/var/lib/lapis/config"
LIVE_SOCKET="${DESTDIR}/run/lapis/lapisd.sock"
LIVE_BPF_FS="${DESTDIR}/bpffs"
LIVE_PINS="${LIVE_BPF_FS}/lapis"
LIVE_DAEMON_UNIT="${DESTDIR}/etc/systemd/system/lapisd.service"
LIVE_ENV="${DESTDIR}/etc/lapis/lapisd.env"

install -d -m 0750 "${DESTDIR}/etc/lapis" "${DESTDIR}/var/lib/lapis"
install -d -m 0755 "${LIVE_PINS}" "${DESTDIR}/run/lapis" "${DESTDIR}/var/log/lapis" "${DESTDIR}/etc/systemd/system" \
	"${DESTDIR}/etc/sysusers.d" "${DESTDIR}/etc/logrotate.d" \
	"${DESTDIR}${PREFIX}/sbin" "${DESTDIR}${PREFIX}/lib/lapis" "${DESTDIR}${PREFIX}/share/lapis/lapis_ui"
chmod 0751 "${DESTDIR}/var/log/lapis"
cp "${root}/deploy/systemd/lapisd.service" "${LIVE_DAEMON_UNIT}"
chmod 0644 "${LIVE_DAEMON_UNIT}"
install -m 0640 "${root}/deploy/systemd/lapisd.env.example" "${LIVE_ENV}"
install -m 0640 "${LIVE_ENV}" "${LIVE_ENV}.example"
for file in etc/systemd/system/lapis-webui.service etc/systemd/system/lapis-exporter.service \
	etc/systemd/system/lapis-topology.socket etc/systemd/system/lapis-topology@.service \
	etc/sysusers.d/lapis.conf etc/logrotate.d/lapis; do
	install -m 0644 /dev/null "${DESTDIR}/${file}"
	printf '%s\n' fixture > "${DESTDIR}/${file}"
done
for file in sbin/lapis_run sbin/lapisctl lib/lapis/restore-timed-blocks share/lapis/lapis_webui.py share/lapis/lapis_exporter.py; do
	install -m 0755 /dev/null "${DESTDIR}${PREFIX}/${file}"
	printf '%s\n' fixture > "${DESTDIR}${PREFIX}/${file}"
done
install -m 0644 /dev/null "${DESTDIR}${PREFIX}/share/lapis/lapis_ui/startup_topology.py"
printf '%s\n' fixture > "${DESTDIR}${PREFIX}/share/lapis/lapis_ui/startup_topology.py"
install -m 0644 /dev/null "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o"
printf 'fixture\n' > "${DESTDIR}${PREFIX}/lib/lapis/lapis.bpf.o"
python3 - "${LIVE_CONFIG}" <<'PY'
import pathlib, sys, zlib
body = (
    b"storage_format=2\n"
    b"version=1\nmode=observe\nrevision=7\ntree_id=tree7\n"
    b"window_ms=1000\nv5_mode=two-tier\nblind_egress=0\n"
    b"macro_eval_mask=16\nmacro_active_eng=4\n"
)
crc = f"{zlib.crc32(body) & 0xffffffff:08x}".encode("ascii")
pathlib.Path(sys.argv[1]).write_bytes(body + b"record_crc32=" + crc + b"\n")
PY
chmod 0600 "${LIVE_CONFIG}"
printf 'saved generation\n' > "${LIVE_CONFIG}.staging-7.conf"
packet_path='inline ens18 ens20 native generic'
snapshot_current "" "${packet_path}"
snap="${snapshot_path}"
printf 'version=1\nmode=observe\nrevision=8\ntree_id=tree8\n' > "${LIVE_CONFIG}"
printf 'newer generation\n' > "${LIVE_CONFIG}.staging-8.conf"
touch "${LIVE_PINS}/cfg_bundles"

systemctl() {
	case "$*" in
		'show --all --property=DropInPaths,NeedDaemonReload lapisd.service')
			printf 'DropInPaths=%s\nNeedDaemonReload=no\n' "${drop_ins:-}" ;;
		'show --property=FragmentPath --value lapisd.service') printf '%s\n' "${LIVE_DAEMON_UNIT}" ;;
		'show --property=MainPID --value lapisd.service') printf '0\n' ;;
		'is-enabled --quiet '*) return 0 ;;
		'is-active --quiet '*) return 1 ;;
		'stop '*) printf '%s\n' "$*" >> "${test_dir}/systemctl.log" ;;
		*) printf 'Unexpected systemctl call %s\n' "$*" >&2; return 2 ;;
	esac
}

stat() {
	if [ "$1" = -f ]; then
		printf 'bpf_fs\n'
	else
		command stat "$@"
	fi
}

prepare() {
	local start_daemon=0 start_webui=0 was_running=0 config_fd pin_fd expected_revision expected_tree expected_mode expected_path
	prepare_live_rollback "${snap}"
	[ "${start_daemon}" = 1 ] && [ "${start_webui}" = 1 ]
	[ "${expected_revision}" = 7 ] && [ "${expected_tree}" = tree7 ]
	[ "${expected_path}" = "${packet_path}" ] && [ "${expected_mode}" = observe ]
	exec {pin_fd}<&-
	exec {config_fd}>&-
}

# Reject an overridden unit before stopping either service.
if (drop_ins=/fixture/override.conf; prepare) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'no lapisd unit drop-ins' "${test_dir}/rejected.log"
[ ! -f "${test_dir}/systemctl.log" ]

# Leave pinned attachments and configuration in place on failure.
mkdir "${LIVE_PINS}/inline_links"
if (prepare) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Pinned attachments remain' "${test_dir}/rejected.log"
grep -Fxq 'revision=8' "${LIVE_CONFIG}"
rmdir "${LIVE_PINS}/inline_links"

# Respect a live daemon's existing namespace lease.
exec {held_fd}<"${LIVE_PINS}"
flock -xn "${held_fd}"
if (prepare) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'pin namespace still has an owner' "${test_dir}/rejected.log"
exec {held_fd}<&-
[ -f "${LIVE_PINS}/cfg_bundles" ]

# The accepted path preserves previous pins and files and keeps the latest upgrade snapshot.
date() { printf '20261204T120001Z\n'; }
prepare
unset -f date
grep -Fxq 'stop lapis-webui.service' "${test_dir}/systemctl.log"
grep -Fxq 'stop lapisd.service' "${test_dir}/systemctl.log"
[ ! -e "${LIVE_PINS}" ]
[ -f "${LIVE_PINS}-${snapshot_path##*/}/cfg_bundles" ]
grep -Fxq 'revision=8' "${snapshot_path}/var_lib/config"
[ "$(realpath "${BACKUP_BASE}/latest")" = "${snap}" ]

# DESTDIR restores files, clears later staging records, and keeps the staged root isolated.
do_rollback
grep -Fxq 'revision=7' "${LIVE_CONFIG}"
[ -f "${LIVE_CONFIG}.staging-7.conf" ] && [ ! -e "${LIVE_CONFIG}.staging-8.conf" ]
clear_rollback_recovery

load_expected_policy "${LIVE_CONFIG}"

timeout() {
	case "$*" in
		*" GET running") printf 'OK running_revision=7 running_tree_id=%s mode=%s window_ms=%s pending_confirm=0 commit_preparing=0\n' \
			"${running_tree:-tree7}" "${running_mode:-observe}" "${running_window:-1000}" ;;
		*" GET v5-status") printf 'OK v5_mode=%s macro_engine=%s macro_eval_mask=%s blind_egress=%s\n' \
			"${running_v5:-two-tier}" "${running_engine:-hst}" "${running_mask:-16}" "${running_blind:-0}" ;;
		*" STATUS") cat "${test_dir}/path.status" ;;
		*" ATTACH ens18 ens20 auto")
			[ "${attach_succeeds:-0}" = 1 ] || return 1
			printf '%s\n' 'OK running=yes attached=yes health=warming topology=inline out=ens18 in=ens20 xdp_out=native xdp_in=generic' > "${test_dir}/path.status"
			;;
		*) return 1 ;;
	esac
}

printf '%s\n' 'OK running=yes attached=yes health=degraded topology=inline out=ens18 in=ens20 xdp_out=native xdp_in=generic' > "${test_dir}/path.status"
[ "$(read_packet_path capture)" = "${packet_path}" ]
if read_packet_path >/dev/null; then exit 1; fi

# Starting in standby is insufficient. A recorded inline path is reattached and verified.
printf '%s\n' 'OK running=yes attached=no health=standby' > "${test_dir}/path.status"
sleep() { :; }
if (expected_revision=7 expected_tree=tree7 expected_mode=observe expected_path=attached verify_restored_policy) \
	> "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Could not verify the restored policy and effective packet path' "${test_dir}/rejected.log"

attach_succeeds=1 expected_revision=7 expected_tree=tree7 expected_mode=observe expected_path="${packet_path}" verify_restored_policy >/dev/null
[ "$(read_packet_path)" = "${packet_path}" ]
if (expected_revision=7 expected_tree=tree7 expected_mode=observe expected_path=standby verify_restored_policy) \
	> "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Unexpected packet path' "${test_dir}/rejected.log"

if (running_tree=wrong expected_revision=7 expected_tree=tree7 expected_mode=observe expected_path="${packet_path}" verify_restored_policy) \
	> "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Expected running policy field running_tree_id=tree7' "${test_dir}/rejected.log"
if (running_mode=enforce expected_revision=7 expected_tree=tree7 expected_mode=observe \
	expected_path="${packet_path}" verify_restored_policy) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Expected running policy field mode=observe' "${test_dir}/rejected.log"

for mismatch in 'running_window=2000 window_ms=1000' 'running_v5=shadow v5_mode=two-tier' \
	'running_engine=loda macro_engine=hst' 'running_mask=32 macro_eval_mask=16' 'running_blind=1 blind_egress=0'; do
	read -r setting field <<< "${mismatch}"
	if (export "${setting}"; expected_path="${packet_path}" verify_restored_policy) \
		> "${test_dir}/rejected.log" 2>&1; then exit 1; fi
	grep -Fq "Expected running policy field ${field}" "${test_dir}/rejected.log"
done

printf 'LAPIS_EXTRA_ARGS="--enforce"\n' > "${test_dir}/override.env"
if rollback_mode_supported observe "${LIVE_DAEMON_UNIT}" "${test_dir}/override.env"; then exit 1; fi
rollback_mode_supported enforce "${LIVE_DAEMON_UNIT}" "${test_dir}/override.env"

# Verify that block import happens before the first reattach and failures abort recovery.
printf '%s\n' 'OK running=yes attached=no health=standby' > "${test_dir}/path.status"
restore_fixture() {
	grep -q 'attached=no' "${test_dir}/path.status"
	[ "$1" = /old ] && [ "$2" = "${LIVE_PINS}" ]
	touch "${test_dir}/blocks-restored"
}
attach_succeeds=1 expected_revision=7 expected_tree=tree7 expected_mode=observe expected_path="${packet_path}" \
	preserved_pins=/old timed_block_restore=restore_fixture verify_restored_policy >/dev/null
[ -e "${test_dir}/blocks-restored" ]

# An interruption before rename and a partial import both retain the same source on retry.
mkdir -p "${LIVE_PINS}/maps"
touch "${LIVE_PINS}/maps/block-a" "${LIVE_PINS}/maps/block-b"
original="${LIVE_PINS}-pre-rollback-20261204T120000Z"
start_daemon=1 start_webui=1 expected_path="${packet_path}" \
	save_rollback_recovery "${snap}" "${original##*/}" "$(stat -c '%d:%i' -- "${LIVE_PINS}")"
if (require_no_pending_rollback) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'An interrupted rollback exists' "${test_dir}/rejected.log"

prepare_timed_block_restore() { timed_block_restore=import_blocks; }
import_blocks() {
	[ "$1" = "${original}" ] && [ "$2" = "${LIVE_PINS}" ] || return 1
	cp -- "$1/maps/block-a" "$2/maps/" || return 1
	[ "${partial_import:-0}" = 0 ] || return 1
	cp -- "$1/maps/block-b" "$2/maps/"
}
restore_attempt() {
	local start_daemon=0 start_webui=0 was_running=0 config_fd pin_fd source_fd
	local expected_path preserved_pins= timed_block_restore=
	prepare_live_rollback "${snap}"
	[ "${preserved_pins}" = "${original}" ] && [ "${start_daemon}" = 1 ] && [ "${start_webui}" = 1 ] || exit 1
	exec {pin_fd}<&-
	exec {config_fd}>&-
	mkdir -p "${LIVE_PINS}/maps"
	printf '%s\n' 'OK running=yes attached=no health=standby' > "${test_dir}/path.status"
	attach_succeeds=1 verify_restored_policy
}
if (partial_import=1; restore_attempt) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Could not restore timed blocks' "${test_dir}/rejected.log"
[ -f "${LIVE_PINS}/maps/block-a" ] && [ ! -e "${LIVE_PINS}/maps/block-b" ]
[ -f "${original}/maps/block-a" ] && [ -f "${original}/maps/block-b" ]
mv -- "${original}" "${original}.saved"
calls_before=$(wc -l < "${test_dir}/systemctl.log")
if (restore_attempt) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Original timed-block namespace is unavailable' "${test_dir}/rejected.log"
[ "$(wc -l < "${test_dir}/systemctl.log")" = "${calls_before}" ]
mv -- "${original}.saved" "${original}"
(restore_attempt) > /dev/null
[ -f "${LIVE_PINS}/maps/block-a" ] && [ -f "${LIVE_PINS}/maps/block-b" ]
clear_rollback_recovery
require_no_pending_rollback

# Capturing an active path must succeed before snapshotting or installing an upgrade.
if (
	systemd_live() { return 0; }
	systemctl() { [ "$*" = "is-active --quiet lapisd.service" ]; }
	read_packet_path() { return 1; }
	snapshot_current() { touch "${test_dir}/upgrade-proceeded"; }
	do_upgrade
) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Cannot capture the active packet path' "${test_dir}/rejected.log"
[ ! -e "${test_dir}/upgrade-proceeded" ]

# Failed copies keep the last published backup and hide incomplete snapshots.
backup_count=$(find "${BACKUP_BASE}" -mindepth 1 -maxdepth 1 -type d | wc -l)
if (cp() { return 1; }; snapshot_current "" "${packet_path}") > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Could not publish the complete snapshot' "${test_dir}/rejected.log"
[ "$(realpath "${BACKUP_BASE}/latest")" = "${snap}" ]
[ "$(find "${BACKUP_BASE}" -mindepth 1 -maxdepth 1 -type d | wc -l)" = "${backup_count}" ]

# Exercise the full rollback with systemd's stop/start and reload boundaries.
(
	systemd_live() { return 0; }
	systemctl() {
		case "$*" in
			'show --all --property=DropInPaths,NeedDaemonReload lapisd.service')
				local dirty=no
				[ ! -e "${test_dir}/unit-dirty" ] || dirty=yes
				printf 'DropInPaths=\nNeedDaemonReload=%s\n' "${dirty}" ;;
			'show --property=FragmentPath --value lapisd.service') printf '%s\n' "${LIVE_DAEMON_UNIT}" ;;
			'show --property=MainPID --value lapisd.service') printf '0\n' ;;
			'is-enabled --quiet '*) [ ! -e "${test_dir}/unit-stopped" ] ;;
			'is-active --quiet '*) return 1 ;;
			'stop lapis-topology@*.service') : ;;
			'stop lapis-webui.service') : ;;
			'stop lapisd.service')
				rm -rf -- "${LIVE_SOCKET%/*}"
				touch "${test_dir}/unit-stopped"
				[ "${interrupt_at:-}" != stop ] || exit 37 ;;
			'daemon-reload')
				touch "${test_dir}/unit-dirty"
				[ "${interrupt_at:-}" != reload ] || exit 38
				rm -- "${test_dir}/unit-dirty" ;;
			'set-environment LAPIS_ROLLBACK_ALLOW_START=1') touch "${test_dir}/allow-start-set" ;;
			'unset-environment LAPIS_ROLLBACK_ALLOW_START') rm -f -- "${test_dir}/allow-start-set" ;;
			'start lapisd.service')
				[ -f "${test_dir}/allow-start-set" ] || { printf 'Missing LAPIS_ROLLBACK_ALLOW_START before start\n' >&2; return 1; }
				install -d -m 0755 "${LIVE_SOCKET%/*}" "${LIVE_PINS}/maps"
				printf '%s\n' 'OK running=yes attached=no health=standby' > "${test_dir}/path.status" ;;
			'start lapis-topology.socket') touch "${test_dir}/topology-started" ;;
			'start lapis-webui.service') touch "${test_dir}/webui-started" ;;
			'start lapis-exporter.service') touch "${test_dir}/exporter-started" ;;
			*) printf 'Unexpected systemctl call %s\n' "$*" >&2; return 2 ;;
		esac
	}
	import_blocks() { cp -- "$1/maps/block-a" "$1/maps/block-b" "$2/maps/"; }
	printf 'config before recovery\n' > "${LIVE_CONFIG}"
	if (interrupt_at=stop; do_rollback) > "${test_dir}/interrupted.log" 2>&1; then exit 1; else [ "$?" = 37 ]; fi
	[ ! -d "${LIVE_SOCKET%/*}" ] && [ -f "${LIVE_CONFIG}.rollback-recovery" ] || exit 1
	mapfile -t recorded < "${LIVE_CONFIG}.rollback-recovery"
	[ "${recorded[3]}" = 1 ] && [ "${recorded[4]}" = 1 ] && [ "${recorded[9]}" = 1 ] || exit 1
	recovery_path="${BACKUP_BASE}/${recorded[7]}"
	[ ! -e "${recovery_path}" ] || exit 1
	if (interrupt_at=reload; do_rollback) > "${test_dir}/interrupted.log" 2>&1; then exit 1; else [ "$?" = 38 ]; fi
	[ -f "${test_dir}/unit-dirty" ] && [ ! -d "${LIVE_SOCKET%/*}" ] || exit 1
	grep -Fxq 'config before recovery' "${recovery_path}/var_lib/config"
	grep -Fxq 'revision=7' "${LIVE_CONFIG}"
	attach_succeeds=1 do_rollback
	[ ! -f "${LIVE_CONFIG}.rollback-recovery" ] && [ -f "${test_dir}/webui-started" ] && [ -f "${test_dir}/exporter-started" ] || exit 1
	[ -f "${LIVE_PINS}/maps/block-a" ] && [ -f "${LIVE_PINS}/maps/block-b" ] || exit 1
	grep -Fxq 'config before recovery' "${recovery_path}/var_lib/config"
)

# Reboot invalidates the pin identity, while the interrupted deployment remains pending.
start_daemon=1 start_webui=1 expected_path="${packet_path}" \
	save_rollback_recovery "${snap}" "lapis-pre-rollback-20261204T120000Z" 1:2 pre-rollback-20261204T120000Z "${packet_path}"
sed -i '1s/.*/00000000-0000-0000-0000-000000000000/' "${LIVE_CONFIG}.rollback-recovery"
read_rollback_recovery
[ "${recovery_boot_changed}" = 1 ] && [ -z "${recovery[5]}${recovery[6]}" ] && [ "${recovery[1]}" = "${snap}" ]
if (require_no_pending_rollback) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'An interrupted rollback exists' "${test_dir}/rejected.log"
clear_rollback_recovery

# B25: Post-restore checksum verification must cover content-addressed .acl.<sha>.json blobs.
acl_payload='{"version":1,"acls":[]}'
acl_sha="$(printf '%s' "${acl_payload}" | sha256sum | awk '{print $1}')"
acl_tag="${acl_sha:0:16}"
printf '%s' "${acl_payload}" > "${snap}/var_lib/config.acl.${acl_tag}.json"
printf '%s' "${acl_payload}" > "${DESTDIR}/var/lib/lapis/config.acl.${acl_tag}.json"
verify_acl_checksum "${snap}" "${DESTDIR}" config
printf '{"version":1,"acls":[1]}' > "${DESTDIR}/var/lib/lapis/config.acl.${acl_tag}.json"
if (verify_acl_checksum "${snap}" "${DESTDIR}" config) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'ACL digest checksum mismatch' "${test_dir}/rejected.log"
printf '%s' "${acl_payload}" > "${DESTDIR}/var/lib/lapis/config.acl.${acl_tag}.json"
printf '%s' "${acl_payload}" > "${DESTDIR}/var/lib/lapis/config.acl.deadbeefdeadbeef.json"
if (verify_acl_checksum "${snap}" "${DESTDIR}" config) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
grep -q 'Stale ACL digest file remained' "${test_dir}/rejected.log"
rm -f -- "${snap}/var_lib/config.acl.${acl_tag}.json" \
	"${DESTDIR}/var/lib/lapis/config.acl.${acl_tag}.json" \
	"${DESTDIR}/var/lib/lapis/config.acl.deadbeefdeadbeef.json"

# B25: Failed daemon start during rollback must still unset LAPIS_ROLLBACK_ALLOW_START via trap.
(
	systemd_live() { return 0; }
	systemctl() {
		case "$*" in
			'show --all --property=DropInPaths,NeedDaemonReload lapisd.service')
				printf 'DropInPaths=\nNeedDaemonReload=no\n' ;;
			'show --property=FragmentPath --value lapisd.service') printf '%s\n' "${LIVE_DAEMON_UNIT}" ;;
			'show --property=MainPID --value lapisd.service') printf '0\n' ;;
			'is-enabled --quiet '*) return 0 ;;
			'is-active --quiet '*) return 1 ;;
			'stop '*) : ;;
			'daemon-reload') : ;;
			'set-environment LAPIS_ROLLBACK_ALLOW_START=1') touch "${test_dir}/allow-start-trap" ;;
			'unset-environment LAPIS_ROLLBACK_ALLOW_START') rm -f -- "${test_dir}/allow-start-trap" ;;
			'start lapisd.service') return 1 ;;
			*) printf 'Unexpected systemctl call %s\n' "$*" >&2; return 2 ;;
		esac
	}
	if (do_rollback) > "${test_dir}/rejected.log" 2>&1; then exit 1; fi
	[ ! -e "${test_dir}/allow-start-trap" ] || exit 1
)
clear_rollback_recovery

printf 'Deployment rollback regression checks passed.\n'
