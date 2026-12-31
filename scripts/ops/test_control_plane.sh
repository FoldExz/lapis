#!/usr/bin/env bash



set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

DEFAULT_SOCKET=/run/lapis/lapisd.sock
SOCKET="${1:-$DEFAULT_SOCKET}"
# Pass the daemon's --config path as the second argument for custom launches.
CONFIG="${2:-}"
if [[ -z "$CONFIG" && "$SOCKET" == "$DEFAULT_SOCKET" ]]; then
	CONFIG=/run/lapis/lapisd.conf
fi
# Each lapisctl invocation uses a new session.
PERSIST_ID="control-plane-test-$$"
fail=0

if [ "$(id -u)" -ne 0 ]; then
	if ! sudo -v; then
		printf 'ERROR: sudo authentication failed.\n'
		exit 2
	fi
	SUDO="sudo -n"
	CTL=(sudo -n ./build/lapisctl --socket "$SOCKET")
else
	SUDO=""
	CTL=(./build/lapisctl --socket "$SOCKET")
fi

if ! $SUDO test -S "$SOCKET"; then
	printf 'ERROR: control socket not found: %s\n' "$SOCKET"
	printf 'Start lapis_run first in another terminal.\n'
	exit 2
fi

run_ok() {
	name="$1"
	shift
	printf "\n== %s ==\n" "$name"
	output="$("$@" 2>&1)"
	rc=$?
	printf "%s\n" "$output"
	if [ "$rc" -ne 0 ] || [[ "$output" == ERR* ]]; then
		fail=1
	fi
}

run_rejected() {
	name="$1"
	shift
	printf "\n== %s ==\n" "$name"
	output="$("$@" 2>&1)"
	rc=$?
	printf "%s\n" "$output"
	if [ "$rc" -eq 0 ] && [[ "$output" != ERR* ]]; then
		fail=1
	fi
}

# A queued COMMIT is accepted before activation; CONFIRM is accepted before
# durable save. Wait for each phase rather than racing subsequent mutations.
wait_control_state() {
	local expected="$1" observed attempts=0
	while [ "$attempts" -lt 120 ]; do
		observed=$("${CTL[@]}" GET running) || return 1
		if [[ " $observed " == *" $expected "* ]]; then
			return 0
		fi
		if [[ "$observed" == *"commit_preparation=failed"* || "$observed" == *"commit_preparation=timeout"* ]]; then
			printf '%s\n' "$observed"
			return 1
		fi
		sleep 0.25
		attempts=$((attempts + 1))
	done
	printf 'Timed out waiting for %s\n' "$expected"
	return 1
}

run_ok "status" "${CTL[@]}" STATUS
run_ok "list interfaces (text)" "${CTL[@]}" GET interfaces
run_ok "list interfaces (json)" "${CTL[@]}" GET interfaces json
run_rejected "refuse attach loopback" "${CTL[@]}" ATTACH lo "${LAPIS_TEST_IF:-enp2s0}"
run_ok "read candidate config" "${CTL[@]}" GET config
run_ok "read running config" "${CTL[@]}" GET running-config
run_ok "read running services" "${CTL[@]}" GET services
run_ok "read operational mode" "${CTL[@]}" GET mode
run_ok "read blocked list" "${CTL[@]}" GET blocked

run_ok "set observe" "${CTL[@]}" SET mode observe
run_ok "validate observe" "${CTL[@]}" VALIDATE
run_ok "set enforce" "${CTL[@]}" SET mode enforce
run_ok "validate enforce" "${CTL[@]}" VALIDATE
run_rejected "invalid mode" "${CTL[@]}" SET mode invalid

run_ok "window minimum" "${CTL[@]}" SET window-ms 100
run_ok "validate minimum" "${CTL[@]}" VALIDATE
run_ok "window maximum" "${CTL[@]}" SET window-ms 60000
run_ok "validate maximum" "${CTL[@]}" VALIDATE
run_rejected "window below minimum" "${CTL[@]}" SET window-ms 99

run_ok "restore window" "${CTL[@]}" SET window-ms 1000

run_ok "set challenge flag" "${CTL[@]}" SET flag challenge 1
run_ok "set UDP default-drop flag" "${CTL[@]}" SET flag udp-defdrop 1
run_ok "set unsupported-drop flag" "${CTL[@]}" SET flag drop-unsup 1
run_ok "set TCP floor" "${CTL[@]}" SET floor tcp 500
run_ok "set TCP reserve" "${CTL[@]}" SET reserve tcp 5000
run_ok "set TCP l1u GCRA" "${CTL[@]}" SET gcra l1u tcp 200 400
run_ok "set DNS unmatched GCRA" "${CTL[@]}" SET gcra dns-unmatched 20 40
run_ok "set verified TTL" "${CTL[@]}" SET ttl verified 60
run_ok "set minimum block TTL" "${CTL[@]}" SET ttl block-min 10
run_ok "set maximum block TTL" "${CTL[@]}" SET ttl block-max 300
run_ok "set probation TTL" "${CTL[@]}" SET ttl probation 30
run_ok "set flow idle lifetime" "${CTL[@]}" SET flow-idle 3600
run_ok "set timer settle time" "${CTL[@]}" SET settle-ms 2
run_ok "set TCP heavy hitter minimum" "${CTL[@]}" SET hh tcp min 50
run_ok "set heavy hitter multiplier" "${CTL[@]}" SET hh mult 2
run_ok "set escalation window" "${CTL[@]}" SET escalate 2
run_ok "set normal L3 scale" "${CTL[@]}" SET l3-scale normal 1000
run_ok "set detection-mode two-tier" "${CTL[@]}" SET detection-mode two-tier
run_ok "set protected IP" "${CTL[@]}" SET ip protected 192.168.20.3
run_ok "set allowlist prefix" "${CTL[@]}" SET allow 0 198.18.0.0 255.255.255.0
run_ok "set reflection port" "${CTL[@]}" SET refl-port 0 123
run_ok "add UDP service" "${CTL[@]}" SET service add 192.168.20.3 53 udp server
run_ok "delete UDP service (4-arg form)" "${CTL[@]}" SET service delete 192.168.20.3 53 udp
run_ok "re-add UDP service" "${CTL[@]}" SET service add 192.168.20.3 53 udp server
run_ok "set macro-engine hst" "${CTL[@]}" SET macro-engine hst
run_ok "read full candidate config" "${CTL[@]}" GET config
run_ok "validate expanded config" "${CTL[@]}" VALIDATE

run_ok "block test IP" "${CTL[@]}" BLOCK 203.0.113.10 tcp 60
run_ok "read blocked list with entry" "${CTL[@]}" GET blocked
run_ok "unblock test IP" "${CTL[@]}" UNBLOCK 203.0.113.10 tcp
run_rejected "refuse blocking protected IP" "${CTL[@]}" BLOCK 192.168.20.3 tcp 60

run_ok "set bad l3-scale ordering" "${CTL[@]}" SET l3-scale attack 900
run_rejected "validate rejects non-monotonic l3-scale" "${CTL[@]}" VALIDATE
run_ok "discard uncommitted invalid edits" "${CTL[@]}" DISCARD
run_ok "validate after discard" "${CTL[@]}" VALIDATE

for engine in r-plus hst loda; do
	run_ok "set macro-engine ${engine}" "${CTL[@]}" SET macro-engine "${engine}"
	run_ok "validate macro-engine ${engine}" "${CTL[@]}" VALIDATE
done
run_rejected "invalid macro-engine" "${CTL[@]}" SET macro-engine invalid

run_ok "set repeated mode observe" "${CTL[@]}" SET mode observe
run_ok "commit first change" "${CTL[@]}" COMMIT 30 PERSIST "$PERSIST_ID"
run_ok "wait for first trial activation" wait_control_state pending_confirm=1
run_ok "confirm first change" "${CTL[@]}" CONFIRM PERSIST "$PERSIST_ID"
run_ok "wait for first durable confirmation" wait_control_state pending_confirm=0
run_rejected "confirm without pending commit" "${CTL[@]}" CONFIRM

run_ok "set repeated mode enforce" "${CTL[@]}" SET mode enforce
run_ok "commit second change" "${CTL[@]}" COMMIT 30 PERSIST "$PERSIST_ID"
run_ok "wait for second trial activation" wait_control_state pending_confirm=1
if [[ -n "$CONFIG" ]]; then
	run_ok "unconfirmed commit preserves confirmed disk config (RFC 6241)" $SUDO grep -qx -- "mode=observe" "$CONFIG"
fi
run_ok "manual rollback" "${CTL[@]}" ROLLBACK PERSIST "$PERSIST_ID"
run_ok "read after manual rollback" "${CTL[@]}" GET running-config

run_ok "set mode before auto rollback" "${CTL[@]}" SET mode enforce
run_ok "commit auto rollback test" "${CTL[@]}" COMMIT 2 PERSIST "$PERSIST_ID"
run_ok "wait for rollback trial activation" wait_control_state pending_confirm=1
run_ok "wait for automatic rollback" wait_control_state pending_confirm=0
run_ok "read after auto rollback" "${CTL[@]}" GET running-config
run_ok "status after auto rollback" "${CTL[@]}" STATUS

##
## WebUI static checks (no daemon required)
##
printf "\n== webui syntax check ==\n"
if python3 -m py_compile src/webui/backend/lapis_webui.py src/webui/backend/lapis_ui/*.py 2>&1; then
	printf "OK src/webui/backend/lapis_webui.py + lapis_ui/*.py syntax valid\n"
else
	printf "ERR src/webui/backend/lapis_webui.py + lapis_ui/*.py syntax error\n"
	fail=1
fi

printf "\n== webui --help check ==\n"
if python3 src/webui/backend/lapis_webui.py --help >/dev/null 2>&1; then
	printf "OK --help exits cleanly\n"
else
	printf "ERR --help failed\n"
	fail=1
fi

exit "$fail"
