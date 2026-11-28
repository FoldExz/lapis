#!/usr/bin/env bash



set -u

SOCKET="${1:-/run/lapis/lapisd.sock}"
fail=0

if [ "$(id -u)" -ne 0 ]; then
	if ! sudo -v; then
		printf 'ERROR: sudo authentication failed.\n'
		exit 2
	fi
	SUDO="sudo -n"
	CTL="sudo -n ./build/lapisctl --socket ${SOCKET}"
else
	SUDO=""
	CTL="./build/lapisctl --socket ${SOCKET}"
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
		observed=$(bash -c "$CTL GET running") || return 1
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

run_ok "status" bash -c "$CTL STATUS"
run_ok "list interfaces (text)" bash -c "$CTL GET interfaces"
run_ok "list interfaces (json)" bash -c "$CTL GET interfaces json"
run_rejected "refuse attach loopback" bash -c "$CTL ATTACH lo ens20"
run_ok "read candidate config" bash -c "$CTL GET config"
run_ok "read running config" bash -c "$CTL GET running"
run_ok "read running services" bash -c "$CTL GET services"
run_ok "read operational mode" bash -c "$CTL GET mode"
run_ok "read blocked list" bash -c "$CTL GET blocked"

run_ok "set observe" bash -c "$CTL SET mode observe"
run_ok "validate observe" bash -c "$CTL VALIDATE"
run_ok "set enforce" bash -c "$CTL SET mode enforce"
run_ok "validate enforce" bash -c "$CTL VALIDATE"
run_rejected "invalid mode" bash -c "$CTL SET mode invalid"

run_ok "window minimum" bash -c "$CTL SET window-ms 100"
run_ok "validate minimum" bash -c "$CTL VALIDATE"
run_ok "window maximum" bash -c "$CTL SET window-ms 60000"
run_ok "validate maximum" bash -c "$CTL VALIDATE"
run_rejected "window below minimum" bash -c "$CTL SET window-ms 99"

run_ok "restore window" bash -c "$CTL SET window-ms 1000"

run_ok "set challenge flag" bash -c "$CTL SET flag challenge 1"
run_ok "set UDP default-drop flag" bash -c "$CTL SET flag udp-defdrop 1"
run_ok "set unsupported-drop flag" bash -c "$CTL SET flag drop-unsup 1"
run_ok "set TCP floor" bash -c "$CTL SET floor tcp 500"
run_ok "set TCP reserve" bash -c "$CTL SET reserve tcp 5000"
run_ok "set TCP l1u GCRA" bash -c "$CTL SET gcra l1u tcp 200 400"
run_ok "set DNS unmatched GCRA" bash -c "$CTL SET gcra dns-unmatched 20 40"
run_ok "set verified TTL" bash -c "$CTL SET ttl verified 60"
run_ok "set minimum block TTL" bash -c "$CTL SET ttl block-min 10"
run_ok "set maximum block TTL" bash -c "$CTL SET ttl block-max 300"
run_ok "set probation TTL" bash -c "$CTL SET ttl probation 30"
run_ok "set flow idle lifetime" bash -c "$CTL SET flow-idle 3600"
run_ok "set timer settle time" bash -c "$CTL SET settle-ms 2"
run_ok "set TCP heavy hitter minimum" bash -c "$CTL SET hh tcp min 50"
run_ok "set heavy hitter multiplier" bash -c "$CTL SET hh mult 2"
run_ok "set escalation window" bash -c "$CTL SET escalate 2"
run_ok "set normal L3 scale" bash -c "$CTL SET l3-scale normal 1000"
run_ok "set TCP attack ratio" bash -c "$CTL SET rule tcp atk-ratio 4000"
run_ok "set protected IP" bash -c "$CTL SET ip protected 192.168.20.3"
run_ok "set allowlist prefix" bash -c "$CTL SET allow 0 198.18.0.0 255.255.255.0"
run_ok "set reflection port" bash -c "$CTL SET refl-port 0 123"
run_ok "add UDP service" bash -c "$CTL SET service add 192.168.20.3 53 udp server"
run_ok "delete UDP service (4-arg form)" bash -c "$CTL SET service delete 192.168.20.3 53 udp"
run_ok "re-add UDP service" bash -c "$CTL SET service add 192.168.20.3 53 udp server"
run_ok "set model by class name" bash -c "$CTL SET model tcp rf"
run_ok "read full candidate config" bash -c "$CTL GET config"
run_ok "validate expanded config" bash -c "$CTL VALIDATE"

run_ok "block test IP" bash -c "$CTL BLOCK 203.0.113.10 tcp 60"
run_ok "read blocked list with entry" bash -c "$CTL GET blocked"
run_ok "unblock test IP" bash -c "$CTL UNBLOCK 203.0.113.10 tcp"
run_rejected "refuse blocking protected IP" bash -c "$CTL BLOCK 192.168.20.3 tcp 60"

run_ok "set bad l3-scale ordering" bash -c "$CTL SET l3-scale attack 900"
run_rejected "validate rejects non-monotonic l3-scale" bash -c "$CTL VALIDATE"
run_ok "discard uncommitted invalid edits" bash -c "$CTL DISCARD"
run_ok "validate after discard" bash -c "$CTL VALIDATE"

for model in r dt rf mlp prop-dt prop-rf prop-mlp; do
	run_ok "set model ${model}" bash -c "$CTL SET model 2 ${model}"
	run_ok "validate model ${model}" bash -c "$CTL VALIDATE"
done
run_rejected "invalid model" bash -c "$CTL SET model 2 invalid"

run_ok "set repeated mode observe" bash -c "$CTL SET mode observe"
run_ok "commit first change" bash -c "$CTL COMMIT 30"
run_ok "wait for first trial activation" wait_control_state pending_confirm=1
run_ok "confirm first change" bash -c "$CTL CONFIRM"
run_ok "wait for first durable confirmation" wait_control_state pending_confirm=0
run_rejected "confirm without pending commit" bash -c "$CTL CONFIRM"

run_ok "set repeated mode enforce" bash -c "$CTL SET mode enforce"
run_ok "commit second change" bash -c "$CTL COMMIT 30"
run_ok "wait for second trial activation" wait_control_state pending_confirm=1
if [ "$SOCKET" = "/run/lapis/lapisd.sock" ] && $SUDO test -f /run/lapis/lapisd.conf; then
	run_ok "unconfirmed commit does not overwrite disk config (RFC 6241)" $SUDO grep -qx "mode=observe" /run/lapis/lapisd.conf
fi
run_ok "manual rollback" bash -c "$CTL ROLLBACK"
run_ok "read after manual rollback" bash -c "$CTL GET config"

run_ok "set mode before auto rollback" bash -c "$CTL SET mode enforce"
run_ok "commit auto rollback test" bash -c "$CTL COMMIT 2"
run_ok "wait for rollback trial activation" wait_control_state pending_confirm=1
sleep 3
run_ok "read after auto rollback" bash -c "$CTL GET config"
run_ok "status after auto rollback" bash -c "$CTL STATUS"

##
## WebUI static checks (no daemon required)
##
printf "\n== webui syntax check ==\n"
if python3 -m py_compile ui/lapis_webui.py 2>&1; then
	printf "OK ui/lapis_webui.py syntax valid\n"
else
	printf "ERR ui/lapis_webui.py syntax error\n"
	fail=1
fi

printf "\n== webui --help check ==\n"
if python3 ui/lapis_webui.py --help >/dev/null 2>&1; then
	printf "OK --help exits cleanly\n"
else
	printf "ERR --help failed\n"
	fail=1
fi

exit "$fail"
