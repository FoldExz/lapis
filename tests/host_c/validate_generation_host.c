#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ctl_server.h"
#include "cfg_store.h"
#include "daemon_state.h"

static int audit_ready = 1;

int __wrap_logger_audit_ready(void)
{
	return audit_ready;
}

static int test_rollback, kernel_expired, service_ready;
int __real_generation_status(struct lapis_tx_ctrl *);
int __real_generation_command(enum lapis_admin_cmd, const struct lapis_admin_tx *);
int __real_reconcile_services(const struct ctl_svc *);

int __wrap_generation_status(struct lapis_tx_ctrl *tx)
{
	if (!test_rollback) return __real_generation_status(tx);
	*tx = (struct lapis_tx_ctrl){.state = kernel_expired ? TX_EXPIRED : TX_PENDING,
	                           .tx_id = bundle_gen, .fallback_gen_id = rollback_gen};
	return 0;
}

int __wrap_generation_command(enum lapis_admin_cmd cmd, const struct lapis_admin_tx *req)
{
	if (!test_rollback) return __real_generation_command(cmd, req);
	assert(cmd == ADMIN_EXPIRE_TX && req->tx_id == bundle_gen);
	kernel_expired = 1;
	return 0;
}

int __wrap_reconcile_services(const struct ctl_svc *services)
{
	if (!test_rollback) return __real_reconcile_services(services);
	assert(services == rollback_services);
	return service_ready ? 0 : -1;
}

static void expect_reply(const char *request, const char *expected)
{
	int sockets[2];
	char input[128], reply[256];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	snprintf(input, sizeof(input), "%s", request);
	ctl_client = sockets[0];
	ctl_command(input);
	close(ctl_client);
	ctl_client = -1;
	ssize_t count = read(sockets[1], reply, sizeof(reply) - 1);
	close(sockets[1]);
	assert(count > 0);
	reply[count] = '\0';
	if (!strstr(reply, expected)) {
		fprintf(stderr, "%s returned %s; expected %s\n", request, reply, expected);
		assert(0);
	}
}

static void verify_manual_rollback(void)
{
	const char *op = "44444444444444444444444444444444";
	struct lapis_cfg running, candidate, fallback;
	char command[128], record[4096];
	int accepted = 0, restored = 0;

	struct lapis_cfg *saved_running = running_cfg;
	struct lapis_cfg *saved_candidate = candidate_cfg;
	struct lapis_cfg *saved_rollback = rollback_cfg;
	cfg_defaults(&running, 11, 12, 2);
	candidate = fallback = running;
	running_cfg = &running;
	candidate_cfg = &candidate;
	rollback_cfg = &fallback;
	bundle_gen = 57;
	rollback_gen = 56;
	confirm_pending = 1;
	test_rollback = 1;
	audit_file = tmpfile();
	assert(audit_file);
	snprintf(command, sizeof(command), "WITH %s %s ROLLBACK IF 900", daemon_instance, op);
	expect_reply(command, "OK rolled-back recovery=pending\n");
	assert(kernel_expired && confirm_pending);
	service_ready = 1;
	assert(!sync_pending_trial() && !confirm_pending && bundle_gen == rollback_gen);
	rewind(audit_file);
	while (fgets(record, sizeof(record), audit_file)) {
		if (strstr(record, "\"action\":\"operation\",\"result\":\"accepted\"") && strstr(record, op)) accepted++;
		if (strstr(record, "\"action\":\"rollback\",\"result\":\"restored\"") && strstr(record, op)) restored++;
		assert(!strstr(record, "auto-rollback"));
	}
	assert(accepted == 1 && restored == 1);
	assert(!fclose(audit_file));
	audit_file = NULL;
	running_cfg = saved_running;
	candidate_cfg = saved_candidate;
	rollback_cfg = saved_rollback;
}

int main(void)
{
	struct lapis_cfg candidate;
	cfg_defaults(&candidate, 11, 12, 2);
	candidate_cfg = &candidate;
	candidate_generation = 900;
	expect_reply("VALIDATE", "OK valid\n");
	expect_reply("VALIDATE IF 900", "OK valid generation=900\n");
	expect_reply("VALIDATE IF 899", "ERR candidate_changed\n");
	expect_reply("VALIDATE IF nope", "ERR expected VALIDATE IF generation\n");
	expect_reply("VALIDATE IF 900 extra", "ERR expected VALIDATE IF generation\n");
	assert(candidate_generation == 900);
	strcpy(daemon_instance, "11111111111111111111111111111111");
	expect_reply("GET identity", "instance_id=11111111111111111111111111111111");
	expect_reply("WITH 22222222222222222222222222222222 33333333333333333333333333333333 VALIDATE IF 900",
	             "ERR daemon instance changed");
	expect_reply("WITH 11111111111111111111111111111111 33333333333333333333333333333333 VALIDATE IF 900",
	             "OK valid generation=900");
	assert(!ctl_operation[0]);
	audit_ready = 0;
	expect_reply("VALIDATE IF 900", "ERR audit logging unavailable");
	verify_manual_rollback();
	audit_ready = 1;
	struct lapis_cfg running = candidate;
	running_cfg = &running;
	ctl_peer_valid = 1;
	ctl_peer_uid = 1000;
	ctl_peer_tier = CTL_TIER_OPS;
	expect_reply("SET management 192.0.2.2 192.0.2.1 22 100 10", "ERR root privileges required");
	running.flags |= F_ENFORCE;
	expect_reply("ATTACH eth0 eth1", "ERR configure the TCP confirmation probe or attach from the local root CLI");
	ctl_peer_tier = CTL_TIER_NONE;
	ctl_peer_uid = 0;
	ctl_peer_valid = 0;
	expect_reply("SET management 192.0.2.2 192.0.2.1 22 100 10", "OK candidate changed");
	expect_reply("SET ip protected 0.0.0.0", "ERR protected and gateway addresses must be non-zero");
	expect_reply("SET ip gateway 0.0.0.0", "ERR protected and gateway addresses must be non-zero");
	expect_reply("SET gcra l3 tcp 100000001 10", "ERR invalid gcra rate or burst");
	expect_reply("SET gcra l3 tcp 100 0", "ERR invalid gcra rate or burst");
	expect_reply("SET gcra probation-rl 3 10", "ERR invalid gcra rate or burst");
	expect_reply("SET gcra probation-rl 4 10", "OK candidate changed");
	expect_reply("SET gcra l3 tcp 100000000 10", "OK candidate changed");
	puts("guarded candidate validation and tagged rollback recovery passed");
	return 0;
}
