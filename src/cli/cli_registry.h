/* LAPIS Hierarchical CLI Registry — Single Source of Truth (Fase 1B).
 * Declares all command groups, verbs, lifecycle stages (RFC 8342 NMDA),
 * authorization tiers (RO / OPS / ADMIN), sensitivity/redaction metadata,
 * wire-protocol mappings, and tab-completion hints. */
#ifndef LAPIS_CLI_REGISTRY_H
#define LAPIS_CLI_REGISTRY_H

#include <stddef.h>
#include <string.h>

enum cli_exit_code {
	LAPIS_EXIT_OK              = 0,
	LAPIS_EXIT_DAEMON_ERR      = 1,
	LAPIS_EXIT_SYNTAX_ERR      = 2,
	LAPIS_EXIT_TX_CONFLICT     = 3,
	LAPIS_EXIT_CONNECT_TIMEOUT = 4,
	LAPIS_EXIT_PERM_DENIED     = 5,
};

enum cli_lifecycle {
	CLI_LC_READ_ONLY = 0,
	CLI_LC_STAGED,
	CLI_LC_LIVE_RUNTIME,
};

enum cli_auth_tier {
	CLI_TIER_RO = 0,
	CLI_TIER_OPS,
	CLI_TIER_ADMIN,
};

struct cli_cmd_spec {
	const char *group;
	const char *verb;
	const char *subverbs;
	const char *usage;
	const char *summary;
	const char *wire_op;
	enum cli_lifecycle lifecycle;
	enum cli_auth_tier auth_tier;
	int sensitive;
	int mutating;
	const char *arg_hints;
};

static inline const char *cli_lifecycle_str(enum cli_lifecycle lc)
{
	switch (lc) {
	case CLI_LC_READ_ONLY:    return "read-only";
	case CLI_LC_STAGED:       return "staged";
	case CLI_LC_LIVE_RUNTIME: return "live-runtime";
	default:                  return "unknown";
	}
}

static inline const char *cli_auth_tier_str(enum cli_auth_tier tier)
{
	switch (tier) {
	case CLI_TIER_RO:    return "RO";
	case CLI_TIER_OPS:   return "OPS";
	case CLI_TIER_ADMIN: return "ADMIN";
	default:             return "UNKNOWN";
	}
}

static const struct cli_cmd_spec CLI_REGISTRY[] = {
	/* ---- inspect (read-only) ---- */
	{ "inspect", "status", NULL,
	  "inspect status",
	  "Show daemon health and dataplane state",
	  "STATUS", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "kernel", NULL,
	  "inspect kernel",
	  "Show XDP mode, BPF prog, and map stats",
	  "GET kernel json", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "config", "running|candidate",
	  "inspect config [running|candidate] [--redact]",
	  "Show running or candidate config",
	  "GET running-config | GET config", CLI_LC_READ_ONLY, CLI_TIER_RO, 1, 0, "running candidate --redact" },
	{ "inspect", "diff", NULL,
	  "inspect diff [--source running] [--target candidate]",
	  "Show running vs. candidate changes",
	  "GET diff json", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "--source --target running candidate" },
	{ "inspect", "services", "running|candidate",
	  "inspect services [running|candidate]",
	  "List protected service definitions",
	  "GET services | GET candidate-services", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "running candidate" },
	{ "inspect", "interfaces", NULL,
	  "inspect interfaces",
	  "List host NICs and XDP/TC state",
	  "GET interfaces [json]", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "traffic", "directional|detail",
	  "inspect traffic [directional|detail [--interval <ms>] [--once]]",
	  "Show aggregate, directional, or live TUI traffic dashboard",
	  "GET traffic | GET directional-traffic", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "directional detail --interval --once" },
	{ "inspect", "latency", "detail",
	  "inspect latency [detail [--interval <ms>] [--once]]",
	  "Show passive/active latency percentiles or live Heatmap TUI",
	  "GET latency | GET latency-history", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "detail --interval --once" },
	{ "inspect", "ddos", "status|sources|mode",
	  "inspect ddos <status|sources|mode>",
	  "Show ML detection status, sources, or modes",
	  "GET ddos-status | GET ddos-sources | GET mode", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "status sources mode" },
	{ "inspect", "blocks", "count",
	  "inspect blocks [count]",
	  "List active blocks or block count",
	  "GET blocked | GET blocked-count", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "count" },
	{ "inspect", "revisions", "list|show",
	  "inspect revisions [list | show <rev> [services]]",
	  "List or show archived config revisions",
	  "REVISIONS | GET revisions json | GET revision <rev>", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "list show services" },
	{ "inspect", "acl", "policy|stats|analyze|logs",
	  "inspect acl <policy [running|candidate|effective|--effective] | stats [offset=N limit=M] | analyze [candidate|running] | logs [after_seq=N limit=M]>",
	  "Show ACL policy, stats, analysis, or logs",
	  "GET acl-policy | GET candidate-acl-policy | GET acl-stats | GET acl-analyze | GET acl-logs",
	  CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0,
	  "policy stats analyze logs running candidate effective --effective offset= limit= after_seq=" },
	{ "inspect", "confirm-probe", NULL,
	  "inspect confirm-probe",
	  "Show pending TCP confirm-probe state",
	  "GET confirm-probe", CLI_LC_READ_ONLY, CLI_TIER_OPS, 0, 0, NULL },
	{ "inspect", "running", NULL,
	  "inspect running",
	  "Show active transaction and lock state",
	  "GET running", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "identity", NULL,
	  "inspect identity",
	  "Show daemon instance and boot IDs",
	  "GET identity", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "tcp-observer", NULL,
	  "inspect tcp-observer",
	  "Show cgroup sock_ops TCP observer state",
	  "GET tcp-observer", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
	{ "inspect", "storage", NULL,
	  "inspect storage",
	  "Show storage paths and persistence state",
	  "GET storage json", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },

	/* ---- ddos (staged candidate configuration) ---- */
	{ "ddos", "mode", "observe|enforce",
	  "ddos mode <observe|enforce>",
	  "Set observe or enforce dataplane mode",
	  "SET mode", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "observe enforce" },
	{ "ddos", "detection-mode", "macro-only|two-tier|shadow",
	  "ddos detection-mode <macro-only|two-tier|shadow>",
	  "Set two-tier detection mode",
	  "SET detection-mode", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "macro-only two-tier shadow" },
	{ "ddos", "macro-engine", "r-plus|hst|loda",
	  "ddos macro-engine <r-plus|hst|loda>",
	  "Select active macro anomaly engine",
	  "SET macro-engine", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "r-plus hst loda" },
	{ "ddos", "rebaseline", NULL,
	  "ddos rebaseline",
	  "Trigger macro and micro rebaseline",
	  "SET rebaseline", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "window-ms", NULL,
	  "ddos window-ms <100..60000>",
	  "Set telemetry detection window (ms)",
	  "SET window-ms", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "flag", "challenge|udp-defdrop|drop-unsup|strict-sockets|host-dnat|ipv6-guard|ipv6-multicast|blind-egress",
	  "ddos flag <name> <0|1>",
	  "Toggle dataplane behavior flags",
	  "SET flag", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "challenge udp-defdrop drop-unsup strict-sockets host-dnat ipv6-guard ipv6-multicast blind-egress 0 1" },
	{ "ddos", "gcra", "l1v|l1u|l2|l3|l4|arp-known|dns-unmatched|icmp-error|icmp-unpaired|ipv4-frag|challenge|probation-rl",
	  "ddos gcra <target> [<class>] <rate> <burst>",
	  "Set GCRA rate and burst limits",
	  "SET gcra", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "l1v l1u l2 l3 l4 arp-known dns-unmatched icmp-error icmp-unpaired ipv4-frag challenge probation-rl arp icmp tcp udp dns" },
	{ "ddos", "floor", "arp|icmp|tcp|udp|dns",
	  "ddos floor <class> <pps>",
	  "Set baseline PPS floor per class",
	  "SET floor", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "arp icmp tcp udp dns" },
	{ "ddos", "reserve", "arp|icmp|tcp|udp|dns",
	  "ddos reserve <class> <pps>",
	  "Set verified-traffic reserve per class",
	  "SET reserve", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "arp icmp tcp udp dns" },
	{ "ddos", "ttl", "verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host",
	  "ddos ttl <verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host> <seconds>",
	  "Set mitigation or verification TTL (s)",
	  "SET ttl", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "verified block-min block-max probation micro-probation micro-block micro-ver-host" },
	{ "ddos", "flow-idle", NULL,
	  "ddos flow-idle <seconds>",
	  "Set idle flow expiration timeout (s)",
	  "SET flow-idle", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "settle-ms", NULL,
	  "ddos settle-ms <ms>",
	  "Set attach or rebaseline settle window",
	  "SET settle-ms", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "hh", "arp|icmp|tcp|udp|dns|mult",
	  "ddos hh <class> min <pkts> | mult <value>",
	  "Set heavy-hitter threshold or multiplier",
	  "SET hh", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "arp icmp tcp udp dns min mult" },
	{ "ddos", "escalate", NULL,
	  "ddos escalate <windows>",
	  "Set defense escalation window count",
	  "SET escalate", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "l3-scale", "normal|suspect|attack",
	  "ddos l3-scale <normal|suspect|attack> <permille>",
	  "Set L3 scaling permille per defense level",
	  "SET l3-scale", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "normal suspect attack" },
	{ "ddos", "overload", "off",
	  "ddos overload <pps> <factor> | off",
	  "Set CPU overload sketch sampling",
	  "SET overload", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "off" },
	{ "ddos", "management", "off",
	  "ddos management <src> <dst> <port> <pps> <burst> | off",
	  "Set management bypass reserve (ADMIN)",
	  "SET management", CLI_LC_STAGED, CLI_TIER_ADMIN, 1, 1, "off" },
	{ "ddos", "tcp-cps", "off",
	  "ddos tcp-cps <dst> <port> <cps> <burst> | <dst> <port> off",
	  "Set per-service TCP CPS limit",
	  "SET tcp-cps", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "off" },
	{ "ddos", "ip", "protected|gateway|outside-net|outside-mask|inside-net|inside-mask",
	  "ddos ip <protected|gateway|outside-net|outside-mask|inside-net|inside-mask> <ipv4>",
	  "Set protected, gateway, or topology IPv4",
	  "SET ip", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "protected gateway outside-net outside-mask inside-net inside-mask" },
	{ "ddos", "allow", NULL,
	  "ddos allow <idx> <net> <mask>",
	  "Set bogon allowlist slot entry",
	  "SET allow", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "ddos", "refl-port", NULL,
	  "ddos refl-port <idx> <port>",
	  "Set reflection amplification UDP port",
	  "SET refl-port", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },

	/* ---- acl (staged + live-runtime) ---- */
	{ "acl", "rule", "add|del",
	  "acl rule <add|del> seq=<N> [acl=<id>] [dir=ingress|egress] [stage=pre|post] [if=<if|global>] [act=...] [match keys...]",
	  "Add or delete a candidate ACL rule",
	  "SET acl rule add | SET acl rule delete", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "add del acl= seq= dir= stage= if= act= src= dst= l3= v6ext= proto= sport= dport= "
	  "eth= vlan= vlan-neq= dscp= icmp-type= icmp-code= pkt-len= mpls= isid= isid-neq= "
	  "tcp-flags= vlan-pcp= vlan-ftype= inner-vlan= tcp-win= tcp-doff= ecn= log= log-id= "
	  "rate-bps= rate-pps= frag-op= frag= payload= ct= sched= "
	  "remark-dscp= redirect-if= src-ugrp= dst-ugrp= src-dgrp= dst-dgrp= app-grp= "
	  "smac-set= dmac-set= src-pfx-set= dst-pfx-set= sport-set= dport-set= proto-set= "
	  "icmp-set= smac= dmac= src4-mask= dst4-mask= src6-mask= dst6-mask= ipv6-flow= "
	  "icmp-rest= mpls-tc= mpls-bos= mpls-ttl=" },
	{ "acl", "default-action", "ingress|egress",
	  "acl default-action <ingress|egress> <pre|post> <if|global> <permit-inspect|permit-bypass|drop|reject>",
	  "Set default action on ACL miss",
	  "SET acl def-action", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "ingress egress pre post global outside inside permit-inspect permit-bypass drop reject" },
	{ "acl", "frag-miss-action", "ingress|egress",
	  "acl frag-miss-action <ingress|egress> <pre|post> <if|global> <drop|permit-inspect>",
	  "Set action for unhandled fragments",
	  "SET acl frag-miss-action", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "ingress egress pre post global outside inside drop permit-inspect" },
	{ "acl", "static-block", "add|del",
	  "acl static-block <add|del> <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>",
	  "Add or delete staged static block",
	  "SET block add | SET block delete", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "add del any tcp udp tcp-udp icmp-echo" },
	{ "acl", "attach", "set|del",
	  "acl attach <set|del> dir=<ingress|egress> hook=<xdp|tc> stage=<pre|post> if=<if|global> [acls=<id,...>] [global-first=0|1] [def-act=...]",
	  "Bind or unbind an ACL hook chain",
	  "SET acl attach set | SET acl attach del", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "set del dir= hook= stage= if= acls= global-first= def-act=" },
	{ "acl", "set", "pfx4|pfx6|port|proto",
	  "acl set <pfx4|pfx6|port|proto> <add|del|clear> <0-63> [vals...] [--cascade]",
	  "Manage prefix, port, or protocol sets",
	  "SET acl set", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "pfx4 pfx6 port proto add del clear --cascade" },
	{ "acl", "aux", "mac-set|icmp-tc|ep-app",
	  "acl aux <mac-set|icmp-tc|ep-app> <add|del> <0-63> <params...> [--cascade]",
	  "Manage MAC, ICMP, or endpoint-app sets",
	  "SET acl aux", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "mac-set icmp-tc ep-app add del mac= family= type= code= proto= port= ip= ttl= --cascade" },
	{ "acl", "fqdn", "add|del",
	  "acl fqdn <add <host> pfx-set=<0-63> [family=v4|v6] [ttl=S] [--allow-private] | del <host> [--cascade]>",
	  "Bind or remove dynamic FQDN aliases",
	  "SET acl fqdn", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "add del pfx-set= family= ttl= --allow-private --cascade" },
	{ "acl", "ep4", "add|del",
	  "acl ep4 <add|del> <cidr4> [ugrp=M] [dgrp=M] [ttl=S]",
	  "Manage static IPv4 endpoint groups",
	  "SET acl ep4", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "add del ugrp= dgrp= ttl=" },
	{ "acl", "ep6", "add|del",
	  "acl ep6 <add|del> <cidr6> [ugrp=M] [dgrp=M] [ttl=S]",
	  "Manage static IPv6 endpoint groups",
	  "SET acl ep6", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "add del ugrp= dgrp= ttl=" },
	{ "acl", "ep-session", "add|del|revoke",
	  "acl ep-session <add|del|revoke> <ip4>[/<plen>] [ugrp=M] [dgrp=M] [ttl=S]",
	  "Update or revoke live IPv4 sessions",
	  "SET acl ep-session", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "add del revoke ugrp= dgrp= ttl=" },
	{ "acl", "schedule", "set|del",
	  "acl schedule <set <0-63> days=<mask> start=<HH:MM> end=<HH:MM> [tz=UTC] [overnight=next-day] [name=S] | del <0-63> [--cascade]>",
	  "Define or delete UTC ACL schedules",
	  "SET acl schedule", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "set del days= start= end= tz=UTC overnight=next-day name= --cascade" },
	{ "acl", "sched-mask", NULL,
	  "acl sched-mask <u64-mask>",
	  "Override live active schedule bitmask",
	  "SET acl sched-mask", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, NULL },
	{ "acl", "import-json", NULL,
	  "acl import-json <path>",
	  "Load candidate ACL policy JSON (ADMIN)",
	  "SET acl policy-json", CLI_LC_STAGED, CLI_TIER_ADMIN, 0, 1, NULL },
	{ "acl", "clear", NULL,
	  "acl clear",
	  "Clear all candidate ACL objects",
	  "SET acl clear", CLI_LC_STAGED, CLI_TIER_ADMIN, 0, 1, NULL },

	/* ---- net (runtime attachment + staged services) ---- */
	{ "net", "attach", NULL,
	  "net attach <out_if> [<in_if>] [--xdp-mode auto|native|generic]",
	  "Attach XDP/TC programs to interfaces",
	  "ATTACH", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "--xdp-mode auto native generic" },
	{ "net", "detach", NULL,
	  "net detach",
	  "Detach XDP/TC programs (ADMIN)",
	  "DETACH", CLI_LC_LIVE_RUNTIME, CLI_TIER_ADMIN, 0, 1, NULL },
	{ "net", "topology", "show|set",
	  "net topology <show | set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]>",
	  "Show or set startup packet-path topology (writes require Admin)",
	  "STARTUP-CONFIG (local lapisd.env)", CLI_LC_LIVE_RUNTIME, CLI_TIER_ADMIN, 0, 1,
	  "show set standby host inline --xdp-mode auto native generic --restart" },
	{ "net", "service", "add|del",
	  "net service <add <ip> <port> <tcp|udp> <server|client|both|one-way> | del <ip> <port> <tcp|udp>>",
	  "Add or delete protected services",
	  "SET service add | SET service delete", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1,
	  "add del tcp udp server client both one-way" },
	{ "net", "probe", "enable|disable|status",
	  "net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]",
	  "Control optional active service latency probe (default off)",
	  "PROBE enable | PROBE disable | PROBE status", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "enable disable status --interval --timeout" },

	/* ---- block (live operational mitigation) ---- */
	{ "block", "add", NULL,
	  "block add <ip> <icmp|tcp|udp|dns|all> [TTL_S | --ttl S]",
	  "Block an IPv4 source with TTL",
	  "BLOCK", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "icmp tcp udp dns all --ttl" },
	{ "block", "del", NULL,
	  "block del <ip> <icmp|tcp|udp|dns|all>",
	  "Remove a live IPv4 source block",
	  "UNBLOCK", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "icmp tcp udp dns all" },
	{ "block", "multi-add", NULL,
	  "block multi-add <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any> <TTL_S | --ttl S>",
	  "Add live multi-port 5-tuple block (legacy; disabled in ABI 15)",
	  "BLOCK-MULTI", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "tcp udp tcp-udp icmp-echo any --ttl" },
	{ "block", "multi-del", NULL,
	  "block multi-del <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>",
	  "Remove live multi-port 5-tuple block (legacy; disabled in ABI 15)",
	  "UNBLOCK-MULTI", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "tcp udp tcp-udp icmp-echo any" },
	{ "block", "v4-add", NULL,
	  "block v4-add <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any> [TTL_S | --ttl S]",
	  "Add live IPv4 host or subnet block",
	  "BLOCK-IPV4", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "any tcp udp tcp-udp icmp-echo --ttl" },
	{ "block", "v4-del", NULL,
	  "block v4-del <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any>",
	  "Remove live IPv4 host or subnet block",
	  "UNBLOCK-IPV4", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "any tcp udp tcp-udp icmp-echo" },
	{ "block", "v6-add", NULL,
	  "block v6-add <ipv6[/64|/128]> [TTL_S | --ttl S]",
	  "Add live IPv6 /64 or /128 block",
	  "BLOCK-IPV6", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "--ttl" },
	{ "block", "v6-del", NULL,
	  "block v6-del <ipv6[/64|/128]>",
	  "Remove live IPv6 /64 or /128 block",
	  "UNBLOCK-IPV6", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, NULL },

	/* ---- tx (RFC 6241 candidate -> running transactions) ---- */
	{ "tx", "lock", NULL,
	  "tx lock [ttl=S | --ttl S]",
	  "Acquire exclusive candidate datastore lock",
	  "LOCK", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "ttl= --ttl" },
	{ "tx", "unlock", NULL,
	  "tx unlock [--discard-dirty]",
	  "Release candidate lock (--discard-dirty)",
	  "UNLOCK", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "--discard-dirty" },
	{ "tx", "stage", NULL,
	  "tx stage <generation> <SET cmd1|SET cmd2|...>",
	  "Stage atomic SET batch by generation",
	  "STAGE", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, NULL },
	{ "tx", "validate", NULL,
	  "tx validate [IF <generation>]",
	  "Dry-run compile and validate candidate",
	  "VALIDATE", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, "IF" },
	{ "tx", "commit", NULL,
	  "tx commit [--timeout S] [--label L] [--persist [ID] | --persist-id ID] [IF <generation>]",
	  "Activate candidate with rollback timer",
	  "COMMIT", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1,
	  "--timeout --label --persist --persist-id IF mode observe enforce" },
	{ "tx", "confirm", NULL,
	  "tx confirm [--persist-id ID | <persist-id>] [IF <generation>]",
	  "Confirm active trial commit to disk",
	  "CONFIRM", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "--persist-id IF" },
	{ "tx", "rollback", NULL,
	  "tx rollback [--persist-id ID] [IF <generation>]",
	  "Roll back unconfirmed trial commit",
	  "ROLLBACK", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "--persist-id IF" },
	{ "tx", "discard", NULL,
	  "tx discard [IF <generation>]",
	  "Discard uncommitted candidate changes",
	  "DISCARD", CLI_LC_STAGED, CLI_TIER_ADMIN, 0, 1, "IF" },
	{ "tx", "restore", NULL,
	  "tx restore <revision>",
	  "Stage archived revision into candidate",
	  "SET restore", CLI_LC_STAGED, CLI_TIER_ADMIN, 0, 1, NULL },
	{ "tx", "cancel", NULL,
	  "tx cancel [--persist-id ID] [IF <generation>]",
	  "Cancel pending async commit preparation",
	  "CANCEL-COMMIT", CLI_LC_LIVE_RUNTIME, CLI_TIER_OPS, 0, 1, "--persist-id IF" },
	{ "tx", "delete-revision", NULL,
	  "tx delete-revision <rev> <generation>",
	  "Delete archived revision snapshot (ADMIN)",
	  "DELETE-REVISION", CLI_LC_STAGED, CLI_TIER_ADMIN, 0, 1, NULL },
	{ "tx", "batch", NULL,
	  "tx batch - [--gen <generation>]",
	  "Stage multi-line commands from stdin",
	  "STAGE", CLI_LC_STAGED, CLI_TIER_OPS, 0, 1, "- --gen" },

	/* ---- help & shell ---- */
	{ "help", "help", NULL,
	  "help [<group>] [<verb>] [<subverb>]",
	  "Show CLI reference (--help-json for JSON)",
	  "LOCAL", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0,
	  "inspect ddos acl net block tx help shell" },
	{ "shell", "shell", NULL,
	  "shell",
	  "Start interactive LAPIS shell",
	  "REPL", CLI_LC_READ_ONLY, CLI_TIER_RO, 0, 0, NULL },
};

static const size_t CLI_REGISTRY_COUNT = sizeof(CLI_REGISTRY) / sizeof(CLI_REGISTRY[0]);

static inline const struct cli_cmd_spec *cli_registry_find(const char *group, const char *verb)
{
	if (!group || !verb) return NULL;
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		if (!strcmp(CLI_REGISTRY[i].group, group) && !strcmp(CLI_REGISTRY[i].verb, verb))
			return &CLI_REGISTRY[i];
	}
	return NULL;
}

static inline int cli_registry_has_group(const char *group)
{
	if (!group) return 0;
	for (size_t i = 0; i < CLI_REGISTRY_COUNT; i++) {
		if (!strcmp(CLI_REGISTRY[i].group, group))
			return 1;
	}
	return 0;
}

#endif /* LAPIS_CLI_REGISTRY_H */
