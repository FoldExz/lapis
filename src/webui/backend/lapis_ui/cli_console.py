"""Validate Web CLI requests and dispatch them through the installed lapisctl."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import shlex
import time
from typing import Any

from . import daemon_manager, startup_topology
from .cli_process import LAPISCTL, CliProcessError, run_lapisctl
from .daemon_client import (
    CONTROL_LINE_BYTES,
    LAPIS_SOCK_DEFAULT,
    LapisSocket,
    _build_status_dict,
    _parse_kv,
)
from .operations import OP_ID

SCHEMA_VERSION = "lapis.v5.1"
LAPIS_VERSION = "0.1.0"
MAX_COMMAND_BYTES = 1024
MAX_TOKENS = 64

CLI_GROUPS: list[str] = ["inspect", "ddos", "acl", "net", "block", "tx", "help"]

_CLASSES = frozenset({"arp", "icmp", "tcp", "udp", "dns"})
_BLOCK_CLASSES = frozenset({"icmp", "tcp", "udp", "dns", "all"})
_BLOCK_PROTOS = frozenset({"tcp", "udp", "tcp-udp", "icmp-echo"})
_DDOS_FLAGS = frozenset({
    "challenge",
    "udp-defdrop",
    "drop-unsup",
    "strict-sockets",
    "host-dnat",
    "ipv6-guard",
    "ipv6-multicast",
    "blind-egress",
})
_GCRA_CLASS_TARGETS = frozenset({"l1v", "l1u", "l2", "l3", "l4"})
_GCRA_GUARD_TARGETS = frozenset({
    "arp-known",
    "dns-unmatched",
    "icmp-error",
    "icmp-unpaired",
    "ipv4-frag",
    "challenge",
    "probation-rl",
})
_TTL_NAMES = frozenset({
    "verified",
    "block-min",
    "block-max",
    "probation",
    "micro-probation",
    "micro-block",
    "micro-ver-host",
})
_IP_KINDS = frozenset({
    "protected",
    "gateway",
    "outside-net",
    "outside-mask",
    "inside-net",
    "inside-mask",
})
_ACL_RULE_KEYS = frozenset({
    "acl", "seq", "dir", "stage", "if", "act", "src", "dst", "l3", "v6ext",
    "proto", "sport", "dport", "eth", "vlan", "vlan-neq", "dscp",
    "icmp-type", "icmp-code", "pkt-len", "mpls", "isid", "isid-neq",
    "tcp-flags", "vlan-pcp", "vlan-ftype", "inner-vlan", "tcp-win",
    "tcp-doff", "ecn", "log", "log-id",
    "rate-bps", "rate-pps", "frag-op", "frag", "payload", "ct", "sched",
    "remark-dscp", "redirect-if", "src-ugrp", "dst-ugrp", "src-dgrp",
    "dst-dgrp", "app-grp", "smac-set", "dmac-set", "src-pfx-set",
    "dst-pfx-set", "sport-set", "dport-set", "proto-set", "icmp-set",
    "smac", "dmac", "src4-mask", "dst4-mask", "src6-mask", "dst6-mask",
    "ipv6-flow", "icmp-rest", "mpls-tc", "mpls-bos", "mpls-ttl",
})
_ACL_RULE_DEL_KEYS = frozenset({"acl", "seq", "dir", "stage", "if"})
_ACL_DEF_ACTIONS = frozenset({"permit-inspect", "permit-bypass", "drop", "reject"})
_ACL_FRAG_ACTIONS = frozenset({"drop", "permit-inspect"})
_ACL_DIRS = frozenset({"ingress", "egress"})
_ACL_STAGES = frozenset({"pre", "post"})
_SERVICE_ROLES = frozenset({"server", "client", "both", "one-way"})
_VALID_FORMATS = frozenset({"text", "json", "jsonl", "table"})

_FORBIDDEN_SUBSTRINGS = (";", "&&", "||", "`", "$(", ">", "<", "\\")
_PERSIST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,15}$")
_GEN_RE = re.compile(r"^[0-9]{1,20}$")
_U64_DEC_RE = re.compile(r"^[0-9]{1,20}$")
_MGMT_KV_RE = re.compile(r"\b(mgmt[_-][A-Za-z0-9_-]+|persist[_-]id)=([^\s]+)")
_ERRNO_RE = re.compile(r"\[Errno\s+\d+\]\s*", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")

_ALLOWED_EXEC_KEYS = frozenset({"command", "dry_run", "confirm_destructive", "generation"})


class CliError(Exception):
    """Structured error raised by CLI parsing, RBAC, confirmation, or dispatch."""

    def __init__(
        self,
        status: int,
        code: str,
        detail: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = int(status)
        self.code = str(code)
        self.detail = str(detail)
        self.extra: dict[str, Any] = dict(extra) if extra else {}


def _entry(
    group: str,
    verb: str,
    usage: str,
    summary: str,
    lifecycle: str,
    auth_tier: str,
    *,
    subverbs: list[str] | None = None,
    mutating: bool = False,
    destructive: bool = False,
    sensitive: bool = False,
    arg_hints: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": f"{group}.{verb}",
        "group": group,
        "verb": verb,
        "subverbs": list(subverbs) if subverbs else [],
        "usage": usage,
        "summary": summary,
        "lifecycle": lifecycle,
        "auth_tier": auth_tier,
        "mutating": bool(mutating),
        "destructive": bool(destructive),
        "sensitive": bool(sensitive),
        "arg_hints": list(arg_hints) if arg_hints else [],
    }


CLI_CATALOG: list[dict[str, Any]] = [
    # ---- inspect (read-only) ----
    _entry(
        "inspect", "status",
        "inspect status",
        "Show daemon health and dataplane state",
        "read", "RO",
    ),
    _entry(
        "inspect", "kernel",
        "inspect kernel",
        "Show XDP mode, BPF prog, and map stats",
        "read", "RO",
    ),
    _entry(
        "inspect", "config",
        "inspect config [running|candidate] [--redact]",
        "Show running or candidate config",
        "read", "RO",
        subverbs=["running", "candidate"],
        sensitive=True,
        arg_hints=["running", "candidate", "--redact"],
    ),
    _entry(
        "inspect", "diff",
        "inspect diff [--source running] [--target candidate]",
        "Show running vs. candidate changes",
        "read", "RO",
        arg_hints=["--source", "--target", "running", "candidate"],
    ),
    _entry(
        "inspect", "services",
        "inspect services [running|candidate]",
        "List protected service definitions",
        "read", "RO",
        subverbs=["running", "candidate"],
        arg_hints=["running", "candidate"],
    ),
    _entry(
        "inspect", "interfaces",
        "inspect interfaces",
        "List host NICs and XDP/TC state",
        "read", "RO",
    ),
    _entry(
        "inspect", "traffic",
        "inspect traffic [directional|detail [--interval <ms>] [--once]]",
        "Show aggregate, directional, or detailed traffic counters",
        "read", "RO",
        subverbs=["directional", "detail"],
        arg_hints=["directional", "detail", "--interval", "--once"],
    ),
    _entry(
        "inspect", "latency",
        "inspect latency [detail [--interval <ms>] [--once]]",
        "Show passive/active latency percentiles or history",
        "read", "RO",
        subverbs=["detail"],
        arg_hints=["detail", "--interval", "--once"],
    ),
    _entry(
        "inspect", "ddos",
        "inspect ddos <status|sources|mode>",
        "Show ML detection status, sources, or modes",
        "read", "RO",
        subverbs=["status", "sources", "mode"],
        arg_hints=["status", "sources", "mode"],
    ),
    _entry(
        "inspect", "blocks",
        "inspect blocks [count]",
        "List active blocks or block count",
        "read", "RO",
        subverbs=["count"],
        arg_hints=["count"],
    ),
    _entry(
        "inspect", "revisions",
        "inspect revisions [list | show <rev> [services]]",
        "List or show archived config revisions",
        "read", "RO",
        subverbs=["list", "show"],
        arg_hints=["list", "show", "services"],
    ),
    _entry(
        "inspect", "acl",
        "inspect acl <policy [running|candidate|effective|--effective] | stats [offset=N limit=M] | analyze [candidate|running] | logs [after_seq=N limit=M]>",
        "Show ACL policy, stats, analysis, or logs",
        "read", "RO",
        subverbs=["policy", "stats", "analyze", "logs"],
        arg_hints=[
            "policy", "stats", "analyze", "logs", "running", "candidate",
            "effective", "--effective", "offset=", "limit=", "after_seq=",
        ],
    ),
    _entry(
        "inspect", "confirm-probe",
        "inspect confirm-probe",
        "Show pending TCP confirm-probe state",
        "read", "OPS",
    ),
    _entry(
        "inspect", "running",
        "inspect running",
        "Show active transaction and lock state",
        "read", "RO",
    ),
    _entry(
        "inspect", "identity",
        "inspect identity",
        "Show daemon instance and boot IDs",
        "read", "RO",
    ),
    _entry(
        "inspect", "tcp-observer",
        "inspect tcp-observer",
        "Show cgroup sock_ops TCP observer state",
        "read", "RO",
    ),
    _entry(
        "inspect", "storage",
        "inspect storage",
        "Show storage paths and persistence state",
        "read", "RO",
    ),

    # ---- ddos (staged candidate configuration) ----
    _entry(
        "ddos", "mode",
        "ddos mode <observe|enforce>",
        "Set observe (ADMIN) or enforce dataplane mode",
        "staged", "OPS",
        subverbs=["observe", "enforce"],
        mutating=True,
        arg_hints=["observe", "enforce"],
    ),
    _entry(
        "ddos", "detection-mode",
        "ddos detection-mode <macro-only|two-tier|shadow>",
        "Set two-tier detection mode",
        "staged", "OPS",
        subverbs=["macro-only", "two-tier", "shadow"],
        mutating=True,
        arg_hints=["macro-only", "two-tier", "shadow"],
    ),
    _entry(
        "ddos", "macro-engine",
        "ddos macro-engine <r-plus|hst|loda>",
        "Select active macro anomaly engine",
        "staged", "OPS",
        subverbs=["r-plus", "hst", "loda"],
        mutating=True,
        arg_hints=["r-plus", "hst", "loda"],
    ),
    _entry(
        "ddos", "rebaseline",
        "ddos rebaseline",
        "Trigger macro and micro rebaseline",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "window-ms",
        "ddos window-ms <100..60000>",
        "Set telemetry detection window (ms)",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "flag",
        "ddos flag <name> <0|1>",
        "Toggle dataplane behavior flags",
        "staged", "OPS",
        subverbs=[
            "challenge", "udp-defdrop", "drop-unsup", "strict-sockets",
            "host-dnat", "ipv6-guard", "ipv6-multicast", "blind-egress",
        ],
        mutating=True,
        arg_hints=[
            "challenge", "udp-defdrop", "drop-unsup", "strict-sockets",
            "host-dnat", "ipv6-guard", "ipv6-multicast", "blind-egress", "0", "1",
        ],
    ),
    _entry(
        "ddos", "gcra",
        "ddos gcra <target> [<class>] <rate> <burst>",
        "Set GCRA rate and burst limits",
        "staged", "OPS",
        subverbs=[
            "l1v", "l1u", "l2", "l3", "l4", "arp-known", "dns-unmatched",
            "icmp-error", "icmp-unpaired", "ipv4-frag", "challenge", "probation-rl",
        ],
        mutating=True,
        arg_hints=[
            "l1v", "l1u", "l2", "l3", "l4", "arp-known", "dns-unmatched",
            "icmp-error", "icmp-unpaired", "ipv4-frag", "challenge", "probation-rl",
            "arp", "icmp", "tcp", "udp", "dns",
        ],
    ),
    _entry(
        "ddos", "floor",
        "ddos floor <class> <pps>",
        "Set baseline PPS floor per class",
        "staged", "OPS",
        subverbs=["arp", "icmp", "tcp", "udp", "dns"],
        mutating=True,
        arg_hints=["arp", "icmp", "tcp", "udp", "dns"],
    ),
    _entry(
        "ddos", "reserve",
        "ddos reserve <class> <pps>",
        "Set verified-traffic reserve per class",
        "staged", "OPS",
        subverbs=["arp", "icmp", "tcp", "udp", "dns"],
        mutating=True,
        arg_hints=["arp", "icmp", "tcp", "udp", "dns"],
    ),
    _entry(
        "ddos", "ttl",
        "ddos ttl <verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host> <seconds>",
        "Set mitigation or verification TTL (s)",
        "staged", "OPS",
        subverbs=[
            "verified", "block-min", "block-max", "probation",
            "micro-probation", "micro-block", "micro-ver-host",
        ],
        mutating=True,
        arg_hints=[
            "verified", "block-min", "block-max", "probation",
            "micro-probation", "micro-block", "micro-ver-host",
        ],
    ),
    _entry(
        "ddos", "flow-idle",
        "ddos flow-idle <seconds>",
        "Set idle flow expiration timeout (s)",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "settle-ms",
        "ddos settle-ms <ms>",
        "Set attach or rebaseline settle window",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "hh",
        "ddos hh <class> min <pkts> | mult <value>",
        "Set heavy-hitter threshold or multiplier",
        "staged", "OPS",
        subverbs=["arp", "icmp", "tcp", "udp", "dns", "mult"],
        mutating=True,
        arg_hints=["arp", "icmp", "tcp", "udp", "dns", "min", "mult"],
    ),
    _entry(
        "ddos", "escalate",
        "ddos escalate <windows>",
        "Set defense escalation window count",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "l3-scale",
        "ddos l3-scale <normal|suspect|attack> <permille>",
        "Set L3 scaling permille per defense level",
        "staged", "OPS",
        subverbs=["normal", "suspect", "attack"],
        mutating=True,
        arg_hints=["normal", "suspect", "attack"],
    ),
    _entry(
        "ddos", "overload",
        "ddos overload <pps> <factor> | off",
        "Set CPU overload sketch sampling",
        "staged", "OPS",
        subverbs=["off"],
        mutating=True,
        arg_hints=["off"],
    ),
    _entry(
        "ddos", "management",
        "ddos management <src> <dst> <port> <pps> <burst> | off",
        "Set management bypass reserve (ADMIN)",
        "staged", "ADMIN",
        subverbs=["off"],
        mutating=True,
        sensitive=True,
        arg_hints=["off"],
    ),
    _entry(
        "ddos", "tcp-cps",
        "ddos tcp-cps <dst> <port> <cps> <burst> | <dst> <port> off",
        "Set per-service TCP CPS limit",
        "staged", "OPS",
        subverbs=["off"],
        mutating=True,
        arg_hints=["off"],
    ),
    _entry(
        "ddos", "ip",
        "ddos ip <protected|gateway|outside-net|outside-mask|inside-net|inside-mask> <ipv4>",
        "Set protected (ADMIN), gateway (ADMIN), or topology IPv4",
        "staged", "OPS",
        subverbs=[
            "protected", "gateway", "outside-net",
            "outside-mask", "inside-net", "inside-mask",
        ],
        mutating=True,
        arg_hints=[
            "protected", "gateway", "outside-net",
            "outside-mask", "inside-net", "inside-mask",
        ],
    ),
    _entry(
        "ddos", "allow",
        "ddos allow <idx> <net> <mask>",
        "Set bogon allowlist slot entry",
        "staged", "OPS",
        mutating=True,
    ),
    _entry(
        "ddos", "refl-port",
        "ddos refl-port <idx> <port>",
        "Set reflection amplification UDP port",
        "staged", "OPS",
        mutating=True,
    ),

    # ---- acl (staged + live) ----
    _entry(
        "acl", "rule",
        "acl rule <add|del> seq=<N> [acl=<id>] [dir=ingress|egress] [stage=pre|post] [if=<if|global>] [act=...] [match keys...]",
        "Add or delete a candidate ACL rule",
        "staged", "OPS",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=[
            "add", "del", "acl=", "seq=", "dir=", "stage=", "if=", "act=",
            "src=", "dst=", "l3=", "v6ext=", "proto=", "sport=", "dport=",
            "eth=", "vlan=", "vlan-neq=", "dscp=", "icmp-type=", "icmp-code=",
            "pkt-len=", "mpls=", "isid=", "isid-neq=", "tcp-flags=",
            "vlan-pcp=", "vlan-ftype=", "inner-vlan=", "tcp-win=", "tcp-doff=",
            "ecn=", "log=", "log-id=", "rate-bps=", "rate-pps=", "frag-op=",
            "frag=", "payload=", "ct=", "sched=", "remark-dscp=", "redirect-if=",
            "src-ugrp=", "dst-ugrp=", "src-dgrp=", "dst-dgrp=", "app-grp=",
            "smac-set=", "dmac-set=", "src-pfx-set=", "dst-pfx-set=",
            "sport-set=", "dport-set=", "proto-set=", "icmp-set=", "smac=",
            "dmac=", "src4-mask=", "dst4-mask=", "src6-mask=", "dst6-mask=",
            "ipv6-flow=", "icmp-rest=", "mpls-tc=", "mpls-bos=", "mpls-ttl=",
        ],
    ),
    _entry(
        "acl", "default-action",
        "acl default-action <ingress|egress> <pre|post> <if|global> <permit-inspect|permit-bypass|drop|reject>",
        "Set default action on ACL miss",
        "staged", "OPS",
        subverbs=["ingress", "egress"],
        mutating=True,
        arg_hints=[
            "ingress", "egress", "pre", "post", "global", "outside", "inside",
            "permit-inspect", "permit-bypass", "drop", "reject",
        ],
    ),
    _entry(
        "acl", "frag-miss-action",
        "acl frag-miss-action <ingress|egress> <pre|post> <if|global> <drop|permit-inspect>",
        "Set action for unhandled fragments",
        "staged", "OPS",
        subverbs=["ingress", "egress"],
        mutating=True,
        arg_hints=[
            "ingress", "egress", "pre", "post", "global", "outside", "inside",
            "drop", "permit-inspect",
        ],
    ),
    _entry(
        "acl", "static-block",
        "acl static-block <add|del> <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>",
        "Add or delete staged static block",
        "staged", "ADMIN",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=["add", "del", "any", "tcp", "udp", "tcp-udp", "icmp-echo"],
    ),
    _entry(
        "acl", "attach",
        "acl attach <set|del> dir=<ingress|egress> hook=<xdp|tc> stage=<pre|post> if=<if|global> [acls=<id,...>] [global-first=0|1] [def-act=...]",
        "Bind or unbind an ACL hook chain",
        "staged", "OPS",
        subverbs=["set", "del"],
        mutating=True,
        arg_hints=["set", "del", "dir=", "hook=", "stage=", "if=", "acls=", "global-first=", "def-act="],
    ),
    _entry(
        "acl", "set",
        "acl set <pfx4|pfx6|port|proto> <add|del|clear> <0-63> [vals...] [--cascade]",
        "Manage prefix, port, or protocol sets",
        "staged", "OPS",
        subverbs=["pfx4", "pfx6", "port", "proto"],
        mutating=True,
        arg_hints=["pfx4", "pfx6", "port", "proto", "add", "del", "clear", "--cascade"],
    ),
    _entry(
        "acl", "aux",
        "acl aux <mac-set|icmp-tc|ep-app> <add|del> <0-63> <params...> [--cascade]",
        "Manage MAC, ICMP, or endpoint-app sets",
        "staged", "OPS",
        subverbs=["mac-set", "icmp-tc", "ep-app"],
        mutating=True,
        arg_hints=[
            "mac-set", "icmp-tc", "ep-app", "add", "del", "mac=", "family=",
            "type=", "code=", "proto=", "port=", "ip=", "ttl=", "--cascade",
        ],
    ),
    _entry(
        "acl", "fqdn",
        "acl fqdn <add <host> pfx-set=<0-63> [family=v4|v6] [ttl=S] [--allow-private] | del <host> [--cascade]>",
        "Bind or remove dynamic FQDN aliases",
        "staged", "OPS",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=["add", "del", "pfx-set=", "family=", "ttl=", "--allow-private", "--cascade"],
    ),
    _entry(
        "acl", "ep4",
        "acl ep4 <add|del> <cidr4> [ugrp=M] [dgrp=M] [ttl=S]",
        "Manage static IPv4 endpoint groups",
        "staged", "OPS",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=["add", "del", "ugrp=", "dgrp=", "ttl="],
    ),
    _entry(
        "acl", "ep6",
        "acl ep6 <add|del> <cidr6> [ugrp=M] [dgrp=M] [ttl=S]",
        "Manage static IPv6 endpoint groups",
        "staged", "OPS",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=["add", "del", "ugrp=", "dgrp=", "ttl="],
    ),
    _entry(
        "acl", "ep-session",
        "acl ep-session <add|del|revoke> <ip4>[/<plen>] [ugrp=M] [dgrp=M] [ttl=S]",
        "Update or revoke live IPv4 sessions",
        "live", "OPS",
        subverbs=["add", "del", "revoke"],
        mutating=True,
        arg_hints=["add", "del", "revoke", "ugrp=", "dgrp=", "ttl="],
    ),
    _entry(
        "acl", "schedule",
        "acl schedule <set <0-63> days=<mask> start=<HH:MM> end=<HH:MM> [tz=UTC] [overnight=next-day] [name=S] | del <0-63> [--cascade]>",
        "Define or delete UTC ACL schedules",
        "staged", "OPS",
        subverbs=["set", "del"],
        mutating=True,
        arg_hints=["set", "del", "days=", "start=", "end=", "tz=UTC", "overnight=next-day", "name=", "--cascade"],
    ),
    _entry(
        "acl", "sched-mask",
        "acl sched-mask <u64-mask>",
        "Override live active schedule bitmask",
        "live", "OPS",
        mutating=True,
    ),
    _entry(
        "acl", "clear",
        "acl clear",
        "Clear all candidate ACL objects (ADMIN)",
        "staged", "ADMIN",
        mutating=True,
        destructive=True,
    ),

    # ---- net (live attachment + staged services) ----
    _entry(
        "net", "attach",
        "net attach <out_if> [<in_if>] [--xdp-mode auto|native|generic] [--strict-offload]",
        "Attach XDP/TC programs to interfaces",
        "live", "OPS",
        mutating=True,
        arg_hints=["--xdp-mode", "auto", "native", "generic", "--strict-offload"],
    ),
    _entry(
        "net", "detach",
        "net detach",
        "Detach XDP/TC programs (ADMIN)",
        "live", "ADMIN",
        mutating=True,
        destructive=True,
    ),
    _entry(
        "net", "topology",
        "net topology <show | set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]>",
        "Show or set startup packet-path topology (writes require Admin)",
        "live", "ADMIN",
        subverbs=["show", "set"],
        mutating=True,
        arg_hints=["show", "set", "standby", "host", "inline", "--xdp-mode", "auto", "native", "generic", "--restart"],
    ),
    _entry(
        "net", "service",
        "net service <add <ip> <port> <tcp|udp> <server|client|both|one-way> | del <ip> <port> <tcp|udp>>",
        "Add or delete protected services",
        "staged", "OPS",
        subverbs=["add", "del"],
        mutating=True,
        arg_hints=["add", "del", "tcp", "udp", "server", "client", "both", "one-way"],
    ),
    _entry(
        "net", "probe",
        "net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]",
        "Control optional active service latency probe (default off)",
        "live", "OPS",
        subverbs=["enable", "disable", "status"],
        mutating=True,
        arg_hints=["enable", "disable", "status", "--interval", "--timeout"],
    ),

    # ---- block (live operational mitigation) ----
    _entry(
        "block", "add",
        "block add <ip> <icmp|tcp|udp|dns|all> [TTL_S | --ttl S]",
        "Block an IPv4 source with TTL",
        "live", "OPS",
        mutating=True,
        arg_hints=["icmp", "tcp", "udp", "dns", "all", "--ttl"],
    ),
    _entry(
        "block", "del",
        "block del <ip> <icmp|tcp|udp|dns|all>",
        "Remove a live IPv4 source block",
        "live", "OPS",
        mutating=True,
        arg_hints=["icmp", "tcp", "udp", "dns", "all"],
    ),
    _entry(
        "block", "multi-add",
        "block multi-add <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any> <TTL_S | --ttl S>",
        "Add live multi-port 5-tuple block (legacy; disabled)",
        "live", "OPS",
        mutating=True,
        arg_hints=["tcp", "udp", "tcp-udp", "icmp-echo", "any", "--ttl"],
    ),
    _entry(
        "block", "multi-del",
        "block multi-del <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>",
        "Remove live multi-port 5-tuple block (legacy; disabled)",
        "live", "OPS",
        mutating=True,
        arg_hints=["tcp", "udp", "tcp-udp", "icmp-echo", "any"],
    ),
    _entry(
        "block", "v4-add",
        "block v4-add <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any> [TTL_S | --ttl S]",
        "Add live IPv4 host or subnet block",
        "live", "OPS",
        mutating=True,
        arg_hints=["any", "tcp", "udp", "tcp-udp", "icmp-echo", "--ttl"],
    ),
    _entry(
        "block", "v4-del",
        "block v4-del <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any>",
        "Remove live IPv4 host or subnet block",
        "live", "OPS",
        mutating=True,
        arg_hints=["any", "tcp", "udp", "tcp-udp", "icmp-echo"],
    ),
    _entry(
        "block", "v6-add",
        "block v6-add <ipv6[/64|/128]> [TTL_S | --ttl S]",
        "Add live IPv6 /64 or /128 block",
        "live", "OPS",
        mutating=True,
        arg_hints=["--ttl"],
    ),
    _entry(
        "block", "v6-del",
        "block v6-del <ipv6[/64|/128]>",
        "Remove live IPv6 /64 or /128 block",
        "live", "OPS",
        mutating=True,
    ),

    # ---- tx (RFC 6241 candidate -> running transactions) ----
    _entry(
        "tx", "lock",
        "tx lock [ttl=S | --ttl S]",
        "Acquire exclusive candidate datastore lock",
        "tx", "OPS",
        mutating=True,
        arg_hints=["ttl=", "--ttl"],
    ),
    _entry(
        "tx", "unlock",
        "tx unlock [--discard-dirty]",
        "Release candidate lock (--discard-dirty requires ADMIN)",
        "tx", "OPS",
        mutating=True,
        arg_hints=["--discard-dirty"],
    ),
    _entry(
        "tx", "stage",
        "tx stage <generation> <SET cmd1|SET cmd2|...>",
        "Stage atomic SET batch by generation",
        "tx", "OPS",
        mutating=True,
    ),
    _entry(
        "tx", "validate",
        "tx validate [IF <generation>]",
        "Dry-run compile and validate candidate",
        "tx", "RO",
        mutating=False,
        arg_hints=["IF"],
    ),
    _entry(
        "tx", "commit",
        "tx commit [--timeout S] [--label L] [--persist [ID] | --persist-id ID] [IF <generation>]",
        "Activate candidate with rollback timer",
        "tx", "OPS",
        mutating=True,
        arg_hints=["--timeout", "--label", "--persist", "--persist-id", "IF", "mode", "observe", "enforce"],
    ),
    _entry(
        "tx", "confirm",
        "tx confirm [--persist-id ID | <persist-id>] [IF <generation>]",
        "Confirm active trial commit to disk",
        "tx", "OPS",
        mutating=True,
        arg_hints=["--persist-id", "IF"],
    ),
    _entry(
        "tx", "rollback",
        "tx rollback [--persist-id ID] [IF <generation>]",
        "Roll back unconfirmed trial commit",
        "tx", "OPS",
        mutating=True,
        arg_hints=["--persist-id", "IF"],
    ),
    _entry(
        "tx", "discard",
        "tx discard [IF <generation>]",
        "Discard uncommitted candidate changes (ADMIN)",
        "tx", "ADMIN",
        mutating=True,
        destructive=True,
        arg_hints=["IF"],
    ),
    _entry(
        "tx", "restore",
        "tx restore <revision>",
        "Stage archived revision into candidate (ADMIN)",
        "tx", "ADMIN",
        mutating=True,
        destructive=True,
    ),
    _entry(
        "tx", "cancel",
        "tx cancel [--persist-id ID] [IF <generation>]",
        "Cancel pending async commit preparation",
        "tx", "OPS",
        mutating=True,
        arg_hints=["--persist-id", "IF"],
    ),
    _entry(
        "tx", "delete-revision",
        "tx delete-revision <rev> <generation>",
        "Delete archived revision snapshot (ADMIN)",
        "tx", "ADMIN",
        mutating=True,
        destructive=True,
    ),

    # ---- help ----
    _entry(
        "help", "help",
        "help [<group>] [<verb>]",
        "Show Web CLI command reference",
        "read", "RO",
        arg_hints=["inspect", "ddos", "acl", "net", "block", "tx", "help"],
    ),
]

_CATALOG_BY_PAIR: dict[tuple[str, str], dict[str, Any]] = {
    (item["group"], item["verb"]): item for item in CLI_CATALOG
}

_WIRE_OP_BY_PAIR: dict[tuple[str, str], str] = {
    # inspect
    ("inspect", "status"): "STATUS",
    ("inspect", "kernel"): "GET kernel json",
    ("inspect", "config"): "GET running-config | GET config",
    ("inspect", "diff"): "GET diff json",
    ("inspect", "services"): "GET services | GET candidate-services",
    ("inspect", "interfaces"): "GET interfaces [json]",
    ("inspect", "traffic"): "GET traffic | GET directional-traffic",
    ("inspect", "latency"): "GET latency | GET latency-history",
    ("inspect", "ddos"): "GET ddos-status | GET ddos-sources | GET mode",
    ("inspect", "blocks"): "GET blocked | GET blocked-count",
    ("inspect", "revisions"): "REVISIONS | GET revisions json | GET revision <rev>",
    ("inspect", "acl"): "GET acl-policy | GET candidate-acl-policy | GET acl-stats | GET acl-analyze | GET acl-logs",
    ("inspect", "confirm-probe"): "GET confirm-probe",
    ("inspect", "running"): "GET running",
    ("inspect", "identity"): "GET identity",
    ("inspect", "tcp-observer"): "GET tcp-observer",
    ("inspect", "storage"): "GET storage json",
    # ddos
    ("ddos", "mode"): "SET mode",
    ("ddos", "detection-mode"): "SET detection-mode",
    ("ddos", "macro-engine"): "SET macro-engine",
    ("ddos", "rebaseline"): "SET rebaseline",
    ("ddos", "window-ms"): "SET window-ms",
    ("ddos", "flag"): "SET flag",
    ("ddos", "gcra"): "SET gcra",
    ("ddos", "floor"): "SET floor",
    ("ddos", "reserve"): "SET reserve",
    ("ddos", "ttl"): "SET ttl",
    ("ddos", "flow-idle"): "SET flow-idle",
    ("ddos", "settle-ms"): "SET settle-ms",
    ("ddos", "hh"): "SET hh",
    ("ddos", "escalate"): "SET escalate",
    ("ddos", "l3-scale"): "SET l3-scale",
    ("ddos", "overload"): "SET overload",
    ("ddos", "management"): "SET management",
    ("ddos", "tcp-cps"): "SET tcp-cps",
    ("ddos", "ip"): "SET ip",
    ("ddos", "allow"): "SET allow",
    ("ddos", "refl-port"): "SET refl-port",
    # acl
    ("acl", "rule"): "SET acl rule add | SET acl rule delete",
    ("acl", "default-action"): "SET acl def-action",
    ("acl", "frag-miss-action"): "SET acl frag-miss-action",
    ("acl", "static-block"): "SET block add | SET block delete",
    ("acl", "attach"): "SET acl attach set | SET acl attach del",
    ("acl", "set"): "SET acl set",
    ("acl", "aux"): "SET acl aux",
    ("acl", "fqdn"): "SET acl fqdn",
    ("acl", "ep4"): "SET acl ep4",
    ("acl", "ep6"): "SET acl ep6",
    ("acl", "ep-session"): "SET acl ep-session",
    ("acl", "schedule"): "SET acl schedule",
    ("acl", "sched-mask"): "SET acl sched-mask",
    ("acl", "clear"): "SET acl clear",
    # net
    ("net", "attach"): "ATTACH",
    ("net", "detach"): "DETACH",
    ("net", "topology"): "STARTUP-CONFIG",
    ("net", "service"): "SET service add | SET service delete",
    ("net", "probe"): "PROBE enable | PROBE disable | PROBE status",
    # block
    ("block", "add"): "BLOCK",
    ("block", "del"): "UNBLOCK",
    ("block", "multi-add"): "BLOCK-MULTI",
    ("block", "multi-del"): "UNBLOCK-MULTI",
    ("block", "v4-add"): "BLOCK-IPV4",
    ("block", "v4-del"): "UNBLOCK-IPV4",
    ("block", "v6-add"): "BLOCK-IPV6",
    ("block", "v6-del"): "UNBLOCK-IPV6",
    # tx
    ("tx", "lock"): "LOCK",
    ("tx", "unlock"): "UNLOCK",
    ("tx", "stage"): "STAGE",
    ("tx", "validate"): "VALIDATE",
    ("tx", "commit"): "COMMIT",
    ("tx", "confirm"): "CONFIRM",
    ("tx", "rollback"): "ROLLBACK",
    ("tx", "discard"): "DISCARD",
    ("tx", "restore"): "SET restore",
    ("tx", "cancel"): "CANCEL-COMMIT",
    ("tx", "delete-revision"): "DELETE-REVISION",
    # help
    ("help", "help"): "LOCAL",
}

_TX_LIFECYCLE_DISPLAY: dict[str, str] = {
    "lock": "staged",
    "unlock": "staged",
    "stage": "staged",
    "validate": "read-only",
    "commit": "live-runtime",
    "confirm": "live-runtime",
    "rollback": "live-runtime",
    "discard": "staged",
    "restore": "staged",
    "cancel": "live-runtime",
    "delete-revision": "staged",
}


def _lifecycle_display(entry: dict[str, Any]) -> str:
    lc = str(entry.get("lifecycle") or "")
    if lc == "read":
        return "read-only"
    if lc == "staged":
        return "staged"
    if lc == "live":
        return "live-runtime"
    if lc == "tx":
        return _TX_LIFECYCLE_DISPLAY.get(str(entry.get("verb") or ""), "transaction")
    return lc or "unknown"


def _normalize_role(role: str) -> str:
    return str(role or "").strip().lower()


def _role_allows_tier(role: str, auth_tier: str) -> bool:
    norm = _normalize_role(role)
    if auth_tier == "RO":
        return True
    if auth_tier == "OPS":
        return norm in ("operator", "admin")
    if auth_tier == "ADMIN":
        return norm == "admin"
    return False


def get_cli_catalog(role: str) -> dict[str, Any]:
    """Return the complete Web CLI command catalog annotated for the caller's RBAC role."""
    commands = [
        {**entry, "allowed_for_role": _role_allows_tier(role, entry["auth_tier"])}
        for entry in CLI_CATALOG
    ]
    return {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "version": LAPIS_VERSION,
        "groups": list(CLI_GROUPS),
        "commands": commands,
    }


def _parse_uint(token: str, lo: int, hi: int, label: str) -> int:
    if not _U64_DEC_RE.fullmatch(token):
        raise CliError(400, "invalid_cli_syntax", f"Invalid {label} '{token}' (expected integer {lo}..{hi}).")
    val = int(token)
    if val < lo or val > hi:
        raise CliError(400, "invalid_cli_syntax", f"Invalid {label} '{token}' (expected {lo}..{hi}).")
    return val


def _parse_u64_any(token: str, label: str) -> int:
    s = token.strip()
    if not s or s[0] in ("+", "-"):
        raise CliError(400, "invalid_cli_syntax", f"Invalid {label} '{token}'.")
    try:
        val = int(s, 0)
    except ValueError as exc:
        raise CliError(400, "invalid_cli_syntax", f"Invalid {label} '{token}'.") from exc
    if val < 0 or val >= 2**64:
        raise CliError(400, "invalid_cli_syntax", f"Invalid {label} '{token}' (out of uint64 range).")
    return val


def _validate_ipv4(token: str, label: str, *, nonzero: bool = False) -> str:
    try:
        addr = ipaddress.IPv4Address(token)
    except ValueError as exc:
        raise CliError(400, "invalid_cli_syntax", f"Invalid IPv4 address for {label}: '{token}'.") from exc
    if nonzero and int(addr) == 0:
        raise CliError(400, "invalid_cli_syntax", f"IPv4 address for {label} must be non-zero.")
    return str(addr)


def _validate_ipv6_or_cidr(token: str, label: str) -> str:
    if "/" in token:
        try:
            net = ipaddress.IPv6Network(token, strict=False)
        except ValueError as exc:
            raise CliError(400, "invalid_cli_syntax", f"Invalid IPv6 prefix for {label}: '{token}'.") from exc
        if net.prefixlen not in (64, 128):
            raise CliError(400, "invalid_cli_syntax", f"IPv6 prefix for {label} must be /64 or /128.")
        return token
    try:
        ipaddress.IPv6Address(token)
    except ValueError as exc:
        raise CliError(400, "invalid_cli_syntax", f"Invalid IPv6 address for {label}: '{token}'.") from exc
    return token


def _validate_persist_id(token: str) -> str:
    if not _PERSIST_ID_RE.fullmatch(token):
        raise CliError(
            400,
            "invalid_cli_syntax",
            f"Invalid persist-id '{token}' (allowed: [A-Za-z0-9._-], 1..32 chars).",
        )
    return token


def _sanitize_raw_input(raw_command: str) -> list[str]:
    if not isinstance(raw_command, str):
        raise CliError(400, "invalid_cli_syntax", "Command must be a string.")
    if len(raw_command.encode("utf-8")) > MAX_COMMAND_BYTES:
        raise CliError(
            400,
            "command_too_long",
            f"Command exceeds maximum length of {MAX_COMMAND_BYTES} bytes.",
        )
    for ch in raw_command:
        code = ord(ch)
        if ch in "\r\n\0" or code < 0x20 or code > 0x7E:
            raise CliError(
                400,
                "invalid_characters",
                "Command must contain only printable ASCII characters (0x20..0x7E).",
            )
    for bad in _FORBIDDEN_SUBSTRINGS:
        if bad in raw_command:
            raise CliError(
                400,
                "forbidden_characters",
                f"Shell metacharacter '{bad}' is not permitted in the Web CLI console.",
            )
    try:
        tokens = shlex.split(raw_command, posix=True)
    except ValueError as exc:
        raise CliError(400, "invalid_cli_syntax", f"Malformed command quoting: {exc}") from exc

    if not tokens:
        raise CliError(400, "empty_command", "Command must not be empty.")
    if len(tokens) > MAX_TOKENS:
        raise CliError(
            400,
            "command_too_many_tokens",
            f"Command exceeds maximum of {MAX_TOKENS} tokens.",
        )
    # Every token becomes one space-delimited IPC argument.
    for _tok in tokens:
        if any(_ch.isspace() or ord(_ch) < 0x20 or ord(_ch) == 0x7f for _ch in _tok):
            raise CliError(400, "invalid_cli_syntax", "Whitespace or control characters inside quoted arguments are not permitted.")
    if tokens[0] == "sudo" and len(tokens) >= 2 and tokens[1] in ("lapis", "lapisctl"):
        tokens = tokens[2:]
    elif tokens[0] in ("lapisctl", "lapis"):
        tokens = tokens[1:]
        if not tokens:
            raise CliError(400, "empty_command", "Specify a command group and verb after 'lapisctl'.")
    return tokens


def _check_forbidden_tokens(tokens: list[str]) -> None:
    for tok in tokens:
        up = tok.upper()
        lo = tok.lower()
        if up == "ACTOR":
            raise CliError(
                400,
                "unsupported_cli_command",
                "Wire prefix 'ACTOR' is managed automatically by WebUI authentication.",
            )
        if lo.startswith("@actor="):
            raise CliError(
                400,
                "unsupported_cli_command",
                "Wire prefix '@actor=' is managed automatically by WebUI authentication.",
            )
        if up == "WITH":
            raise CliError(
                400,
                "unsupported_cli_command",
                "Wire prefix 'WITH' is managed automatically by WebUI.",
            )
        if lo.startswith("file="):
            raise CliError(
                400,
                "unsupported_cli_command",
                "Server filesystem arguments ('file=') are not supported in the Web CLI console.",
            )


def _extract_global_flags(tokens: list[str]) -> tuple[list[str], dict[str, Any]]:
    rest: list[str] = []
    dry_run = False
    redact = False
    fmt = "text"
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--dry-run":
            dry_run = True
            i += 1
        elif tok == "--redact":
            redact = True
            i += 1
        elif tok == "--json":
            fmt = "json"
            i += 1
        elif tok == "--format":
            if i + 1 >= len(tokens):
                raise CliError(400, "invalid_cli_syntax", "Flag '--format' requires a value (text|json|jsonl|table).")
            val = tokens[i + 1].lower()
            if val not in _VALID_FORMATS:
                raise CliError(400, "invalid_cli_syntax", f"Unsupported --format '{tokens[i + 1]}'.")
            fmt = val
            i += 2
        elif tok.startswith("--format="):
            val = tok.split("=", 1)[1].lower()
            if val not in _VALID_FORMATS:
                raise CliError(400, "invalid_cli_syntax", f"Unsupported --format '{val}'.")
            fmt = val
            i += 1
        else:
            rest.append(tok)
            i += 1
    return rest, {"dry_run": dry_run, "redact": redact, "format": fmt}


def _parse_inspect(args: list[str], fmt: str) -> dict[str, Any]:
    if not args:
        raise CliError(400, "invalid_cli_syntax", "Usage: inspect <verb> [args...]")
    verb = args[0]
    rest = args[1:]
    is_json_fmt = fmt in ("json", "jsonl")

    no_arg_map = {
        "status": ("STATUS", "RO"),
        "kernel": ("GET kernel json", "RO"),
        "running": ("GET running", "RO"),
        "identity": ("GET identity", "RO"),
        "tcp-observer": ("GET tcp-observer", "RO"),
        "storage": ("GET storage json", "RO"),
        "confirm-probe": ("GET confirm-probe", "OPS"),
    }
    if verb in no_arg_map:
        if rest:
            raise CliError(400, "invalid_cli_syntax", f"'inspect {verb}' takes no arguments.")
        wire, tier = no_arg_map[verb]
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": f"lapisctl inspect {verb}",
            "lifecycle": "read",
            "auth_tier": tier,
            "mutating": False,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "config":
        ds = rest[0] if rest else "running"
        if len(rest) > 1 or ds not in ("running", "candidate"):
            raise CliError(400, "invalid_cli_syntax", "Usage: inspect config [running|candidate] [--redact]")
        wire = "GET config" if ds == "candidate" else "GET running-config"
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": f"lapisctl inspect config {ds}",
            "lifecycle": "read",
            "auth_tier": "RO",
            "mutating": False,
            "destructive": False,
            "sensitive": True,
        }

    if verb == "diff":
        src, dst = "running", "candidate"
        i = 0
        while i < len(rest):
            if rest[i] == "--source" and i + 1 < len(rest):
                src = rest[i + 1]
                i += 2
            elif rest[i] == "--target" and i + 1 < len(rest):
                dst = rest[i + 1]
                i += 2
            else:
                raise CliError(400, "invalid_cli_syntax", "Usage: inspect diff [--source running] [--target candidate]")
        if src != "running" or dst != "candidate":
            raise CliError(400, "invalid_cli_syntax", "inspect diff only supports --source running --target candidate.")
        return {
            "verb": verb,
            "wire_command": "GET diff json",
            "cli_equivalent": "lapisctl inspect diff --source running --target candidate",
            "lifecycle": "read",
            "auth_tier": "RO",
            "mutating": False,
            "destructive": False,
            "sensitive": True,
        }

    if verb == "services":
        ds = rest[0] if rest else "running"
        if len(rest) > 1 or ds not in ("running", "candidate"):
            raise CliError(400, "invalid_cli_syntax", "Usage: inspect services [running|candidate]")
        wire = "GET candidate-services" if ds == "candidate" else "GET services"
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": f"lapisctl inspect services {ds}",
            "lifecycle": "read",
            "auth_tier": "RO",
            "mutating": False,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "interfaces":
        if rest:
            raise CliError(400, "invalid_cli_syntax", "'inspect interfaces' takes no arguments.")
        wire = "GET interfaces json" if is_json_fmt else "GET interfaces"
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": "lapisctl inspect interfaces",
            "lifecycle": "read",
            "auth_tier": "RO",
            "mutating": False,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "traffic":
        if not rest:
            return {
                "verb": verb,
                "wire_command": "GET traffic",
                "cli_equivalent": "lapisctl inspect traffic",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest == ["directional"]:
            return {
                "verb": verb,
                "wire_command": "GET directional-traffic",
                "cli_equivalent": "lapisctl inspect traffic directional",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest == ["history"]:
            return {
                "verb": verb,
                "wire_command": "GET traffic-history",
                "cli_equivalent": "lapisctl inspect traffic history",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest in (["class"], ["classes"]):
            return {
                "verb": verb,
                "wire_command": "GET class-traffic",
                "cli_equivalent": "lapisctl inspect traffic class",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest[0] == "detail":
            i = 1
            tui_once = False
            tui_interval_ms = 1000
            cli_parts = ["lapisctl", "inspect", "traffic", "detail"]
            while i < len(rest):
                if rest[i] == "--once":
                    tui_once = True
                    cli_parts.append("--once")
                    i += 1
                elif rest[i] == "--interval" and i + 1 < len(rest):
                    ms = _parse_uint(rest[i + 1], 200, 10000, "--interval")
                    tui_interval_ms = ms
                    cli_parts.extend(["--interval", str(ms)])
                    i += 2
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: inspect traffic detail [--interval <ms>] [--once]")
            return {
                "verb": verb,
                "wire_command": "GET traffic",
                "cli_equivalent": " ".join(cli_parts),
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
                "tui_mode": "traffic",
                "tui_once": tui_once,
                "tui_interval_ms": tui_interval_ms,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: inspect traffic [directional|detail [--interval <ms>] [--once]]")

    if verb == "latency":
        if not rest:
            return {
                "verb": verb,
                "wire_command": "GET latency",
                "cli_equivalent": "lapisctl inspect latency",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest[0] == "history":
            if len(rest) == 1:
                return {
                    "verb": verb,
                    "wire_command": "GET latency-history",
                    "cli_equivalent": "lapisctl inspect latency history",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": False,
                }
            if len(rest) == 2 and rest[1] in ("combined", "passive", "active"):
                return {
                    "verb": verb,
                    "wire_command": f"GET latency-history {rest[1]}",
                    "cli_equivalent": f"lapisctl inspect latency history {rest[1]}",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": False,
                }
            raise CliError(400, "invalid_cli_args", "Usage: inspect latency history [combined|passive|active]")
        if rest[0] == "detail":
            i = 1
            tui_once = False
            tui_interval_ms = 1000
            cli_parts = ["lapisctl", "inspect", "latency", "detail"]
            while i < len(rest):
                if rest[i] == "--once":
                    tui_once = True
                    cli_parts.append("--once")
                    i += 1
                elif rest[i] == "--interval" and i + 1 < len(rest):
                    ms = _parse_uint(rest[i + 1], 200, 10000, "--interval")
                    tui_interval_ms = ms
                    cli_parts.extend(["--interval", str(ms)])
                    i += 2
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: inspect latency detail [--interval <ms>] [--once]")
            return {
                "verb": verb,
                "wire_command": "GET latency-history",
                "cli_equivalent": " ".join(cli_parts),
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
                "tui_mode": "latency",
                "tui_once": tui_once,
                "tui_interval_ms": tui_interval_ms,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: inspect latency [detail [--interval <ms>] [--once]]")

    if verb == "ddos":
        if len(rest) != 1 or rest[0] not in ("status", "sources", "mode"):
            raise CliError(400, "invalid_cli_syntax", "Usage: inspect ddos <status|sources|mode>")
        wire_map = {"status": "GET ddos-status", "sources": "GET ddos-sources", "mode": "GET mode"}
        return {
            "verb": verb,
            "wire_command": wire_map[rest[0]],
            "cli_equivalent": f"lapisctl inspect ddos {rest[0]}",
            "lifecycle": "read",
            "auth_tier": "RO",
            "mutating": False,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "blocks":
        if not rest:
            return {
                "verb": verb,
                "wire_command": "GET blocked",
                "cli_equivalent": "lapisctl inspect blocks",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if rest == ["count"]:
            return {
                "verb": verb,
                "wire_command": "GET blocked-count",
                "cli_equivalent": "lapisctl inspect blocks count",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: inspect blocks [count]")

    if verb == "revisions":
        if not rest or rest == ["list"]:
            wire = "GET revisions json" if is_json_fmt else "REVISIONS"
            return {
                "verb": verb,
                "wire_command": wire,
                "cli_equivalent": "lapisctl inspect revisions list",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if len(rest) in (2, 3) and rest[0] == "show":
            rev = _parse_uint(rest[1], 0, 2**64 - 1, "revision")
            if len(rest) == 2:
                return {
                    "verb": verb,
                    "wire_command": f"GET revision {rev}",
                    "cli_equivalent": f"lapisctl inspect revisions show {rev}",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": True,
                }
            if rest[2] == "services":
                return {
                    "verb": verb,
                    "wire_command": f"GET revision-services {rev}",
                    "cli_equivalent": f"lapisctl inspect revisions show {rev} services",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": False,
                }
        raise CliError(400, "invalid_cli_syntax", "Usage: inspect revisions [list | show <rev> [services]]")

    if verb == "acl":
        if not rest:
            raise CliError(400, "invalid_cli_syntax", "Usage: inspect acl <policy|stats|analyze|logs> [args...]")
        sub = rest[0]
        sub_args = rest[1:]
        if sub == "policy":
            view = "running"
            for tok in sub_args:
                if tok in ("running", "candidate", "effective"):
                    view = tok
                elif tok == "--effective":
                    view = "effective"
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: inspect acl policy [running|candidate|effective|--effective]")
            if view == "effective":
                wire = "GET acl-policy effective json"
            elif view == "candidate":
                wire = "GET candidate-acl-policy json"
            else:
                wire = "GET acl-policy json"
            return {
                "verb": verb,
                "wire_command": wire,
                "cli_equivalent": f"lapisctl inspect acl policy {view}",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if sub == "stats":
            norm_args: list[str] = []
            for tok in sub_args:
                if tok.startswith("offset="):
                    v = _parse_uint(tok[7:], 0, 4096, "offset")
                    norm_args.append(f"offset={v}")
                elif tok.startswith("limit="):
                    v = _parse_uint(tok[6:], 1, 4096, "limit")
                    norm_args.append(f"limit={v}")
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: inspect acl stats [offset=N] [limit=M]")
            suffix = (" " + " ".join(norm_args)) if norm_args else ""
            return {
                "verb": verb,
                "wire_command": f"GET acl-stats{suffix}",
                "cli_equivalent": f"lapisctl inspect acl stats{suffix}",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if sub == "analyze":
            if not sub_args:
                return {
                    "verb": verb,
                    "wire_command": "GET acl-analyze",
                    "cli_equivalent": "lapisctl inspect acl analyze",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": False,
                }
            if len(sub_args) == 1 and sub_args[0] in ("candidate", "running"):
                return {
                    "verb": verb,
                    "wire_command": f"GET acl-analyze {sub_args[0]}",
                    "cli_equivalent": f"lapisctl inspect acl analyze {sub_args[0]}",
                    "lifecycle": "read",
                    "auth_tier": "RO",
                    "mutating": False,
                    "destructive": False,
                    "sensitive": False,
                }
            raise CliError(400, "invalid_cli_syntax", "Usage: inspect acl analyze [candidate|running]")
        if sub == "logs":
            norm_args = []
            for tok in sub_args:
                if tok.startswith("after_seq=") or tok.startswith("after-seq="):
                    v = _parse_uint(tok[10:], 0, 2**64 - 1, "after_seq")
                    norm_args.append(f"after_seq={v}")
                elif tok.startswith("limit="):
                    v = _parse_uint(tok[6:], 1, 512, "limit")
                    norm_args.append(f"limit={v}")
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: inspect acl logs [after_seq=N] [limit=M]")
            suffix = (" " + " ".join(norm_args)) if norm_args else ""
            return {
                "verb": verb,
                "wire_command": f"GET acl-logs{suffix}",
                "cli_equivalent": f"lapisctl inspect acl logs{suffix}",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", f"Unknown inspect acl subcommand '{sub}'.")

    raise CliError(400, "invalid_cli_syntax", f"Unknown inspect verb '{verb}'.")


def _parse_ddos(args: list[str]) -> dict[str, Any]:
    if not args:
        raise CliError(400, "invalid_cli_syntax", "Usage: ddos <verb> [args...]")
    verb = args[0]
    rest = args[1:]

    if verb == "rebaseline":
        if rest:
            raise CliError(400, "invalid_cli_syntax", "'ddos rebaseline' takes no arguments.")
        return {
            "verb": verb,
            "wire_command": "SET rebaseline",
            "cli_equivalent": "lapisctl ddos rebaseline",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "mode":
        if len(rest) != 1 or rest[0] not in ("observe", "enforce"):
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos mode <observe|enforce>")
        is_observe = rest[0] == "observe"
        return {
            "verb": verb,
            "wire_command": f"SET mode {rest[0]}",
            "cli_equivalent": f"lapisctl ddos mode {rest[0]}",
            "lifecycle": "staged",
            "auth_tier": "ADMIN" if is_observe else "OPS",
            "mutating": True,
            "destructive": is_observe,
            "sensitive": False,
        }

    if verb == "detection-mode":
        if len(rest) != 1 or rest[0] not in ("macro-only", "two-tier", "shadow"):
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos detection-mode <macro-only|two-tier|shadow>")
        return {
            "verb": verb,
            "wire_command": f"SET detection-mode {rest[0]}",
            "cli_equivalent": f"lapisctl ddos detection-mode {rest[0]}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "macro-engine":
        if len(rest) != 1 or rest[0] not in ("r-plus", "hst", "loda"):
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos macro-engine <r-plus|hst|loda>")
        return {
            "verb": verb,
            "wire_command": f"SET macro-engine {rest[0]}",
            "cli_equivalent": f"lapisctl ddos macro-engine {rest[0]}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "window-ms":
        if len(rest) != 1:
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos window-ms <100..60000>")
        val = _parse_uint(rest[0], 100, 60000, "window-ms")
        return {
            "verb": verb,
            "wire_command": f"SET window-ms {val}",
            "cli_equivalent": f"lapisctl ddos window-ms {val}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "flag":
        if len(rest) != 2 or rest[0] not in _DDOS_FLAGS or rest[1] not in ("0", "1"):
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos flag <name> <0|1>")
        return {
            "verb": verb,
            "wire_command": f"SET flag {rest[0]} {rest[1]}",
            "cli_equivalent": f"lapisctl ddos flag {rest[0]} {rest[1]}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "gcra":
        if not rest:
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos gcra <target> [<class>] <rate> <burst>")
        target = rest[0]
        if target in _GCRA_CLASS_TARGETS:
            if len(rest) != 4 or rest[1] not in _CLASSES:
                raise CliError(400, "invalid_cli_syntax", "Usage: ddos gcra <l1v|l1u|l2|l3|l4> <class> <rate> <burst>")
            rate = _parse_uint(rest[2], 0, 100_000_000, "rate")
            burst = _parse_uint(rest[3], 0, 2**32 - 1, "burst")
            wire = f"SET gcra {target} {rest[1]} {rate} {burst}"
            cli_eq = f"lapisctl ddos gcra {target} {rest[1]} {rate} {burst}"
        elif target in _GCRA_GUARD_TARGETS:
            if len(rest) != 3:
                raise CliError(400, "invalid_cli_syntax", "Usage: ddos gcra <guard-target> <rate> <burst>")
            rate = _parse_uint(rest[1], 0, 100_000_000, "rate")
            burst = _parse_uint(rest[2], 0, 2**32 - 1, "burst")
            wire = f"SET gcra {target} {rate} {burst}"
            cli_eq = f"lapisctl ddos gcra {target} {rate} {burst}"
        else:
            raise CliError(400, "invalid_cli_syntax", f"Unknown gcra target '{target}'.")
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": cli_eq,
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb in ("floor", "reserve"):
        if len(rest) != 2 or rest[0] not in _CLASSES:
            raise CliError(400, "invalid_cli_syntax", f"Usage: ddos {verb} <class> <pps>")
        pps = _parse_uint(rest[1], 0, 2**32 - 1, "pps")
        return {
            "verb": verb,
            "wire_command": f"SET {verb} {rest[0]} {pps}",
            "cli_equivalent": f"lapisctl ddos {verb} {rest[0]} {pps}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "ttl":
        if len(rest) != 2 or rest[0] not in _TTL_NAMES:
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: ddos ttl <verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host> <seconds>",
            )
        sec = _parse_uint(rest[1], 0, 2**32 - 1, "seconds")
        return {
            "verb": verb,
            "wire_command": f"SET ttl {rest[0]} {sec}",
            "cli_equivalent": f"lapisctl ddos ttl {rest[0]} {sec}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb in ("flow-idle", "settle-ms", "escalate"):
        if len(rest) != 1:
            raise CliError(400, "invalid_cli_syntax", f"Usage: ddos {verb} <value>")
        val = _parse_uint(rest[0], 0, 2**32 - 1, verb)
        return {
            "verb": verb,
            "wire_command": f"SET {verb} {val}",
            "cli_equivalent": f"lapisctl ddos {verb} {val}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "hh":
        if len(rest) == 2 and rest[0] == "mult":
            val = _parse_uint(rest[1], 0, 2**32 - 1, "mult")
            return {
                "verb": verb,
                "wire_command": f"SET hh mult {val}",
                "cli_equivalent": f"lapisctl ddos hh mult {val}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        if len(rest) == 3 and rest[0] in _CLASSES and rest[1] == "min":
            val = _parse_uint(rest[2], 0, 2**32 - 1, "min")
            return {
                "verb": verb,
                "wire_command": f"SET hh {rest[0]} min {val}",
                "cli_equivalent": f"lapisctl ddos hh {rest[0]} min {val}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: ddos hh <class> min <pkts> | mult <value>")

    if verb == "l3-scale":
        if len(rest) != 2 or rest[0] not in ("normal", "suspect", "attack"):
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos l3-scale <normal|suspect|attack> <0..65535>")
        pm = _parse_uint(rest[1], 0, 65535, "permille")
        return {
            "verb": verb,
            "wire_command": f"SET l3-scale {rest[0]} {pm}",
            "cli_equivalent": f"lapisctl ddos l3-scale {rest[0]} {pm}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "overload":
        if rest == ["off"]:
            return {
                "verb": verb,
                "wire_command": "SET overload off",
                "cli_equivalent": "lapisctl ddos overload off",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        if len(rest) == 2:
            pps = _parse_uint(rest[0], 1, 2**32 - 1, "pps")
            factor = _parse_uint(rest[1], 1, 2**32 - 1, "factor")
            return {
                "verb": verb,
                "wire_command": f"SET overload {pps} {factor}",
                "cli_equivalent": f"lapisctl ddos overload {pps} {factor}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: ddos overload <pps> <factor> | off")

    if verb == "management":
        if rest == ["off"]:
            return {
                "verb": verb,
                "wire_command": "SET management off",
                "cli_equivalent": "lapisctl ddos management off",
                "lifecycle": "staged",
                "auth_tier": "ADMIN",
                "mutating": True,
                "destructive": False,
                "sensitive": True,
            }
        if len(rest) == 5:
            src = _validate_ipv4(rest[0], "management src")
            dst = _validate_ipv4(rest[1], "management dst")
            port = _parse_uint(rest[2], 1, 65535, "port")
            pps = _parse_uint(rest[3], 1, 2**32 - 1, "pps")
            burst = _parse_uint(rest[4], 1, 2**32 - 1, "burst")
            return {
                "verb": verb,
                "wire_command": f"SET management {src} {dst} {port} {pps} {burst}",
                "cli_equivalent": f"lapisctl ddos management {src} {dst} {port} {pps} {burst}",
                "lifecycle": "staged",
                "auth_tier": "ADMIN",
                "mutating": True,
                "destructive": False,
                "sensitive": True,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: ddos management <src> <dst> <port> <pps> <burst> | off")

    if verb == "tcp-cps":
        if len(rest) == 3 and rest[2] == "off":
            dst = _validate_ipv4(rest[0], "tcp-cps dst")
            port = _parse_uint(rest[1], 1, 65535, "port")
            return {
                "verb": verb,
                "wire_command": f"SET tcp-cps {dst} {port} off",
                "cli_equivalent": f"lapisctl ddos tcp-cps {dst} {port} off",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        if len(rest) == 4:
            dst = _validate_ipv4(rest[0], "tcp-cps dst")
            port = _parse_uint(rest[1], 1, 65535, "port")
            cps = _parse_uint(rest[2], 1, 2**32 - 1, "cps")
            burst = _parse_uint(rest[3], 1, 2**32 - 1, "burst")
            return {
                "verb": verb,
                "wire_command": f"SET tcp-cps {dst} {port} {cps} {burst}",
                "cli_equivalent": f"lapisctl ddos tcp-cps {dst} {port} {cps} {burst}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: ddos tcp-cps <dst> <port> <cps> <burst> | <dst> <port> off")

    if verb == "ip":
        if len(rest) != 2 or rest[0] not in _IP_KINDS:
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: ddos ip <protected|gateway|outside-net|outside-mask|inside-net|inside-mask> <ipv4>",
            )
        kind = rest[0]
        is_admin_ip = kind in ("protected", "gateway")
        addr = _validate_ipv4(rest[1], f"ddos ip {kind}", nonzero=is_admin_ip)
        return {
            "verb": verb,
            "wire_command": f"SET ip {kind} {addr}",
            "cli_equivalent": f"lapisctl ddos ip {kind} {addr}",
            "lifecycle": "staged",
            "auth_tier": "ADMIN" if is_admin_ip else "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "allow":
        if len(rest) != 3:
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos allow <idx> <net> <mask>")
        idx = _parse_uint(rest[0], 0, 3, "allow index")
        net = _validate_ipv4(rest[1], "allow net")
        mask = _validate_ipv4(rest[2], "allow mask")
        return {
            "verb": verb,
            "wire_command": f"SET allow {idx} {net} {mask}",
            "cli_equivalent": f"lapisctl ddos allow {idx} {net} {mask}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "refl-port":
        if len(rest) != 2:
            raise CliError(400, "invalid_cli_syntax", "Usage: ddos refl-port <idx> <port>")
        idx = _parse_uint(rest[0], 0, 7, "refl-port index")
        port = _parse_uint(rest[1], 0, 65535, "port")
        return {
            "verb": verb,
            "wire_command": f"SET refl-port {idx} {port}",
            "cli_equivalent": f"lapisctl ddos refl-port {idx} {port}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    raise CliError(400, "invalid_cli_syntax", f"Unknown ddos verb '{verb}'.")


def _parse_acl(args: list[str]) -> dict[str, Any]:
    if not args:
        raise CliError(400, "invalid_cli_syntax", "Usage: acl <verb> [args...]")
    verb = args[0]
    rest = args[1:]

    if verb == "import-json":
        raise CliError(
            400,
            "unsupported_cli_command",
            "'acl import-json' with server filesystem paths is not supported in the Web CLI console.",
        )

    if verb == "clear":
        if rest:
            raise CliError(400, "invalid_cli_syntax", "'acl clear' takes no arguments.")
        return {
            "verb": verb,
            "wire_command": "SET acl clear",
            "cli_equivalent": "lapisctl acl clear",
            "lifecycle": "staged",
            "auth_tier": "ADMIN",
            "mutating": True,
            "destructive": True,
            "sensitive": False,
        }

    if verb == "sched-mask":
        if len(rest) != 1:
            raise CliError(400, "invalid_cli_syntax", "Usage: acl sched-mask <u64-mask>")
        _parse_u64_any(rest[0], "sched-mask")
        return {
            "verb": verb,
            "wire_command": f"SET acl sched-mask {rest[0]}",
            "cli_equivalent": f"lapisctl acl sched-mask {rest[0]}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "default-action":
        if (
            len(rest) != 4
            or rest[0] not in _ACL_DIRS
            or rest[1] not in _ACL_STAGES
            or rest[3] not in _ACL_DEF_ACTIONS
        ):
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: acl default-action <ingress|egress> <pre|post> <if|global> <permit-inspect|permit-bypass|drop|reject>",
            )
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl def-action {tail}",
            "cli_equivalent": f"lapisctl acl default-action {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "frag-miss-action":
        if (
            len(rest) != 4
            or rest[0] not in _ACL_DIRS
            or rest[1] not in _ACL_STAGES
            or rest[3] not in _ACL_FRAG_ACTIONS
        ):
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: acl frag-miss-action <ingress|egress> <pre|post> <if|global> <drop|permit-inspect>",
            )
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl frag-miss-action {tail}",
            "cli_equivalent": f"lapisctl acl frag-miss-action {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "static-block":
        if len(rest) != 5 or rest[0] not in ("add", "del", "delete") or rest[2] not in _BLOCK_PROTOS:
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: acl static-block <add|del> <src> <tcp|udp|tcp-udp|icmp-echo> <dst> <ports|any>",
            )
        op_wire = "add" if rest[0] == "add" else "delete"
        op_cli = "add" if rest[0] == "add" else "del"
        tail = " ".join(rest[1:])
        return {
            "verb": verb,
            "wire_command": f"SET block {op_wire} {tail}",
            "cli_equivalent": f"lapisctl acl static-block {op_cli} {tail}",
            "lifecycle": "staged",
            "auth_tier": "ADMIN",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "rule":
        if len(rest) < 2 or rest[0] not in ("add", "del", "delete"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl rule <add|del> seq=<N> ...")
        is_add = rest[0] == "add"
        kv_tokens = rest[1:]
        have_seq = False
        have_act = False
        for tok in kv_tokens:
            if "=" not in tok:
                raise CliError(400, "invalid_cli_syntax", f"Expected key=value token near '{tok}'.")
            key, _, val = tok.partition("=")
            if not key or not val:
                raise CliError(400, "invalid_cli_syntax", f"Expected non-empty key=value near '{tok}'.")
            if is_add:
                if key in ("log-rate", "log-sample"):
                    raise CliError(400, "invalid_cli_syntax", f"'{key}' is unsupported in dataplane.")
                if key not in _ACL_RULE_KEYS:
                    raise CliError(400, "invalid_cli_syntax", f"Unknown ACL rule key '{key}'.")
                if key == "seq":
                    have_seq = True
                elif key == "act":
                    have_act = True
            else:
                if key not in _ACL_RULE_DEL_KEYS:
                    raise CliError(400, "invalid_cli_syntax", f"Invalid key '{key}' for 'acl rule del'.")
                if key == "seq":
                    have_seq = True
        if not have_seq or (is_add and not have_act):
            msg = "acl rule add requires seq=N and act=..." if is_add else "acl rule del requires seq=N"
            raise CliError(400, "invalid_cli_syntax", msg)
        op_wire = "add" if is_add else "delete"
        op_cli = "add" if is_add else "del"
        tail = " ".join(kv_tokens)
        return {
            "verb": verb,
            "wire_command": f"SET acl rule {op_wire} {tail}",
            "cli_equivalent": f"lapisctl acl rule {op_cli} {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "attach":
        if len(rest) < 2 or rest[0] not in ("set", "del"):
            raise CliError(
                400,
                "invalid_cli_syntax",
                "Usage: acl attach <set|del> dir=<ingress|egress> hook=<xdp|tc> stage=<pre|post> if=<if|global> ...",
            )
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl attach {tail}",
            "cli_equivalent": f"lapisctl acl attach {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "set":
        if len(rest) < 3 or rest[0] not in ("pfx4", "pfx6", "port", "proto") or rest[1] not in ("add", "del", "clear"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl set <pfx4|pfx6|port|proto> <add|del|clear> <0-63> [vals...] [--cascade]")
        _parse_uint(rest[2], 0, 63, "acl set index")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl set {tail}",
            "cli_equivalent": f"lapisctl acl set {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "aux":
        if len(rest) < 3 or rest[0] not in ("mac-set", "icmp-tc", "ep-app") or rest[1] not in ("add", "del"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl aux <mac-set|icmp-tc|ep-app> <add|del> <0-63> <params...> [--cascade]")
        _parse_uint(rest[2], 0, 63, "acl aux index")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl aux {tail}",
            "cli_equivalent": f"lapisctl acl aux {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "fqdn":
        if len(rest) < 2 or rest[0] not in ("add", "del"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl fqdn <add <host> pfx-set=<0-63> ... | del <host> [--cascade]>")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl fqdn {tail}",
            "cli_equivalent": f"lapisctl acl fqdn {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb in ("ep4", "ep6"):
        if len(rest) < 2 or rest[0] not in ("add", "del"):
            raise CliError(400, "invalid_cli_syntax", f"Usage: acl {verb} <add|del> <cidr> [ugrp=M] [dgrp=M] [ttl=S]")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl {verb} {tail}",
            "cli_equivalent": f"lapisctl acl {verb} {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "ep-session":
        if len(rest) < 2 or rest[0] not in ("add", "del", "revoke"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl ep-session <add|del|revoke> <ip4>[/<plen>] [ugrp=M] [dgrp=M] [ttl=S]")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl ep-session {tail}",
            "cli_equivalent": f"lapisctl acl ep-session {tail}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "schedule":
        if len(rest) < 2 or rest[0] not in ("set", "del"):
            raise CliError(400, "invalid_cli_syntax", "Usage: acl schedule <set|del> <0-63> ...")
        _parse_uint(rest[1], 0, 63, "schedule index")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"SET acl schedule {tail}",
            "cli_equivalent": f"lapisctl acl schedule {tail}",
            "lifecycle": "staged",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    raise CliError(400, "invalid_cli_syntax", f"Unknown acl verb '{verb}'.")


def _parse_net(args: list[str]) -> dict[str, Any]:
    if not args:
        raise CliError(400, "invalid_cli_syntax", "Usage: net <attach|detach|service|probe> [args...]")
    verb = args[0]
    rest = args[1:]

    if verb == "detach":
        if rest:
            raise CliError(400, "invalid_cli_syntax", "'net detach' takes no arguments.")
        return {
            "verb": verb,
            "wire_command": "DETACH",
            "cli_equivalent": "lapisctl net detach",
            "lifecycle": "live",
            "auth_tier": "ADMIN",
            "mutating": True,
            "destructive": True,
            "sensitive": False,
        }

    if verb == "topology":
        if not rest:
            raise CliError(400, "invalid_cli_syntax", "Usage: net topology <show | set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]>")
        op = rest[0]
        sub = rest[1:]
        if op == "show":
            if sub:
                raise CliError(400, "invalid_cli_syntax", "'net topology show' takes no extra arguments.")
            return {
                "verb": verb,
                "wire_command": "LOCAL startup-config show",
                "cli_equivalent": "lapisctl net topology show",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
                "startup_topology": {"op": "show"},
            }
        if op == "set":
            if not sub:
                raise CliError(400, "invalid_cli_syntax", "Usage: net topology set <standby | host <if> | inline <out_if> <in_if>> [--xdp-mode auto|native|generic] [--restart]")
            mode = sub[0]
            if mode not in ("standby", "host", "inline"):
                raise CliError(400, "invalid_cli_syntax", f"Invalid topology '{mode}' (expected standby, host, or inline).")
            xdp_mode = "auto"
            restart = False
            pos = []
            i = 1
            while i < len(sub):
                tok = sub[i]
                if tok == "--xdp-mode":
                    if i + 1 >= len(sub):
                        raise CliError(400, "invalid_cli_syntax", "Flag '--xdp-mode' requires auto|native|generic.")
                    xdp_mode = sub[i + 1]
                    i += 2
                elif tok.startswith("--xdp-mode="):
                    xdp_mode = tok.split("=", 1)[1]
                    i += 1
                elif tok == "--restart":
                    restart = True
                    i += 1
                elif tok.startswith("-"):
                    raise CliError(400, "invalid_cli_syntax", f"Unknown net topology option '{tok}'.")
                else:
                    pos.append(tok)
                    i += 1
            if xdp_mode not in ("auto", "native", "generic"):
                raise CliError(400, "invalid_cli_syntax", f"Invalid --xdp-mode '{xdp_mode}' (expected auto, native, or generic).")
            out_if = ""
            in_if = ""
            if mode == "standby":
                if pos:
                    raise CliError(400, "invalid_cli_syntax", "'net topology set standby' takes no interface arguments.")
                cli_parts = ["lapisctl", "net", "topology", "set", "standby"]
            elif mode == "host":
                if len(pos) != 1 or not _IFACE_RE.fullmatch(pos[0]) or pos[0] == "lo":
                    raise CliError(400, "invalid_cli_syntax", "Usage: net topology set host <if> [--xdp-mode auto|native|generic] [--restart]")
                out_if = pos[0]
                cli_parts = ["lapisctl", "net", "topology", "set", "host", out_if]
            else:
                if len(pos) != 2 or not _IFACE_RE.fullmatch(pos[0]) or not _IFACE_RE.fullmatch(pos[1]) or pos[0] == "lo" or pos[1] == "lo":
                    raise CliError(400, "invalid_cli_syntax", "Usage: net topology set inline <out_if> <in_if> [--xdp-mode auto|native|generic] [--restart]")
                if pos[0] == pos[1]:
                    raise CliError(400, "invalid_cli_syntax", "Outside and inside interfaces must differ.")
                out_if, in_if = pos[0], pos[1]
                cli_parts = ["lapisctl", "net", "topology", "set", "inline", out_if, in_if]
            if xdp_mode != "auto":
                cli_parts.extend(["--xdp-mode", xdp_mode])
            if restart:
                cli_parts.append("--restart")
            return {
                "verb": verb,
                "wire_command": f"LOCAL startup-config set {mode}",
                "cli_equivalent": " ".join(cli_parts),
                "lifecycle": "live",
                "auth_tier": "ADMIN",
                "mutating": True,
                "destructive": restart,
                "sensitive": False,
                "startup_topology": {
                    "op": "set",
                    "topology": mode,
                    "out_if": out_if,
                    "in_if": in_if,
                    "xdp_mode": xdp_mode,
                    "restart": restart,
                },
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: net topology <show|set> ...")

    if verb == "attach":
        ifaces: list[str] = []
        xdp_mode: str | None = None
        strict_offload = False
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--xdp-mode":
                if i + 1 >= len(rest):
                    raise CliError(400, "invalid_cli_syntax", "Flag '--xdp-mode' requires auto|native|generic.")
                xdp_mode = rest[i + 1]
                i += 2
            elif tok.startswith("--xdp-mode="):
                xdp_mode = tok.split("=", 1)[1]
                i += 1
            elif tok == "--strict-offload":
                strict_offload = True
                i += 1
            elif tok in ("auto", "native", "generic", "offload"):
                xdp_mode = tok
                i += 1
            elif tok.startswith("-"):
                raise CliError(400, "invalid_cli_syntax", f"Unknown net attach option '{tok}'.")
            else:
                if len(ifaces) >= 2:
                    raise CliError(400, "invalid_cli_syntax", "Too many interfaces for 'net attach'.")
                if not _IFACE_RE.fullmatch(tok):
                    raise CliError(400, "invalid_cli_syntax", f"Invalid interface name '{tok}'.")
                ifaces.append(tok)
                i += 1
        if not ifaces:
            raise CliError(400, "invalid_cli_syntax", "Usage: net attach <out_if> [<in_if>] [--xdp-mode auto|native|generic] [--strict-offload]")
        if xdp_mode == "offload":
            raise CliError(400, "invalid_cli_syntax", "xdp-mode 'offload' is not supported by daemon (fail-closed).")
        if xdp_mode is not None and xdp_mode not in ("auto", "native", "generic"):
            raise CliError(400, "invalid_cli_syntax", f"Invalid --xdp-mode '{xdp_mode}'.")
        wire_parts = ["ATTACH", *ifaces]
        cli_parts = ["lapisctl", "net", "attach", *ifaces]
        if xdp_mode:
            wire_parts.append(xdp_mode)
            cli_parts.extend(["--xdp-mode", xdp_mode])
        if strict_offload:
            wire_parts.append("strict-offload")
            cli_parts.append("--strict-offload")
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "service":
        if not rest:
            raise CliError(400, "invalid_cli_syntax", "Usage: net service <add|del> ...")
        op = rest[0]
        sub = rest[1:]
        if op == "add":
            if len(sub) != 4 or sub[2] not in ("tcp", "udp") or sub[3] not in _SERVICE_ROLES:
                raise CliError(400, "invalid_cli_syntax", "Usage: net service add <ip> <port> <tcp|udp> <server|client|both|one-way>")
            ip = _validate_ipv4(sub[0], "service ip")
            port = _parse_uint(sub[1], 0, 65535, "port")
            return {
                "verb": verb,
                "wire_command": f"SET service add {ip} {port} {sub[2]} {sub[3]}",
                "cli_equivalent": f"lapisctl net service add {ip} {port} {sub[2]} {sub[3]}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        if op in ("del", "delete"):
            if len(sub) != 3 or sub[2] not in ("tcp", "udp"):
                raise CliError(400, "invalid_cli_syntax", "Usage: net service del <ip> <port> <tcp|udp>")
            ip = _validate_ipv4(sub[0], "service ip")
            port = _parse_uint(sub[1], 0, 65535, "port")
            return {
                "verb": verb,
                "wire_command": f"SET service delete {ip} {port} {sub[2]}",
                "cli_equivalent": f"lapisctl net service del {ip} {port} {sub[2]}",
                "lifecycle": "staged",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: net service <add|del> ...")

    if verb == "probe":
        if not rest:
            raise CliError(400, "invalid_cli_syntax", "Usage: net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]")
        op = rest[0]
        sub = rest[1:]
        if op == "status":
            if sub:
                raise CliError(400, "invalid_cli_syntax", "'net probe status' takes no extra arguments.")
            return {
                "verb": verb,
                "wire_command": "PROBE status",
                "cli_equivalent": "lapisctl net probe status",
                "lifecycle": "read",
                "auth_tier": "RO",
                "mutating": False,
                "destructive": False,
                "sensitive": False,
            }
        if op == "disable":
            if sub:
                raise CliError(400, "invalid_cli_syntax", "'net probe disable' takes no extra arguments.")
            return {
                "verb": verb,
                "wire_command": "PROBE disable",
                "cli_equivalent": "lapisctl net probe disable",
                "lifecycle": "live",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        if op == "enable":
            iv_ms: int | None = None
            to_ms: int | None = None
            i = 0
            while i < len(sub):
                if sub[i] == "--interval" and i + 1 < len(sub):
                    iv_ms = _parse_uint(sub[i + 1], 500, 60000, "--interval")
                    i += 2
                elif sub[i] == "--timeout" and i + 1 < len(sub):
                    to_ms = _parse_uint(sub[i + 1], 100, 10000, "--timeout")
                    i += 2
                else:
                    raise CliError(400, "invalid_cli_syntax", "Usage: net probe enable [--interval <ms>] [--timeout <ms>]")
            wire_parts = ["PROBE", "enable"]
            cli_parts = ["lapisctl", "net", "probe", "enable"]
            if iv_ms is not None:
                wire_parts.append(f"interval_ms={iv_ms}")
                cli_parts.extend(["--interval", str(iv_ms)])
            if to_ms is not None:
                wire_parts.append(f"timeout_ms={to_ms}")
                cli_parts.extend(["--timeout", str(to_ms)])
            return {
                "verb": verb,
                "wire_command": " ".join(wire_parts),
                "cli_equivalent": " ".join(cli_parts),
                "lifecycle": "live",
                "auth_tier": "OPS",
                "mutating": True,
                "destructive": False,
                "sensitive": False,
            }
        raise CliError(400, "invalid_cli_syntax", "Usage: net probe <enable|disable|status> [--interval <ms>] [--timeout <ms>]")

    raise CliError(400, "invalid_cli_syntax", f"Unknown net verb '{verb}'.")


def _parse_block(args: list[str], *, role: str) -> dict[str, Any]:
    if not args:
        raise CliError(
            400,
            "invalid_cli_syntax",
            "Usage: block <add|del|multi-add|multi-del|v4-add|v4-del|v6-add|v6-del> ...",
        )
    verb = args[0]
    rest = args[1:]

    has_permanent = "--permanent" in rest
    if has_permanent and not _role_allows_tier(role, "ADMIN"):
        raise CliError(
            403,
            "admin_required",
            "Admin role is required for permanent block operations.",
            extra={"required_tier": "ADMIN", "role": _normalize_role(role)},
        )

    if verb == "add":
        pos: list[str] = []
        ttl: str | None = None
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--ttl" and i + 1 < len(rest):
                if ttl is not None:
                    raise CliError(400, "invalid_cli_syntax", "Duplicate --ttl option.")
                ttl = rest[i + 1]
                i += 2
            elif tok == "--permanent":
                raise CliError(
                    400,
                    "invalid_cli_syntax",
                    "Live 'block add' requires a bounded TTL; use 'acl static-block add' for staged permanent blocks.",
                )
            elif tok.startswith("-"):
                raise CliError(400, "invalid_cli_syntax", f"Unknown block add option '{tok}'.")
            else:
                pos.append(tok)
                i += 1
        if len(pos) < 2 or len(pos) > 3 or (len(pos) == 3 and ttl is not None):
            raise CliError(400, "invalid_cli_syntax", "Usage: block add <ip> <icmp|tcp|udp|dns|all> [TTL_S | --ttl S]")
        ip = _validate_ipv4(pos[0], "block ip")
        cls = pos[1]
        if cls not in _BLOCK_CLASSES:
            raise CliError(400, "invalid_cli_syntax", f"Invalid block class '{cls}' (expected icmp|tcp|udp|dns|all).")
        if len(pos) == 3:
            ttl = pos[2]
        wire_parts = ["BLOCK", ip, cls]
        cli_parts = ["lapisctl", "block", "add", ip, cls]
        if ttl is not None:
            ttl_val = _parse_uint(ttl, 1, 86400, "block TTL")
            wire_parts.append(str(ttl_val))
            cli_parts.extend(["--ttl", str(ttl_val)])
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "del":
        if len(rest) != 2 or rest[1] not in _BLOCK_CLASSES:
            raise CliError(400, "invalid_cli_syntax", "Usage: block del <ip> <icmp|tcp|udp|dns|all>")
        ip = _validate_ipv4(rest[0], "block ip")
        return {
            "verb": verb,
            "wire_command": f"UNBLOCK {ip} {rest[1]}",
            "cli_equivalent": f"lapisctl block del {ip} {rest[1]}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "multi-add":
        pos = []
        ttl = None
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--ttl" and i + 1 < len(rest):
                if ttl is not None:
                    raise CliError(400, "invalid_cli_syntax", "Duplicate --ttl option.")
                ttl = rest[i + 1]
                i += 2
            elif tok == "--permanent":
                raise CliError(
                    400,
                    "invalid_cli_syntax",
                    "--permanent is not supported on live 'block multi-add'; use 'acl static-block add'.",
                )
            elif tok.startswith("-"):
                raise CliError(400, "invalid_cli_syntax", f"Unknown block multi-add option '{tok}'.")
            else:
                pos.append(tok)
                i += 1
        if len(pos) < 4 or len(pos) > 5 or (len(pos) == 5 and ttl is not None):
            raise CliError(400, "invalid_cli_syntax", "Usage: block multi-add <src> <proto> <dst> <ports|any> <TTL_S | --ttl S>")
        if len(pos) == 5:
            ttl = pos[4]
        if ttl is None:
            raise CliError(400, "invalid_cli_syntax", "block multi-add requires TTL 1..86400s.")
        if pos[1] not in _BLOCK_PROTOS:
            raise CliError(400, "invalid_cli_syntax", f"Invalid protocol '{pos[1]}'.")
        ttl_val = _parse_uint(ttl, 1, 86400, "block TTL")
        return {
            "verb": verb,
            "wire_command": f"BLOCK-MULTI {pos[0]} {pos[1]} {pos[2]} {pos[3]} {ttl_val}",
            "cli_equivalent": f"lapisctl block multi-add {pos[0]} {pos[1]} {pos[2]} {pos[3]} --ttl {ttl_val}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "multi-del":
        if has_permanent:
            raise CliError(
                400,
                "invalid_cli_syntax",
                "--permanent is not supported on live 'block multi-del'; use 'acl static-block del'.",
            )
        if len(rest) != 4 or rest[1] not in _BLOCK_PROTOS:
            raise CliError(400, "invalid_cli_syntax", "Usage: block multi-del <src> <proto> <dst> <ports|any>")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"UNBLOCK-MULTI {tail}",
            "cli_equivalent": f"lapisctl block multi-del {tail}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "v4-add":
        pos = []
        ttl = None
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--ttl" and i + 1 < len(rest):
                if ttl is not None:
                    raise CliError(400, "invalid_cli_syntax", "Duplicate --ttl option.")
                ttl = rest[i + 1]
                i += 2
            elif tok == "--permanent":
                raise CliError(
                    400,
                    "invalid_cli_syntax",
                    "--permanent is not supported on live 'block v4-add'; use 'acl static-block add'.",
                )
            elif tok.startswith("-"):
                raise CliError(400, "invalid_cli_syntax", f"Unknown block v4-add option '{tok}'.")
            else:
                pos.append(tok)
                i += 1
        if len(pos) < 4 or len(pos) > 5 or (len(pos) == 5 and ttl is not None):
            raise CliError(400, "invalid_cli_syntax", "Usage: block v4-add <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any> <TTL_S | --ttl S>")
        if len(pos) == 5:
            ttl = pos[4]
        if ttl is None:
            raise CliError(400, "invalid_cli_syntax", "block v4-add requires TTL 1..86400s.")
        if pos[1] not in _BLOCK_PROTOS:
            raise CliError(400, "invalid_cli_syntax", f"Invalid protocol '{pos[1]}'.")
        ttl_val = _parse_uint(ttl, 1, 86400, "block TTL")
        return {
            "verb": verb,
            "wire_command": f"BLOCK-IPV4 {pos[0]} {pos[1]} {pos[2]} {pos[3]} {ttl_val}",
            "cli_equivalent": f"lapisctl block v4-add {pos[0]} {pos[1]} {pos[2]} {pos[3]} --ttl {ttl_val}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "v4-del":
        if len(rest) != 4 or rest[1] not in _BLOCK_PROTOS:
            raise CliError(400, "invalid_cli_syntax", "Usage: block v4-del <src|any> <tcp|udp|tcp-udp|icmp-echo> <dst> <port|any>")
        tail = " ".join(rest)
        return {
            "verb": verb,
            "wire_command": f"UNBLOCK-IPV4 {tail}",
            "cli_equivalent": f"lapisctl block v4-del {tail}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "v6-add":
        pos = []
        ttl = None
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--ttl" and i + 1 < len(rest):
                if ttl is not None:
                    raise CliError(400, "invalid_cli_syntax", "Duplicate --ttl option.")
                ttl = rest[i + 1]
                i += 2
            elif tok == "--permanent":
                raise CliError(
                    400,
                    "invalid_cli_syntax",
                    "--permanent is not supported on live 'block v6-add'; use 'acl static-block add'.",
                )
            elif tok.startswith("-"):
                raise CliError(400, "invalid_cli_syntax", f"Unknown block v6-add option '{tok}'.")
            else:
                pos.append(tok)
                i += 1
        if len(pos) < 1 or len(pos) > 2 or (len(pos) == 2 and ttl is not None):
            raise CliError(400, "invalid_cli_syntax", "Usage: block v6-add <ipv6[/64|/128]> [TTL_S | --ttl S]")
        v6 = _validate_ipv6_or_cidr(pos[0], "block v6-add")
        if len(pos) == 2:
            ttl = pos[1]
        wire_parts = ["BLOCK-IPV6", v6]
        cli_parts = ["lapisctl", "block", "v6-add", v6]
        if ttl is not None:
            ttl_val = _parse_uint(ttl, 1, 86400, "block v6 TTL")
            wire_parts.append(str(ttl_val))
            cli_parts.extend(["--ttl", str(ttl_val)])
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "v6-del":
        if len(rest) != 1:
            raise CliError(400, "invalid_cli_syntax", "Usage: block v6-del <ipv6[/64|/128]>")
        v6 = _validate_ipv6_or_cidr(rest[0], "block v6-del")
        return {
            "verb": verb,
            "wire_command": f"UNBLOCK-IPV6 {v6}",
            "cli_equivalent": f"lapisctl block v6-del {v6}",
            "lifecycle": "live",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    raise CliError(400, "invalid_cli_syntax", f"Unknown block verb '{verb}'.")


def _stage_subcmd_tier_and_flags(stmt: str) -> tuple[str, bool, bool]:
    parts = stmt.strip().split()
    if len(parts) < 2 or parts[0] != "SET":
        raise CliError(400, "invalid_cli_syntax", "Each staged statement in 'tx stage' must start with 'SET '.")
    for tok in parts:
        up = tok.upper()
        lo = tok.lower()
        if up in ("ACTOR", "WITH") or lo.startswith("@actor=") or lo.startswith("file="):
            raise CliError(400, "unsupported_cli_command", f"Token '{tok}' is not supported inside 'tx stage'.")
    if parts[1] == "acl" and len(parts) >= 3 and parts[2] == "policy-json":
        raise CliError(400, "unsupported_cli_command", "'SET acl policy-json' is not supported in the Web CLI console.")
    if parts[1] == "management":
        return "ADMIN", False, True
    if parts[1] == "block":
        return "ADMIN", False, False
    if parts[1] == "restore":
        return "ADMIN", True, False
    if parts[1] == "mode" and len(parts) >= 3 and parts[2] == "observe":
        return "ADMIN", True, False
    if parts[1] == "ip" and len(parts) >= 3 and parts[2] in ("protected", "gateway"):
        return "ADMIN", False, False
    if parts[1] == "acl" and len(parts) >= 3 and parts[2] == "clear":
        return "ADMIN", True, False
    return "OPS", False, False


def _parse_tx(args: list[str]) -> dict[str, Any]:
    if not args:
        raise CliError(400, "invalid_cli_syntax", "Usage: tx <verb> [args...]")
    verb = args[0]
    rest = args[1:]

    if verb == "batch":
        raise CliError(
            400,
            "unsupported_cli_command",
            "'tx batch' stdin streaming is not supported in the Web CLI console.",
        )

    if verb == "lock":
        ttl_s: int | None = None
        i = 0
        while i < len(rest):
            if rest[i] == "--ttl" and i + 1 < len(rest):
                ttl_s = _parse_uint(rest[i + 1], 1, 3600, "tx lock ttl")
                i += 2
            elif rest[i].startswith("ttl="):
                ttl_s = _parse_uint(rest[i][4:], 1, 3600, "tx lock ttl")
                i += 1
            else:
                raise CliError(400, "invalid_cli_syntax", "Usage: tx lock [ttl=S | --ttl S]")
        wire = f"LOCK ttl={ttl_s}" if ttl_s is not None else "LOCK"
        cli_eq = f"lapisctl tx lock --ttl {ttl_s}" if ttl_s is not None else "lapisctl tx lock"
        return {
            "verb": verb,
            "wire_command": wire,
            "cli_equivalent": cli_eq,
            "lifecycle": "tx",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "unlock":
        discard = False
        for tok in rest:
            if tok == "--discard-dirty":
                discard = True
            else:
                raise CliError(400, "invalid_cli_syntax", "Usage: tx unlock [--discard-dirty]")
        return {
            "verb": verb,
            "wire_command": "UNLOCK --discard-dirty" if discard else "UNLOCK",
            "cli_equivalent": "lapisctl tx unlock --discard-dirty" if discard else "lapisctl tx unlock",
            "lifecycle": "tx",
            "auth_tier": "ADMIN" if discard else "OPS",
            "mutating": True,
            "destructive": discard,
            "sensitive": False,
        }

    if verb == "stage":
        if len(rest) < 2:
            raise CliError(400, "invalid_cli_syntax", "Usage: tx stage <generation> <SET cmd1|SET cmd2|...>")
        gen = _parse_uint(rest[0], 0, 2**64 - 1, "generation")
        payload = " ".join(rest[1:]).strip()
        if not payload:
            raise CliError(400, "invalid_cli_syntax", "Usage: tx stage <generation> <SET cmd1|SET cmd2|...>")
        stmts = [s.strip() for s in payload.split("|")]
        if any(not s for s in stmts):
            raise CliError(400, "invalid_cli_syntax", "Empty statement in 'tx stage' pipe-separated batch.")
        tier = "OPS"
        destructive = False
        sensitive = False
        for stmt in stmts:
            st_tier, st_dest, st_sens = _stage_subcmd_tier_and_flags(stmt)
            if st_tier == "ADMIN":
                tier = "ADMIN"
            destructive = destructive or st_dest
            sensitive = sensitive or st_sens
        joined = "|".join(stmts)
        return {
            "verb": verb,
            "wire_command": f"STAGE {gen} {joined}",
            "cli_equivalent": f"lapisctl tx stage {gen} {joined}",
            "lifecycle": "tx",
            "auth_tier": tier,
            "mutating": True,
            "destructive": destructive,
            "sensitive": sensitive,
        }

    if verb in ("validate", "rollback", "discard", "cancel"):
        allow_pid = verb in ("rollback", "cancel")
        wire_verb = {
            "validate": "VALIDATE",
            "rollback": "ROLLBACK",
            "discard": "DISCARD",
            "cancel": "CANCEL-COMMIT",
        }[verb]
        pid: str | None = None
        if_gen: int | None = None
        i = 0
        while i < len(rest):
            if allow_pid and rest[i] == "--persist-id" and i + 1 < len(rest):
                pid = _validate_persist_id(rest[i + 1])
                i += 2
            elif allow_pid and rest[i].startswith("persist-id="):
                pid = _validate_persist_id(rest[i][11:])
                i += 1
            elif rest[i] == "IF" and i + 1 < len(rest):
                if_gen = _parse_uint(rest[i + 1], 0, 2**64 - 1, "generation")
                i += 2
            else:
                usage = f"Usage: tx {verb} [--persist-id ID] [IF <generation>]" if allow_pid else f"Usage: tx {verb} [IF <generation>]"
                raise CliError(400, "invalid_cli_syntax", usage)
        wire_parts = [wire_verb]
        cli_parts = ["lapisctl", "tx", verb]
        if pid is not None:
            wire_parts.append(f"persist-id={pid}")
            cli_parts.extend(["--persist-id", pid])
        if if_gen is not None:
            wire_parts.extend(["IF", str(if_gen)])
            cli_parts.extend(["IF", str(if_gen)])
        is_discard = verb == "discard"
        is_validate = verb == "validate"
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "tx",
            "auth_tier": "RO" if is_validate else ("ADMIN" if is_discard else "OPS"),
            "mutating": not is_validate,
            "destructive": is_discard,
            "sensitive": False,
        }

    if verb == "commit":
        if rest and rest[0] == "mode":
            if len(rest) == 2 and rest[1] in ("observe", "enforce"):
                is_observe = rest[1] == "observe"
                return {
                    "verb": verb,
                    "wire_command": f"COMMIT MODE {rest[1]}",
                    "cli_equivalent": f"lapisctl tx commit mode {rest[1]}",
                    "lifecycle": "tx",
                    "auth_tier": "ADMIN" if is_observe else "OPS",
                    "mutating": True,
                    "destructive": is_observe,
                    "sensitive": False,
                }
            if len(rest) == 4 and rest[1] in ("observe", "enforce") and rest[2] == "IF":
                gen = _parse_uint(rest[3], 0, 2**64 - 1, "generation")
                is_observe = rest[1] == "observe"
                return {
                    "verb": verb,
                    "wire_command": f"COMMIT MODE {rest[1]} IF {gen}",
                    "cli_equivalent": f"lapisctl tx commit mode {rest[1]} IF {gen}",
                    "lifecycle": "tx",
                    "auth_tier": "ADMIN" if is_observe else "OPS",
                    "mutating": True,
                    "destructive": is_observe,
                    "sensitive": False,
                }
            raise CliError(400, "invalid_cli_syntax", "Usage: tx commit mode <observe|enforce> [IF <generation>]")

        timeout_s: int | None = None
        label: str | None = None
        persist_flag = False
        persist_id: str | None = None
        followup_pid: str | None = None
        if_gen = None
        i = 0
        while i < len(rest):
            tok = rest[i]
            if tok == "--timeout" and i + 1 < len(rest):
                timeout_s = _parse_uint(rest[i + 1], 1, 3600, "commit timeout")
                i += 2
            elif tok == "--label" and i + 1 < len(rest):
                lbl = rest[i + 1]
                if not lbl or len(lbl) > 64 or not re.fullmatch(r"[A-Za-z0-9._:/+-]+", lbl):
                    raise CliError(400, "invalid_cli_syntax", "Invalid --label (1..64 safe token chars, no spaces or '|').")
                label = lbl
                i += 2
            elif tok == "--persist-id" and i + 1 < len(rest):
                followup_pid = _validate_persist_id(rest[i + 1])
                i += 2
            elif tok.startswith("persist-id="):
                followup_pid = _validate_persist_id(tok[11:])
                i += 1
            elif tok == "--persist":
                persist_flag = True
                if (
                    i + 1 < len(rest)
                    and not rest[i + 1].startswith("-")
                    and rest[i + 1] != "IF"
                    and not rest[i + 1].startswith("persist-id=")
                ):
                    persist_id = _validate_persist_id(rest[i + 1])
                    i += 2
                else:
                    i += 1
            elif tok == "IF" and i + 1 < len(rest):
                if_gen = _parse_uint(rest[i + 1], 0, 2**64 - 1, "generation")
                i += 2
            elif timeout_s is None and tok.isdigit():
                timeout_s = _parse_uint(tok, 1, 3600, "commit timeout")
                i += 1
            else:
                raise CliError(
                    400,
                    "invalid_cli_syntax",
                    "Usage: tx commit [--timeout S] [--label L] [--persist [ID]] [--persist-id ID] [IF <generation>]",
                )
        wire_parts = ["COMMIT"]
        cli_parts = ["lapisctl", "tx", "commit"]
        if timeout_s is not None:
            wire_parts.append(str(timeout_s))
            cli_parts.extend(["--timeout", str(timeout_s)])
        if if_gen is not None:
            wire_parts.extend(["IF", str(if_gen)])
            cli_parts.extend(["IF", str(if_gen)])
        if persist_flag:
            wire_parts.append("PERSIST")
            cli_parts.append("--persist")
            if persist_id is not None:
                wire_parts.append(persist_id)
                cli_parts.append(persist_id)
        if followup_pid is not None:
            wire_parts.append(f"persist-id={followup_pid}")
            cli_parts.extend(["--persist-id", followup_pid])
        if label is not None:
            wire_parts.extend(["LABEL", label])
            cli_parts.extend(["--label", label])
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "tx",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "confirm":
        pid = None
        if_gen = None
        i = 0
        while i < len(rest):
            if rest[i] == "--persist-id" and i + 1 < len(rest):
                pid = _validate_persist_id(rest[i + 1])
                i += 2
            elif rest[i].startswith("persist-id="):
                pid = _validate_persist_id(rest[i][11:])
                i += 1
            elif rest[i] == "IF" and i + 1 < len(rest):
                if_gen = _parse_uint(rest[i + 1], 0, 2**64 - 1, "generation")
                i += 2
            elif pid is None and not rest[i].startswith("-"):
                pid = _validate_persist_id(rest[i])
                i += 1
            else:
                raise CliError(400, "invalid_cli_syntax", "Usage: tx confirm [--persist-id ID | <id>] [IF <generation>]")
        wire_parts = ["CONFIRM"]
        cli_parts = ["lapisctl", "tx", "confirm"]
        if pid is not None:
            wire_parts.append(f"persist-id={pid}")
            cli_parts.extend(["--persist-id", pid])
        if if_gen is not None:
            wire_parts.extend(["IF", str(if_gen)])
            cli_parts.extend(["IF", str(if_gen)])
        return {
            "verb": verb,
            "wire_command": " ".join(wire_parts),
            "cli_equivalent": " ".join(cli_parts),
            "lifecycle": "tx",
            "auth_tier": "OPS",
            "mutating": True,
            "destructive": False,
            "sensitive": False,
        }

    if verb == "restore":
        if len(rest) != 1:
            raise CliError(400, "invalid_cli_syntax", "Usage: tx restore <revision>")
        rev = _parse_uint(rest[0], 0, 2**64 - 1, "revision")
        return {
            "verb": verb,
            "wire_command": f"SET restore {rev}",
            "cli_equivalent": f"lapisctl tx restore {rev}",
            "lifecycle": "tx",
            "auth_tier": "ADMIN",
            "mutating": True,
            "destructive": True,
            "sensitive": False,
            "stage_as_candidate": True,
        }

    if verb == "delete-revision":
        if len(rest) != 2:
            raise CliError(400, "invalid_cli_syntax", "Usage: tx delete-revision <rev> <generation>")
        rev = _parse_uint(rest[0], 1, 2**64 - 1, "revision")
        gen = _parse_uint(rest[1], 0, 2**64 - 1, "generation")
        return {
            "verb": verb,
            "wire_command": f"DELETE-REVISION {rev} IF {gen}",
            "cli_equivalent": f"lapisctl tx delete-revision {rev} {gen}",
            "lifecycle": "tx",
            "auth_tier": "ADMIN",
            "mutating": True,
            "destructive": True,
            "sensitive": False,
        }

    raise CliError(400, "invalid_cli_syntax", f"Unknown tx verb '{verb}'.")


def _parse_help(args: list[str]) -> dict[str, Any]:
    if len(args) > 3:
        raise CliError(400, "invalid_cli_syntax", "Usage: help [<group>] [<verb>] [<subverb>]")
    if args and args[0] not in CLI_GROUPS and args[0] != "shell":
        raise CliError(400, "invalid_cli_syntax", f"Unknown help group '{args[0]}'.")
    if len(args) >= 2 and (args[0], args[1]) not in _CATALOG_BY_PAIR:
        raise CliError(400, "invalid_cli_syntax", f"Unknown command '{args[0]} {args[1]}'.")
    if len(args) == 3:
        entry = _CATALOG_BY_PAIR[(args[0], args[1])]
        if args[2] not in entry.get("subverbs", []):
            raise CliError(400, "invalid_cli_syntax", f"Unknown subverb '{args[2]}' for '{args[0]} {args[1]}'.")
    cli_eq = "lapisctl help" + ((" " + " ".join(args)) if args else "")
    return {
        "verb": args[0] if args else "help",
        "wire_command": "LOCAL",
        "cli_equivalent": cli_eq,
        "lifecycle": "read",
        "auth_tier": "RO",
        "mutating": False,
        "destructive": False,
        "sensitive": False,
        "help_args": list(args),
    }


def _expand_prefix(token: str, choices, kind: str) -> str:
    if token in choices or token.startswith("-"):
        return token
    matches = sorted(choice for choice in choices if choice.startswith(token))
    if len(matches) > 1:
        raise CliError(400, "ambiguous_cli_prefix",
                       f"Ambiguous {kind} '{token}'. Choose: {', '.join(matches)}.")
    return matches[0] if matches else token


def _expand_repl_command(tokens: list[str]) -> list[str]:
    """Resolve the hierarchical names as the lapisctl REPL does, before RBAC."""
    help_requested = tokens[0] in ("help", "?") or tokens[-1] in ("--help", "-h", "?")
    if tokens[0] in ("help", "?"):
        tokens = tokens[1:]
    elif help_requested:
        tokens = tokens[:-1]

    if tokens:
        tokens[0] = _expand_prefix(tokens[0], CLI_GROUPS, "group")
    if len(tokens) > 1:
        verbs = [verb for group, verb in _CATALOG_BY_PAIR if group == tokens[0]]
        tokens[1] = _expand_prefix(tokens[1], verbs, "verb")
    if len(tokens) > 2:
        entry = _CATALOG_BY_PAIR.get((tokens[0], tokens[1]))
        if entry:
            tokens[2] = _expand_prefix(tokens[2], entry.get("subverbs", []), "subcommand")
    return ["help", *tokens] if help_requested else tokens


def parse_cli_command(raw_command: str, *, role: str) -> dict[str, Any]:
    """Sanitize, parse, RBAC-check, and translate a Web CLI command string."""
    tokens = _sanitize_raw_input(raw_command)
    _check_forbidden_tokens(tokens)
    rest, gflags = _extract_global_flags(tokens)
    if not rest:
        raise CliError(400, "empty_command", "Command must include a group and verb.")

    group, *subargs = _expand_repl_command(rest)

    if group == "shell":
        raise CliError(
            400,
            "unsupported_cli_command",
            "The Web CLI already provides a LAPIS prompt. Use 'use <group>' to enter a command group.",
        )

    is_tx_stage = group == "tx" and bool(subargs) and subargs[0] == "stage"
    if not is_tx_stage and any("|" in tok for tok in rest):
        raise CliError(
            400,
            "forbidden_characters",
            "Pipe character '|' is only permitted as a statement separator inside 'tx stage'.",
        )

    if group == "inspect":
        parsed = _parse_inspect(subargs, gflags["format"])
    elif group == "ddos":
        parsed = _parse_ddos(subargs)
    elif group == "acl":
        parsed = _parse_acl(subargs)
    elif group == "net":
        parsed = _parse_net(subargs)
    elif group == "block":
        parsed = _parse_block(subargs, role=role)
    elif group == "tx":
        parsed = _parse_tx(subargs)
    elif group == "help":
        parsed = _parse_help(subargs)
    else:
        raise CliError(
            400,
            "unsupported_cli_command",
            f"Unknown or unsupported command group '{group}'. Allowed groups: {', '.join(CLI_GROUPS)}.",
        )

    auth_tier = parsed["auth_tier"]
    norm_role = _normalize_role(role)
    if not _role_allows_tier(norm_role, auth_tier):
        if auth_tier == "ADMIN":
            raise CliError(
                403,
                "admin_required",
                f"Admin role is required for '{parsed['cli_equivalent']}'.",
                extra={"required_tier": "ADMIN", "role": norm_role},
            )
        raise CliError(
            403,
            "operator_required",
            f"Operator or admin role is required for '{parsed['cli_equivalent']}'.",
            extra={"required_tier": "OPS", "role": norm_role},
        )

    result: dict[str, Any] = {
        "group": group,
        "verb": parsed["verb"],
        "lifecycle": parsed["lifecycle"],
        "auth_tier": auth_tier,
        "mutating": bool(parsed["mutating"]),
        "destructive": bool(parsed["destructive"]),
        "sensitive": bool(parsed["sensitive"]),
        "dry_run": bool(gflags["dry_run"]),
        "redact": bool(gflags["redact"]),
        "format": gflags["format"],
        "wire_command": parsed["wire_command"],
        "cli_equivalent": parsed["cli_equivalent"],
        "help_args": parsed.get("help_args", []),
        "stage_as_candidate": bool(parsed.get("stage_as_candidate", False)),
    }
    if parsed.get("tui_mode"):
        result["tui_mode"] = parsed["tui_mode"]
        result["tui_once"] = bool(parsed.get("tui_once", False))
        result["tui_interval_ms"] = int(parsed.get("tui_interval_ms", 1000))
    if parsed.get("startup_topology"):
        result["startup_topology"] = parsed["startup_topology"]
    return result


def _sanitize_daemon_error(raw: str) -> str:
    text = str(raw or "").strip()
    if text.startswith("ERR "):
        text = text[4:].strip()
    elif text == "ERR":
        text = ""
    if not text:
        return "Daemon command failed."
    if "Traceback (most recent call last)" in text or "\n  File " in text:
        return "Internal daemon communication error."
    line = text.splitlines()[0].strip()
    line = _ERRNO_RE.sub("", line).strip()
    line = _PATH_RE.sub("<redacted>", line)
    return (line or "Daemon command failed.")[:512]


def _classify_daemon_error_status(raw: str) -> int:
    lo = str(raw or "").lower()
    if any(k in lo for k in ("socket not found", "connection refused", "timed out", "permission denied", "daemon stopped")):
        return 503
    if any(k in lo for k in ("conflict", "changed", "locked", "stale", "generation", "pending commit")):
        return 409
    return 400


def _redact_text(text: str) -> str:
    return _MGMT_KV_RE.sub(r"\1=[REDACTED]", text)


def _redact_data(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        field = str(obj.get("field") or obj.get("key") or "")
        sensitive_diff = field.startswith(("mgmt_", "management"))
        for k, v in obj.items():
            if k == "persist_id":
                continue
            if (isinstance(k, str) and k.startswith(("mgmt_", "mgmt-"))) or (
                sensitive_diff and k in ("old", "new", "running", "candidate", "from", "to", "value")
            ):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_data(v)
        return out
    if isinstance(obj, list):
        return [_redact_data(item) for item in obj]
    return obj


def _try_parse_json(text: str) -> Any:
    s = text.strip()
    if not s or s[0] not in ("{", "["):
        return None
    try:
        return json.loads(s)
    except (ValueError, RecursionError):
        return None


_GLOBAL_HELP_TEXT = (
    "Usage: lapisctl [OPTIONS] <group> <verb> [args...] [-- ...]\n"
    "       lapisctl [OPTIONS] <LEGACY_VERB> [args...]\n\n"
    "Options:\n"
    "  --socket PATH          Daemon Unix socket (default: /run/lapis/lapisd.sock)\n"
    "  --instance NAME        Use /run/lapis/<NAME>.sock (or LAPIS_INSTANCE env)\n"
    "  --timeout MS           Receive/send timeout in ms, 1..60000 (default: 5000)\n"
    "  --json                 JSON output (alias for --format json)\n"
    "  --format text|json|jsonl  Select output format\n"
    "  --dry-run              Validate and print wire command without connecting\n"
    "  --trace-wire           Trace wire commands/byte counts to stderr\n"
    "  --redact               Redact sensitive management fields/args\n"
    "  --canonical            Emit RFC 8785 JCS canonical JSON + RFC 5952 + config_sha256\n"
    "  --help, -h             Show help (global, group, or verb)\n"
    "  --help-json            Emit machine-readable JSON command registry\n"
    "  --                     End of options\n\n"
    "Groups:\n"
    "  inspect   Show live state, counters, and config\n"
    "  ddos      Configure staged DDoS and ML policy\n"
    "  acl       Configure ACL rules, sets, and schedules\n"
    "  net       Attach XDP interfaces and services\n"
    "  block     Manage live IP and port blocks\n"
    "  tx        Validate, commit, confirm, or roll back\n"
    "  help      Show group or command reference\n"
    "  shell     Start interactive LAPIS shell\n\n"
    "Exit codes: 0=OK, 1=daemon/runtime error, 2=CLI syntax/validation error,\n"
    "            3=tx conflict/validate fail/lock busy, 4=connect/timeout, 5=permission denied"
)


def _format_help(help_args: list[str], role: str) -> tuple[str, dict[str, Any]]:
    if not help_args:
        return _GLOBAL_HELP_TEXT, {"groups": list(CLI_GROUPS), "commands": get_cli_catalog(role)["commands"]}

    if len(help_args) == 1:
        grp = help_args[0]
        if grp == "shell":
            return (
                "Group: shell\n"
                "  shell              [read-only, RO]\n"
                "      shell"
            ), {"group": "shell", "commands": []}
        cmds = [
            {**c, "allowed_for_role": _role_allows_tier(role, c["auth_tier"])}
            for c in CLI_CATALOG
            if c["group"] == grp
        ]
        lines = [f"Group: {grp}"]
        for c in cmds:
            lc_str = _lifecycle_display(c)
            sens = ", sensitive" if c.get("sensitive") else ""
            lines.append(f"  {c['verb']:<18} [{lc_str}, {c['auth_tier']}{sens}]")
            lines.append(f"      {c['usage']}")
        return "\n".join(lines), {"group": grp, "commands": cmds}

    grp, verb = help_args[0], help_args[1]
    subverb = help_args[2] if len(help_args) >= 3 else ""
    entry = _CATALOG_BY_PAIR[(grp, verb)]
    annotated = {**entry, "allowed_for_role": _role_allows_tier(role, entry["auth_tier"])}
    lc_str = _lifecycle_display(entry)
    wire_op = _WIRE_OP_BY_PAIR.get((grp, verb), "LOCAL")
    lines = [
        entry["usage"],
        f"  Summary:   {entry['summary']}",
        f"  Lifecycle: {lc_str}",
        f"  Auth tier: {entry['auth_tier']}",
        f"  Sensitive: {'true' if entry.get('sensitive') else 'false'}",
        f"  Wire op:   {wire_op}",
    ]
    if entry.get("subverbs"):
        lines.append(f"  Subverbs:  {'|'.join(entry['subverbs'])}")
    if subverb:
        lines.append(f"  Sub-action: {subverb}")
    return "\n".join(lines), {"command": annotated}


def _safe_probe(lapis: LapisSocket, cmd: str) -> dict[str, Any]:
    try:
        reply = lapis.ok(cmd, include_actor=False)
        if isinstance(reply, dict):
            return reply
    except Exception:
        pass
    return {"ok": False, "data": "", "raw": ""}


def _decode_stream_payload(raw_data: str) -> Any:
    parsed = _try_parse_json(raw_data)
    if parsed is not None:
        return parsed
    text = str(raw_data or "").strip()
    if not text:
        return None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) == 1:
        kv = _parse_kv(lines[0])
        return kv if kv else text
    rows = [_parse_kv(ln) for ln in lines]
    if all(rows):
        return rows
    kv_all = _parse_kv(text)
    return kv_all if kv_all else text


def get_cli_banner_state(lapis: LapisSocket, sock_path: str, role: str) -> dict[str, Any]:
    """Safely probe STATUS, GET kernel json, and GET running for the CLI startup banner."""
    state: dict[str, Any] = {
        "ok": True,
        "version": LAPIS_VERSION,
        "sock_path": str(sock_path or "/run/lapis/lapisd.sock"),
        "connected": False,
        "role": _normalize_role(role) or "observer",
        "topology": "",
        "out_if": "",
        "in_if": "",
        "attached": False,
        "xdp_mode": "",
        "engine_mode": "n/a",
        "running_revision": "n/a",
        "candidate_state": "n/a",
        "pending_confirm": False,
    }

    st_reply = _safe_probe(lapis, "STATUS")
    if not st_reply.get("ok"):
        return state

    state["connected"] = True
    kv_st = _parse_kv(str(st_reply.get("data") or ""))
    topology = str(kv_st.get("topology") or "").strip() or "inline"
    attached = str(kv_st.get("attached") or "").strip() == "yes"
    out_if = str(kv_st.get("out") or "").strip()
    in_if = str(kv_st.get("in") or "").strip()
    pending_confirm = str(kv_st.get("pending_confirm") or "").strip() == "1"

    xdp_mode = ""
    xdp_out = str(kv_st.get("xdp_out") or "").strip()
    if xdp_out and xdp_out != "none":
        xdp_mode = xdp_out

    det_mode = str(kv_st.get("detection_mode") or kv_st.get("v" + "5_mode") or "").strip()
    macro_eng = str(kv_st.get("macro_engine") or "").strip()
    if det_mode and macro_eng:
        engine_mode = f"{det_mode}/{macro_eng}"
    elif det_mode:
        engine_mode = det_mode
    else:
        engine_mode = "n/a"

    k_reply = _safe_probe(lapis, "GET kernel json")
    if k_reply.get("ok"):
        kdata = _try_parse_json(str(k_reply.get("data") or ""))
        if isinstance(kdata, dict):
            if kdata.get("xdp_mode"):
                xdp_mode = str(kdata["xdp_mode"]).strip()
            if kdata.get("pending_confirm") is True:
                pending_confirm = True

    if not xdp_mode:
        xdp_mode = "active" if attached else "detached"

    running_revision = "n/a"
    dirty = False
    r_reply = _safe_probe(lapis, "GET running")
    if r_reply.get("ok"):
        kv_run = _parse_kv(str(r_reply.get("data") or ""))
        rev = str(kv_run.get("running_revision") or "").strip()
        if rev:
            running_revision = f"#{rev}"
        if str(kv_run.get("pending_confirm") or "").strip() == "1":
            pending_confirm = True
        rgen_s = str(kv_run.get("running_gen") or "").strip()
        cgen_s = str(kv_run.get("candidate_generation") or "").strip()
        if rgen_s.isdigit() and cgen_s.isdigit() and int(cgen_s) > int(rgen_s):
            dirty = True

    if pending_confirm:
        candidate_state = "pending-confirm"
    elif dirty:
        candidate_state = "dirty"
    else:
        candidate_state = "clean"

    state.update({
        "topology": topology,
        "out_if": out_if,
        "in_if": in_if,
        "attached": attached,
        "xdp_mode": xdp_mode,
        "engine_mode": engine_mode,
        "running_revision": running_revision,
        "candidate_state": candidate_state,
        "pending_confirm": pending_confirm,
    })
    return state


def collect_cli_stream_frame(
    lapis: LapisSocket,
    mode: str,
    *,
    source: str = "combined",
    interval_ms: int = 1000,
) -> dict[str, Any]:
    """Collect a single real-time TUI telemetry frame for traffic or latency detail views."""
    ts_ms = int(time.time() * 1000)
    norm_mode = str(mode or "traffic").strip().lower()
    iv_ms = int(interval_ms)

    if norm_mode == "latency":
        src = str(source or "combined").strip().lower()
        if src not in ("combined", "passive", "active"):
            src = "combined"
        lat_reply = _safe_probe(lapis, "GET latency")
        hist_reply = _safe_probe(lapis, f"GET latency-history {src}")
        connected = bool(lat_reply.get("ok") or hist_reply.get("ok"))
        return {
            "ts": ts_ms,
            "connected": connected,
            "mode": "latency",
            "source": src,
            "interval_ms": iv_ms,
            "latency": _decode_stream_payload(str(lat_reply.get("data") or "")) if lat_reply.get("ok") else None,
            "history": _decode_stream_payload(str(hist_reply.get("data") or "")) if hist_reply.get("ok") else None,
        }

    tr_reply = _safe_probe(lapis, "GET traffic")
    dir_reply = _safe_probe(lapis, "GET directional-traffic")
    cls_reply = _safe_probe(lapis, "GET class-traffic")
    hist_reply = _safe_probe(lapis, "GET traffic-history")
    mode_reply = _safe_probe(lapis, "GET mode")
    connected = bool(
        tr_reply.get("ok")
        or dir_reply.get("ok")
        or cls_reply.get("ok")
        or hist_reply.get("ok")
    )
    return {
        "ts": ts_ms,
        "connected": connected,
        "mode": "traffic",
        "interval_ms": iv_ms,
        "traffic": _decode_stream_payload(str(tr_reply.get("data") or "")) if tr_reply.get("ok") else None,
        "directional": _decode_stream_payload(str(dir_reply.get("data") or "")) if dir_reply.get("ok") else None,
        "classes": _decode_stream_payload(str(cls_reply.get("data") or "")) if cls_reply.get("ok") else None,
        "history": _decode_stream_payload(str(hist_reply.get("data") or "")) if hist_reply.get("ok") else None,
        "modes": _decode_stream_payload(str(mode_reply.get("data") or "")) if mode_reply.get("ok") else None,
    }


def _resolve_generation(lapis: LapisSocket, sock_path: str, explicit_gen: Any) -> str:
    if explicit_gen is not None:
        if type(explicit_gen) is int and explicit_gen >= 0:
            gen_s = str(explicit_gen)
        elif isinstance(explicit_gen, str) and _GEN_RE.fullmatch(explicit_gen.strip()):
            gen_s = explicit_gen.strip()
        else:
            raise CliError(422, "invalid_field", "Field 'generation' must be a non-negative integer string.")
        return gen_s

    status = _build_status_dict(lapis, sock_path)
    if not status.get("available"):
        raise CliError(
            503,
            "daemon_unavailable",
            _sanitize_daemon_error(str(status.get("daemon_error") or "Daemon is unavailable.")),
        )
    gen = str(status.get("candidate_generation") or "").strip()
    if _GEN_RE.fullmatch(gen):
        return gen

    cfg_reply = lapis.ok("GET config")
    if cfg_reply["ok"]:
        kv = _parse_kv(cfg_reply["data"])
        gen = str(kv.get("generation") or "").strip()
        if _GEN_RE.fullmatch(gen):
            return gen
    raise CliError(503, "generation_unavailable", "Unable to determine current candidate generation.")


def _resolve_instance_id(lapis: LapisSocket) -> str:
    ident = lapis.ok("GET identity")
    if ident["ok"]:
        kv = _parse_kv(ident["data"])
        iid = str(kv.get("instance_id") or "").strip()
        if OP_ID.fullmatch(iid):
            return iid
    st = lapis.ok("STATUS")
    if st["ok"]:
        kv = _parse_kv(st["data"])
        iid = str(kv.get("instance_id") or "").strip()
        if OP_ID.fullmatch(iid):
            return iid
    return ""


def _notify_mutation(handler: Any, group: str, verb: str) -> None:
    invalidate = getattr(handler, "_invalidate_samples", None)
    if callable(invalidate):
        invalidate()
    notify = getattr(handler, "_notify_sse_change", None)
    if callable(notify):
        notify(f"cli:{group}:{verb}")


def _redact_native_output(output):
    # Native JSON formats need the same field-based redaction as text responses.
    prefix = "OK " if output.startswith("OK ") else ""
    content = output.removeprefix(prefix)
    obj = _try_parse_json(content)
    if obj is not None:
        return prefix + json.dumps(_redact_data(obj), ensure_ascii=False)
    lines = []
    for line in output.splitlines():
        obj = _try_parse_json(line)
        lines.append(json.dumps(_redact_data(obj), ensure_ascii=False) if obj is not None else _redact_text(line))
    return "\n".join(lines)


def _native(handler, sock_path, args, *, parsed, actor="", dry_run=False,
            output_format="text", topology=False, restart=False):
    redact = parsed["redact"] or parsed.get("redact_sensitive", False)
    try:
        code, output = run_lapisctl(
            sock_path, args, binary=getattr(handler, "CLI_BINARY", LAPISCTL), actor=actor,
            dry_run=dry_run, output_format=output_format, restart=restart, redact=redact,
            topology_socket=startup_topology.SOCKET_PATH if topology else None,
        )
    except CliProcessError as exc:
        raise CliError(503, "lapisctl_unavailable", str(exc)) from exc

    if redact:
        output = _redact_native_output(output)
    if code:
        native = _try_parse_json(output)
        error = native.get("error", output) if isinstance(native, dict) else output
        detail = _sanitize_daemon_error(error) or "lapisctl exited without a result."
        prob_status = {2: 400, 3: 409, 4: 503, 5: 403}.get(code, _classify_daemon_error_status(error))
        raise CliError(prob_status, "daemon_error", detail, extra={"exit_code": code, "executor": "lapisctl"})
    return output


def _topology_args(config):
    args = ["net", "topology", config["op"]]
    if config["op"] == "set":
        args.append(config["topology"])
        if config["out_if"]:
            args.append(config["out_if"])
        if config["in_if"]:
            args.append(config["in_if"])
        args.extend(("--xdp-mode", config["xdp_mode"]))
        if config["restart"]:
            args.append("--restart")
    return args


def _execute_topology(handler, sock_path, config, parsed, dry_run):
    setting = config["op"] == "set"
    if sock_path != daemon_manager.LAPIS_SOCK_DEFAULT and setting and not dry_run:
        raise CliError(503, "startup_config_unavailable", "Startup topology is available for the system LAPIS daemon.")
    # A topology write always targets the installed systemd service.
    target = LAPIS_SOCK_DEFAULT if setting else sock_path
    restart = setting and config["restart"] and not dry_run
    fmt = "json" if setting and not dry_run else ("text" if parsed["format"] == "table" else parsed["format"])
    output = _native(handler, target, _topology_args(config), parsed=parsed, dry_run=dry_run,
                     output_format=fmt, topology=True, restart=restart)
    data = _try_parse_json(output)
    if setting and not dry_run and isinstance(data, dict):
        data = {"saved": data.get("saved") is True, "restarting": data.get("restarted") is True,
                "startup_config": data}
    return output, data


def execute_cli_command(
    handler: Any,
    body: dict[str, Any],
    *,
    auth_info: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Validate, authorize, and execute a Web CLI console request through lapisctl."""
    if not isinstance(body, dict):
        raise CliError(400, "invalid_body", "Request body must be a JSON object.")

    unknown = set(body) - _ALLOWED_EXEC_KEYS
    if unknown:
        raise CliError(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")

    raw_command = body.get("command")
    if not isinstance(raw_command, str) or not raw_command.strip():
        raise CliError(422, "invalid_field", "Field 'command' must be a non-empty string.")

    if "dry_run" in body and not isinstance(body["dry_run"], bool):
        raise CliError(422, "invalid_field", "Field 'dry_run' must be a boolean.")
    if "confirm_destructive" in body and not isinstance(body["confirm_destructive"], bool):
        raise CliError(422, "invalid_field", "Field 'confirm_destructive' must be a boolean.")
    if "generation" in body and body["generation"] is not None:
        g = body["generation"]
        if isinstance(g, bool) or not (
            (isinstance(g, int) and g >= 0) or (isinstance(g, str) and _GEN_RE.fullmatch(g.strip()))
        ):
            raise CliError(422, "invalid_field", "Field 'generation' must be a non-negative integer string.")

    info = auth_info if isinstance(auth_info, dict) else {}
    role = _normalize_role(str(info.get("role") or "observer"))
    actor = str(info.get("actor") or info.get("user") or role or "webui")

    parsed = parse_cli_command(raw_command, role=role)
    scopes_raw = info.get("scopes")
    if scopes_raw is not None:
        scopes_set = {str(s) for s in scopes_raw}
        tier = parsed.get("auth_tier", "RO")
        if tier == "OPS" and "write" not in scopes_set and "admin" not in scopes_set:
            raise CliError(403, "insufficient_scope", "Write scope required for this CLI command.")
        if tier == "ADMIN" and "admin" not in scopes_set:
            raise CliError(403, "insufficient_scope", "Admin scope required for this CLI command.")
        can_write = "write" in scopes_set or "admin" in scopes_set
    else:
        can_write = role in ("operator", "admin")
    redact_effective = role == "observer" or not can_write
    dry_run = bool(body.get("dry_run", False)) or bool(parsed["dry_run"])
    confirm_destructive = bool(body.get("confirm_destructive", False))

    redact_command = (parsed["sensitive"] and (parsed["redact"] or redact_effective)) or bool(
        re.search(r"\bpersist(?:[_-]id)?(?:=|\s)", parsed["wire_command"], re.IGNORECASE)
    )
    cli_equiv = "[REDACTED]" if redact_command else parsed["cli_equivalent"]
    display_wire = "[REDACTED]" if redact_command else parsed["wire_command"]
    if parsed["destructive"] and not confirm_destructive and not dry_run:
        raise CliError(
            409, "confirmation_required", "Destructive command requires explicit confirmation.",
            extra={"cli_equivalent": cli_equiv, "wire_command": display_wire, "destructive": True},
        )

    parsed["redact_sensitive"] = redact_effective
    sock_path = str(getattr(handler, "SOCK_PATH", LAPIS_SOCK_DEFAULT))
    lapis = LapisSocket(sock_path, actor=actor)
    wire_cmd = parsed["wire_command"]
    changed = parsed["mutating"] and not dry_run
    fmt = "text" if parsed["format"] == "table" else parsed["format"]
    data = None
    tui = None
    topology = parsed.get("startup_topology")
    tui_mode = parsed.get("tui_mode")

    if parsed["group"] == "help":
        output = _native(handler, sock_path, ["--help", *parsed["help_args"]], parsed=parsed)
        _, data = _format_help(parsed["help_args"], role)
    elif topology:
        if changed:
            with daemon_manager.attachment_operation() as available:
                if not available:
                    raise CliError(409, "engine_operation_pending", "An engine operation is already in progress.")
                try:
                    output, data = _execute_topology(handler, sock_path, topology, parsed, dry_run)
                finally:
                    _notify_mutation(handler, parsed["group"], parsed["verb"])
        else:
            output, data = _execute_topology(handler, sock_path, topology, parsed, dry_run)
    elif tui_mode:
        interval = parsed["tui_interval_ms"]
        output = _native(handler, sock_path, ["inspect", tui_mode, "detail", "--interval", str(interval), "--once"],
                         parsed=parsed, dry_run=dry_run)
        if not dry_run and not parsed["tui_once"]:
            data = collect_cli_stream_frame(lapis, tui_mode, interval_ms=interval)
            if not data.get("connected"):
                raise CliError(503, "daemon_error", "Daemon is unavailable.")
            tui = {"mode": tui_mode, "live": True, "interval_ms": interval,
                   "stream_url": f"/api/v1/cli/stream?mode={tui_mode}&interval_ms={interval}"}
    else:
        # The existing flat CLI grammar sends the same approved wire command.
        send_cmd = wire_cmd
        if changed and (parsed["lifecycle"] == "staged" or parsed["stage_as_candidate"]):
            gen = _resolve_generation(lapis, sock_path, body.get("generation"))
            wire_cmd = send_cmd = f"STAGE {gen} {wire_cmd}"
        elif changed:
            instance = _resolve_instance_id(lapis)
            if instance:
                send_cmd = f"WITH {instance} {secrets.token_hex(16)} {wire_cmd}"
        if len(send_cmd.encode("utf-8")) >= CONTROL_LINE_BYTES:
            raise CliError(413, "payload_too_large", "Command exceeds control line limit.")
        if changed:
            with daemon_manager.attachment_operation() as available:
                if not available:
                    raise CliError(409, "engine_operation_pending", "An engine operation is already in progress.")
                output = _native(handler, sock_path, send_cmd.split(), parsed=parsed,
                                 actor=lapis.actor, output_format=fmt)
                _notify_mutation(handler, parsed["group"], parsed["verb"])
        else:
            output = _native(handler, sock_path, send_cmd.split(), parsed=parsed,
                             dry_run=dry_run, output_format=fmt)
        payload = output.removeprefix("OK ").strip()
        data = _try_parse_json(payload)
        if data is not None and (parsed["redact"] or parsed["redact_sensitive"]):
            data = _redact_data(data)

    result = {
        "ok": True, "executor": "lapisctl", "exit_code": 0, "dry_run": dry_run,
        "state_changed": changed, "cli_equivalent": cli_equiv,
        "wire_command": "[REDACTED]" if redact_command else wire_cmd, "group": parsed["group"], "verb": parsed["verb"],
        "lifecycle": parsed["lifecycle"], "auth_tier": parsed["auth_tier"],
        "mutating": parsed["mutating"], "destructive": parsed["destructive"],
        "output": output, "data": data,
    }
    if dry_run:
        result["requires_confirm"] = parsed["destructive"]
    if tui:
        result["tui"] = tui
    return 200, result
