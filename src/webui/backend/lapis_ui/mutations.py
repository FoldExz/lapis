"""POST/PATCH mutation, candidate draft, operation journal, and ACL block handlers for LAPIS WebUI."""

from hashlib import sha256
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
import traceback

from .daemon_client import CLASSES, CONTROL_LINE_BYTES, LapisSocket, _build_status_dict, _parse_kv, topology_error
from .daemon_manager import attachment_operation, systemd_lifecycle, write_startup_config
from .operations import OP_ID

MAX_PATCH_OPS = 256
_SUNSET_RFC8594 = "Wed, 31 Dec 2026 23:59:59 GMT"

_STARTUP_OVERRIDE_FIELDS = frozenset({
    "profile", "topology", "out_if", "in_if", "xdp_mode", "v5_mode", "macro_engine", "enforce",
})

_JOURNALED_ACTIONS = frozenset({
    "stage", "validate", "commit", "confirm", "rollback", "discard", "cancel-commit",
    "lock", "unlock",
    "revision-delete", "restore", "promote-scaler",
    "block", "unblock", "attach", "detach", "mode", "net/probe",
    "daemon/start", "daemon/stop", "daemon/restart",
    "acl/stage", "acl/validate", "acl/commit", "acl/confirm", "acl/rollback",
    "acl/ep-session", "acl/sched-mask", "acl/import-json",
})

_ASYNC_ACTIONS = frozenset({
    "commit", "acl/commit", "daemon/start", "daemon/stop", "daemon/restart",
})

_ACTION_ALLOWED_ARGS = {
    "stage": frozenset({"generation", "commands"}),
    "acl/stage": frozenset({"generation", "commands"}),
    "validate": frozenset({"generation"}),
    "acl/validate": frozenset({"generation"}),
    "commit": frozenset({"generation", "seconds", "label", "persist_id"}),
    "acl/commit": frozenset({"generation", "seconds", "label", "persist_id"}),
    "confirm": frozenset({"generation", "persist_id"}),
    "acl/confirm": frozenset({"generation", "persist_id"}),
    "rollback": frozenset({"generation", "persist_id"}),
    "acl/rollback": frozenset({"generation", "persist_id"}),
    "discard": frozenset({"generation"}),
    "cancel-commit": frozenset({"generation", "persist_id"}),
    "lock": frozenset({"ttl_s"}),
    "unlock": frozenset({"discard_dirty"}),
    "revision-delete": frozenset({"revision", "generation"}),
    "restore": frozenset({"revision", "generation"}),
    "promote-scaler": frozenset({"class"}),
    "mode": frozenset({"mode", "generation"}),
    "attach": frozenset({"out", "in", "mode", "topology", "strict_offload"}),
    "detach": frozenset(),
    "net/probe": frozenset({"enabled", "interval_ms", "timeout_ms"}),
    "block": frozenset({"ip", "dst", "class", "protocol", "dport", "ports", "ttl", "ipv6", "permanent"}),
    "unblock": frozenset({"ip", "dst", "class", "protocol", "dport", "ports", "ipv6"}),
    "acl/ep-session": frozenset({"op", "cidr", "ip", "ugrp", "dgrp", "ttl"}),
    "acl/sched-mask": frozenset({"mask", "sched_mask"}),
    "acl/import-json": frozenset({"policy", "json", "path"}),
    "daemon/start": frozenset(),
    "daemon/stop": frozenset(),
    "daemon/restart": frozenset(),
}

_MERGE_PATCH_FIELDS = frozenset({
    "mode", "window_ms", "settle_ms", "v5_mode", "detection_mode", "macro_engine", "rebaseline",
    "commands", "flags", "ttl_ver", "block0", "blockmax", "probation",
    "v5_probation_ttl", "v5_block_ttl", "v5_ver_host_ttl",
    "micro_probation", "micro_block", "micro_ver_host",
    "flow_idle", "escalate", "hh_mult", "protected", "gateway",
    "outside_net", "outside_mask", "inside_net", "inside_mask",
    "label", "restore",
    "ddos", "gcra", "floor", "reserve", "ttl", "hh", "l3_scale", "overload",
    "management", "tcp_cps", "tcp_cps_rules", "ip", "allow", "refl_port", "services",
})

_FLAG_WIRE_MAP = {
    "challenge": "challenge",
    "udp_default_drop": "udp-defdrop",
    "udp_defdrop": "udp-defdrop",
    "unsupported_drop": "drop-unsup",
    "drop_unsup": "drop-unsup",
    "strict_sockets": "strict-sockets",
    "host_dnat": "host-dnat",
    "ipv6_guard_l4": "ipv6-guard",
    "ipv6_guard": "ipv6-guard",
    "ipv6_multicast": "ipv6-multicast",
    "blind_egress": "blind-egress",
}

_GCRA_CLASS_TARGETS = frozenset({"l1v", "l1u", "l2", "l3", "l4"})
_GCRA_GUARD_MAP = {
    "arp_known": "arp-known",
    "arp-known": "arp-known",
    "dns_unmatched": "dns-unmatched",
    "dns-unmatched": "dns-unmatched",
    "icmp_error": "icmp-error",
    "icmp-error": "icmp-error",
    "icmp_unpaired": "icmp-unpaired",
    "icmp-unpaired": "icmp-unpaired",
    "ipv4_frag": "ipv4-frag",
    "ipv4-frag": "ipv4-frag",
    "challenge": "challenge",
    "probation_rl": "probation-rl",
    "probation-rl": "probation-rl",
}

_TTL_FIELD_MAP = {
    "verified": "verified",
    "ttl_ver": "verified",
    "block_min": "block-min",
    "block-min": "block-min",
    "block0": "block-min",
    "block_max": "block-max",
    "block-max": "block-max",
    "blockmax": "block-max",
    "probation": "probation",
    "v5_probation": "v5-probation",
    "v5-probation": "v5-probation",
    "v5_probation_ttl": "v5-probation",
    "v5_block": "v5-block",
    "v5-block": "v5-block",
    "v5_block_ttl": "v5-block",
    "v5_ver_host": "v5-ver-host",
    "v5-ver-host": "v5-ver-host",
    "v5_ver_host_ttl": "v5-ver-host",
    "micro_probation": "v5-probation",
    "micro-probation": "v5-probation",
    "micro_block": "v5-block",
    "micro-block": "v5-block",
    "micro_ver_host": "v5-ver-host",
    "micro-ver-host": "v5-ver-host",
}

_IP_FIELD_MAP = {
    "protected": ("protected", True),
    "gateway": ("gateway", True),
    "outside_net": ("outside-net", False),
    "outside-net": ("outside-net", False),
    "outside_mask": ("outside-mask", False),
    "outside-mask": ("outside-mask", False),
    "inside_net": ("inside-net", False),
    "inside-net": ("inside-net", False),
    "inside_mask": ("inside-mask", False),
    "inside-mask": ("inside-mask", False),
}


def _valid_ipv4(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def _valid_nonzero_ipv4(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return int(ipaddress.IPv4Address(value)) != 0
    except ValueError:
        return False


def _parse_u64_token(value) -> int | None:
    if type(value) is int:
        return value if 0 <= value < 2**64 else None
    if isinstance(value, str):
        s = value.strip()
        if not s or s[0] in ("+", "-"):
            return None
        try:
            v = int(s, 0)
            return v if 0 <= v < 2**64 else None
        except ValueError:
            return None
    return None


def _command_requires_admin(cmd: str) -> bool:
    parts = cmd.strip().split()
    if len(parts) < 2 or parts[0] != "SET":
        return False
    if parts[1] in ("management", "restore", "block") or parts[1:] == ["mode", "observe"]:
        return True
    if parts[1] == "ip" and len(parts) >= 3 and parts[2] in ("protected", "gateway"):
        return True
    if parts[1] == "acl" and len(parts) >= 3 and parts[2] in ("policy-json", "clear"):
        return True
    return False


_SCALAR_SET_MAP = {
    "mode": ("mode", lambda v: v in ("observe", "enforce")),
    "window_ms": ("window-ms", lambda v: type(v) is int and 100 <= v <= 60000),
    "settle_ms": ("settle-ms", lambda v: type(v) is int and 0 <= v <= 10000),
    "v5_mode": ("v5-mode", lambda v: v in ("macro-only", "two-tier", "shadow")),
    "detection_mode": ("v5-mode", lambda v: v in ("macro-only", "two-tier", "shadow")),
    "macro_engine": ("macro-engine", lambda v: v in ("r-plus", "hst", "loda")),
    "ttl_ver": ("ttl verified", lambda v: type(v) is int and 1 <= v <= 86400),
    "block0": ("ttl block-min", lambda v: type(v) is int and 1 <= v <= 86400),
    "blockmax": ("ttl block-max", lambda v: type(v) is int and 1 <= v <= 86400),
    "probation": ("ttl probation", lambda v: type(v) is int and 1 <= v <= 86400),
    "v5_probation_ttl": ("ttl v5-probation", lambda v: type(v) is int and 1 <= v <= 86400),
    "v5_block_ttl": ("ttl v5-block", lambda v: type(v) is int and 1 <= v <= 86400),
    "v5_ver_host_ttl": ("ttl v5-ver-host", lambda v: type(v) is int and 1 <= v <= 86400),
    "micro_probation": ("ttl v5-probation", lambda v: type(v) is int and 1 <= v <= 86400),
    "micro_block": ("ttl v5-block", lambda v: type(v) is int and 1 <= v <= 86400),
    "micro_ver_host": ("ttl v5-ver-host", lambda v: type(v) is int and 1 <= v <= 86400),
    "flow_idle": ("flow-idle", lambda v: type(v) is int and 1 <= v <= 86400),
    "escalate": ("escalate", lambda v: type(v) is int and 1 <= v <= 100),
    "hh_mult": ("hh mult", lambda v: type(v) is int and 1 <= v <= 100),
    "protected": ("ip protected", _valid_nonzero_ipv4),
    "gateway": ("ip gateway", _valid_nonzero_ipv4),
    "outside_net": ("ip outside-net", _valid_ipv4),
    "outside_mask": ("ip outside-mask", _valid_ipv4),
    "inside_net": ("ip inside-net", _valid_ipv4),
    "inside_mask": ("ip inside-mask", _valid_ipv4),
    "label": ("label", lambda v: isinstance(v, str) and len(v) <= 95 and not re.search(r"[\x00-\x1f\x7f|]", v)),
    "restore": ("restore", lambda v: isinstance(v, str) and bool(re.fullmatch(r"[0-9]{1,20}", v))),
}

_IDEMPOTENCY_KEY_RE = re.compile(r'^(?:"([A-Za-z0-9_.:-]{1,128})"|([A-Za-z0-9_.:-]{1,128}))$')


def _parse_idempotency_key(raw: str) -> str | None:
    """Parse RFC 9651 Structured Field string or bare token for Idempotency-Key."""
    m = _IDEMPOTENCY_KEY_RE.fullmatch(raw.strip())
    if not m:
        return None
    return m.group(1) or m.group(2)


class MutationMixin:
    def _is_admin(self, auth_role: str, scopes: frozenset[str]) -> bool:
        return auth_role == "admin" and self._has_scope(scopes, "admin")

    def _require_admin(self, auth_role: str, scopes: frozenset[str], action_label: str) -> bool:
        if not self._is_admin(auth_role, scopes):
            self._problem(
                403,
                "admin_required",
                f"Admin privileges are required for {action_label}.",
                extra={"role": auth_role},
            )
            return False
        return True

    def _check_if_match(self, lapis: LapisSocket) -> tuple[str | None, str | None]:
        """Validate strict strong If-Match ETag against current candidate "<instance>:<generation>".

        Returns (generation, instance_id) on match, or (None, None) after sending a 428/412/503 problem.
        """
        raw_if_match = self.headers.get("If-Match")
        if raw_if_match is None or not raw_if_match.strip():
            self._problem(428, "precondition_required", "If-Match header with strong ETag is required.")
            return None, None
        tag = raw_if_match.strip()
        if tag == "*":
            self._problem(412, "wildcard_etag_rejected", "Wildcard If-Match: * is not permitted.")
            return None, None
        if tag.startswith(("W/", "w/")):
            self._problem(412, "ERR_WEAK_ETAG_REJECTED", "Weak ETag is not permitted for candidate mutations.")
            return None, None
        if not (tag.startswith('"') and tag.endswith('"') and len(tag) >= 5):
            self._problem(412, "invalid_etag", "If-Match must be a quoted strong ETag.")
            return None, None

        lapis.pin_snapshot_peer()
        cfg = self._config(lapis, "GET config")
        gen = str(cfg.get("generation") or "")
        if not cfg.get("ok") or not self._valid_generation(gen):
            self._problem(503, "config_unavailable", "Candidate configuration is unavailable.")
            return None, None
        instance_id, _ = self._daemon_identity(lapis)
        expected = f'"{instance_id or "local"}:{gen}"'
        if tag != expected:
            self._problem(412, "etag_mismatch", "Candidate generation has changed. Reload and retry.",
                          extra={"current_etag": expected})
            return None, None
        return gen, (instance_id or "local")

    def _patch_candidate(self, lapis: LapisSocket, body, content_type: str, *,
                         auth_role: str = "operator", scopes: frozenset[str] = frozenset()):
        gen, instance_id = self._check_if_match(lapis)
        if gen is None:
            return

        is_admin = self._is_admin(auth_role, scopes)
        commands: list[str] = []
        if content_type == "application/merge-patch+json":
            if not isinstance(body, dict):
                self._problem(400, "invalid_patch", "Merge patch payload must be a JSON object.")
                return
            unknown = set(body) - _MERGE_PATCH_FIELDS
            if unknown:
                self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
                return
            err = self._merge_patch_to_commands(body, commands, is_admin=is_admin)
            if err:
                status, code, msg = err
                self._problem(status, code, msg)
                return
        elif content_type == "application/json-patch+json":
            if not isinstance(body, list):
                self._problem(400, "invalid_patch", "JSON Patch payload must be an array of operations.")
                return
            if len(body) > MAX_PATCH_OPS:
                self._problem(413, "patch_too_large", f"JSON Patch exceeds limit of {MAX_PATCH_OPS} operations.")
                return
            if not body:
                self._problem(400, "empty_patch", "JSON Patch array must not be empty.")
                return
            err = self._json_patch_to_commands(body, commands, is_admin=is_admin)
            if err:
                status, code, msg = err
                self._problem(status, code, msg)
                return
        else:
            self._problem(415, "unsupported_media_type",
                          "Use application/merge-patch+json or application/json-patch+json.")
            return

        if not commands:
            self._problem(400, "empty_patch", "Patch did not produce any candidate changes.")
            return
        command = f"STAGE {gen} " + "|".join(commands)
        if len(command.encode("utf-8")) >= CONTROL_LINE_BYTES:
            self._problem(413, "payload_too_large", "Draft changes exceed control line limit.")
            return
        reply = lapis.ok(command, include_actor=True)
        if not reply["ok"]:
            detail = reply.get("data") or "Failed to stage candidate changes."
            status = 409 if "changed" in detail.lower() else 422
            self._problem(status, "stage_failed", detail)
            return

        self._invalidate_samples()
        self._notify_sse_change("candidate_patch")
        new_cfg = self._config(lapis, "GET config")
        new_gen = str(new_cfg.get("generation") or _parse_kv(reply.get("data", "")).get("generation") or gen)
        new_etag = f'"{instance_id}:{new_gen}"'
        self._send_json(
            {"ok": True, "generation": new_gen, "commands_applied": len(commands), "data": reply.get("data", "")},
            200,
            extra_headers=[("ETag", new_etag)],
            cache_control="no-store, no-transform",
        )

    @staticmethod
    def _compile_gcra_entry(target: str, spec, *, cls: str | None = None):
        if not isinstance(spec, dict) or set(spec) - {"rate", "burst"} or "rate" not in spec or "burst" not in spec:
            return None, (422, "invalid_value", f"GCRA entry for {target} requires integer rate and burst.")
        rate, burst = spec["rate"], spec["burst"]
        if (type(rate) is not int or type(burst) is not int or not 0 <= rate <= 100_000_000
                or not 0 <= burst < 2**32 or bool(rate) != bool(burst)):
            return None, (422, "invalid_value", f"Invalid GCRA rate or burst for {target}.")
        if target == "probation-rl" and rate and rate < 4:
            return None, (422, "invalid_value", "probation-rl rate must be 0 or at least 4.")
        if cls is not None:
            return f"SET gcra {target} {cls} {rate} {burst}", None
        return f"SET gcra {target} {rate} {burst}", None

    def _compile_structured_field(self, key: str, value, commands: list[str], *, is_admin: bool):
        if key == "floor":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "floor must be an object mapping class names to PPS values.")
            for cls, pps in value.items():
                if cls not in CLASSES or type(pps) is not int or not 0 <= pps < 2**32:
                    return (422, "invalid_value", f"Invalid floor value for {cls}.")
                commands.append(f"SET floor {cls} {pps}")
            return None

        if key == "reserve":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "reserve must be an object mapping class names to reserve rates.")
            for cls, rate in value.items():
                if cls not in CLASSES or type(rate) is not int or not 0 <= rate < 2**32:
                    return (422, "invalid_value", f"Invalid reserve value for {cls}.")
                commands.append(f"SET reserve {cls} {rate}")
            return None

        if key == "ttl":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "ttl must be an object mapping TTL names to seconds.")
            for tname, tval in value.items():
                wire = _TTL_FIELD_MAP.get(tname)
                if not wire:
                    return (422, "unknown_field", f"Unknown TTL field: {tname}.")
                if type(tval) is not int or not 1 <= tval <= 86400:
                    return (422, "invalid_value", f"Invalid TTL value for {tname}.")
                commands.append(f"SET ttl {wire} {tval}")
            return None

        if key == "hh":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "hh must be an object with 'mult' and/or per-class min thresholds.")
            for hkey, hval in value.items():
                if hkey == "mult":
                    if type(hval) is not int or not 1 <= hval <= 100:
                        return (422, "invalid_value", "hh.mult must be an integer between 1 and 100.")
                    commands.append(f"SET hh mult {hval}")
                elif hkey in CLASSES:
                    if isinstance(hval, dict):
                        if set(hval) != {"min"}:
                            return (422, "invalid_value", f"hh.{hkey} object must contain only 'min'.")
                        min_val = hval["min"]
                    else:
                        min_val = hval
                    if type(min_val) is not int or not 0 <= min_val < 2**32:
                        return (422, "invalid_value", f"Invalid hh min value for {hkey}.")
                    commands.append(f"SET hh {hkey} min {min_val}")
                else:
                    return (422, "unknown_field", f"Unknown hh key: {hkey}.")
            return None

        if key == "l3_scale":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "l3_scale must map normal|suspect|attack to permille values.")
            for level, pm in value.items():
                if level not in ("normal", "suspect", "attack") or type(pm) is not int or not 0 <= pm <= 65535:
                    return (422, "invalid_value", f"Invalid l3_scale value for {level}.")
                commands.append(f"SET l3-scale {level} {pm}")
            return None

        if key == "overload":
            if value is None or value is False or value == "off":
                commands.append("SET overload off")
                return None
            if not isinstance(value, dict):
                return (422, "invalid_value", "overload must be 'off', null, false, or {pps, factor}.")
            if value.get("enabled") is False:
                commands.append("SET overload off")
                return None
            pps = value.get("pps", value.get("cpu_overload_pps"))
            factor = value.get("factor", value.get("sketch_factor"))
            unknown_ov = set(value) - {"enabled", "pps", "factor", "cpu_overload_pps", "sketch_factor"}
            if unknown_ov:
                return (422, "unknown_field", f"Unexpected overload field(s): {', '.join(sorted(unknown_ov))}.")
            if type(pps) is not int or type(factor) is not int or pps < 1 or factor < 1:
                return (422, "invalid_value", "overload requires positive integer pps and factor.")
            commands.append(f"SET overload {pps} {factor}")
            return None

        if key == "management":
            if not is_admin:
                return (403, "admin_required", "Admin privileges are required for SET management.")
            if value is None or value is False or value == "off":
                commands.append("SET management off")
                return None
            if not isinstance(value, dict):
                return (422, "invalid_value", "management must be 'off', null, false, or {src, dst, port, pps, burst}.")
            if value.get("enabled") is False:
                commands.append("SET management off")
                return None
            unknown_mg = set(value) - {"enabled", "src", "dst", "port", "pps", "rate", "burst"}
            if unknown_mg:
                return (422, "unknown_field", f"Unexpected management field(s): {', '.join(sorted(unknown_mg))}.")
            src_ip = value.get("src")
            dst_ip = value.get("dst")
            port = value.get("port")
            pps = value.get("pps", value.get("rate"))
            burst = value.get("burst")
            if (not _valid_ipv4(src_ip) or not _valid_ipv4(dst_ip)
                    or type(port) is not int or not 1 <= port <= 65535
                    or type(pps) is not int or pps < 1
                    or type(burst) is not int or burst < 1):
                return (422, "invalid_value", "management requires valid src, dst, port (1-65535), pps, and burst.")
            commands.append(f"SET management {src_ip} {dst_ip} {port} {pps} {burst}")
            return None

        if key == "gcra":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "gcra must be a non-empty object.")
            for target, spec in value.items():
                if target in _GCRA_CLASS_TARGETS:
                    if not isinstance(spec, dict) or not spec:
                        return (422, "invalid_value", f"gcra.{target} must map class names to {{rate, burst}}.")
                    for cls, cspec in spec.items():
                        if cls not in CLASSES:
                            return (422, "unknown_field", f"Unknown class in gcra.{target}: {cls}.")
                        cmd, err = self._compile_gcra_entry(target, cspec, cls=cls)
                        if err:
                            return err
                        commands.append(cmd)
                elif target in _GCRA_GUARD_MAP:
                    wire = _GCRA_GUARD_MAP[target]
                    cmd, err = self._compile_gcra_entry(wire, spec)
                    if err:
                        return err
                    commands.append(cmd)
                else:
                    return (422, "unknown_field", f"Unknown gcra target: {target}.")
            return None

        if key in ("tcp_cps", "tcp_cps_rules"):
            if not isinstance(value, list) or not value:
                return (422, "invalid_value", f"{key} must be a non-empty list of rule objects.")
            for item in value:
                if not isinstance(item, dict):
                    return (422, "invalid_value", "Each tcp_cps rule must be an object.")
                unknown_tc = set(item) - {"dst", "port", "rate", "cps", "burst", "off"}
                if unknown_tc:
                    return (422, "unknown_field", f"Unexpected tcp_cps field(s): {', '.join(sorted(unknown_tc))}.")
                dst = item.get("dst")
                port = item.get("port")
                if not _valid_ipv4(dst) or type(port) is not int or not 1 <= port <= 65535:
                    return (422, "invalid_value", "tcp_cps rule requires valid dst IPv4 and port (1-65535).")
                rate = item.get("cps", item.get("rate"))
                if item.get("off") is True or rate == 0:
                    commands.append(f"SET tcp-cps {dst} {port} off")
                else:
                    burst = item.get("burst")
                    if type(rate) is not int or rate < 1 or type(burst) is not int or burst < 1:
                        return (422, "invalid_value", "tcp_cps rule requires positive integer rate/cps and burst (or off=true).")
                    commands.append(f"SET tcp-cps {dst} {port} {rate} {burst}")
            return None

        if key == "ip":
            if not isinstance(value, dict) or not value:
                return (422, "invalid_value", "ip must be a non-empty object.")
            for ikey, ival in value.items():
                spec = _IP_FIELD_MAP.get(ikey)
                if not spec:
                    return (422, "unknown_field", f"Unknown ip field: {ikey}.")
                if ikey in ("protected", "gateway") and not is_admin:
                    return (403, "admin_required", f"Admin role is required to modify ip.{ikey}.")
                wire, nonzero = spec
                if not (_valid_nonzero_ipv4(ival) if nonzero else _valid_ipv4(ival)):
                    return (422, "invalid_value", f"Invalid IPv4 value for ip.{ikey}.")
                commands.append(f"SET ip {wire} {ival}")
            return None

        if key == "allow":
            entries = []
            if isinstance(value, list):
                entries = value
            elif isinstance(value, dict):
                for idx_k, spec in value.items():
                    if not isinstance(idx_k, str) or not idx_k.isdigit() or not isinstance(spec, dict):
                        return (422, "invalid_value", "allow dict keys must be numeric indices mapping to {net, mask}.")
                    entries.append({"index": int(idx_k), **spec})
            else:
                return (422, "invalid_value", "allow must be a list of {index, net, mask} or index-keyed object.")
            if not entries:
                return (422, "invalid_value", "allow must not be empty.")
            for item in entries:
                if not isinstance(item, dict) or set(item) - {"index", "net", "mask"}:
                    return (422, "invalid_value", "Each allow entry requires index, net, and mask.")
                idx, net, mask = item.get("index"), item.get("net"), item.get("mask")
                if type(idx) is not int or not 0 <= idx <= 3 or not _valid_ipv4(net) or not _valid_ipv4(mask):
                    return (422, "invalid_value", "Invalid allow index (0-3), net, or mask.")
                commands.append(f"SET allow {idx} {net} {mask}")
            return None

        if key == "refl_port":
            entries = []
            if isinstance(value, list):
                entries = value
            elif isinstance(value, dict):
                for idx_k, pval in value.items():
                    if not isinstance(idx_k, str) or not idx_k.isdigit():
                        return (422, "invalid_value", "refl_port dict keys must be numeric indices.")
                    entries.append({"index": int(idx_k), "port": pval})
            else:
                return (422, "invalid_value", "refl_port must be a list of {index, port} or index-keyed object.")
            if not entries:
                return (422, "invalid_value", "refl_port must not be empty.")
            for item in entries:
                if not isinstance(item, dict) or set(item) - {"index", "port"}:
                    return (422, "invalid_value", "Each refl_port entry requires index and port.")
                idx, port = item.get("index"), item.get("port")
                if type(idx) is not int or not 0 <= idx <= 7 or type(port) is not int or not 0 <= port <= 65535:
                    return (422, "invalid_value", "Invalid refl_port index (0-7) or port (0-65535).")
                commands.append(f"SET refl-port {idx} {port}")
            return None

        if key == "services":
            if not isinstance(value, list) or not value:
                return (422, "invalid_value", "services must be a non-empty list of service operations.")
            for item in value:
                if not isinstance(item, dict):
                    return (422, "invalid_value", "Each service entry must be an object.")
                unknown_sv = set(item) - {"op", "action", "ip", "port", "proto", "role"}
                if unknown_sv:
                    return (422, "unknown_field", f"Unexpected service field(s): {', '.join(sorted(unknown_sv))}.")
                op = item.get("op", item.get("action", "add"))
                ip = item.get("ip")
                port = item.get("port")
                proto = item.get("proto")
                if not _valid_ipv4(ip) or type(port) is not int or not 0 <= port <= 65535 or proto not in ("tcp", "udp"):
                    return (422, "invalid_value", "Service entry requires valid ip, port (0-65535), and proto (tcp|udp).")
                if op in ("delete", "del", "remove"):
                    commands.append(f"SET service delete {ip} {port} {proto}")
                elif op == "add":
                    role = item.get("role")
                    if role not in ("server", "client", "both", "one-way"):
                        return (422, "invalid_value", "Service add requires role in server|client|both|one-way.")
                    commands.append(f"SET service add {ip} {port} {proto} {role}")
                else:
                    return (422, "invalid_value", "Service op must be add or delete.")
            return None

        return (422, "unknown_field", f"Unexpected field: {key}.")

    def _merge_patch_to_commands(self, patch: dict, commands: list[str], *, is_admin: bool = False):
        for key, value in patch.items():
            if key == "ddos":
                if not isinstance(value, dict):
                    return (422, "invalid_value", "ddos must be an object.")
                err = self._merge_patch_to_commands(value, commands, is_admin=is_admin)
                if err:
                    return err
            elif key == "rebaseline":
                if value is True:
                    commands.append("SET v5-rebaseline")
                elif value is not False:
                    return (422, "invalid_value", "rebaseline must be a boolean.")
            elif key == "flags":
                if not isinstance(value, dict):
                    return (422, "invalid_value", "flags must be an object mapping flag names to booleans.")
                for fname, fval in value.items():
                    if not isinstance(fname, str) or fname not in _FLAG_WIRE_MAP:
                        return (422, "unknown_field", f"Unknown flag: {fname}.")
                    if not isinstance(fval, bool):
                        return (422, "invalid_value", f"Flag {fname} must be boolean.")
                    commands.append(f"SET flag {_FLAG_WIRE_MAP[fname]} {1 if fval else 0}")
            elif key == "commands":
                if not isinstance(value, list) or not value:
                    return (422, "invalid_value", "commands must be a non-empty list of SET strings.")
                for cmd in value:
                    if not isinstance(cmd, str) or not re.fullmatch(r"SET [ -~]+", cmd) or "|" in cmd:
                        return (422, "invalid_command", "Each command must be a bounded single-line 'SET ...' statement.")
                    if _command_requires_admin(cmd) and not is_admin:
                        return (403, "admin_required", "Admin privileges are required for this SET command.")
                    commands.append(cmd)
            elif key in _SCALAR_SET_MAP:
                if key == "restore" and not is_admin:
                    return (403, "admin_required", "Admin privileges are required for restore.")
                if key == "mode" and value == "observe" and not is_admin:
                    return (403, "admin_required", "Admin privileges are required to switch to observe mode.")
                if key in ("protected", "gateway") and not is_admin:
                    return (403, "admin_required", f"Admin privileges are required to modify {key}.")
                wire_key, validator = _SCALAR_SET_MAP[key]
                if not validator(value):
                    return (422, "invalid_value", f"Invalid value for {key}.")
                commands.append(f"SET {wire_key} {value}")
            else:
                err = self._compile_structured_field(key, value, commands, is_admin=is_admin)
                if err:
                    return err
        return None

    def _json_patch_to_commands(self, ops: list, commands: list[str], *, is_admin: bool = False):
        allowed_op_keys = {"op", "path", "value", "from"}
        structured_roots = {
            "gcra", "floor", "reserve", "ttl", "hh", "l3_scale", "overload",
            "management", "tcp_cps", "tcp_cps_rules", "ip", "allow", "refl_port", "services",
        }
        for item in ops:
            if not isinstance(item, dict):
                return (400, "invalid_patch", "Each JSON Patch operation must be an object.")
            unknown = set(item) - allowed_op_keys
            if unknown:
                return (422, "unknown_field", f"Unexpected JSON Patch key(s): {', '.join(sorted(unknown))}.")
            op = item.get("op")
            path = item.get("path")
            if op not in ("replace", "add", "remove") or not isinstance(path, str) or not path.startswith("/"):
                return (422, "invalid_patch_op", "JSON Patch op must be replace, add, or remove with a valid JSON Pointer path.")
            parts = path.lstrip("/").split("/")
            root = parts[0]
            if root == "flags" and len(parts) == 2:
                fname = parts[1]
                if fname not in _FLAG_WIRE_MAP:
                    return (422, "unknown_field", f"Unknown flag path: {path}.")
                wire_flag = _FLAG_WIRE_MAP[fname]
                if op == "remove":
                    commands.append(f"SET flag {wire_flag} 0")
                else:
                    val = item.get("value")
                    if not isinstance(val, bool):
                        return (422, "invalid_value", f"Flag {fname} must be boolean.")
                    commands.append(f"SET flag {wire_flag} {1 if val else 0}")
            elif root == "commands" and len(parts) == 2 and parts[1] == "-" and op == "add":
                cmd = item.get("value")
                if not isinstance(cmd, str) or not re.fullmatch(r"SET [ -~]+", cmd) or "|" in cmd:
                    return (422, "invalid_command", "Command must be a bounded single-line 'SET ...' statement.")
                if _command_requires_admin(cmd) and not is_admin:
                    return (403, "admin_required", "Admin privileges are required for this SET command.")
                commands.append(cmd)
            elif len(parts) == 1 and root in _SCALAR_SET_MAP:
                if op == "remove":
                    return (422, "invalid_patch_op", f"Field {root} cannot be removed.")
                if root == "restore" and not is_admin:
                    return (403, "admin_required", "Admin privileges are required for restore.")
                wire_key, validator = _SCALAR_SET_MAP[root]
                val = item.get("value")
                if root == "mode" and val == "observe" and not is_admin:
                    return (403, "admin_required", "Admin privileges are required to switch to observe mode.")
                if root in ("protected", "gateway") and not is_admin:
                    return (403, "admin_required", f"Admin privileges are required to modify {root}.")
                if not validator(val):
                    return (422, "invalid_value", f"Invalid value for {root}.")
                commands.append(f"SET {wire_key} {val}")
            elif len(parts) == 1 and root == "rebaseline":
                val = item.get("value")
                if val is True:
                    commands.append("SET v5-rebaseline")
                elif val is not False:
                    return (422, "invalid_value", "rebaseline must be boolean.")
            elif len(parts) == 1 and root in structured_roots:
                val = None if op == "remove" and root in ("overload", "management") else item.get("value")
                err = self._compile_structured_field(root, val, commands, is_admin=is_admin)
                if err:
                    return err
            else:
                return (422, "unknown_field", f"Unknown JSON Patch path: {path}.")
        return None

    def _patch_v5_config(self, lapis: LapisSocket, body: dict, *,
                         auth_role: str = "operator", scopes: frozenset[str] = frozenset()):
        unknown = set(body) - {"v5_mode", "detection_mode", "macro_engine", "rebaseline"}
        if unknown:
            self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
            return
        self._patch_candidate(lapis, body, "application/merge-patch+json", auth_role=auth_role, scopes=scopes)

    def _post_daemon_lifecycle(self, body: dict, auth_role: str, scopes: frozenset[str]):
        from . import daemon_manager as _dm

        enabled = bool(getattr(self, "ENABLE_LIFECYCLE_API", False) or _dm.ENABLE_LIFECYCLE_API)
        if not enabled:
            self._problem(403, "lifecycle_api_disabled",
                          "Daemon lifecycle API is disabled by default. Enable with --enable-lifecycle-api.")
            return
        if not self._require_admin(auth_role, scopes, "daemon lifecycle control"):
            return
        override_keys = set(body) & (_STARTUP_OVERRIDE_FIELDS | {"instance"})
        if override_keys:
            self._problem(
                400,
                "lifecycle_overrides_unsupported",
                f"Startup override field(s) are not supported ({', '.join(sorted(override_keys))}); lifecycle delegates purely to systemd/Polkit.",
            )
            return
        unknown = set(body) - {"action"}
        if unknown:
            self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
            return
        action = body.get("action")
        if action not in ("start", "stop", "restart"):
            self._problem(400, "invalid_lifecycle_action", "action must be start, stop, or restart.")
            return
        res, code = systemd_lifecycle(action)
        self._invalidate_samples()
        if code >= 400 or not res.get("ok"):
            self._problem(code if code >= 400 else 500, res.get("code") or "lifecycle_failed",
                          res.get("error") or "Daemon lifecycle request failed.")
            return
        self._send_json(res, code)

    def _post_daemon_startup_config(self, body: dict, auth_role: str, scopes: frozenset[str]):
        if not self._require_admin(auth_role, scopes, "daemon startup configuration"):
            return
        unknown = set(body) - {"topology", "out_if", "in_if", "xdp_mode", "restart"}
        if unknown:
            self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
            return
        restart = body.get("restart", False)
        if not isinstance(restart, bool):
            self._problem(400, "invalid_restart", "restart must be a boolean.")
            return
        res, code = write_startup_config(
            body.get("topology", ""), body.get("out_if", ""), body.get("in_if", ""),
            body.get("xdp_mode", "auto"), sock_path=self.SOCK_PATH, restart=restart,
        )
        if code >= 400:
            self._problem(code, res["code"], res["error"])
            return
        restarted = res["restarting"]
        if restarted:
            self._invalidate_samples()
        self._send_json({"ok": True, "saved": True, "restarting": restarted,
                         "startup_config": res}, 202 if restarted else 200)

    def _post_operation(self, lapis, actor, role, body, *, scopes=frozenset()):
        from . import daemon_manager as _dm

        unknown_top = set(body) - {"action", "id", "instance", "arguments"}
        if unknown_top:
            return self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown_top))}.")

        raw_idem = self.headers.get("Idempotency-Key")
        idem_key = None
        if raw_idem is not None:
            idem_key = _parse_idempotency_key(raw_idem)
            if idem_key is None:
                return self._problem(400, "invalid_idempotency_key", "Idempotency-Key must be a valid RFC 9651 token or string.")

        action = body.get("action")
        op = body.get("id")
        instance = body.get("instance", "")
        args = body.get("arguments", {})

        if op is None and idem_key is not None:
            op = idem_key if OP_ID.fullmatch(idem_key) else sha256(idem_key.encode("utf-8")).hexdigest()[:32]
        elif op is not None and idem_key is not None:
            derived = idem_key if OP_ID.fullmatch(idem_key) else sha256(idem_key.encode("utf-8")).hexdigest()[:32]
            if isinstance(op, str) and op != derived and op != idem_key:
                return self._problem(400, "idempotency_key_mismatch", "Body id does not match Idempotency-Key header.")

        if (not isinstance(action, str) or action not in _JOURNALED_ACTIONS or not isinstance(op, str) or not OP_ID.fullmatch(op)
                or not isinstance(instance, str) or not isinstance(args, dict)):
            return self._problem(400, "invalid_operation", "Send a supported action with its operation ID and arguments.")

        if action == "promote-scaler":
            return self._problem(
                501,
                "feature_removed",
                "promote-scaler has been removed in /api/v1.",
                extra_headers=[("Deprecation", "true"), ("Sunset", _SUNSET_RFC8594)],
            )

        lifecycle = action.startswith("daemon/")
        if lifecycle:
            enabled = bool(getattr(self, "ENABLE_LIFECYCLE_API", False) or _dm.ENABLE_LIFECYCLE_API)
            if not enabled:
                return self._problem(403, "lifecycle_api_disabled",
                                     "Daemon lifecycle API is disabled by default. Enable with --enable-lifecycle-api.")
            if not self._require_admin(role, scopes, "daemon lifecycle control"):
                return
            override_args = set(args) & _STARTUP_OVERRIDE_FIELDS
            if override_args:
                return self._problem(
                    400,
                    "lifecycle_overrides_unsupported",
                    f"Startup override argument(s) are not supported ({', '.join(sorted(override_args))}); lifecycle delegates purely to systemd/Polkit.",
                )

        allowed_args = _ACTION_ALLOWED_ARGS.get(action, frozenset())
        unknown_args = set(args) - allowed_args
        if unknown_args:
            return self._problem(422, "unknown_field", f"Unexpected argument(s) for {action}: {', '.join(sorted(unknown_args))}.")

        # Enforce 3-tier RBAC before reserving/journal writes (P0-02).
        if action == "lock":
            return self._post_lock(lapis, args)
        if action == "discard" and not self._require_admin(role, scopes, "discard"):
            return
        if action == "detach" and not self._require_admin(role, scopes, "detach"):
            return
        if action == "revision-delete" and not self._require_admin(role, scopes, "revision-delete"):
            return
        if action == "restore" and not self._require_admin(role, scopes, "restore"):
            return
        if action == "acl/import-json" and not self._require_admin(role, scopes, "acl/import-json"):
            return
        if action == "unlock" and args.get("discard_dirty") is True and not self._require_admin(role, scopes, "unlock --discard-dirty"):
            return
        if action == "block" and args.get("permanent") is True and not self._require_admin(role, scopes, "permanent block"):
            return
        if action == "mode" and str(args.get("mode", "")).strip().lower() == "observe" and not self._require_admin(role, scopes, "observe mode"):
            return
        if action in ("stage", "acl/stage"):
            cmds = args.get("commands")
            if isinstance(cmds, list) and any(
                isinstance(c, str) and re.fullmatch(r"SET [ -~]+", c) and "|" not in c and _command_requires_admin(c)
                for c in cmds
            ):
                if not self._require_admin(role, scopes, "admin SET command"):
                    return

        if not lifecycle and not OP_ID.fullmatch(instance):
            return self._problem(409, "instance_required", "Reconnect to an updated daemon before making a change.")
        if lifecycle and instance and not OP_ID.fullmatch(instance):
            return self._problem(409, "instance_required", "Reconnect to an updated daemon before making a change.")

        store = self.OPERATIONS
        outcome = "unavailable"
        operation = None
        if store:
            try:
                outcome, operation = store.reserve(op, actor, action, instance, args)
            except (OSError, sqlite3.Error):
                pass
        if outcome == "unavailable" and action not in ("rollback", "acl/rollback", "cancel-commit"):
            return self._problem(503, "journal_unavailable", "The operation journal is unavailable. No change was sent.")
        if outcome == "conflict":
            return self._problem(422, "idempotency_payload_mismatch",
                                 "The Idempotency-Key or operation ID was already used with a different payload.")
        if outcome == "existing":
            if operation["state"] == "rejected":
                return self._problem(409, "operation_rejected", "The previous request was rejected.",
                                     extra={"operation": operation, "replayed": True})
            if operation["state"] == "pending":
                return self._problem(409, "operation_in_flight", "The operation is currently in progress.",
                                     extra={"operation": operation, "replayed": True},
                                     extra_headers=[("Location", f"/api/v1/operations/{op}"), ("Retry-After", "2")])
            status_code = 202 if operation["state"] == "unknown" else 200
            headers = [("Location", f"/api/v1/operations/{op}")] if status_code == 202 else None
            return self._send_json({"ok": True, "operation": operation, "replayed": True}, status_code, extra_headers=headers)

        if not lifecycle:
            lapis.operation = (instance, op)
        on_complete = (lambda phase: self._record_lifecycle(store, op, phase)) if lifecycle else None
        self._operation_capture = True
        self._operation_response = ({"ok": False}, 500, "application/problem+json", None)
        try:
            self._dispatch_operation(action, args, lapis, role, scopes=scopes, instance=instance if lifecycle else "",
                                     on_complete=on_complete)
        finally:
            self._operation_capture = False
        result, status, _media_type, extra_headers = self._operation_response
        detail = result.get("detail") or result.get("error") or result.get("data") or ""
        if action in ("confirm", "acl/confirm") and detail in ("kernel confirmed; persistence pending", "confirmed persistence=pending"):
            result = {**result, "ok": True, "persistence": "pending"}
            status = 200
        if action in ("rollback", "acl/rollback") and detail == "rolled-back recovery=pending":
            result = {**result, "recovery": "pending"}
        if detail in ("daemon instance changed", "draft or trial changed; reload review", "draft changed; reload review",
                      "draft changed; reload the current values"):
            result = {**result, "code": "state_changed"}
            status = 409
        uncertain = lapis.delivery_uncertain
        state = "unknown" if uncertain else "accepted" if result.get("ok") else "rejected"
        journal_available = outcome == "new"
        if journal_available:
            try:
                if action in ("rollback", "acl/rollback") and result.get("recovery") == "pending":
                    store.finish(op, state, stage="rollback:restoring")
                else:
                    store.finish(op, state)
            except (OSError, sqlite3.Error):
                journal_available = False
        self._invalidate_samples()
        if not uncertain and status < 400 and result.get("ok"):
            self._notify_sse_change(f"operation:{action}")
        operation = {"id": op, "action": action, "state": state}
        if uncertain:
            return self._send_json(
                {"ok": True, "operation": operation, "journal_available": journal_available},
                202,
                extra_headers=[("Location", f"/api/v1/operations/{op}")],
            )
        if status >= 400 or not result.get("ok"):
            err_status = status if status >= 400 else 409
            err_code = result.get("code") or "operation_failed"
            err_detail = str(detail or "Operation failed.")
            extra = {k: v for k, v in result.items()
                     if k not in ("ok", "type", "title", "status", "detail", "code", "error", "correlation_id")}
            extra["operation"] = operation
            extra["journal_available"] = journal_available
            return self._problem(err_status, err_code, err_detail, extra=extra, extra_headers=extra_headers)

        is_async = status == 202 or (action in _ASYNC_ACTIONS and result.get("ok") and not result.get("unchanged"))
        resp_status = 202 if is_async else status
        resp_headers = list(extra_headers or [])
        if resp_status == 202:
            resp_headers.append(("Location", f"/api/v1/operations/{op}"))
        return self._send_json(
            {**result, "operation": operation, "journal_available": journal_available},
            resp_status,
            extra_headers=resp_headers or None,
        )

    def _record_lifecycle(self, store, operation, phase):
        try:
            store.finish_lifecycle(operation, phase)
        except (OSError, sqlite3.Error):
            pass
        self._invalidate_samples()

    def _dispatch_operation(self, action, body, lapis, auth_role, *, scopes=frozenset(), instance="", on_complete=None):
        is_admin = self._is_admin(auth_role, scopes)
        try:
            if action == "mode":
                if auth_role not in ("operator", "admin"):
                    self._problem(403, "operator_required", "Operator role required.")
                    return
                if str(body.get("mode", "")).strip().lower() == "observe" and not is_admin:
                    self._problem(403, "admin_required", "Admin role is required to switch to observe mode.")
                    return
                with attachment_operation() as available:
                    if available:
                        response = self._mode_reply(lapis, body)
                    else:
                        response = ({"ok": False, "code": "engine_operation_pending",
                                     "error": "Wait for the current engine operation to finish."}, 409)
                self._send_json(*response)
            elif action in ("daemon/start", "daemon/stop", "daemon/restart"):
                sub = action.removeprefix("daemon/")
                res, code = systemd_lifecycle(sub)
                if on_complete is not None:
                    on_complete("failed" if code >= 400 else ("stopped" if sub == "stop" else "running"))
                self._send_json(res, code)
            elif action == "stage":
                self._post_stage(lapis, body, is_admin=is_admin)
            elif action == "acl/stage":
                cmds = body.get("commands")
                if not isinstance(cmds, list) or not cmds or any(
                        not isinstance(c, str) or not c.startswith("SET acl ") for c in cmds):
                    self._problem(400, "invalid_acl_stage", "ACL stage requires non-empty list of 'SET acl ...' commands.")
                    return
                if any(c.startswith("SET acl ep-session ") or c.startswith("SET acl sched-mask ") for c in cmds):
                    self._problem(400, "live_acl_not_stageable",
                                  "Live runtime ACL commands (ep-session, sched-mask) cannot be staged.")
                    return
                self._post_stage(lapis, body, is_admin=is_admin)
            elif action in ("validate", "acl/validate"):
                self._post_validate(lapis, body)
            elif action in ("commit", "acl/commit"):
                self._post_commit(lapis, body)
            elif action in ("confirm", "acl/confirm", "rollback", "acl/rollback", "discard", "cancel-commit"):
                base_action = action.removeprefix("acl/")
                generation = body.get("generation")
                if not self._valid_generation(generation):
                    self._problem(400, "invalid_generation", "Reload the current draft review.")
                    return
                cmd = f"{base_action.upper()} IF {generation}"
                if base_action in ("confirm", "rollback", "cancel-commit") and body.get("persist_id") is not None:
                    persist_id = body.get("persist_id")
                    if not isinstance(persist_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", persist_id):
                        self._problem(400, "invalid_persist_id", "persist_id must be 1-32 alphanumeric, '.', '_', or '-' characters.")
                        return
                    cmd = f"{base_action.upper()} PERSIST {persist_id} IF {generation}"
                self._send_json(lapis.ok(cmd, include_actor=True))
            elif action == "lock":
                self._post_lock(lapis, body)
            elif action == "unlock":
                self._post_unlock(lapis, body, is_admin=is_admin)
            elif action == "acl/ep-session":
                self._post_acl_ep_session(lapis, body)
            elif action == "acl/sched-mask":
                self._post_acl_sched_mask(lapis, body)
            elif action == "acl/import-json":
                self._post_acl_import_json(lapis, body, is_admin=is_admin)
            elif action in ("attach", "detach"):
                if action == "detach" and not is_admin:
                    self._problem(403, "admin_required", "Admin privileges are required for detach.")
                    return
                with attachment_operation() as available:
                    if not available:
                        response = ({"ok": False, "code": "engine_operation_pending",
                                     "error": "An engine operation is in progress. Wait for it to finish and refresh the packet path."}, 409)
                    elif action == "attach":
                        response = self._attach_reply(lapis, body)
                    else:
                        response = self._attachment_reply(lapis.ok("DETACH", include_actor=True))
                self._send_json(*response)
            elif action == "net/probe":
                if auth_role not in ("operator", "admin"):
                    self._problem(403, "operator_required", "Operator role required.")
                    return
                self._post_net_probe(lapis, body)
            elif action == "block":
                self._post_block(lapis, body, is_admin=is_admin)
            elif action == "unblock":
                self._post_unblock(lapis, body)
            elif action == "restore":
                if not is_admin:
                    self._problem(403, "admin_required", "Admin privileges are required for restore.")
                    return
                revision = body.get("revision")
                generation = body.get("generation")
                if not self._valid_generation(revision) or not 0 < int(revision) < 2**64:
                    self._problem(400, "invalid_revision", "Revision must be a positive integer.")
                    return
                if generation is not None and not self._valid_generation(generation):
                    self._problem(400, "invalid_generation", "Reload the current draft review.")
                    return
                cmd = f"STAGE {generation} SET restore {revision}" if generation is not None else f"SET restore {revision}"
                self._send_json(lapis.ok(cmd, include_actor=True))
            elif action == "revision-delete":
                if not is_admin:
                    self._problem(403, "admin_required", "Admin privileges are required for revision-delete.")
                    return
                revision = body.get("revision")
                generation = body.get("generation")
                if (not self._valid_generation(revision) or not 0 < int(revision) < 2**64
                        or not self._valid_generation(generation)):
                    self._problem(400, "invalid_revision", "Provide a saved revision and reload the draft review.")
                    return
                reply = lapis.ok(f"DELETE-REVISION {revision} IF {generation}", include_actor=True)
                if not reply["ok"]:
                    reply["error"] = reply["data"]
                self._send_json(reply, 200 if reply["ok"] else 409)
            else:
                self._problem(404, "not_found", "Unknown operation action.")
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._problem(500, "internal_error", "Internal WebUI error.")

    def _post_net_probe(self, lapis: LapisSocket, body: dict):
        enabled = body.get("enabled")
        if not isinstance(enabled, bool):
            self._problem(400, "invalid_probe", "enabled must be a boolean.")
            return
        interval_ms = body.get("interval_ms")
        timeout_ms = body.get("timeout_ms")
        if interval_ms is not None and (type(interval_ms) is not int or not 100 <= interval_ms <= 3600000):
            self._problem(400, "invalid_probe", "interval_ms must be an integer between 100 and 3600000.")
            return
        if timeout_ms is not None and (type(timeout_ms) is not int or not 50 <= timeout_ms <= 60000):
            self._problem(400, "invalid_probe", "timeout_ms must be an integer between 50 and 60000.")
            return
        if not enabled:
            cmd = "PROBE disable"
        else:
            parts = ["PROBE", "enable"]
            if interval_ms is not None:
                parts.append(f"interval_ms={interval_ms}")
            if timeout_ms is not None:
                parts.append(f"timeout_ms={timeout_ms}")
            cmd = " ".join(parts)
        reply = lapis.ok(cmd, include_actor=True)
        self._send_json(reply, 200 if reply["ok"] else 400)

    def _post_lock(self, lapis: LapisSocket, body: dict):
        self._problem(501, "lock_unavailable", "WebUI changes use candidate generation checks and persistent confirmation tokens.")

    def _post_unlock(self, lapis: LapisSocket, body: dict, *, is_admin: bool = False):
        discard_dirty = body.get("discard_dirty", False)
        if not isinstance(discard_dirty, bool):
            self._problem(400, "invalid_unlock", "discard_dirty must be a boolean.")
            return
        if discard_dirty and not is_admin:
            self._problem(403, "admin_required", "Admin privileges are required for unlock with discard_dirty=true.")
            return
        cmd = "UNLOCK --discard-dirty" if discard_dirty else "UNLOCK"
        reply = lapis.ok(cmd, include_actor=True)
        self._send_json(reply, 200 if reply["ok"] else 409)

    def _post_acl_ep_session(self, lapis: LapisSocket, body: dict):
        op = body.get("op")
        if op not in ("add", "del", "revoke"):
            self._problem(400, "invalid_ep_session", "op must be add, del, or revoke.")
            return
        raw_target = body.get("cidr", body.get("ip"))
        if not isinstance(raw_target, str) or not raw_target.strip() or "%" in raw_target:
            self._problem(400, "invalid_ep_session", "Valid IPv4/IPv6 address or CIDR is required.")
            return
        target = raw_target.strip()
        try:
            ipaddress.ip_network(target, strict=False)
        except ValueError:
            self._problem(400, "invalid_ep_session", "Valid IPv4/IPv6 address or CIDR is required.")
            return
        parts = ["SET", "acl", "ep-session", op, target]
        if op == "add":
            if "ugrp" in body and body["ugrp"] is not None:
                ugrp = _parse_u64_token(body["ugrp"])
                if ugrp is None:
                    self._problem(400, "invalid_ep_session", "ugrp must be a valid uint64.")
                    return
                parts.append(f"ugrp={ugrp}")
            if "dgrp" in body and body["dgrp"] is not None:
                dgrp = _parse_u64_token(body["dgrp"])
                if dgrp is None:
                    self._problem(400, "invalid_ep_session", "dgrp must be a valid uint64.")
                    return
                parts.append(f"dgrp={dgrp}")
            if "ttl" in body and body["ttl"] is not None:
                ttl = body["ttl"]
                if type(ttl) is not int or not 0 <= ttl <= 86400:
                    self._problem(400, "invalid_ep_session", "ttl must be an integer between 0 and 86400.")
                    return
                parts.append(f"ttl={ttl}")
        elif any(body.get(k) is not None for k in ("ugrp", "dgrp", "ttl")):
            self._problem(400, "invalid_ep_session", "ugrp, dgrp, and ttl are only valid for op=add.")
            return
        reply = lapis.ok(" ".join(parts), include_actor=True)
        self._send_json(reply, 200 if reply["ok"] else 400)

    def _post_acl_sched_mask(self, lapis: LapisSocket, body: dict):
        raw = body.get("mask", body.get("sched_mask"))
        val = _parse_u64_token(raw)
        if val is None:
            self._problem(400, "invalid_sched_mask", "mask must be a non-negative uint64.")
            return
        reply = lapis.ok(f"SET acl sched-mask {val}", include_actor=True)
        self._send_json(reply, 200 if reply["ok"] else 400)

    def _post_acl_import_json(self, lapis: LapisSocket, body: dict, *, is_admin: bool = False):
        if not is_admin:
            self._problem(403, "admin_required", "Admin privileges are required for acl/import-json.")
            return
        if "policy" in body or "json" in body:
            if "path" in body:
                self._problem(400, "invalid_acl_import", "Provide either policy/json or path, not both.")
                return
            if "policy" in body:
                if not isinstance(body["policy"], dict):
                    self._problem(400, "invalid_acl_import", "policy must be a JSON object.")
                    return
                payload_bytes = json.dumps(body["policy"], separators=(",", ":")).encode("utf-8")
            else:
                raw_json = body["json"]
                if not isinstance(raw_json, str) or not raw_json.strip():
                    self._problem(400, "invalid_acl_import", "json must be a non-empty JSON string.")
                    return
                try:
                    parsed = json.loads(raw_json)
                except ValueError:
                    self._problem(400, "invalid_acl_import", "json must be valid JSON.")
                    return
                if not isinstance(parsed, dict):
                    self._problem(400, "invalid_acl_import", "json must decode to a JSON object.")
                    return
                payload_bytes = raw_json.encode("utf-8")
            reply = lapis.send_with_memfd("SET acl policy-json memfd", payload_bytes, include_actor=True)
            self._send_json(reply, 200 if reply["ok"] else 400)
            return
        if "path" in body:
            fpath = body["path"]
            if os.geteuid() != 0:
                self._problem(403, "memfd_required", "Non-root WebUI must import ACL policy via inline policy/json (memfd), not filesystem path.")
                return
            if not isinstance(fpath, str) or not fpath.startswith("/") or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7f or c == "|" for c in fpath) or ".." in fpath.split("/"):
                self._problem(400, "invalid_acl_import", "path must be a clean absolute path without whitespace, control characters, or traversal.")
                return
            real_path = os.path.realpath(fpath)
            if not os.path.isfile(real_path):
                self._problem(400, "invalid_acl_import", "path must reference an existing regular file.")
                return
            reply = lapis.ok(f"SET acl policy-json {real_path}", include_actor=True)
            self._send_json(reply, 200 if reply["ok"] else 400)
            return
        self._problem(400, "invalid_acl_import", "Provide policy object or json string for acl/import-json.")

    def _post_commit(self, lapis: LapisSocket, body: dict):
        secs = body.get("seconds", 30)
        generation = body.get("generation")
        label = body.get("label", "")
        persist_id = body.get("persist_id")
        if type(secs) is not int or not 1 <= secs <= 3600 or not self._valid_generation(generation):
            self._problem(400, "invalid_commit", "Provide a 1–3600 second timeout and the current draft generation.")
            return
        if persist_id is not None and (not isinstance(persist_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", persist_id)):
            self._problem(400, "invalid_persist_id", "persist_id must be 1-32 alphanumeric, '.', '_', or '-' characters.")
            return
        if not isinstance(label, str) or len(label) > 95 or any(ch in label for ch in "\r\n\0|"):
            self._problem(400, "invalid_label", "Commit note must be a single line under 96 characters.")
            return
        clean_label = re.sub(r"[\x00-\x1f\x7f]+", "", label).strip()
        cmd = f"COMMIT {secs} IF {generation} PERSIST"
        if persist_id is not None:
            cmd += f" {persist_id}"
        if clean_label:
            cmd += f" LABEL {clean_label}"
        with attachment_operation() as available:
            if available:
                reply = lapis.ok(cmd, include_actor=True)
        if available:
            if reply.get("ok"):
                kv = _parse_kv(reply.get("data", ""))
                if "persist_id" in kv:
                    reply["persist_id"] = kv["persist_id"]
                elif persist_id is not None:
                    reply["persist_id"] = persist_id
            self._send_json(reply, 202 if reply.get("ok") else 409)
        else:
            self._problem(409, "engine_operation_pending", "Wait for the current engine operation to finish.")

    @staticmethod
    def _valid_generation(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value) is not None

    def _post_validate(self, lapis: LapisSocket, body: dict):
        if "generation" not in body:
            self._send_json(lapis.ok("VALIDATE", include_actor=True))
            return
        generation = body["generation"]
        if not self._valid_generation(generation) or not 0 <= int(generation) < 2**64:
            self._problem(400, "invalid_generation", "Provide the current candidate generation.")
            return
        reply = lapis.ok(f"VALIDATE IF {generation}", include_actor=True)
        result = reply["data"].strip()
        if not reply["ok"]:
            if result == "candidate_changed":
                self._problem(409, "candidate_changed", "The candidate changed. Refresh review and validate again.")
            elif result == "unknown command":
                self._problem(503, "guarded_validation_unavailable",
                              "Update the LAPIS daemon to enable generation-checked validation.")
            else:
                self._problem(422, "validation_failed", result or "Validation failed.")
            return
        if _parse_kv(result).get("generation") != str(int(generation)):
            self._problem(503, "guarded_validation_unavailable",
                          "The daemon did not verify the requested candidate generation.")
            return
        self._send_json({**reply, "generation": generation})

    def _post_stage(self, lapis: LapisSocket, body, *, is_admin: bool = False):
        commands = body.get("commands")
        generation = body.get("generation")
        if (not self._valid_generation(generation) or not isinstance(commands, list) or not 1 <= len(commands) <= 40 or
                any(not isinstance(cmd, str) or not re.fullmatch(r"SET [ -~]+", cmd) or "|" in cmd for cmd in commands)):
            self._problem(400, "invalid_stage", "Invalid draft or command format.")
            return
        if any(_command_requires_admin(cmd) for cmd in commands) and not is_admin:
            self._problem(403, "admin_required", "Admin privileges are required for this SET command.")
            return
        command = f"STAGE {generation} " + "|".join(commands)
        if len(command) >= CONTROL_LINE_BYTES:
            self._problem(400, "payload_too_large", "Draft changes exceed the request limit.")
            return
        reply = lapis.ok(command, include_actor=True)
        if not reply["ok"]:
            self._problem(409 if "changed" in reply["data"].lower() else 400, "stage_failed", reply["data"])
            return
        self._send_json(reply)

    def _mode_reply(self, lapis: LapisSocket, body: dict):
        mode = str(body.get("mode", "")).strip().lower()
        if mode not in ("observe", "enforce"):
            return {"ok": False, "code": "invalid_mode", "error": "Mode must be observe or enforce."}, 400
        if lapis.operation:
            return self._direct_mode_reply(lapis, mode, body.get("generation"))
        req_gen = body.get("generation") if "generation" in body and body.get("generation") is not None else None
        if req_gen is not None and not self._valid_generation(req_gen):
            return {"ok": False, "code": "invalid_generation", "error": "Refresh the running mode and try again."}, 400

        status = _build_status_dict(lapis, self.SOCK_PATH)
        if not status.get("running"):
            return {"ok": False, "code": "daemon_offline", "error": status.get("daemon_error") or "Daemon is offline."}, 409
        if req_gen is not None:
            cur_gen = status.get("candidate_generation")
            if cur_gen is not None and str(cur_gen) != str(int(req_gen)):
                return {"ok": False, "code": "state_changed", "error": "Draft or mode changed; reload status and try again."}, 409
        if status.get("attached") is not True:
            return {"ok": False, "code": "not_attached", "error": "Attach an XDP interface in Network -> XDP Attachment first."}, 409
        if status.get("pending_confirm") or status.get("commit_preparing"):
            return {"ok": False, "code": "commit_pending", "error": "Finish or cancel the active commit trial first."}, 409
        if status.get("mode_commit") != "1":
            return {"ok": False, "code": "mode_commit_unsupported",
                    "error": "The running daemon predates the mode switch. Restart LAPIS with the rebuilt binary."}, 409
        if status.get("confirm_probe") != "not_required":
            error = ("Configure the daemon's TCP confirmation probe first." if status.get("confirm_probe") == "unconfigured"
                     else "Change mode in Policy and use Commit to verify the TCP confirmation probe.")
            return {"ok": False, "code": "confirm_probe_required", "error": error}, 409

        generation = req_gen if req_gen is not None else status.get("candidate_generation")
        if not self._valid_generation(generation):
            return {"ok": False, "code": "invalid_generation", "error": "Refresh the running mode and try again."}, 400
        persist_id = secrets.token_hex(16)
        lapis.pin_snapshot_peer()
        commit_res = lapis.ok(f"COMMIT MODE {mode} IF {generation} PERSIST {persist_id}", include_actor=True)
        if not commit_res["ok"]:
            return {"ok": False, "code": "mode_apply_failed", "error": commit_res["data"] or "Failed to apply mode."}, 409
        if commit_res["data"] == "unchanged":
            return {"ok": True, "mode": mode, "unchanged": True}, 200
        trial_generation = _parse_kv(commit_res["data"]).get("generation")
        if not self._valid_generation(trial_generation):
            return {"ok": False, "code": "mode_trial_unverified", "error": "Could not verify the mode trial. Check Commit."}, 409
        if commit_res["data"].startswith("preparing-commit "):
            active = self._wait_mode_commit(lapis, "commit_preparing")
            if not active or active.get("pending_confirm") != "1" or active.get("mode") != mode:
                return {"ok": False, "code": "mode_trial_inactive", "error": "The mode trial did not become active. Check Commit."}, 409

        confirm_res = lapis.ok(f"CONFIRM PERSIST {persist_id} IF {trial_generation}", include_actor=True)
        if not confirm_res["ok"]:
            return {"ok": False, "code": "mode_confirm_failed", "error": confirm_res["data"] or "Failed to confirm mode."}, 409
        if _parse_kv(confirm_res["data"]).get("persistence") == "pending":
            active = self._wait_mode_commit(lapis, "pending_confirm")
            if not active or active.get("mode") != mode:
                return {"ok": False, "code": "mode_persist_pending",
                        "error": "Mode was confirmed, but saving has not completed. Check Commit."}, 409
        return {"ok": True, "mode": mode, "generation": str(int(trial_generation) + 1)}, 200

    def _direct_mode_reply(self, lapis: LapisSocket, mode: str, generation):
        if not self._valid_generation(generation):
            return {"ok": False, "code": "invalid_generation", "error": "Refresh the running mode and try again."}, 400
        lapis.pin_snapshot_peer()
        reply = lapis.ok(f"COMMIT MODE {mode} IF {generation}", include_actor=True)
        if not reply["ok"]:
            return {"ok": False, "code": "mode_apply_failed", "error": reply["data"] or "Failed to apply mode."}, 409
        if reply["data"] == "unchanged":
            return {"ok": True, "mode": mode, "unchanged": True}, 200
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            raw = lapis.send("GET running", deadline=deadline)
            if not raw.startswith("OK "):
                break
            status = _parse_kv(raw)
            if status.get("commit_preparing") == "0":
                if status.get("commit_preparation") in ("failed", "cancelled", "timeout"):
                    return {"ok": False, "code": "mode_apply_failed", "error": "The daemon could not apply the protection mode."}, 409
                if status.get("pending_confirm") == "0" and status.get("mode") == mode:
                    return {"ok": True, "mode": mode}, 200
            time.sleep(0.05)
        lapis.delivery_uncertain = True
        return {"ok": False, "code": "mode_unverified", "error": "The mode switch is still being verified."}, 503

    @staticmethod
    def _wait_mode_commit(lapis: LapisSocket, field: str):
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            raw = lapis.send("GET running", deadline=deadline)
            if not raw.startswith("OK "):
                break
            status = _parse_kv(raw)
            if status.get(field) == "0":
                return status
            time.sleep(0.05)
        return None

    def _attach_reply(self, lapis: LapisSocket, body: dict):
        out = str(body.get("out", "")).strip()
        inn = str(body.get("in", "")).strip()
        mode = body.get("mode", "auto")
        strict_offload = body.get("strict_offload", False)
        if not isinstance(strict_offload, bool):
            return {"ok": False, "code": "invalid_strict_offload", "error": "strict_offload must be a boolean."}, 400
        if mode not in ("auto", "native", "generic"):
            return {"ok": False, "code": "invalid_xdp_mode", "error": "XDP mode must be Auto, Native, or Generic."}, 400
        if not out or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", out):
            return {"ok": False, "code": "invalid_interface", "error": "Invalid interface name."}, 400
        st = _build_status_dict(lapis, self.SOCK_PATH)
        if not st.get("running"):
            return {"ok": False, "code": "daemon_offline",
                    "error": "The engine is unavailable. Open Kernel & Daemon and check the control connection."}, 503
        topology = st.get("topology", "inline")
        requested = body.get("topology", topology)
        if requested not in ("host", "inline"):
            return {"ok": False, "code": "invalid_topology", "error": "Select Host or Inline to attach XDP."}, 400
        if requested != topology:
            target = "Host" if requested == "host" else "Inline"
            return {"ok": False, "code": "topology_mismatch",
                    "error": f"Switching to {target} requires a daemon restart. Use Save & Restart Engine in Network & Services or lapisctl net topology set --restart."}, 409
        is_host = topology == "host"
        suffix = "" if mode == "auto" else f" {mode}"
        if strict_offload:
            suffix += " strict-offload"
        if is_host:
            if inn:
                return {"ok": False, "code": "invalid_interface", "error": "Host topology attaches one interface."}, 400
            reply = lapis.ok(f"ATTACH {out}{suffix}", include_actor=True)
        else:
            if not inn:
                return {"ok": False, "code": "invalid_interface", "error": "Select an Outside and an Inside interface for Inline."}, 400
            if out == inn:
                return {"ok": False, "code": "invalid_interface", "error": "Select different Outside and Inside interfaces for Inline."}, 400
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", inn):
                return {"ok": False, "code": "invalid_interface", "error": "Invalid interface name."}, 400
            reply = lapis.ok(f"ATTACH {out} {inn}{suffix}", include_actor=True)
        if reply["ok"]:
            reply["native_fallback"] = _parse_kv(reply["data"]).get("native_fallback", "0") in ("1", "2", "3")
        return self._attachment_reply(reply)

    @staticmethod
    def _attachment_reply(reply: dict):
        code = 200
        if not reply["ok"]:
            detail = reply["data"]
            reply["error"] = topology_error(detail)
            if detail in ("root privileges required", "scheduler privileges required") or detail.startswith("permission denied"):
                code = 403
                if detail == "root privileges required":
                    reply["error"] = "Detaching XDP requires root. Run lapisctl DETACH from a root shell."
            elif detail.startswith(("socket not found", "connection refused", "daemon response timed out")):
                code = 503
        return reply, code

    def _post_block_preview(self, lapis: LapisSocket, body: dict):
        unknown = set(body) - {"ip", "dst", "protocol", "dport", "ports", "ttl"}
        if unknown:
            self._problem(422, "unknown_field", f"Unexpected field(s): {', '.join(sorted(unknown))}.")
            return
        self._post_block(lapis, body, preview=True)

    @staticmethod
    def _validate_ipv6_block_source(source):
        if not isinstance(source, str) or "%" in source:
            raise ValueError
        net = ipaddress.IPv6Network(source, strict=False)
        if net.prefixlen not in (64, 128) or net.network_address.is_unspecified or (
            net.network_address.is_loopback or net.network_address.is_multicast
        ):
            raise ValueError
        return net

    def _post_block(self, lapis: LapisSocket, body: dict, preview=False, *, is_admin: bool = False):
        permanent = body.get("permanent", False)
        if not isinstance(permanent, bool):
            self._problem(400, "invalid_permanent", "permanent must be a boolean.")
            return
        if permanent:
            if not is_admin:
                self._problem(403, "admin_required", "Admin privileges are required for permanent blocks.")
                return
            self._problem(
                400,
                "unsupported_permanent_block",
                "Live blocks require a bounded TTL (1–86400s); use staged 'acl static-block add' (SET block add) for permanent blocks.",
            )
            return
        ttl = body.get("ttl", 60)
        if type(ttl) is not int or not 1 <= ttl <= 86400:
            self._problem(400, "invalid_ttl", "Block duration must be 1–86400 seconds.")
            return
        suffix = f" {ttl}"
        if "ipv6" in body:
            if preview:
                self._problem(400, "invalid_block_selector", "Preview supports IPv4 ingress selectors only.")
                return
            try:
                if set(body) - {"ipv6", "ttl", "permanent"}:
                    raise ValueError
                net = self._validate_ipv6_block_source(body["ipv6"])
            except ValueError:
                self._problem(400, "invalid_ipv6", "Choose a unicast IPv6 address or /64 prefix.")
                return
            self._send_json(lapis.ok(f"BLOCK-IPV6 {net}{suffix}", include_actor=True))
            return
        if preview:
            self._post_ingress_block(lapis, body, None, "", ttl)
        else:
            self._post_acl(lapis, body, "BLOCK", suffix)

    def _post_unblock(self, lapis: LapisSocket, body: dict):
        if "ipv6" not in body:
            self._post_acl(lapis, body, "UNBLOCK")
            return
        source = body["ipv6"]
        try:
            if set(body) != {"ipv6"}:
                raise ValueError
            net = self._validate_ipv6_block_source(source)
        except ValueError:
            self._problem(400, "invalid_ipv6", "Choose a unicast IPv6 address or /64 prefix.")
            return
        self._send_json(lapis.ok(f"UNBLOCK-IPV6 {net}", include_actor=True))

    def _post_acl(self, lapis: LapisSocket, body: dict, action, suffix=""):
        if "protocol" in body:
            self._post_ingress_block(lapis, body, action, suffix)
            return
        cls = body.get("class", "all")
        ip = body.get("ip")
        if "dport" in body or "dst" in body:
            dport, dst = body.get("dport"), body.get("dst")
            if cls not in ("tcp", "udp") or type(dport) is not int or not 1 <= dport <= 65535:
                self._problem(400, "invalid_port_selector", "Choose TCP or UDP and a destination port from 1 to 65535.")
                return
            try:
                if not isinstance(dst, str) or not isinstance(ip, str):
                    raise ValueError
                target = ipaddress.IPv4Address(dst)
                if ip != "any":
                    source = ipaddress.IPv4Address(ip)
                    if not int(source):
                        raise ValueError
                if not int(target):
                    raise ValueError
            except ValueError:
                self._problem(400, "invalid_ipv4", "Provide a destination IPv4 and a source IPv4 or 'any'.")
                return
            self._send_json(lapis.ok(f"{action}-IPV4 {ip} {cls} {target} {dport}{suffix}", include_actor=True))
            return
        try:
            if not isinstance(ip, str):
                raise ValueError
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            self._problem(400, "invalid_ipv4", "Invalid IPv4 address.")
            return
        if cls not in ("tcp", "udp", "icmp", "dns", "all"):
            self._problem(400, "invalid_class", "Invalid protocol class.")
            return
        self._send_json(lapis.ok(f"{action} {addr} {cls}{suffix}", include_actor=True))

    @staticmethod
    def _block_network(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9.]+(?:/[0-9.]+)?", value):
            raise ValueError
        network = ipaddress.IPv4Network(value, strict=False)
        _, _, mask = value.partition("/")
        if "." in mask and mask != str(network.netmask):
            raise ValueError
        return network

    def _post_ingress_block(self, lapis: LapisSocket, body: dict, action, suffix, ttl=None):
        proto, port = body.get("protocol"), body.get("dport")
        multi = "ports" in body
        if ("class" in body or (not multi and "dport" not in body) or
                proto not in ("tcp", "udp", "tcp-udp", "icmp-echo") or
                (port is not None and (multi or proto == "icmp-echo" or type(port) is not int or not 1 <= port <= 65535))):
            self._problem(400, "invalid_block_selector",
                          "Choose TCP, UDP, TCP + UDP or ICMP Echo Request and a compatible port selector.")
            return
        if multi:
            try:
                ports = self._block_ports(body["ports"])
                if proto == "icmp-echo" and ports != "any":
                    raise ValueError
            except ValueError:
                self._problem(400, "invalid_ports",
                              "Use up to 8 ports or ranges (1–65535), for example 80,443,8000-8100.")
                return
        try:
            src, dst = body.get("ip"), body.get("dst")
            source = self._block_network(src) if src != "any" else None
            target = self._block_network(dst)
            first, last = target.network_address.packed[0], target.broadcast_address.packed[0]
            if first == 0 or first <= 127 <= last or last >= 224:
                raise ValueError
            if source and source.prefixlen == 32 and not int(source.network_address):
                raise ValueError
        except ValueError:
            self._problem(400, "invalid_network",
                          "Use an IPv4 host, CIDR, or contiguous netmask. The destination must be a specific unicast host or subnet.")
            return
        src = ("any" if not source or source.prefixlen == 0 else
               str(source.network_address) if source.prefixlen == 32 else str(source))
        dst = str(target.network_address) if target.prefixlen == 32 else str(target)
        if action is None:
            rule = {"ip": src, "dst": dst, "protocol": proto, "dport": port, "ttl": ttl}
            if multi:
                rule["ports"] = ports
            self._send_json({"ok": True, "uses_prefix": "/" in src or "/" in dst, "rule": rule})
            return
        selector = ports if multi else port if port is not None else "any"
        verb = f"{action}-MULTI" if multi else f"{action}-IPV4"
        self._send_json(lapis.ok(f"{verb} {src} {proto} {dst} {selector}{suffix}", include_actor=True))

    @staticmethod
    def _block_ports(value):
        if value == "any":
            return value
        if not isinstance(value, str) or len(value) > 120:
            raise ValueError
        pieces = value.split(",")
        if len(pieces) > 8:
            raise ValueError
        ranges = []
        for piece in pieces:
            match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", piece.strip())
            if not match:
                raise ValueError
            low, high = int(match[1]), int(match[2] or match[1])
            if not 1 <= low <= high <= 65535:
                raise ValueError
            ranges.append((low, high))
        merged = []
        for low, high in sorted(ranges):
            if merged and low <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
            else:
                merged.append((low, high))
        return ",".join(str(low) if low == high else f"{low}-{high}" for low, high in merged)
