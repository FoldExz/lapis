import { tr } from "./language";
import {
  Activity, ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Copy, FileCode2, FileSearch,
  ListFilter, Pencil, Plus, Radio, RefreshCw, Search, Lock, Shield, SlidersHorizontal, Trash2, Upload, X,
} from "lucide-preact";
import { useMemo, useState } from "preact/hooks";
import {
  aclStage, format, request, useQuery, type AclAnalyzeResult,
} from "./api";
import type { Review, Status } from "./dashboard";
import { DataTable, type DataTableColumn } from "./data_table";
import {
  Badge, Empty, EmptyState, Modal, Notice, PageHeader, Panel, Tabs, formValues, useConfirm, useOperation, type Tone,
} from "./ui";

const subTabs = ["Rules", "Objects", "Live", "Analysis"] as const;
type SubTab = typeof subTabs[number];
type PolicyView = "candidate" | "running" | "effective";
type ProtoFilter = "all" | "ipv4" | "ipv6";

const POLICY_VIEW_OPTIONS: readonly { value: PolicyView; label: string }[] = [
  { value: "candidate", label: "Candidate" },
  { value: "running", label: "Running" },
  { value: "effective", label: "Effective" },
];

const STANDARD_PROTO_OPTIONS = ["any", "tcp", "udp", "icmp", "icmpv6"] as const;

const DEMO_ACL_POLICY: AclPolicyResponse = {
  ok: true,
  view: "candidate",
  policy: {
    default_action: "permit-inspect",
    acls: [
      {
        acl_id: 1,
        rules: [
          { acl_id: 1, seq: 10, name: "allow-https-ingress", action: "permit", proto: "tcp", src: "0.0.0.0/0", sport: "any", dst: "10.20.0.10/32", dport: "443", log: false },
          { acl_id: 1, seq: 20, name: "allow-dns-resolvers", action: "permit", proto: "udp", src: "10.20.0.0/16", sport: "any", dst: "1.1.1.1/32", dport: "53", log: false },
          { acl_id: 1, seq: 30, name: "ratelimit-ssh-mgmt", action: "rate_limit", proto: "tcp", src: "192.168.100.0/24", sport: "any", dst: "10.20.0.5/32", dport: "22", rate_pps: 50, rate_bps: 64000, log: true },
          { acl_id: 1, seq: 40, name: "drop-bogon-sources", action: "deny", proto: "any", src: "198.51.100.0/24", sport: "any", dst: "0.0.0.0/0", dport: "any", log: true },
          { acl_id: 1, seq: 50, name: "drop-smb-lateral", action: "deny", proto: "tcp", src: "0.0.0.0/0", sport: "any", dst: "10.20.0.0/16", dport: "445", log: true },
        ],
      },
      {
        acl_id: 2,
        rules: [
          { acl_id: 2, seq: 10, name: "allow-ipv6-https", action: "permit", proto: "tcp", src6: "2001:db8:1::/48", sport: "any", dst6: "2001:db8:2::10/128", dport: "443", log: false },
        ],
      },
    ],
    sets: [
      { name: "trusted-admins", family: "ipv4", entries: ["192.168.100.10/32", "192.168.100.11/32"] },
      { name: "rfc1918-internal", family: "ipv4", entries: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] },
    ],
    fqdns: [
      { hostname: "api.trusted.example", pfx_set: 1, family: "v4", ttl_s: 300 },
    ],
    schedules: [
      { id: 1, name: "business-hours", start_min: 480, end_min: 1080, days_mask: 62, tz_offset_min: 420 },
    ],
    attaches: [{ if: "ens18", dir: "ingress", hook: "xdp", stage: "pre", acl_ids: [1, 2], def_act: "permit-inspect" }],
    endpoints: [],
  },
};

const DEMO_ACL_STATS: AclStatsResponse = {
  ok: true,
  slot: 0,
  total: 6,
  rules: [
    { acl_id: 1, seq: 10, dir: "ingress", stage: "pre", ifindex: 2, pkts: 482910, bytes: 641920140, rl_drops: 0 },
    { acl_id: 1, seq: 20, dir: "ingress", stage: "pre", ifindex: 2, pkts: 91402, bytes: 8134778, rl_drops: 0 },
    { acl_id: 1, seq: 30, dir: "ingress", stage: "pre", ifindex: 2, pkts: 1248, bytes: 184704, rl_drops: 42 },
    { acl_id: 1, seq: 40, dir: "ingress", stage: "pre", ifindex: 2, pkts: 38410, bytes: 2458240, rl_drops: 0 },
    { acl_id: 1, seq: 50, dir: "ingress", stage: "pre", ifindex: 2, pkts: 0, bytes: 0, rl_drops: 0 },
    { acl_id: 2, seq: 10, dir: "ingress", stage: "pre", ifindex: 2, pkts: 14305, bytes: 19025650, rl_drops: 0 },
  ],
};

const DEMO_ACL_LOGS: AclLogsResponse = {
  ok: true,
  after_seq: "0",
  next_seq: "3",
  gap_detected: false,
  has_more: false,
  count: 3,
  logs: [
    { seq: "1", ts_ns: "1765550001000000000", acl_id: 1, rule_seq: 40, action: "deny", proto: "tcp", src: "198.51.100.42", sport: 51822, dst: "10.20.0.10", dport: 443, iface: "ens18" },
    { seq: "2", ts_ns: "1765550002500000000", acl_id: 1, rule_seq: 30, action: "rate_limit", proto: "tcp", src: "192.168.100.14", sport: 49310, dst: "10.20.0.5", dport: 22, iface: "ens18" },
    { seq: "3", ts_ns: "1765550004000000000", acl_id: 1, rule_seq: 40, action: "deny", proto: "tcp", src: "203.0.113.77", sport: 60124, dst: "10.20.0.22", dport: 445, iface: "ens18" },
  ],
};

const DEMO_ACL_ANALYZE: AclAnalyzeResult = {
  ok: true,
  view: "candidate",
  compile_ok: true,
  total_rules: 6,
  total_matched_packets: "628275",
  total_rl_drops: "42",
  zero_hit_rules: [50],
  metrics: { acls: 2, attaches: 1, sets: 2, schedules: 1, fqdns: 1 },
  findings: [],
};


type AclProps = {
  route: string[];
  status?: Status;
  review: Review | null;
  etag: string | null;
  operator: boolean;
  isAdmin: boolean;
  locked: boolean;
  revision: number;
  onChange: () => void;
};

type AclPolicyResponse = { ok: boolean; view: string; policy: Record<string, unknown> };
type AclStatsResponse = {
  ok: boolean; slot: number; total: number; offset?: number; limit?: number; truncated?: boolean;
  counter_epoch?: string; counter_reset_mono_ns?: string; rules: Record<string, unknown>[];
};
type AclLogsResponse = {
  ok: boolean; after_seq: string; next_seq: string; gap_detected: boolean; has_more: boolean;
  logs: Record<string, unknown>[]; count: number; acl_log_dropped?: string;
};
type InterfacesResponse = {
  ok?: boolean;
  interfaces?: { name?: string; ifindex?: number | string }[];
};

type RuleRow = {
  key: string;
  aclId: number;
  seq: number;
  name: string;
  srcCidr: string;
  srcPort: string;
  dstCidr: string;
  dstPort: string;
  proto: string;
  action: string;
  rateHint: string;
  applyState: string;
  hits: number | null;
  isDefault: boolean;
  family: "ipv4" | "ipv6" | "both";
  summary: string;
  signature: string;
  raw: Record<string, unknown>;
};

type RuleEditorState = {
  mode: "add" | "edit" | "clone";
  origAclId?: number;
  origSeq?: number;
  aclId: string;
  seq: string;
  action: string;
  proto: string;
  src: string;
  sport: string;
  dst: string;
  dport: string;
  ratePps: string;
  rateBps: string;
  sched: string;
  extra: string;
};

const EMPTY_RULE_DRAFT: RuleEditorState = {
  mode: "add",
  aclId: "0",
  seq: "100",
  action: "drop",
  proto: "",
  src: "",
  sport: "",
  dst: "",
  dport: "",
  ratePps: "",
  rateBps: "",
  sched: "",
  extra: "",
};

const SCHEDULE_DAYS = [
  { label: "Mon", bit: 1 << 1 },
  { label: "Tue", bit: 1 << 2 },
  { label: "Wed", bit: 1 << 3 },
  { label: "Thu", bit: 1 << 4 },
  { label: "Fri", bit: 1 << 5 },
  { label: "Sat", bit: 1 << 6 },
  { label: "Sun", bit: 1 << 0 },
] as const;

function formatCounter(val: unknown): string {
  if (val === undefined || val === null || val === "") return "0";
  const str = String(val).trim();
  if (/^\d+$/.test(str)) {
    const n = Number(str);
    if (Number.isSafeInteger(n)) return n.toLocaleString("en-US");
    try {
      return BigInt(str).toLocaleString("en-US");
    } catch {
      return str;
    }
  }
  const n = Number(str);
  return Number.isFinite(n) ? n.toLocaleString("en-US") : str;
}

function renderJsonList(items: unknown): Record<string, unknown>[] {
  return Array.isArray(items) ? (items.filter(item => item && typeof item === "object") as Record<string, unknown>[]) : [];
}

function nonEmpty(val: unknown): string {
  if (val === undefined || val === null) return "";
  const s = String(val).trim();
  return s && s !== "any" ? s : "";
}

function summarizeRule(rule: Record<string, unknown>) {
  const keys = [
    "proto", "src4", "dst4", "src6", "dst6", "src", "dst", "sport", "dport",
    "src_pfx_set", "dst_pfx_set", "sport_set", "dport_set", "proto_set",
    "tcp_flags", "dscp", "ugrp", "dgrp", "sched_mask", "sched", "rate_pps", "rate_bps",
  ];
  const parts = keys.flatMap(k => {
    const v = rule[k];
    return v !== undefined && v !== null && v !== "" && v !== 0 && v !== "0" ? [`${k}=${String(v)}`] : [];
  });
  return parts.length ? parts.join(" ") : "any";
}

function detectRuleFamily(rule: Record<string, unknown>): "ipv4" | "ipv6" | "both" {
  const src = String(rule.src ?? "");
  const dst = String(rule.dst ?? "");
  const l3 = String(rule.l3 ?? "").toLowerCase();
  const hasV6 = Boolean(
    nonEmpty(rule.src6) || nonEmpty(rule.dst6) || nonEmpty(rule.src6_mask) || nonEmpty(rule.dst6_mask)
    || nonEmpty(rule.ipv6_flow) || nonEmpty(rule.v6ext) || l3 === "ipv6" || l3 === "6"
    || src.includes(":") || dst.includes(":"),
  );
  const hasV4 = Boolean(
    nonEmpty(rule.src4) || nonEmpty(rule.dst4) || nonEmpty(rule.src4_mask) || nonEmpty(rule.dst4_mask)
    || l3 === "ipv4" || l3 === "4" || src.includes(".") || dst.includes("."),
  );
  if (hasV6 && !hasV4) return "ipv6";
  if (hasV4 && !hasV6) return "ipv4";
  return "both";
}

function actionTone(action: string): Tone {
  const a = action.toLowerCase();
  if (a.includes("drop") || a.includes("reject") || a.includes("deny")) return "red";
  if (a.includes("rate") || a.includes("limit") || a.includes("police")) return "amber";
  if (a.includes("challenge")) return "blue";
  if (a.includes("permit") || a.includes("pass") || a.includes("accept") || a.includes("allow")) return "green";
  return "gray";
}

function normalizeEditorAction(action: string): string {
  const a = action.trim().toLowerCase().replaceAll("_", "-");
  if (a === "permit" || a === "permit-inspect" || a === "accept" || a === "pass" || a === "allow") return "permit-inspect";
  if (a === "permit-bypass" || a === "bypass") return "permit-bypass";
  if (a === "drop" || a === "deny") return "drop";
  if (a === "reject") return "reject";
  if (a === "rate-limit" || a === "ratelimit" || a === "police") return "rate-limit";
  if (a === "challenge") return "challenge";
  return a || "drop";
}

function formatActionLabel(action: string): string {
  const a = action.trim();
  if (!a) return "—";
  return a.toUpperCase();
}

function formatAttachDir(val: unknown): string {
  if (val === 0 || val === "0") return "ingress";
  if (val === 1 || val === "1") return "egress";
  const s = String(val ?? "").trim();
  return s || "—";
}

function formatAttachHook(val: unknown): string {
  if (val === 0 || val === "0") return "xdp";
  if (val === 1 || val === "1") return "tc";
  const s = String(val ?? "").trim();
  return s || "—";
}

function formatAttachStage(val: unknown): string {
  if (val === 0 || val === "0") return "pre";
  if (val === 1 || val === "1") return "post";
  const s = String(val ?? "").trim();
  return s || "—";
}

function formatAttachDefault(att: Record<string, unknown>): string {
  const raw = att.def_act ?? att.default_action ?? att.default;
  if (raw === undefined || raw === null || raw === "") return "—";
  if (raw === 0 || raw === "0" || String(raw).toLowerCase() === "none") return "inherit";
  if (raw === 1 || raw === "1") return "permit-inspect";
  if (raw === 2 || raw === "2") return "permit-bypass";
  if (raw === 3 || raw === "3") return "drop";
  if (raw === 4 || raw === "4") return "reject";
  if (raw === 5 || raw === "5") return "redirect";
  return String(raw);
}

function formatDaysMask(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) return s || "—";
  const mask = Number(s) & 0x7f;
  if (mask === 0x7f) return "Daily";
  if (mask === 0x3e) return "Mon–Fri";
  if (mask === 0x41) return "Weekend";
  if (mask === 0) return "None";
  const labels = SCHEDULE_DAYS.filter(({ bit }) => (mask & bit) !== 0).map(({ label }) => label);
  return labels.length ? labels.join(", ") : s;
}

function formatScheduleWindow(sc: Record<string, unknown>): string {
  if (sc.start !== undefined || sc.end !== undefined) {
    return `${String(sc.start ?? "00:00")} – ${String(sc.end ?? "24:00")}`;
  }
  if (sc.start_hour !== undefined || sc.end_hour !== undefined) {
    const sh = String(Number(sc.start_hour ?? 0)).padStart(2, "0");
    const sm = String(Number(sc.start_min ?? 0)).padStart(2, "0");
    const eh = String(Number(sc.end_hour ?? 24)).padStart(2, "0");
    const em = String(Number(sc.end_min ?? 0)).padStart(2, "0");
    return `${sh}:${sm} – ${eh}:${em}`;
  }
  return "—";
}

function formatCounterReset(monoNsRaw?: string): string {
  if (!monoNsRaw) return tr("Never");
  const trimmed = String(monoNsRaw).trim();
  if (!trimmed || trimmed === "0") return tr("Never");
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n <= 0) return tr("Never");
  const totalSec = Math.floor(n / 1e9);
  if (totalSec < 60) return `${(n / 1e9).toFixed(1)}s ${tr("since boot")}`;
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) return `${hrs}h ${mins}m ${secs}s ${tr("since boot")}`;
  return `${mins}m ${secs}s ${tr("since boot")}`;
}

function formatNocTimestamp(row: Record<string, unknown>): string {
  const raw = row.ts_utc ?? row.timestamp ?? row.time ?? row.ts_ns ?? row.ts_ms ?? row.t;
  if (raw === undefined || raw === null || raw === "") return "—";
  let date: Date | null = null;
  const toDateFromNumeric = (n: number): Date => {
    if (n > 1e15) return new Date(Math.floor(n / 1e6));
    if (n > 1e12) return new Date(n);
    if (n > 1e9) return new Date(n * 1000);
    return new Date(n);
  };
  if (typeof raw === "number" && Number.isFinite(raw)) {
    date = toDateFromNumeric(raw);
  } else {
    const s = String(raw).trim();
    if (/^\d+$/.test(s)) {
      if (s.length >= 16) {
        try {
          const ms = Number(BigInt(s) / 1_000_000n);
          if (Number.isFinite(ms)) date = new Date(ms);
        } catch {
          const n = Number(s);
          if (Number.isFinite(n)) date = toDateFromNumeric(n);
        }
      } else {
        const n = Number(s);
        if (Number.isFinite(n)) date = toDateFromNumeric(n);
      }
    } else {
      const parsed = new Date(s);
      if (!Number.isNaN(parsed.getTime())) date = parsed;
    }
  }
  if (!date || Number.isNaN(date.getTime())) return "—";
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function formatLogProto(row: Record<string, unknown>): string {
  const proto = nonEmpty(row.proto);
  if (proto) return proto.toUpperCase();
  const l4 = Number(row.l4_proto ?? 0);
  if (l4 === 6) return "TCP";
  if (l4 === 17) return "UDP";
  if (l4 === 1) return "ICMP";
  if (l4 === 58) return "ICMPv6";
  if (l4 === 132) return "SCTP";
  if (l4 === 47) return "GRE";
  return l4 > 0 ? String(l4) : "—";
}

function formatLogPorts(row: Record<string, unknown>): string {
  const spNum = Number(row.sport ?? 0);
  const dpNum = Number(row.dport ?? 0);
  const hasSp = Number.isFinite(spNum) && spNum > 0;
  const hasDp = Number.isFinite(dpNum) && dpNum > 0;
  if (hasSp && hasDp) return `${spNum} → ${dpNum}`;
  if (!hasSp && hasDp) return `— → ${dpNum}`;
  if (hasSp && !hasDp) return `${spNum} → —`;
  return "—";
}

export function buildRuleTokensFromDraft(draft: RuleEditorState): string {
  const tokens = [
    `acl=${draft.aclId.trim() || "0"}`,
    `seq=${draft.seq.trim()}`,
    `act=${draft.action}`,
  ];
  const cleanProto = draft.proto.trim();
  if (cleanProto && cleanProto.toLowerCase() !== "any") tokens.push(`proto=${cleanProto}`);
  if (draft.src.trim()) tokens.push(`src=${draft.src.trim()}`);
  if (draft.sport.trim()) tokens.push(`sport=${draft.sport.trim()}`);
  if (draft.dst.trim()) tokens.push(`dst=${draft.dst.trim()}`);
  if (draft.dport.trim()) tokens.push(`dport=${draft.dport.trim()}`);
  if (draft.ratePps.trim()) tokens.push(`rate-pps=${draft.ratePps.trim()}`);
  if (draft.rateBps.trim()) tokens.push(`rate-bps=${draft.rateBps.trim()}`);
  if (draft.sched.trim()) tokens.push(`sched=${draft.sched.trim()}`);
  if (draft.extra.trim()) tokens.push(draft.extra.trim());
  return tokens.join(" ");
}

export function ruleToEditorDraft(rule: Pick<RuleRow, "aclId" | "seq" | "action" | "raw">, mode: "edit" | "clone"): RuleEditorState {
  const raw = rule.raw;
  const src = nonEmpty(raw.src6) || nonEmpty(raw.src4) || nonEmpty(raw.src);
  const dst = nonEmpty(raw.dst6) || nonEmpty(raw.dst4) || nonEmpty(raw.dst);
  const range = (lo: unknown, hi: unknown) => {
    const from = nonEmpty(lo);
    const to = nonEmpty(hi);
    return from && to && from !== to ? `${from}-${to}` : from;
  };
  const maskIndices = (value: unknown): number[] => {
    if (value == null) return [];
    try {
      const mask = BigInt(String(value));
      return Array.from({ length: 64 }, (_, i) => i).filter(i => (mask & (1n << BigInt(i))) !== 0n);
    } catch {
      return [];
    }
  };
  const sport = nonEmpty(raw.sport) || range(raw.sport_min, raw.sport_max);
  const dport = nonEmpty(raw.dport) || range(raw.dport_min, raw.dport_max);
  const proto = nonEmpty(raw.l4_proto ?? raw.proto ?? ((Number(raw.match_flags) & 4) ? 0 : undefined));
  const rate = raw.rl_rate == null ? "" : `${raw.rl_rate},${raw.rl_burst ?? 0}`;
  const ratePps = Number(raw.rl_mode) === 2 ? rate : nonEmpty(raw.rate_pps ?? raw["rate-pps"]);
  const rateBps = Number(raw.rl_mode) === 1 ? rate : nonEmpty(raw.rate_bps ?? raw["rate-bps"]);
  const sched = nonEmpty(raw.sched_mask ?? raw.sched);
  const extraParts: string[] = [];
  const add = (key: string, value: unknown) => {
    const text = nonEmpty(value);
    if (text) extraParts.push(`${key}=${text}`);
  };
  const layers: Record<number, string> = { 0: "other", 4: "ipv4", 6: "ipv6", 134: "arp" };
  const match = Number(raw.match_flags);
  if (raw.l3_proto != null || (match & 2)) add("l3", layers[Number(raw.l3_proto ?? 0)]);
  if (match & 128) add("disabled", 1);
  if (raw.stage != null) add("stage", Number(raw.stage) === 1 ? "post" : "pre");
  add("eth", raw.ethertype ?? ((match & 1) ? 0 : undefined));
  add("v6ext", raw.ipv6_ext_req);
  add("icmp-type", raw.icmp_type);
  add(raw.vlan_neq ? "vlan-neq" : "vlan", range(raw.vlan_min, raw.vlan_max));
  add("dscp", raw.dscp_mask == null ? raw.dscp : `${raw.dscp_val}/${raw.dscp_mask}`);
  const ttlOp = ["", "eq", "neq", "lt", "gt", "le", "ge"][Number(raw.ttl_op)];
  if (ttlOp) add("ttl", `${raw.ttl_val}:${ttlOp}`);
  const tcpOp = ["", "any", "not", "match", "exact"][Number(raw.tcp_flags_op)];
  add("tcp-flags", tcpOp ? `${raw.tcp_flags_val}/${raw.tcp_flags_mask}:${tcpOp}` : raw.tcp_flags);
  const flags = Number(raw.op_flags) || 0;
  if (raw.frag_mask || (flags >> 4)) {
    add("frag", `${raw.frag_mask ?? 0}/${raw.frag_req ?? 0}`);
    add("frag-op", ["mask", "match", "not", "any"][flags >> 4]);
  }
  if (raw.pay_pat) {
    const anchor = ["l2", "l3", "l4"][Number(raw.pay_anchor ?? 0)];
    const operation = ["match", "not", "any"][flags & 15];
    add("payload", [anchor, raw.pay_off ?? 0, raw.pay_pat, raw.pay_mask, operation].filter(value => value != null).join(":"));
  }
  add("ct", ["new", "established", "related", "invalid"].filter((_, i) => Number(raw.ct_req) & (1 << i)).join(","));
  add("log", raw.log_mode ?? (raw.log === true ? 1 : raw.log === false ? 0 : raw.log));
  add("log-id", raw.log_id);
  add("remark-dscp", raw.remark_dscp);
  if (raw.redirect_id) {
    const id = Number(raw.redirect_id) >>> 0;
    add("redirect-if", `${id & 0x7fffffff}${id & 0x80000000 ? ",ingress" : ""}`);
  }
  for (const field of ["src_pfx_set", "dst_pfx_set", "sport_set", "dport_set", "proto_set", "icmp_set"]) {
    add(field.replaceAll("_", "-"), maskIndices(raw[field]).join(","));
  }
  for (const field of ["src_ugrp", "dst_ugrp", "src_dgrp", "dst_dgrp", "app_grp", "smac_set", "dmac_set"]) {
    for (const bit of maskIndices(raw[field])) add(field.replaceAll("_", "-"), bit);
  }

  if (raw.ext && typeof raw.ext === "object") {
    const ext = raw.ext as Record<string, unknown>;
    const enabled = (i: number) => Boolean(Number(ext.flags) & (1 << i));
    const ipv4 = (value: unknown) => [0, 8, 16, 24].map(shift => (Number(value) >>> shift) & 255).join(".");
    const ip6 = (value: unknown) => String(value).match(/.{4}/g)?.join(":");
    const mac = (value: unknown) => String(value).match(/.{2}/g)?.join(":");
    const fields: [number, string, unknown][] = [
      [0, "mpls", range(ext.mpls_min, ext.mpls_max)], [1, "mpls-tc", ext.mpls_tc],
      [2, "mpls-bos", ext.mpls_bos], [3, "mpls-ttl", range(ext.mpls_ttl_min, ext.mpls_ttl_max)],
      [4, ext.isid_neq ? "isid-neq" : "isid", range(ext.isid_min, ext.isid_max)],
      [5, "ipv6-flow", `${ext.ipv6_flow_val}/${ext.ipv6_flow_mask}`],
      [6, "icmp-code", ext.icmp_code], [7, "icmp-rest", `${ext.icmp_rest_val}/${ext.icmp_rest_mask}`],
      [8, "src4-mask", `${ipv4(ext.src4_val)}/${ipv4(ext.src4_mask)}`],
      [9, "dst4-mask", `${ipv4(ext.dst4_val)}/${ipv4(ext.dst4_mask)}`],
      [10, "src6-mask", `${ip6(ext.src6_val)}/${ip6(ext.src6_mask)}`],
      [11, "dst6-mask", `${ip6(ext.dst6_val)}/${ip6(ext.dst6_mask)}`],
      [12, "inner-vlan", range(ext.inner_vlan_min, ext.inner_vlan_max)], [13, "vlan-pcp", ext.vlan_pcp],
      [14, "vlan-ftype", ["", "untagged", "single", "qinq"][Number(ext.vlan_ftype)]],
      [15, "pkt-len", range(ext.pkt_len_min, ext.pkt_len_max)], [16, "ecn", ext.ecn],
      [17, "tcp-win", range(ext.tcp_win_min, ext.tcp_win_max)], [18, "tcp-doff", range(ext.tcp_doff_min, ext.tcp_doff_max)],
      [19, "smac", `${mac(ext.smac)}/${mac(ext.smac_mask)}`], [20, "dmac", `${mac(ext.dmac)}/${mac(ext.dmac_mask)}`],
      [21, "ext-eth", ext.ethertype], [22, "ext-l3", ext.l3_proto], [23, "ext-icmp-type", ext.icmp_type],
    ];
    for (const [bit, key, value] of fields) if (enabled(bit)) add(key, value);
  }

  return {
    mode,
    origAclId: rule.aclId,
    origSeq: rule.seq,
    aclId: String(rule.aclId),
    seq: mode === "clone" ? String(Math.min(65535, rule.seq + 10)) : String(rule.seq),
    action: normalizeEditorAction(rule.action || "drop"),
    proto,
    src,
    sport,
    dst,
    dport,
    ratePps,
    rateBps,
    sched,
    extra: extraParts.join(" "),
  };
}

function renderEndpointToken(
  cidr: string,
  port: string,
  title: string,
  onFilter: (val: string) => void,
) {
  const hasPort = port !== "any" && port !== "";
  const isV6 = cidr.includes(":") && cidr !== "any";
  return (
    <span class="inline-flex items-baseline gap-0.5 mono">
      {cidr === "any" ? (
        <span class="muted">any</span>
      ) : (
        <button
          type="button"
          class="filter-chip-cell mono"
          title={title}
          onClick={e => {
            e.stopPropagation();
            onFilter(cidr);
          }}
        >
          {isV6 && hasPort ? `[${cidr}]` : cidr}
        </button>
      )}
      {hasPort && <span class="text-[var(--text-secondary)]">:{port}</span>}
    </span>
  );
}

export function AclPage({ route, status, review, operator, isAdmin, locked, revision, onChange }: AclProps) {
  const active: SubTab = (route[0] === "sets" || route[0] === "objects") ? "Objects"
    : route[0] === "live" ? "Live"
    : (route[0] === "logs" || route[0] === "analyze" || route[0] === "analysis" || route[0] === "stats") ? "Analysis"
    : "Rules";

  const [policyView, setPolicyView] = useState<PolicyView>("candidate");
  const [demoPreview, setDemoPreview] = useState(false);
  const [protoFilter, setProtoFilter] = useState<ProtoFilter>("all");
  const [aclIdFilter, setAclIdFilter] = useState<string>("all");
  const [ruleSearch, setRuleSearch] = useState("");
  const [highlightUnused, setHighlightUnused] = useState(false);
  const [ruleEditor, setRuleEditor] = useState<RuleEditorState | null>(null);
  const [defaultsDrawerOpen, setDefaultsDrawerOpen] = useState(false);
  const [importDrawerOpen, setImportDrawerOpen] = useState(false);

  const [statsOffset, setStatsOffset] = useState(0);
  const [statsLimit] = useState(256);
  const [statsRefresh, setStatsRefresh] = useState(0);
  const [afterSeq, setAfterSeq] = useState("0");
  const [logsLimit, setLogsLimit] = useState(100);
  const [analyzeView, setAnalyzeView] = useState<"candidate" | "running">("candidate");
  const [analyzeRefresh, setAnalyzeRefresh] = useState(0);
  const [importJsonText, setImportJsonText] = useState("");

  // Controlled form state for staging & live operations
  const [stageTab, setStageTab] = useState<"set" | "aux" | "fqdn" | "schedule" | "attach" | "ep">("set");
  const [defActDraft, setDefActDraft] = useState({
    dir: "ingress", stage: "pre", iface: "global", action: "permit-inspect",
  });
  const [fragMissDraft, setFragMissDraft] = useState({
    dir: "ingress", stage: "pre", iface: "global", action: "drop",
  });
  const [setDraft, setSetDraft] = useState({
    setType: "pfx4", op: "add", idx: "0", val: "", cascade: false,
  });
  const [auxOp, setAuxOp] = useState("add");
  const [fqdnOp, setFqdnOp] = useState("add");
  const [schedOp, setSchedOp] = useState("set");
  const [attachDraft, setAttachDraft] = useState({
    op: "set", dir: "ingress", hook: "xdp", stage: "pre", iface: "global", acls: "", globalFirst: "0", defAct: "permit-inspect",
  });
  const [epSessionDraft, setEpSessionDraft] = useState({
    op: "add", ip: "", ugrp: "0", dgrp: "0", ttl: "300",
  });
  const [schedOverrideBits, setSchedOverrideBits] = useState<bigint>(0n);
  const [daysMask, setDaysMask] = useState(127);

  const actions = useOperation(onChange);
  const instance = status?.instance_id ?? "";
  const { confirm, dialog } = useConfirm(instance);
  const running = status?.running === true;
  const generation = review?.candidate.generation || status?.candidate_generation || "";
  const canStage = operator && running && Boolean(instance && generation) && !locked && !actions.busy && !demoPreview;
  const canLive = operator && running && Boolean(instance) && !actions.busy && !demoPreview;

  // AbortController-backed queries via useQuery
  const effectivePolicyView = active === "Analysis" ? analyzeView : policyView;
  const policyQuery = useQuery<AclPolicyResponse>(`acl/policy?view=${effectivePolicyView}`, {
    enabled: running,
    revision,
  });
  // Join Live counters/schedules, Event Ring Buffer logs, and Candidate Staged/Active diff against running policy
  const runningPolicyQuery = useQuery<AclPolicyResponse>("acl/policy?view=running", {
    enabled: running && (active === "Live" || active === "Analysis" || (active === "Rules" && policyView === "candidate")),
    revision,
  });
  const statsQuery = useQuery<AclStatsResponse>(`acl/stats?offset=${statsOffset}&limit=${statsLimit}`, {
    enabled: running && (active === "Rules" || active === "Live" || active === "Analysis"),
    revision: revision + statsRefresh,
  });
  const interfacesQuery = useQuery<InterfacesResponse>("interfaces", {
    enabled: running && active === "Live",
    revision,
    partial: true,
  });
  const logsQuery = useQuery<AclLogsResponse>(`acl/logs?after_seq=${encodeURIComponent(afterSeq)}&limit=${logsLimit}`, {
    enabled: running && active === "Analysis",
    revision,
  });
  const analyzeQuery = useQuery<AclAnalyzeResult>(`acl/analyze?view=${analyzeView}`, {
    enabled: running && active === "Analysis",
    revision: revision + analyzeRefresh,
  });

  const policyData = demoPreview ? DEMO_ACL_POLICY : policyQuery.data;
  const statsData = demoPreview ? DEMO_ACL_STATS : statsQuery.data;
  const logsData = demoPreview ? DEMO_ACL_LOGS : logsQuery.data;
  const analyzeData = demoPreview ? DEMO_ACL_ANALYZE : analyzeQuery.data;

  async function stageAclCommands(commands: string[], successText: string): Promise<boolean> {
    if (!canStage || !commands.length) return false;
    const result = await actions.run(() => aclStage(instance, generation, commands), successText);
    return result !== undefined;
  }

  // Build hit counter lookup keyed by `${acl_id}:${seq}`
  const hitMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const row of statsData?.rules ?? []) {
      const aclId = Number(row.acl_id ?? 0);
      const seq = Number(row.seq ?? 0);
      const pkts = Number(row.pkts ?? 0);
      const key = `${aclId}:${seq}`;
      map.set(key, (map.get(key) ?? 0) + (Number.isFinite(pkts) ? pkts : 0));
    }
    return map;
  }, [statsData?.rules]);

  const policyObj = policyData?.policy ?? {};
  const attaches = useMemo(() => renderJsonList(policyObj.attaches), [policyObj.attaches]);
  const schedules = useMemo(() => renderJsonList(policyObj.schedules), [policyObj.schedules]);
  const fqdns = useMemo(() => renderJsonList(policyObj.fqdns), [policyObj.fqdns]);

  const allRuleRows = useMemo<RuleRow[]>(() => {
    const acls = renderJsonList(policyObj.acls);
    const hasStats = Boolean(statsData);
    const rows: RuleRow[] = [];

    for (const acl of acls) {
      const aclId = Number(acl.acl_id ?? acl.id ?? 0);
      for (const rule of renderJsonList(acl.rules)) {
        const seq = Number(rule.seq ?? 0);
        const key = `${aclId}:${seq}`;
        const srcCidr = nonEmpty(rule.src6) || nonEmpty(rule.src4) || nonEmpty(rule.src)
          || (nonEmpty(rule.src_pfx_set) ? `set:${rule.src_pfx_set}` : "any");
        const dstCidr = nonEmpty(rule.dst6) || nonEmpty(rule.dst4) || nonEmpty(rule.dst)
          || (nonEmpty(rule.dst_pfx_set) ? `set:${rule.dst_pfx_set}` : "any");
        const srcPort = nonEmpty(rule.sport) || (nonEmpty(rule.sport_set) ? `set:${rule.sport_set}` : "any");
        const dstPort = nonEmpty(rule.dport) || (nonEmpty(rule.dport_set) ? `set:${rule.dport_set}` : "any");
        const proto = nonEmpty(rule.proto) || (nonEmpty(rule.proto_set) ? `set:${rule.proto_set}` : "any");
        const ratePps = nonEmpty(rule.rate_pps ?? rule["rate-pps"]);
        const rateBps = nonEmpty(rule.rate_bps ?? rule["rate-bps"]);
        const rateHint = [
          ratePps ? `${formatCounter(ratePps)} pps` : "",
          rateBps ? `${formatCounter(rateBps)} bps` : "",
        ].filter(Boolean).join(" · ");
        const isDefault = rule.is_default === true || rule.default === true || String(rule.name ?? "").toLowerCase() === "default";
        const hits = hitMap.has(key) ? (hitMap.get(key) ?? 0) : (hasStats ? 0 : null);
        const name = nonEmpty(rule.name) || nonEmpty(rule.description) || nonEmpty(rule.comment) || `ACL ${aclId} #${seq}`;
        const action = String(rule.action ?? rule.act ?? "drop");
        const summary = summarizeRule(rule);

        rows.push({
          key,
          aclId,
          seq,
          name,
          srcCidr,
          srcPort,
          dstCidr,
          dstPort,
          proto,
          action,
          rateHint,
          applyState: String(rule.apply_state ?? "applied"),
          hits,
          isDefault,
          family: detectRuleFamily(rule),
          summary,
          signature: `${normalizeEditorAction(action)}|${name}|${summary}`,
          raw: rule,
        });
      }
    }

    rows.sort((a, b) => (a.aclId - b.aclId) || (a.seq - b.seq));

    // Append fallback / default action rows from attachments only when at least 1 explicit rule exists
    if (rows.length > 0) attaches.forEach((att, idx) => {
      const defAct = formatAttachDefault(att);
      if (!defAct || defAct === "—" || defAct === "inherit") return;
      const dir = formatAttachDir(att.dir);
      const stageName = formatAttachStage(att.stage);
      const iface = att.if !== undefined && att.if !== "" ? String(att.if)
        : (att.ifindex === undefined || att.ifindex === 0 || att.ifindex === "0") ? "global" : `ifindex ${att.ifindex}`;
      rows.push({
        key: `default:${dir}:${stageName}:${iface}:${idx}`,
        aclId: -1,
        seq: 65536 + idx,
        name: `Default (${dir}/${stageName} · ${iface})`,
        srcCidr: "any",
        srcPort: "any",
        dstCidr: "any",
        dstPort: "any",
        proto: "any",
        action: defAct,
        rateHint: "",
        applyState: "applied",
        hits: null,
        isDefault: true,
        family: "both",
        summary: `default ${dir} ${stageName} ${iface} ${defAct}`,
        signature: `default|${defAct}`,
        raw: att,
      });
    });

    return rows;
  }, [policyObj.acls, attaches, statsData, hitMap]);

  const uniqueAclIds = useMemo(() => {
    const ids = new Set<number>();
    for (const r of allRuleRows) {
      if (!r.isDefault && r.aclId >= 0) ids.add(r.aclId);
    }
    return [...ids].sort((a, b) => a - b);
  }, [allRuleRows]);

  const hasActiveRuleFilters = protoFilter !== "all" || aclIdFilter !== "all" || ruleSearch.trim() !== "";

  const filteredRuleRows = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return allRuleRows.filter(r => {
      if (protoFilter === "ipv4" && r.family === "ipv6") return false;
      if (protoFilter === "ipv6" && r.family === "ipv4") return false;
      if (aclIdFilter !== "all" && String(r.aclId) !== aclIdFilter) return false;
      if (!q) return true;
      return (
        String(r.aclId).includes(q)
        || String(r.seq).includes(q)
        || r.name.toLowerCase().includes(q)
        || r.srcCidr.toLowerCase().includes(q)
        || r.dstCidr.toLowerCase().includes(q)
        || r.srcPort.toLowerCase().includes(q)
        || r.dstPort.toLowerCase().includes(q)
        || r.proto.toLowerCase().includes(q)
        || r.action.toLowerCase().includes(q)
        || r.summary.toLowerCase().includes(q)
      );
    });
  }, [allRuleRows, protoFilter, aclIdFilter, ruleSearch]);

  const unusedRuleCount = useMemo(
    () => filteredRuleRows.filter(r => !r.isDefault && r.hits === 0).length,
    [filteredRuleRows],
  );

  const policyRulesFlat = useMemo(
    () => allRuleRows.filter(r => !r.isDefault),
    [allRuleRows],
  );

  const ruleByKey = useMemo(() => {
    const map = new Map<string, RuleRow>();
    for (const r of policyRulesFlat) {
      map.set(r.key, r);
    }
    return map;
  }, [policyRulesFlat]);

  const statsRuleByIndex = useMemo(() => {
    const map = new Map<number, { aclId: number; seq: number }>();
    for (const row of statsData?.rules ?? []) {
      const idx = Number(row.rule);
      if (Number.isFinite(idx)) {
        map.set(idx, { aclId: Number(row.acl_id ?? 0), seq: Number(row.seq ?? 0) });
      }
    }
    return map;
  }, [statsData?.rules]);

  // Running-policy lookups for Live counters/schedules, Event Ring Buffer logs, and Staged/Active status badges
  const runningPolicyObj = demoPreview ? DEMO_ACL_POLICY.policy : (runningPolicyQuery.data?.policy ?? {});
  const runningAttaches = useMemo(() => renderJsonList(runningPolicyObj.attaches), [runningPolicyObj.attaches]);
  const runningSchedules = useMemo(() => renderJsonList(runningPolicyObj.schedules), [runningPolicyObj.schedules]);

  const runningRulesFlat = useMemo(() => {
    const acls = renderJsonList(runningPolicyObj.acls);
    const list: { key: string; aclId: number; seq: number; name: string; signature: string }[] = [];
    for (const acl of acls) {
      const aclId = Number(acl.acl_id ?? acl.id ?? 0);
      for (const rule of renderJsonList(acl.rules)) {
        const seq = Number(rule.seq ?? 0);
        const name = nonEmpty(rule.name) || nonEmpty(rule.description) || nonEmpty(rule.comment) || `ACL ${aclId} #${seq}`;
        const action = String(rule.action ?? rule.act ?? "drop");
        const summary = summarizeRule(rule);
        list.push({
          key: `${aclId}:${seq}`,
          aclId,
          seq,
          name,
          signature: `${normalizeEditorAction(action)}|${name}|${summary}`,
        });
      }
    }
    list.sort((a, b) => (a.aclId - b.aclId) || (a.seq - b.seq));
    return list;
  }, [runningPolicyObj.acls]);

  const runningRuleByKey = useMemo(() => {
    const map = new Map<string, { key: string; aclId: number; seq: number; name: string; signature: string }>();
    for (const r of runningRulesFlat) {
      map.set(r.key, r);
    }
    return map;
  }, [runningRulesFlat]);

  const ifNameByIndex = useMemo(() => {
    const map = new Map<number, string>();
    for (const iface of interfacesQuery.data?.interfaces ?? []) {
      const idx = Number(iface.ifindex);
      const name = String(iface.name ?? "").trim();
      if (Number.isFinite(idx) && idx > 0 && name) {
        map.set(idx, name);
      }
    }
    for (const att of [...runningAttaches, ...attaches]) {
      const idx = Number(att.ifindex);
      const name = String(att.if ?? "").trim();
      if (Number.isFinite(idx) && idx > 0 && name && name !== "global" && !map.has(idx)) {
        map.set(idx, name);
      }
    }
    return map;
  }, [interfacesQuery.data?.interfaces, runningAttaches, attaches]);

  const scheduleOverrideSlots = useMemo(() => {
    const slots = runningSchedules
      .map((sc, idx) => {
        const slot = Number(sc.bit ?? sc.slot ?? sc.idx ?? sc.id ?? idx);
        if (!Number.isInteger(slot) || slot < 0 || slot > 63) return null;
        const name = nonEmpty(sc.name) || `Schedule ${slot}`;
        const win = formatScheduleWindow(sc);
        const windowStr = win !== "—" ? win.replace(" – ", "–") : "";
        return { slot, label: `Schedule ${slot}: ${name}`, windowStr };
      })
      .filter((item): item is { slot: number; label: string; windowStr: string } => item !== null)
      .sort((a, b) => a.slot - b.slot);
    if (slots.length > 0) return slots;
    return Array.from({ length: 8 }, (_, slot) => ({
      slot,
      label: `Schedule ${slot}`,
      windowStr: "",
    }));
  }, [runningSchedules]);

  // Resolve current global default & frag-miss summary for compact 1-line strip
  const currentDefaultAction = useMemo(() => {
    const globalIngress = attaches.find(att =>
      formatAttachDir(att.dir) === "ingress"
      && formatAttachStage(att.stage) === "pre"
      && (att.if === "global" || att.if === "" || att.if === undefined || att.ifindex === 0 || att.ifindex === "0"),
    ) ?? attaches.find(att => {
      const d = formatAttachDefault(att);
      return d !== "—" && d !== "inherit";
    });
    if (globalIngress) {
      const act = formatAttachDefault(globalIngress);
      if (act && act !== "—" && act !== "inherit") return act;
    }
    const rawDef = policyObj.default_action ?? policyObj.def_action;
    if (rawDef !== undefined && rawDef !== null && String(rawDef).trim() !== "") return String(rawDef).trim();
    return defActDraft.action;
  }, [attaches, policyObj.default_action, policyObj.def_action, defActDraft.action]);

  const currentFragMissAction = useMemo(() => {
    const rawFrag = policyObj.frag_miss_action ?? policyObj.frag_miss;
    if (rawFrag !== undefined && rawFrag !== null && String(rawFrag).trim() !== "") return String(rawFrag).trim();
    return fragMissDraft.action;
  }, [policyObj.frag_miss_action, policyObj.frag_miss, fragMissDraft.action]);

  function formatZeroHitRuleLabel(rawIdx: number): string {
    const fromStats = statsRuleByIndex.get(rawIdx);
    const matched = fromStats
      ? ruleByKey.get(`${fromStats.aclId}:${fromStats.seq}`)
      : policyRulesFlat[rawIdx];
    if (matched) {
      return `#${matched.seq} (${matched.name})`;
    }
    if (fromStats && fromStats.seq > 0) {
      return `#${fromStats.seq} (ACL ${fromStats.aclId})`;
    }
    return `#${rawIdx}`;
  }

  function handleDeleteRule(rule: RuleRow) {
    if (!canStage || rule.isDefault) return;
    void stageAclCommands(
      [`SET acl rule delete acl=${rule.aclId} seq=${rule.seq}`],
      "ACL rule removal staged.",
    );
  }

  function handleBulkDelete(selected: RuleRow[], clearSelection: () => void) {
    const valid = selected.filter(r => !r.isDefault);
    if (!canStage || valid.length === 0) return;
    const cmds = valid.map(r => `SET acl rule delete acl=${r.aclId} seq=${r.seq}`);
    confirm({
      title: `Delete ${valid.length} selected ACL rule(s)?`,
      detail: "Stages removal of the selected rules in the candidate ACL policy. Review in Commit before activating.",
      label: "Stage Delete",
      run: () => {
        void stageAclCommands(cmds, `Staged removal of ${valid.length} ACL rule(s).`).then(ok => {
          if (ok) clearSelection();
        });
      },
    });
  }

  function canMoveSelected(selected: RuleRow[], dir: "up" | "down"): boolean {
    const valid = selected.filter(r => !r.isDefault);
    if (!canStage || policyView !== "candidate" || valid.length !== 1) return false;
    const target = valid[0];
    const peers = allRuleRows.filter(r => !r.isDefault && r.aclId === target.aclId);
    const idx = peers.findIndex(r => r.key === target.key);
    if (idx < 0) return false;
    return dir === "up" ? idx > 0 : idx < peers.length - 1;
  }

  function handleMoveSelected(selected: RuleRow[], dir: "up" | "down", clearSelection: () => void) {
    const valid = selected.filter(r => !r.isDefault);
    if (!canMoveSelected(valid, dir)) return;
    const target = valid[0];
    const peers = allRuleRows.filter(r => !r.isDefault && r.aclId === target.aclId);
    const idx = peers.findIndex(r => r.key === target.key);
    const neighbor = dir === "up" ? peers[idx - 1] : peers[idx + 1];
    if (!neighbor) return;

    const targetSwapped = { ...ruleToEditorDraft(target, "edit"), seq: String(neighbor.seq) };
    const neighborSwapped = { ...ruleToEditorDraft(neighbor, "edit"), seq: String(target.seq) };
    const commands = [
      `SET acl rule delete acl=${target.aclId} seq=${target.seq}`,
      `SET acl rule delete acl=${neighbor.aclId} seq=${neighbor.seq}`,
      `SET acl rule add ${buildRuleTokensFromDraft(targetSwapped)}`,
      `SET acl rule add ${buildRuleTokensFromDraft(neighborSwapped)}`,
    ];
    void stageAclCommands(commands, `Swapped rule priorities #${target.seq} ↔ #${neighbor.seq} in candidate.`).then(ok => {
      if (ok) clearSelection();
    });
  }

  const ruleEditorCliPreview = ruleEditor && ruleEditor.seq.trim()
    ? `SET acl rule add ${buildRuleTokensFromDraft(ruleEditor)}`
    : "";

  function handleSaveRuleEditor(event: SubmitEvent) {
    event.preventDefault();
    if (!ruleEditor || !ruleEditor.seq.trim() || !canStage) return;
    const addCmd = `SET acl rule add ${buildRuleTokensFromDraft(ruleEditor)}`;
    const commands: string[] = [];
    if (
      ruleEditor.mode === "edit"
      && ruleEditor.origAclId !== undefined
      && ruleEditor.origSeq !== undefined
      && (String(ruleEditor.origAclId) !== ruleEditor.aclId.trim() || String(ruleEditor.origSeq) !== ruleEditor.seq.trim())
    ) {
      commands.push(`SET acl rule delete acl=${ruleEditor.origAclId} seq=${ruleEditor.origSeq}`);
    }
    commands.push(addCmd);
    const msg = ruleEditor.mode === "edit"
      ? "ACL rule update staged. Open Commit to review."
      : ruleEditor.mode === "clone"
        ? "Cloned ACL rule staged. Open Commit to review."
        : "ACL rule staged. Open Commit to review.";
    void stageAclCommands(commands, msg).then(ok => {
      if (ok) setRuleEditor(null);
    });
  }

  function handleStageSet(event: SubmitEvent) {
    event.preventDefault();
    const idx = setDraft.idx.trim() || "0";
    const val = setDraft.val.trim();
    if (setDraft.op !== "clear" && !val) return;
    const cascade = (setDraft.op === "del" || setDraft.op === "clear") && setDraft.cascade ? " --cascade" : "";
    const cmd = setDraft.op === "clear"
      ? `SET acl set ${setDraft.setType} clear ${idx}${cascade}`
      : `SET acl set ${setDraft.setType} ${setDraft.op} ${idx} ${val}${cascade}`;
    void stageAclCommands([cmd], "ACL defined set staged. Open Commit to review.");
  }

  function handleStageAux(event: SubmitEvent) {
    const form = formValues(event);
    const auxType = String(form.get("aux_type") || "mac-set").trim();
    const op = String(form.get("op") || "add").trim();
    const idx = String(form.get("idx") || "0").trim();
    const params = String(form.get("params") || "").trim();
    const cascade = form.get("cascade") === "on" && op === "del" ? " --cascade" : "";
    if (!params) return;
    void stageAclCommands([`SET acl aux ${auxType} ${op} ${idx} ${params}${cascade}`], "ACL auxiliary set staged. Open Commit to review.");
  }

  const defActCliPreview = `SET acl def-action ${defActDraft.dir} ${defActDraft.stage} ${defActDraft.iface.trim() || "global"} ${defActDraft.action}`;
  const fragMissCliPreview = `SET acl frag-miss-action ${fragMissDraft.dir} ${fragMissDraft.stage} ${fragMissDraft.iface.trim() || "global"} ${fragMissDraft.action}`;

  function handleStageDefaultAction(event: SubmitEvent) {
    event.preventDefault();
    const iface = defActDraft.iface.trim() || "global";
    void stageAclCommands(
      [`SET acl def-action ${defActDraft.dir} ${defActDraft.stage} ${iface} ${defActDraft.action}`],
      "ACL default-action staged. Open Commit to review.",
    );
  }

  function handleStageFragMiss(event: SubmitEvent) {
    event.preventDefault();
    const iface = fragMissDraft.iface.trim() || "global";
    void stageAclCommands(
      [`SET acl frag-miss-action ${fragMissDraft.dir} ${fragMissDraft.stage} ${iface} ${fragMissDraft.action}`],
      "ACL frag-miss-action staged. Open Commit to review.",
    );
  }

  function handleStageEndpoint(family: "ep4" | "ep6", event: SubmitEvent) {
    const form = formValues(event);
    const op = String(form.get("op") || "add").trim();
    const cidr = String(form.get("cidr") || "").trim();
    if (!cidr) return;
    if (op === "del") {
      void stageAclCommands([`SET acl ${family} del ${cidr}`], `ACL ${family} removal staged.`);
      return;
    }
    const ugrp = String(form.get("ugrp") || "").trim();
    const dgrp = String(form.get("dgrp") || "").trim();
    const ttl = String(form.get("ttl") || "").trim();
    const tokens = [`SET acl ${family} add ${cidr}`];
    if (ugrp) tokens.push(`ugrp=${ugrp}`);
    if (dgrp) tokens.push(`dgrp=${dgrp}`);
    if (ttl) tokens.push(`ttl=${ttl}`);
    void stageAclCommands([tokens.join(" ")], `ACL ${family} endpoint group staged.`);
  }

  function handleStageSchedule(event: SubmitEvent) {
    const form = formValues(event);
    const op = String(form.get("op") || "set").trim();
    const idx = String(form.get("idx") || "0").trim();
    const cascade = form.get("cascade") === "on" ? " --cascade" : "";
    if (op === "del") {
      void stageAclCommands([`SET acl schedule del ${idx}${cascade}`], "ACL schedule removal staged.");
      return;
    }
    const days = String(form.get("days") || "127").trim();
    const start = String(form.get("start") || "00:00").trim();
    const end = String(form.get("end") || "24:00").trim();
    const tz = String(form.get("tz") || "UTC").trim() || "UTC";
    const overnight = form.get("overnight") === "on" ? " overnight=next-day" : "";
    const name = String(form.get("name") || "").trim();
    const cmd = `SET acl schedule set ${idx} days=${days} start=${start} end=${end} tz=${tz}${overnight}${name ? ` name=${name}` : ""}`;
    void stageAclCommands([cmd], "ACL schedule staged. Open Commit to review.");
  }

  function handleStageFqdn(event: SubmitEvent) {
    const form = formValues(event);
    const op = String(form.get("op") || "add").trim();
    const host = String(form.get("host") || "").trim();
    const cascade = form.get("cascade") === "on" ? " --cascade" : "";
    if (op === "del") {
      void stageAclCommands([`SET acl fqdn del ${host}${cascade}`], "ACL FQDN removal staged.");
      return;
    }
    const pfxSet = String(form.get("pfx_set") || "0").trim();
    const family = String(form.get("family") || "v4").trim();
    const ttl = String(form.get("ttl") || "300").trim();
    const allowPrivate = form.get("allow_private") === "on" ? " --allow-private" : "";
    void stageAclCommands([`SET acl fqdn add ${host} pfx-set=${pfxSet} family=${family} ttl=${ttl}${allowPrivate}`], "ACL FQDN alias staged.");
  }

  const effectiveHook = attachDraft.dir === "egress" ? "tc" : attachDraft.hook;

  function handleStageAttach(event: SubmitEvent) {
    event.preventDefault();
    const iface = attachDraft.iface.trim() || "global";
    const acls = attachDraft.acls.trim();
    const cmd = attachDraft.op === "del"
      ? `SET acl attach del dir=${attachDraft.dir} hook=${effectiveHook} stage=${attachDraft.stage} if=${iface}`
      : `SET acl attach set dir=${attachDraft.dir} hook=${effectiveHook} stage=${attachDraft.stage} if=${iface}${acls ? ` acls=${acls}` : ""} global-first=${attachDraft.globalFirst} def-act=${attachDraft.defAct}`;
    void stageAclCommands([cmd], "ACL attachment staged. Open Commit to review.");
  }

  function handleClearAcl() {
    if (!canStage || !isAdmin) return;
    confirm({
      title: "Clear entire candidate ACL policy?",
      detail: "Stages SET acl clear (Admin), removing all Access Control List rules, defined sets, attachments, schedules, FQDNs, and endpoint groups from the candidate draft.",
      label: "Clear ACL policy",
      run: () => {
        void stageAclCommands(["SET acl clear"], "ACL clear staged. Open Commit to review.");
      },
    });
  }

  function handleImportJson(event: SubmitEvent) {
    event.preventDefault();
    if (!canStage || !importJsonText.trim()) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(importJsonText);
    } catch {
      void actions.run(() => Promise.reject(new Error("Invalid JSON payload for ACL import.")));
      return;
    }
    confirm({
      title: "Import ACL policy JSON into candidate?",
      detail: "Replaces the candidate Access Control List policy via sealed import. Review in Commit before activating.",
      label: "Import JSON",
      run: () => {
        void actions.run(
          () => request("acl/import-json", { instance, body: { policy: parsed } }),
          "ACL policy JSON imported into candidate.",
        ).then(ok => {
          if (ok) {
            setImportJsonText("");
            setImportDrawerOpen(false);
          }
        });
      },
    });
  }

  function handleEpSession(event: SubmitEvent) {
    event.preventDefault();
    if (!canLive || !epSessionDraft.ip.trim()) return;
    const ip = epSessionDraft.ip.trim();
    const ttl = Number(epSessionDraft.ttl || 300);
    const body = epSessionDraft.op === "add"
      ? { op: epSessionDraft.op, ip, ugrp: epSessionDraft.ugrp.trim() || "0", dgrp: epSessionDraft.dgrp.trim() || "0", ttl }
      : { op: epSessionDraft.op, ip };
    void actions.run(() => request("acl/ep-session", { instance, body }), `Live ep-session ${epSessionDraft.op} applied.`);
  }

  const schedMaskHex = schedOverrideBits === 0n ? "0x0" : `0x${schedOverrideBits.toString(16)}`;

  function toggleSchedOverrideBit(slot: number) {
    if (!canLive || slot < 0 || slot > 63) return;
    setSchedOverrideBits(prev => prev ^ (1n << BigInt(slot)));
  }

  function handleSchedMask(event: SubmitEvent) {
    event.preventDefault();
    if (!canLive) return;
    void actions.run(() => request("acl/sched-mask", { instance, body: { mask: schedMaskHex } }), "Live ACL schedule override updated.");
  }

  const hasRunningPolicy = Boolean(runningPolicyQuery.data);

  // Scannable enterprise rulebase columns (Match Tuple + Action dot + Staged/Active status + Hit Counter)
  const rulebaseColumns = useMemo<DataTableColumn<RuleRow>[]>(() => [
    {
      key: "seq",
      label: "Seq",
      className: "mono",
      width: "82px",
      sortValue: r => (r.isDefault ? 1_000_000_000 + r.seq : r.seq),
      render: r => r.isDefault
        ? <Badge tone="gray">DEFAULT</Badge>
        : <span class="mono font-medium">{`#${r.seq}`}</span>,
    },
    {
      key: "aclId",
      label: "ACL",
      className: "mono",
      width: "58px",
      sortValue: r => (r.isDefault ? 1_000_000 : r.aclId),
      render: r => r.isDefault
        ? <span class="muted">—</span>
        : <span class="mono">{r.aclId}</span>,
    },
    {
      key: "name",
      label: "Rule",
      sortValue: r => r.name,
      render: r => (
        <div class="flex flex-col gap-0.5 min-w-0">
          <span class="break-word font-medium">{r.name}</span>
          {r.rateHint && <span class="muted mono text-[11px]">{r.rateHint}</span>}
        </div>
      ),
    },
    {
      key: "match",
      label: "Match Tuple",
      sortValue: r => `${r.proto} ${r.srcCidr}:${r.srcPort} ${r.dstCidr}:${r.dstPort}`,
      copyValue: r => (!r.isDefault && r.srcCidr !== "any" ? r.srcCidr : (!r.isDefault && r.dstCidr !== "any" ? r.dstCidr : null)),
      render: r => (
        <div class="inline-flex items-center flex-wrap gap-1.5 mono text-xs">
          <span class="px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] border border-[var(--border-default)] text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            {r.proto.toUpperCase()}
          </span>
          {renderEndpointToken(r.srcCidr, r.srcPort, tr("Click to filter by source CIDR"), setRuleSearch)}
          <span class="muted" aria-hidden="true">→</span>
          {renderEndpointToken(r.dstCidr, r.dstPort, tr("Click to filter by destination CIDR"), setRuleSearch)}
        </div>
      ),
    },
    {
      key: "action",
      label: "Action",
      width: "136px",
      sortValue: r => r.action,
      render: r => <Badge tone={actionTone(r.action)} dot>{formatActionLabel(r.action)}</Badge>,
    },
    {
      key: "status",
      label: "Status",
      width: "96px",
      sortValue: r => {
        if (r.isDefault) return "default";
        if (policyView === "running") return "active";
        if (policyView === "effective") return r.applyState === "applied" ? "active" : "staged";
        if (!hasRunningPolicy) return "staged";
        const runningMatch = runningRuleByKey.get(r.key);
        return runningMatch && runningMatch.signature === r.signature ? "active" : "staged";
      },
      render: r => {
        if (r.isDefault) return <Badge tone="gray">{tr("Pinned")}</Badge>;
        if (policyView === "running") return <Badge tone="green" dot>{tr("Active")}</Badge>;
        if (policyView === "effective") {
          const isApplied = r.applyState === "applied";
          return <Badge tone={isApplied ? "green" : "amber"} dot>{isApplied ? tr("Active") : tr("Staged")}</Badge>;
        }
        if (hasRunningPolicy) {
          const runningMatch = runningRuleByKey.get(r.key);
          const isSynced = Boolean(runningMatch && runningMatch.signature === r.signature);
          return isSynced
            ? <Badge tone="green" dot>{tr("Active")}</Badge>
            : <Badge tone="amber" dot>{tr("Staged")}</Badge>;
        }
        return <Badge tone="amber" dot>{tr("Staged")}</Badge>;
      },
    },
    {
      key: "hits",
      label: "Hits",
      className: "mono",
      align: "right",
      width: "100px",
      sortValue: r => (r.hits ?? -1),
      render: r => {
        if (r.hits === null) return <span class="muted">—</span>;
        if (r.hits === 0) {
          return (
            <span class="mono text-[11px] px-1.5 py-0.5 rounded bg-[var(--unused-bg)] text-[var(--amber)]">
              {tr("0 hits")}
            </span>
          );
        }
        return <span class="mono tabular-nums font-medium">{format(r.hits)}</span>;
      },
    },
    ...(operator ? [{
      key: "actions",
      label: "Actions",
      sortable: false,
      align: "right" as const,
      headerClassName: "text-right",
      width: "76px",
      render: (r: RuleRow) => r.isDefault ? null : (
        <div class="inline-actions justify-end">
          <button
            type="button"
            class="icon-button"
            disabled={!canStage || policyView !== "candidate"}
            title={tr("Edit rule")}
            aria-label={`${tr("Edit")} ACL ${r.aclId} seq ${r.seq}`}
            onClick={() => setRuleEditor(ruleToEditorDraft(r, "edit"))}
          >
            <Pencil size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            class="icon-button"
            disabled={!canStage || policyView !== "candidate"}
            title={tr("Delete rule")}
            aria-label={`${tr("Delete")} ACL ${r.aclId} seq ${r.seq}`}
            onClick={() => handleDeleteRule(r)}
          >
            <Trash2 size={13} aria-hidden="true" />
          </button>
        </div>
      ),
    }] : []),
  ], [operator, canStage, policyView, hasRunningPolicy, runningRuleByKey]);

  const statsColumns = useMemo<DataTableColumn<Record<string, unknown>>[]>(() => [
    {
      key: "rule",
      label: "Rule",
      sortValue: r => {
        const aclId = Number(r.acl_id ?? 0);
        const seq = Number(r.seq ?? 0);
        return aclId * 100_000 + seq;
      },
      render: r => {
        const aclId = Number(r.acl_id ?? 0);
        const seq = Number(r.seq ?? 0);
        const matched = runningRuleByKey.get(`${aclId}:${seq}`) ?? runningRulesFlat[Number(r.rule)];
        if (matched) {
          return (
            <span class="break-word">
              <span class="mono">{`#${matched.seq}`}</span>{" "}
              <span class="muted">{matched.name}</span>
            </span>
          );
        }
        return seq > 0
          ? <span class="mono">{`#${seq}`}</span>
          : <span class="mono">{`#${String(r.rule ?? "0")}`}</span>;
      },
    },
    { key: "acl_id", label: "ACL", className: "mono", sortValue: r => Number(r.acl_id) || 0, render: r => (r.acl_id !== undefined && r.acl_id !== null && String(r.acl_id) !== "" ? String(r.acl_id) : "—") },
    { key: "dir", label: "Dir", sortValue: r => String(r.dir ?? "") },
    { key: "stage", label: "Stage", sortValue: r => String(r.stage ?? "") },
    {
      key: "ifindex",
      label: "Interface",
      className: "mono",
      render: r => {
        const idx = Number(r.ifindex ?? 0);
        if (idx === 0) return <span class="mono">global <span class="muted">(ifindex 0)</span></span>;
        const name = ifNameByIndex.get(idx);
        return name
          ? <span class="mono">{name} <span class="muted">{`(ifindex ${idx})`}</span></span>
          : <span class="mono">{`ifindex ${idx}`}</span>;
      },
      sortValue: r => {
        const idx = Number(r.ifindex ?? 0);
        return ifNameByIndex.get(idx) ?? String(idx);
      },
    },
    { key: "pkts", label: "Packets", className: "mono", align: "right", render: r => formatCounter(r.pkts), sortValue: r => Number(r.pkts) || 0 },
    { key: "bytes", label: "Bytes", className: "mono", align: "right", render: r => formatCounter(r.bytes), sortValue: r => Number(r.bytes) || 0 },
    { key: "rl_drops", label: "RL Drops", className: "mono", align: "right", render: r => formatCounter(r.rl_drops), sortValue: r => Number(r.rl_drops) || 0 },
  ], [runningRuleByKey, runningRulesFlat, ifNameByIndex]);

  const logsColumns = useMemo<DataTableColumn<Record<string, unknown>>[]>(() => [
    {
      key: "timestamp",
      label: "Timestamp",
      className: "mono",
      render: r => formatNocTimestamp(r),
      sortValue: r => String(r.ts_utc ?? r.timestamp ?? r.ts_ns ?? r.seq ?? ""),
    },
    { key: "seq", label: "Seq", className: "mono", sortValue: r => Number(r.seq) || 0 },
    { key: "acl_id", label: "ACL", className: "mono", sortValue: r => Number(r.acl_id) || 0 },
    {
      key: "rule",
      label: "Rule",
      render: r => {
        const aclId = Number(r.acl_id ?? 0);
        const rawSeq = r.rule_seq;
        const rawIdx = r.rule;
        const seqNum = rawSeq !== undefined && rawSeq !== null && String(rawSeq) !== "" ? Number(rawSeq) : NaN;
        const idxNum = rawIdx !== undefined && rawIdx !== null && String(rawIdx) !== "" ? Number(rawIdx) : NaN;
        const matched = (Number.isFinite(seqNum)
          ? (runningRuleByKey.get(`${aclId}:${seqNum}`) ?? ruleByKey.get(`${aclId}:${seqNum}`))
          : undefined)
          ?? (Number.isFinite(idxNum)
            ? (runningRuleByKey.get(`${aclId}:${idxNum}`) ?? runningRulesFlat[idxNum] ?? ruleByKey.get(`${aclId}:${idxNum}`) ?? policyRulesFlat[idxNum])
            : undefined);
        if (matched) {
          return (
            <span class="break-word">
              <span class="mono">{`#${matched.seq}`}</span>{" "}
              <span class="muted">{matched.name}</span>
            </span>
          );
        }
        const display = rawSeq ?? rawIdx;
        return display !== undefined && display !== null && String(display) !== "" ? <span class="mono">{`#${String(display)}`}</span> : "—";
      },
      sortValue: r => Number(r.rule_seq ?? r.rule) || 0,
    },
    {
      key: "action",
      label: "Action",
      render: r => <Badge tone={actionTone(String(r.action ?? ""))} dot>{formatActionLabel(String(r.action ?? "—"))}</Badge>,
      sortValue: r => String(r.action ?? ""),
    },
    {
      key: "src",
      label: "Source",
      className: "mono",
      render: r => String(r.src ?? r.src_ip ?? "—"),
      sortValue: r => String(r.src ?? r.src_ip ?? ""),
      copyValue: r => {
        const v = String(r.src ?? r.src_ip ?? "");
        return v || null;
      },
    },
    {
      key: "dst",
      label: "Destination",
      className: "mono",
      render: r => String(r.dst ?? r.dst_ip ?? "—"),
      sortValue: r => String(r.dst ?? r.dst_ip ?? ""),
      copyValue: r => {
        const v = String(r.dst ?? r.dst_ip ?? "");
        return v || null;
      },
    },
    {
      key: "ports",
      label: "Src / Dst Ports",
      className: "mono",
      render: r => formatLogPorts(r),
      sortValue: r => `${String(r.sport ?? "")}:${String(r.dport ?? "")}`,
    },
    {
      key: "proto",
      label: "Protocol",
      className: "mono",
      render: r => formatLogProto(r),
      sortValue: r => formatLogProto(r),
    },
  ], [runningRuleByKey, runningRulesFlat, ruleByKey, policyRulesFlat]);

  const findingsColumns = useMemo<DataTableColumn<Record<string, unknown>>[]>(() => [
    {
      key: "severity",
      label: "Severity",
      render: r => <Badge tone={String(r.severity) === "error" ? "red" : "amber"} dot>{String(r.severity ?? "warning")}</Badge>,
      sortValue: r => String(r.severity ?? "warning"),
    },
    {
      key: "kind",
      label: "Kind",
      className: "mono",
      render: r => String(r.kind ?? r.code ?? "finding"),
      sortValue: r => String(r.kind ?? r.code ?? "finding"),
    },
    {
      key: "detail",
      label: "Detail",
      render: r => String(r.message ?? r.detail ?? JSON.stringify(r)),
      sortValue: r => String(r.message ?? r.detail ?? ""),
    },
  ], []);

  const statsTotal = statsData?.total ?? 0;
  const statsCount = statsData?.rules?.length ?? 0;
  const hasPrevStats = statsOffset > 0;
  const hasNextStats = Boolean(statsData?.truncated) || statsOffset + statsCount < statsTotal;

  function ruleRowClassName(row: RuleRow): string {
    const classes: string[] = [];
    if (row.isDefault) classes.push("data-table-row-default", "acl-default-row");
    if (highlightUnused && !row.isDefault && row.hits === 0) classes.push("data-table-row-unused");
    return classes.join(" ");
  }

  function resetRuleFilters() {
    setProtoFilter("all");
    setAclIdFilter("all");
    setRuleSearch("");
  }

  const rulebaseEmptyState = hasActiveRuleFilters ? (
    <EmptyState
      variant="filtered-empty"
      icon={<ListFilter size={20} />}
      title="No entries match current filters"
      description="Try clearing the search query, protocol family, or ACL ID filter."
      primaryAction={{
        label: "Reset Filters",
        onClick: resetRuleFilters,
      }}
    />
  ) : (
    <EmptyState
      variant="neutral"
      illustration="shield-rules"
      title="No ACL rules configured"
      description="Add programmable XDP rules to filter, rate-limit, or challenge traffic by CIDR, port, and protocol."
      primaryAction={operator ? {
        label: "+ Add Rule",
        onClick: () => setRuleEditor({ ...EMPTY_RULE_DRAFT }),
        variant: "primary",
        disabled: !canStage,
      } : undefined}
      secondaryAction={{
        label: "Preview Sample Data",
        onClick: () => setDemoPreview(true),
      }}
    />
  );

  // Normalize protocol select value in Rule Editor (preserve custom protocol values)
  const editorProtoValue = ruleEditor
    ? (ruleEditor.proto.trim() === "" ? "any" : ruleEditor.proto.trim().toLowerCase())
    : "any";
  const hasCustomProto = Boolean(
    ruleEditor
    && editorProtoValue !== "any"
    && !(STANDARD_PROTO_OPTIONS as readonly string[]).includes(editorProtoValue),
  );

  return <div class="operational-page">
    <PageHeader
      title="ACL"
      subtitle="Programmable XDP access control rules, object sets, and live hit counters."
      badge={running && locked ? (
        <a
          class="status-chip status-chip-amber"
          href="#commit"
          title={status?.pending_confirm
            ? tr("Candidate policy is locked while a Commit-Confirm trial is active. Staging actions in Rules and Objects are disabled until the trial is confirmed or rolled back.")
            : tr("Candidate policy is currently locked. Staging actions in Rules and Objects are disabled.")}
        >
          <Lock size={11} aria-hidden="true" />
          <span>{tr("Candidate locked")}</span>
        </a>
      ) : undefined}
      actions={
        <div class="inline-actions flex-wrap">
          <a class="button sm" href="#commit">{tr("Review Commit")}</a>
          {isAdmin && running && (
            <span class="pl-2 ml-1 border-l border-[var(--border-default)]">
              <button
                type="button"
                class="button sm ghost text-[var(--red)] hover:bg-[var(--red-bg)]"
                disabled={!canStage}
                title={tr("Stage removal of entire candidate ACL policy")}
                onClick={handleClearAcl}
              >
                <Trash2 size={13} aria-hidden="true" />{tr("Clear ACL policy")}
              </button>
            </span>
          )}
        </div>
      }
    />

    <Tabs
      options={subTabs}
      active={active}
      variant="underline"
      idPrefix="acl"
      panelId="acl-tabpanel"
      onChange={value => {
        location.hash = value === "Rules" ? "acl"
          : value === "Objects" ? "acl/sets"
          : value === "Live" ? "acl/live"
          : "acl/logs";
      }}
      label={tr("ACL tabs")}
    />

    <Notice notice={actions.notice} />

    {!running && !demoPreview && <Panel title={tr("Access Control List")} icon={<Shield size={16} aria-hidden="true" />}>
      <Empty>{tr("Daemon is offline. Start the engine to inspect or stage Access Control List policies.")}</Empty>
    </Panel>}

    {/* =====================================================================
        TAB 1: RULES (Enterprise Firewall Rulebase — Unified 1-Bar Toolbar)
        ===================================================================== */}
    {demoPreview && (
      <div class="notice acl-demo-banner" data-tone="amber" role="status">
        <span>{tr("Sample preview mode — showing read-only dummy ACL data (not staged to daemon).")}</span>
        <button type="button" class="button sm" onClick={() => setDemoPreview(false)}>
          {tr("Exit Preview")}
        </button>
      </div>
    )}
    <div id="acl-tabpanel" role="tabpanel" aria-labelledby={`acl-tab-${Math.max(0, subTabs.indexOf(active))}`} class="operational-tabpanel">
    {(running || demoPreview) && active === "Rules" && (
      <Panel title={tr("ACL Rulebase")} icon={<Shield size={16} aria-hidden="true" />}>
        <div class="acl-toolbar flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-[var(--border-default)] bg-[var(--bg-subtle)]">
          <div class="inline-actions flex-wrap gap-2">
            <div class="pills" role="group" aria-label={tr("ACL policy view")}>
              {POLICY_VIEW_OPTIONS.map(opt => (
                <button
                  key={opt.value}
                  type="button"
                  aria-pressed={policyView === opt.value}
                  onClick={() => { setDemoPreview(false); setPolicyView(opt.value); }}
                >
                  {tr(opt.label)}
                </button>
              ))}
            </div>
            {policyView !== "candidate" && (
              <Badge tone="gray">{tr("Read-only")}</Badge>
            )}

            <div class="pills" role="group" aria-label={tr("Protocol family filter")}>
              {([["all", "All"], ["ipv4", "IPv4"], ["ipv6", "IPv6"]] as const).map(([key, label]) => (
                <button key={key} type="button" aria-pressed={protoFilter === key} onClick={() => setProtoFilter(key)}>
                  {tr(label)}
                </button>
              ))}
            </div>

            <select
              class="text-xs h-[28px] px-2 rounded border border-[var(--border-default)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
              value={aclIdFilter}
              aria-label={tr("Filter by ACL ID")}
              onChange={e => setAclIdFilter((e.currentTarget as HTMLSelectElement).value)}
            >
              <option value="all">{tr("All ACLs")}</option>
              {uniqueAclIds.map(id => (
                <option key={id} value={String(id)}>{`ACL ${id}`}</option>
              ))}
            </select>

            <div class="data-table-search">
              <Search size={13} aria-hidden="true" class="data-table-search-icon" />
              <input
                type="search"
                class="data-table-search-input"
                value={ruleSearch}
                aria-label={tr("Search ACL rules")}
                placeholder={tr("Search CIDR, port, proto, or name...")}
                onInput={e => setRuleSearch((e.currentTarget as HTMLInputElement).value)}
              />
              {ruleSearch && (
                <button
                  type="button"
                  class="data-table-search-clear"
                  aria-label={tr("Clear search")}
                  onClick={() => setRuleSearch("")}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              )}
            </div>
          </div>

          <div class="inline-actions flex-wrap gap-1.5">
            {operator && (
              <button
                type="button"
                class="button sm primary"
                disabled={!canStage}
                onClick={() => setRuleEditor({ ...EMPTY_RULE_DRAFT })}
              >
                <Plus size={13} aria-hidden="true" />{tr("Add Rule")}
              </button>
            )}
            <button
              type="button"
              class={`button sm${highlightUnused ? " border-[var(--amber)] bg-[var(--unused-bg)]" : ""}`}
              aria-pressed={highlightUnused}
              onClick={() => setHighlightUnused(v => !v)}
            >
              <span>{tr("Highlight Unused")}</span>
              {unusedRuleCount > 0 && <Badge tone="amber">{unusedRuleCount}</Badge>}
            </button>
            {isAdmin && (
              <button
                type="button"
                class="button sm"
                disabled={!canStage}
                onClick={() => setImportDrawerOpen(true)}
              >
                <Upload size={13} aria-hidden="true" />{tr("Import JSON")}
              </button>
            )}
            <button
              type="button"
              class="button sm"
              onClick={() => {
                setAnalyzeRefresh(n => n + 1);
                location.hash = "acl/logs";
              }}
            >
              <FileSearch size={13} aria-hidden="true" />{tr("Shadow Check")}
            </button>
          </div>
        </div>

        {policyQuery.error && !demoPreview && <div class="notice notice-with-action" data-tone="red" role="alert"><span>{policyQuery.error}</span><button type="button" class="button sm notice-retry-btn" onClick={policyQuery.reload}>{tr("Retry")}</button></div>}
        {policyQuery.loading && !policyData ? <Empty>{tr("Loading ACL policy…")}</Empty> : (
          <DataTable
            rows={filteredRuleRows}
            columns={rulebaseColumns}
            rowKey={r => r.key}
            rowClassName={ruleRowClassName}
            searchable={false}
            selectable={operator && !demoPreview}
            isRowSelectable={r => !r.isDefault}
            bulkActions={(selectedRows, clearSelection) => {
              const valid = selectedRows.filter(r => !r.isDefault);
              if (valid.length === 0) return null;
              return (
                <div class="inline-actions flex-wrap gap-1.5">
                  <button
                    type="button"
                    class="button sm"
                    disabled={!canStage || valid.length !== 1}
                    title={locked ? tr("Candidate policy is locked") : valid.length !== 1 ? tr("Select exactly 1 rule to clone") : tr("Clone selected rule")}
                    onClick={() => {
                      if (valid[0]) setRuleEditor(ruleToEditorDraft(valid[0], "clone"));
                    }}
                  >
                    <Copy size={12} aria-hidden="true" />{tr("Clone")}
                  </button>
                  <button
                    type="button"
                    class="button sm"
                    disabled={!canMoveSelected(valid, "up")}
                    title={locked ? tr("Candidate policy is locked") : !canMoveSelected(valid, "up") ? tr("Select 1 rule in candidate view that is not first in its ACL") : tr("Move selected rule up in priority")}
                    onClick={() => handleMoveSelected(valid, "up", clearSelection)}
                  >
                    <ArrowUp size={12} aria-hidden="true" />{tr("Move Up")}
                  </button>
                  <button
                    type="button"
                    class="button sm"
                    disabled={!canMoveSelected(valid, "down")}
                    title={locked ? tr("Candidate policy is locked") : !canMoveSelected(valid, "down") ? tr("Select 1 rule in candidate view that is not last in its ACL") : tr("Move selected rule down in priority")}
                    onClick={() => handleMoveSelected(valid, "down", clearSelection)}
                  >
                    <ArrowDown size={12} aria-hidden="true" />{tr("Move Down")}
                  </button>
                  <button
                    type="button"
                    class="button sm danger"
                    disabled={!canStage || policyView !== "candidate"}
                    title={locked ? tr("Candidate policy is locked") : policyView !== "candidate" ? tr("Switch to candidate view to delete rules") : tr("Delete selected rule(s)")}
                    onClick={() => handleBulkDelete(valid, clearSelection)}
                  >
                    <Trash2 size={12} aria-hidden="true" />{tr("Delete")}
                  </button>
                </div>
              );
            }}
            compact
            defaultPageSize={25}
            pageSizeOptions={[10, 25, 50, 100]}
            empty={policyQuery.error ? <span /> : rulebaseEmptyState}
          />
        )}

        <div class="acl-defaults-strip flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-t border-[var(--border-default)] bg-[var(--bg-subtle)] text-xs">
          <div class="inline-actions flex-wrap gap-3">
            <span class="inline-flex items-center gap-1.5">
              <span class="muted font-medium">{tr("Default Action")}:</span>
              <Badge tone={actionTone(currentDefaultAction)} dot>{formatActionLabel(currentDefaultAction)}</Badge>
            </span>
            <span class="muted" aria-hidden="true">·</span>
            <span class="inline-flex items-center gap-1.5">
              <span class="muted font-medium">{tr("Frag-Miss Action")}:</span>
              <Badge tone={actionTone(currentFragMissAction)}>{formatActionLabel(currentFragMissAction)}</Badge>
            </span>
          </div>
          {operator && (
            <button
              type="button"
              class="button sm"
              disabled={!canStage}
              onClick={() => setDefaultsDrawerOpen(true)}
            >
              <SlidersHorizontal size={12} aria-hidden="true" />{tr("Edit Defaults")}
            </button>
          )}
        </div>
      </Panel>
    )}

    {/* =====================================================================
        TAB 2: OBJECTS (Attachments, Schedules, FQDNs & Object Staging)
        ===================================================================== */}
    {(running || demoPreview) && active === "Objects" && <>
      <Panel title={tr("Configured Attachments, Schedules & FQDNs")} icon={<ListFilter size={16} aria-hidden="true" />} action={
        <div class="pills" role="group" aria-label={tr("ACL policy view")}>
          {POLICY_VIEW_OPTIONS.map(opt => (
            <button key={opt.value} type="button" aria-pressed={policyView === opt.value} onClick={() => setPolicyView(opt.value)}>
              {tr(opt.label)}
            </button>
          ))}
        </div>
      }>
        {policyQuery.error && <div class="notice notice-with-action" data-tone="red" role="alert"><span>{policyQuery.error}</span><button type="button" class="button sm notice-retry-btn" onClick={policyQuery.reload}>{tr("Retry")}</button></div>}
        <div class="panel-form form-stack">
          <p class="muted">
            {tr("Attachments")}: <b class="mono">{attaches.length}</b> · {tr("Schedules")}: <b class="mono">{schedules.length}</b> · {tr("FQDNs")}: <b class="mono">{fqdns.length}</b>
          </p>
          {attaches.length > 0 && <div class="pt-3 mt-1 border-t border-[var(--border-default)] form-stack">
            <div class="inline-actions justify-between">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("Attachments")}</h3>
              <span class="mono muted text-xs">{attaches.length}</span>
            </div>
            <div class="table-scroll"><table>
              <thead><tr><th>Dir</th><th>Hook</th><th>Stage</th><th>Interface</th><th>ACLs</th><th>Default</th></tr></thead>
              <tbody>{attaches.map((att, idx) => {
                const aclList = att.acl_ids ?? att.acls;
                const aclsText = Array.isArray(aclList)
                  ? (aclList.length > 0 ? aclList.join(", ") : "—")
                  : (aclList !== undefined && aclList !== null && String(aclList) !== "" ? String(aclList) : "—");
                const ifaceText = att.if !== undefined && att.if !== ""
                  ? String(att.if)
                  : (att.ifindex === undefined || att.ifindex === 0 || att.ifindex === "0")
                    ? "global"
                    : (ifNameByIndex.get(Number(att.ifindex)) ?? `ifindex ${att.ifindex}`);
                const defText = formatAttachDefault(att);
                return <tr key={idx}>
                  <td class="mono">{formatAttachDir(att.dir)}</td>
                  <td class="mono">{formatAttachHook(att.hook)}</td>
                  <td class="mono">{formatAttachStage(att.stage)}</td>
                  <td class="mono">{ifaceText}</td>
                  <td class="mono">{aclsText}</td>
                  <td class="mono">{defText}</td>
                </tr>;
              })}</tbody>
            </table></div>
          </div>}
          {schedules.length > 0 && <div class="pt-3 mt-1 border-t border-[var(--border-default)] form-stack">
            <div class="inline-actions justify-between">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("Schedules")}</h3>
              <span class="mono muted text-xs">{schedules.length}</span>
            </div>
            <div class="table-scroll"><table>
              <thead><tr><th>Slot</th><th>Name</th><th>Days</th><th>Window</th><th>TZ</th></tr></thead>
              <tbody>{schedules.map((sc, idx) => <tr key={idx}>
                <td class="mono">{String(sc.bit ?? sc.slot ?? sc.idx ?? sc.id ?? idx)}</td>
                <td>{nonEmpty(sc.name) || "—"}</td>
                <td class="mono">{formatDaysMask(sc.days_mask ?? sc.days)}</td>
                <td class="mono">{formatScheduleWindow(sc)}</td>
                <td class="mono">{String(sc.tz ?? "UTC")}</td>
              </tr>)}</tbody>
            </table></div>
          </div>}
          {fqdns.length > 0 && <div class="pt-3 mt-1 border-t border-[var(--border-default)] form-stack">
            <div class="inline-actions justify-between">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("FQDN Sets")}</h3>
              <span class="mono muted text-xs">{fqdns.length}</span>
            </div>
            <div class="table-scroll"><table>
              <thead><tr><th>Host</th><th>Pfx Set</th><th>Family</th><th>TTL</th></tr></thead>
              <tbody>{fqdns.map((fq, idx) => {
                const pfxVal = fq.pfx_set ?? fq.pfx_set_idx;
                const ttlVal = fq.ttl_s ?? fq.ttl;
                const famText = fq.family ? String(fq.family) : (fq.is_v6 === 1 || fq.is_v6 === "1" || fq.is_v6 === true ? "v6" : "v4");
                return <tr key={idx}>
                  <td class="mono">{String(fq.hostname ?? fq.host ?? "—")}</td>
                  <td class="mono">{pfxVal !== undefined && pfxVal !== null && String(pfxVal) !== "" ? String(pfxVal) : "—"}</td>
                  <td class="mono">{famText}</td>
                  <td class="mono">{ttlVal !== undefined && ttlVal !== null && String(ttlVal) !== "" ? `${String(ttlVal)}s` : "—"}</td>
                </tr>;
              })}</tbody>
            </table></div>
          </div>}
          {!policyQuery.error && attaches.length === 0 && schedules.length === 0 && fqdns.length === 0 && (
            <EmptyState
              illustration="object-graph"
              compact
              title="No ACL objects configured"
              description="Stage interface attachments, time schedules, prefix sets, or FQDN aliases below to reference them in ACL rules."
              secondaryAction={{
                label: "Preview Sample Data",
                onClick: () => setDemoPreview(true),
              }}
            />
          )}
        </div>
      </Panel>

      {operator && <Panel
        title={tr("Stage ACL Objects")}
        icon={<FileCode2 size={16} aria-hidden="true" />}
        action={
          <div class="pills" role="group" aria-label={tr("Object type to stage")}>
            {([
              ["set", "Defined Set"],
              ["aux", "Aux Set"],
              ["fqdn", "FQDN Alias"],
              ["schedule", "Schedule"],
              ["attach", "Attachment"],
              ["ep", "Endpoints (ep4/ep6)"],
            ] as const).map(([key, label]) => (
              <button key={key} type="button" aria-pressed={stageTab === key} onClick={() => setStageTab(key)}>
                {tr(label)}
              </button>
            ))}
          </div>
        }
      >
        <div class="panel-form form-stack">
          {stageTab === "set" && (
            <form class="form-stack" onSubmit={handleStageSet}>
              <div class="form-row">
                <label>{tr("Set type")}<select name="set_type" value={setDraft.setType} disabled={!canStage}
                  onChange={e => setSetDraft(prev => ({ ...prev, setType: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="pfx4">pfx4</option><option value="pfx6">pfx6</option><option value="port">port</option><option value="proto">proto</option>
                </select></label>
                <label>{tr("Op")}<select name="op" value={setDraft.op} disabled={!canStage}
                  onChange={e => setSetDraft(prev => ({ ...prev, op: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="add">add</option><option value="del">del</option><option value="clear">clear</option>
                </select></label>
                <label>{tr("Slot (0-63)")}<input name="idx" type="number" min={0} max={63} value={setDraft.idx} required disabled={!canStage}
                  onInput={e => setSetDraft(prev => ({ ...prev, idx: (e.currentTarget as HTMLInputElement).value }))} /></label>
                <label>{tr("Value")}<input name="val" value={setDraft.val} placeholder="198.51.100.0/24 or 443" disabled={!canStage || setDraft.op === "clear"}
                  onInput={e => setSetDraft(prev => ({ ...prev, val: (e.currentTarget as HTMLInputElement).value }))} /></label>
                {(setDraft.op === "del" || setDraft.op === "clear") && (
                  <label class="checkbox-row">
                    <input type="checkbox" checked={setDraft.cascade} disabled={!canStage}
                      onChange={e => setSetDraft(prev => ({ ...prev, cascade: (e.currentTarget as HTMLInputElement).checked }))} />
                    <span>{tr("Cascade delete")}</span>
                  </label>
                )}
                <div class="form-row-submit">
                  <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage set")}</button>
                </div>
              </div>
            </form>
          )}

          {stageTab === "aux" && (
            <form class="form-stack" onSubmit={handleStageAux}>
              <div class="form-row">
                <label>{tr("Aux set")}<select name="aux_type" disabled={!canStage}>
                  <option value="mac-set">mac-set</option>
                  <option value="icmp-tc">icmp-tc</option>
                  <option value="ep-app">ep-app</option>
                </select></label>
                <label>{tr("Op")}<select name="op" value={auxOp} disabled={!canStage}
                  onChange={e => setAuxOp((e.currentTarget as HTMLSelectElement).value)}>
                  <option value="add">add</option><option value="del">del</option>
                </select></label>
                <label>{tr("Slot (0-63)")}<input name="idx" type="number" min={0} max={63} defaultValue={0} required disabled={!canStage} /></label>
                <label>{tr("Params")}<input name="params" required placeholder="aa:bb:cc:dd:ee:ff or 8/0" disabled={!canStage} /></label>
                {auxOp === "del" && (
                  <label class="checkbox-row"><input type="checkbox" name="cascade" disabled={!canStage} /><span>{tr("Cascade delete")}</span></label>
                )}
              </div>
              <div class="inline-actions">
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage aux")}</button>
              </div>
            </form>
          )}

          {stageTab === "fqdn" && (
            <form class="form-stack" onSubmit={handleStageFqdn}>
              <div class="form-row">
                <label>{tr("FQDN Op")}<select name="op" value={fqdnOp} disabled={!canStage}
                  onChange={e => setFqdnOp((e.currentTarget as HTMLSelectElement).value)}>
                  <option value="add">add</option><option value="del">del</option>
                </select></label>
                <label class="flex-1 min-w-[140px]">{tr("Hostname")}<input name="host" required placeholder="api.example.com" disabled={!canStage} /></label>
                <label>Pfx Set<input name="pfx_set" type="number" min={0} max={63} defaultValue={0} disabled={!canStage || fqdnOp === "del"} /></label>
                <label>Family<select name="family" disabled={!canStage || fqdnOp === "del"}><option value="v4">v4</option><option value="v6">v6</option></select></label>
                <label>TTL (s)<input name="ttl" type="number" min={30} max={86400} defaultValue={300} disabled={!canStage || fqdnOp === "del"} /></label>
              </div>
              <div class="inline-actions flex-wrap">
                {fqdnOp !== "del" && (
                  <label class="checkbox-row"><input type="checkbox" name="allow_private" disabled={!canStage} /><span>{tr("Allow private IPs")}</span></label>
                )}
                {fqdnOp === "del" && (
                  <label class="checkbox-row"><input type="checkbox" name="cascade" disabled={!canStage} /><span>{tr("Cascade delete")}</span></label>
                )}
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage FQDN")}</button>
              </div>
            </form>
          )}

          {stageTab === "schedule" && (
            <form class="form-stack" onSubmit={handleStageSchedule}>
              <input type="hidden" name="days" value={String(daysMask)} />
              <div class="form-row">
                <label>{tr("Op")}<select name="op" value={schedOp} disabled={!canStage}
                  onChange={e => setSchedOp((e.currentTarget as HTMLSelectElement).value)}>
                  <option value="set">set</option><option value="del">del</option>
                </select></label>
                <label>{tr("Slot")}<input name="idx" type="number" min={0} max={63} defaultValue={0} required disabled={!canStage} /></label>
                <label class="flex-1 min-w-[130px]">{tr("Name")}<input name="name" placeholder="business-hours" disabled={!canStage || schedOp === "del"} /></label>
                <label>{tr("Start")}<input name="start" defaultValue="00:00" disabled={!canStage || schedOp === "del"} /></label>
                <label>{tr("End")}<input name="end" defaultValue="24:00" disabled={!canStage || schedOp === "del"} /></label>
                <label>TZ<input name="tz" defaultValue="UTC" placeholder="UTC" disabled={!canStage || schedOp === "del"} /></label>
              </div>
              {schedOp !== "del" && (
                <div class="inline-actions flex-wrap items-center gap-2" role="group" aria-label={tr("Active days")} title={`Bitmask: ${daysMask}`}>
                  <span class="text-[11px] font-medium text-[var(--text-secondary)]">{tr("Days")}</span>
                  {SCHEDULE_DAYS.map(({ label, bit }) => (
                    <label key={label} class="checkbox-row">
                      <input
                        type="checkbox"
                        checked={(daysMask & bit) !== 0}
                        disabled={!canStage}
                        onChange={() => setDaysMask(prev => prev ^ bit)}
                      />
                      <span>{tr(label)}</span>
                    </label>
                  ))}
                  <div class="pills" role="group" aria-label={tr("Day presets")}>
                    <button type="button" disabled={!canStage} aria-pressed={daysMask === 127} onClick={() => setDaysMask(127)}>{tr("Daily")}</button>
                    <button type="button" disabled={!canStage} aria-pressed={daysMask === 62} onClick={() => setDaysMask(62)}>{tr("Weekdays")}</button>
                    <button type="button" disabled={!canStage} aria-pressed={daysMask === 65} onClick={() => setDaysMask(65)}>{tr("Weekend")}</button>
                  </div>
                </div>
              )}
              <div class="inline-actions flex-wrap">
                {schedOp !== "del" && (
                  <label class="checkbox-row"><input type="checkbox" name="overnight" disabled={!canStage} /><span>{tr("Spans midnight")}</span></label>
                )}
                {schedOp === "del" && (
                  <label class="checkbox-row"><input type="checkbox" name="cascade" disabled={!canStage} /><span>{tr("Cascade delete")}</span></label>
                )}
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage schedule")}</button>
              </div>
            </form>
          )}

          {stageTab === "attach" && (
            <form class="form-stack" onSubmit={handleStageAttach}>
              <div class="form-row">
                <label>{tr("Op")}<select name="op" value={attachDraft.op} disabled={!canStage}
                  onChange={e => setAttachDraft(prev => ({ ...prev, op: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="set">set</option><option value="del">del</option>
                </select></label>
                <label>Dir<select name="dir" value={attachDraft.dir} disabled={!canStage}
                  onChange={e => setAttachDraft(prev => ({ ...prev, dir: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="ingress">ingress</option><option value="egress">egress</option>
                </select></label>
                <label>Hook<select name="hook" value={effectiveHook} disabled={!canStage || attachDraft.dir === "egress"}
                  onChange={e => setAttachDraft(prev => ({ ...prev, hook: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="xdp">xdp</option><option value="tc">tc</option>
                </select></label>
                <label>Stage<select name="stage" value={attachDraft.stage} disabled={!canStage}
                  onChange={e => setAttachDraft(prev => ({ ...prev, stage: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="pre">pre</option><option value="post">post</option>
                </select></label>
              </div>
              <div class="form-row">
                <label>Interface<input name="if" value={attachDraft.iface} disabled={!canStage}
                  onInput={e => setAttachDraft(prev => ({ ...prev, iface: (e.currentTarget as HTMLInputElement).value }))} /></label>
                <label>ACLs<input name="acls" value={attachDraft.acls} placeholder="0,1" disabled={!canStage || attachDraft.op === "del"}
                  onInput={e => setAttachDraft(prev => ({ ...prev, acls: (e.currentTarget as HTMLInputElement).value }))} /></label>
                <label>{tr("Priority order")}<select name="global_first" value={attachDraft.globalFirst} disabled={!canStage || attachDraft.op === "del"}
                  onChange={e => setAttachDraft(prev => ({ ...prev, globalFirst: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="0">{tr("Per-interface first")}</option>
                  <option value="1">{tr("Global first")}</option>
                </select></label>
                <label>Default<select name="def_act" value={attachDraft.defAct} disabled={!canStage || attachDraft.op === "del"}
                  onChange={e => setAttachDraft(prev => ({ ...prev, defAct: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="permit-inspect">permit-inspect</option>
                  <option value="permit-bypass">permit-bypass</option>
                  <option value="drop">drop</option>
                  <option value="reject">reject</option>
                </select></label>
              </div>
              <div class="inline-actions justify-between flex-wrap">
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage attach")}</button>
              </div>
            </form>
          )}

          {stageTab === "ep" && (
            <div class="two-panels">
              <form class="form-stack" onSubmit={e => handleStageEndpoint("ep4", e)}>
                <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("IPv4 Endpoint Group (ep4)")}</h3>
                <div class="form-row">
                  <label>{tr("Action")}<select name="op" disabled={!canStage}><option value="add">add</option><option value="del">del</option></select></label>
                  <label>IPv4 CIDR<input name="cidr" required placeholder="198.51.100.0/24" disabled={!canStage} /></label>
                  <label>{tr("User Group (ugrp)")}<input name="ugrp" placeholder="0" disabled={!canStage} /></label>
                  <label>{tr("Device Group (dgrp)")}<input name="dgrp" placeholder="0" disabled={!canStage} /></label>
                  <label>TTL (s)<input name="ttl" type="number" min={0} placeholder="0" disabled={!canStage} /></label>
                </div>
                <div class="inline-actions">
                  <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage ep4")}</button>
                </div>
              </form>
              <form class="form-stack" onSubmit={e => handleStageEndpoint("ep6", e)}>
                <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("IPv6 Endpoint Group (ep6)")}</h3>
                <div class="form-row">
                  <label>{tr("Action")}<select name="op" disabled={!canStage}><option value="add">add</option><option value="del">del</option></select></label>
                  <label>IPv6 CIDR<input name="cidr" required placeholder="2001:db8::/48" disabled={!canStage} /></label>
                  <label>{tr("User Group (ugrp)")}<input name="ugrp" placeholder="0" disabled={!canStage} /></label>
                  <label>{tr("Device Group (dgrp)")}<input name="dgrp" placeholder="0" disabled={!canStage} /></label>
                  <label>TTL (s)<input name="ttl" type="number" min={0} placeholder="0" disabled={!canStage} /></label>
                </div>
                <div class="inline-actions">
                  <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage ep6")}</button>
                </div>
              </form>
            </div>
          )}
        </div>
      </Panel>}
    </>}

    {/* =====================================================================
        TAB 3: LIVE (Live Sessions, Schedule Override & Hit Counters)
        ===================================================================== */}
    {(running || demoPreview) && active === "Live" && <>
      <Panel
        title={tr("Per-Rule ACL Hit Counters")}
        icon={<Activity size={16} aria-hidden="true" />}
        action={statsData && <span class="panel-count mono">
          {tr("Counter epoch")}: <b>{statsData.counter_epoch ?? "0"}</b> · {tr("Slot")}: <b>{statsData.slot}</b> · {tr("Total")}: <b>{statsTotal}</b>
        </span>}
      >
        {statsQuery.error && <p class="notice" data-tone="red" role="alert">{statsQuery.error}</p>}
        <DataTable
          rows={statsData?.rules ?? []}
          columns={statsColumns}
          rowKey={(r, idx) => `${r.rule ?? idx}-${idx}`}
          searchable
          searchKeys={[
            r => {
              const matched = runningRuleByKey.get(`${Number(r.acl_id ?? 0)}:${Number(r.seq ?? 0)}`) ?? runningRulesFlat[Number(r.rule)];
              return matched ? `#${matched.seq} ${matched.name}` : `#${String(r.seq ?? r.rule ?? "")}`;
            },
            "acl_id",
            "dir",
            "stage",
            r => {
              const idx = Number(r.ifindex ?? 0);
              return idx === 0 ? "global 0" : `${ifNameByIndex.get(idx) ?? ""} ${idx}`;
            },
          ]}
          searchPlaceholder="Filter by rule, dir, stage, or NIC..."
          defaultPageSize={25}
          pageSizeOptions={[25, 50, 100, 256]}
          emptyText={statsQuery.loading ? "Loading ACL stats…" : "No ACL rule counters reported."}
          empty={!statsQuery.loading ? (
            <EmptyState
              illustration="counter-bars"
              compact
              title="No ACL rule counters yet"
              description="Per-rule packet and byte hit counters populate automatically once traffic matches active XDP ACL rules."
              secondaryAction={{
                label: "Preview Sample Data",
                onClick: () => setDemoPreview(true),
              }}
            />
          ) : undefined}
          toolbar={
            statsData?.counter_reset_mono_ns !== undefined ? (
              <span class="muted mono tabular-nums text-[11px]">
                {tr("Counter reset")}: {formatCounterReset(statsData.counter_reset_mono_ns)}
              </span>
            ) : undefined
          }
          footerBar={(hasPrevStats || hasNextStats) ? (
            <div class="inline-actions justify-between text-xs w-full">
              <span class="mono muted">
                {tr("Batch")}: {statsCount > 0 ? `${statsOffset + 1}–${statsOffset + statsCount}` : "0"} / {statsTotal}
              </span>
              <div class="inline-actions">
                <button type="button" class="button sm" disabled={!hasPrevStats || statsQuery.loading}
                  onClick={() => setStatsOffset(prev => Math.max(0, prev - statsLimit))}>
                  <ChevronLeft size={13} aria-hidden="true" />{tr("Prev batch")}
                </button>
                <button type="button" class="button sm" disabled={!hasNextStats || statsQuery.loading}
                  onClick={() => setStatsOffset(prev => prev + statsLimit)}>
                  {tr("Next batch")}<ChevronRight size={13} aria-hidden="true" />
                </button>
              </div>
            </div>
          ) : undefined}
        />
      </Panel>

      <details class="live-controls-disclosure">
        <summary class="live-controls-summary">{tr("Live Endpoint Session & Schedule Override Controls")}</summary>
        <div class="pt-3">
      <div class="two-panels">
        <Panel title={tr("Live Endpoint Session")} icon={<Radio size={16} aria-hidden="true" />}>
          <form class="panel-form form-stack" onSubmit={handleEpSession}>
            <div class="form-row">
              <label>{tr("Operation")}<select name="op" value={epSessionDraft.op} disabled={!canLive}
                onChange={e => setEpSessionDraft(prev => ({ ...prev, op: (e.currentTarget as HTMLSelectElement).value }))}>
                <option value="add">add</option>
                <option value="del">del</option>
                <option value="revoke">revoke</option>
              </select></label>
              <label>{tr("IP / CIDR")}<input name="ip" required
                placeholder="198.51.100.42/32 or 2001:db8::1/128" value={epSessionDraft.ip} disabled={!canLive}
                onInput={e => setEpSessionDraft(prev => ({ ...prev, ip: (e.currentTarget as HTMLInputElement).value }))} /></label>
              <label>{tr("User Group (ugrp)")}<input name="ugrp" value={epSessionDraft.ugrp} disabled={!canLive || epSessionDraft.op !== "add"}
                onInput={e => setEpSessionDraft(prev => ({ ...prev, ugrp: (e.currentTarget as HTMLInputElement).value }))} /></label>
              <label>{tr("Device Group (dgrp)")}<input name="dgrp" value={epSessionDraft.dgrp} disabled={!canLive || epSessionDraft.op !== "add"}
                onInput={e => setEpSessionDraft(prev => ({ ...prev, dgrp: (e.currentTarget as HTMLInputElement).value }))} /></label>
              <label>TTL (s)<input name="ttl" type="number" min={1} max={86400} value={epSessionDraft.ttl} disabled={!canLive || epSessionDraft.op !== "add"}
                onInput={e => setEpSessionDraft(prev => ({ ...prev, ttl: (e.currentTarget as HTMLInputElement).value }))} /></label>
            </div>
            <div class="inline-actions justify-between flex-wrap">
              <button type="submit" class="button primary" disabled={!canLive}>{tr("Apply session")}</button>
            </div>
          </form>
        </Panel>

        <Panel title={tr("Live Schedule Override")} icon={<Radio size={16} aria-hidden="true" />}>
          <form class="panel-form form-stack" onSubmit={handleSchedMask}>
            <div class="inline-actions flex-wrap gap-2" role="group" aria-label={tr("Schedule override selection")}>
              {scheduleOverrideSlots.map(({ slot, label, windowStr }) => (
                <label key={slot} class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={(schedOverrideBits & (1n << BigInt(slot))) !== 0n}
                    disabled={!canLive}
                    onChange={() => toggleSchedOverrideBit(slot)}
                  />
                  <span>{label}</span>
                  {windowStr && <span class="mono muted text-xs">({windowStr})</span>}
                </label>
              ))}
            </div>
            <div class="inline-actions justify-between flex-wrap">
              <div class="inline-actions flex-wrap">
                <button type="submit" class="button primary" disabled={!canLive}>{tr("Apply override")}</button>
                <button
                  type="button"
                  class="button"
                  disabled={!canLive || schedOverrideBits === 0n}
                  onClick={() => setSchedOverrideBits(0n)}
                >
                  {tr("Clear")}
                </button>
                <span class="mono muted text-xs" title={tr("Computed bitmask")}>{tr("Mask")}: {schedMaskHex}</span>
              </div>
            </div>
          </form>
        </Panel>
      </div>
        </div>
      </details>
    </>}

    {/* =====================================================================
        TAB 4: ANALYSIS (Event Ring Buffer & Shadowing / Compile Analysis)
        ===================================================================== */}
    {(running || demoPreview) && active === "Analysis" && <>
      <Panel
        title={tr("ACL Event Ring Buffer")}
        icon={<FileCode2 size={16} aria-hidden="true" />}
        action={
          <div class="inline-actions flex-wrap gap-2.5">
            <span class="panel-count mono">{tr("Seq")} {afterSeq} → {logsData?.next_seq ?? "0"}</span>
            {logsData?.acl_log_dropped && Number(logsData.acl_log_dropped) > 0 && (
              <Badge tone="amber">{tr("Dropped")}: {formatCounter(logsData.acl_log_dropped)}</Badge>
            )}
            <label class="inline-flex items-center gap-1 text-xs">
              <span>{tr("Limit")}</span>
              <select
                value={logsLimit}
                aria-label={tr("Logs fetch limit")}
                onChange={e => setLogsLimit(Number((e.currentTarget as HTMLSelectElement).value) || 100)}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
              </select>
            </label>
            <button type="button" class="button sm" disabled={!logsData?.next_seq || logsData.next_seq === afterSeq}
              onClick={() => { if (logsData?.next_seq) setAfterSeq(logsData.next_seq); }}>
              <RefreshCw size={13} aria-hidden="true" />{tr("Load newer")}
            </button>
            <button type="button" class="button sm" disabled={afterSeq === "0"} onClick={() => setAfterSeq("0")}>
              {tr("Reset cursor")}
            </button>
          </div>
        }
      >
        {logsQuery.error && <p class="notice" data-tone="red" role="alert">{logsQuery.error}</p>}
        {logsData?.gap_detected && <p class="notice" data-tone="amber" role="status">
          {tr("Ring buffer gap detected — some older ACL log events were overwritten before this cursor read.")}
        </p>}
        <DataTable
          rows={logsData?.logs ?? []}
          columns={logsColumns}
          rowKey={(r, idx) => `${r.seq ?? idx}`}
          searchable
          searchKeys={[
            r => formatNocTimestamp(r),
            r => String(r.seq ?? ""),
            r => String(r.acl_id ?? ""),
            r => {
              const aclId = Number(r.acl_id ?? 0);
              const seqVal = r.rule_seq ?? r.rule;
              const matched = runningRuleByKey.get(`${aclId}:${Number(seqVal ?? 0)}`) ?? runningRulesFlat[Number(r.rule)];
              return matched ? `#${matched.seq} ${matched.name}` : `#${String(seqVal ?? "")}`;
            },
            r => String(r.action ?? ""),
            r => String(r.src ?? r.src_ip ?? ""),
            r => String(r.dst ?? r.dst_ip ?? ""),
            r => formatLogPorts(r),
            r => formatLogProto(r),
          ]}
          searchPlaceholder="Filter logs by IP, action, or proto..."
          defaultPageSize={25}
          pageSizeOptions={[25, 50, 100]}
          emptyText={logsQuery.loading ? "Loading ACL logs…" : "No ACL log entries after this cursor."}
          empty={!logsQuery.loading ? (
            <EmptyState
              illustration="audit-log"
              compact
              title="No ACL ring-buffer events"
              description="Matched packets from rules with logging enabled appear here in real time."
              secondaryAction={{
                label: "Preview Sample Data",
                onClick: () => setDemoPreview(true),
              }}
            />
          ) : undefined}
        />
      </Panel>

      <Panel
        title={tr("ACL Shadowing & Compile Analysis")}
        icon={<FileSearch size={16} aria-hidden="true" />}
        action={
          <div class="inline-actions">
            <div class="pills" role="group" aria-label={tr("Analyze view")}>
              {(["candidate", "running"] as const).map(v => (
                <button key={v} type="button" aria-pressed={analyzeView === v} onClick={() => setAnalyzeView(v)}>
                  {tr(v === "candidate" ? "Candidate" : "Running")}
                </button>
              ))}
            </div>
            <button type="button" class="button sm" disabled={analyzeQuery.loading} onClick={() => setAnalyzeRefresh(n => n + 1)}>
              <RefreshCw size={12} aria-hidden="true" class={analyzeQuery.loading ? "refreshing" : undefined} />
              {tr("Run Check")}
            </button>
          </div>
        }
      >
        {analyzeQuery.error && <p class="notice" data-tone="red" role="alert">{analyzeQuery.error}</p>}
        {analyzeData ? <div class="panel-form form-stack">
          <div class="inline-actions flex-wrap">
            <Badge tone={analyzeData.compile_ok === false ? "red" : "green"} dot>
              {analyzeData.compile_ok === false ? tr("Compile error") : tr("Compile OK")}
            </Badge>
            <span class="muted" aria-hidden="true">·</span>
            <span class="mono">{tr("Rules")}: {format(analyzeData.total_rules)}</span>
            {analyzeData.total_matched_packets !== undefined && analyzeData.total_matched_packets !== "" && <>
              <span class="muted" aria-hidden="true">·</span>
              <span class="mono">{tr("Matched pkts")}: {formatCounter(analyzeData.total_matched_packets)}</span>
            </>}
            {analyzeData.total_rl_drops !== undefined && analyzeData.total_rl_drops !== "" && <>
              <span class="muted" aria-hidden="true">·</span>
              <span class="mono">{tr("RL drops")}: {formatCounter(analyzeData.total_rl_drops)}</span>
            </>}
            {logsData?.acl_log_dropped && Number(logsData.acl_log_dropped) > 0 && <>
              <span class="muted" aria-hidden="true">·</span>
              <Badge tone="amber">{tr("Log drops")}: {formatCounter(logsData.acl_log_dropped)}</Badge>
            </>}
          </div>
          {analyzeData.compile_error && <p class="notice" data-tone="red" role="alert">{analyzeData.compile_error}</p>}
          {analyzeData.metrics && Object.keys(analyzeData.metrics).length > 0 && <dl class="review-facts">
            {Object.entries(analyzeData.metrics).map(([k, v]) => <div key={k}><dt>{k.replaceAll("_", " ")}</dt><dd class="mono">{String(v)}</dd></div>)}
          </dl>}
          {analyzeData.zero_hit_rules && analyzeData.zero_hit_rules.length > 0 && <p class="muted mono">
            {tr("Zero-hit rules")}: {analyzeData.zero_hit_rules.map(formatZeroHitRuleLabel).join(", ")}
          </p>}
          <DataTable
            rows={analyzeData.findings ?? []}
            columns={findingsColumns}
            rowKey={(_, idx) => idx}
            searchable={(analyzeData.findings?.length ?? 0) > 0}
            searchKeys={[
              r => String(r.severity ?? ""),
              r => String(r.kind ?? r.code ?? ""),
              r => String(r.message ?? r.detail ?? ""),
            ]}
            searchPlaceholder="Filter findings by severity or kind..."
            defaultPageSize={25}
            pageSizeOptions={[10, 25, 50]}
            emptyText="No shadowing or validation findings reported."
            empty={
              <EmptyState
                variant="armed-clear"
                illustration="sync-check"
                compact
                title="No shadowing or compile issues"
                description="All ACL rules compile cleanly with no shadowed sequences or overlapping conflicts."
              />
            }
          />
        </div> : <Empty>{tr("Running ACL analysis…")}</Empty>}
      </Panel>
    </>}
    </div>

    {/* =====================================================================
        RIGHT SLIDE-OVER RULE EDITOR (3 Structured Sections + Live CLI Preview)
        ===================================================================== */}
    {ruleEditor && (
      <Modal
        drawer
        title={ruleEditor.mode === "edit"
          ? `Edit ACL Rule #${ruleEditor.origSeq ?? ruleEditor.seq}`
          : ruleEditor.mode === "clone"
            ? "Clone ACL Rule"
            : "Add ACL Rule"}
        description="Stage an Access Control List rule into the candidate policy."
        onClose={() => setRuleEditor(null)}
        footer={
          <div class="inline-actions justify-end w-full">
            <button type="button" class="button" onClick={() => setRuleEditor(null)}>
              {tr("Cancel")}
            </button>
            <button
              type="submit"
              form="acl-rule-editor-form"
              class="button primary"
              disabled={!canStage || !ruleEditor.seq.trim()}
            >
              <Plus size={14} aria-hidden="true" />
              {ruleEditor.mode === "edit" ? tr("Save Rule") : tr("Stage Rule")}
            </button>
          </div>
        }
      >
        <Notice notice={actions.notice} />
        <form id="acl-rule-editor-form" class="form-stack gap-4" onSubmit={handleSaveRuleEditor}>
          {/* Section 1: Rule Identity */}
          <fieldset class="acl-editor-section form-stack p-3 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 m-0">
            <legend class="px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
              {tr("Rule Identity")}
            </legend>
            <div class="form-row">
              <label>
                {tr("ACL ID (0-63)")}
                <input
                  name="acl_id"
                  type="number"
                  min={0}
                  max={63}
                  autoFocus
                  value={ruleEditor.aclId}
                  required
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, aclId: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
              <label>
                {tr("Seq (1-65535)")}
                <input
                  name="seq"
                  type="number"
                  min={1}
                  max={65535}
                  value={ruleEditor.seq}
                  required
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, seq: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
              <label>
                {tr("Action")}
                <select
                  name="action"
                  value={ruleEditor.action}
                  disabled={!canStage}
                  onChange={e => setRuleEditor(prev => prev ? { ...prev, action: (e.currentTarget as HTMLSelectElement).value } : null)}
                >
                  <option value="permit-inspect">permit-inspect</option>
                  <option value="permit-bypass">permit-bypass</option>
                  <option value="drop">drop</option>
                  <option value="reject">reject</option>
                  <option value="rate-limit">rate-limit</option>
                  <option value="challenge">challenge</option>
                </select>
              </label>
            </div>
          </fieldset>

          {/* Section 2: Match Criteria */}
          <fieldset class="acl-editor-section form-stack p-3 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 m-0">
            <legend class="px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
              {tr("Match Criteria")}
            </legend>
            <label>
              {tr("Protocol")}
              <select
                name="proto"
                value={editorProtoValue}
                disabled={!canStage}
                onChange={e => {
                  const val = (e.currentTarget as HTMLSelectElement).value;
                  setRuleEditor(prev => prev ? { ...prev, proto: val === "any" ? "" : val } : null);
                }}
              >
                <option value="any">any</option>
                <option value="tcp">tcp</option>
                <option value="udp">udp</option>
                <option value="icmp">icmp</option>
                <option value="icmpv6">icmpv6</option>
                {hasCustomProto && <option value={editorProtoValue}>{editorProtoValue}</option>}
              </select>
            </label>
            <div class="form-row">
              <label>
                {tr("Source CIDR")}
                <input
                  name="src"
                  value={ruleEditor.src}
                  placeholder="198.51.100.0/24 or 2001:db8::/32"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, src: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
              <label>
                {tr("Source Port")}
                <input
                  name="sport"
                  value={ruleEditor.sport}
                  placeholder="1024-65535"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, sport: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
            </div>
            <div class="form-row">
              <label>
                {tr("Dest CIDR")}
                <input
                  name="dst"
                  value={ruleEditor.dst}
                  placeholder="192.0.2.10/32 or 2001:db8::1/128"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, dst: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
              <label>
                {tr("Dest Port")}
                <input
                  name="dport"
                  value={ruleEditor.dport}
                  placeholder="443 or 8000-8100"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, dport: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
            </div>
          </fieldset>

          {/* Section 3: Rate Limit & Advanced */}
          <fieldset class="acl-editor-section form-stack p-3 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 m-0">
            <legend class="px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
              {tr("Rate Limit & Advanced")}
            </legend>

            {ruleEditor.action === "rate-limit" ? (
              <div class="form-row p-2 rounded border border-[var(--amber)]/50 bg-[var(--unused-bg)]">
                <label>
                  {tr("Rate Limit (pps)")}
                  <input
                    name="rate_pps"
                    type="number"
                    min={0}
                    value={ruleEditor.ratePps}
                    placeholder="1000"
                    disabled={!canStage}
                    onInput={e => setRuleEditor(prev => prev ? { ...prev, ratePps: (e.currentTarget as HTMLInputElement).value } : null)}
                  />
                </label>
                <label>
                  {tr("Rate Limit (bps)")}
                  <input
                    name="rate_bps"
                    type="number"
                    min={0}
                    value={ruleEditor.rateBps}
                    placeholder="0"
                    disabled={!canStage}
                    onInput={e => setRuleEditor(prev => prev ? { ...prev, rateBps: (e.currentTarget as HTMLInputElement).value } : null)}
                  />
                </label>
              </div>
            ) : (
              <details class="text-xs">
                <summary class="cursor-pointer select-none text-[var(--text-secondary)] font-medium">
                  {tr("Optional Rate Limit (pps / bps)")}
                </summary>
                <div class="form-row mt-2">
                  <label>
                    {tr("Rate Limit (pps)")}
                    <input
                      name="rate_pps"
                      type="number"
                      min={0}
                      value={ruleEditor.ratePps}
                      placeholder="0"
                      disabled={!canStage}
                      onInput={e => setRuleEditor(prev => prev ? { ...prev, ratePps: (e.currentTarget as HTMLInputElement).value } : null)}
                    />
                  </label>
                  <label>
                    {tr("Rate Limit (bps)")}
                    <input
                      name="rate_bps"
                      type="number"
                      min={0}
                      value={ruleEditor.rateBps}
                      placeholder="0"
                      disabled={!canStage}
                      onInput={e => setRuleEditor(prev => prev ? { ...prev, rateBps: (e.currentTarget as HTMLInputElement).value } : null)}
                    />
                  </label>
                </div>
              </details>
            )}

            <div class="form-row">
              <label>
                {tr("Schedule Slot")}
                <input
                  name="sched"
                  value={ruleEditor.sched}
                  placeholder="0"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, sched: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
              <label class="flex-1 min-w-[180px]">
                {tr("Additional match tokens")}
                <input
                  name="extra"
                  value={ruleEditor.extra}
                  placeholder="dscp=46 tcp-flags=syn log=1"
                  disabled={!canStage}
                  onInput={e => setRuleEditor(prev => prev ? { ...prev, extra: (e.currentTarget as HTMLInputElement).value } : null)}
                />
              </label>
            </div>
          </fieldset>

          {/* Live CLI Preview */}
          <div class="acl-cli-preview mono text-[11px] p-2.5 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)] break-all">
            <div class="text-[10px] font-sans font-semibold uppercase tracking-wider text-[var(--text-secondary)] mb-1">
              {tr("Live CLI Preview")}
            </div>
            <code>{ruleEditorCliPreview || "SET acl rule add ..."}</code>
          </div>
        </form>
      </Modal>
    )}

    {/* =====================================================================
        RIGHT SLIDE-OVER DEFAULTS DRAWER (Default & Frag-Miss Actions)
        ===================================================================== */}
    {defaultsDrawerOpen && operator && (
      <Modal
        drawer
        title="Default & Frag-Miss Actions"
        description="Configure fallback policy actions staged into the candidate ACL policy."
        onClose={() => setDefaultsDrawerOpen(false)}
        footer={
          <div class="inline-actions justify-end w-full">
            <button type="button" class="button" onClick={() => setDefaultsDrawerOpen(false)}>
              {tr("Close")}
            </button>
          </div>
        }
      >
        <div class="form-stack gap-4">
          <Notice notice={actions.notice} />
          <form class="form-stack" onSubmit={handleStageDefaultAction}>
            <fieldset class="acl-editor-section form-stack p-3 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 m-0">
              <legend class="px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                {tr("Default Action")}
              </legend>
              <div class="form-row">
                <label>{tr("Dir")}<select name="dir" value={defActDraft.dir} disabled={!canStage}
                  onChange={e => setDefActDraft(prev => ({ ...prev, dir: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="ingress">ingress</option><option value="egress">egress</option>
                </select></label>
                <label>Stage<select name="stage" value={defActDraft.stage} disabled={!canStage}
                  onChange={e => setDefActDraft(prev => ({ ...prev, stage: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="pre">pre</option><option value="post">post</option>
                </select></label>
              </div>
              <div class="form-row">
                <label>Interface<input name="if" value={defActDraft.iface} placeholder="global or eth0" disabled={!canStage}
                  onInput={e => setDefActDraft(prev => ({ ...prev, iface: (e.currentTarget as HTMLInputElement).value }))} /></label>
                <label>{tr("Action")}<select name="action" value={defActDraft.action} disabled={!canStage}
                  onChange={e => setDefActDraft(prev => ({ ...prev, action: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="permit-inspect">permit-inspect</option>
                  <option value="permit-bypass">permit-bypass</option>
                  <option value="drop">drop</option>
                  <option value="reject">reject</option>
                </select></label>
              </div>
              <div class="acl-cli-preview mono text-[11px] p-2 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)] break-all">
                <code>{defActCliPreview}</code>
              </div>
              <div class="inline-actions justify-end">
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage default-action")}</button>
              </div>
            </fieldset>
          </form>

          <form class="form-stack" onSubmit={handleStageFragMiss}>
            <fieldset class="acl-editor-section form-stack p-3 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)]/40 m-0">
              <legend class="px-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
                {tr("Frag-Miss Action")}
              </legend>
              <div class="form-row">
                <label>{tr("Dir")}<select name="dir" value={fragMissDraft.dir} disabled={!canStage}
                  onChange={e => setFragMissDraft(prev => ({ ...prev, dir: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="ingress">ingress</option><option value="egress">egress</option>
                </select></label>
                <label>Stage<select name="stage" value={fragMissDraft.stage} disabled={!canStage}
                  onChange={e => setFragMissDraft(prev => ({ ...prev, stage: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="pre">pre</option><option value="post">post</option>
                </select></label>
              </div>
              <div class="form-row">
                <label>Interface<input name="if" value={fragMissDraft.iface} placeholder="global or eth0" disabled={!canStage}
                  onInput={e => setFragMissDraft(prev => ({ ...prev, iface: (e.currentTarget as HTMLInputElement).value }))} /></label>
                <label>{tr("Action")}<select name="action" value={fragMissDraft.action} disabled={!canStage}
                  onChange={e => setFragMissDraft(prev => ({ ...prev, action: (e.currentTarget as HTMLSelectElement).value }))}>
                  <option value="drop">drop</option>
                  <option value="permit-inspect">permit-inspect</option>
                </select></label>
              </div>
              <div class="acl-cli-preview mono text-[11px] p-2 rounded border border-[var(--border-default)] bg-[var(--bg-subtle)] break-all">
                <code>{fragMissCliPreview}</code>
              </div>
              <div class="inline-actions justify-end">
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage frag-miss")}</button>
              </div>
            </fieldset>
          </form>
        </div>
      </Modal>
    )}

    {/* =====================================================================
        RIGHT SLIDE-OVER JSON IMPORT (Quick trigger from Rules tab)
        ===================================================================== */}
    {importDrawerOpen && isAdmin && (
      <Modal
        drawer
        title="Import ACL Policy JSON"
        description="Replaces the candidate Access Control List policy via sealed import."
        onClose={() => setImportDrawerOpen(false)}
        footer={
          <div class="inline-actions justify-end w-full">
            <button type="button" class="button" onClick={() => setImportDrawerOpen(false)}>
              {tr("Cancel")}
            </button>
            <button
              type="submit"
              form="acl-json-import-drawer-form"
              class="button primary"
              disabled={!canStage || !importJsonText.trim()}
            >
              <Upload size={14} aria-hidden="true" />{tr("Import into candidate")}
            </button>
          </div>
        }
      >
        <Notice notice={actions.notice} />
        <form id="acl-json-import-drawer-form" class="form-stack" onSubmit={handleImportJson}>
          <textarea
            class="mono acl-json-input"
            rows={14}
            value={importJsonText}
            disabled={!canStage}
            placeholder='{"acls": [], "attaches": []}'
            onInput={event => setImportJsonText(event.currentTarget.value)}
          />
        </form>
      </Modal>
    )}

    {Boolean(review?.has_changes === true || (status?.candidate_generation && status?.running_gen && status.candidate_generation !== status.running_gen)) && (
      <div class="sticky-commit-bar" role="region" aria-label={tr("Uncommitted changes")}>
        <div class="sticky-commit-meta">
          <span class="diff-dot" aria-hidden="true" />
          <span>{tr("Candidate changes pending commit")}</span>
        </div>
        <div class="inline-actions">
          <a class="button primary sm" href="#commit">{tr("View Diff")}</a>
        </div>
      </div>
    )}
    {dialog}
  </div>;
}
