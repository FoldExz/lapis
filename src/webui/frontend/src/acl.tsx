import { tr } from "./language";
import {
  Activity, ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Copy, FileCode2, FileSearch,
  ListFilter, Pencil, Plus, Radio, RefreshCw, Search, Shield, Trash2, Upload, X,
} from "lucide-preact";
import { useMemo, useState } from "preact/hooks";
import {
  aclStage, format, request, useQuery, type AclAnalyzeResult,
} from "./api";
import type { Review, Status } from "./dashboard";
import { DataTable, type DataTableColumn } from "./data_table";
import { Badge, Empty, Modal, Notice, Panel, Tabs, formValues, useConfirm, useOperation, type Tone } from "./ui";

const subTabs = ["Rules", "Sets & Schedules", "Live Operations", "Logs & Analysis"] as const;
type SubTab = typeof subTabs[number];
type PolicyView = "running" | "candidate" | "effective";
type ProtoFilter = "all" | "ipv4" | "ipv6";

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
  raw: Record<string, unknown>;
};

type RuleEditorState = {
  mode: "add" | "edit" | "clone";
  origAclId?: number;
  origSeq?: number;
  aclId: string;
  seq: string;
  name: string;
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
  name: "",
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
  return s && s !== "0" && s !== "any" ? s : "";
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

function buildRuleTokensFromDraft(draft: RuleEditorState): string {
  const tokens = [
    `acl=${draft.aclId.trim() || "0"}`,
    `seq=${draft.seq.trim()}`,
    `act=${draft.action}`,
  ];
  const cleanName = draft.name.trim().replace(/\s+/g, "-");
  if (cleanName) tokens.push(`name=${cleanName}`);
  if (draft.proto.trim()) tokens.push(`proto=${draft.proto.trim()}`);
  if (draft.src.trim()) tokens.push(draft.src.includes(":") ? `src6=${draft.src.trim()}` : `src4=${draft.src.trim()}`);
  if (draft.sport.trim()) tokens.push(`sport=${draft.sport.trim()}`);
  if (draft.dst.trim()) tokens.push(draft.dst.includes(":") ? `dst6=${draft.dst.trim()}` : `dst4=${draft.dst.trim()}`);
  if (draft.dport.trim()) tokens.push(`dport=${draft.dport.trim()}`);
  if (draft.ratePps.trim()) tokens.push(`rate-pps=${draft.ratePps.trim()}`);
  if (draft.rateBps.trim()) tokens.push(`rate-bps=${draft.rateBps.trim()}`);
  if (draft.sched.trim()) tokens.push(`sched=${draft.sched.trim()}`);
  if (draft.extra.trim()) tokens.push(draft.extra.trim());
  return tokens.join(" ");
}

function ruleToEditorDraft(rule: RuleRow, mode: "edit" | "clone"): RuleEditorState {
  const raw = rule.raw;
  const src = nonEmpty(raw.src6) || nonEmpty(raw.src4) || nonEmpty(raw.src);
  const dst = nonEmpty(raw.dst6) || nonEmpty(raw.dst4) || nonEmpty(raw.dst);
  const sport = nonEmpty(raw.sport);
  const dport = nonEmpty(raw.dport);
  const proto = nonEmpty(raw.proto);
  const ratePps = nonEmpty(raw.rate_pps ?? raw["rate-pps"]);
  const rateBps = nonEmpty(raw.rate_bps ?? raw["rate-bps"]);
  const sched = nonEmpty(raw.sched ?? raw.sched_mask);

  const extraParts: string[] = [];
  const extraMap: [string, string][] = [
    ["dscp", "dscp"],
    ["tcp_flags", "tcp-flags"],
    ["src_pfx_set", "src-pfx-set"],
    ["dst_pfx_set", "dst-pfx-set"],
    ["sport_set", "sport-set"],
    ["dport_set", "dport-set"],
    ["proto_set", "proto-set"],
    ["ugrp", "ugrp"],
    ["dgrp", "dgrp"],
    ["log", "log"],
  ];
  for (const [rawKey, wireKey] of extraMap) {
    const val = nonEmpty(raw[rawKey]);
    if (val) extraParts.push(`${wireKey}=${val}`);
  }

  const rawName = nonEmpty(raw.name) || nonEmpty(raw.description) || nonEmpty(raw.comment);
  return {
    mode,
    origAclId: rule.aclId,
    origSeq: rule.seq,
    aclId: String(rule.aclId),
    seq: mode === "clone" ? String(Math.min(65535, rule.seq + 10)) : String(rule.seq),
    name: rawName,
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

export function AclPage({ route, status, review, operator, isAdmin, locked, revision, onChange }: AclProps) {
  const active: SubTab = route[0] === "sets" ? "Sets & Schedules"
    : route[0] === "live" ? "Live Operations"
    : (route[0] === "logs" || route[0] === "analyze" || route[0] === "stats") ? "Logs & Analysis"
    : "Rules";

  const [policyView, setPolicyView] = useState<PolicyView>("candidate");
  const [protoFilter, setProtoFilter] = useState<ProtoFilter>("all");
  const [ruleSearch, setRuleSearch] = useState("");
  const [highlightUnused, setHighlightUnused] = useState(false);
  const [selectedRuleKeys, setSelectedRuleKeys] = useState<Set<string>>(() => new Set());
  const [ruleEditor, setRuleEditor] = useState<RuleEditorState | null>(null);
  const [importDrawerOpen, setImportDrawerOpen] = useState(false);

  const [statsOffset, setStatsOffset] = useState(0);
  const [statsLimit] = useState(256);
  const [statsRefresh, setStatsRefresh] = useState(0);
  const [afterSeq, setAfterSeq] = useState("0");
  const [logsLimit, setLogsLimit] = useState(100);
  const [analyzeView, setAnalyzeView] = useState<"candidate" | "running">("candidate");
  const [analyzeRefresh, setAnalyzeRefresh] = useState(0);
  const [importJsonText, setImportJsonText] = useState("");

  // Controlled form state for live CliEquivalent previews & compact staging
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
  const canStage = operator && running && Boolean(instance && generation) && !locked && !actions.busy;
  const canLive = operator && running && Boolean(instance) && !actions.busy;

  // AbortController-backed queries via useQuery
  const effectivePolicyView = active === "Logs & Analysis" ? analyzeView : policyView;
  const policyQuery = useQuery<AclPolicyResponse>(`acl/policy?view=${effectivePolicyView}`, {
    enabled: running,
    revision,
  });
  // Always join Live Operations counters/schedules and Event Ring Buffer logs against the running policy
  const runningPolicyQuery = useQuery<AclPolicyResponse>("acl/policy?view=running", {
    enabled: running && (active === "Live Operations" || active === "Logs & Analysis"),
    revision,
  });
  const statsQuery = useQuery<AclStatsResponse>(`acl/stats?offset=${statsOffset}&limit=${statsLimit}`, {
    enabled: running && (active === "Rules" || active === "Live Operations" || active === "Logs & Analysis"),
    revision: revision + statsRefresh,
  });
  const interfacesQuery = useQuery<InterfacesResponse>("interfaces", {
    enabled: running && active === "Live Operations",
    revision,
    partial: true,
  });
  const logsQuery = useQuery<AclLogsResponse>(`acl/logs?after_seq=${encodeURIComponent(afterSeq)}&limit=${logsLimit}`, {
    enabled: running && active === "Logs & Analysis",
    revision,
  });
  const analyzeQuery = useQuery<AclAnalyzeResult>(`acl/analyze?view=${analyzeView}`, {
    enabled: running && active === "Logs & Analysis",
    revision: revision + analyzeRefresh,
  });

  const policyData = policyQuery.data;
  const statsData = statsQuery.data;
  const logsData = logsQuery.data;
  const analyzeData = analyzeQuery.data;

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
          action: String(rule.action ?? rule.act ?? "drop"),
          rateHint,
          applyState: String(rule.apply_state ?? "applied"),
          hits,
          isDefault,
          family: detectRuleFamily(rule),
          summary: summarizeRule(rule),
          raw: rule,
        });
      }
    }

    rows.sort((a, b) => (a.aclId - b.aclId) || (a.seq - b.seq));

    // Append fallback / default action rows from attachments if present
    attaches.forEach((att, idx) => {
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
        raw: att,
      });
    });

    return rows;
  }, [policyObj.acls, attaches, statsData, hitMap]);

  const filteredRuleRows = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return allRuleRows.filter(r => {
      if (protoFilter === "ipv4" && r.family === "ipv6") return false;
      if (protoFilter === "ipv6" && r.family === "ipv4") return false;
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
  }, [allRuleRows, protoFilter, ruleSearch]);

  const unusedRuleCount = useMemo(
    () => filteredRuleRows.filter(r => !r.isDefault && r.hits === 0).length,
    [filteredRuleRows],
  );

  const selectedRules = useMemo(
    () => filteredRuleRows.filter(r => !r.isDefault && selectedRuleKeys.has(r.key)),
    [filteredRuleRows, selectedRuleKeys],
  );

  function toggleRowSelected(key: string) {
    setSelectedRuleKeys(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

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

  // Running-policy lookups for Live Operations (stats + schedule overrides) and Event Ring Buffer logs
  const runningPolicyObj = runningPolicyQuery.data?.policy ?? {};
  const runningAttaches = useMemo(() => renderJsonList(runningPolicyObj.attaches), [runningPolicyObj.attaches]);
  const runningSchedules = useMemo(() => renderJsonList(runningPolicyObj.schedules), [runningPolicyObj.schedules]);

  const runningRulesFlat = useMemo(() => {
    const acls = renderJsonList(runningPolicyObj.acls);
    const list: { key: string; aclId: number; seq: number; name: string }[] = [];
    for (const acl of acls) {
      const aclId = Number(acl.acl_id ?? acl.id ?? 0);
      for (const rule of renderJsonList(acl.rules)) {
        const seq = Number(rule.seq ?? 0);
        const name = nonEmpty(rule.name) || nonEmpty(rule.description) || nonEmpty(rule.comment) || `ACL ${aclId} #${seq}`;
        list.push({ key: `${aclId}:${seq}`, aclId, seq, name });
      }
    }
    list.sort((a, b) => (a.aclId - b.aclId) || (a.seq - b.seq));
    return list;
  }, [runningPolicyObj.acls]);

  const runningRuleByKey = useMemo(() => {
    const map = new Map<string, { key: string; aclId: number; seq: number; name: string }>();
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
    ).then(ok => {
      if (ok) {
        setSelectedRuleKeys(prev => {
          const next = new Set(prev);
          next.delete(rule.key);
          return next;
        });
      }
    });
  }

  function handleBulkDelete() {
    if (!canStage || selectedRules.length === 0) return;
    const cmds = selectedRules.map(r => `SET acl rule delete acl=${r.aclId} seq=${r.seq}`);
    confirm({
      title: `Delete ${selectedRules.length} selected ACL rule(s)?`,
      detail: "Stages removal of the selected rules in the candidate ACL policy. Review in Commit before activating.",
      label: "Stage Delete",
      run: () => {
        void stageAclCommands(cmds, `Staged removal of ${selectedRules.length} ACL rule(s).`).then(ok => {
          if (ok) setSelectedRuleKeys(new Set());
        });
      },
    });
  }

  function canMoveSelected(dir: "up" | "down"): boolean {
    if (!canStage || policyView !== "candidate" || selectedRules.length !== 1) return false;
    const target = selectedRules[0];
    const peers = allRuleRows.filter(r => !r.isDefault && r.aclId === target.aclId);
    const idx = peers.findIndex(r => r.key === target.key);
    if (idx < 0) return false;
    return dir === "up" ? idx > 0 : idx < peers.length - 1;
  }

  function handleMoveSelected(dir: "up" | "down") {
    if (!canMoveSelected(dir)) return;
    const target = selectedRules[0];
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
      if (ok) setSelectedRuleKeys(new Set([`${target.aclId}:${neighbor.seq}`]));
    });
  }

  const ruleEditorCliPreview = ruleEditor && ruleEditor.seq.trim()
    ? `acl rule add ${buildRuleTokensFromDraft(ruleEditor)}`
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

  const setCliPreview = setDraft.op === "clear"
    ? `acl set ${setDraft.setType} clear ${setDraft.idx}${setDraft.cascade ? " --cascade" : ""}`
    : setDraft.val.trim()
      ? `acl set ${setDraft.setType} ${setDraft.op} ${setDraft.idx} ${setDraft.val.trim()}${setDraft.op === "del" && setDraft.cascade ? " --cascade" : ""}`
      : "";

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

  const defActCliPreview = `acl def-action ${defActDraft.dir} ${defActDraft.stage} ${defActDraft.iface.trim() || "global"} ${defActDraft.action}`;
  const fragMissCliPreview = `acl frag-miss-action ${fragMissDraft.dir} ${fragMissDraft.stage} ${fragMissDraft.iface.trim() || "global"} ${fragMissDraft.action}`;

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
  const attachCliPreview = attachDraft.op === "del"
    ? `acl attach del dir=${attachDraft.dir} hook=${effectiveHook} stage=${attachDraft.stage} if=${attachDraft.iface.trim() || "global"}`
    : `acl attach set dir=${attachDraft.dir} hook=${effectiveHook} stage=${attachDraft.stage} if=${attachDraft.iface.trim() || "global"}${attachDraft.acls.trim() ? ` acls=${attachDraft.acls.trim()}` : ""} global-first=${attachDraft.globalFirst} def-act=${attachDraft.defAct}`;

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

  const epSessionCliPreview = epSessionDraft.ip.trim()
    ? epSessionDraft.op === "add"
      ? `acl ep-session add ${epSessionDraft.ip.trim()} ugrp=${epSessionDraft.ugrp.trim() || "0"} dgrp=${epSessionDraft.dgrp.trim() || "0"} ttl=${epSessionDraft.ttl.trim() || "300"}`
      : `acl ep-session ${epSessionDraft.op} ${epSessionDraft.ip.trim()}`
    : "";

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
  const schedMaskCliPreview = `acl sched-mask ${schedMaskHex}`;

  function toggleSchedOverrideBit(slot: number) {
    if (!canLive || slot < 0 || slot > 63) return;
    setSchedOverrideBits(prev => prev ^ (1n << BigInt(slot)));
  }

  function handleSchedMask(event: SubmitEvent) {
    event.preventDefault();
    if (!canLive) return;
    void actions.run(() => request("acl/sched-mask", { instance, body: { mask: schedMaskHex } }), "Live ACL schedule override updated.");
  }

  // Dense Rulebase columns with grouped Source & Destination headers
  const rulebaseColumns = useMemo<DataTableColumn<RuleRow>[]>(() => [
    ...(operator ? [{
      key: "select",
      label: "",
      sortable: false,
      className: "data-table-check-col",
      headerClassName: "data-table-check-col",
      width: "30px",
      render: (r: RuleRow) => r.isDefault ? null : (
        <input
          type="checkbox"
          aria-label={`${tr("Select rule")} #${r.seq}`}
          checked={selectedRuleKeys.has(r.key)}
          onChange={() => toggleRowSelected(r.key)}
        />
      ),
    }] : []),
    {
      key: "seq",
      label: "Seq (#)",
      className: "mono",
      width: "84px",
      sortValue: r => (r.isDefault ? 1_000_000_000 + r.seq : r.seq),
      render: r => r.isDefault
        ? <Badge tone="amber">DEFAULT</Badge>
        : <span class="mono">{`#${r.seq}`}</span>,
    },
    {
      key: "aclId",
      label: "ACL",
      className: "mono",
      width: "64px",
      sortValue: r => (r.isDefault ? 1_000_000 : r.aclId),
      render: r => r.isDefault
        ? <span class="muted">—</span>
        : <span class="mono">{r.aclId}</span>,
    },
    {
      key: "name",
      label: "Name",
      sortValue: r => r.name,
      render: r => (
        <span class="break-word">
          {r.name}
          {r.rateHint && <span class="muted mono"> · {r.rateHint}</span>}
        </span>
      ),
    },
    {
      key: "srcCidr",
      label: "CIDR",
      group: "Source",
      className: "mono",
      sortValue: r => r.srcCidr,
      copyValue: r => (r.srcCidr !== "any" ? r.srcCidr : null),
      render: r => r.srcCidr === "any" ? <span class="muted">any</span> : (
        <button type="button" class="filter-chip-cell mono" title={tr("Click to filter by source CIDR")} onClick={() => setRuleSearch(r.srcCidr)}>
          {r.srcCidr}
        </button>
      ),
    },
    {
      key: "srcPort",
      label: "Port",
      group: "Source",
      className: "mono",
      sortValue: r => r.srcPort,
    },
    {
      key: "dstCidr",
      label: "CIDR",
      group: "Destination",
      className: "mono",
      sortValue: r => r.dstCidr,
      copyValue: r => (r.dstCidr !== "any" ? r.dstCidr : null),
      render: r => r.dstCidr === "any" ? <span class="muted">any</span> : (
        <button type="button" class="filter-chip-cell mono" title={tr("Click to filter by destination CIDR")} onClick={() => setRuleSearch(r.dstCidr)}>
          {r.dstCidr}
        </button>
      ),
    },
    {
      key: "dstPort",
      label: "Port",
      group: "Destination",
      className: "mono",
      sortValue: r => r.dstPort,
    },
    {
      key: "proto",
      label: "Protocol",
      className: "mono",
      sortValue: r => r.proto,
    },
    {
      key: "action",
      label: "Action",
      sortValue: r => r.action,
      render: r => <Badge tone={actionTone(r.action)}>{formatActionLabel(r.action)}</Badge>,
    },
    {
      key: "hits",
      label: "Hits (eBPF)",
      className: "mono",
      align: "right",
      sortValue: r => (r.hits ?? -1),
      render: r => r.hits === null ? <span class="muted">—</span> : format(r.hits),
    },
    ...(policyView === "effective" ? [{
      key: "applyState",
      label: "Apply state",
      sortValue: (r: RuleRow) => r.applyState,
      render: (r: RuleRow) => <Badge tone={r.applyState === "applied" ? "green" : "amber"}>{r.applyState}</Badge>,
    }] : []),

    ...(operator ? [{
      key: "actions",
      label: "Actions",
      sortable: false,
      align: "right" as const,
      headerClassName: "text-right",
      width: "96px",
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
            disabled={!canStage}
            title={tr("Clone rule")}
            aria-label={`${tr("Clone")} ACL ${r.aclId} seq ${r.seq}`}
            onClick={() => setRuleEditor(ruleToEditorDraft(r, "clone"))}
          >
            <Copy size={13} aria-hidden="true" />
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
  ], [operator, canStage, policyView, selectedRuleKeys]);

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
      render: r => <Badge tone={actionTone(String(r.action ?? ""))}>{formatActionLabel(String(r.action ?? "—"))}</Badge>,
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
      render: r => <Badge tone={String(r.severity) === "error" ? "red" : "amber"}>{String(r.severity ?? "warning")}</Badge>,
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
    if (selectedRuleKeys.has(row.key)) classes.push("data-table-row-selected");
    if (row.isDefault) classes.push("data-table-row-default");
    if (highlightUnused && !row.isDefault && row.hits === 0) classes.push("data-table-row-unused");
    return classes.join(" ");
  }

  return <div class="operational-page">
    <div class="page-summary">
      <div>
        <h1>{tr("Access Control List")}</h1>
        <p>{tr("Manage RFC 8519/9899/10065 ACL rules, defined sets, schedules, live sessions, stats, logs, and shadowing analysis.")}</p>
      </div>
      <div class="inline-actions">
        {isAdmin && running && <button type="button" class="button danger" disabled={!canStage} onClick={handleClearAcl}>
          <Trash2 size={14} aria-hidden="true" />{tr("Clear ACL policy")}
        </button>}
        <a class="button" href="#commit">{tr("Review Commit")}</a>
      </div>
    </div>

    <Tabs
      options={subTabs}
      active={active}
      variant="underline"
      onChange={value => {
        location.hash = value === "Rules" ? "acl"
          : value === "Sets & Schedules" ? "acl/sets"
          : value === "Live Operations" ? "acl/live"
          : "acl/logs";
      }}
      label={tr("ACL tabs")}
    />

    {running && locked && (
      <p class="notice" data-tone="amber" role="status">
        {status?.pending_confirm
          ? tr("Candidate policy is locked while a Commit-Confirm trial is active. Staging actions in Rules and Sets & Schedules are disabled until the trial is confirmed or rolled back.")
          : status?.candidate_locked
            ? tr("Candidate policy is currently locked by another operator. Staging actions in Rules and Sets & Schedules are disabled until the lock is released.")
            : tr("Candidate policy is currently locked. Staging actions in Rules and Sets & Schedules are disabled.")}
        {" "}
        <a class="header-link" href="#commit">{tr("Open Commit")}</a>
      </p>
    )}

    <Notice notice={actions.notice} />

    {!running && <Panel title={tr("Access Control List")} icon={<Shield size={16} aria-hidden="true" />}>
      <Empty>{tr("Daemon is offline. Start the engine to inspect or stage Access Control List policies.")}</Empty>
    </Panel>}

    {/* =====================================================================
        TAB 1: RULES (Main Rulebase — Sophos New Design + PAN-OS Rulebase)
        ===================================================================== */}
    {running && active === "Rules" && <>
    <Panel
      title={tr("ACL Rulebase")}
      icon={<Shield size={16} aria-hidden="true" />}
      action={
        <div class="pills" role="group" aria-label={tr("ACL policy view")}>
          {(["running", "candidate", "effective"] as const).map(v => (
            <button key={v} type="button" aria-pressed={policyView === v} onClick={() => setPolicyView(v)}>{v}</button>
          ))}
        </div>
      }
    >
      <div class="acl-proto-bar">
        <div class="inline-actions flex-wrap">
          <div class="pills" role="group" aria-label={tr("Protocol family filter")}>
            {([["all", "All"], ["ipv4", "IPv4"], ["ipv6", "IPv6"]] as const).map(([key, label]) => (
              <button key={key} type="button" aria-pressed={protoFilter === key} onClick={() => setProtoFilter(key)}>
                {tr(label)}
              </button>
            ))}
          </div>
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

        <div class="inline-actions flex-wrap">
          {operator && (
            <button
              type="button"
              class="button primary"
              disabled={!canStage}
              onClick={() => setRuleEditor({ ...EMPTY_RULE_DRAFT })}
            >
              <Plus size={14} aria-hidden="true" />{tr("Add Rule")}
            </button>
          )}
          {isAdmin && (
            <button
              type="button"
              class="button"
              disabled={!canStage}
              onClick={() => setImportDrawerOpen(true)}
            >
              <Upload size={13} aria-hidden="true" />{tr("Import JSON")}
            </button>
          )}
          <button
            type="button"
            class="button"
            onClick={() => {
              setAnalyzeRefresh(n => n + 1);
              location.hash = "acl/logs";
            }}
          >
            <FileSearch size={13} aria-hidden="true" />{tr("Compile / Shadow Check")}
          </button>
        </div>
      </div>

      <div class="acl-action-bar">
              <div class="inline-actions flex-wrap">
                {operator && <>
                  <button
                    type="button"
                    class="button"
                    disabled={!canStage || selectedRules.length !== 1}
                    title={locked ? tr("Candidate policy is locked") : selectedRules.length !== 1 ? tr("Select exactly 1 rule to clone") : tr("Clone selected rule")}
                    onClick={() => {
                      if (selectedRules[0]) setRuleEditor(ruleToEditorDraft(selectedRules[0], "clone"));
                    }}
                  >
                    <Copy size={12} aria-hidden="true" />{tr("Clone")}
                  </button>
                  <button
                    type="button"
                    class="button danger"
                    disabled={!canStage || policyView !== "candidate" || selectedRules.length === 0}
                    title={locked ? tr("Candidate policy is locked") : policyView !== "candidate" ? tr("Switch to candidate view to delete rules") : selectedRules.length === 0 ? tr("Select one or more rules to delete") : tr("Delete selected rule(s)")}
                    onClick={handleBulkDelete}
                  >
                    <Trash2 size={12} aria-hidden="true" />{tr("Delete")}
                  </button>
                  <button
                    type="button"
                    class="button"
                    disabled={!canMoveSelected("up")}
                    title={locked ? tr("Candidate policy is locked") : !canMoveSelected("up") ? tr("Select 1 rule in candidate view that is not first in its ACL") : tr("Move selected rule up in priority")}
                    onClick={() => handleMoveSelected("up")}
                  >
                    <ArrowUp size={12} aria-hidden="true" />{tr("Move Up")}
                  </button>
                  <button
                    type="button"
                    class="button"
                    disabled={!canMoveSelected("down")}
                    title={locked ? tr("Candidate policy is locked") : !canMoveSelected("down") ? tr("Select 1 rule in candidate view that is not last in its ACL") : tr("Move selected rule down in priority")}
                    onClick={() => handleMoveSelected("down")}
                  >
                    <ArrowDown size={12} aria-hidden="true" />{tr("Move Down")}
                  </button>
                  {selectedRules.length > 0 && (
                    <span class="mono muted">{selectedRules.length} {tr("selected")}</span>
                  )}
                </>}
              </div>

              <div class="inline-actions flex-wrap">
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={highlightUnused}
                    onChange={e => setHighlightUnused((e.currentTarget as HTMLInputElement).checked)}
                  />
                  <span>{tr("Highlight Unused Rules")}</span>
                  {highlightUnused && <Badge tone="amber">{unusedRuleCount}</Badge>}
                </label>
                <button
                  type="button"
                  class="button"
                  disabled={statsQuery.loading}
                  onClick={() => setStatsRefresh(n => n + 1)}
                >
                  <RefreshCw size={12} aria-hidden="true" class={statsQuery.loading ? "refreshing" : undefined} />
                  {tr("Refresh Counters")}
                </button>
              </div>
      </div>

      {policyQuery.error && <p class="notice" data-tone="red" role="alert">{policyQuery.error}</p>}
      {policyQuery.loading && !policyData ? <Empty>{tr("Loading ACL policy…")}</Empty> : (
        <DataTable
          rows={filteredRuleRows}
          columns={rulebaseColumns}
          rowKey={r => r.key}
          rowClassName={ruleRowClassName}
          searchable={false}
          compact
          defaultPageSize={25}
          pageSizeOptions={[10, 25, 50, 100]}
          emptyText="No ACL rules configured in this view."
        />
      )}
    </Panel>

    {operator && <Panel title={tr("Default & Frag-Miss Actions")} icon={<Shield size={16} aria-hidden="true" />}>
      <div class="panel-form two-panels">
        <form class="form-stack" onSubmit={handleStageDefaultAction}>
          <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("Default Action")}</h3>
          <div class="form-row">
            <label>{tr("Dir")}<select name="dir" value={defActDraft.dir} disabled={!canStage}
              onChange={e => setDefActDraft(prev => ({ ...prev, dir: (e.currentTarget as HTMLSelectElement).value }))}>
              <option value="ingress">ingress</option><option value="egress">egress</option>
            </select></label>
            <label>Stage<select name="stage" value={defActDraft.stage} disabled={!canStage}
              onChange={e => setDefActDraft(prev => ({ ...prev, stage: (e.currentTarget as HTMLSelectElement).value }))}>
              <option value="pre">pre</option><option value="post">post</option>
            </select></label>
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
          <div class="inline-actions justify-between flex-wrap">
            <button type="submit" class="button" disabled={!canStage}>{tr("Stage default-action")}</button>
          </div>
        </form>
        <form class="form-stack" onSubmit={handleStageFragMiss}>
          <h3 class="text-xs font-semibold uppercase tracking-wider text-[var(--text-secondary)] m-0">{tr("Frag-Miss Action")}</h3>
          <div class="form-row">
            <label>{tr("Dir")}<select name="dir" value={fragMissDraft.dir} disabled={!canStage}
              onChange={e => setFragMissDraft(prev => ({ ...prev, dir: (e.currentTarget as HTMLSelectElement).value }))}>
              <option value="ingress">ingress</option><option value="egress">egress</option>
            </select></label>
            <label>Stage<select name="stage" value={fragMissDraft.stage} disabled={!canStage}
              onChange={e => setFragMissDraft(prev => ({ ...prev, stage: (e.currentTarget as HTMLSelectElement).value }))}>
              <option value="pre">pre</option><option value="post">post</option>
            </select></label>
            <label>Interface<input name="if" value={fragMissDraft.iface} placeholder="global or eth0" disabled={!canStage}
              onInput={e => setFragMissDraft(prev => ({ ...prev, iface: (e.currentTarget as HTMLInputElement).value }))} /></label>
            <label>{tr("Action")}<select name="action" value={fragMissDraft.action} disabled={!canStage}
              onChange={e => setFragMissDraft(prev => ({ ...prev, action: (e.currentTarget as HTMLSelectElement).value }))}>
              <option value="drop">drop</option>
              <option value="permit-inspect">permit-inspect</option>
            </select></label>
          </div>
          <div class="inline-actions justify-between flex-wrap">
            <button type="submit" class="button" disabled={!canStage}>{tr("Stage frag-miss")}</button>
          </div>
        </form>
      </div>
    </Panel>}
    </>}

    {/* =====================================================================
        TAB 2: SETS & SCHEDULES
        ===================================================================== */}
    {running && active === "Sets & Schedules" && <>
      <Panel title={tr("Configured Attachments, Schedules & FQDNs")} icon={<ListFilter size={16} aria-hidden="true" />} action={
        <div class="pills" role="group" aria-label={tr("ACL policy view")}>
          {(["running", "candidate", "effective"] as const).map(v => (
            <button key={v} type="button" aria-pressed={policyView === v} onClick={() => setPolicyView(v)}>{v}</button>
          ))}
        </div>
      }>
        {policyQuery.error && <p class="notice" data-tone="red" role="alert">{policyQuery.error}</p>}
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
          {attaches.length === 0 && schedules.length === 0 && fqdns.length === 0 && (
            <Empty>{tr("No attachments, schedules, or FQDN aliases configured in this view.")}</Empty>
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
              </div>
              <div class="inline-actions justify-between flex-wrap">
                <button type="submit" class="button primary" disabled={!canStage}>{tr("Stage set")}</button>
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
        TAB 3: LIVE OPERATIONS
        ===================================================================== */}
    {running && active === "Live Operations" && <>
      <div class="two-panels">
        <Panel title={tr("Live Endpoint Session")} icon={<Radio size={16} aria-hidden="true" />}>
          <form class="panel-form form-stack" onSubmit={handleEpSession}>
            <p class="muted">{tr("Applies directly to the live dataplane without modifying candidate config.")}</p>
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
            <p class="muted">{tr("Select active schedules to override immediately in the live dataplane.")}</p>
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

      <Panel
        title={tr("Per-Rule ACL Hit Counters")}
        icon={<Activity size={16} aria-hidden="true" />}
        action={statsData && <span class="panel-count mono">
          {tr("Counter epoch")}: <b>{statsData.counter_epoch ?? "0"}</b> · {tr("Slot")}: <b>{statsData.slot}</b> · {tr("Total")}: <b>{statsTotal}</b>
        </span>}
      >
        {statsQuery.error && <p class="notice" data-tone="red" role="alert">{statsQuery.error}</p>}
        {statsData?.counter_reset_mono_ns !== undefined && <p class="panel-note mono">
          {tr("Counter reset")}: {formatCounterReset(statsData.counter_reset_mono_ns)}
        </p>}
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
          toolbar={
            <button type="button" class="button" disabled={statsQuery.loading}
              onClick={() => setStatsRefresh(n => n + 1)}>
              <RefreshCw size={12} aria-hidden="true" class={statsQuery.loading ? "refreshing" : undefined} />
              {tr("Refresh")}
            </button>
          }
          footerBar={(hasPrevStats || hasNextStats) ? (
            <div class="inline-actions justify-between text-xs w-full">
              <span class="mono muted">
                {tr("Batch")}: {statsCount > 0 ? `${statsOffset + 1}–${statsOffset + statsCount}` : "0"} / {statsTotal}
              </span>
              <div class="inline-actions">
                <button type="button" class="button" disabled={!hasPrevStats || statsQuery.loading}
                  onClick={() => setStatsOffset(prev => Math.max(0, prev - statsLimit))}>
                  <ChevronLeft size={13} aria-hidden="true" />{tr("Prev batch")}
                </button>
                <button type="button" class="button" disabled={!hasNextStats || statsQuery.loading}
                  onClick={() => setStatsOffset(prev => prev + statsLimit)}>
                  {tr("Next batch")}<ChevronRight size={13} aria-hidden="true" />
                </button>
              </div>
            </div>
          ) : undefined}
        />
      </Panel>
    </>}

    {/* =====================================================================
        TAB 4: LOGS & ANALYSIS
        ===================================================================== */}
    {running && active === "Logs & Analysis" && <>
      <Panel
        title={tr("ACL Event Ring Buffer")}
        icon={<FileCode2 size={16} aria-hidden="true" />}
        action={
          <div class="inline-actions flex-wrap">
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
            <button type="button" class="button" disabled={!logsData?.next_seq || logsData.next_seq === afterSeq}
              onClick={() => { if (logsData?.next_seq) setAfterSeq(logsData.next_seq); }}>
              <RefreshCw size={13} aria-hidden="true" />{tr("Load newer")}
            </button>
            <button type="button" class="button" disabled={afterSeq === "0"} onClick={() => setAfterSeq("0")}>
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
        />
      </Panel>

      <Panel
        title={tr("ACL Shadowing & Compile Analysis")}
        icon={<FileSearch size={16} aria-hidden="true" />}
        action={
          <div class="inline-actions">
            <div class="pills" role="group" aria-label={tr("Analyze view")}>
              {(["candidate", "running"] as const).map(v => (
                <button key={v} type="button" aria-pressed={analyzeView === v} onClick={() => setAnalyzeView(v)}>{v}</button>
              ))}
            </div>
            <button type="button" class="button" disabled={analyzeQuery.loading} onClick={() => setAnalyzeRefresh(n => n + 1)}>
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
          />
        </div> : <Empty>{tr("Running ACL analysis…")}</Empty>}
      </Panel>

    </>}

    {/* =====================================================================
        RIGHT SLIDE-OVER RULE EDITOR (<Modal drawer footer={...}>)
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
        <form id="acl-rule-editor-form" class="form-stack" onSubmit={handleSaveRuleEditor}>
          <div class="form-row">
            <label>
              {tr("ACL ID (0-63)")}
              <input
                name="acl_id"
                type="number"
                min={0}
                max={63}
                value={ruleEditor.aclId}
                required
                disabled={!canStage}
                onInput={e => setRuleEditor(prev => prev ? { ...prev, aclId: (e.currentTarget as HTMLInputElement).value } : null)}
              />
            </label>
            <label>
              {tr("Priority / Seq (1-65535)")}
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

          <label>
            {tr("Rule name")}
            <input
              name="name"
              value={ruleEditor.name}
              placeholder="drop-known-botnet-v4"
              disabled={!canStage}
              onInput={e => setRuleEditor(prev => prev ? { ...prev, name: (e.currentTarget as HTMLInputElement).value } : null)}
            />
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
            <label>
              {tr("Protocol")}
              <input
                name="proto"
                value={ruleEditor.proto}
                placeholder="tcp, udp, icmp, any"
                disabled={!canStage}
                onInput={e => setRuleEditor(prev => prev ? { ...prev, proto: (e.currentTarget as HTMLInputElement).value } : null)}
              />
            </label>
          </div>

          <div class="form-row">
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
          </div>

          <label>
            {tr("Additional match tokens (optional)")}
            <input
              name="extra"
              value={ruleEditor.extra}
              placeholder="dscp=46 tcp-flags=syn log=1"
              disabled={!canStage}
              onInput={e => setRuleEditor(prev => prev ? { ...prev, extra: (e.currentTarget as HTMLInputElement).value } : null)}
            />
          </label>

        </form>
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

    {dialog}
  </div>;
}
